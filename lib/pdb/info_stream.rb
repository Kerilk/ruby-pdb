# frozen_string_literal: true

require "set"
require "libbin"
require_relative "primitives"

module PDB
  # PDB Stream 1 header (`PdbStreamHeader`).
  class InfoStreamHeader < Structure
    Version = Class.new(Enum) do |c|
      c.set_type_size 32, false
      c.map = {
        vc2:     19941610,
        vc4:     19950623,
        vc41:    19950814,
        vc50:    19960307,
        vc98:    19970604,
        vc70dep: 19990604,
        vc70:    20000404,
        vc80:    20030901,
        vc110:   20091201,
        vc140:   20140508
      }
    end

    field  :version, Version
    uint32 :signature
    uint32 :age
    field  :guid, GUID
  end

  # PDB Info Stream (Stream 1).
  # Note: VC70/VC80 typically emits a trailing zero sentinel after `named_stream_map`,
  # whereas VC110/VC140 emits a sequence of `uint32` feature signatures until EOF.
  class InfoStream < Structure
    FEATURE_SIGNATURES = {
      0x00000000 => :none,
      20091201   => :vc110,
      20140508   => :vc140,
      0x4D544F4E => :no_type_merge,
      0x494E494D => :minimal_debug_info
    }.freeze

    field  :header, InfoStreamHeader
    field  :named_stream_map, StringHash
    uint32 :raw_feature_sigs, count: :eof

    def feature_sigs
      @feature_sigs ||= (raw_feature_sigs || []).filter_map do |sig|
        next if sig.zero?

        FEATURE_SIGNATURES.fetch(sig, sig)
      end
    end

    def named_streams
      named_stream_map.to_h
    end
  end

  # Header of the `/src/headerblock` embedded-source directory stream.
  class SrcHeaderBlockHeader < Structure
    uint32 :version
    uint32 :size
    uint64 :file_time
    uint32 :age
    uint8  :padding, length: 44
  end

  # Metadata entry in `/src/headerblock`.
  class SrcHeaderBlockEntry < Structure
    Compression = Class.new(Enum) do |c|
      c.set_type_size 8, false
      c.map = {
        none:               0,
        run_length_encoded: 1,
        huffman:            2,
        lz:                 3,
        dotnet:             101
      }
    end

    uint32 :size
    uint32 :version, expect: 19980827
    uint32 :crc
    uint32 :file_size
    uint32 :file_name_index
    uint32 :obj_name_index
    uint32 :virtual_file_name_index
    field  :compression, Compression
    uint8  :is_virtual
    uint16 :padding
    uint8  :reserved, length: 8
  end

  class SrcHeaderBlockEntryHashPair < Structure
    uint32 :key
    field  :value, SrcHeaderBlockEntry
  end

  class SrcHeaderBlockEntryHash < Structure
    uint32 :size
    uint32 :capacity
    field  :present, BitVector
    field  :deleted, BitVector
    field  :entries, SrcHeaderBlockEntryHashPair, count: :size

    def to_h
      @to_h ||= begin
        deleted_set = deleted.indices.to_set
        present_list = present.indices
        entries.each_with_index.each_with_object({}) do |(pair, i), out|
          bucket = present_list[i]
          next if bucket.nil? || deleted_set.include?(bucket)

          out[pair.key] = pair.value
        end
      end
    end
  end

  class SrcHeaderBlock < Structure
    field :header, SrcHeaderBlockHeader
    field :entries_hash, SrcHeaderBlockEntryHash
  end
end
