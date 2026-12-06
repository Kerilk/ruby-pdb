# frozen_string_literal: true

require "set"
require "libbin"
require_relative "primitives"

module PDB
  # PDB Stream 1 header (`PdbStreamHeader`).
  class InfoStreamHeader < LibBin::Structure
    Version = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt32_LE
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

    register_field :version, Version
    uint32_le      :signature
    uint32_le      :age
    register_field :guid, GUID
  end

  # PDB Info Stream (Stream 1).
  # Note: VC70/VC80 typically emits a trailing zero sentinel after `named_stream_map`,
  # whereas VC110/VC140 emits a sequence of `uint32_le` feature signatures until EOF.
  class InfoStream < LibBin::Structure
    FEATURE_SIGNATURES = {
      0x00000000 => :none,
      20091201   => :vc110,
      20140508   => :vc140,
      0x4D544F4E => :no_type_merge,
      0x494E494D => :minimal_debug_info
    }.freeze

    register_field :header, InfoStreamHeader
    register_field :named_stream_map, StringHash

    attr_accessor :raw_feature_sigs

    def feature_sigs
      @feature_sigs ||= (raw_feature_sigs || []).filter_map do |sig|
        next if sig.zero?

        FEATURE_SIGNATURES.fetch(sig, sig)
      end
    end

    def named_streams
      named_stream_map.to_h
    end

    def self.load(input, input_big = LibBin::default_big?, *args)
      res = super
      rest = input.read
      res.raw_feature_sigs = rest && !rest.empty? ? rest.unpack("V*") : []
      res
    end
  end

  # Header of the `/src/headerblock` embedded-source directory stream.
  class SrcHeaderBlockHeader < LibBin::Structure
    uint32_le :version
    uint32_le :size
    uint64_le :file_time
    uint32_le :age
    uint8     :padding, length: 44
  end

  # Metadata entry in `/src/headerblock`.
  class SrcHeaderBlockEntry < LibBin::Structure
    Compression = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
        none:               0,
        run_length_encoded: 1,
        huffman:            2,
        lz:                 3,
        dotnet:             101
      }
    end

    uint32_le      :size
    uint32_le      :version, expect: 19980827
    uint32_le      :crc
    uint32_le      :file_size
    uint32_le      :file_name_index
    uint32_le      :obj_name_index
    uint32_le      :virtual_file_name_index
    register_field :compression, Compression
    uint8          :is_virtual
    uint16_le      :padding
    uint8          :reserved, length: 8
  end

  class SrcHeaderBlockEntryHashPair < LibBin::Structure
    uint32_le      :key
    register_field :value, SrcHeaderBlockEntry
  end

  class SrcHeaderBlockEntryHash < LibBin::Structure
    uint32_le      :size
    uint32_le      :capacity
    register_field :present, BitVector
    register_field :deleted, BitVector
    register_field :entries, SrcHeaderBlockEntryHashPair, count: "size"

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

  class SrcHeaderBlock < LibBin::Structure
    register_field :header, SrcHeaderBlockHeader
    register_field :entries_hash, SrcHeaderBlockEntryHash
  end
end
