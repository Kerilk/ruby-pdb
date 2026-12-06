# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "primitives"
require_relative "codeview/type_records"

module PDB
  # TPI (Stream 2) and IPI (Stream 4) type record streams and optional hash stream.
  class TpiStream < LibBin::Structure
    TYPE_INDEX_BEGIN_MIN = 0x1000

    class Header < LibBin::Structure
      uint32_le :version
      uint32_le :header_size
      uint32_le :type_index_begin
      uint32_le :type_index_end
      uint32_le :type_record_bytes
      int16_le  :hash_stream_index
      int16_le  :hash_aux_stream_index
      uint32_le :hash_key_size
      uint32_le :num_hash_buckets
      int32_le  :hash_value_buffer_offset
      uint32_le :hash_value_buffer_length
      int32_le  :index_offset_buffer_offset
      uint32_le :index_offset_buffer_length
      int32_le  :hash_adj_buffer_offset
      uint32_le :hash_adj_buffer_length

      def type_count
        return 0 if type_index_end <= type_index_begin

        type_index_end - type_index_begin
      end

      def has_hash_stream?
        hash_stream_index >= 0
      end
    end

    # Pair in the TPI/IPI `index_offset_buffer` mapping a `type_index` checkpoint
    # to its byte offset relative to the start of the type records region.
    class IndexOffset < LibBin::Structure
      uint32_le :type_index
      uint32_le :offset
    end

    # Parsed contents of the auxiliary hash stream referenced by `header.hash_stream_index`.
    class HashStream
      attr_reader :hash_values, :index_offsets, :hash_adjustments

      def self.load(io, header)
        io.rewind
        hash_values = []
        if header.hash_value_buffer_offset >= 0 && header.hash_value_buffer_length > 0 && header.hash_key_size > 0
          io.seek(header.hash_value_buffer_offset)
          raw = io.read(header.hash_value_buffer_length) || "".b
          hash_values = header.hash_key_size == 4 ? raw.unpack("V*") : raw
        end

        index_offsets = []
        if header.index_offset_buffer_offset >= 0 && header.index_offset_buffer_length > 0
          io.seek(header.index_offset_buffer_offset)
          pairs = (io.read(header.index_offset_buffer_length) || "".b).unpack("V*")
          index_offsets = pairs.each_slice(2).map do |ti, off|
            entry = IndexOffset.new
            entry.type_index = ti
            entry.offset = off
            entry
          end
        end

        hash_adjustments = nil
        if header.hash_adj_buffer_offset >= 0 && header.hash_adj_buffer_length > 0
          io.seek(header.hash_adj_buffer_offset)
          adj_io = StringIO.new(io.read(header.hash_adj_buffer_length) || "".b, "rb")
          hash_adjustments = PDB::HashTable.load(adj_io)
        end

        new(hash_values: hash_values, index_offsets: index_offsets, hash_adjustments: hash_adjustments)
      end

      def initialize(hash_values:, index_offsets:, hash_adjustments:)
        @hash_values = hash_values
        @index_offsets = index_offsets
        @hash_adjustments = hash_adjustments
      end
    end

    register_field :header, Header
    register_field :records, CodeView::TypeRecord, count: "header\\type_count"

    attr_accessor :hash_stream

    def self.load(input, input_big = LibBin::default_big?, *args)
      res = super
      offset = 0
      begin_ti = res.header.type_index_begin
      res.records.each_with_index do |rec, i|
        rec.type_index = begin_ti + i
        rec.byte_offset = offset
        offset += rec.total_byte_size
      end
      res
    end

    def [](type_index)
      return nil if type_index < header.type_index_begin || type_index >= header.type_index_end

      records[type_index - header.type_index_begin]
    end

    def type_count
      records.length
    end

    # Verifies every `(type_index, offset)` checkpoint in `hash_stream.index_offsets`
    # against the actual byte offsets of parsed type records. Returns array of mismatches.
    def verify_index_offsets
      return [] unless hash_stream

      mismatches = []
      hash_stream.index_offsets.each_with_index do |entry, idx|
        rec = self[entry.type_index]
        actual = rec&.byte_offset
        if actual != entry.offset
          mismatches << {
            entry_index: idx,
            type_index: entry.type_index,
            stored_offset: entry.offset,
            actual_offset: actual
          }
        end
      end
      mismatches
    end
  end
end
