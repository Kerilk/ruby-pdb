# frozen_string_literal: true

require "libbin"
require_relative "primitives"
require_relative "codeview/type_records"

module PDB
  # TPI (Stream 2) and IPI (Stream 4) type record streams and optional hash stream.
  class TpiStream < Structure
    TYPE_INDEX_BEGIN_MIN = 0x1000

    class Header < Structure
      uint32 :version
      uint32 :header_size
      uint32 :type_index_begin
      uint32 :type_index_end
      uint32 :type_record_bytes
      int16  :hash_stream_index
      int16  :hash_aux_stream_index
      uint32 :hash_key_size
      uint32 :num_hash_buckets
      int32  :hash_value_buffer_offset
      uint32 :hash_value_buffer_length
      int32  :index_offset_buffer_offset
      uint32 :index_offset_buffer_length
      int32  :hash_adj_buffer_offset
      uint32 :hash_adj_buffer_length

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
    class IndexOffset < Structure
      uint32 :type_index
      uint32 :offset
    end

    # Parsed contents of the auxiliary hash stream referenced by `header.hash_stream_index`.
    class HashStream
      attr_reader :hash_values, :index_offsets, :hash_adjustments

      def self.load(input, header)
        io = PDB.to_io(input)
        io.rewind
        hash_values = []
        if header.hash_value_buffer_offset >= 0 && header.hash_value_buffer_length > 0 && header.hash_key_size > 0
          io.seek(header.hash_value_buffer_offset)
          raw = io.read(header.hash_value_buffer_length) || "".b
          hash_values = header.hash_key_size == 4 ? raw.unpack("V*") : raw
        end

        index_offsets = if header.index_offset_buffer_offset >= 0 && header.index_offset_buffer_length > 0
                          IndexOffset.load(
                            io, nil, nil, nil, header.index_offset_buffer_length / 8,
                            offset: header.index_offset_buffer_offset,
                            limit:  header.index_offset_buffer_length
                          )
                        else
                          []
                        end

        hash_adjustments = if header.hash_adj_buffer_offset >= 0 && header.hash_adj_buffer_length > 0
                             PDB::HashTable.load(
                               io,
                               offset: header.hash_adj_buffer_offset,
                               limit:  header.hash_adj_buffer_length
                             )
                           end

        new(hash_values: hash_values, index_offsets: index_offsets, hash_adjustments: hash_adjustments)
      end

      def initialize(hash_values:, index_offsets:, hash_adjustments:)
        @hash_values = hash_values
        @index_offsets = index_offsets
        @hash_adjustments = hash_adjustments
      end
    end

    field :header, Header
    field :records, CodeView::TypeRecord, count: "header\\type_count"

    attr_accessor :hash_stream

    def self.load(input, input_big = nil, *args, **kwargs)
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
