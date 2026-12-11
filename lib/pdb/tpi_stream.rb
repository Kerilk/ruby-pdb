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
        hash_values = if header.hash_value_buffer_offset >= 0 && header.hash_value_buffer_length > 0 && header.hash_key_size > 0
                        if header.hash_key_size == 4
                          LibBin::UInt32.load(
                            input,
                            endian: :little,
                            offset: header.hash_value_buffer_offset,
                            limit:  header.hash_value_buffer_length,
                            length: :eof
                          )
                        else
                          LibBin::Str.load(
                            input,
                            offset: header.hash_value_buffer_offset,
                            length: header.hash_value_buffer_length
                          )
                        end
                      else
                        []
                      end

        index_offsets = if header.index_offset_buffer_offset >= 0 && header.index_offset_buffer_length > 0
                          IndexOffset.load(
                            input,
                            offset: header.index_offset_buffer_offset,
                            limit:  header.index_offset_buffer_length,
                            length: :eof
                          )
                        else
                          []
                        end

        hash_adjustments = if header.hash_adj_buffer_offset >= 0 && header.hash_adj_buffer_length > 0
                             PDB::HashTable.load(
                               input,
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

    attr_accessor :hash_stream
    attr_writer   :records

    def self.load(input, endian: nil, length: nil, offset: nil, limit: nil, parent: nil, index: nil)
      raise ArgumentError, "length is not supported for TpiStream" unless length.nil?

      buf, start_pos, end_pos = PDB.buffer_slice_bounds(input, offset: offset, limit: limit)
      res = new
      res.header = Header.load(buf, endian: endian, offset: start_pos, limit: end_pos - start_pos, parent: parent, index: index)
      records_start = start_pos + res.header.header_size
      records_end = [records_start + res.header.type_record_bytes, end_pos].min
      res.send(:init_lazy_records, buf, records_start, records_end)
      res
    end

    def [](type_index)
      return nil unless header
      return nil if type_index < header.type_index_begin || type_index >= header.type_index_end
      return @records[type_index - header.type_index_begin] if defined?(@records) && @records
      return @record_cache[type_index] if defined?(@record_cache) && @record_cache&.key?(type_index)
      return nil unless defined?(@source_buf) && @source_buf

      cur_ti = header.type_index_begin
      rel_off = 0
      idx_list = hash_stream&.index_offsets
      if idx_list && !idx_list.empty?
        pos_idx = idx_list.bsearch_index { |e| e.type_index > type_index }
        checkpoint_idx = pos_idx ? pos_idx - 1 : idx_list.length - 1
        if checkpoint_idx >= 0
          cp = idx_list[checkpoint_idx]
          if cp.type_index >= cur_ti && cp.type_index <= type_index
            cur_ti = cp.type_index
            rel_off = cp.offset
          end
        end
      end

      pos = @records_start + rel_off
      while cur_ti < type_index && pos + 2 <= @records_end
        rec_len = @source_buf.getbyte(pos) | (@source_buf.getbyte(pos + 1) << 8)
        break if rec_len < 2

        pos += 2 + rec_len
        cur_ti += 1
      end
      return nil if cur_ti != type_index || pos + 4 > @records_end

      rec_len = @source_buf.getbyte(pos) | (@source_buf.getbyte(pos + 1) << 8)
      return nil if rec_len < 2 || pos + 2 + rec_len > @records_end

      raw_kind = @source_buf.getbyte(pos + 2) | (@source_buf.getbyte(pos + 3) << 8)
      @record_cache[type_index] = CodeView::TypeRecord.from_buffer(
        @source_buf,
        payload_offset: pos + 4,
        payload_length: rec_len - 2,
        kind: CodeView::TypeLeafKind.decode(raw_kind),
        byte_offset: pos - @records_start,
        type_index: type_index
      )
    end

    def records
      return @records if defined?(@records) && @records
      return @records = [] unless defined?(@source_buf) && @source_buf && header

      count = header.type_count
      begin_ti = header.type_index_begin
      arr = Array.new(count)
      pos = @records_start
      i = 0
      while i < count && pos + 4 <= @records_end
        rec_len = @source_buf.getbyte(pos) | (@source_buf.getbyte(pos + 1) << 8)
        break if rec_len < 2 || pos + 2 + rec_len > @records_end

        ti = begin_ti + i
        rec = if @record_cache.key?(ti)
                @record_cache[ti]
              else
                raw_kind = @source_buf.getbyte(pos + 2) | (@source_buf.getbyte(pos + 3) << 8)
                CodeView::TypeRecord.from_buffer(
                  @source_buf,
                  payload_offset: pos + 4,
                  payload_length: rec_len - 2,
                  kind: CodeView::TypeLeafKind.decode(raw_kind),
                  byte_offset: pos - @records_start,
                  type_index: ti
                )
              end
        arr[i] = rec
        pos += 2 + rec_len
        i += 1
      end
      arr.compact! if i < count
      @records = arr
    end

    def type_count
      return @records.length if defined?(@records) && @records

      header ? header.type_count : 0
    end

    # Verifies every `(type_index, offset)` checkpoint in `hash_stream.index_offsets`
    # against the actual byte offsets of parsed type records. Returns array of mismatches.
    def verify_index_offsets
      return [] unless hash_stream

      checkpoints = hash_stream.index_offsets
      return [] if checkpoints.empty?

      if defined?(@records) && @records
        mismatches = []
        checkpoints.each_with_index do |entry, idx|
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
        return mismatches
      end

      return [] unless defined?(@source_buf) && @source_buf && header

      by_ti = {}
      checkpoints.each_with_index do |entry, idx|
        (by_ti[entry.type_index] ||= []) << [idx, entry.offset]
      end

      matched = {}
      mismatches = []
      pos = @records_start
      begin_ti = header.type_index_begin
      count = header.type_count
      i = 0
      while i < count && pos + 2 <= @records_end
        ti = begin_ti + i
        rel_off = pos - @records_start
        if (list = by_ti[ti])
          list.each do |idx, stored_off|
            if rel_off != stored_off
              mismatches << { entry_index: idx, type_index: ti, stored_offset: stored_off, actual_offset: rel_off }
            end
            matched[idx] = true
          end
        end
        rec_len = @source_buf.getbyte(pos) | (@source_buf.getbyte(pos + 1) << 8)
        break if rec_len < 2 || pos + 2 + rec_len > @records_end

        pos += 2 + rec_len
        i += 1
      end

      if matched.size < checkpoints.size
        checkpoints.each_with_index do |entry, idx|
          next if matched[idx]

          mismatches << { entry_index: idx, type_index: entry.type_index, stored_offset: entry.offset, actual_offset: nil }
        end
        mismatches.sort_by! { |m| m[:entry_index] }
      end
      mismatches
    end

    private

    def init_lazy_records(buf, records_start, records_end)
      @source_buf = buf
      @records_start = records_start
      @records_end = records_end
      @record_cache = {}
    end
  end
end
