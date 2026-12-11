# frozen_string_literal: true

require "libbin"
require_relative "../primitives"
require_relative "../debug_streams"
require_relative "symbol_records"

module PDB
  module CodeView
    # CodeView C13 debug subsections found in module streams (`cbC13Lines`).
    module DebugSubsections
      CV_LINES_HAVE_COLUMNS = 0x0001

      class SubsectionKind < Enum
        type :uint32
        map(
          symbols:       0x00f1, # DEBUG_S_SYMBOLS
          lines:         0x00f2, # DEBUG_S_LINES
          string_table:  0x00f3, # DEBUG_S_STRINGTABLE
          file_checksums:0x00f4, # DEBUG_S_FILECHKSMS
          frame_data:    0x00f5, # DEBUG_S_FRAMEDATA
          inlinee_lines: 0x00f6, # DEBUG_S_INLINEELINES
          cross_scope_imports: 0x00f7,
          cross_scope_exports: 0x00f8
        )
      end

      # `DEBUG_S_SYMBOLS` (0x00F1) embedded symbol records subsection.
      class SymbolsSubsection
        attr_reader :records

        def self.load(input, offset: nil, limit: nil)
          new(CodeView::SymbolParser.parse_stream(input, offset: offset, limit: limit, skip_signature: false))
        end

        def initialize(records)
          @records = records
          @by_offset = nil
        end

        def at_offset(byte_offset)
          @by_offset ||= @records.each_with_object({}) { |r, h| h[r.stream_offset] = r }
          @by_offset[byte_offset]
        end
      end

      # `DEBUG_S_LINES` (0x00F2) fragment header.
      class LineFragmentHeader < Structure
        uint32 :reloc_offset
        uint16 :reloc_segment
        uint16 :flags
        uint32 :code_size

        def has_columns?
          (flags & CV_LINES_HAVE_COLUMNS) != 0
        end
      end

      # Block of line mappings for one source file within a `DEBUG_S_LINES` fragment.
      class LineBlockHeader < Structure
        uint32 :file_checksum_offset
        uint32 :num_lines
        uint32 :block_byte_size
      end

      # Single PC-offset to line-number entry (`CV_Line_t`).
      class LineNumberEntry < Structure
        class Flags < Bitfield
          type :uint32
          map(
            start_line:     24,
            delta_line_end:  7,
            is_statement:    1
          )
        end

        uint32 :offset
        field  :info, Flags

        def start_line
          info.start_line
        end

        def end_line
          info.start_line + info.delta_line_end
        end

        def statement?
          info.is_statement?
        end
      end

      class ColumnNumberEntry < Structure
        uint16 :start_column
        uint16 :end_column
      end

      class LineFileBlock < Structure
        field :header, LineBlockHeader
        field :lines, LineNumberEntry, count: "header\\num_lines"
        field :columns, ColumnNumberEntry, count: "header\\num_lines", condition: "__parent.header.has_columns?"
      end

      class LinesSubsection < Structure
        field :header, LineFragmentHeader
        field :blocks, LineFileBlock, count: :eof
      end

      # `DEBUG_S_STRINGTABLE` (0x00F3) NUL-terminated string table.
      class StringTableSubsection < Structure
        string :raw_data, :eof

        def string_at(offset)
          return nil if offset.nil? || offset >= raw_data.bytesize

          raw_data.unpack1("@#{offset}Z*")
        end

        def strings
          raw_data.split("\x00".b)
        end
      end

      # `DEBUG_S_FILECHKSMS` (0x00F4) file checksum entries (`CV_FileChecksum_t`).
      class FileChecksumEntry < Structure
        class HashType < Enum
          type :uint8
          map(
            none:   0,
            md5:    1,
            sha1:   2,
            sha256: 3
          )
        end

        uint32 :file_name_offset
        uint8  :checksum_size
        field  :hash_type, HashType
        string :checksum_bytes, :checksum_size

        attr_accessor :entry_offset

        def checksum_hex
          checksum_bytes.unpack1("H*")
        end
      end

      class FileChecksumsSubsection < Structure
        field :entries, FileChecksumEntry, count: :eof, sequence: true, align: 4

        def self.load(input, endian: nil, length: nil, offset: nil, limit: nil, parent: nil, index: nil)
          res = super
          offset = 0
          res.entries.each do |entry|
            entry.entry_offset = offset
            entry_size = 6 + entry.checksum_size
            offset += (entry_size + 3) & ~3
          end
          res
        end

        def at_offset(offset)
          @by_offset ||= entries.each_with_object({}) { |e, h| h[e.entry_offset] = e }
          @by_offset[offset]
        end
      end

      # `DEBUG_S_FRAMEDATA` (0x00F5) frame/unwind data subsection.
      class FrameDataSubsection < Structure
        uint32 :rva_base
        field  :entries, PDB::FrameData, count: :eof
      end

      # Standard inlinee entry (`InlineeSourceLine`, 12 bytes).
      class InlineeSourceLine < Structure
        uint32 :inlinee
        uint32 :file_id
        uint32 :source_line_num
      end

      # Extended inlinee entry (`InlineeSourceLineEx`) with additional file IDs.
      class InlineeSourceLineEx < Structure
        uint32 :inlinee
        uint32 :file_id
        uint32 :source_line_num
        uint32 :extra_file_count
        uint32 :extra_files, length: :extra_file_count
      end

      # `DEBUG_S_INLINEELINES` (0x00F6) inlinee source line subsection.
      class InlineeLinesSubsection < Structure
        SIGNATURE_NORMAL = 0
        SIGNATURE_EX     = 1

        class Signature < Enum
          type :uint32
          map(
            normal:      SIGNATURE_NORMAL,
            extra_files: SIGNATURE_EX
          )
        end

        field :signature, Signature
        field :entries, InlineeSourceLine, count: :eof, condition: "signature == :normal"
        field :entries_ex, InlineeSourceLineEx, count: :eof, sequence: true, condition: "signature == :extra_files"

        def extra_files?
          signature == :extra_files
        end

        def inlinees
          extra_files? ? (entries_ex || []) : (entries || [])
        end

        def at_inlinee(inlinee_id)
          @by_inlinee ||= inlinees.each_with_object({}) { |e, h| h[e.inlinee] = e }
          @by_inlinee[inlinee_id]
        end
      end

      # `DEBUG_S_CROSSSCOPEIMPORTS` (0x00F7) entry (`CrossScopeImportItem`).
      class CrossScopeImportEntry < Structure
        uint32 :scope_name_offset
        uint32 :count
        uint32 :imports, length: :count
      end

      # `DEBUG_S_CROSSSCOPEIMPORTS` (0x00F7) subsection.
      class CrossScopeImportsSubsection < Structure
        field :entries, CrossScopeImportEntry, count: :eof, sequence: true
      end

      # `DEBUG_S_CROSSSCOPEEXPORTS` (0x00F8) entry (`CrossScopeExportItem`, 8 bytes).
      class CrossScopeExportEntry < Structure
        uint32 :local_id
        uint32 :global_id
      end

      # `DEBUG_S_CROSSSCOPEEXPORTS` (0x00F8) subsection.
      class CrossScopeExportsSubsection < Structure
        field :entries, CrossScopeExportEntry, count: :eof
      end

      class UnknownSubsection
        attr_reader :kind, :raw_data

        def initialize(kind, raw_data)
          @kind = kind
          @raw_data = raw_data
        end
      end

      # Wrapper for one `(uint32 kind, uint32 length, byte data[length])` C13 subsection.
      class Subsection
        attr_reader :kind, :length, :stream_offset

        def initialize(kind:, length:, stream_offset:, raw_data: nil, source_buf: nil, data_offset: nil)
          @kind = kind
          @length = length
          @raw_data = raw_data
          @stream_offset = stream_offset
          @source_buf = source_buf
          @data_offset = data_offset
        end

        def raw_data
          return @raw_data if @raw_data
          return nil unless @source_buf

          @raw_data = @source_buf.byteslice(@data_offset, @length) || "".b
        end

        def payload
          @payload ||= if @source_buf
                         case @kind
                         when :symbols             then SymbolsSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :lines               then LinesSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :string_table        then StringTableSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :file_checksums
                           if (@data_offset & 3).zero?
                             FileChecksumsSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                           else
                             FileChecksumsSubsection.load(raw_data)
                           end
                         when :frame_data          then FrameDataSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :inlinee_lines       then InlineeLinesSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :cross_scope_imports then CrossScopeImportsSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         when :cross_scope_exports then CrossScopeExportsSubsection.load(@source_buf, offset: @data_offset, limit: @length)
                         else UnknownSubsection.new(@kind, raw_data)
                         end
                       else
                         case @kind
                         when :symbols             then SymbolsSubsection.load(raw_data)
                         when :lines               then LinesSubsection.load(raw_data)
                         when :string_table        then StringTableSubsection.load(raw_data)
                         when :file_checksums      then FileChecksumsSubsection.load(raw_data)
                         when :frame_data          then FrameDataSubsection.load(raw_data)
                         when :inlinee_lines       then InlineeLinesSubsection.load(raw_data)
                         when :cross_scope_imports then CrossScopeImportsSubsection.load(raw_data)
                         when :cross_scope_exports then CrossScopeExportsSubsection.load(raw_data)
                         else UnknownSubsection.new(@kind, raw_data)
                         end
                       end
        end
      end

      def self.parse_stream(input, offset: nil, limit: nil)
        buf, start_pos, end_pos = PDB.buffer_slice_bounds(input, offset: offset, limit: limit)
        subsections = []
        pos = start_pos

        while pos + 8 <= end_pos
          rem = (pos - start_pos) & 3
          unless rem.zero?
            pos += 4 - rem
            break if pos + 8 > end_pos
          end

          sub_offset = pos - start_pos
          raw_kind = buf.getbyte(pos) | (buf.getbyte(pos + 1) << 8) |
                     (buf.getbyte(pos + 2) << 16) | (buf.getbyte(pos + 3) << 24)
          len = buf.getbyte(pos + 4) | (buf.getbyte(pos + 5) << 8) |
                (buf.getbyte(pos + 6) << 16) | (buf.getbyte(pos + 7) << 24)
          data_offset = pos + 8
          break if data_offset + len > end_pos

          subsections << Subsection.new(
            kind: SubsectionKind.decode(raw_kind),
            length: len,
            stream_offset: sub_offset,
            source_buf: buf,
            data_offset: data_offset
          )
          pos = data_offset + len
        end
        subsections
      end
    end
  end
end
