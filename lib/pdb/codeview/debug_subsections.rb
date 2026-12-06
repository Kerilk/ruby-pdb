# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "../primitives"

module PDB
  module CodeView
    # CodeView C13 debug subsections found in module streams (`cbC13Lines`).
    module DebugSubsections
      CV_LINES_HAVE_COLUMNS = 0x0001

      SubsectionKind = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt32_LE
        c.map = {
          symbols:       0x00f1, # DEBUG_S_SYMBOLS
          lines:         0x00f2, # DEBUG_S_LINES
          string_table:  0x00f3, # DEBUG_S_STRINGTABLE
          file_checksums:0x00f4, # DEBUG_S_FILECHKSMS
          frame_data:    0x00f5, # DEBUG_S_FRAMEDATA
          inlinee_lines: 0x00f6, # DEBUG_S_INLINEELINES
          cross_scope_imports: 0x00f7,
          cross_scope_exports: 0x00f8
        }
      end

      # `DEBUG_S_LINES` (0x00F2) fragment header.
      class LineFragmentHeader < LibBin::Structure
        uint32_le :reloc_offset
        uint16_le :reloc_segment
        uint16_le :flags
        uint32_le :code_size

        def has_columns?
          (flags & CV_LINES_HAVE_COLUMNS) != 0
        end
      end

      # Block of line mappings for one source file within a `DEBUG_S_LINES` fragment.
      class LineBlockHeader < LibBin::Structure
        uint32_le :file_checksum_offset
        uint32_le :num_lines
        uint32_le :block_byte_size
      end

      # Single PC-offset to line-number entry (`CV_Line_t`).
      class LineNumberEntry < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt32_LE
          c.map = {
            start_line:     24,
            delta_line_end:  7,
            is_statement:    1
          }
        end

        uint32_le      :offset
        register_field :info, Flags

        def start_line
          info.start_line
        end

        def end_line
          info.start_line + info.delta_line_end
        end

        def statement?
          info.is_statement == 1
        end
      end

      class ColumnNumberEntry < LibBin::Structure
        uint16_le :start_column
        uint16_le :end_column
      end

      LineFileBlock = Struct.new(:header, :lines, :columns, keyword_init: true)

      class LinesSubsection
        attr_reader :header, :blocks

        def self.load(io)
          hdr = LineFragmentHeader.load(io)
          blocks = []
          until io.eof?
            blk_hdr = LineBlockHeader.load(io)
            lines = Array.new(blk_hdr.num_lines) { LineNumberEntry.load(io) }
            columns = hdr.has_columns? ? Array.new(blk_hdr.num_lines) { ColumnNumberEntry.load(io) } : nil
            blocks << LineFileBlock.new(header: blk_hdr, lines: lines, columns: columns)
          end
          new(hdr, blocks)
        end

        def initialize(header, blocks)
          @header = header
          @blocks = blocks
        end
      end

      # `DEBUG_S_STRINGTABLE` (0x00F3) NUL-terminated string table.
      class StringTableSubsection
        attr_reader :raw_data

        def self.load(io)
          new(io.read || "".b)
        end

        def initialize(raw_data)
          @raw_data = raw_data
        end

        def string_at(offset)
          return nil if offset.nil? || offset >= @raw_data.bytesize

          @raw_data.unpack1("@#{offset}Z*")
        end

        def strings
          @raw_data.split("\x00".b)
        end
      end

      # `DEBUG_S_FILECHKSMS` (0x00F4) file checksum entries (`CV_FileChecksum_t`).
      class FileChecksumEntry < LibBin::Structure
        HashType = Class.new(PDB::Enum) do |c|
          c.type = LibBin::Structure::UInt8
          c.map = {
            none:   0,
            md5:    1,
            sha1:   2,
            sha256: 3
          }
        end

        uint32_le      :file_name_offset
        uint8          :checksum_size
        register_field :hash_type, HashType
        string         :checksum_bytes, "checksum_size"

        attr_accessor :entry_offset

        def checksum_hex
          checksum_bytes.unpack1("H*")
        end
      end

      class FileChecksumsSubsection
        attr_reader :entries

        def self.load(io)
          entries = []
          until io.eof?
            # Align to 4-byte boundary between entries
            rem = io.pos % 4
            io.seek(4 - rem, IO::SEEK_CUR) unless rem.zero?
            break if io.pos + 6 > io.size

            off = io.pos
            entry = FileChecksumEntry.load(io)
            entry.entry_offset = off
            entries << entry
          end
          new(entries)
        end

        def initialize(entries)
          @entries = entries
          @by_offset = nil
        end

        def at_offset(offset)
          @by_offset ||= @entries.each_with_object({}) { |e, h| h[e.entry_offset] = e }
          @by_offset[offset]
        end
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
        attr_reader :kind, :length, :raw_data, :stream_offset

        def initialize(kind:, length:, raw_data:, stream_offset:)
          @kind = kind
          @length = length
          @raw_data = raw_data
          @stream_offset = stream_offset
        end

        def payload
          @payload ||= begin
            io = StringIO.new(@raw_data, "rb")
            case @kind
            when :lines          then LinesSubsection.load(io)
            when :string_table   then StringTableSubsection.load(io)
            when :file_checksums then FileChecksumsSubsection.load(io)
            else UnknownSubsection.new(@kind, @raw_data)
            end
          end
        end
      end

      def self.parse_stream(io, limit: nil)
        start_pos = io.pos
        end_pos = limit ? [start_pos + limit, io.size].min : io.size
        subsections = []

        while io.pos + 8 <= end_pos
          rem = (io.pos - start_pos) % 4
          if rem != 0
            skip = 4 - rem
            break if io.pos + skip + 8 > end_pos

            io.seek(skip, IO::SEEK_CUR)
          end

          sub_offset = io.pos - start_pos
          raw_kind, len = io.read(8).unpack("VV")
          break if io.pos + len > end_pos

          data = io.read(len) || "".b
          subsections << Subsection.new(
            kind: SubsectionKind.decode(raw_kind),
            length: len,
            raw_data: data,
            stream_offset: sub_offset
          )
        end
        subsections
      end
    end
  end
end
