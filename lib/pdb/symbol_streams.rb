# frozen_string_literal: true

require "libbin"
require_relative "primitives"
require_relative "codeview/symbol_records"
require_relative "codeview/debug_subsections"

module PDB
  # Hash record inside GSI / PSI symbol hash tables (`HRFile` in MS PDB).
  # Note: `symbol_offset_1based` is stored incremented by 1 so `0` can act as a
  # sentinel; subtract 1 to get the byte offset inside `SymbolRecordStream`.
  class GsiHashRecord < Structure
    uint32 :symbol_offset_1based # off (1-based)
    uint32 :ref_count            # cRef

    def symbol_offset
      symbol_offset_1based.zero? ? nil : symbol_offset_1based - 1
    end
  end

  # Header of a GSI hash table (`GSIHashHdr`, 16 bytes).
  class GsiHashHeader < Structure
    VER_SIGNATURE = 0xFFFFFFFF
    VER_HEADER_70 = 0xF12F091A # (-1 + ('\x00', '\x09', '2', 'F'...)) = 0xeffe0000 + ...

    uint32 :version_signature # verSignature
    uint32 :version_header    # verHdr
    uint32 :hash_records_size # cbHr
    uint32 :buckets_size      # cbBuckets
  end

  # Global Symbol Index Stream (`snGSSyms`, Stream 5 in standard PDBs).
  class GsiStream < Structure
    BITMAP_WORDS = 129 # (4096 + 31) / 32 + 1 = 129 uint32 words (IPHR_HASH = 4096)

    field  :header, GsiHashHeader
    field  :hash_records, GsiHashRecord, count: "header\\hash_records_size / 8"
    uint32 :bucket_bitmap, length: "header\\buckets_size >= #{BITMAP_WORDS * 4} ? #{BITMAP_WORDS} : 0"
    uint32 :bucket_offsets, length: "header\\buckets_size > #{BITMAP_WORDS * 4} ? (header\\buckets_size - #{BITMAP_WORDS * 4}) / 4 : 0"

    def num_present_buckets
      bucket_bitmap.sum { |w| w.to_s(2).count("1") }
    end
  end

  # Header of the Public Symbol Index Stream (`PSGSIHDR`, 28 bytes).
  class PsiHeader < Structure
    uint32 :sym_hash_size
    uint32 :addr_map_size
    uint32 :num_thunks
    uint32 :thunk_size
    uint16 :thunk_table_section
    skip   2 # padding
    uint32 :thunk_table_offset
    uint32 :num_sections
  end

  class PsiSectionOffset < Structure
    uint32 :offset
    uint16 :section
    skip   2 # padding
  end

  # Public Symbol Index Stream (`snPSSyms`, Stream 6 in standard PDBs).
  class PsiStream < Structure
    field  :header, PsiHeader
    field  :gsi, GsiStream, byte_size: "header\\sym_hash_size", condition: "header\\sym_hash_size > 0"
    uint32 :addr_map, length: "header\\addr_map_size / 4"
    uint32 :thunk_map, length: "header\\num_thunks"
    field  :section_map, PsiSectionOffset, count: "header\\num_sections"
  end

  # Global Symbol Record Stream (`snSymRecs`, Stream 7 in standard PDBs).
  class SymbolRecordStream
    attr_reader :records

    def self.load(input)
      io = PDB.to_io(input)
      io.rewind
      records = CodeView::SymbolParser.parse_stream(io, skip_signature: false)
      new(records)
    end

    def initialize(records)
      @records = records
      @by_offset = nil
    end

    def at_offset(byte_offset)
      @by_offset ||= @records.each_with_object({}) { |r, h| h[r.stream_offset] = r }
      @by_offset[byte_offset]
    end

    def records_of_kind(*kinds)
      records.select { |r| kinds.include?(r.kind) }
    end

    def publics   = records_of_kind(:s_pub32)
    def proc_refs = records_of_kind(:s_procref, :s_lprocref)
    def data_refs = records_of_kind(:s_dataref)
    def constants = records_of_kind(:s_constant)
    def udts      = records_of_kind(:s_udt)
  end

  # Per-module debug stream (`ModuleInfo#stream_index`) holding local symbols,
  # optional legacy C11 lines, and C13 line/checksum subsections.
  class ModuleStream
    attr_reader :module_info, :symbols, :c11_lines_data, :c13_subsections

    def self.load(input, module_info)
      io = PDB.to_io(input)
      io.rewind
      syms = if module_info.symbol_byte_size > 4
               CodeView::SymbolParser.parse_stream(
                 io,
                 limit: module_info.symbol_byte_size,
                 skip_signature: true
               )
             else
               io.seek(module_info.symbol_byte_size, IO::SEEK_CUR) if module_info.symbol_byte_size > 0
               []
             end

      c11 = if module_info.c11_lines_byte_size > 0
              io.seek(module_info.symbol_byte_size)
              io.read(module_info.c11_lines_byte_size)
            else
              "".b
            end

      c13 = if module_info.c13_lines_byte_size > 0
              io.seek(module_info.symbol_byte_size + module_info.c11_lines_byte_size)
              CodeView::DebugSubsections.parse_stream(io, limit: module_info.c13_lines_byte_size)
            else
              []
            end

      new(
        module_info: module_info,
        symbols: syms,
        c11_lines_data: c11,
        c13_subsections: c13
      )
    end

    def initialize(module_info:, symbols:, c11_lines_data:, c13_subsections:)
      @module_info = module_info
      @symbols = symbols
      @c11_lines_data = c11_lines_data
      @c13_subsections = c13_subsections
      @symbol_by_offset = nil
    end

    def symbol_at_offset(byte_offset)
      @symbol_by_offset ||= @symbols.each_with_object({}) { |r, h| h[r.stream_offset] = r }
      @symbol_by_offset[byte_offset]
    end

    def procedures
      @symbols.select { |r| %i[s_lproc32 s_gproc32 s_lproc32_id s_gproc32_id].include?(r.kind) }
    end

    def line_fragments
      @c13_subsections.select { |s| s.kind == :lines }.map(&:payload)
    end

    def file_checksums
      @file_checksums ||= @c13_subsections.find { |s| s.kind == :file_checksums }&.payload
    end

    def inlinee_lines
      @c13_subsections.select { |s| s.kind == :inlinee_lines }.map(&:payload)
    end

    def find_inlinee_line(inlinee_id)
      inlinee_lines.each do |sub|
        entry = sub.at_inlinee(inlinee_id)
        return entry if entry
      end
      nil
    end

    def inline_sites
      @symbols.select { |r| %i[s_inlinesite s_inlinesite2].include?(r.kind) }
    end

    # Resolves a `file_checksum_offset` from a C13 line block to its filename in `names_stream`.
    def source_file_for_checksum(checksum_offset, names_stream)
      return nil unless file_checksums && names_stream

      entry = file_checksums.at_offset(checksum_offset)
      return nil unless entry

      names_stream.string_at(entry.file_name_offset)
    end
  end
end
