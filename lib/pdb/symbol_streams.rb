# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "primitives"
require_relative "codeview/symbol_records"
require_relative "codeview/debug_subsections"

module PDB
  # Hash record inside GSI / PSI symbol hash tables (`HRFile` in MS PDB).
  # Note: `symbol_offset_1based` is stored incremented by 1 so `0` can act as a
  # sentinel; subtract 1 to get the byte offset inside `SymbolRecordStream`.
  class GsiHashRecord < LibBin::Structure
    uint32_le :symbol_offset_1based # off (1-based)
    uint32_le :ref_count            # cRef

    def symbol_offset
      symbol_offset_1based.zero? ? nil : symbol_offset_1based - 1
    end
  end

  # Header of a GSI hash table (`GSIHashHdr`, 16 bytes).
  class GsiHashHeader < LibBin::Structure
    VER_SIGNATURE = 0xFFFFFFFF
    VER_HEADER_70 = 0xF12F091A # (-1 + ('\x00', '\x09', '2', 'F'...)) = 0xeffe0000 + ...

    uint32_le :version_signature # verSignature
    uint32_le :version_header    # verHdr
    uint32_le :hash_records_size # cbHr
    uint32_le :buckets_size      # cbBuckets
  end

  # Global Symbol Index Stream (`snGSSyms`, Stream 5 in standard PDBs).
  class GsiStream
    BITMAP_WORDS = 129 # (4096 + 31) / 32 + 1 = 129 uint32 words (IPHR_HASH = 4096)

    attr_reader :header, :hash_records, :bucket_bitmap, :bucket_offsets

    def self.load(io)
      hdr = GsiHashHeader.load(io)
      num_hrs = hdr.hash_records_size / 8
      raw_hrs = io.read(hdr.hash_records_size) || "".b
      hrs = raw_hrs.unpack("V#{num_hrs * 2}").each_slice(2).map do |off1, cref|
        hr = GsiHashRecord.new
        hr.symbol_offset_1based = off1
        hr.ref_count = cref
        hr
      end

      buckets_raw = io.read(hdr.buckets_size) || "".b
      bitmap_bytes = BITMAP_WORDS * 4
      bitmap = buckets_raw.byteslice(0, bitmap_bytes)&.unpack("V*") || []
      offsets = buckets_raw.byteslice(bitmap_bytes, buckets_raw.bytesize - bitmap_bytes)&.unpack("V*") || []

      new(header: hdr, hash_records: hrs, bucket_bitmap: bitmap, bucket_offsets: offsets)
    end

    def initialize(header:, hash_records:, bucket_bitmap:, bucket_offsets:)
      @header = header
      @hash_records = hash_records
      @bucket_bitmap = bucket_bitmap
      @bucket_offsets = bucket_offsets
    end

    def num_present_buckets
      @bucket_bitmap.sum { |w| w.to_s(2).count("1") }
    end
  end

  # Header of the Public Symbol Index Stream (`PSGSIHDR`, 28 bytes).
  class PsiHeader < LibBin::Structure
    uint32_le :sym_hash_size
    uint32_le :addr_map_size
    uint32_le :num_thunks
    uint32_le :thunk_size
    uint16_le :thunk_table_section
    uint16_le :padding
    uint32_le :thunk_table_offset
    uint32_le :num_sections
  end

  class PsiSectionOffset < LibBin::Structure
    uint32_le :offset
    uint16_le :section
    uint16_le :padding
  end

  # Public Symbol Index Stream (`snPSSyms`, Stream 6 in standard PDBs).
  class PsiStream
    attr_reader :header, :gsi, :addr_map, :thunk_map, :section_map

    def self.load(io)
      io.rewind
      hdr = PsiHeader.load(io)
      gsi_io = StringIO.new(io.read(hdr.sym_hash_size) || "".b, "rb")
      gsi = hdr.sym_hash_size > 0 ? GsiStream.load(gsi_io) : nil

      addr_map = hdr.addr_map_size > 0 ? (io.read(hdr.addr_map_size) || "".b).unpack("V*") : []
      thunk_map = hdr.num_thunks > 0 ? (io.read(hdr.num_thunks * 4) || "".b).unpack("V*") : []
      section_map = if hdr.num_sections > 0
                      raw_sects = io.read(hdr.num_sections * 8) || "".b
                      raw_sects.unpack("Vvv" * hdr.num_sections).each_slice(3).map do |off, sect, pad|
                        s = PsiSectionOffset.new
                        s.offset = off
                        s.section = sect
                        s.padding = pad
                        s
                      end
                    else
                      []
                    end

      new(header: hdr, gsi: gsi, addr_map: addr_map, thunk_map: thunk_map, section_map: section_map)
    end

    def initialize(header:, gsi:, addr_map:, thunk_map:, section_map:)
      @header = header
      @gsi = gsi
      @addr_map = addr_map
      @thunk_map = thunk_map
      @section_map = section_map
    end
  end

  # Global Symbol Record Stream (`snSymRecs`, Stream 7 in standard PDBs).
  class SymbolRecordStream
    attr_reader :records

    def self.load(io)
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

    def self.load(io, module_info)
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

    # Resolves a `file_checksum_offset` from a C13 line block to its filename in `names_stream`.
    def source_file_for_checksum(checksum_offset, names_stream)
      return nil unless file_checksums && names_stream

      entry = file_checksums.at_offset(checksum_offset)
      return nil unless entry

      names_stream.string_at(entry.file_name_offset)
    end
  end
end
