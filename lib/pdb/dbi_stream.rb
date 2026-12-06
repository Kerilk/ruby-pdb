# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "primitives"

module PDB
  # Debug Information Stream (Stream 3, `DbiStream`).
  class DbiStream < LibBin::Structure
    NIL_STREAM = 0xFFFF
    SC_VERSION_1 = 0xEFFE0000 + 19970605
    SC_VERSION_2 = 0xEFFE0000 + 20140516

    class Header < LibBin::Structure
      Flags = Class.new(LibBin::Structure::Bitfield) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          incremental_link: 1, # fIncLink
          stripped:         1, # fStripped
          has_ctypes:       1, # fCTypes
          unused:          13
        }
      end

      int32_le       :version_signature      # verSignature (-1)
      uint32_le      :version_header, expect: 19990903 # verHdr (DBIStreamVersion::V70)
      uint32_le      :age
      uint16_le      :global_symbols_stream  # snGSSyms
      uint16_le      :build_number           # usVerAll (packed major/minor/newVerFmt)
      uint16_le      :public_symbols_stream  # snPSSyms
      uint16_le      :pdb_dll_build          # usVerPdbDllBuild
      uint16_le      :sym_records_stream     # snSymRecs
      uint16_le      :pdb_dll_rbld           # usVerPdbDllRBld
      uint32_le      :mod_info_size          # cbGpModi
      uint32_le      :section_contrib_size   # cbSC
      uint32_le      :section_map_size       # cbSecMap
      uint32_le      :source_info_size       # cbFileInfo
      uint32_le      :type_server_map_size   # cbTSMap
      uint32_le      :mfc_type_server_index  # iMFC
      uint32_le      :debug_header_size      # cbDbgHdr
      uint32_le      :ec_substream_size      # cbECInfo
      register_field :flags, Flags
      register_field :machine, PDB::MachineType
      uint32_le      :reserved

      def new_version_format?
        (build_number & 0x8000) != 0
      end

      def pdb_dll_major
        new_version_format? ? ((build_number >> 8) & 0x7F) : ((build_number >> 11) & 0x1F)
      end

      def pdb_dll_minor
        new_version_format? ? (build_number & 0xFF) : ((build_number >> 4) & 0x7F)
      end
    end

    # Section Contribution entry (`SC` / `SectionContribEntry`, 28 bytes).
    class SectionContribution < LibBin::Structure
      uint16_le      :section                # isect (1-based)
      uint16_le      :padding1
      int32_le       :offset                 # off
      uint32_le      :size                   # cb
      register_field :characteristics, PDB::ImageCharacteristics
      uint16_le      :module_index           # imod (0-based)
      uint16_le      :padding2
      uint32_le      :data_crc               # dwDataCrc
      uint32_le      :reloc_crc              # dwRelocCrc
    end

    # Extended Section Contribution (`SC2`, 32 bytes, VC14+).
    class SectionContribution2 < LibBin::Structure
      register_field :base, SectionContribution
      uint32_le      :isect_coff
    end

    class ECInfo < LibBin::Structure
      uint32_le :src_file_name_index # niSrcFile
      uint32_le :pdb_file_name_index # niPdbFile
    end

    # Per-module metadata entry (`MODI` / `ModInfoHeader`).
    class ModuleInfo < LibBin::Structure
      Flags = Class.new(LibBin::Structure::Bitfield) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          written:             1, # fWritten
          ec_enabled:          1, # fECEnabled
          unused:              6,
          type_server_index:   8  # iTSM
        }
      end

      uint32_le      :mod_ptr                # pmod (unused on disk)
      register_field :section_contrib, SectionContribution
      register_field :flags, Flags
      uint16_le      :stream_index           # sn (0xFFFF = nil)
      uint32_le      :symbol_byte_size       # cbSyms
      uint32_le      :c11_lines_byte_size    # cbLines
      uint32_le      :c13_lines_byte_size    # cbC13Lines
      uint16_le      :source_file_count      # ifileMac
      uint16_le      :padding, expect: 0
      uint32_le      :unused_file_offsets    # mpifileichFile
      register_field :ec_info, ECInfo
      string         :module_name            # szModule
      string         :obj_file_name          # szObjFile

      def has_stream?
        stream_index != NIL_STREAM
      end
    end

    SegmentMapDescriptorFlags = Class.new(LibBin::Structure::Bitfield) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
        read:                1,
        write:               1,
        execute:             1,
        is_32bit_address:    1,
        reserved1:           4,
        is_selector:         1,
        is_absolute_address: 1,
        is_group:            1,
        reserved2:           5
      }
    end

    # Section Map descriptor (`OMFSegMapDesc`, 20 bytes).
    class SegmentMapDescriptor < LibBin::Structure
      register_field :flags, SegmentMapDescriptorFlags
      uint16_le      :overlay_number
      uint16_le      :group
      uint16_le      :frame
      uint16_le      :section_name_index
      uint16_le      :class_name_index
      uint32_le      :offset
      uint32_le      :byte_length
    end

    # Section Map substream (`OMFSegMap`).
    class SegmentMap < LibBin::Structure
      uint16_le      :segment_count          # cSeg
      uint16_le      :logical_segment_count  # cSegLog
      register_field :descriptors, SegmentMapDescriptor, length: "segment_count"
    end

    # Source file table substream (`FileInfo` / `ModFileInfo`).
    class FileInfo < LibBin::Structure
      uint16_le :num_modules               # cMod
      uint16_le :num_source_files          # cFile (may truncate >= 64K)
      uint16_le :mod_indices, length: "num_modules"
      uint16_le :mod_file_counts, length: "num_modules"
      uint32_le :file_name_offsets, length: "mod_file_counts.sum"
      string    :names_buffer,
                "__parent.header.source_info_size - 4 - 4 * num_modules - 4 * mod_file_counts.sum"

      def file_name_at(offset)
        return nil if offset.nil? || offset >= names_buffer.bytesize

        names_buffer.unpack1("@#{offset}Z*")
      end

      def module_file_map
        @module_file_map ||= begin
          cache = {}
          pos = 0
          result = {}
          mod_file_counts.each_with_index do |cnt, mod_idx|
            slice = file_name_offsets[pos, cnt] || []
            result[mod_idx] = slice.map { |off| cache[off] ||= file_name_at(off) }
            pos += cnt
          end
          result
        end
      end
    end

    # Optional debug data stream indices (`DbgHdr`, 22 bytes). `0xFFFF` means absent.
    class DebugHeader < LibBin::Structure
      uint16_le :fpo_stream
      uint16_le :exception_stream
      uint16_le :fixup_stream
      uint16_le :omap_to_src_stream
      uint16_le :omap_from_src_stream
      uint16_le :section_header_stream
      uint16_le :token_rid_map_stream
      uint16_le :xdata_stream
      uint16_le :pdata_stream
      uint16_le :new_fpo_stream
      uint16_le :section_header_orig_stream

      def stream_map
        {
          fpo:                 fpo_stream,
          exception:           exception_stream,
          fixup:               fixup_stream,
          omap_to_src:         omap_to_src_stream,
          omap_from_src:       omap_from_src_stream,
          section_header:      section_header_stream,
          token_rid_map:       token_rid_map_stream,
          xdata:               xdata_stream,
          pdata:               pdata_stream,
          new_fpo:             new_fpo_stream,
          section_header_orig: section_header_orig_stream
        }.reject { |_, v| v == NIL_STREAM }
      end
    end

    register_field :header, Header
    string         :raw_mod_info, "header\\mod_info_size", condition: "header\\mod_info_size > 0"
    uint32_le      :sc_version, condition: "header\\section_contrib_size > 0"
    register_field :section_contributions, SectionContribution,
                   length: "(header\\section_contrib_size - 4) / 28",
                   condition: "header\\section_contrib_size > 4 && sc_version == #{SC_VERSION_1}"
    register_field :section_contributions_v2, SectionContribution2,
                   length: "(header\\section_contrib_size - 4) / 32",
                   condition: "header\\section_contrib_size > 4 && sc_version == #{SC_VERSION_2}"
    register_field :segment_map, SegmentMap, condition: "header\\section_map_size > 4"
    register_field :file_info, FileInfo, condition: "header\\source_info_size > 0"
    string         :type_server_map_data, "header\\type_server_map_size", condition: "header\\type_server_map_size > 0"
    string         :raw_ec_info, "header\\ec_substream_size", condition: "header\\ec_substream_size > 0"
    register_field :debug_header, DebugHeader, condition: "header\\debug_header_size > 0"

    attr_accessor :modules, :ec_info

    def self.load(input, input_big = LibBin::default_big?, *args)
      res = super
      res.modules = []
      if res.header.mod_info_size > 0 && res.raw_mod_info
        mod_io = StringIO.new(res.raw_mod_info, "rb")
        until mod_io.eof?
          rem = mod_io.pos % 4
          mod_io.seek(4 - rem, IO::SEEK_CUR) unless rem.zero?
          break if mod_io.eof?

          res.modules << ModuleInfo.load(mod_io)
        end
      end

      if res.header.ec_substream_size > 0 && res.raw_ec_info && res.raw_ec_info.bytesize >= 12
        ec_io = StringIO.new(res.raw_ec_info, "rb")
        res.ec_info = PDB::NameStream.load(ec_io)
      end
      res
    end
  end
end
