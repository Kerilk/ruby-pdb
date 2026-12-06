# frozen_string_literal: true

require "libbin"
require_relative "primitives"

module PDB
  # Debug Information Stream (Stream 3, `DbiStream`).
  class DbiStream < Structure
    NIL_STREAM = 0xFFFF
    SC_VERSION_1 = 0xEFFE0000 + 19970605
    SC_VERSION_2 = 0xEFFE0000 + 20140516

    class Header < Structure
      Flags = Class.new(LibBin::Structure::Bitfield) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          incremental_link: 1, # fIncLink
          stripped:         1, # fStripped
          has_ctypes:       1, # fCTypes
          unused:          13
        }
      end

      int32  :version_signature      # verSignature (-1)
      uint32 :version_header, expect: 19990903 # verHdr (DBIStreamVersion::V70)
      uint32 :age
      uint16 :global_symbols_stream  # snGSSyms
      uint16 :build_number           # usVerAll (packed major/minor/newVerFmt)
      uint16 :public_symbols_stream  # snPSSyms
      uint16 :pdb_dll_build          # usVerPdbDllBuild
      uint16 :sym_records_stream     # snSymRecs
      uint16 :pdb_dll_rbld           # usVerPdbDllRBld
      uint32 :mod_info_size          # cbGpModi
      uint32 :section_contrib_size   # cbSC
      uint32 :section_map_size       # cbSecMap
      uint32 :source_info_size       # cbFileInfo
      uint32 :type_server_map_size   # cbTSMap
      uint32 :mfc_type_server_index  # iMFC
      uint32 :debug_header_size      # cbDbgHdr
      uint32 :ec_substream_size      # cbECInfo
      field  :flags, Flags
      field  :machine, PDB::MachineType
      uint32 :reserved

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
    class SectionContribution < Structure
      uint16 :section                # isect (1-based)
      uint16 :padding1
      int32  :offset                 # off
      uint32 :size                   # cb
      field  :characteristics, PDB::ImageCharacteristics
      uint16 :module_index           # imod (0-based)
      uint16 :padding2
      uint32 :data_crc               # dwDataCrc
      uint32 :reloc_crc              # dwRelocCrc
    end

    # Extended Section Contribution (`SC2`, 32 bytes, VC14+).
    class SectionContribution2 < Structure
      field  :base, SectionContribution
      uint32 :isect_coff
    end

    class ECInfo < Structure
      uint32 :src_file_name_index # niSrcFile
      uint32 :pdb_file_name_index # niPdbFile
    end

    # Per-module metadata entry (`MODI` / `ModInfoHeader`).
    class ModuleInfo < Structure
      Flags = Class.new(LibBin::Structure::Bitfield) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          written:             1, # fWritten
          ec_enabled:          1, # fECEnabled
          unused:              6,
          type_server_index:   8  # iTSM
        }
      end

      uint32  :mod_ptr                # pmod (unused on disk)
      field   :section_contrib, SectionContribution
      field   :flags, Flags
      uint16  :stream_index           # sn (0xFFFF = nil)
      uint32  :symbol_byte_size       # cbSyms
      uint32  :c11_lines_byte_size    # cbLines
      uint32  :c13_lines_byte_size    # cbC13Lines
      uint16  :source_file_count      # ifileMac
      uint16  :padding, expect: 0
      uint32  :unused_file_offsets    # mpifileichFile
      field   :ec_info, ECInfo
      zstring :module_name            # szModule
      zstring :obj_file_name          # szObjFile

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
    class SegmentMapDescriptor < Structure
      field  :flags, SegmentMapDescriptorFlags
      uint16 :overlay_number
      uint16 :group
      uint16 :frame
      uint16 :section_name_index
      uint16 :class_name_index
      uint32 :offset
      uint32 :byte_length
    end

    # Section Map substream (`OMFSegMap`).
    class SegmentMap < Structure
      uint16 :segment_count          # cSeg
      uint16 :logical_segment_count  # cSegLog
      field  :descriptors, SegmentMapDescriptor, length: :segment_count
    end

    # Source file table substream (`FileInfo` / `ModFileInfo`).
    class FileInfo < Structure
      uint16 :num_modules               # cMod
      uint16 :num_source_files          # cFile (may truncate >= 64K)
      uint16 :mod_indices, length: :num_modules
      uint16 :mod_file_counts, length: :num_modules
      uint32 :file_name_offsets, length: "mod_file_counts.sum"
      string :names_buffer, :eof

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
    class DebugHeader < Structure
      uint16 :fpo_stream
      uint16 :exception_stream
      uint16 :fixup_stream
      uint16 :omap_to_src_stream
      uint16 :omap_from_src_stream
      uint16 :section_header_stream
      uint16 :token_rid_map_stream
      uint16 :xdata_stream
      uint16 :pdata_stream
      uint16 :new_fpo_stream
      uint16 :section_header_orig_stream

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

    field  :header, Header
    field  :modules, ModuleInfo, count: :eof, sequence: true, align: 4, byte_size: "header\\mod_info_size"
    uint32 :sc_version, condition: "header\\section_contrib_size > 0"
    field  :section_contributions, SectionContribution,
           length: "(header\\section_contrib_size - 4) / 28",
           condition: "header\\section_contrib_size > 4 && sc_version == #{SC_VERSION_1}"
    field  :section_contributions_v2, SectionContribution2,
           length: "(header\\section_contrib_size - 4) / 32",
           condition: "header\\section_contrib_size > 4 && sc_version == #{SC_VERSION_2}"
    field  :segment_map, SegmentMap,
           byte_size: "header\\section_map_size",
           condition: "header\\section_map_size > 4"
    skip   "header\\section_map_size",
           condition: "header\\section_map_size > 0 && header\\section_map_size <= 4"
    field  :file_info, FileInfo,
           byte_size: "header\\source_info_size",
           condition: "header\\source_info_size > 0"
    string :type_server_map_data, "header\\type_server_map_size",
           condition: "header\\type_server_map_size > 0"
    field  :ec_info, PDB::NameStream,
           byte_size: "header\\ec_substream_size",
           condition: "header\\ec_substream_size >= 12"
    skip   "header\\ec_substream_size",
           condition: "header\\ec_substream_size > 0 && header\\ec_substream_size < 12"
    field  :debug_header, DebugHeader, condition: "header\\debug_header_size > 0"
  end
end
