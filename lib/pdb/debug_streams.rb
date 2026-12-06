# frozen_string_literal: true

require "libbin"
require_relative "primitives"

module PDB
  # Single `(rva, rva_to)` entry in an OMAP translation stream (`OMAP` in MS PDB).
  class OmapEntry < Structure
    UNMAPPED_SENTINEL = 0xFFFFFFFF

    uint32 :rva
    uint32 :rva_to

    def unmapped?
      rva_to.zero? || rva_to == UNMAPPED_SENTINEL
    end
  end

  # Ordered RVA remapping table (`:omap_to_src` or `:omap_from_src`).
  class OmapStream < Structure
    field :entries, OmapEntry, count: :eof

    def empty?
      entries.nil? || entries.empty?
    end

    # Translates `addr` using binary search over sorted `entries`, returning `nil` if unmapped.
    def translate(addr)
      return nil if empty? || addr.nil?

      pos = entries.bsearch_index { |e| e.rva > addr }
      idx = pos ? pos - 1 : entries.length - 1
      return nil if idx < 0

      entry = entries[idx]
      return nil if entry.unmapped?

      entry.rva_to + (addr - entry.rva)
    end
  end

  # Legacy x86 Frame Pointer Omission record (`FPO_DATA`, 16 bytes).
  class FpoData < Structure
    FrameType = Class.new(Enum) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
        fpo:    0,
        trap:   1,
        tss:    2,
        nonfpo: 3
      }
    end

    Flags = Class.new(Bitfield) do |c|
      c.type = LibBin::Structure::UInt16
      c.map = {
        prolog_size: 8,
        regs_saved:  3,
        has_seh:     1,
        use_bp:      1,
        reserved:    1,
        frame_type:  [2, FrameType]
      }
    end

    uint32 :offset_start
    uint32 :proc_size
    uint32 :locals_dwords
    uint16 :params_words
    field  :flags, Flags
  end

  # DBI `:fpo` optional debug stream (`FPO_DATA[]`).
  class FpoStream < Structure
    field :entries, FpoData, count: :eof
  end

  # Extended frame/unwind record (`FRAMEDATA`, 32 bytes) used in `:new_fpo` and C13 `DEBUG_S_FRAMEDATA`.
  class FrameData < Structure
    Flags = Class.new(Bitfield) do |c|
      c.type = LibBin::Structure::UInt32
      c.map = {
        has_seh:           1,
        has_eh:            1,
        is_function_start: 1,
        reserved:         29
      }
    end

    uint32 :rva_start
    uint32 :code_size
    uint32 :locals_size
    uint32 :params_size
    uint32 :max_stack
    uint32 :frame_func
    uint16 :prolog_size
    uint16 :saved_regs_size
    field  :flags, Flags
  end

  # DBI `:new_fpo` optional debug stream (`FRAMEDATA[]`).
  class NewFpoStream < Structure
    field :entries, FrameData, count: :eof
  end

  # Relocation/fixup record (`XFIXUP_DATA`, 12 bytes) in the `:fixup` optional debug stream.
  class FixupData < Structure
    uint16 :type
    uint16 :extra
    uint32 :rva
    uint32 :rva_target
  end

  # DBI `:fixup` optional debug stream (`XFIXUP_DATA[]`).
  class FixupStream < Structure
    field :entries, FixupData, count: :eof
  end

  # PE COFF `.pdata` runtime function table entry (`IMAGE_RUNTIME_FUNCTION_ENTRY`, 12 bytes).
  class RuntimeFunctionEntry < Structure
    uint32 :begin_address
    uint32 :end_address
    uint32 :unwind_info_address
  end

  # DBI `:exception` optional debug stream (`IMAGE_RUNTIME_FUNCTION_ENTRY[]`).
  class ExceptionStream < Structure
    field :entries, RuntimeFunctionEntry, count: :eof
  end

  # 32-byte header prefix for `:pdata` and `:xdata` optional debug streams (`DbgRvaVaBlob`).
  class DbgRvaVaBlobHeader < Structure
    uint32 :version
    uint32 :header_size
    uint32 :data_size
    uint32 :rva_data_base
    uint64 :va_image_base
    uint32 :reserved1
    uint32 :reserved2
  end

  # DBI `:xdata` optional debug stream (`DbgRvaVaBlobHeader` followed by unwind data blob).
  class XdataStream < Structure
    field  :header, DbgRvaVaBlobHeader
    skip   "header\\header_size - 32", condition: "header\\header_size > 32"
    string :data, "header\\data_size"
  end

  # DBI `:pdata` optional debug stream (`DbgRvaVaBlobHeader` followed by `RuntimeFunctionEntry[]`).
  class PdataStream < Structure
    field :header, DbgRvaVaBlobHeader
    skip  "header\\header_size - 32", condition: "header\\header_size > 32"
    field :entries, RuntimeFunctionEntry, count: "header\\data_size / 12"
  end

  # DBI `:token_rid_map` optional debug stream mapping .NET metadata tokens to RIDs.
  class TokenRidMapStream < Structure
    uint32 :rids, count: :eof
  end

  # DBI `:section_header` / `:section_header_orig` stream (`IMAGE_SECTION_HEADER[]`).
  class SectionHeadersStream < Structure
    field :entries, ImageSectionHeader, count: :eof
  end
end
