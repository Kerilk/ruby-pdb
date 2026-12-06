# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "../primitives"
require_relative "numeric"
require_relative "type_records"

module PDB
  module CodeView
    # CodeView symbol record kind tags (`SYM_ENUM_e` / `SymbolKind`).
    SymbolKind = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
        s_end:            0x0006,
        s_frameproc:      0x1012,
        s_objname:        0x1101,
        s_thunk32:        0x1102,
        s_block32:        0x1103,
        s_label32:        0x1105,
        s_register:       0x1106,
        s_constant:       0x1107,
        s_udt:            0x1108,
        s_bprel32:        0x110b,
        s_ldata32:        0x110c,
        s_gdata32:        0x110d,
        s_pub32:          0x110e,
        s_lproc32:        0x110f,
        s_gproc32:        0x1110,
        s_regrel32:       0x1111,
        s_compile2:       0x1116,
        s_unamespace:     0x1124,
        s_procref:        0x1125,
        s_dataref:        0x1126,
        s_lprocref:       0x1127,
        s_trampoline:     0x112c,
        s_section:        0x1136,
        s_coffgroup:      0x1137,
        s_callsiteinfo:   0x1139,
        s_compile3:       0x113c,
        s_envblock:       0x113d,
        s_local:          0x113e,
        s_lproc32_id:     0x1146,
        s_gproc32_id:     0x1147,
        s_buildinfo:      0x114c,
        s_inlinesite:     0x114d,
        s_inlinesite_end: 0x114e,
        s_filestatic:     0x1153
      }
    end

    module SymbolPayloads
      # `S_END` (0x0006) / `S_INLINESITE_END` (0x114E).
      class ScopeEnd < LibBin::Structure
      end

      # `S_FRAMEPROC` (0x1012) (`FRAMEPROCSYM`).
      class FrameProc < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt32_LE
          c.map = {
            has_alloca:            1,
            has_setjmp:            1,
            has_longjmp:           1,
            has_inline_asm:        1,
            has_eh:                1,
            has_inline_spec:       1,
            has_seh:               1,
            naked:                 1,
            security_checks:       1,
            async_eh:              1,
            gs_no_stack_ordering:  1,
            was_inlined:           1,
            gs_check:              1,
            safe_buffers:          1,
            encoded_local_base:    2,
            encoded_param_base:    2,
            pogo_on:               1,
            valid_counts:          1,
            opt_speed:             1,
            guard_cf:              1,
            guard_cfw:             1,
            padded:                9
          }
        end

        uint32_le      :frame_size
        uint32_le      :pad_size
        uint32_le      :pad_offset
        uint32_le      :saved_regs_size
        uint32_le      :eh_offset
        uint16_le      :eh_section
        register_field :flags, Flags
      end

      # `S_OBJNAME` (0x1101) (`OBJNAMESYM`).
      class ObjName < LibBin::Structure
        uint32_le :signature
        string    :name
      end

      # `S_THUNK32` (0x1102) (`THUNKSYM32`).
      class Thunk32 < LibBin::Structure
        Ordinal = Class.new(PDB::Enum) do |c|
          c.type = LibBin::Structure::UInt8
          c.map = {
            notype:   0,
            adjustor: 1,
            vcall:    2,
            pcode:    3,
            load:     4,
            tramp_incremental: 5,
            tramp_branchisland: 6
          }
        end

        uint32_le      :parent_offset
        uint32_le      :end_offset
        uint32_le      :next_offset
        uint32_le      :offset
        uint16_le      :segment
        uint16_le      :length
        register_field :ordinal, Ordinal
        string         :name
        attr_accessor  :variant

        def self.load(input, input_big = LibBin::default_big?, *args)
          res = super
          res.variant = input.read || "".b
          res
        end
      end

      # `S_BLOCK32` (0x1103) (`BLOCKSYM32`).
      class Block32 < LibBin::Structure
        uint32_le :parent_offset
        uint32_le :end_offset
        uint32_le :length
        uint32_le :offset
        uint16_le :segment
        string    :name
      end

      # `S_LABEL32` (0x1105) (`LABELSYM32`).
      class Label32 < LibBin::Structure
        uint32_le :offset
        uint16_le :segment
        uint8     :flags
        string    :name
      end

      # `S_REGISTER` (0x1106) (`REGSYM`).
      class Register < LibBin::Structure
        uint32_le :type_index
        uint16_le :register
        string    :name
      end

      # `S_CONSTANT` (0x1107) (`CONSTSYM`).
      class Constant < LibBin::Structure
        uint32_le      :type_index
        register_field :value, NumericLeaf
        string         :name
      end

      # `S_UDT` (0x1108) (`UDTSYM`).
      class UDT < LibBin::Structure
        uint32_le :type_index
        string    :name
      end

      # `S_BPREL32` (0x110B) (`BPRELSYM32`).
      class BPRel32 < LibBin::Structure
        int32_le  :offset
        uint32_le :type_index
        string    :name
      end

      # `S_LDATA32` (0x110C) / `S_GDATA32` (0x110D) (`DATASYM32`).
      class Data32 < LibBin::Structure
        uint32_le :type_index
        uint32_le :offset
        uint16_le :segment
        string    :name
      end

      # `S_PUB32` (0x110E) (`PUBSYM32`).
      class Public32 < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt32_LE
          c.map = {
            code:     1,
            function: 1,
            managed:  1,
            msil:     1,
            unused:  28
          }
        end

        register_field :flags, Flags
        uint32_le      :offset
        uint16_le      :segment
        string         :name

        def code?     = flags.code == 1
        def function? = flags.function == 1
      end

      # `S_LPROC32` (0x110F), `S_GPROC32` (0x1110), `S_LPROC32_ID` (0x1146), `S_GPROC32_ID` (0x1147) (`PROCSYM32`).
      class Proc32 < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt8
          c.map = {
            no_frame_ptr:    1,
            int_return:      1,
            far_return:      1,
            never_return:    1,
            not_reached:     1,
            custom_call:     1,
            no_inline:       1,
            opt_debug_info:  1
          }
        end

        uint32_le      :parent_offset
        uint32_le      :end_offset
        uint32_le      :next_offset
        uint32_le      :code_size
        uint32_le      :debug_start
        uint32_le      :debug_end
        uint32_le      :type_index
        uint32_le      :offset
        uint16_le      :segment
        register_field :flags, Flags
        string         :name
      end

      # `S_REGREL32` (0x1111) (`REGREL32`).
      class RegRel32 < LibBin::Structure
        int32_le  :offset
        uint32_le :type_index
        uint16_le :register
        string    :name
      end

      # `S_COMPILE2` (0x1116) (`COMPILESYM`).
      class Compile2 < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt32_LE
          c.map = {
            source_language:    8,
            edit_and_continue:  1,
            no_debug_info:      1,
            ltcg:               1,
            no_data_align:      1,
            managed_present:    1,
            security_checks:    1,
            hot_patch:          1,
            cvtcil:             1,
            msil_module:        1,
            sdl:                1,
            pgo:                1,
            exp:                1,
            unused:            12
          }
        end

        register_field :flags, Flags
        register_field :machine, PDB::CPUType
        uint16_le      :frontend_major
        uint16_le      :frontend_minor
        uint16_le      :frontend_build
        uint16_le      :backend_major
        uint16_le      :backend_minor
        uint16_le      :backend_build
        string         :version_string

        attr_accessor :env_pairs

        def self.load(input, input_big = LibBin::default_big?, *args)
          res = super
          pairs = {}
          rest = input.read
          if rest && !rest.empty?
            strs = rest.split("\x00".b)
            strs.each_slice(2) do |k, v|
              break if k.nil? || k.empty?

              pairs[k] = v || "".b
            end
          end
          res.env_pairs = pairs
          res
        end
      end

      # `S_COMPILE3` (0x113C) (`COMPILESYM3`).
      class Compile3 < LibBin::Structure
        Flags = Class.new(LibBin::Structure::Bitfield) do |c|
          c.type = LibBin::Structure::UInt32_LE
          c.map = {
            source_language:    8,
            edit_and_continue:  1,
            no_debug_info:      1,
            ltcg:               1,
            no_data_align:      1,
            managed_present:    1,
            security_checks:    1,
            hot_patch:          1,
            cvtcil:             1,
            msil_module:        1,
            sdl:                1,
            pgo:                1,
            exp:                1,
            unused:            12
          }
        end

        register_field :flags, Flags
        register_field :machine, PDB::CPUType
        uint16_le      :frontend_major
        uint16_le      :frontend_minor
        uint16_le      :frontend_build
        uint16_le      :frontend_qfe
        uint16_le      :backend_major
        uint16_le      :backend_minor
        uint16_le      :backend_build
        uint16_le      :backend_qfe
        string         :version_string
      end

      # `S_ENVBLOCK` (0x113D) (`ENVBLOCKSYM`).
      class EnvBlock < LibBin::Structure
        uint8 :flags
        attr_accessor :env_pairs

        def self.load(input, input_big = LibBin::default_big?, *args)
          res = super
          pairs = {}
          rest = input.read
          if rest && !rest.empty?
            strs = rest.split("\x00".b)
            strs.each_slice(2) do |k, v|
              break if k.nil? || k.empty?

              pairs[k] = v || "".b
            end
          end
          res.env_pairs = pairs
          res
        end
      end

      # `S_UNAMESPACE` (0x1124) (`UNAMESPACESYM`).
      class UsingNamespace < LibBin::Structure
        string :name
      end

      # `S_PROCREF` (0x1125), `S_DATAREF` (0x1126), `S_LPROCREF` (0x1127) (`REFSYM2`).
      # Note: `module_index` is 1-based (`imod`). `symbol_offset` is a byte offset into that module's stream.
      class RefSym2 < LibBin::Structure
        uint32_le :name_checksum
        uint32_le :symbol_offset
        uint16_le :module_index
        string    :name

        def zero_based_module_index
          module_index.zero? ? nil : module_index - 1
        end
      end

      # `S_TRAMPOLINE` (0x112C) (`TRAMPOLINESYM`).
      class Trampoline < LibBin::Structure
        uint16_le :trampoline_type
        uint16_le :thunk_size
        uint32_le :thunk_offset
        uint32_le :target_offset
        uint16_le :thunk_section
        uint16_le :target_section
      end

      # `S_SECTION` (0x1136) (`SECTIONSYM`).
      class Section < LibBin::Structure
        uint16_le      :section_number
        uint8          :alignment
        uint8          :reserved
        uint32_le      :rva
        uint32_le      :length
        register_field :characteristics, PDB::ImageCharacteristics
        string         :name
      end

      # `S_COFFGROUP` (0x1137) (`COFFGROUPSYM`).
      class CoffGroup < LibBin::Structure
        uint32_le      :size
        register_field :characteristics, PDB::ImageCharacteristics
        uint32_le      :offset
        uint16_le      :segment
        string         :name
      end

      # `S_CALLSITEINFO` (0x1139) (`CALLSITEINFO`).
      class CallSiteInfo < LibBin::Structure
        uint32_le :offset
        uint16_le :segment
        uint16_le :padding
        uint32_le :type_index
      end

      # `S_LOCAL` (0x113E) (`LOCALSYM`).
      class Local < LibBin::Structure
        uint32_le :type_index
        uint16_le :flags
        string    :name
      end

      # `S_BUILDINFO` (0x114C) (`BUILDINFOSYM`).
      class BuildInfoSym < LibBin::Structure
        uint32_le :build_id
      end

      # `S_INLINESITE` (0x114D) (`INLINESITESYM`).
      class InlineSite < LibBin::Structure
        uint32_le :parent_offset
        uint32_le :end_offset
        uint32_le :inlinee_id
        attr_accessor :binary_annotations

        def self.load(input, input_big = LibBin::default_big?, *args)
          res = super
          res.binary_annotations = input.read || "".b
          res
        end
      end

      # `S_FILESTATIC` (0x1153) (`FILESTATICSYM`).
      class FileStatic < LibBin::Structure
        uint32_le :type_index
        uint32_le :mod_filename_offset
        uint16_le :flags
        string    :name
      end

      class UnknownSymbol
        attr_reader :kind, :raw_data

        def initialize(kind, raw_data)
          @kind = kind
          @raw_data = raw_data
        end
      end
    end

    SYMBOL_PAYLOAD_CLASSES = {
      s_end:            SymbolPayloads::ScopeEnd,
      s_frameproc:      SymbolPayloads::FrameProc,
      s_objname:        SymbolPayloads::ObjName,
      s_thunk32:        SymbolPayloads::Thunk32,
      s_block32:        SymbolPayloads::Block32,
      s_label32:        SymbolPayloads::Label32,
      s_register:       SymbolPayloads::Register,
      s_constant:       SymbolPayloads::Constant,
      s_udt:            SymbolPayloads::UDT,
      s_bprel32:        SymbolPayloads::BPRel32,
      s_ldata32:        SymbolPayloads::Data32,
      s_gdata32:        SymbolPayloads::Data32,
      s_pub32:          SymbolPayloads::Public32,
      s_lproc32:        SymbolPayloads::Proc32,
      s_gproc32:        SymbolPayloads::Proc32,
      s_lproc32_id:     SymbolPayloads::Proc32,
      s_gproc32_id:     SymbolPayloads::Proc32,
      s_regrel32:       SymbolPayloads::RegRel32,
      s_compile2:       SymbolPayloads::Compile2,
      s_unamespace:     SymbolPayloads::UsingNamespace,
      s_procref:        SymbolPayloads::RefSym2,
      s_dataref:        SymbolPayloads::RefSym2,
      s_lprocref:       SymbolPayloads::RefSym2,
      s_trampoline:     SymbolPayloads::Trampoline,
      s_section:        SymbolPayloads::Section,
      s_coffgroup:      SymbolPayloads::CoffGroup,
      s_callsiteinfo:   SymbolPayloads::CallSiteInfo,
      s_compile3:       SymbolPayloads::Compile3,
      s_envblock:       SymbolPayloads::EnvBlock,
      s_local:          SymbolPayloads::Local,
      s_buildinfo:      SymbolPayloads::BuildInfoSym,
      s_inlinesite:     SymbolPayloads::InlineSite,
      s_inlinesite_end: SymbolPayloads::ScopeEnd,
      s_filestatic:     SymbolPayloads::FileStatic
    }.freeze

    # Individual CodeView symbol record in global `snSymRecs` or per-module symbol stream.
    class SymbolRecord < LibBin::Structure
      uint16_le      :length
      register_field :kind, SymbolKind
      string         :raw_data, "length - 2"

      attr_accessor :stream_offset

      def payload
        @payload ||= begin
          klass = SYMBOL_PAYLOAD_CLASSES[kind]
          klass ? klass.load(StringIO.new(raw_data, "rb")) : SymbolPayloads::UnknownSymbol.new(kind, raw_data)
        end
      end
    end

    # Parses sequential CodeView symbol records from `io` (optionally bounded by `limit` bytes).
    module SymbolParser
      CV_SIGNATURE_C13 = 4

      def self.parse_stream(io, limit: nil, skip_signature: false)
        start_pos = io.pos
        end_pos = limit ? [start_pos + limit, io.size].min : io.size

        if skip_signature && io.pos + 4 <= end_pos
          _sig = io.read(4).unpack1("V")
        end

        records = []
        while io.pos + 4 <= end_pos
          rec_offset = io.pos - start_pos
          hdr = io.read(4)
          rec_len, raw_kind = hdr.unpack("vv")
          break if rec_len < 2 || io.pos + (rec_len - 2) > end_pos

          rec = SymbolRecord.new
          rec.length = rec_len
          rec.kind = SymbolKind.decode(raw_kind)
          rec.raw_data = io.read(rec_len - 2)
          rec.stream_offset = rec_offset
          records << rec
        end
        records
      end
    end
  end
end
