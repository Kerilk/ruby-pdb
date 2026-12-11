# frozen_string_literal: true

require "libbin"
require_relative "../primitives"
require_relative "numeric"
require_relative "type_records"

module PDB
  module CodeView
    # CodeView symbol record kind tags (`SYM_ENUM_e` / `SymbolKind`).
    class SymbolKind < Enum
      type :uint16
      map(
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
        s_lthread32:      0x1112,
        s_gthread32:      0x1113,
        s_compile2:       0x1116,
        s_unamespace:     0x1124,
        s_procref:        0x1125,
        s_dataref:        0x1126,
        s_lprocref:       0x1127,
        s_trampoline:     0x112c,
        s_section:        0x1136,
        s_coffgroup:      0x1137,
        s_export:         0x1138,
        s_callsiteinfo:   0x1139,
        s_framecookie:    0x113a,
        s_compile3:       0x113c,
        s_envblock:       0x113d,
        s_local:          0x113e,
        s_defrange:       0x113f,
        s_defrange_subfield: 0x1140,
        s_defrange_register: 0x1141,
        s_defrange_framepointer_rel: 0x1142,
        s_defrange_subfield_register: 0x1143,
        s_defrange_framepointer_rel_full_scope: 0x1144,
        s_defrange_register_rel: 0x1145,
        s_lproc32_id:     0x1146,
        s_gproc32_id:     0x1147,
        s_buildinfo:      0x114c,
        s_inlinesite:     0x114d,
        s_inlinesite_end: 0x114e,
        s_filestatic:     0x1153,
        s_callees:        0x115a,
        s_callers:        0x115b,
        s_inlinesite2:    0x115d,
        s_heapallocsite:  0x115e,
        s_inlinees:       0x1168
      )
    end

    module SymbolPayloads
      # `S_END` (0x0006) / `S_INLINESITE_END` (0x114E).
      class ScopeEnd < Structure
      end

      # `S_FRAMEPROC` (0x1012) (`FRAMEPROCSYM`).
      class FrameProc < Structure
        class Flags < Bitfield
          type :uint32
          map(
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
          )
        end

        uint32 :frame_size
        uint32 :pad_size
        uint32 :pad_offset
        uint32 :saved_regs_size
        uint32 :eh_offset
        uint16 :eh_section
        field  :flags, Flags
      end

      # `S_OBJNAME` (0x1101) (`OBJNAMESYM`).
      class ObjName < Structure
        uint32  :signature
        zstring :name
      end

      # `S_THUNK32` (0x1102) (`THUNKSYM32`).
      class Thunk32 < Structure
        class Ordinal < Enum
          type :uint8
          map(
            notype:   0,
            adjustor: 1,
            vcall:    2,
            pcode:    3,
            load:     4,
            tramp_incremental: 5,
            tramp_branchisland: 6
          )
        end

        uint32  :parent_offset
        uint32  :end_offset
        uint32  :next_offset
        uint32  :offset
        uint16  :segment
        uint16  :length
        field   :ordinal, Ordinal
        zstring :name
        string  :variant, :eof
      end

      # `S_BLOCK32` (0x1103) (`BLOCKSYM32`).
      class Block32 < Structure
        uint32  :parent_offset
        uint32  :end_offset
        uint32  :length
        uint32  :offset
        uint16  :segment
        zstring :name
      end

      # `S_LABEL32` (0x1105) (`LABELSYM32`).
      class Label32 < Structure
        uint32  :offset
        uint16  :segment
        uint8   :flags
        zstring :name
      end

      # `S_REGISTER` (0x1106) (`REGSYM`).
      class Register < Structure
        uint32  :type_index
        uint16  :register
        zstring :name
      end

      # `S_CONSTANT` (0x1107) (`CONSTSYM`).
      class Constant < Structure
        uint32  :type_index
        field   :value, NumericLeaf
        zstring :name
      end

      # `S_UDT` (0x1108) (`UDTSYM`).
      class UDT < Structure
        uint32  :type_index
        zstring :name
      end

      # `S_BPREL32` (0x110B) (`BPRELSYM32`).
      class BPRel32 < Structure
        int32   :offset
        uint32  :type_index
        zstring :name
      end

      # `S_LDATA32` (0x110C) / `S_GDATA32` (0x110D) (`DATASYM32`).
      class Data32 < Structure
        uint32  :type_index
        uint32  :offset
        uint16  :segment
        zstring :name
      end

      # `S_PUB32` (0x110E) (`PUBSYM32`).
      class Public32 < Structure
        class Flags < Bitfield
          type :uint32
          map(
            code:     1,
            function: 1,
            managed:  1,
            msil:     1,
            unused:  28
          )
        end

        field   :flags, Flags
        uint32  :offset
        uint16  :segment
        zstring :name

        def code?     = flags.code?
        def function? = flags.function?
      end

      # `S_LPROC32` (0x110F), `S_GPROC32` (0x1110), `S_LPROC32_ID` (0x1146), `S_GPROC32_ID` (0x1147) (`PROCSYM32`).
      class Proc32 < Structure
        class Flags < Bitfield
          type :uint8
          map(
            no_frame_ptr:    1,
            int_return:      1,
            far_return:      1,
            never_return:    1,
            not_reached:     1,
            custom_call:     1,
            no_inline:       1,
            opt_debug_info:  1
          )
        end

        uint32  :parent_offset
        uint32  :end_offset
        uint32  :next_offset
        uint32  :code_size
        uint32  :debug_start
        uint32  :debug_end
        uint32  :type_index
        uint32  :offset
        uint16  :segment
        field   :flags, Flags
        zstring :name
      end

      # `S_REGREL32` (0x1111) (`REGREL32`).
      class RegRel32 < Structure
        int32   :offset
        uint32  :type_index
        uint16  :register
        zstring :name
      end

      # Shared helper for parsing trailing NUL-separated key/value pairs in `S_COMPILE2` / `S_ENVBLOCK`.
      module EnvPairsParser
        def env_pairs
          @env_pairs ||= begin
            pairs = {}
            if raw_env_block && !raw_env_block.empty?
              strs = raw_env_block.split("\x00".b)
              strs.each_slice(2) do |k, v|
                break if k.nil? || k.empty?

                pairs[k] = v || "".b
              end
            end
            pairs
          end
        end
      end

      # `S_COMPILE2` (0x1116) (`COMPILESYM`).
      class Compile2 < Structure
        include EnvPairsParser

        class Flags < Bitfield
          type :uint32
          map(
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
          )
        end

        field   :flags, Flags
        field   :machine, PDB::CPUType
        uint16  :frontend_major
        uint16  :frontend_minor
        uint16  :frontend_build
        uint16  :backend_major
        uint16  :backend_minor
        uint16  :backend_build
        zstring :version_string
        string  :raw_env_block, :eof
      end

      # `S_COMPILE3` (0x113C) (`COMPILESYM3`).
      class Compile3 < Structure
        class Flags < Bitfield
          type :uint32
          map(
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
          )
        end

        field   :flags, Flags
        field   :machine, PDB::CPUType
        uint16  :frontend_major
        uint16  :frontend_minor
        uint16  :frontend_build
        uint16  :frontend_qfe
        uint16  :backend_major
        uint16  :backend_minor
        uint16  :backend_build
        uint16  :backend_qfe
        zstring :version_string
      end

      # `S_ENVBLOCK` (0x113D) (`ENVBLOCKSYM`).
      class EnvBlock < Structure
        include EnvPairsParser

        uint8  :flags
        string :raw_env_block, :eof
      end

      # `S_UNAMESPACE` (0x1124) (`UNAMESPACESYM`).
      class UsingNamespace < Structure
        zstring :name
      end

      # `S_PROCREF` (0x1125), `S_DATAREF` (0x1126), `S_LPROCREF` (0x1127) (`REFSYM2`).
      # Note: `module_index` is 1-based (`imod`). `symbol_offset` is a byte offset into that module's stream.
      class RefSym2 < Structure
        uint32  :name_checksum
        uint32  :symbol_offset
        uint16  :module_index
        zstring :name

        def zero_based_module_index
          module_index.zero? ? nil : module_index - 1
        end
      end

      # `S_TRAMPOLINE` (0x112C) (`TRAMPOLINESYM`).
      class Trampoline < Structure
        uint16 :trampoline_type
        uint16 :thunk_size
        uint32 :thunk_offset
        uint32 :target_offset
        uint16 :thunk_section
        uint16 :target_section
      end

      # `S_SECTION` (0x1136) (`SECTIONSYM`).
      class Section < Structure
        uint16  :section_number
        uint8   :alignment
        skip    1 # reserved
        uint32  :rva
        uint32  :length
        field   :characteristics, PDB::ImageCharacteristics
        zstring :name
      end

      # `S_COFFGROUP` (0x1137) (`COFFGROUPSYM`).
      class CoffGroup < Structure
        uint32  :size
        field   :characteristics, PDB::ImageCharacteristics
        uint32  :offset
        uint16  :segment
        zstring :name
      end

      # `S_CALLSITEINFO` (0x1139) (`CALLSITEINFO`).
      class CallSiteInfo < Structure
        uint32 :offset
        uint16 :segment
        skip   2 # padding
        uint32 :type_index
      end

      # `S_EXPORT` (0x1138) (`EXPORTSYM`).
      class Export < Structure
        class Flags < Bitfield
          type :uint16
          map(
            constant:  1,
            data:      1,
            private:   1,
            no_name:   1,
            ordinal:   1,
            forwarder: 1,
            reserved: 10
          )
        end

        uint16  :ordinal
        field   :flags, Flags
        zstring :name
      end

      # `S_FRAMECOOKIE` (0x113A) (`FRAMECOOKIESYM`).
      class FrameCookie < Structure
        class CookieType < Enum
          type :uint8
          map(
            copy:    0,
            xor_sp:  1,
            xor_bp:  2,
            xor_r13: 3
          )
        end

        int32  :offset
        uint16 :register
        field  :cookie_type, CookieType
        uint8  :flags
      end

      # Shared address range descriptor (`CV_LVAR_ADDR_RANGE`, 8 bytes).
      class LocalVarAddrRange < Structure
        uint32 :offset_start
        uint16 :section_start
        uint16 :length
      end

      # Gap within a variable's live range (`CV_LVAR_ADDR_GAP`, 4 bytes).
      class LocalVarAddrGap < Structure
        uint16 :gap_start_offset
        uint16 :range
      end

      # Range attributes (`CV_RANGEATTR`, 2 bytes).
      class RangeAttr < Bitfield
        type :uint16
        map(
          maybe:   1,
          padding: 15
        )
      end

      # `S_DEFRANGE` (0x113F) (`DEFRANGESYM`).
      class DefRange < Structure
        uint32 :program
        field  :range, LocalVarAddrRange
        field  :gaps, LocalVarAddrGap, count: :eof
      end

      # `S_DEFRANGE_SUBFIELD` (0x1140) (`DEFRANGESYMSUBFIELD`).
      class DefRangeSubfield < Structure
        uint32 :program
        uint32 :offset_in_parent
        field  :range, LocalVarAddrRange
        field  :gaps, LocalVarAddrGap, count: :eof
      end

      # `S_DEFRANGE_REGISTER` (0x1141) (`DEFRANGESYMREGISTER`).
      class DefRangeRegister < Structure
        uint16 :register
        field  :attr, RangeAttr
        field  :range, LocalVarAddrRange
        field  :gaps, LocalVarAddrGap, count: :eof
      end

      # `S_DEFRANGE_FRAMEPOINTER_REL` (0x1142) (`DEFRANGESYMFRAMEPOINTERREL`).
      class DefRangeFramePointerRel < Structure
        int32 :offset
        field :range, LocalVarAddrRange
        field :gaps, LocalVarAddrGap, count: :eof
      end

      # `S_DEFRANGE_SUBFIELD_REGISTER` (0x1143) (`DEFRANGESYMSUBFIELDREGISTER`).
      class DefRangeSubfieldRegister < Structure
        class ParentOffset < Bitfield
          type :uint32
          map(
            offset:  12,
            padding: 20
          )
        end

        uint16 :register
        field  :attr, RangeAttr
        field  :parent_offset, ParentOffset
        field  :range, LocalVarAddrRange
        field  :gaps, LocalVarAddrGap, count: :eof

        def offset_in_parent
          parent_offset.offset
        end
      end

      # `S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE` (0x1144) (`DEFRANGESYMFRAMEPOINTERREL_FULL_SCOPE`).
      class DefRangeFramePointerRelFullScope < Structure
        int32 :offset
      end

      # `S_DEFRANGE_REGISTER_REL` (0x1145) (`DEFRANGESYMREGISTERREL`).
      class DefRangeRegisterRel < Structure
        class Flags < Bitfield
          type :uint16
          map(
            spilled_udt_member: 1,
            padding:            3,
            offset_parent:     12
          )
        end

        uint16 :base_register
        field  :flags, Flags
        int32  :base_pointer_offset
        field  :range, LocalVarAddrRange
        field  :gaps, LocalVarAddrGap, count: :eof

        def offset_in_parent
          flags.offset_parent
        end

        def spilled_udt_member?
          flags.spilled_udt_member?
        end
      end

      # Decoded CodeView binary annotation instruction inside `S_INLINESITE` / `S_INLINESITE2`.
      BinaryAnnotation = Struct.new(:opcode, :u1, :u2, :s1, keyword_init: true)

      # Decoder for CodeView compressed bytecode annotations on inline sites.
      module InlineSiteAnnotations
        OPCODE_MAP = {
          0  => :eof,
          1  => :code_offset,
          2  => :change_code_offset_base,
          3  => :change_code_offset,
          4  => :change_code_length,
          5  => :change_file,
          6  => :change_line_offset,
          7  => :change_line_end_delta,
          8  => :change_range_kind,
          9  => :change_column_start,
          10 => :change_column_end_delta,
          11 => :change_code_offset_and_line_offset,
          12 => :change_code_length_and_code_offset,
          13 => :change_column_end
        }.freeze

        # Decodes `binary_annotations` into a sequence of {BinaryAnnotation} instructions.
        def annotations
          @annotations ||= begin
            data = binary_annotations || "".b
            list = []
            pos = 0
            while pos < data.bytesize
              op_num, pos = InlineSiteAnnotations.decode_uint(data, pos)
              break if op_num.nil? || op_num.zero?

              opcode = OPCODE_MAP[op_num] || op_num
              case opcode
              when :change_line_offset, :change_column_end_delta
                u1, pos = InlineSiteAnnotations.decode_uint(data, pos)
                break if u1.nil?

                list << BinaryAnnotation.new(opcode: opcode, s1: InlineSiteAnnotations.decode_signed(u1))
              when :change_code_offset_and_line_offset
                raw, pos = InlineSiteAnnotations.decode_uint(data, pos)
                break if raw.nil?

                list << BinaryAnnotation.new(
                  opcode: opcode,
                  u1:     raw & 0x0F,
                  s1:     InlineSiteAnnotations.decode_signed(raw >> 4)
                )
              when :change_code_length_and_code_offset
                u1, pos = InlineSiteAnnotations.decode_uint(data, pos)
                u2, pos = InlineSiteAnnotations.decode_uint(data, pos)
                break if u1.nil? || u2.nil?

                list << BinaryAnnotation.new(opcode: opcode, u1: u1, u2: u2)
              else
                u1, pos = InlineSiteAnnotations.decode_uint(data, pos)
                break if u1.nil?

                list << BinaryAnnotation.new(opcode: opcode, u1: u1)
              end
            end
            list
          end
        end

        # Executes the annotation state machine to produce concrete line-mapping entries.
        def line_entries(parent_code_offset: 0, file_id: nil, start_line: 0)
          code_offset_base = 0
          code_offset = 0
          cur_file = file_id
          cur_line = start_line
          line_end_delta = 1
          range_kind = 1
          col_start = nil
          col_end = nil
          entries = []

          emit = lambda do |len|
            abs_off = parent_code_offset + code_offset_base + code_offset
            prev = entries.last
            prev[:length] = abs_off - prev[:offset] if prev && prev[:length].nil?
            entries << {
              offset:       abs_off,
              length:       len,
              file_id:      cur_file,
              line:         cur_line,
              end_line:     cur_line + line_end_delta,
              statement:    range_kind == 1,
              start_column: col_start,
              end_column:   col_end
            }
          end

          annotations.each do |ann|
            case ann.opcode
            when :code_offset
              code_offset = ann.u1
              emit.call(nil)
            when :change_code_offset_base
              code_offset_base = ann.u1
            when :change_code_offset
              code_offset += ann.u1
              emit.call(nil)
            when :change_code_length
              entries.last[:length] = ann.u1 if entries.last
            when :change_file
              cur_file = ann.u1
            when :change_line_offset
              cur_line += ann.s1
            when :change_line_end_delta
              line_end_delta = ann.u1
            when :change_range_kind
              range_kind = ann.u1
            when :change_column_start
              col_start = ann.u1
            when :change_column_end_delta
              col_end = (col_end || col_start || 0) + ann.s1
            when :change_column_end
              col_end = ann.u1
            when :change_code_offset_and_line_offset
              code_offset += ann.u1
              cur_line += ann.s1
              emit.call(nil)
            when :change_code_length_and_code_offset
              code_offset += ann.u2
              emit.call(ann.u1)
            end
          end

          entries
        end

        def self.decode_uint(data, pos)
          return [nil, pos] if pos >= data.bytesize

          b0 = data.getbyte(pos)
          if (b0 & 0x80).zero?
            [b0, pos + 1]
          elsif (b0 & 0xC0) == 0x80
            return [nil, pos] if pos + 2 > data.bytesize

            [((b0 & 0x3F) << 8) | data.getbyte(pos + 1), pos + 2]
          elsif (b0 & 0xE0) == 0xC0
            return [nil, pos] if pos + 4 > data.bytesize

            val = ((b0 & 0x1F) << 24) |
                  (data.getbyte(pos + 1) << 16) |
                  (data.getbyte(pos + 2) << 8) |
                  data.getbyte(pos + 3)
            [val, pos + 4]
          else
            [nil, pos]
          end
        end

        def self.decode_signed(u)
          (u & 1) == 1 ? -(u >> 1) : (u >> 1)
        end
      end

      # `S_CALLEES` (0x115A) / `S_CALLERS` (0x115B) (`FUNCTIONLIST`).
      class FunctionList < Structure
        uint32 :count
        uint32 :funcs, length: :count
        uint32 :invocations, count: :eof
      end

      # `S_HEAPALLOCSITE` (0x115E) (`HEAPALLOCSITE`).
      class HeapAllocSite < Structure
        uint32 :call_site_offset
        uint16 :call_site_section
        uint16 :call_instruction_size
        uint32 :type_index
      end

      # `S_INLINEES` (0x1168) (`INLINEESYM`).
      class Inlinees < Structure
        uint32 :count
        uint32 :funcs, length: :count
      end

      # `S_LOCAL` (0x113E) (`LOCALSYM`).
      class Local < Structure
        uint32  :type_index
        uint16  :flags
        zstring :name
      end

      # `S_BUILDINFO` (0x114C) (`BUILDINFOSYM`).
      class BuildInfoSym < Structure
        uint32 :build_id
      end

      # `S_INLINESITE` (0x114D) (`INLINESITESYM`).
      class InlineSite < Structure
        include InlineSiteAnnotations

        uint32 :parent_offset
        uint32 :end_offset
        uint32 :inlinee_id
        string :binary_annotations, :eof
      end

      # `S_INLINESITE2` (0x115D) (`INLINESITESYM2`).
      class InlineSite2 < Structure
        include InlineSiteAnnotations

        uint32 :parent_offset
        uint32 :end_offset
        uint32 :inlinee_id
        uint32 :invocations
        string :binary_annotations, :eof
      end

      # `S_FILESTATIC` (0x1153) (`FILESTATICSYM`).
      class FileStatic < Structure
        uint32  :type_index
        uint32  :mod_filename_offset
        uint16  :flags
        zstring :name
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
      s_lthread32:      SymbolPayloads::Data32,
      s_gthread32:      SymbolPayloads::Data32,
      s_compile2:       SymbolPayloads::Compile2,
      s_unamespace:     SymbolPayloads::UsingNamespace,
      s_procref:        SymbolPayloads::RefSym2,
      s_dataref:        SymbolPayloads::RefSym2,
      s_lprocref:       SymbolPayloads::RefSym2,
      s_trampoline:     SymbolPayloads::Trampoline,
      s_section:        SymbolPayloads::Section,
      s_coffgroup:      SymbolPayloads::CoffGroup,
      s_export:         SymbolPayloads::Export,
      s_callsiteinfo:   SymbolPayloads::CallSiteInfo,
      s_framecookie:    SymbolPayloads::FrameCookie,
      s_compile3:       SymbolPayloads::Compile3,
      s_envblock:       SymbolPayloads::EnvBlock,
      s_local:          SymbolPayloads::Local,
      s_defrange:       SymbolPayloads::DefRange,
      s_defrange_subfield: SymbolPayloads::DefRangeSubfield,
      s_defrange_register: SymbolPayloads::DefRangeRegister,
      s_defrange_framepointer_rel: SymbolPayloads::DefRangeFramePointerRel,
      s_defrange_subfield_register: SymbolPayloads::DefRangeSubfieldRegister,
      s_defrange_framepointer_rel_full_scope: SymbolPayloads::DefRangeFramePointerRelFullScope,
      s_defrange_register_rel: SymbolPayloads::DefRangeRegisterRel,
      s_buildinfo:      SymbolPayloads::BuildInfoSym,
      s_inlinesite:     SymbolPayloads::InlineSite,
      s_inlinesite_end: SymbolPayloads::ScopeEnd,
      s_filestatic:     SymbolPayloads::FileStatic,
      s_callees:        SymbolPayloads::FunctionList,
      s_callers:        SymbolPayloads::FunctionList,
      s_inlinesite2:    SymbolPayloads::InlineSite2,
      s_heapallocsite:  SymbolPayloads::HeapAllocSite,
      s_inlinees:       SymbolPayloads::Inlinees
    }.freeze

    # Individual CodeView symbol record in global `snSymRecs` or per-module symbol stream.
    class SymbolRecord < Structure
      uint16 :length
      field  :kind, SymbolKind
      string :raw_data, "length - 2"

      attr_accessor :stream_offset

      def self.from_buffer(buf, payload_offset:, payload_length:, kind:, stream_offset:)
        rec = allocate
        rec.instance_variable_set(:@length, payload_length + 2)
        rec.instance_variable_set(:@kind, kind)
        rec.instance_variable_set(:@source_buf, buf)
        rec.instance_variable_set(:@payload_offset, payload_offset)
        rec.instance_variable_set(:@payload_length, payload_length)
        rec.instance_variable_set(:@stream_offset, stream_offset)
        rec
      end

      remove_method :raw_data
      def raw_data
        return @raw_data if defined?(@raw_data) && !@raw_data.nil?
        return nil unless defined?(@source_buf) && @source_buf

        @raw_data = @source_buf.byteslice(@payload_offset, @payload_length) || "".b
      end

      def payload
        @payload ||= begin
          klass = SYMBOL_PAYLOAD_CLASSES[kind]
          if klass
            if defined?(@source_buf) && @source_buf
              klass.load(@source_buf, offset: @payload_offset, limit: @payload_length)
            else
              klass.load(raw_data)
            end
          else
            SymbolPayloads::UnknownSymbol.new(kind, raw_data)
          end
        end
      end
    end

    # Parses sequential CodeView symbol records from `io` (optionally bounded by `limit` bytes).
    module SymbolParser
      CV_SIGNATURE_C13 = 4

      def self.parse_stream(input, offset: nil, limit: nil, skip_signature: false)
        buf, start_pos, end_pos = PDB.buffer_slice_bounds(input, offset: offset, limit: limit)
        pos = start_pos
        pos += 4 if skip_signature && pos + 4 <= end_pos

        records = []
        while pos + 4 <= end_pos
          rec_len = buf.getbyte(pos) | (buf.getbyte(pos + 1) << 8)
          raw_kind = buf.getbyte(pos + 2) | (buf.getbyte(pos + 3) << 8)
          break if rec_len < 2 || pos + 2 + rec_len > end_pos

          records << SymbolRecord.from_buffer(
            buf,
            payload_offset: pos + 4,
            payload_length: rec_len - 2,
            kind: SymbolKind.decode(raw_kind),
            stream_offset: pos - start_pos
          )
          pos += 2 + rec_len
        end
        records
      end
    end
  end
end
