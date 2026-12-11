# frozen_string_literal: true

require "libbin"
require_relative "../primitives"
require_relative "numeric"

module PDB
  module CodeView
    # Shared property bitfield (`CV_prop_t` in MS PDB / `ClassOptions` in LLVM).
    class TypeProperties < Bitfield
      type :uint16
      map(
        packed:                1,
        has_ctor:              1,
        has_overloaded_ops:    1,
        is_nested:             1,
        contains_nested:       1,
        has_overloaded_assign: 1,
        has_cast_op:           1,
        is_forward_ref:        1,
        is_scoped:             1,
        has_unique_name:       1,
        is_sealed:             1,
        hfa:                   2,
        is_intrinsic:          1,
        mocom:                 2
      )
    end

    # Qualifier flags on `LF_MODIFIER` (`CV_modifier_t` / `ModifierOptions`).
    class ModifierOptions < Bitfield
      type :uint16
      map(
        const:     1,
        volatile:  1,
        unaligned: 1,
        unused:   13
      )
    end

    # Calling conventions (`CV_call_e` / `CallingConvention`).
    class CallingConvention < Enum
      type :uint8
      map(
        near_c:      0x00,
        far_c:       0x01,
        near_pascal: 0x02,
        far_pascal:  0x03,
        near_fast:   0x04,
        far_fast:    0x05,
        skipped:     0x06,
        near_std:    0x07,
        far_std:     0x08,
        near_sys:    0x09,
        far_sys:     0x0a,
        thiscall:    0x0b,
        mipscall:    0x0c,
        generic:     0x0d,
        alphacall:   0x0e,
        ppccall:     0x0f,
        shcall:      0x10,
        armcall:     0x11,
        am33call:    0x12,
        tricall:     0x13,
        sh5call:     0x14,
        m32rcall:    0x15,
        clrcall:     0x16,
        inline:      0x17,
        near_vector: 0x18
      )
    end

    # Function flags (`CV_funcattr_t` / `FunctionOptions`).
    class FunctionOptions < Bitfield
      type :uint8
      map(
        cxx_return_udt: 1,
        constructor:    1,
        ctor_vbase:     1,
        unused:         5
      )
    end

    # Member visibility (`CV_access_e` / `MemberAccess`).
    class MemberAccess < Enum
      type :uint8
      map(
        none:      0,
        private:   1,
        protected: 2,
        public:    3
      )
    end

    # Method dispatch kind (`CV_methodprop_e` / `MethodKind`).
    class MethodKind < Enum
      type :uint8
      map(
        vanilla:      0x00,
        virtual:      0x01,
        static:       0x02,
        friend:       0x03,
        intro_virt:   0x04,
        pure_virt:    0x05,
        pure_intro:   0x06
      )
    end

    # Packed attributes on class/struct members and methods (`CV_fldattr_t` / `MemberAttributes`).
    class FieldAttributes < Bitfield
      type :uint16
      map(
        access:       [2, MemberAccess],
        method_kind:  [3, MethodKind],
        pseudo:       1,
        no_inherit:   1,
        no_construct: 1,
        compgenx:     1,
        sealed:       1,
        unused:       6
      )
    end

    module FieldAttributesAccessors
      def access_level
        attributes.access
      end

      def method_kind_name
        attributes.method_kind
      end

      def introducing_virtual?
        kind_sym = method_kind_name
        kind_sym == :intro_virt || kind_sym == :pure_intro
      end
    end

    module TypePropertyPredicates
      def forward_ref?
        property.is_forward_ref?
      end

      def has_unique_name?
        property.has_unique_name?
      end

      def nested?
        property.is_nested?
      end
    end

    module FunctionOptionPredicates
      def cxx_return_udt?
        options.cxx_return_udt?
      end

      def constructor?
        options.constructor?
      end

      def ctor_vbase?
        options.ctor_vbase?
      end
    end

    # `LF_VTSHAPE` (0x000A) virtual function table shape descriptor.
    class VTShape < Structure
      class SlotKind < Enum
        type :uint8
        map(
          near:   0x00,
          far:    0x01,
          thin:   0x02,
          outer:  0x03,
          meta:   0x04,
          near32: 0x05,
          far32:  0x06,
          unused: 0x07
        )
      end

      uint16 :count
      uint8  :descriptor_bytes, length: "count / 2 + count % 2"

      def slots
        @slots ||= begin
          nibbles = descriptor_bytes.flat_map { |b| [b & 0x0f, (b & 0xf0) >> 4] }
          nibbles.first(count).map { |v| SlotKind.decode(v) }
        end
      end
    end

    # `LF_MODIFIER` (0x1001).
    class Modifier < Structure
      uint32 :modified_type
      field  :modifiers, ModifierOptions

      def const?
        modifiers.const?
      end

      def volatile?
        modifiers.volatile?
      end

      def unaligned?
        modifiers.unaligned?
      end
    end

    # `LF_POINTER` (0x1002).
    class Pointer < Structure
      class PointerKind < Enum
        type :uint8
        map(
          near16:          0x00,
          far16:           0x01,
          huge16:          0x02,
          base_seg:        0x03,
          base_val:        0x04,
          base_seg_val:    0x05,
          base_addr:       0x06,
          base_seg_addr:   0x07,
          base_type:       0x08,
          base_self:       0x09,
          near32:          0x0a,
          far32:           0x0b,
          near64:          0x0c,
          unused:          0x0d
        )
      end

      class PointerMode < Enum
        type :uint8
        map(
          pointer:                 0x00,
          lvalue_reference:        0x01,
          pointer_to_data_member:  0x02,
          pointer_to_member_func:  0x03,
          rvalue_reference:        0x04
        )
      end

      class PointerAttributes < Bitfield
        type :uint32
        map(
          pointer_kind: [5, PointerKind],
          pointer_mode: [3, PointerMode],
          is_flat:      1,
          is_volatile:  1,
          is_const:     1,
          is_unaligned: 1,
          is_restrict:  1,
          size:         6,
          is_mocom:     1,
          is_lref:      1,
          is_rref:      1,
          unused:      10
        )
      end

      class MemberPointerRepresentation < Enum
        type :uint16
        map(
          unknown:              0x00,
          data_single_inh:      0x01,
          data_multiple_inh:    0x02,
          data_virtual_inh:     0x03,
          data_general:         0x04,
          func_single_inh:      0x05,
          func_multiple_inh:    0x06,
          func_virtual_inh:     0x07,
          func_general:         0x08
        )
      end

      class MemberPointerInfo < Structure
        uint32 :containing_class
        field  :representation, MemberPointerRepresentation
        skip   2 # padding
      end

      uint32 :pointee_type
      field  :attributes, PointerAttributes
      field  :member_info, MemberPointerInfo, condition: "pointer_to_member?"

      def pointer_kind
        attributes.pointer_kind
      end

      def pointer_mode
        attributes.pointer_mode
      end

      def pointer_to_member?
        m = attributes.pointer_mode
        m == :pointer_to_data_member || m == :pointer_to_member_func
      end

      def size
        attributes.size
      end

      def const?     = attributes.is_const?
      def volatile?  = attributes.is_volatile?
      def unaligned? = attributes.is_unaligned?
      def restrict?  = attributes.is_restrict?
      def flat?      = attributes.is_flat?
      def lref?      = attributes.is_lref?
      def rref?      = attributes.is_rref?
    end

    # `LF_PROCEDURE` (0x1008).
    class Procedure < Structure
      include FunctionOptionPredicates

      uint32 :return_type
      field  :calling_convention, CallingConvention
      field  :options, FunctionOptions
      uint16 :parameter_count
      uint32 :arg_list_type
    end

    # `LF_MFUNCTION` (0x1009).
    class MemberFunction < Structure
      include FunctionOptionPredicates

      uint32 :return_type
      uint32 :class_type
      uint32 :this_type
      field  :calling_convention, CallingConvention
      field  :options, FunctionOptions
      uint16 :parameter_count
      uint32 :arg_list_type
      int32  :this_pointer_adjustment
    end

    # `LF_ARGLIST` (0x1201) and `LF_SUBSTR_LIST` (0x1604).
    class ArgList < Structure
      uint32 :count
      uint32 :arg_types, length: :count
    end

    # `LF_BITFIELD` (0x1205).
    class BitField < Structure
      uint32 :underlying_type
      uint8  :length
      uint8  :position
    end

    # `LF_METHODLIST` (0x1206).
    class MethodList < Structure
      class Entry < Structure
        include FieldAttributesAccessors

        field  :attributes, FieldAttributes
        uint16 :padding, expect: 0
        uint32 :method_type
        uint32 :vtable_offset, condition: "introducing_virtual?"
      end

      field :entries, Entry, count: :eof
    end

    # `LF_ARRAY` (0x1503).
    class ArrayType < Structure
      uint32  :element_type
      uint32  :index_type
      field   :byte_size, NumericLeaf
      zstring :name
    end

    # `LF_CLASS` (0x1504), `LF_STRUCTURE` (0x1505), `LF_INTERFACE` (0x1519).
    class ClassRecord < Structure
      include TypePropertyPredicates

      uint16  :member_count
      field   :property, TypeProperties
      uint32  :field_list
      uint32  :derivation_list
      uint32  :vtable_shape
      field   :byte_size, NumericLeaf
      zstring :name
      zstring :unique_name, condition: "has_unique_name?"
    end

    # `LF_UNION` (0x1506).
    class UnionRecord < Structure
      include TypePropertyPredicates

      uint16  :member_count
      field   :property, TypeProperties
      uint32  :field_list
      field   :byte_size, NumericLeaf
      zstring :name
      zstring :unique_name, condition: "has_unique_name?"
    end

    # `LF_ENUM` (0x1507).
    class EnumRecord < Structure
      include TypePropertyPredicates

      uint16  :enumerator_count
      field   :property, TypeProperties
      uint32  :underlying_type
      uint32  :field_list
      zstring :name
      zstring :unique_name, condition: "has_unique_name?"
    end

    # `LF_LABEL` (0x000E).
    class Label < Structure
      uint16 :mode
    end

    # `LF_PRECOMP` (0x1509).
    class Precomp < Structure
      uint32  :start_index
      uint32  :count
      uint32  :signature
      zstring :name
    end

    # `LF_ENDPRECOMP` (0x0014).
    class EndPrecomp < Structure
      uint32 :signature
    end

    # `LF_TYPESERVER2` (0x1515).
    class TypeServer2 < Structure
      field   :guid, GUID
      uint32  :age
      zstring :name
    end

    # `LF_VFTABLE` (0x151D).
    class VFTable < Structure
      uint32 :complete_class
      uint32 :overridden_vftable
      uint32 :vfptr_offset
      uint32 :names_byte_size
      string :raw_names, :names_byte_size

      def method_names
        raw_names.split("\x00".b)
      end
    end

    # IPI ID records (`0x1601`..`0x1607`).
    class FuncId < Structure
      uint32  :parent_scope
      uint32  :function_type
      zstring :name
    end

    class MemberFuncId < Structure
      uint32  :parent_type
      uint32  :function_type
      zstring :name
    end

    class BuildInfo < Structure
      uint16 :count
      uint32 :arg_ids, length: :count
    end

    class StringId < Structure
      uint32  :substrings_id
      zstring :text
    end

    class UdtSrcLine < Structure
      uint32 :udt_type
      uint32 :source_file_id
      uint32 :line_number
    end

    class UdtModSrcLine < Structure
      uint32 :udt_type
      uint32 :source_file_id
      uint32 :line_number
      uint16 :module_index
    end

    # `LF_FIELDLIST` (0x1203) containing inline sub-records separated by optional
    # `LF_PAD0..LF_PAD15` (`0xF0..0xFF`) alignment bytes.
    class FieldList < Structure
      LF_BCLASS     = 0x1400
      LF_VBCLASS    = 0x1401
      LF_IVBCLASS   = 0x1402
      LF_INDEX      = 0x1404
      LF_VFUNCTAB   = 0x1409
      LF_VFUNCOFF   = 0x140c
      LF_ENUMERATE  = 0x1502
      LF_MEMBER     = 0x150d
      LF_STMEMBER   = 0x150e
      LF_METHOD     = 0x150f
      LF_NESTTYPE   = 0x1510
      LF_ONEMETHOD  = 0x1511
      LF_NESTTYPEEX = 0x1512
      LF_BINTERFACE = 0x151a
      LF_PAD0       = 0xf0

      class BaseClass < Structure
        include FieldAttributesAccessors

        uint16 :leaf
        field  :attributes, FieldAttributes
        uint32 :base_type
        field  :offset, NumericLeaf
      end

      class VirtualBaseClass < Structure
        include FieldAttributesAccessors

        uint16 :leaf
        field  :attributes, FieldAttributes
        uint32 :base_type
        uint32 :vbptr_type
        field  :vbptr_offset, NumericLeaf
        field  :vtable_index, NumericLeaf

        def indirect?
          leaf == LF_IVBCLASS
        end
      end

      class IndexContinuation < Structure
        uint16 :leaf, expect: LF_INDEX
        uint16 :padding, expect: 0
        uint32 :continuation_type
      end

      class VFuncTab < Structure
        uint16 :leaf, expect: LF_VFUNCTAB
        uint16 :padding, expect: 0
        uint32 :pointer_type
      end

      class VFuncOff < Structure
        uint16 :leaf, expect: LF_VFUNCOFF
        uint16 :padding, expect: 0
        uint32 :pointer_type
        int32  :offset
      end

      class Enumerator < Structure
        include FieldAttributesAccessors

        uint16  :leaf, expect: LF_ENUMERATE
        field   :attributes, FieldAttributes
        field   :value, NumericLeaf
        zstring :name
      end

      class DataMember < Structure
        include FieldAttributesAccessors

        uint16  :leaf, expect: LF_MEMBER
        field   :attributes, FieldAttributes
        uint32  :member_type
        field   :offset, NumericLeaf
        zstring :name
      end

      class StaticDataMember < Structure
        include FieldAttributesAccessors

        uint16  :leaf, expect: LF_STMEMBER
        field   :attributes, FieldAttributes
        uint32  :member_type
        zstring :name
      end

      class OverloadedMethod < Structure
        uint16  :leaf, expect: LF_METHOD
        uint16  :count
        uint32  :method_list
        zstring :name
      end

      class NestedType < Structure
        uint16  :leaf, expect: LF_NESTTYPE
        uint16  :padding, expect: 0
        uint32  :nested_type
        zstring :name
      end

      class NestedTypeEx < Structure
        include FieldAttributesAccessors

        uint16  :leaf, expect: LF_NESTTYPEEX
        field   :attributes, FieldAttributes
        uint32  :nested_type
        zstring :name
      end

      class OneMethod < Structure
        include FieldAttributesAccessors

        uint16  :leaf, expect: LF_ONEMETHOD
        field   :attributes, FieldAttributes
        uint32  :method_type
        uint32  :vtable_offset, condition: "introducing_virtual?"
        zstring :name
      end

      SUBRECORD_MAP = {
        LF_BCLASS     => BaseClass,
        LF_BINTERFACE => BaseClass,
        LF_VBCLASS    => VirtualBaseClass,
        LF_IVBCLASS   => VirtualBaseClass,
        LF_INDEX      => IndexContinuation,
        LF_VFUNCTAB   => VFuncTab,
        LF_VFUNCOFF   => VFuncOff,
        LF_ENUMERATE  => Enumerator,
        LF_MEMBER     => DataMember,
        LF_STMEMBER   => StaticDataMember,
        LF_METHOD     => OverloadedMethod,
        LF_NESTTYPE   => NestedType,
        LF_NESTTYPEEX => NestedTypeEx,
        LF_ONEMETHOD  => OneMethod
      }.freeze

      attr_accessor :entries

      def self.load(input, endian: nil, length: nil, offset: nil, limit: nil, parent: nil, index: nil)
        LibBin.resolve_endian(endian)
        raise ArgumentError, "length is not supported for FieldList" unless length.nil?

        io = PDB.to_io(input)
        io.seek(offset) if offset
        start_pos = io.pos
        end_pos = limit ? [start_pos + limit, io.size].min : io.size

        res = new
        res.entries = []
        while io.pos < end_pos
          b = nil
          while io.pos < end_pos
            byte = io.getbyte
            break unless byte

            if byte < LF_PAD0
              b = byte
              break
            end
          end
          break unless b

          io.ungetbyte(b)
          break if io.pos + 2 > end_pos

          pos = io.pos
          if io.is_a?(StringIO)
            s = io.string
            leaf = s.getbyte(pos) | (s.getbyte(pos + 1) << 8)
          else
            leaf = io.read(2).unpack1("S<")
            io.pos = pos
          end
          klass = SUBRECORD_MAP[leaf]
          unless klass
            raise PDB::Error, "Unsupported LF_FIELDLIST member leaf 0x#{leaf.to_s(16)} at offset #{pos}"
          end

          res.entries << klass.load(io, limit: end_pos - io.pos)
        end
        res
      end
    end

    # Raw unknown TPI/IPI record wrapper.
    class UnknownTypeRecord
      attr_reader :kind, :raw_data

      def initialize(kind, raw_data)
        @kind = kind
        @raw_data = raw_data
      end
    end

    # Leaf kinds stored in TPI (Stream 2) and IPI (Stream 4).
    class TypeLeafKind < Enum
      type :uint16
      map(
        vtshape:          0x000a,
        label:            0x000e,
        endprecomp:       0x0014,
        modifier:         0x1001,
        pointer:          0x1002,
        procedure:        0x1008,
        mfunction:        0x1009,
        arglist:          0x1201,
        fieldlist:        0x1203,
        bitfield:         0x1205,
        methodlist:       0x1206,
        array:            0x1503,
        class:            0x1504,
        structure:        0x1505,
        union:            0x1506,
        enum:             0x1507,
        precomp:          0x1509,
        typeserver2:      0x1515,
        interface:        0x1519,
        vftable:          0x151d,
        func_id:          0x1601,
        mfunc_id:         0x1602,
        buildinfo:        0x1603,
        substr_list:      0x1604,
        string_id:        0x1605,
        udt_src_line:     0x1606,
        udt_mod_src_line: 0x1607
      )
    end

    PAYLOAD_CLASSES = {
      vtshape:          VTShape,
      label:            Label,
      endprecomp:       EndPrecomp,
      modifier:         Modifier,
      pointer:          Pointer,
      procedure:        Procedure,
      mfunction:        MemberFunction,
      arglist:          ArgList,
      fieldlist:        FieldList,
      bitfield:         BitField,
      methodlist:       MethodList,
      array:            ArrayType,
      class:            ClassRecord,
      structure:        ClassRecord,
      union:            UnionRecord,
      enum:             EnumRecord,
      precomp:          Precomp,
      typeserver2:      TypeServer2,
      interface:        ClassRecord,
      vftable:          VFTable,
      func_id:          FuncId,
      mfunc_id:         MemberFuncId,
      buildinfo:        BuildInfo,
      substr_list:      ArgList,
      string_id:        StringId,
      udt_src_line:     UdtSrcLine,
      udt_mod_src_line: UdtModSrcLine
    }.freeze

    # Individual CodeView type record inside TPI / IPI streams (`CV_typ_t` target).
    class TypeRecord < Structure
      uint16 :length
      field  :kind, TypeLeafKind
      string :raw_data, "length - 2"

      attr_accessor :byte_offset, :type_index

      def self.from_buffer(buf, payload_offset:, payload_length:, kind:, byte_offset:, type_index:)
        rec = allocate
        rec.instance_variable_set(:@length, payload_length + 2)
        rec.instance_variable_set(:@kind, kind)
        rec.instance_variable_set(:@source_buf, buf)
        rec.instance_variable_set(:@payload_offset, payload_offset)
        rec.instance_variable_set(:@payload_length, payload_length)
        rec.instance_variable_set(:@byte_offset, byte_offset)
        rec.instance_variable_set(:@type_index, type_index)
        rec
      end

      remove_method :raw_data
      def raw_data
        return @raw_data if defined?(@raw_data) && !@raw_data.nil?
        return nil unless defined?(@source_buf) && @source_buf

        @raw_data = @source_buf.byteslice(@payload_offset, @payload_length) || "".b
      end

      def total_byte_size
        2 + length
      end

      def payload
        @payload ||= begin
          klass = PAYLOAD_CLASSES[kind]
          if klass
            if defined?(@source_buf) && @source_buf
              klass.load(@source_buf, offset: @payload_offset, limit: @payload_length)
            else
              klass.load(raw_data)
            end
          else
            UnknownTypeRecord.new(kind, raw_data)
          end
        end
      end
    end
  end
end
