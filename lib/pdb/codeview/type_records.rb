# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "numeric"

module PDB
  module CodeView
    # Shared property bitfield (`CV_prop_t` in MS PDB / `ClassOptions` in LLVM).
    TypeProperties = Class.new(LibBin::Structure::Bitfield) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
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
      }
    end

    # Qualifier flags on `LF_MODIFIER` (`CV_modifier_t` / `ModifierOptions`).
    ModifierOptions = Class.new(LibBin::Structure::Bitfield) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
        const:     1,
        volatile:  1,
        unaligned: 1,
        unused:   13
      }
    end

    # Calling conventions (`CV_call_e` / `CallingConvention`).
    CallingConvention = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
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
      }
    end

    # Function flags (`CV_funcattr_t` / `FunctionOptions`).
    FunctionOptions = Class.new(LibBin::Structure::Bitfield) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
        cxx_return_udt: 1,
        constructor:    1,
        ctor_vbase:     1,
        unused:         5
      }
    end

    # Member visibility (`CV_access_e` / `MemberAccess`).
    MemberAccess = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
        none:      0,
        private:   1,
        protected: 2,
        public:    3
      }
    end

    # Method dispatch kind (`CV_methodprop_e` / `MethodKind`).
    MethodKind = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt8
      c.map = {
        vanilla:      0x00,
        virtual:      0x01,
        static:       0x02,
        friend:       0x03,
        intro_virt:   0x04,
        pure_virt:    0x05,
        pure_intro:   0x06
      }
    end

    # Packed attributes on class/struct members and methods (`CV_fldattr_t` / `MemberAttributes`).
    FieldAttributes = Class.new(LibBin::Structure::Bitfield) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
        access:       2,
        method_kind:  3,
        pseudo:       1,
        no_inherit:   1,
        no_construct: 1,
        compgenx:     1,
        sealed:       1,
        unused:       6
      }
    end

    module FieldAttributesAccessors
      def access_level
        MemberAccess.decode(attributes.access)
      end

      def method_kind_name
        MethodKind.decode(attributes.method_kind)
      end

      def introducing_virtual?
        kind_sym = method_kind_name
        kind_sym == :intro_virt || kind_sym == :pure_intro
      end
    end

    module TypePropertyPredicates
      def forward_ref?
        property.is_forward_ref == 1
      end

      def has_unique_name?
        property.has_unique_name == 1
      end

      def nested?
        property.is_nested == 1
      end
    end

    module FunctionOptionPredicates
      def cxx_return_udt?
        options.cxx_return_udt == 1
      end

      def constructor?
        options.constructor == 1
      end

      def ctor_vbase?
        options.ctor_vbase == 1
      end
    end

    # `LF_VTSHAPE` (0x000A) virtual function table shape descriptor.
    class VTShape < LibBin::Structure
      SlotKind = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt8
        c.map = {
          near:   0x00,
          far:    0x01,
          thin:   0x02,
          outer:  0x03,
          meta:   0x04,
          near32: 0x05,
          far32:  0x06,
          unused: 0x07
        }
      end

      uint16_le :count
      uint8     :descriptor_bytes, length: "count / 2 + count % 2"

      def slots
        @slots ||= begin
          nibbles = descriptor_bytes.flat_map { |b| [b & 0x0f, (b & 0xf0) >> 4] }
          nibbles.first(count).map { |v| SlotKind.decode(v) }
        end
      end
    end

    # `LF_MODIFIER` (0x1001).
    class Modifier < LibBin::Structure
      uint32_le      :modified_type
      register_field :modifiers, ModifierOptions

      def const?
        modifiers.const == 1
      end

      def volatile?
        modifiers.volatile == 1
      end

      def unaligned?
        modifiers.unaligned == 1
      end
    end

    # `LF_POINTER` (0x1002).
    class Pointer < LibBin::Structure
      PointerKind = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt8
        c.map = {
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
        }
      end

      PointerMode = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt8
        c.map = {
          pointer:                 0x00,
          lvalue_reference:        0x01,
          pointer_to_data_member:  0x02,
          pointer_to_member_func:  0x03,
          rvalue_reference:        0x04
        }
      end

      PointerAttributes = Class.new(LibBin::Structure::Bitfield) do |c|
        c.type = LibBin::Structure::UInt32_LE
        c.map = {
          pointer_kind: 5,
          pointer_mode: 3,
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
        }
      end

      MemberPointerRepresentation = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          unknown:              0x00,
          data_single_inh:      0x01,
          data_multiple_inh:    0x02,
          data_virtual_inh:     0x03,
          data_general:         0x04,
          func_single_inh:      0x05,
          func_multiple_inh:    0x06,
          func_virtual_inh:     0x07,
          func_general:         0x08
        }
      end

      class MemberPointerInfo < LibBin::Structure
        uint32_le      :containing_class
        register_field :representation, MemberPointerRepresentation
        uint16_le      :padding
      end

      uint32_le      :pointee_type
      register_field :attributes, PointerAttributes
      register_field :member_info, MemberPointerInfo, condition: "pointer_to_member?"

      def pointer_kind
        PointerKind.decode(attributes.pointer_kind)
      end

      def pointer_mode
        PointerMode.decode(attributes.pointer_mode)
      end

      def pointer_to_member?
        m = attributes.pointer_mode
        m == 2 || m == 3
      end

      def size
        attributes.size
      end

      def const?     = attributes.is_const == 1
      def volatile?  = attributes.is_volatile == 1
      def unaligned? = attributes.is_unaligned == 1
      def restrict?  = attributes.is_restrict == 1
      def flat?      = attributes.is_flat == 1
      def lref?      = attributes.is_lref == 1
      def rref?      = attributes.is_rref == 1
    end

    # `LF_PROCEDURE` (0x1008).
    class Procedure < LibBin::Structure
      include FunctionOptionPredicates

      uint32_le      :return_type
      register_field :calling_convention, CallingConvention
      register_field :options, FunctionOptions
      uint16_le      :parameter_count
      uint32_le      :arg_list_type
    end

    # `LF_MFUNCTION` (0x1009).
    class MemberFunction < LibBin::Structure
      include FunctionOptionPredicates

      uint32_le      :return_type
      uint32_le      :class_type
      uint32_le      :this_type
      register_field :calling_convention, CallingConvention
      register_field :options, FunctionOptions
      uint16_le      :parameter_count
      uint32_le      :arg_list_type
      int32_le       :this_pointer_adjustment
    end

    # `LF_ARGLIST` (0x1201) and `LF_SUBSTR_LIST` (0x1604).
    class ArgList < LibBin::Structure
      uint32_le :count
      uint32_le :arg_types, length: "count"
    end

    # `LF_BITFIELD` (0x1205).
    class BitField < LibBin::Structure
      uint32_le :underlying_type
      uint8     :length
      uint8     :position
    end

    # `LF_METHODLIST` (0x1206).
    class MethodList < LibBin::Structure
      class Entry < LibBin::Structure
        include FieldAttributesAccessors

        register_field :attributes, FieldAttributes
        uint16_le      :padding, expect: 0
        uint32_le      :method_type
        uint32_le      :vtable_offset, condition: "introducing_virtual?"
      end

      attr_accessor :entries

      def self.load(input, input_big = LibBin::default_big?, *args)
        res = new
        res.entries = []
        until input.eof?
          res.entries << Entry.load(input)
        end
        res
      end
    end

    # `LF_ARRAY` (0x1503).
    class ArrayType < LibBin::Structure
      uint32_le      :element_type
      uint32_le      :index_type
      register_field :byte_size, NumericLeaf
      string         :name
    end

    # `LF_CLASS` (0x1504), `LF_STRUCTURE` (0x1505), `LF_INTERFACE` (0x1519).
    class ClassRecord < LibBin::Structure
      include TypePropertyPredicates

      uint16_le      :member_count
      register_field :property, TypeProperties
      uint32_le      :field_list
      uint32_le      :derivation_list
      uint32_le      :vtable_shape
      register_field :byte_size, NumericLeaf
      string         :name
      string         :unique_name, condition: "property.has_unique_name == 1"
    end

    # `LF_UNION` (0x1506).
    class UnionRecord < LibBin::Structure
      include TypePropertyPredicates

      uint16_le      :member_count
      register_field :property, TypeProperties
      uint32_le      :field_list
      register_field :byte_size, NumericLeaf
      string         :name
      string         :unique_name, condition: "property.has_unique_name == 1"
    end

    # `LF_ENUM` (0x1507).
    class EnumRecord < LibBin::Structure
      include TypePropertyPredicates

      uint16_le      :enumerator_count
      register_field :property, TypeProperties
      uint32_le      :underlying_type
      uint32_le      :field_list
      string         :name
      string         :unique_name, condition: "property.has_unique_name == 1"
    end

    # `LF_LABEL` (0x000E).
    class Label < LibBin::Structure
      uint16_le :mode
    end

    # `LF_PRECOMP` (0x1509).
    class Precomp < LibBin::Structure
      uint32_le :start_index
      uint32_le :count
      uint32_le :signature
      string    :name
    end

    # `LF_ENDPRECOMP` (0x0014).
    class EndPrecomp < LibBin::Structure
      uint32_le :signature
    end

    # `LF_TYPESERVER2` (0x1515).
    class TypeServer2 < LibBin::Structure
      register_field :guid, GUID
      uint32_le      :age
      string         :name
    end

    # `LF_VFTABLE` (0x151D).
    class VFTable < LibBin::Structure
      uint32_le :complete_class
      uint32_le :overridden_vftable
      uint32_le :vfptr_offset
      uint32_le :names_byte_size
      string    :raw_names, "names_byte_size"

      def method_names
        raw_names.split("\x00".b)
      end
    end

    # IPI ID records (`0x1601`..`0x1607`).
    class FuncId < LibBin::Structure
      uint32_le :parent_scope
      uint32_le :function_type
      string    :name
    end

    class MemberFuncId < LibBin::Structure
      uint32_le :parent_type
      uint32_le :function_type
      string    :name
    end

    class BuildInfo < LibBin::Structure
      uint16_le :count
      uint32_le :arg_ids, length: "count"
    end

    class StringId < LibBin::Structure
      uint32_le :substrings_id
      string    :text
    end

    class UdtSrcLine < LibBin::Structure
      uint32_le :udt_type
      uint32_le :source_file_id
      uint32_le :line_number
    end

    class UdtModSrcLine < LibBin::Structure
      uint32_le :udt_type
      uint32_le :source_file_id
      uint32_le :line_number
      uint16_le :module_index
    end

    # `LF_FIELDLIST` (0x1203) containing inline sub-records separated by optional
    # `LF_PAD0..LF_PAD15` (`0xF0..0xFF`) alignment bytes.
    class FieldList < LibBin::Structure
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

      class BaseClass < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf
        register_field :attributes, FieldAttributes
        uint32_le      :base_type
        register_field :offset, NumericLeaf
      end

      class VirtualBaseClass < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf
        register_field :attributes, FieldAttributes
        uint32_le      :base_type
        uint32_le      :vbptr_type
        register_field :vbptr_offset, NumericLeaf
        register_field :vtable_index, NumericLeaf

        def indirect?
          leaf == LF_IVBCLASS
        end
      end

      class IndexContinuation < LibBin::Structure
        uint16_le :leaf, expect: LF_INDEX
        uint16_le :padding, expect: 0
        uint32_le :continuation_type
      end

      class VFuncTab < LibBin::Structure
        uint16_le :leaf, expect: LF_VFUNCTAB
        uint16_le :padding, expect: 0
        uint32_le :pointer_type
      end

      class VFuncOff < LibBin::Structure
        uint16_le :leaf, expect: LF_VFUNCOFF
        uint16_le :padding, expect: 0
        uint32_le :pointer_type
        int32_le  :offset
      end

      class Enumerator < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf, expect: LF_ENUMERATE
        register_field :attributes, FieldAttributes
        register_field :value, NumericLeaf
        string         :name
      end

      class DataMember < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf, expect: LF_MEMBER
        register_field :attributes, FieldAttributes
        uint32_le      :member_type
        register_field :offset, NumericLeaf
        string         :name
      end

      class StaticDataMember < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf, expect: LF_STMEMBER
        register_field :attributes, FieldAttributes
        uint32_le      :member_type
        string         :name
      end

      class OverloadedMethod < LibBin::Structure
        uint16_le :leaf, expect: LF_METHOD
        uint16_le :count
        uint32_le :method_list
        string    :name
      end

      class NestedType < LibBin::Structure
        uint16_le :leaf, expect: LF_NESTTYPE
        uint16_le :padding, expect: 0
        uint32_le :nested_type
        string    :name
      end

      class NestedTypeEx < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf, expect: LF_NESTTYPEEX
        register_field :attributes, FieldAttributes
        uint32_le      :nested_type
        string         :name
      end

      class OneMethod < LibBin::Structure
        include FieldAttributesAccessors

        uint16_le      :leaf, expect: LF_ONEMETHOD
        register_field :attributes, FieldAttributes
        uint32_le      :method_type
        uint32_le      :vtable_offset, condition: "introducing_virtual?"
        string         :name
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

      def self.load(input, input_big = LibBin::default_big?, *args)
        res = new
        res.entries = []
        until input.eof?
          while (b = input.getbyte) && b >= LF_PAD0
          end
          break unless b

          input.ungetbyte(b)
          break if input.pos + 2 > input.size

          pos = input.pos
          leaf = input.read(2).unpack1("S<")
          input.pos = pos
          klass = SUBRECORD_MAP[leaf]
          unless klass
            raise PDB::Error, "Unsupported LF_FIELDLIST member leaf 0x#{leaf.to_s(16)} at offset #{pos}"
          end

          res.entries << klass.load(input)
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
    TypeLeafKind = Class.new(PDB::Enum) do |c|
      c.type = LibBin::Structure::UInt16_LE
      c.map = {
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
      }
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
    class TypeRecord < LibBin::Structure
      uint16_le      :length
      register_field :kind, TypeLeafKind
      string         :raw_data, "length - 2"

      attr_accessor :byte_offset, :type_index

      def total_byte_size
        2 + length
      end

      def payload
        @payload ||= begin
          klass = PAYLOAD_CLASSES[kind]
          klass ? klass.load(StringIO.new(raw_data, "rb")) : UnknownTypeRecord.new(kind, raw_data)
        end
      end
    end
  end
end
