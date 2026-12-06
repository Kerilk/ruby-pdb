# frozen_string_literal: true

require "stringio"
require "libbin"
require_relative "../primitives"

module PDB
  module CodeView
    # CodeView built-in simple type indices (`< 0x1000`, `SimpleTypeKind` / `SimpleTypeMode`).
    class SimpleType
      BASE_TYPES = {
        0x00 => :none,
        0x03 => :void,
        0x08 => :hresult,
        0x10 => :signed_char,
        0x20 => :unsigned_char,
        0x70 => :narrow_char,
        0x71 => :wide_char,
        0x7A => :char16,
        0x7B => :char32,
        0x7C => :char8,
        0x68 => :int8,
        0x69 => :uint8,
        0x11 => :short,
        0x21 => :ushort,
        0x72 => :int16_short,
        0x73 => :uint16_short,
        0x12 => :long,
        0x22 => :ulong,
        0x74 => :int32,
        0x75 => :uint32,
        0x13 => :quad,
        0x23 => :uquad,
        0x76 => :int64,
        0x77 => :uint64,
        0x14 => :oct,
        0x24 => :uoct,
        0x78 => :int128,
        0x79 => :uint128,
        0x46 => :float16,
        0x40 => :float32,
        0x45 => :float32_pp,
        0x44 => :float48,
        0x41 => :float64,
        0x42 => :float80,
        0x43 => :float128,
        0x50 => :complex32,
        0x51 => :complex64,
        0x52 => :complex80,
        0x53 => :complex128,
        0x30 => :bool8,
        0x31 => :bool16,
        0x32 => :bool32,
        0x33 => :bool64,
        0x34 => :bool128
      }.freeze

      C_NAMES = {
        none:         "<no type>",
        void:         "void",
        hresult:      "HRESULT",
        signed_char:  "signed char",
        unsigned_char:"unsigned char",
        narrow_char:  "char",
        wide_char:    "wchar_t",
        char16:       "char16_t",
        char32:       "char32_t",
        char8:        "char8_t",
        int8:         "int8_t",
        uint8:        "uint8_t",
        short:        "short",
        ushort:       "unsigned short",
        int16_short:  "int16_t",
        uint16_short: "uint16_t",
        long:         "long",
        ulong:        "unsigned long",
        int32:        "int32_t",
        uint32:       "uint32_t",
        quad:         "int64_t",
        uquad:        "uint64_t",
        int64:        "int64_t",
        uint64:       "uint64_t",
        int128:       "__int128",
        uint128:      "unsigned __int128",
        float16:      "_Float16",
        float32:      "float",
        float32_pp:   "float",
        float48:      "float48_t",
        float64:      "double",
        float80:      "long double",
        float128:     "__float128",
        complex32:    "_Complex float",
        complex64:    "_Complex double",
        complex80:    "_Complex long double",
        complex128:   "_Complex __float128",
        bool8:        "bool",
        bool16:       "uint16_t",
        bool32:       "int32_t",
        bool64:       "int64_t"
      }.freeze

      MODES = {
        0x0 => :direct,
        0x1 => :near_ptr,
        0x2 => :far_ptr,
        0x3 => :huge_ptr,
        0x4 => :near_ptr32,
        0x5 => :far_ptr32,
        0x6 => :near_ptr64,
        0x7 => :near_ptr128
      }.freeze

      POINTER_SIZES = {
        direct:       0,
        near_ptr:     2,
        far_ptr:      4,
        huge_ptr:     4,
        near_ptr32:   4,
        far_ptr32:    6,
        near_ptr64:   8,
        near_ptr128: 16
      }.freeze

      attr_reader :type_index, :kind, :mode

      def self.simple?(type_index)
        type_index < 0x1000
      end

      def initialize(type_index)
        @type_index = type_index
        raw_kind = type_index & 0x00FF
        raw_mode = (type_index & 0x0F00) >> 8
        @kind = BASE_TYPES.fetch(raw_kind, :"unknown_0x#{raw_kind.to_s(16)}")
        @mode = MODES.fetch(raw_mode, :"unknown_mode_0x#{raw_mode.to_s(16)}")
      end

      def pointer?
        @mode != :direct
      end

      def pointer_size
        POINTER_SIZES.fetch(@mode, 0)
      end

      def c_type
        base = C_NAMES.fetch(@kind, @kind.to_s)
        pointer? ? "#{base} *" : base
      end
    end

    # CodeView variable-length numeric leaf (`APSInteger` / `LF_NUMERIC` encoding).
    # Values `< 0x8000` are stored inline in `leaf`; values `>= 0x8000` carry a tag
    # followed by typed scalar/string bytes.
    class NumericLeaf < LibBin::Structure
      NUMERIC_THRESHOLD = 0x8000

      Kind = Class.new(PDB::Enum) do |c|
        c.type = LibBin::Structure::UInt16_LE
        c.map = {
          char:       0x8000, # LF_CHAR
          short:      0x8001, # LF_SHORT
          ushort:     0x8002, # LF_USHORT
          long:       0x8003, # LF_LONG
          ulong:      0x8004, # LF_ULONG
          real32:     0x8005, # LF_REAL32
          real64:     0x8006, # LF_REAL64
          real80:     0x8007, # LF_REAL80
          real128:    0x8008, # LF_REAL128
          quadword:   0x8009, # LF_QUADWORD
          uquadword:  0x800a, # LF_UQUADWORD
          real48:     0x800b, # LF_REAL48
          complex32:  0x800c, # LF_COMPLEX32
          complex64:  0x800d, # LF_COMPLEX64
          complex80:  0x800e, # LF_COMPLEX80
          complex128: 0x800f, # LF_COMPLEX128
          varstring:  0x8010, # LF_VARSTRING
          octword:    0x8017, # LF_OCTWORD
          uoctword:   0x8018, # LF_UOCTWORD
          decimal:    0x8019, # LF_DECIMAL
          date:       0x801a, # LF_DATE
          utf8string: 0x801b, # LF_UTF8STRING
          real16:     0x801c  # LF_REAL16
        }
      end

      FIXED_SIZES = {
        char:       1,
        short:      2,
        ushort:     2,
        long:       4,
        ulong:      4,
        real32:     4,
        real64:     8,
        real80:     10,
        real128:    16,
        quadword:   8,
        uquadword:  8,
        real48:     6,
        complex32:  8,
        complex64:  16,
        complex80:  20,
        complex128: 32,
        octword:    16,
        uoctword:   16,
        decimal:    16,
        date:       8,
        real16:     2
      }.freeze

      uint16_le :leaf
      uint16_le :var_length, condition: "numeric_kind == :varstring"
      string    :raw_bytes,  "payload_byte_size", condition: "numeric? && numeric_kind != :utf8string"
      string    :utf8_zstr,  condition: "numeric? && numeric_kind == :utf8string"

      def numeric?
        leaf >= NUMERIC_THRESHOLD
      end

      def numeric_kind
        @numeric_kind ||= Kind.decode(leaf)
      end

      def payload_byte_size
        numeric_kind == :varstring ? var_length : FIXED_SIZES.fetch(numeric_kind, 0)
      end

      def value
        @value ||= begin
          return leaf unless numeric?

          case numeric_kind
          when :char      then raw_bytes.unpack1("c")
          when :short     then raw_bytes.unpack1("s<")
          when :ushort    then raw_bytes.unpack1("S<")
          when :long      then raw_bytes.unpack1("l<")
          when :ulong     then raw_bytes.unpack1("L<")
          when :quadword  then raw_bytes.unpack1("q<")
          when :uquadword then raw_bytes.unpack1("Q<")
          when :real16    then LibBin::Structure::Half_LE.load(StringIO.new(raw_bytes, "rb"))
          when :real32    then raw_bytes.unpack1("e")
          when :real64    then raw_bytes.unpack1("E")
          when :real48    then decode_ext_float(:BORLAND48, :Float, raw_bytes)
          when :real80    then decode_ext_float(:IEEE_binary80, :BigDecimal, raw_bytes)
          when :real128   then decode_ext_float(:IEEE_binary128, :BigDecimal, raw_bytes)
          when :complex32 then Complex.rect(*raw_bytes.unpack("ee"))
          when :complex64 then Complex.rect(*raw_bytes.unpack("EE"))
          when :complex80
            [decode_ext_float(:IEEE_binary80, :BigDecimal, raw_bytes[0, 10]),
             decode_ext_float(:IEEE_binary80, :BigDecimal, raw_bytes[10, 10])]
          when :complex128
            [decode_ext_float(:IEEE_binary128, :BigDecimal, raw_bytes[0, 16]),
             decode_ext_float(:IEEE_binary128, :BigDecimal, raw_bytes[16, 16])]
          when :varstring then raw_bytes.dup
          when :utf8string
            s = utf8_zstr.delete_suffix("\x00".b)
            s.force_encoding(Encoding::UTF_8)
          when :octword
            lo, hi = raw_bytes.unpack("Q<q<")
            lo | (hi << 64)
          when :uoctword
            lo, hi = raw_bytes.unpack("Q<Q<")
            lo | (hi << 64)
          when :decimal
            raw_bytes.bytes
          when :date
            raw_bytes.unpack1("E")
          else
            raise PDB::Error, "Unsupported CodeView numeric leaf 0x#{leaf.to_s(16)}"
          end
        end
      end

      private

      def decode_ext_float(const_name, target_type_sym, bytes)
        unless defined?(Flt)
          begin
            require "bigdecimal" if target_type_sym == :BigDecimal
            require "float-formats"
          rescue LoadError
            # Optional gem(s) not installed; return raw bytes below.
          end
        end
        if defined?(Flt) && Flt.const_defined?(const_name) && Object.const_defined?(target_type_sym)
          target_class = Object.const_get(target_type_sym)
          Flt.const_get(const_name).from_bytes(bytes).to(target_class, :exact)
        else
          bytes.dup
        end
      end
    end
  end
end
