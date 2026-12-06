# frozen_string_literal: true

require_relative "resolver"

module PDB
  # Emits readable C/C++ type declarations (enums, structs, classes, unions,
  # nested types, and member offsets) directly from a parsed {PDB::File}.
  class HeaderEmitter
    attr_reader :pdb, :resolver

    def initialize(pdb, resolver: Resolver.new(pdb))
      @pdb = pdb
      @resolver = resolver
    end

    def emit(io = +"".b, include_comments: true)
      tpi = pdb.tpi_stream
      return io unless tpi

      seen_defs = {}
      tpi.records.each do |rec|
        next unless %i[enum structure class union].include?(rec.kind)

        resolved = resolver.resolve_full_definition(rec.type_index)
        next if seen_defs[resolved.type_index]
        next if resolved.payload.forward_ref?

        seen_defs[resolved.type_index] = true
        emit_record(io, resolved, include_comments: include_comments)
      end
      io
    end

    def format_type(type_index, var_name = nil)
      if CodeView::SimpleType.simple?(type_index)
        base = CodeView::SimpleType.new(type_index).c_type
        return attach_var(base, var_name)
      end

      rec = pdb.tpi_stream[type_index]
      return attach_var("type_0x#{type_index.to_s(16)}", var_name) unless rec

      p = rec.payload
      case rec.kind
      when :enum
        attach_var("enum #{strip_nul(p.name)}", var_name)
      when :structure
        attach_var("struct #{strip_nul(p.name)}", var_name)
      when :class
        attach_var("class #{strip_nul(p.name)}", var_name)
      when :union
        attach_var("union #{strip_nul(p.name)}", var_name)
      when :modifier
        quals = []
        quals << "const" if p.const?
        quals << "volatile" if p.volatile?
        inner = format_type(p.modified_type)
        prefix = quals.empty? ? inner : "#{quals.join(' ')} #{inner}"
        attach_var(prefix, var_name)
      when :pointer
        suffix = p.lref? ? "&" : (p.rref? ? "&&" : "*")
        quals = []
        quals << "const" if p.const?
        quals << "volatile" if p.volatile?
        ptr_str = "#{format_type(p.pointee_type)} #{suffix}"
        ptr_str << " #{quals.join(' ')}" unless quals.empty?
        attach_var(ptr_str, var_name)
      when :array
        elem_size = byte_size_of(p.element_type)
        total = p.byte_size.value
        count = elem_size && elem_size > 0 ? total / elem_size : nil
        dim = count ? "[#{count}]" : "[/* #{total}B */]"
        base = format_type(p.element_type)
        var_name ? "#{base} #{var_name}#{dim}" : "#{base}#{dim}"
      when :bitfield
        "#{format_type(p.underlying_type)} #{var_name || ''}: #{p.length}"
      when :procedure
        args = format_arglist(p.arg_list_type)
        "#{format_type(p.return_type)} (#{var_name || '*'})(#{args})"
      when :mfunction
        args = format_arglist(p.arg_list_type)
        "#{format_type(p.return_type)} (#{format_type(p.class_type)}::#{var_name || '*'})(#{args})"
      else
        attach_var("/* #{rec.kind} 0x#{type_index.to_s(16)} */", var_name)
      end
    end

    private

    def strip_nul(s)
      s ? s.delete_suffix("\x00".b) : ""
    end

    def attach_var(type_str, var_name)
      return type_str if var_name.nil? || var_name.empty?
      return "#{type_str}#{var_name}" if type_str.end_with?("*", "&")

      "#{type_str} #{var_name}"
    end

    def format_arglist(arglist_ti)
      return "" if arglist_ti.nil? || arglist_ti.zero?

      rec = pdb.tpi_stream[arglist_ti]
      return "" unless rec && rec.kind == :arglist

      args = rec.payload.arg_types
      args.empty? ? "void" : args.map { |a| format_type(a) }.join(", ")
    end

    def byte_size_of(ti)
      if CodeView::SimpleType.simple?(ti)
        st = CodeView::SimpleType.new(ti)
        return st.pointer_size if st.pointer?

        return {
          bool8: 1, char: 1, signed_char: 1, unsigned_char: 1, narrow_char: 1, int8: 1, uint8: 1, char8: 1,
          short: 2, ushort: 2, int16_short: 2, uint16_short: 2, wide_char: 2, char16: 2, float16: 2, bool16: 2,
          long: 4, ulong: 4, int32: 4, uint32: 4, char32: 4, float32: 4, bool32: 4, hresult: 4,
          quad: 8, uquad: 8, int64: 8, uint64: 8, float64: 8, bool64: 8
        }[st.kind]
      end
      rec = resolve_size_record(ti)
      return nil unless rec

      case rec.kind
      when :pointer then rec.payload.size
      when :modifier then byte_size_of(rec.payload.modified_type)
      when :enum then byte_size_of(rec.payload.underlying_type)
      when :structure, :class, :union, :array then rec.payload.byte_size.value
      end
    end

    def resolve_size_record(ti)
      rec = pdb.tpi_stream[ti]
      return nil unless rec

      rec.payload.respond_to?(:forward_ref?) && rec.payload.forward_ref? ? resolver.resolve_full_definition(ti) : rec
    end

    def emit_record(io, rec, include_comments:)
      p = rec.payload
      name = strip_nul(p.name)
      fields = p.field_list.zero? ? [] : resolver.flatten_field_list(p.field_list)

      if rec.kind == :enum
        comment = include_comments ? " /* underlying: #{format_type(p.underlying_type)} */" : ""
        io << "enum #{name}#{comment} {\n"
        fields.each do |entry|
          next unless entry.is_a?(CodeView::FieldList::Enumerator)

          io << "  #{strip_nul(entry.name)} = #{entry.value.value},\n"
        end
        io << "};\n\n"
      else
        kw = rec.kind == :class ? "class" : rec.kind.to_s
        bases = fields.select { |e| e.is_a?(CodeView::FieldList::BaseClass) }
        base_clause = if bases.empty?
                        ""
                      else
                        " : " + bases.map { |b| "#{b.access_level} #{strip_nul(pdb.tpi_stream[b.base_type]&.payload&.name || b.base_type.to_s)}" }.join(", ")
                      end
        size_comment = include_comments ? " /* size: 0x#{p.byte_size.value.to_s(16)} */" : ""
        io << "#{kw} #{name}#{base_clause}#{size_comment} {\n"

        fields.each do |entry|
          case entry
          when CodeView::FieldList::DataMember
            off = include_comments ? " /* +0x#{entry.offset.value.to_s(16)} */" : ""
            io << "  #{format_type(entry.member_type, strip_nul(entry.name))};#{off}\n"
          when CodeView::FieldList::StaticDataMember
            io << "  static #{format_type(entry.member_type, strip_nul(entry.name))};\n"
          when CodeView::FieldList::NestedType, CodeView::FieldList::NestedTypeEx
            io << "  /* nested #{format_type(entry.nested_type)} #{strip_nul(entry.name)} */\n"
          end
        end
        io << "};\n\n"
      end
    end
  end
end
