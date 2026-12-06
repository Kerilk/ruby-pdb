# frozen_string_literal: true

require_relative "resolver"

module PDB
  # Emits readable, symbol-enriched C/C++ declarations (enums, opaque forward
  # declarations, synthesized `__vftable`/`__vbtable` structs, classes/structs/unions
  # with inheritance, bitfield positions, methods + locations, and globals) directly
  # from a parsed {PDB::File}.
  class HeaderEmitter
    PTR64_MACHINES = %i[amd64 arm64 ia64 alpha64].freeze
    TAG_KEYWORDS = {
      enum:      "enum",
      structure: "struct",
      class:     "class",
      union:     "union",
      interface: "struct"
    }.freeze

    attr_reader :pdb, :resolver, :pointer_size

    def initialize(pdb, resolver: Resolver.new(pdb), pointer_size: nil)
      @pdb = pdb
      @resolver = resolver
      @pointer_size = pointer_size || infer_pointer_size
      @symbol_index = nil
      @full_def_by_ti = nil
    end

    def emit(io = +"".b, include_comments: true, include_methods: true,
             include_vftables: true, include_globals: true, include_symbols: true)
      tpi = pdb.tpi_stream
      return io unless tpi

      index = include_symbols || include_globals ? symbol_index : empty_symbol_index
      enums, opaques, composites = partition_tpi_types(tpi)

      enums.each do |rec|
        emit_enum(io, rec, include_comments: include_comments)
      end

      unless opaques.empty?
        io << "/* Opaque / forward-declared types */\n" if include_comments
        opaques.each do |rec|
          p = rec.payload
          io << "#{TAG_KEYWORDS.fetch(rec.kind, rec.kind.to_s)} #{strip_nul(p.name)};\n"
        end
        io << "\n"
      end

      composites.each do |rec|
        emit_composite(
          io,
          rec,
          index: index,
          include_comments: include_comments,
          include_methods: include_methods,
          include_vftables: include_vftables
        )
      end

      emit_globals(io, index, include_comments: include_comments) if include_globals
      io
    end

    # Formats a type index as a C/C++ type string (without a variable name), or
    # delegates to {#format_declarator} when `var_name` is supplied.
    def format_type(type_index, var_name = nil)
      format_declarator(type_index, var_name)
    end

    # Formats `declarator` wrapped in any outer pointer/array/function/bitfield
    # layers rooted at `type_index`.
    def format_declarator(type_index, declarator = nil, c_func_ptr: false, arg_names: nil, &block)
      if CodeView::SimpleType.simple?(type_index)
        base = CodeView::SimpleType.new(type_index).c_type
        return attach_declarator(base, declarator)
      end

      rec = pdb.tpi_stream[type_index]
      return attach_declarator("type_0x#{type_index.to_s(16)}", declarator) unless rec

      p = rec.payload
      case rec.kind
      when :enum, :structure, :class, :union, :interface
        tag = TAG_KEYWORDS.fetch(rec.kind, rec.kind.to_s)
        attach_declarator("#{tag} #{strip_nul(p.name)}", declarator)
      when :modifier
        quals = []
        quals << "const" if p.const?
        quals << "volatile" if p.volatile?
        inner = format_declarator(p.modified_type, declarator, c_func_ptr: c_func_ptr, arg_names: arg_names)
        quals.empty? ? inner : "#{quals.join(' ')} #{inner}"
      when :pointer
        format_pointer_declarator(p, declarator, c_func_ptr: c_func_ptr)
      when :array
        elem_size = byte_size_of(p.element_type)
        total = p.byte_size.value
        dim = elem_size && elem_size > 0 ? (total / elem_size).to_s : "/* #{total}B */"
        format_declarator(p.element_type, "#{declarator}[#{dim}]")
      when :bitfield
        decl_str = format_declarator(p.underlying_type, declarator)
        "#{decl_str} : #{p.length}"
      when :procedure
        args_str = format_arglist(p.arg_list_type, arg_names: arg_names)
        call_decl = "#{declarator || ''}(#{args_str})"
        format_declarator(p.return_type, call_decl)
      when :mfunction
        arg_types = extract_arglist(p.arg_list_type)
        if c_func_ptr && p.this_type != 0
          full_args = [p.this_type] + arg_types
          full_names = arg_names ? ["this"] + arg_names : nil
          args_str = format_arg_array(full_args, arg_names: full_names)
        else
          args_str = format_arg_array(arg_types, arg_names: arg_names)
        end
        call_decl = "#{declarator || ''}(#{args_str})"
        format_declarator(p.return_type, call_decl)
      else
        attach_declarator("/* #{rec.kind} 0x#{type_index.to_s(16)} */", declarator)
      end
    end

    private

    def infer_pointer_size
      machine = pdb.dbi_stream&.header&.machine
      PTR64_MACHINES.include?(machine) ? 8 : 4
    end

    def strip_nul(str)
      str ? str.delete_suffix("\x00".b) : ""
    end

    def attach_declarator(base_type, declarator)
      return base_type if declarator.nil? || declarator.empty?
      return "#{base_type}#{declarator}" if base_type.end_with?("*", "&")

      "#{base_type} #{declarator}"
    end

    def format_pointer_declarator(ptr, declarator, c_func_ptr:)
      sigil = ptr.lref? ? "&" : (ptr.rref? ? "&&" : "*")
      quals = []
      quals << "const" if ptr.const?
      quals << "volatile" if ptr.volatile?
      decl = +"#{sigil}"
      decl << " #{quals.join(' ')}" unless quals.empty?
      if declarator && !declarator.empty?
        decl << " " unless quals.empty?
        decl << declarator
      end

      pointee = unwrap_modifier_record(ptr.pointee_type)
      if pointee && %i[array procedure mfunction].include?(pointee.kind)
        if pointee.kind == :mfunction && !c_func_ptr
          cls_name = bare_type_name(pointee.payload.class_type)
          wrapped = "(#{cls_name}::#{decl})"
        else
          wrapped = "(#{decl})"
        end
        return format_declarator(ptr.pointee_type, wrapped, c_func_ptr: c_func_ptr)
      end

      format_declarator(ptr.pointee_type, decl, c_func_ptr: c_func_ptr)
    end

    def unwrap_modifier_record(ti)
      seen = 0
      cur = ti
      while seen < 8 && cur && !CodeView::SimpleType.simple?(cur)
        rec = pdb.tpi_stream[cur]
        return nil unless rec
        return rec unless rec.kind == :modifier

        cur = rec.payload.modified_type
        seen += 1
      end
      nil
    end

    def bare_type_name(ti)
      return CodeView::SimpleType.new(ti).c_type if CodeView::SimpleType.simple?(ti)

      rec = pdb.tpi_stream[ti]
      return "type_0x#{ti.to_s(16)}" unless rec

      p = rec.payload
      p.respond_to?(:name) ? strip_nul(p.name) : rec.kind.to_s
    end

    def extract_arglist(arglist_ti)
      return [] if arglist_ti.nil? || arglist_ti.zero?

      rec = pdb.tpi_stream[arglist_ti]
      return [] unless rec && rec.kind == :arglist

      rec.payload.arg_types
    end

    def format_arglist(arglist_ti, arg_names: nil)
      format_arg_array(extract_arglist(arglist_ti), arg_names: arg_names)
    end

    def format_arg_array(arg_types, arg_names: nil)
      return "void" if arg_types.empty?

      aligned_names = align_param_names(arg_types, arg_names) if arg_names
      arg_types.each_with_index.map do |arg_ti, i|
        if CodeView::SimpleType.simple?(arg_ti) && CodeView::SimpleType.new(arg_ti).kind == :none
          "..."
        else
          param_name = aligned_names&.[](i)
          format_declarator(arg_ti, param_name)
        end
      end.join(", ")
    end

    def align_param_names(arg_types, frame_params)
      names = []
      cursor = 0
      arg_types.each do |arg_ti|
        if CodeView::SimpleType.simple?(arg_ti) && CodeView::SimpleType.new(arg_ti).kind == :none
          names << nil
          next
        end
        if frame_params[cursor]
          param_ti, param_name = frame_params[cursor]
          if types_match_for_param?(arg_ti, param_ti)
            names << param_name
            cursor += 1
          else
            names << nil
          end
        else
          names << nil
        end
      end
      names
    end

    def types_match_for_param?(sig_ti, sym_ti)
      return true if sig_ti == sym_ti

      strip_nul(bare_type_name(sig_ti)) == strip_nul(bare_type_name(sym_ti))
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

      rec = pdb.tpi_stream[ti]
      return nil unless rec

      if rec.payload.respond_to?(:forward_ref?) && rec.payload.forward_ref?
        rec = resolver.resolve_full_definition(ti)
      end

      case rec.kind
      when :pointer then rec.payload.size.positive? ? rec.payload.size : pointer_size
      when :modifier then byte_size_of(rec.payload.modified_type)
      when :enum then byte_size_of(rec.payload.underlying_type)
      when :structure, :class, :union, :interface, :array then rec.payload.byte_size.value
      end
    end

    ANONYMOUS_NAMES = %w[<unnamed-tag> <anonymous-tag> __unnamed].freeze

    def canonical_group_key(rec)
      kind_group = rec.kind == :enum ? :enum : :composite
      p = rec.payload
      uname = p.has_unique_name? && p.unique_name ? strip_nul(p.unique_name) : ""
      rname = strip_nul(p.name)
      if uname.empty? && (rname.empty? || ANONYMOUS_NAMES.any? { |tag| rname.end_with?(tag) })
        return [kind_group, rec.type_index]
      end

      key = uname.empty? ? rname : uname
      [kind_group, key]
    end

    def partition_tpi_types(tpi)
      best_defs = {}
      fwd_refs = {}

      tpi.records.each do |rec|
        next unless %i[enum structure class union interface].include?(rec.kind)

        p = rec.payload
        gkey = canonical_group_key(rec)
        if p.forward_ref?
          fwd_refs[gkey] ||= rec
        else
          prev = best_defs[gkey]
          if prev.nil? || record_score(rec) > record_score(prev)
            best_defs[gkey] = rec
          end
        end
      end

      enums = []
      composites = []
      seen_gkeys = {}
      opaques = []

      tpi.records.each do |rec|
        next unless %i[enum structure class union interface].include?(rec.kind)

        gkey = canonical_group_key(rec)
        next if seen_gkeys[gkey]

        seen_gkeys[gkey] = true
        if (best = best_defs[gkey])
          if best.kind == :enum
            enums << best
          else
            composites << best
          end
        elsif (fwd = fwd_refs[gkey])
          opaques << fwd
        end
      end

      [enums, opaques, composites]
    end

    def record_score(rec)
      p = rec.payload
      if rec.kind == :enum
        p.enumerator_count
      else
        (p.member_count << 32) | p.byte_size.value
      end
    end

    def empty_symbol_index
      { procs: {}, free_procs: [], data_syms: [] }
    end

    def symbol_index
      @symbol_index ||= begin
        procs = {}
        free_procs = []
        data_syms = {}
        proc_kinds = %i[s_lproc32 s_gproc32 s_lproc32_id s_gproc32_id].freeze
        scope_openers = (proc_kinds + %i[s_block32 s_thunk32 s_inlinesite]).freeze
        scope_closers = %i[s_end s_inlinesite_end].freeze

        pdb.load_all_modules!
        pdb.module_streams.each do |mod|
          next unless mod

          cur_proc = nil
          depth = 0
          param_list = []

          mod.symbols.each do |sym|
            kind = sym.kind
            if proc_kinds.include?(kind)
              if depth.zero?
                cur_proc = sym.payload
                param_list = []
              end
              depth += 1
            elsif scope_openers.include?(kind)
              depth += 1
            elsif scope_closers.include?(kind)
              if depth == 1 && cur_proc
                name = strip_nul(cur_proc.name)
                entry = [param_list, [cur_proc.segment, cur_proc.offset]]
                procs[[name, cur_proc.type_index]] ||= entry
                rec = pdb.tpi_stream&.[](cur_proc.type_index)
                if rec && rec.kind == :procedure && !name.include?("::")
                  free_procs << { name: name, type_index: cur_proc.type_index, params: param_list, loc: [cur_proc.segment, cur_proc.offset] }
                end
                cur_proc = nil
                param_list = []
              end
              depth -= 1 if depth > 0
            elsif depth == 1 && cur_proc
              case kind
              when :s_register, :s_regrel32, :s_bprel32, :s_local
                p = sym.payload
                param_list << [p.type_index, strip_nul(p.name)]
              end
            elsif kind == :s_gdata32 || kind == :s_ldata32
              p = sym.payload
              dkey = [p.segment, p.offset, strip_nul(p.name)]
              data_syms[dkey] ||= { name: dkey[2], type_index: p.type_index, loc: [p.segment, p.offset] }
            end
          end
        end

        if pdb.symbol_records
          pdb.symbol_records.records_of_kind(:s_gdata32, :s_ldata32).each do |sym|
            p = sym.payload
            dkey = [p.segment, p.offset, strip_nul(p.name)]
            data_syms[dkey] ||= { name: dkey[2], type_index: p.type_index, loc: [p.segment, p.offset] }
          end
        end

        {
          procs:      procs,
          free_procs: free_procs.uniq { |f| [f[:loc], f[:name]] }.sort_by { |f| f[:loc] },
          data_syms:  data_syms.values.sort_by { |d| d[:loc] }
        }
      end
    end

    def emit_enum(io, rec, include_comments:)
      p = rec.payload
      name = strip_nul(p.name)
      fields = p.field_list.zero? ? [] : resolver.flatten_field_list(p.field_list)

      comment = include_comments ? " /* #{format_type(p.underlying_type)} */" : ""
      io << "enum #{name}#{comment} {\n"
      fields.each do |entry|
        next unless entry.is_a?(CodeView::FieldList::Enumerator)

        val = entry.value.value
        val_str = val.is_a?(Integer) ? format("0x%x", val) : val.to_s
        io << "  #{strip_nul(entry.name)} = #{val_str},\n"
      end
      io << "};\n\n"
    end

    def composite_vtable_info(rec, fields)
      p = rec.payload
      return nil unless p.respond_to?(:vtable_shape) && !p.vtable_shape.zero?

      vt_rec = pdb.tpi_stream[p.vtable_shape]
      return nil unless vt_rec && vt_rec.kind == :vtshape

      vtshape = vt_rec.payload
      bases = fields.select { |e| e.is_a?(CodeView::FieldList::BaseClass) }
      primary_base = bases.first
      primary_base_vt = nil
      if primary_base
        base_def = resolver.resolve_full_definition(primary_base.base_type)
        base_p = base_def&.payload
        if base_p && base_p.respond_to?(:vtable_shape) && !base_p.vtable_shape.zero?
          base_vt = pdb.tpi_stream[base_p.vtable_shape]&.payload
          return nil if base_vt && base_vt.count == vtshape.count

          primary_base_vt = base_vt ? [strip_nul(base_p.name), base_vt] : nil
        end
      end

      [vtshape, primary_base_vt]
    end

    def emit_vftable(io, cls_name, vtshape, primary_base_vt, fields, include_comments:)
      entries = []
      fields.each do |entry|
        case entry
        when CodeView::FieldList::OneMethod
          next unless entry.introducing_virtual? && entry.vtable_offset

          idx = entry.vtable_offset / pointer_size
          entries[idx] ||= [strip_nul(entry.name), entry]
        when CodeView::FieldList::OverloadedMethod
          ml_rec = pdb.tpi_stream[entry.method_list]
          next unless ml_rec && ml_rec.kind == :methodlist

          mname = strip_nul(entry.name)
          ml_rec.payload.entries.each do |me|
            next unless me.introducing_virtual? && me.vtable_offset

            idx = me.vtable_offset / pointer_size
            entries[idx] ||= [mname, me]
          end
        end
      end

      size_str = include_comments ? format(" /* size: 0x%08x */", vtshape.count * pointer_size) : ""
      io << "struct #{cls_name}::__vftable#{size_str} {\n"
      start_slot = 0
      if primary_base_vt
        base_name, base_vt = primary_base_vt
        base_sz = include_comments ? format(" /* size: 0x%08x */", base_vt.count * pointer_size) : ""
        io << "  #{base_name}::__vftable _base;#{base_sz}\n"
        start_slot = base_vt.count
      end

      (start_slot...entries.length).each do |slot|
        item = entries[slot]
        next unless item

        mname, meth = item
        decl = format_vftable_entry(meth.method_type, "(*#{mname})")
        off_str = include_comments ? format(" // 0x%08x", meth.vtable_offset) : ""
        io << "  #{decl};#{off_str}\n"
      end
      io << "};\n\n"
    end

    def format_vftable_entry(mfunc_ti, wrapped_decl)
      rec = pdb.tpi_stream[mfunc_ti]
      return format_declarator(mfunc_ti, wrapped_decl, c_func_ptr: true) unless rec && rec.kind == :mfunction

      mf = rec.payload
      arg_types = extract_arglist(mf.arg_list_type)
      full_args = mf.this_type != 0 ? [mf.this_type] + arg_types : arg_types
      args_str = format_arg_array(full_args)
      format_declarator(mf.return_type, "#{wrapped_decl}(#{args_str})")
    end

    def emit_vbtable(io, cls_name, virtual_bases, include_comments:)
      sz = include_comments ? format(" /* size: 0x%08x */", virtual_bases.length * pointer_size) : ""
      io << "struct #{cls_name}::__vbtable#{sz} {\n"
      virtual_bases.each_with_index do |vb, i|
        off_str = include_comments ? format(" // 0x%08x", vb.vtable_index.value) : ""
        io << "  #{format_type(vb.base_type, "*base#{format('%02d', i)}")};#{off_str}\n"
      end
      io << "};\n\n"
    end

    def emit_composite(io, rec, index:, include_comments:, include_methods:, include_vftables:)
      p = rec.payload
      cls_name = strip_nul(p.name)
      tag = TAG_KEYWORDS.fetch(rec.kind, rec.kind.to_s)
      fields = p.field_list.zero? ? [] : resolver.flatten_field_list(p.field_list)

      bases = fields.select { |e| e.is_a?(CodeView::FieldList::BaseClass) }
      vbases = fields.select { |e| e.is_a?(CodeView::FieldList::VirtualBaseClass) }
      has_vfptr = fields.any? { |e| e.is_a?(CodeView::FieldList::VFuncTab) || e.is_a?(CodeView::FieldList::VFuncOff) }
      vt_info = include_vftables ? composite_vtable_info(rec, fields) : nil

      if vt_info
        emit_vftable(io, cls_name, vt_info[0], vt_info[1], fields, include_comments: include_comments)
      end
      if include_vftables && !vbases.empty?
        emit_vbtable(io, cls_name, vbases, include_comments: include_comments)
      end

      base_clause = if bases.empty?
                      ""
                    else
                      " : " + bases.map do |b|
                        acc = b.access_level
                        bname = bare_type_name(b.base_type)
                        off = include_comments ? format(" /* 0x%08x */", b.offset.value) : ""
                        "#{acc} #{bname}#{off}"
                      end.join(", ")
                    end
      sz_comment = include_comments ? format(" /* size: 0x%08x */", p.byte_size.value) : ""
      io << "#{tag} #{cls_name}#{base_clause}#{sz_comment} {\n"

      if include_methods
        fields.each do |entry|
          emit_method_entry(io, cls_name, entry, index: index, include_comments: include_comments)
        end
      end

      fields.each do |entry|
        next unless entry.is_a?(CodeView::FieldList::StaticDataMember)

        acc = include_comments ? " /* #{entry.access_level} */" : ""
        io << "  static #{format_declarator(entry.member_type, strip_nul(entry.name))}#{acc};\n"
      end

      if include_vftables && has_vfptr
        voff = include_comments ? " // 0x00000000" : ""
        vtype = vt_info ? "#{cls_name}::__vftable" : "void"
        io << "  #{vtype} *_vftable;#{voff}\n"
      end
      if include_vftables && !vbases.empty?
        vboff = include_comments ? format(" // 0x%08x", has_vfptr ? pointer_size : 0) : ""
        io << "  #{cls_name}::__vbtable _vbtable;#{vboff}\n"
      end

      fields.each do |entry|
        case entry
        when CodeView::FieldList::DataMember
          decl = format_member_decl(entry, include_comments: include_comments)
          acc = include_comments ? " /* #{entry.access_level} */" : ""
          off = include_comments ? format(" // 0x%08x", entry.offset.value) : ""
          io << "  #{decl}#{acc};#{off}\n"
        when CodeView::FieldList::NestedType, CodeView::FieldList::NestedTypeEx
          if include_comments
            io << "  /* nested #{format_type(entry.nested_type)} #{strip_nul(entry.name)} */\n"
          end
        end
      end

      io << "};\n\n"
    end

    def format_member_decl(entry, include_comments:)
      mname = strip_nul(entry.name)
      ti = entry.member_type
      if !CodeView::SimpleType.simple?(ti) && (bf_rec = pdb.tpi_stream[ti])&.kind == :bitfield
        bf = bf_rec.payload
        start_c = include_comments ? " /* start #{bf.position} */" : ""
        "#{format_declarator(bf.underlying_type, mname)} : #{bf.length}#{start_c}"
      else
        format_declarator(ti, mname)
      end
    end

    def emit_method_entry(io, cls_name, entry, index:, include_comments:)
      case entry
      when CodeView::FieldList::OneMethod
        emit_single_method(io, cls_name, strip_nul(entry.name), entry.method_type, entry, index: index, include_comments: include_comments)
      when CodeView::FieldList::OverloadedMethod
        return if entry.method_list.zero?

        ml_rec = pdb.tpi_stream[entry.method_list]
        return unless ml_rec && ml_rec.kind == :methodlist

        mname = strip_nul(entry.name)
        ml_rec.payload.entries.each do |me|
          emit_single_method(io, cls_name, mname, me.method_type, me, index: index, include_comments: include_comments)
        end
      end
    end

    def emit_single_method(io, cls_name, mname, method_ti, attr_obj, index:, include_comments:)
      return if method_ti.zero?

      frame_params, loc = index[:procs][["#{cls_name}::#{mname}", method_ti]]
      clean_params = strip_this_param(frame_params, method_ti)

      kind_sym = attr_obj.method_kind_name
      prefixes = []
      prefixes << "virtual" if %i[virtual intro_virt pure_virt pure_intro].include?(kind_sym)
      prefixes << "static" if kind_sym == :static
      pure_suffix = %i[pure_virt pure_intro].include?(kind_sym) ? " = 0" : ""

      sig = format_declarator(method_ti, mname, arg_names: clean_params)
      prefix_str = prefixes.empty? ? "" : "#{prefixes.join(' ')} "
      acc = include_comments ? " /* #{attr_obj.access_level} */" : ""
      loc_str = include_comments && loc ? format(" // [%04x:%08x]", loc[0], loc[1]) : ""
      io << "  #{prefix_str}#{sig}#{pure_suffix}#{acc};#{loc_str}\n"
    end

    def strip_this_param(frame_params, method_ti)
      return nil unless frame_params

      rec = pdb.tpi_stream[method_ti]
      if rec && rec.kind == :mfunction && rec.payload.this_type != 0
        if frame_params.first && frame_params.first[1] == "this"
          return frame_params[1..]
        end
      end
      frame_params
    end

    def emit_globals(io, index, include_comments:)
      unless index[:free_procs].empty?
        io << "/* Global functions */\n" if include_comments
        index[:free_procs].each do |fn|
          sig = format_declarator(fn[:type_index], fn[:name], arg_names: fn[:params])
          loc = include_comments ? format(" // [%04x:%08x]", fn[:loc][0], fn[:loc][1]) : ""
          io << "#{sig};#{loc}\n"
        end
        io << "\n"
      end

      unless index[:data_syms].empty?
        io << "/* Global variables */\n" if include_comments
        index[:data_syms].each do |d|
          decl = format_declarator(d[:type_index], d[:name])
          loc = include_comments ? format(" // [%04x:%08x]", d[:loc][0], d[:loc][1]) : ""
          io << "#{decl};#{loc}\n"
        end
        io << "\n"
      end
    end
  end
end
