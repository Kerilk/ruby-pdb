# frozen_string_literal: true

require "set"
require_relative "codeview/numeric"

module PDB
  # Diagnostic record returned by {Resolver#validate_tpi}.
  FieldListIssue = Struct.new(
    :field_list_ti,
    :entry_index,
    :entry_kind,
    :name,
    :referenced_ti,
    :actual_kind,
    :reason,
    keyword_init: true
  )

  # Summary of a single repaired `LF_FIELDLIST` chunk returned by {Resolver#repair_split_fieldlists!}.
  RepairReport = Struct.new(
    :field_list_ti,
    :owner_ti,
    :owner_name,
    :shifted_entries,
    :recovered_first_name,
    :recovered_first_ti,
    :recovered_from_module,
    :remaining_issues,
    keyword_init: true
  )

  # High-level navigation, type resolution, RVA mapping, line lookup, and
  # TPI corruption detection/repair over a loaded {PDB::File}.
  class Resolver
    NON_VALUE_TYPE_KINDS = %i[fieldlist methodlist arglist vtshape].freeze

    attr_reader :pdb

    def initialize(pdb)
      @pdb = pdb
      @full_def_cache = nil
      @fieldlist_owners = nil
    end

    # Resolves any CodeView type index (`< 0x1000` primitive or `>= 0x1000` TPI record payload).
    def resolve_type(type_index)
      return CodeView::SimpleType.new(type_index) if CodeView::SimpleType.simple?(type_index)

      pdb.tpi_stream[type_index]&.payload
    end

    # Resolves a forward-reference class/struct/union/enum (`is_forward_ref == 1`)
    # to its complete definition record in TPI, matching by `unique_name` first
    # and then falling back to `name`.
    def resolve_full_definition(type_index)
      rec = pdb.tpi_stream[type_index]
      return rec unless rec

      payload = rec.payload
      return rec unless payload.respond_to?(:forward_ref?) && payload.forward_ref?

      index = full_definition_index
      if payload.respond_to?(:has_unique_name?) && payload.has_unique_name? && payload.unique_name
        match = index[:by_unique][[rec.kind, strip_nul(payload.unique_name)]]
        return match if match
      end

      index[:by_name][[rec.kind, strip_nul(payload.name)]] || rec
    end

    # Walks an `LF_FIELDLIST` chain via `LF_INDEX` continuations and returns all
    # member/method/enumerator entries in order.
    def flatten_field_list(field_list_ti)
      entries = []
      each_field_list_chunk(field_list_ti) do |_chunk_ti, fl|
        fl.entries.each do |entry|
          next if entry.is_a?(CodeView::FieldList::IndexContinuation)

          entries << entry
        end
      end
      entries
    end

    # Yields `(chunk_type_index, field_list_payload)` along an `LF_INDEX` chain.
    def each_field_list_chunk(field_list_ti)
      return enum_for(:each_field_list_chunk, field_list_ti) unless block_given?

      visited = Set.new
      cur = field_list_ti
      while cur && cur >= TpiStream::TYPE_INDEX_BEGIN_MIN && !visited.include?(cur)
        visited << cur
        rec = pdb.tpi_stream[cur]
        break unless rec && rec.kind == :fieldlist

        fl = rec.payload
        yield cur, fl
        idx_entry = fl.entries.find { |e| e.is_a?(CodeView::FieldList::IndexContinuation) }
        cur = idx_entry&.continuation_type
      end
    end

    # Translates an original (pre-OMAP) RVA to a final post-OMAP image RVA using `:omap_from_src`.
    def omap_from_src(rva)
      omap = pdb.omap_from_src
      omap && !omap.empty? ? omap.translate(rva) : rva
    end

    # Translates a post-OMAP image RVA back to its original pre-OMAP RVA using `:omap_to_src`.
    def omap_to_src(rva)
      omap = pdb.omap_to_src
      omap && !omap.empty? ? omap.translate(rva) : rva
    end

    # Maps a 1-based COFF section `segment` and section-relative `offset` to an RVA.
    # When `omap: true` (default) and `:omap_from_src` is present, remaps via OMAP.
    def segment_offset_to_rva(segment, offset, omap: true)
      return nil if segment.nil? || segment <= 0

      raw_rva = raw_segment_offset_to_rva(segment, offset)
      return nil unless raw_rva

      omap ? omap_from_src(raw_rva) : raw_rva
    end

    # Finds matching public symbol (`S_PUB32`) for a given `(segment, offset)`.
    def find_public_at(segment, offset)
      sym_stream = pdb.symbol_records
      return nil unless sym_stream

      sym_stream.publics.find do |sym|
        p = sym.payload
        p.segment == segment && p.offset == offset
      end
    end

    # Finds the module `Proc32` symbol matching `rva` (translating through `:omap_to_src` if present).
    def find_procedure_at_rva(rva)
      has_omap = pdb.omap_to_src && !pdb.omap_to_src.empty?
      search_rva = has_omap ? pdb.omap_to_src.translate(rva) : rva
      return nil if search_rva.nil?

      pdb.load_all_modules!
      pdb.module_streams.each_with_index do |mod, mod_idx|
        next unless mod

        mod.procedures.each do |sym|
          p = sym.payload
          orig_rva = segment_offset_to_rva(p.segment, p.offset, omap: false)
          next unless orig_rva

          if search_rva >= orig_rva && search_rva < orig_rva + p.code_size
            return {
              module_index: mod_idx,
              module:       mod.module_info,
              symbol:       sym,
              start_rva:    has_omap ? omap_from_src(orig_rva) : orig_rva,
              original_rva: orig_rva
            }
          end
        end
      end
      nil
    end

    # Decodes C13 line entries for module `mod_index` with resolved RVAs and source file paths.
    def lines_for_module(mod_index)
      mod = pdb.module_stream(mod_index)
      return [] unless mod

      names = pdb.names
      checksums = mod.file_checksums
      has_omap = pdb.omap_from_src && !pdb.omap_from_src.empty?
      rows = []
      mod.line_fragments.each do |frag|
        frag_rva = segment_offset_to_rva(frag.header.reloc_segment, frag.header.reloc_offset, omap: false)
        frag.blocks.each do |blk|
          chk = checksums&.at_offset(blk.header.file_checksum_offset)
          file = chk && names ? names.string_at(chk.file_name_offset) : nil
          blk.lines.each_with_index do |ln, i|
            col = blk.columns&.[](i)
            line_rva = if has_omap
                         segment_offset_to_rva(frag.header.reloc_segment, frag.header.reloc_offset + ln.offset, omap: true)
                       elsif frag_rva
                         frag_rva + ln.offset
                       end
            rows << {
              file:         file,
              segment:      frag.header.reloc_segment,
              offset:       frag.header.reloc_offset + ln.offset,
              rva:          line_rva,
              line:         ln.start_line,
              end_line:     ln.end_line,
              statement:    ln.statement?,
              start_column: col&.start_column,
              end_column:   col&.end_column
            }
          end
        end
      end
      rows
    end

    # Decodes inlined call-site line entries from `S_INLINESITE` / `S_INLINESITE2`
    # and `DEBUG_S_INLINEELINES` for module `mod_index`.
    def inline_lines_for_module(mod_index)
      mod = pdb.module_stream(mod_index)
      return [] unless mod

      names = pdb.names
      rows = []
      scope_stack = []

      mod.symbols.each do |sym|
        case sym.kind
        when :s_lproc32, :s_gproc32, :s_lproc32_id, :s_gproc32_id
          scope_stack.push({ kind: :proc, payload: sym.payload })
        when :s_block32, :s_thunk32
          scope_stack.push({ kind: :scope })
        when :s_inlinesite, :s_inlinesite2
          proc_payload = scope_stack.reverse_each.find { |s| s[:kind] == :proc }&.[](:payload)
          if proc_payload
            site = sym.payload
            inl = mod.find_inlinee_line(site.inlinee_id)
            site.line_entries(
              parent_code_offset: 0,
              file_id:            inl&.file_id,
              start_line:         inl&.source_line_num || 0
            ).each do |entry|
              sec_offset = proc_payload.offset + entry[:offset]
              rows << {
                inlinee_id:   site.inlinee_id,
                file:         mod.source_file_for_checksum(entry[:file_id], names),
                segment:      proc_payload.segment,
                offset:       sec_offset,
                length:       entry[:length],
                rva:          segment_offset_to_rva(proc_payload.segment, sec_offset),
                line:         entry[:line],
                end_line:     entry[:end_line],
                statement:    entry[:statement],
                start_column: entry[:start_column],
                end_column:   entry[:end_column]
              }
            end
          end
          scope_stack.push({ kind: :inlinesite })
        when :s_end, :s_inlinesite_end
          scope_stack.pop
        end
      end

      rows
    end

    # Scans every `LF_FIELDLIST` record in TPI for broken type-index references.
    def validate_tpi
      tpi = pdb.tpi_stream
      return [] unless tpi

      issues = []
      tpi.records.each do |rec|
        next unless rec.kind == :fieldlist

        fl = rec.payload
        fl.entries.each_with_index do |entry, idx|
          issue = check_fieldlist_entry(tpi, rec.type_index, idx, entry)
          issues << issue if issue
        end
      end
      issues
    end

    # Detects and repairs `LF_INDEX` continuation `LF_FIELDLIST` chunks affected by
    # the historical VC8 writer off-by-one type-index shift bug at chunk seams.
    #
    # When detected, every type index within the shifted slice is moved right by 1 slot
    # and the dropped first slot's type index is recovered from matching module symbol
    # records (e.g. `ClassName::methodName` `S_GPROC32` / `S_LPROC32`).
    def repair_split_fieldlists!
      tpi = pdb.tpi_stream
      return [] unless tpi

      owners = fieldlist_owner_map
      reports = []

      tpi.records.each do |rec|
        next unless rec.kind == :fieldlist

        fl = rec.payload
        next unless fl.entries.any? { |e| e.is_a?(CodeView::FieldList::IndexContinuation) }

        chain = []
        each_field_list_chunk(rec.type_index) do |chunk_ti, chunk_fl|
          chain << [chunk_ti, chunk_fl]
        end
        next if chain.length < 2

        owner = owners[rec.type_index]
        chain.each_with_index do |(chunk_ti, chunk_fl), depth|
          next if depth.zero? # Seam corruption starts in a continuation chunk
          next unless shifted_continuation_chunk?(tpi, chunk_fl)

          reports << repair_shifted_chunk!(tpi, chunk_ti, chunk_fl, owner)
        end
      end

      reports
    end

    private

    def raw_segment_offset_to_rva(segment, offset)
      orig_sections = pdb.section_headers_orig
      sections = (orig_sections && !orig_sections.empty?) ? orig_sections : pdb.section_headers
      if sections && !sections.empty?
        sect = sections[segment - 1]
        return sect.virtual_address + offset if sect
      end

      seg_map = pdb.dbi_stream&.segment_map
      return nil unless seg_map

      desc = seg_map.descriptors[segment - 1]
      return nil unless desc && desc.flags.is_group.zero?

      offset
    end

    def strip_nul(str)
      str ? str.delete_suffix("\x00".b) : "".b
    end

    def full_definition_index
      @full_def_cache ||= begin
        by_unique = {}
        by_name = {}
        pdb.tpi_stream.records.each do |rec|
          next unless %i[class structure union enum interface].include?(rec.kind)

          p = rec.payload
          next if p.forward_ref?

          if p.has_unique_name? && p.unique_name
            by_unique[[rec.kind, strip_nul(p.unique_name)]] ||= rec
          end
          by_name[[rec.kind, strip_nul(p.name)]] ||= rec
        end
        { by_unique: by_unique, by_name: by_name }
      end
    end

    # Maps head `LF_FIELDLIST` type index -> owning `TypeRecord`.
    def fieldlist_owner_map
      @fieldlist_owners ||= begin
        owners = {}
        pdb.tpi_stream.records.each do |rec|
          next unless %i[class structure union enum interface].include?(rec.kind)

          fl_ti = rec.payload.field_list
          owners[fl_ti] ||= rec if fl_ti && fl_ti != 0
        end
        owners
      end
    end

    def check_fieldlist_entry(tpi, fl_ti, idx, entry)
      case entry
      when CodeView::FieldList::OverloadedMethod
        target = tpi[entry.method_list]
        if target.nil? || target.kind != :methodlist
          return FieldListIssue.new(
            field_list_ti: fl_ti, entry_index: idx, entry_kind: :method,
            name: strip_nul(entry.name), referenced_ti: entry.method_list,
            actual_kind: target&.kind, reason: "LF_METHOD must point to LF_METHODLIST"
          )
        end
      when CodeView::FieldList::OneMethod
        target = tpi[entry.method_type]
        if target.nil? || !%i[mfunction procedure].include?(target.kind)
          return FieldListIssue.new(
            field_list_ti: fl_ti, entry_index: idx, entry_kind: :one_method,
            name: strip_nul(entry.name), referenced_ti: entry.method_type,
            actual_kind: target&.kind, reason: "LF_ONEMETHOD must point to LF_MFUNCTION or LF_PROCEDURE"
          )
        end
      when CodeView::FieldList::IndexContinuation
        target = tpi[entry.continuation_type]
        if target.nil? || target.kind != :fieldlist
          return FieldListIssue.new(
            field_list_ti: fl_ti, entry_index: idx, entry_kind: :index,
            name: nil, referenced_ti: entry.continuation_type,
            actual_kind: target&.kind, reason: "LF_INDEX must point to LF_FIELDLIST"
          )
        end
      when CodeView::FieldList::DataMember, CodeView::FieldList::StaticDataMember
        if entry.member_type >= TpiStream::TYPE_INDEX_BEGIN_MIN
          target = tpi[entry.member_type]
          if target.nil? || NON_VALUE_TYPE_KINDS.include?(target.kind)
            return FieldListIssue.new(
              field_list_ti: fl_ti, entry_index: idx, entry_kind: :member,
              name: strip_nul(entry.name), referenced_ti: entry.member_type,
              actual_kind: target&.kind, reason: "Member type cannot be internal record or missing"
            )
          end
        end
      end
      nil
    end

    def entry_type_ref(entry)
      case entry
      when CodeView::FieldList::OverloadedMethod then entry.method_list
      when CodeView::FieldList::OneMethod        then entry.method_type
      when CodeView::FieldList::DataMember,
           CodeView::FieldList::StaticDataMember then entry.member_type
      when CodeView::FieldList::BaseClass        then entry.base_type
      when CodeView::FieldList::NestedType,
           CodeView::FieldList::NestedTypeEx     then entry.nested_type
      when CodeView::FieldList::VFuncTab,
           CodeView::FieldList::VFuncOff         then entry.pointer_type
      end
    end

    def set_entry_type_ref!(entry, ti)
      case entry
      when CodeView::FieldList::OverloadedMethod then entry.method_list = ti
      when CodeView::FieldList::OneMethod        then entry.method_type = ti
      when CodeView::FieldList::DataMember,
           CodeView::FieldList::StaticDataMember then entry.member_type = ti
      when CodeView::FieldList::BaseClass        then entry.base_type = ti
      when CodeView::FieldList::NestedType,
           CodeView::FieldList::NestedTypeEx     then entry.nested_type = ti
      when CodeView::FieldList::VFuncTab,
           CodeView::FieldList::VFuncOff         then entry.pointer_type = ti
      end
    end

    def method_entries(chunk_fl)
      chunk_fl.entries.select do |e|
        e.is_a?(CodeView::FieldList::OneMethod) ||
          e.is_a?(CodeView::FieldList::OverloadedMethod)
      end
    end

    def shifted_continuation_chunk?(tpi, chunk_fl)
      methods = method_entries(chunk_fl)
      return false if methods.length < 2

      last_ref = entry_type_ref(methods.last)
      return false unless last_ref&.zero?

      has_mismatch = methods.any? { |e| !check_fieldlist_entry(tpi, 0, 0, e).nil? }
      return false unless has_mismatch

      # Verify that right-shifting method type indices (leaving DataMember/NestedType
      # untouched) makes every method `1..methods.length-1` valid.
      (1...methods.length).each do |k|
        shifted_ref = entry_type_ref(methods[k - 1])
        return false unless ref_valid_for_entry?(tpi, methods[k], shifted_ref)
      end

      true
    end

    def ref_valid_for_entry?(tpi, entry, ti)
      case entry
      when CodeView::FieldList::OverloadedMethod
        tpi[ti]&.kind == :methodlist
      when CodeView::FieldList::OneMethod
        %i[mfunction procedure].include?(tpi[ti]&.kind)
      when CodeView::FieldList::DataMember, CodeView::FieldList::StaticDataMember
        ti < TpiStream::TYPE_INDEX_BEGIN_MIN || !NON_VALUE_TYPE_KINDS.include?(tpi[ti]&.kind)
      else
        true
      end
    end

    def repair_shifted_chunk!(tpi, chunk_ti, chunk_fl, owner_rec)
      methods = method_entries(chunk_fl)

      # Right-shift method type indices in place (data members / nested types stay untouched)
      k = methods.length - 1
      while k >= 1
        set_entry_type_ref!(methods[k], entry_type_ref(methods[k - 1]))
        k -= 1
      end

      owner_name = owner_rec ? strip_nul(owner_rec.payload.name) : nil
      first_entry = methods[0]
      first_name = strip_nul(first_entry.name)
      recovered_ti = 0
      recovered_mod = nil

      if owner_name && !first_name.empty?
        recovered_ti, recovered_mod = recover_method_type_from_modules(tpi, owner_name, first_name, first_entry)
      end

      set_entry_type_ref!(first_entry, recovered_ti)

      remaining = []
      chunk_fl.entries.each_with_index do |e, idx|
        iss = check_fieldlist_entry(tpi, chunk_ti, idx, e)
        remaining << iss if iss
      end

      RepairReport.new(
        field_list_ti: chunk_ti,
        owner_ti: owner_rec&.type_index,
        owner_name: owner_name,
        shifted_entries: methods.length,
        recovered_first_name: first_name,
        recovered_first_ti: recovered_ti,
        recovered_from_module: recovered_mod,
        remaining_issues: remaining
      )
    end

    def recover_method_type_from_modules(tpi, class_name, method_name, entry)
      qualified = "#{class_name}::#{method_name}"
      pdb.load_all_modules!

      found_tis = []
      found_mod = nil
      pdb.module_streams.each_with_index do |mod, mod_idx|
        next unless mod

        mod.procedures.each do |sym|
          p = sym.payload
          next unless strip_nul(p.name) == qualified

          found_tis << p.type_index
          found_mod ||= mod_idx
        end
      end

      found_tis.uniq!
      return [0, nil] if found_tis.empty?

      if entry.is_a?(CodeView::FieldList::OneMethod)
        return [found_tis.first, found_mod]
      end

      if entry.is_a?(CodeView::FieldList::OverloadedMethod)
        ml_rec = tpi.records.find do |r|
          next unless r.kind == :methodlist

          ml_tis = r.payload.entries.map(&:method_type)
          found_tis.all? { |ti| ml_tis.include?(ti) }
        end
        return [ml_rec.type_index, found_mod] if ml_rec
      end

      [0, nil]
    end
  end
end
