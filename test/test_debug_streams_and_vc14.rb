# frozen_string_literal: true

require_relative "test_helper"
require "tempfile"

class TestDebugStreamsAndVc14 < Minitest::Test
  # Helper to encode compressed unsigned integers matching CodeView binary annotations.
  def pack_cuint(val)
    if val < 0x80
      [val].pack("C")
    elsif val < 0x4000
      [0x8000 | val].pack("n")
    else
      [0xC0000000 | val].pack("N")
    end
  end

  def pack_csint(val)
    encoded = val < 0 ? ((-val) << 1) | 1 : (val << 1)
    pack_cuint(encoded)
  end

  def test_msf_coalesced_and_fragmented_reads
    block_size = 64
    # 5 blocks of distinct bytes (b0..b4), stream split into contiguous run (b0,b1,b2) + fragmented (b4,b1)
    blocks_data = Array.new(5) { |i| ((i + 10) * 17 & 0xFF).chr.b * block_size }
    disk = blocks_data.join
    io = StringIO.new(disk, "rb")

    coalesced_io = PDB::MSF.read_stream(io, 150, block_size, [0, 1, 2])
    expected = blocks_data[0] + blocks_data[1] + blocks_data[2].byteslice(0, 22)
    assert_equal expected, coalesced_io.read

    frag_io = PDB::MSF.read_stream(io, 140, block_size, [4, 2, 3])
    expected_frag = blocks_data[4] + blocks_data[2] + blocks_data[3].byteslice(0, 12)
    assert_equal expected_frag, frag_io.read
  end

  def test_all_debug_header_streams_and_omap_resolver
    # Stream layout:
    # 0: old_dir (nil)
    # 1: Info
    # 2: TPI
    # 3: DBI
    # 4: nil (unused IPI)
    # 5: /names
    # 6: fpo
    # 7: exception
    # 8: fixup
    # 9: omap_to_src
    # 10: omap_from_src
    # 11: section_header
    # 12: token_rid_map
    # 13: xdata
    # 14: pdata
    # 15: new_fpo
    # 16: section_header_orig
    # 17: SymRecs (with S_GTHREAD32)
    # 18: Module 0 stream

    names_bytes = SyntheticPDB.build_name_stream(["src/inlined.cpp", "src/extra.cpp", "src/caller.cpp"])
    # /names offsets: "\x00" (0), "src/inlined.cpp\x00" (1), "src/extra.cpp\x00" (17), "src/caller.cpp\x00" (31)
    inlined_off = 1
    extra_off = 1 + "src/inlined.cpp\x00".bytesize
    caller_off = extra_off + "src/extra.cpp\x00".bytesize

    info_bytes = SyntheticPDB.build_info_stream(named: { "/names" => 5 }, feature_sigs: [20140508])
    tpi_bytes, = SyntheticPDB.build_tpi_stream([])

    # Stream 6: FPO_DATA (16B each)
    fpo_bytes = [
      0x1000, 0x40, 4, 2, 6 | (2 << 8) | (1 << 11) | (1 << 12) | (3 << 14),
      0x1100, 0x20, 0, 0, 2 | (0 << 8) | (0 << 11) | (0 << 12) | (0 << 14)
    ].pack("VVVvv VVVvv")

    # Stream 7: Exception (RUNTIME_FUNCTION 12B)
    exc_bytes = [0x5000, 0x5080, 0x9000].pack("VVV")

    # Stream 8: Fixup (XFIXUP_DATA 12B)
    fixup_bytes = [0x000A, 0x0001, 0x5010, 0x6000].pack("vvVV")

    # Stream 9 & 10: OMAP_TO_SRC & OMAP_FROM_SRC
    # Original VA of .text = 0x1000 (code size 0x100).
    # First half [0x1000, 0x1040) -> post-OMAP [0x5000, 0x5040)
    # Removed chunk [0x1040, 0x1060) -> unmapped (0xFFFFFFFF)
    # Second half [0x1060, 0x1100) -> post-OMAP [0x5200, 0x52A0)
    # Zero gap [0x5100, 0x5200) in omap_to_src -> unmapped (0)
    omap_from_src_bytes = [
      0x1000, 0x5000,
      0x1040, 0xFFFFFFFF,
      0x1060, 0x5200,
      0x1100, 0x0000
    ].pack("V*")

    omap_to_src_bytes = [
      0x5000, 0x1000,
      0x5040, 0xFFFFFFFF,
      0x5100, 0x0000,
      0x5200, 0x1060,
      0x52A0, 0xFFFFFFFF
    ].pack("V*")

    # Stream 11: post-OMAP section header (VA 0x5000); Stream 16: original section header (VA 0x1000)
    sec_post = [".text", 0x1000, 0x5000, 0x1000, 0x400, 0, 0, 0, 0, 0x60000020].pack("a8VVVVVVvvV")
    sec_orig = [".text", 0x1000, 0x1000, 0x1000, 0x400, 0, 0, 0, 0, 0x60000020].pack("a8VVVVVVvvV")

    # Stream 12: TokenRidMap
    token_rid_bytes = [0x06000001, 0x06000002, 0x02000005].pack("V*")

    # Stream 13: Xdata (DbgRvaVaBlobHeader 32B + raw data)
    xdata_payload = "\x01\x04\x02\x00".b
    xdata_bytes = [1, 32, xdata_payload.bytesize, 0x9000, 0x140000000, 0, 0].pack("VVVVQ<VV") + xdata_payload

    # Stream 14: Pdata (DbgRvaVaBlobHeader 36B with 4B skipped + 1 RUNTIME_FUNCTION)
    pdata_entry = [0x5200, 0x5250, 0x9004].pack("VVV")
    pdata_bytes = [1, 36, pdata_entry.bytesize, 0xA000, 0x140000000, 0, 0].pack("VVVVQ<VV") + "EXT4".b + pdata_entry

    # Stream 15: NewFPO (FRAMEDATA 32B)
    new_fpo_bytes = [0x5000, 0x40, 16, 8, 64, caller_off, 4, 24, 0x5].pack("V6v2V")

    # Stream 17: Global Symbol Records (S_GTHREAD32)
    sym_recs = SyntheticPDB.cv_rec(0x1113, [0x0074, 0x18, 2].pack("VVv") + "g_tls_counter\x00".b)

    # Stream 18: Module 0 symbols
    # Proc32 at seg=1 offset=0x10..0x90 (original VA 0x1010..0x1090; 0x1010 -> 0x5010, 0x1060 -> 0x5200)
    proc_rec = SyntheticPDB.cv_rec(
      0x1110,
      [0, 0, 0, 0x80, 0, 0x80, 0x0074, 0x0010, 1, 0].pack("VVVVVVVVvC") + "outer_fn\x00".b
    )
    # InlineSite inside outer_fn (inlinee_id = 0x2001): base=4, offset +4 => +8 (orig 0x1018), len 6 -> orig 0x1018,
    # then delta +0x54 => 0x5c from proc_start=0x10 => sec_offset 0x6c (orig VA 0x106c -> post-OMAP 0x520c)
    ba = pack_cuint(3) + pack_cuint(8) +                          # change_code_offset(8)
         pack_cuint(12) + pack_cuint(6) + pack_cuint(0x54) +      # change_code_length_and_code_offset(len=6, delta=0x54)
         [0].pack("C")
    inlinesite_rec = SyntheticPDB.cv_rec(0x114d, [0, 0, 0x2001].pack("VVV") + ba)
    inlinesite_end = SyntheticPDB.cv_rec(0x114e, "".b)
    end_rec = SyntheticPDB.cv_rec(0x0006, "".b)
    mod_syms = [4].pack("V") + proc_rec + inlinesite_rec + inlinesite_end + end_rec

    # C13 subsections for Module 0
    chk0 = [inlined_off, 16, 1].pack("VCC") + ("\xAA".b * 16) # offset 0
    chk1 = [caller_off, 16, 1].pack("VCC") + ("\xBB".b * 16)  # offset 24 (aligned)
    chk_data = SyntheticPDB.align4(chk0) + SyntheticPDB.align4(chk1)
    chk_sub = SyntheticPDB.c13_subsection(0x00f4, chk_data)

    # LINES fragment covering split OMAP regions: offset +0 (0x1010 -> 0x5010) and +0x50 (0x1060 -> 0x5200)
    line_frag_hdr = [0x0010, 1, 0, 0x80].pack("VvvV")
    ln1 = [0x00, 100 | (1 << 31)].pack("VV")
    ln2 = [0x50, 105 | (1 << 31)].pack("VV")
    line_blk = [24, 2, 12 + 16].pack("VVV") + ln1 + ln2
    lines_sub = SyntheticPDB.c13_subsection(0x00f2, line_frag_hdr + line_blk)

    # INLINEELINES (sig 0) mapping 0x2001 -> file checksum offset 0 ("src/inlined.cpp") line 10
    inl_sub = SyntheticPDB.c13_subsection(0x00f6, [0, 0x2001, 0, 10].pack("VVVV"))

    c13_bytes = chk_sub + lines_sub + inl_sub
    mod_stream_bytes = mod_syms + c13_bytes

    # DBI stream
    sc0 = [1, 0, 0x0010, 0x80, 0x60000020, 0, 0, 0, 0].pack("vv l< V V vv VV")
    modi0 = SyntheticPDB.align4(
      [0].pack("V") + sc0 + [0x0001, 18, mod_syms.bytesize, 0, c13_bytes.bytesize, 1, 0, 0, 0, 0].pack("vvVVVvvVVV") +
      "mod0.obj\x00mod0.obj\x00".b
    )
    dbg_hdr = [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16].pack("v11")
    dbi_hdr = [
      -1, 19990903, 1,
      0xFFFF, 0x8100, 0xFFFF, 0, 17, 0,
      modi0.bytesize, 0, 0, 0, 0, 0, dbg_hdr.bytesize, 0, 0, 0x8664, 0
    ].pack("l<VV vvvvvv VVVVVVVV vv V")
    dbi_bytes = dbi_hdr + modi0 + dbg_hdr

    raw_pdb = SyntheticPDB.build_msf(
      [
        nil, info_bytes, tpi_bytes, dbi_bytes, nil, names_bytes,
        fpo_bytes, exc_bytes, fixup_bytes, omap_to_src_bytes, omap_from_src_bytes,
        sec_post, token_rid_bytes, xdata_bytes, pdata_bytes, new_fpo_bytes, sec_orig,
        sym_recs, mod_stream_bytes
      ],
      block_size: 512
    )
    pdb = PDB::File.load(StringIO.new(raw_pdb, "rb"))

    # Global S_GTHREAD32
    gthread = pdb.symbol_records.records.first
    assert_equal :s_gthread32, gthread.kind
    assert_equal "g_tls_counter".b, gthread.payload.name
    assert_equal 2, gthread.payload.segment

    # DbgHeader optional streams
    assert_equal 2, pdb.fpo_stream.entries.length
    assert_equal :nonfpo, pdb.fpo_stream.entries[0].flags.frame_type
    assert_equal true, pdb.fpo_stream.entries[0].flags.has_seh
    assert_equal true, pdb.fpo_stream.entries[0].flags.has_seh?
    assert_equal true, pdb.fpo_stream.entries[0].flags.use_bp?
    assert_equal :fpo, pdb.fpo_stream.entries[1].flags.frame_type
    assert_equal false, pdb.fpo_stream.entries[1].flags.has_seh

    assert_equal 1, pdb.exception_stream.entries.length
    assert_equal 0x5000, pdb.exception_stream.entries[0].begin_address

    assert_equal 1, pdb.fixup_stream.entries.length
    assert_equal 0x6000, pdb.fixup_stream.entries[0].rva_target

    assert_equal [0x06000001, 0x06000002, 0x02000005], pdb.token_rid_map.rids

    assert_equal 32, pdb.xdata_stream.header.header_size
    assert_equal xdata_payload, pdb.xdata_stream.data
    assert_equal 36, pdb.pdata_stream.header.header_size
    assert_equal 0x5200, pdb.pdata_stream.entries[0].begin_address

    assert_equal 1, pdb.new_fpo_stream.entries.length
    assert_equal true, pdb.new_fpo_stream.entries[0].flags.has_seh
    assert_equal false, pdb.new_fpo_stream.entries[0].flags.has_eh
    assert_equal true, pdb.new_fpo_stream.entries[0].flags.is_function_start
    assert_equal true, pdb.new_fpo_stream.entries[0].flags.is_function_start?

    assert_equal 0x5000, pdb.section_headers.first.virtual_address
    assert_equal 0x1000, pdb.section_headers_orig.first.virtual_address

    # OMAP boundary checks
    omap_from = pdb.omap_from_src
    assert_nil omap_from.translate(0x0FFF)
    assert_equal 0x5000, omap_from.translate(0x1000)
    assert_equal 0x5020, omap_from.translate(0x1020)
    assert_nil omap_from.translate(0x1040)
    assert_equal 0x5210, omap_from.translate(0x1070)
    assert_nil omap_from.translate(0x1100)

    # Resolver OMAP integration
    res = pdb.resolver
    assert_equal 0x1010, res.segment_offset_to_rva(1, 0x0010, omap: false)
    assert_equal 0x5010, res.segment_offset_to_rva(1, 0x0010)
    assert_equal 0x5200, res.segment_offset_to_rva(1, 0x0060)
    assert_nil res.segment_offset_to_rva(1, 0x0045)
    assert_equal 0x1070, res.omap_to_src(0x5210)
    assert_nil res.omap_to_src(0x5150)

    hit = res.find_procedure_at_rva(0x5210)
    refute_nil hit
    assert_equal "outer_fn".b, hit[:symbol].payload.name
    assert_equal 0x5010, hit[:start_rva]
    assert_equal 0x1010, hit[:original_rva]
    assert_nil res.find_procedure_at_rva(0x5050)

    # Split OMAP lines_for_module
    lines = res.lines_for_module(0)
    assert_equal 2, lines.length
    assert_equal 0x5010, lines[0][:rva]
    assert_equal 0x5200, lines[1][:rva]

    # Inline lines with OMAP
    inlines = res.inline_lines_for_module(0)
    assert_equal 2, inlines.length
    assert_equal "src/inlined.cpp", inlines[0][:file]
    assert_equal 0x5018, inlines[0][:rva]
    assert_equal 10, inlines[0][:line]
    assert_equal 0x520C, inlines[1][:rva]
    assert_equal 6, inlines[1][:length]
  end

  def test_all_new_vc14_symbols_and_binary_annotations
    records_bytes = [
      # S_LTHREAD32 (0x1112)
      SyntheticPDB.cv_rec(0x1112, [0x0075, 0x40, 3].pack("VVv") + "l_tls\x00".b),
      # S_EXPORT (0x1138): constant=1, data=1, private=1 => 0x07
      SyntheticPDB.cv_rec(0x1138, [7, 0x0007].pack("vv") + "ExportedSym\x00".b),
      # S_FRAMECOOKIE (0x113a): xor_sp (1)
      SyntheticPDB.cv_rec(0x113a, [-16, 335, 1, 0x02].pack("l<vCC")),
      # S_DEFRANGE (0x113f) + 1 gap
      SyntheticPDB.cv_rec(0x113f, [99, 0x100, 1, 0x20, 4, 2].pack("VVvvvv")),
      # S_DEFRANGE_SUBFIELD (0x1140) + 1 gap
      SyntheticPDB.cv_rec(0x1140, [88, 12, 0x110, 1, 0x18, 2, 4].pack("VVVvvvv")),
      # S_DEFRANGE_REGISTER (0x1141) + 1 gap
      SyntheticPDB.cv_rec(0x1141, [330, 0x0001, 0x200, 1, 0x10, 8, 4].pack("vvVvvvv")),
      # S_DEFRANGE_FRAMEPOINTER_REL (0x1142)
      SyntheticPDB.cv_rec(0x1142, [-32, 0x300, 1, 0x30].pack("l<Vvv")),
      # S_DEFRANGE_SUBFIELD_REGISTER (0x1143): offset_in_parent=24 + 1 gap
      SyntheticPDB.cv_rec(0x1143, [331, 0, 24, 0x400, 1, 0x12, 6, 2].pack("vvVVvvvv")),
      # S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE (0x1144)
      SyntheticPDB.cv_rec(0x1144, [-48].pack("l<")),
      # S_DEFRANGE_REGISTER_REL (0x1145): spilled_udt_member=1, offset_parent=16 => 1 | (16 << 4) = 0x0101
      SyntheticPDB.cv_rec(0x1145, [335, 0x0101, 64, 0x500, 1, 0x14, 1, 3].pack("vvl<Vvvvv")),
      # S_CALLEES (0x115a) without invocations
      SyntheticPDB.cv_rec(0x115a, [2, 0x1001, 0x1002].pack("VVV")),
      # S_CALLEES (0x115a) with invocations
      SyntheticPDB.cv_rec(0x115a, [2, 0x1003, 0x1004, 11, 22].pack("V5")),
      # S_CALLERS (0x115b)
      SyntheticPDB.cv_rec(0x115b, [1, 0x1005, 7].pack("VVV")),
      # S_HEAPALLOCSITE (0x115e)
      SyntheticPDB.cv_rec(0x115e, [0x1234, 1, 5, 0x1050].pack("VvvV")),
      # S_INLINEES (0x1168)
      SyntheticPDB.cv_rec(0x1168, [2, 0x2001, 0x2002].pack("VVV"))
    ]

    # S_INLINESITE2 (0x115d) exercising ALL opcodes 1..13 + 1/2/4-byte uints + signed deltas
    ba_all = "".b
    ba_all << pack_cuint(2) << pack_cuint(0x10)                 # change_code_offset_base(0x10)
    ba_all << pack_cuint(5) << pack_cuint(0x4000)               # change_file(0x4000 -> 4-byte cuint)
    ba_all << pack_cuint(8) << pack_cuint(1)                    # change_range_kind(1)
    ba_all << pack_cuint(7) << pack_cuint(2)                    # change_line_end_delta(2)
    ba_all << pack_cuint(9) << pack_cuint(5)                    # change_column_start(5)
    ba_all << pack_cuint(13) << pack_cuint(20)                  # change_column_end(20)
    ba_all << pack_cuint(1) << pack_cuint(0x120)                # code_offset(0x120 -> 2-byte cuint) -> emits at 0x130
    ba_all << pack_cuint(4) << pack_cuint(4)                    # change_code_length(4) -> sets prev length=4
    ba_all << pack_cuint(6) << pack_csint(-2)                   # change_line_offset(-2)
    ba_all << pack_cuint(10) << pack_csint(-3)                  # change_column_end_delta(-3 -> 17)
    ba_all << pack_cuint(11) << pack_cuint((3 << 4) | 10)       # code+=10, line += -(3>>1)=-1 => offset 0x13a
    ba_all << pack_cuint(12) << pack_cuint(6) << pack_cuint(12) # len=6, delta=12 => offset 0x146
    ba_all << "\x00".b
    records_bytes << SyntheticPDB.cv_rec(0x115d, [0, 0x40, 0x2001, 9].pack("VVVV") + ba_all)

    stream = ([4].pack("V") + records_bytes.join)
    syms = PDB::CodeView::SymbolParser.parse_stream(StringIO.new(stream, "rb"), skip_signature: true)
    assert_equal 16, syms.length
    assert syms.none? { |s| s.payload.is_a?(PDB::CodeView::SymbolPayloads::UnknownSymbol) }

    by_kind = syms.each_with_object({}) { |s, h| (h[s.kind] ||= []) << s.payload }

    assert_equal "l_tls".b, by_kind[:s_lthread32][0].name
    assert_equal 7, by_kind[:s_export][0].ordinal
    assert_equal true, by_kind[:s_export][0].flags.private
    assert_equal true, by_kind[:s_export][0].flags.private?
    assert_equal false, by_kind[:s_export][0].flags.forwarder
    assert_equal :xor_sp, by_kind[:s_framecookie][0].cookie_type
    assert_equal 335, by_kind[:s_framecookie][0].register

    assert_equal 99, by_kind[:s_defrange][0].program
    assert_equal 4, by_kind[:s_defrange][0].gaps[0].gap_start_offset
    assert_equal 12, by_kind[:s_defrange_subfield][0].offset_in_parent
    assert_equal true, by_kind[:s_defrange_register][0].attr.maybe
    assert_equal true, by_kind[:s_defrange_register][0].attr.maybe?
    assert_equal(-32, by_kind[:s_defrange_framepointer_rel][0].offset)
    assert_equal 24, by_kind[:s_defrange_subfield_register][0].offset_in_parent
    assert_equal(-48, by_kind[:s_defrange_framepointer_rel_full_scope][0].offset)
    reg_rel = by_kind[:s_defrange_register_rel][0]
    assert_equal true, reg_rel.flags.spilled_udt_member
    assert reg_rel.spilled_udt_member?
    assert_equal 16, reg_rel.flags.offset_parent
    assert_equal 16, reg_rel.offset_in_parent
    assert_equal 64, reg_rel.base_pointer_offset

    assert_equal [0x1001, 0x1002], by_kind[:s_callees][0].funcs
    assert_empty by_kind[:s_callees][0].invocations
    assert_equal [11, 22], by_kind[:s_callees][1].invocations
    assert_equal [0x1005], by_kind[:s_callers][0].funcs
    assert_equal [7], by_kind[:s_callers][0].invocations
    assert_equal 0x1234, by_kind[:s_heapallocsite][0].call_site_offset
    assert_equal 5, by_kind[:s_heapallocsite][0].call_instruction_size
    assert_equal [0x2001, 0x2002], by_kind[:s_inlinees][0].funcs

    site2 = by_kind[:s_inlinesite2][0]
    assert_equal 9, site2.invocations
    lines = site2.line_entries(parent_code_offset: 0, file_id: 0, start_line: 100)
    assert_equal 3, lines.length
    assert_equal({ offset: 0x130, length: 4, file_id: 0x4000, line: 100, end_line: 102, statement: true, start_column: 5, end_column: 20 }, lines[0])
    assert_equal({ offset: 0x13A, length: 12, file_id: 0x4000, line: 97, end_line: 99, statement: true, start_column: 5, end_column: 17 }, lines[1])
    assert_equal({ offset: 0x146, length: 6, file_id: 0x4000, line: 97, end_line: 99, statement: true, start_column: 5, end_column: 17 }, lines[2])
  end

  def test_all_remaining_c13_subsections
    # 0x00F1: DEBUG_S_SYMBOLS
    c13_sym_data = SyntheticPDB.cv_rec(0x1108, [0x0074].pack("V") + "MyTypedef\x00".b)
    sub_syms = SyntheticPDB.c13_subsection(0x00f1, c13_sym_data)

    # 0x00F5: DEBUG_S_FRAMEDATA
    fd_data = [0x1000, 0x1020, 0x30, 8, 4, 32, 0, 2, 16, 0x4].pack("V7v2V")
    sub_fd = SyntheticPDB.c13_subsection(0x00f5, fd_data)

    # 0x00F6: DEBUG_S_INLINEELINES signature 1 (extra_files)
    inl_ex_data = [1, 0x3001, 0, 50, 2, 24, 48].pack("V*")
    sub_inl_ex = SyntheticPDB.c13_subsection(0x00f6, inl_ex_data)

    # 0x00F7: DEBUG_S_CROSSSCOPEIMPORTS
    csi_data = [12, 2, 0x1001, 0x1002, 28, 1, 0x1003].pack("V*")
    sub_csi = SyntheticPDB.c13_subsection(0x00f7, csi_data)

    # 0x00F8: DEBUG_S_CROSSSCOPEEXPORTS
    cse_data = [0x1001, 0x9001, 0x1002, 0x9002].pack("V*")
    sub_cse = SyntheticPDB.c13_subsection(0x00f8, cse_data)

    raw_c13 = sub_syms + sub_fd + sub_inl_ex + sub_csi + sub_cse
    subs = PDB::CodeView::DebugSubsections.parse_stream(StringIO.new(raw_c13, "rb"))
    assert_equal 5, subs.length
    assert subs.none? { |s| s.payload.is_a?(PDB::CodeView::DebugSubsections::UnknownSubsection) }

    assert_equal :s_udt, subs[0].payload.records.first.kind
    assert_equal "MyTypedef".b, subs[0].payload.records.first.payload.name
    assert_equal subs[0].payload.records.first, subs[0].payload.at_offset(0)

    assert_equal 0x1000, subs[1].payload.rva_base
    assert_equal true, subs[1].payload.entries[0].flags.is_function_start
    assert_equal true, subs[1].payload.entries[0].flags.is_function_start?

    inl_ex = subs[2].payload
    assert inl_ex.extra_files?
    assert_equal [24, 48], inl_ex.at_inlinee(0x3001).extra_files

    assert_equal [0x1001, 0x1002], subs[3].payload.entries[0].imports
    assert_equal [0x1003], subs[3].payload.entries[1].imports

    assert_equal 0x9002, subs[4].payload.entries[1].global_id
  end

  def test_string_input_loaders_and_file_checksums_edge_cases
    # FileChecksumsSubsection as a PDB::Structure (padded and unpadded trailing entry)
    e0 = [10, 3, 1].pack("VCC") + "abc".b # 9 bytes -> padded to 12
    e1 = [20, 1, 2].pack("VCC") + "x".b   # 7 bytes at offset 12 -> unpadded final entry
    chk_sub = PDB::CodeView::DebugSubsections::FileChecksumsSubsection.load(e0 + "\x00\x00\x00".b + e1)
    assert_equal 2, chk_sub.entries.length
    assert_equal 0, chk_sub.entries[0].entry_offset
    assert_equal 12, chk_sub.entries[1].entry_offset
    assert_equal "abc".b, chk_sub.at_offset(0).checksum_bytes
    assert_equal "x".b, chk_sub.at_offset(12).checksum_bytes
    assert_empty PDB::CodeView::DebugSubsections::FileChecksumsSubsection.load("".b).entries

    # Direct String input (no StringIO) across all loader/parser APIs
    sym_data = SyntheticPDB.cv_rec(0x1108, [0x0074].pack("V") + "AliasInt\x00".b)
    assert_equal 1, PDB::CodeView::SymbolParser.parse_stream(sym_data).length
    assert_equal 1, PDB::SymbolRecordStream.load(sym_data).records.length

    c13_data = SyntheticPDB.c13_subsection(0x00f3, "note\x00".b)
    assert_equal 1, PDB::CodeView::DebugSubsections.parse_stream(c13_data).length

    mod_info = PDB::DbiStream::ModuleInfo.new
    mod_info.symbol_byte_size = 4 + sym_data.bytesize
    mod_info.c11_lines_byte_size = 0
    mod_info.c13_lines_byte_size = c13_data.bytesize
    mod_stream = PDB::ModuleStream.load(([4].pack("V") + sym_data + c13_data), mod_info)
    assert_equal 1, mod_stream.symbols.length
    assert_equal 1, mod_stream.c13_subsections.length

    tpi_hdr = PDB::TpiStream::Header.new
    tpi_hdr.hash_value_buffer_offset = 4
    tpi_hdr.hash_value_buffer_length = 8
    tpi_hdr.hash_key_size = 4
    tpi_hdr.index_offset_buffer_offset = 12
    tpi_hdr.index_offset_buffer_length = 16
    tpi_hdr.hash_adj_buffer_offset = 28
    adj_blob = SyntheticPDB.build_hash_table([[7, 0x1002, 1]], capacity: 4)
    tpi_hdr.hash_adj_buffer_length = adj_blob.bytesize
    hs_blob = "JUNK".b + [0x12345678, 0x9ABCDEF0].pack("V2") + [0x1000, 0, 0x1010, 64].pack("V4") + adj_blob + "TAIL".b

    [hs_blob, StringIO.new(hs_blob, "rb")].each do |hs_src|
      hs = PDB::TpiStream::HashStream.load(hs_src, tpi_hdr)
      assert_equal [0x12345678, 0x9ABCDEF0], hs.hash_values
      assert_equal [0x1000, 0x1010], hs.index_offsets.map(&:type_index)
      assert_equal [0, 64], hs.index_offsets.map(&:offset)
      assert_equal({ 7 => 0x1002 }, hs.hash_adjustments.to_h)
    end

    # FieldList.load with offset and limit on String
    fl_m0 = [0x150d, 0x0003, 0x0074].pack("vvV") + SyntheticPDB.pack_leaf_int(0) + "a\x00".b
    fl_m1 = [0x150d, 0x0003, 0x0075].pack("vvV") + SyntheticPDB.pack_leaf_int(4) + "b\x00".b
    fl_buf = "SKIP".b + fl_m0 + fl_m1
    fl_slice = PDB::CodeView::FieldList.load(fl_buf, offset: 4, limit: fl_m0.bytesize)
    assert_equal ["a"], fl_slice.entries.map(&:name)

    # Resolver SegmentMap fallback when no COFF section headers exist (is_group boolean flag)
    seg_map_bytes = [2, 2,
                     0x010D, 0, 0, 1, 0xFFFF, 0xFFFF, 0, 0x1000,
                     0x050D, 0, 0, 2, 0xFFFF, 0xFFFF, 0, 0x1000].pack("vv vvvvvvVV vvvvvvVV")
    dbi_hdr_seg = [
      -1, 19990903, 1, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0,
      0, 0, seg_map_bytes.bytesize, 0, 0, 0, 0, 0, 0, 0x014c, 0
    ].pack("l<VVvvvvvvVVVVVVVVvvV")
    tpi_bytes, = SyntheticPDB.build_tpi_stream([])
    raw_pdb = SyntheticPDB.build_msf([nil, SyntheticPDB.build_info_stream, tpi_bytes, dbi_hdr_seg + seg_map_bytes], block_size: 512)
    pdb = PDB::File.load(raw_pdb)
    assert_equal 0, pdb.tpi_stream.type_count
    assert_equal [], pdb.section_headers
    assert_equal [], pdb.section_headers_orig
    assert_equal 0x42, pdb.resolver.segment_offset_to_rva(1, 0x42)
    assert_nil pdb.resolver.segment_offset_to_rva(2, 0x42)
  end

  def test_lazy_msf_lazy_indexed_tpi_and_zero_copy_records
    # Build 4 TPI records (0x1000..0x1003) with a checkpoint table at [0x1000, 0x1002]
    r0 = SyntheticPDB.cv_rec(0x1201, [0].pack("V"))                                                   # LF_ARGLIST ()
    r1 = SyntheticPDB.cv_rec(0x1008, [0x0074, 0, 0, 0, 0x1000].pack("VCCvV"))                         # LF_PROCEDURE
    r2 = SyntheticPDB.cv_rec(0x1203, "".b)                                                            # LF_FIELDLIST (empty)
    r3 = SyntheticPDB.cv_rec(0x1505, [0, 0, 0x1002, 0, 0].pack("vvVVV") + "\x00\x00LazyBox\x00".b)    # LF_STRUCTURE LazyBox
    recs = [r0, r1, r2, r3]
    off_1002 = r0.bytesize + r1.bytesize
    tpi_bytes, hash_bytes = SyntheticPDB.build_tpi_stream(
      recs,
      hash_stream_index: 5,
      hash_offsets: [[0x1000, 0], [0x1002, off_1002]],
      hash_values: [1, 2, 3, 4]
    )
    info_bytes = SyntheticPDB.build_info_stream(named: { "/names" => 6 })
    names_bytes = SyntheticPDB.build_name_stream(["lazy.cpp"])
    raw_pdb = SyntheticPDB.build_msf(
      [nil, info_bytes, tpi_bytes, nil, nil, hash_bytes, names_bytes],
      block_size: 512
    )

    # 1. Lazy MSF stream loading even after File.open without a block returns
    Tempfile.create(["lazy_pdb", ".pdb"], binmode: true) do |tf|
      tf.write(raw_pdb)
      tf.flush
      pdb = PDB::File.open(tf.path)

      assert_kind_of PDB::MSF::StreamList, pdb.streams
      assert_equal false, pdb.streams.loaded?(1)
      assert_equal false, pdb.streams.loaded?(2)
      assert_equal false, pdb.streams.loaded?(5)
      assert_equal false, pdb.streams.loaded?(6)
      assert_equal tpi_bytes.bytesize, pdb.stream_size(2)
      assert_equal false, pdb.streams.loaded?(2)

      # Accessing TPI loads streams 2 & 5 lazily from closed-file path; /names (6) remains unloaded
      tpi = pdb.tpi_stream
      assert_equal true, pdb.streams.loaded?(2)
      assert_equal true, pdb.streams.loaded?(5)
      assert_equal false, pdb.streams.loaded?(6)
      assert_equal 4, tpi.type_count

      # 2. Lazy TpiStream#verify_index_offsets and checkpointed TpiStream#[] without materializing @records
      assert_empty tpi.verify_index_offsets
      refute tpi.instance_variable_defined?(:@records)

      rec = tpi[0x1003]
      refute tpi.instance_variable_defined?(:@records)
      assert_equal :structure, rec.kind
      assert_equal "LazyBox", rec.payload.name
      # Payload decoded zero-copy without slicing @raw_data; calling raw_data lazily slices it
      refute rec.instance_variable_defined?(:@raw_data)
      assert_equal r3.byteslice(4, r3.bytesize - 4), rec.raw_data

      # Materializing tpi.records preserves object identity with cached lazy lookups
      all_recs = tpi.records
      assert_equal 4, all_recs.length
      assert_same rec, all_recs[3]
      assert_same rec, tpi[0x1003]
    end

    # Bad index offset checkpoint caught in lazy mode without materializing @records
    bad_tpi_bytes, bad_hash_bytes = SyntheticPDB.build_tpi_stream(
      recs,
      hash_stream_index: 5,
      hash_offsets: [[0x1000, 0], [0x1002, off_1002 + 4], [0x9999, 100]],
      hash_values: [1, 2, 3, 4]
    )
    bad_tpi = PDB::TpiStream.load(bad_tpi_bytes)
    bad_tpi.hash_stream = PDB::TpiStream::HashStream.load(bad_hash_bytes, bad_tpi.header)
    mismatches = bad_tpi.verify_index_offsets
    refute bad_tpi.instance_variable_defined?(:@records)
    assert_equal 2, mismatches.length
    assert_equal({ entry_index: 1, type_index: 0x1002, stored_offset: off_1002 + 4, actual_offset: off_1002 }, mismatches[0])
    assert_equal({ entry_index: 2, type_index: 0x9999, stored_offset: 100, actual_offset: nil }, mismatches[1])

    # 3. Zero-copy SymbolRecord & DebugSubsections::Subsection (including misaligned FileChecksumsSubsection)
    sym_blob = SyntheticPDB.cv_rec(0x110e, [0x0003, 0x0040, 1].pack("VVv") + "zero_sym\x00".b)
    sym_recs = PDB::CodeView::SymbolParser.parse_stream("PAD".b + sym_blob, offset: 3)
    assert_equal 1, sym_recs.length
    assert_equal "zero_sym", sym_recs[0].payload.name
    refute sym_recs[0].instance_variable_defined?(:@raw_data)
    assert_equal sym_blob.byteslice(4, sym_blob.bytesize - 4), sym_recs[0].raw_data

    chk_e0 = [10, 2, 1].pack("VCC") + "ab".b
    chk_e1 = [20, 2, 2].pack("VCC") + "cd".b
    chk_sub_bytes = SyntheticPDB.c13_subsection(0x00f4, SyntheticPDB.align4(chk_e0) + chk_e1)
    # Offset by 1 byte so data_offset is intentionally unaligned (% 4 != 0)
    subs = PDB::CodeView::DebugSubsections.parse_stream("\x99".b + chk_sub_bytes, offset: 1)
    assert_equal 1, subs.length
    chk_payload = subs[0].payload
    assert_equal 2, chk_payload.entries.length
    assert_equal "cd", chk_payload.at_offset(8).checksum_bytes
  end
end
