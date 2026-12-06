# frozen_string_literal: true

require_relative "test_helper"

class TestDbiAndSymbols < Minitest::Test
  def build_full_synthetic_pdb
    # Stream indices:
    # 0: old_dir
    # 1: Info
    # 2: TPI
    # 3: DBI
    # 4: nil (unused IPI)
    # 5: GSI
    # 6: PSI
    # 7: SymRecs
    # 8: /names
    # 9: DbgHdr SectionHeaders
    # 10: Module 0 stream

    names_bytes = SyntheticPDB.build_name_stream(["src/widget.cpp", "src/helper.cpp"])
    info_bytes = SyntheticPDB.build_info_stream(named: { "/names" => 8 }, feature_sigs: [20140508])

    # TPI: empty minimal header (56 bytes)
    tpi_bytes, = SyntheticPDB.build_tpi_stream([])

    # Global Symbol Records (Stream 7): S_PUB32 + S_PROCREF + S_CONSTANT + S_UDT
    pub_rec = SyntheticPDB.cv_rec(0x110e, [0x0003, 0x0020, 1].pack("VVv") + "public_func\x00".b)
    ref_rec = SyntheticPDB.cv_rec(0x1125, [0xABCD1234, 4, 1].pack("VVv") + "widget_fn\x00".b)
    const_rec = SyntheticPDB.cv_rec(0x1107, [0x0074].pack("V") + SyntheticPDB.pack_leaf_int(7) + "MAX_ITEMS\x00".b)
    sym_recs = pub_rec + ref_rec + const_rec

    # GSI (Stream 5): 2 HRs (1-based offsets into Stream 7)
    off_pub = 0
    off_ref = pub_rec.bytesize
    hrs = [off_pub + 1, 1, off_ref + 1, 1].pack("V4")
    bitmap = Array.new(129, 0)
    bitmap[0] = 0x3 # bits 0 and 1 set -> 2 bucket offsets
    gsi_buckets = (bitmap + [0, 8]).pack("V*")
    gsi_hdr = [0xFFFFFFFF, 0xF12F091A, hrs.bytesize, gsi_buckets.bytesize].pack("V4")
    gsi_bytes = gsi_hdr + hrs + gsi_buckets

    # PSI (Stream 6): 1 public HR + addr_map [off_pub]
    psi_hrs = [off_pub + 1, 1].pack("VV")
    psi_bitmap = Array.new(129, 0)
    psi_bitmap[0] = 0x1
    psi_buckets = (psi_bitmap + [0]).pack("V*")
    psi_gsi_hdr = [0xFFFFFFFF, 0xF12F091A, psi_hrs.bytesize, psi_buckets.bytesize].pack("V4")
    psi_gsi = psi_gsi_hdr + psi_hrs + psi_buckets
    addr_map = [off_pub].pack("V")
    psi_hdr = [psi_gsi.bytesize, addr_map.bytesize, 0, 0, 0, 0, 0, 0].pack("VVVVvvVV")
    psi_bytes = psi_hdr + psi_gsi + addr_map

    # Module 0 Stream (Stream 10):
    # - 4-byte signature (4)
    # - S_GPROC32 (at offset 4 -> matches ref_rec.symbol_offset = 4!) + S_FRAMEPROC + S_REGREL32 + S_COMPILE2 + S_END
    proc_body = [0, 0, 0, 0x40, 4, 0x38, 0x0074, 0x0020, 1, 0].pack("VVVVVVVVvC") + "widget_fn\x00".b
    proc_rec = SyntheticPDB.cv_rec(0x1110, proc_body)
    frame_rec = SyntheticPDB.cv_rec(0x1012, [16, 0, 0, 4, 0, 0, 0].pack("VVVVVvV"))
    regrel_rec = SyntheticPDB.cv_rec(0x1111, [-8, 0x0074, 4].pack("l<Vv") + "local_x\x00".b)
    compile2_rec = SyntheticPDB.cv_rec(
      0x1116,
      [0x01, 0xD0, 19, 0, 100, 19, 0, 100].pack("Vv6") + "TestCC\x00cwd\x00/work\x00\x00".b
    )
    end_rec = SyntheticPDB.cv_rec(0x0006, "".b)
    mod_syms = [4].pack("V") + proc_rec + frame_rec + regrel_rec + compile2_rec + end_rec

    # C13 subsections: FILECHKSMS + LINES (with columns flag=1) + STRINGTABLE
    md5_digest = Digest::MD5.digest("int main() {}")
    # offset into /names string_buffer: "\x00src/widget.cpp\x00" -> offset 1
    chk_entry = [1, 16, 1].pack("VCC") + md5_digest
    chk_sub = SyntheticPDB.c13_subsection(0x00f4, SyntheticPDB.align4(chk_entry))

    line_frag_hdr = [0x0020, 1, 1, 0x10].pack("VvvV") # flags=1 => has columns
    # Line block: file_checksum_offset=0, num_lines=2, block_byte_size=12 + 2*8 + 2*4 = 36
    ln1 = [0x00, 42 | (1 << 31)].pack("VV")
    ln2 = [0x08, 43 | (1 << 31)].pack("VV")
    col1 = [4, 20].pack("vv")
    col2 = [4, 15].pack("vv")
    line_blk = [0, 2, 12 + 16 + 8].pack("VVV") + ln1 + ln2 + col1 + col2
    lines_sub = SyntheticPDB.c13_subsection(0x00f2, line_frag_hdr + line_blk)

    strtab_sub = SyntheticPDB.c13_subsection(0x00f3, "inline_note\x00".b)
    c13_bytes = chk_sub + lines_sub + strtab_sub
    mod_stream_bytes = mod_syms + c13_bytes

    # Section Headers (Stream 9): 1 section (.text at VA 0x1000)
    sec_hdr = [".text", 0x1000, 0x1000, 0x1000, 0x400, 0, 0, 0, 0, 0x60000020].pack("a8VVVVVVvvV")

    # DBI Stream (Stream 3)
    sc0 = [1, 0, 0x0020, 0x40, 0x60000020, 0, 0, 0x1111, 0x2222].pack("vv l< V V vv VV")
    modi0 = SyntheticPDB.align4(
      [0].pack("V") + sc0 + [0x0001, 10, mod_syms.bytesize, 0, c13_bytes.bytesize, 1, 0, 0, 0, 0].pack("vvVVVvvVVV") +
      "mod0.obj\x00libwidget.lib\x00".b
    )
    sc_sub = [PDB::DbiStream::SC_VERSION_1].pack("V") + sc0
    seg_map = [1, 1, 0x010D, 0, 0, 1, 0xFFFF, 0xFFFF, 0, 0x1000].pack("vv vvvvvv VV")

    fn_buf = "src/widget.cpp\x00".b
    file_info = [1, 1, 0, 1, 0].pack("vv vv V") + fn_buf
    ec_info = SyntheticPDB.build_name_stream(["extra_ec.h"])
    dbg_hdr = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 9, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF].pack("v11")

    dbi_hdr = [
      -1, 19990903, 1,
      5, # snGSSyms
      0x8100 | (9 << 8) | 0, # new fmt major=9 minor=0
      6, # snPSSyms
      1234,
      7, # snSymRecs
      0,
      modi0.bytesize,
      sc_sub.bytesize,
      seg_map.bytesize,
      file_info.bytesize,
      0, # cbTSMap
      0, # iMFC
      dbg_hdr.bytesize,
      ec_info.bytesize,
      0, # flags
      0x8664, # AMD64
      0
    ].pack("l<VV vvvvvv VVVVVVVV vv V")

    dbi_bytes = dbi_hdr + modi0 + sc_sub + seg_map + file_info + ec_info + dbg_hdr

    raw_pdb = SyntheticPDB.build_msf(
      [nil, info_bytes, tpi_bytes, dbi_bytes, nil, gsi_bytes, psi_bytes, sym_recs, names_bytes, sec_hdr, mod_stream_bytes],
      block_size: 512
    )
    PDB::File.load(StringIO.new(raw_pdb, "rb"))
  end

  def test_dbi_gsi_psi_symbols_and_c13_lines
    pdb = build_full_synthetic_pdb
    dbi = pdb.dbi_stream

    assert_equal :amd64, dbi.header.machine
    assert_equal 9, dbi.header.pdb_dll_major
    assert_equal 1, dbi.modules.length
    assert_equal "mod0.obj", dbi.modules[0].module_name.delete_suffix("\0")
    assert_equal ["src/widget.cpp"], dbi.file_info.module_file_map[0]
    assert_equal ["extra_ec.h"], dbi.ec_info.non_empty_strings
    assert_equal [".text"], pdb.section_headers.map(&:name)
    assert_equal 0x1000, pdb.section_headers[0].virtual_address

    # GSI & PSI
    assert_equal 2, pdb.gsi_stream.hash_records.length
    assert_equal 2, pdb.gsi_stream.num_present_buckets
    assert_equal 1, pdb.psi_stream.addr_map.length

    pub = pdb.symbol_records.at_offset(pdb.psi_stream.addr_map[0])
    assert_equal :s_pub32, pub.kind
    assert_equal "public_func", pub.payload.name.delete_suffix("\0")

    # Module symbols + S_PROCREF lookup
    ref = pdb.symbol_records.proc_refs.first.payload
    mod0 = pdb.module_stream(ref.zero_based_module_index)
    target = mod0.symbol_at_offset(ref.symbol_offset)
    assert_equal :s_gproc32, target.kind
    assert_equal "widget_fn", target.payload.name.delete_suffix("\0")

    comp = mod0.symbols.find { |s| s.kind == :s_compile2 }.payload
    assert_equal :amd64, comp.machine
    assert_equal({ "cwd" => "/work" }, comp.env_pairs)

    # Resolver line & RVA queries
    res = pdb.resolver
    assert_equal 0x1020, res.segment_offset_to_rva(1, 0x0020)

    hit = res.find_procedure_at_rva(0x1025)
    assert_equal "widget_fn", hit[:symbol].payload.name.delete_suffix("\0")

    lines = res.lines_for_module(0)
    assert_equal 2, lines.length
    assert_equal "src/widget.cpp", lines[0][:file]
    assert_equal 0x1020, lines[0][:rva]
    assert_equal 42, lines[0][:line]
    assert_equal 4, lines[0][:start_column]
    assert_equal 20, lines[0][:end_column]
    assert_equal 0x1028, lines[1][:rva]
    assert_equal 43, lines[1][:line]
  end
end
