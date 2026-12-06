# frozen_string_literal: true

require_relative "test_helper"

class TestResolverAndRepair < Minitest::Test
  def test_simple_type_decoding
    st_int = PDB::CodeView::SimpleType.new(0x0074)
    assert_equal :int32, st_int.kind
    refute st_int.pointer?
    assert_equal "int32_t", st_int.c_type

    st_ptr = PDB::CodeView::SimpleType.new(0x0603) # T_64PVOID
    assert_equal :void, st_ptr.kind
    assert_equal :near_ptr64, st_ptr.mode
    assert st_ptr.pointer?
    assert_equal 8, st_ptr.pointer_size
    assert_equal "void *", st_ptr.c_type
  end

  def test_repair_split_fieldlist_corruption_and_header_emission
    # Construct a synthetic PDB reproducing the exact VC8 split-LF_FIELDLIST seam bug:
    # BigWidget (TI 0x1008) points to chunk0 (TI 0x1006) -> LF_INDEX -> chunk1 (TI 0x1007).
    # chunk1 mixes OneMethod, untouched DataMember, OverloadedMethod, untouched NestedType, OneMethod:
    #   methods in chunk1: [method_0, method_1, ov_method, method_last]
    #   corrupted refs:    [mfunc1,   mlist,    mfunc0,    0x00000000]  (shifted left by 1 method slot!)
    # True method_0 type (0x1001 = mfunc0) is present in Module 0 S_GPROC32 "BigWidget::method_0".

    records = []
    # 0x1000: LF_ARGLIST ()
    records << SyntheticPDB.cv_rec(0x1201, [0].pack("V"))
    # 0x1001: LF_MFUNCTION mfunc0 -> int32 (BigWidget::*)()
    records << SyntheticPDB.cv_rec(0x1009, [0x0074, 0x1008, 0, 0x0b, 0, 0, 0x1000, 0].pack("VVVCCvVl<"))
    # 0x1002: LF_MFUNCTION mfunc1 -> void (BigWidget::*)()
    records << SyntheticPDB.cv_rec(0x1009, [0x0003, 0x1008, 0, 0x0b, 0, 0, 0x1000, 0].pack("VVVCCvVl<"))
    # 0x1003: LF_METHODLIST [mfunc0, mfunc1]
    records << SyntheticPDB.cv_rec(0x1206, [0x0003, 0, 0x1001, 0x0003, 0, 0x1002].pack("vvVvvV"))
    # 0x1004: LF_FIELDLIST (empty enum)
    records << SyntheticPDB.cv_rec(0x1203, "".b)
    # 0x1005: LF_ENUM Status
    records << SyntheticPDB.cv_rec(0x1507, [0, 0, 0x0074, 0x1004].pack("vvVV") + "Status\x00".b)

    # 0x1006: chunk0 (one field + LF_INDEX 0x1007)
    fl0 = [0x150d, 0x0003, 0x0074].pack("vvV") + SyntheticPDB.pack_leaf_int(0) + "id\x00".b
    fl0 << "\xF1".b * ((-fl0.bytesize) & 3) if (fl0.bytesize & 3) != 0
    fl0 << [0x1404, 0, 0x1007].pack("vvV")
    records << SyntheticPDB.cv_rec(0x1203, fl0)

    # 0x1007: chunk1 with 1-slot left shift on method items ONLY (DataMember & NestedType untouched!)
    fl1 = "".b
    fl1 << [0x1511, 0x0003, 0x1002].pack("vvV") + "method_0\x00".b    # corrupted: got method_1's 0x1002!
    fl1 << [0x150d, 0x0003, 0x0075].pack("vvV") + SyntheticPDB.pack_leaf_int(4) + "count\x00".b # untouched uint32
    fl1 << [0x1511, 0x0003, 0x1003].pack("vvV") + "method_1\x00".b    # corrupted: got ov_method's LF_METHODLIST 0x1003!
    fl1 << [0x150f, 2,      0x1001].pack("vvV") + "ov_method\x00".b   # corrupted: got method_last's LF_MFUNCTION 0x1001!
    fl1 << [0x1510, 0,      0x1005].pack("vvV") + "LocalStatus\x00".b # untouched LF_NESTTYPE
    fl1 << [0x1511, 0x0003, 0x0000].pack("vvV") + "method_last\x00".b # corrupted: trailing 0x00000000!
    records << SyntheticPDB.cv_rec(0x1203, fl1)

    # 0x1008: LF_CLASS BigWidget forward_ref (1)
    records << SyntheticPDB.cv_rec(0x1504, [0, 0x0080, 0, 0, 0].pack("vvVVV") + SyntheticPDB.pack_leaf_int(0) + "BigWidget\x00".b)
    # 0x1009: LF_CLASS BigWidget full definition pointing to chunk0 (0x1006)
    records << SyntheticPDB.cv_rec(0x1504, [6, 0, 0x1006, 0, 0].pack("vvVVV") + SyntheticPDB.pack_leaf_int(8) + "BigWidget\x00".b)

    tpi_bytes, = SyntheticPDB.build_tpi_stream(records)
    info_bytes = SyntheticPDB.build_info_stream

    # Module 0 contains BigWidget::method_0 -> 0x1001
    proc_rec = SyntheticPDB.cv_rec(
      0x1110,
      [0, 0, 0, 0x20, 0, 0x20, 0x1001, 0, 1, 0].pack("VVVVVVVVvC") + "BigWidget::method_0\x00".b
    )
    end_rec = SyntheticPDB.cv_rec(0x0006, "".b)
    mod_syms = [4].pack("V") + proc_rec + end_rec

    sc0 = [1, 0, 0, 0x20, 0x60000020, 0, 0, 0, 0].pack("vvl<VVvvVV")
    modi0 = SyntheticPDB.align4(
      [0].pack("V") + sc0 + [0, 4, mod_syms.bytesize, 0, 0, 0, 0, 0, 0, 0].pack("vvVVVvvVVV") + "big_widget.obj\x00\x00".b
    )
    dbi_hdr = [
      -1, 19990903, 1, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0,
      modi0.bytesize, 0, 0, 0, 0, 0, 0, 0, 0, 0x014c, 0
    ].pack("l<VVvvvvvvVVVVVVVVvvV")

    raw_pdb = SyntheticPDB.build_msf(
      [nil, info_bytes, tpi_bytes, dbi_hdr + modi0, mod_syms],
      block_size: 512
    )

    pdb = PDB::File.load(StringIO.new(raw_pdb, "rb"))
    res = pdb.resolver

    # Forward-ref resolution works
    full_def = res.resolve_full_definition(0x1008)
    assert_equal 0x1009, full_def.type_index

    # Validation detects 3 shifted method errors inside chunk1 (0x1007)
    issues = res.validate_tpi
    assert_equal 3, issues.length
    assert_equal [0x1007], issues.map(&:field_list_ti).uniq

    # Repair recovers every method slot & keeps DataMember / NestedType untouched
    reports = res.repair_split_fieldlists!
    assert_equal 1, reports.length
    rep = reports.first
    assert_equal "BigWidget", rep.owner_name
    assert_equal 4, rep.shifted_entries
    assert_equal "method_0", rep.recovered_first_name
    assert_equal 0x1001, rep.recovered_first_ti
    assert_equal 0, rep.recovered_from_module
    assert_empty rep.remaining_issues
    assert_empty res.validate_tpi

    # Verify repaired field types via flatten_field_list
    flat = res.flatten_field_list(0x1006)
    by_name = flat.each_with_object({}) { |e, h| h[e.name.delete_suffix("\0")] = e }
    assert_equal 0x0074, by_name["id"].member_type
    assert_equal 0x0075, by_name["count"].member_type
    assert_equal 0x1005, by_name["LocalStatus"].nested_type
    assert_equal 0x1001, by_name["method_0"].method_type
    assert_equal 0x1002, by_name["method_1"].method_type
    assert_equal 0x1003, by_name["ov_method"].method_list
    assert_equal 0x1001, by_name["method_last"].method_type

    # Emit C/C++ header
    header = PDB::HeaderEmitter.new(pdb, resolver: res).emit
    assert_includes header, "class BigWidget /* size: 0x00000008 */ {"
    assert_includes header, "int32_t id /* public */; // 0x00000000"
    assert_includes header, "uint32_t count /* public */; // 0x00000004"
    assert_includes header, "int32_t method_0(void) /* public */; // [0001:00000000]"
    refute_includes header, "structure "
  end

  def test_rich_header_emitter_vftables_funcptrs_globals_and_dedup
    records = []
    # 0x1000: LF_STRUCTURE OpaqueOnly (forward ref only, no complete definition)
    records << SyntheticPDB.cv_rec(0x1505, [0, 0x0080, 0, 0, 0].pack("vvVVV") + SyntheticPDB.pack_leaf_int(0) + "OpaqueOnly\x00".b)
    # 0x1001: LF_ARGLIST (int32_t)
    records << SyntheticPDB.cv_rec(0x1201, [1, 0x0074].pack("VV"))
    # 0x1002: LF_PROCEDURE void (*)(int32_t)
    records << SyntheticPDB.cv_rec(0x1008, [0x0003, 0, 0, 1, 0x1001].pack("VCCvV"))
    # 0x1003: LF_POINTER -> 0x1002
    records << SyntheticPDB.cv_rec(0x1002, [0x1002, 0x0a | (4 << 13)].pack("VV"))
    # 0x1004: LF_ARRAY int32_t[4] (16B)
    records << SyntheticPDB.cv_rec(0x1503, [0x0074, 0x0075].pack("VV") + SyntheticPDB.pack_leaf_int(16) + "\x00".b)
    # 0x1005: LF_POINTER -> int32_t[4]
    records << SyntheticPDB.cv_rec(0x1002, [0x1004, 0x0a | (4 << 13)].pack("VV"))
    # 0x1006: LF_BITFIELD uint32_t : 3 @ bit 2
    records << SyntheticPDB.cv_rec(0x1205, [0x0075, 3, 2].pack("VCC"))
    # 0x1007: LF_VTSHAPE (1 slot: near32)
    records << SyntheticPDB.cv_rec(0x000a, [1, 0x05].pack("vC"))
    # 0x1008: LF_VTSHAPE (2 slots: near32, near32)
    records << SyntheticPDB.cv_rec(0x000a, [2, 0x55].pack("vC"))
    # 0x1009: LF_POINTER Base*
    records << SyntheticPDB.cv_rec(0x1002, [0x100C, 0x0a | (4 << 13)].pack("VV"))
    # 0x100A: LF_MFUNCTION void (Base::*)(int32_t)
    records << SyntheticPDB.cv_rec(0x1009, [0x0003, 0x100C, 0x1009, 0x0b, 0, 1, 0x1001, 0].pack("VVVCCvVl<"))
    # 0x100B: LF_FIELDLIST for Base (vfptr, pure intro virtual tick, cb funcptr, arr_ptr, flags bitfield)
    fl_base = "".b
    fl_base << [0x1409, 0, 0x1007].pack("vvV") # VFuncTab
    fl_base << [0x1511, 0x0003 | (6 << 2), 0x100A, 0].pack("vvVV") + "tick\x00".b # pure_intro @ 0
    fl_base << [0x150d, 0x0002, 0x1003].pack("vvV") + SyntheticPDB.pack_leaf_int(4) + "cb\x00".b
    fl_base << [0x150d, 0x0003, 0x1005].pack("vvV") + SyntheticPDB.pack_leaf_int(8) + "arr_ptr\x00".b
    fl_base << [0x150d, 0x0003, 0x1006].pack("vvV") + SyntheticPDB.pack_leaf_int(12) + "flags\x00".b
    records << SyntheticPDB.cv_rec(0x1203, fl_base)
    # 0x100C: LF_STRUCTURE Base (size 16, vtshape 0x1007)
    records << SyntheticPDB.cv_rec(0x1505, [5, 0, 0x100B, 0, 0x1007].pack("vvVVV") + SyntheticPDB.pack_leaf_int(16) + "Base\x00".b)
    # 0x100D: Duplicate LF_STRUCTURE Base (smaller TU repeat — should be deduplicated!)
    records << SyntheticPDB.cv_rec(0x1505, [0, 0, 0, 0, 0].pack("vvVVV") + SyntheticPDB.pack_leaf_int(16) + "Base\x00".b)

    # 0x100E: LF_POINTER Derived*
    records << SyntheticPDB.cv_rec(0x1002, [0x1011, 0x0a | (4 << 13)].pack("VV"))
    # 0x100F: LF_MFUNCTION int32_t (Derived::*)(int32_t)
    records << SyntheticPDB.cv_rec(0x1009, [0x0074, 0x1011, 0x100E, 0x0b, 0, 1, 0x1001, 0].pack("VVVCCvVl<"))
    # 0x1010: LF_FIELDLIST Derived (: Base @ 0, intro virtual compute @ offset 4, static reset)
    fl_der = "".b
    fl_der << [0x1400, 0x0003, 0x100C].pack("vvV") + SyntheticPDB.pack_leaf_int(0)
    fl_der << [0x1511, 0x0003 | (4 << 2), 0x100F, 4].pack("vvVV") + "compute\x00".b # intro_virt @ 4
    fl_der << [0x1511, 0x0003 | (2 << 2), 0x100F].pack("vvV") + "reset\x00".b # static
    records << SyntheticPDB.cv_rec(0x1203, fl_der)
    # 0x1011: LF_CLASS Derived (size 16, vtshape 0x1008)
    records << SyntheticPDB.cv_rec(0x1504, [3, 0, 0x1010, 0, 0x1008].pack("vvVVV") + SyntheticPDB.pack_leaf_int(16) + "Derived\x00".b)
    # 0x1012: LF_FIELDLIST + 0x1013 LF_UNION Variant (ensures unions never assume vtable_shape)
    records << SyntheticPDB.cv_rec(0x1203, [0x150d, 0x0003, 0x0074].pack("vvV") + SyntheticPDB.pack_leaf_int(0) + "as_int\x00".b)
    records << SyntheticPDB.cv_rec(0x1506, [1, 0, 0x1012].pack("vvV") + SyntheticPDB.pack_leaf_int(4) + "Variant\x00".b)

    tpi_bytes, = SyntheticPDB.build_tpi_stream(records)
    info_bytes = SyntheticPDB.build_info_stream

    # Module 0 symbols: Derived::compute(this, scale), free_helper(delta), g_counter
    m_proc = SyntheticPDB.cv_rec(0x1110, [0, 0, 0, 0x10, 0, 0x10, 0x100F, 0x20, 1, 0].pack("VVVVVVVVvC") + "Derived::compute\x00".b)
    m_this = SyntheticPDB.cv_rec(0x1106, [0x100E, 1].pack("Vv") + "this\x00".b)
    m_arg1 = SyntheticPDB.cv_rec(0x1111, [8, 0x0074, 4].pack("l<Vv") + "scale\x00".b)
    s_end  = SyntheticPDB.cv_rec(0x0006, "".b)

    f_proc = SyntheticPDB.cv_rec(0x1110, [0, 0, 0, 0x10, 0, 0x10, 0x1002, 0x40, 1, 0].pack("VVVVVVVVvC") + "free_helper\x00".b)
    f_arg1 = SyntheticPDB.cv_rec(0x1111, [4, 0x0074, 4].pack("l<Vv") + "delta\x00".b)

    g_var  = SyntheticPDB.cv_rec(0x110d, [0x0075, 0x100, 2].pack("VVv") + "g_counter\x00".b)

    mod_syms = [4].pack("V") + m_proc + m_this + m_arg1 + s_end + f_proc + f_arg1 + s_end + g_var

    sc0 = [1, 0, 0, 0x60, 0x60000020, 0, 0, 0, 0].pack("vvl<VVvvVV")
    modi0 = SyntheticPDB.align4(
      [0].pack("V") + sc0 + [0, 4, mod_syms.bytesize, 0, 0, 0, 0, 0, 0, 0].pack("vvVVVvvVVV") + "unit.obj\x00\x00".b
    )
    dbi_hdr = [
      -1, 19990903, 1, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0,
      modi0.bytesize, 0, 0, 0, 0, 0, 0, 0, 0, 0x014c, 0
    ].pack("l<VVvvvvvvVVVVVVVVvvV")

    raw_pdb = SyntheticPDB.build_msf([nil, info_bytes, tpi_bytes, dbi_hdr + modi0, mod_syms], block_size: 512)
    pdb = PDB::File.load(StringIO.new(raw_pdb, "rb"))
    header = PDB::HeaderEmitter.new(pdb).emit

    assert_includes header, "struct OpaqueOnly;"
    assert_equal 1, header.scan(/^struct Base\s/).length
    assert_includes header, "struct Base::__vftable /* size: 0x00000004 */ {"
    assert_includes header, "void (*tick)(struct Base *, int32_t); // 0x00000000"
    assert_includes header, "Base::__vftable *_vftable; // 0x00000000"
    assert_includes header, "virtual void tick(int32_t) = 0 /* public */;"
    assert_includes header, "void (*cb)(int32_t) /* protected */; // 0x00000004"
    assert_includes header, "int32_t (*arr_ptr)[4] /* public */; // 0x00000008"
    assert_includes header, "uint32_t flags : 3 /* start 2 */ /* public */; // 0x0000000c"

    assert_includes header, "struct Derived::__vftable /* size: 0x00000008 */ {"
    assert_includes header, "Base::__vftable _base; /* size: 0x00000004 */"
    assert_includes header, "int32_t (*compute)(class Derived *, int32_t); // 0x00000004"
    assert_includes header, "class Derived : public Base /* 0x00000000 */ /* size: 0x00000010 */ {"
    assert_includes header, "virtual int32_t compute(int32_t scale) /* public */; // [0001:00000020]"
    assert_includes header, "static int32_t reset(int32_t) /* public */;"

    assert_includes header, "void free_helper(int32_t delta); // [0001:00000040]"
    assert_includes header, "uint32_t g_counter; // [0002:00000100]"
    refute_includes header, "structure "
  end
end
