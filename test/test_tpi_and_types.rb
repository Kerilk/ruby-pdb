# frozen_string_literal: true

require_relative "test_helper"

class TestTpiAndTypes < Minitest::Test
  def test_numeric_leaf_variants
    cases = [
      [[42].pack("v"), 42],
      [[0x8000, -5].pack("vc"), -5],
      [[0x8001, -300].pack("vs<"), -300],
      [[0x8002, 40_000].pack("vS<"), 40_000],
      [[0x8003, -100_000].pack("vl<"), -100_000],
      [[0x8004, 3_000_000_000].pack("vL<"), 3_000_000_000],
      [[0x8005, 1.5].pack("ve"), 1.5],
      [[0x8006, 2.25].pack("vE"), 2.25],
      [[0x8009, -9_000_000_000].pack("vq<"), -9_000_000_000],
      [[0x800a, 18_000_000_000].pack("vQ<"), 18_000_000_000],
      [[0x8010, 3].pack("vv") + "abc".b, "abc"],
      [[0x801b].pack("v") + "utf8\x00".b, "utf8"],
      [[0x801c, 0x3C00].pack("vS<"), 1.0], # IEEE binary16 1.0
      [[0x800b, 129, 0, 0x40].pack("vCV C"), 1.5], # Borland48 1.5
      [[0x8007, 0xC000_0000_0000_0000, 0x3FFF].pack("vQ<S<"), BigDecimal("1.5")], # Float80 1.5
      [[0x8008, 0, 0x3FFF_8000_0000_0000].pack("vQ<Q<"), BigDecimal("1.5")], # Float128 1.5
      [[0x800e, 0x8000_0000_0000_0000, 0x3FFF, 0x8000_0000_0000_0000, 0x4000].pack("vQ<S<Q<S<"),
       [BigDecimal("1.0"), BigDecimal("2.0")]], # Complex80
      [[0x800f, 0, 0x3FFF_0000_0000_0000, 0, 0x4000_0000_0000_0000].pack("vQ<Q<Q<Q<"),
       [BigDecimal("1.0"), BigDecimal("2.0")]] # Complex128
    ]

    cases.each do |raw, expected|
      leaf = PDB::CodeView::NumericLeaf.load(StringIO.new(raw, "rb"))
      assert_equal expected, leaf.value, "Failed for numeric leaf bytes #{raw.inspect}"
    end
  end

  def test_all_core_tpi_and_ipi_records_and_hash_verification
    # Build linked type records starting at TI 0x1000
    records = []

    # 0x1000: LF_ENUMERATE + LF_PAD inside LF_FIELDLIST for enum Color
    enum_fl = [0x1502, 0x0003].pack("vv") + SyntheticPDB.pack_leaf_int(0) + "RED\x00".b
    enum_fl << "\xF1".b * ((-enum_fl.bytesize) & 3) if (enum_fl.bytesize & 3) != 0
    enum_fl << [0x1502, 0x0003].pack("vv") + SyntheticPDB.pack_leaf_int(1) + "GREEN\x00".b
    records << SyntheticPDB.cv_rec(0x1203, enum_fl)

    # 0x1001: LF_ENUM Color (has_unique_name=1 -> bit 9 = 0x0200)
    records << SyntheticPDB.cv_rec(
      0x1507,
      [2, 0x0200, 0x0074, 0x1000].pack("vvVV") + "Color\x00VColor@@\x00".b
    )

    # 0x1002: LF_MODIFIER const uint32_t (0x0075)
    records << SyntheticPDB.cv_rec(0x1001, [0x0075, 0x0001].pack("Vv"))

    # 0x1003: LF_POINTER near64 const pointer -> 0x1001
    # kind=0x0c (near64), mode=0 (pointer), is_const=(1<<10), size=8<<(13)
    ptr_attr = 0x0c | (0 << 5) | (1 << 10) | (8 << 13)
    records << SyntheticPDB.cv_rec(0x1002, [0x1001, ptr_attr].pack("VV"))

    # 0x1004: LF_POINTER pointer_to_member_func (mode=3) with 8-byte MemberPointerInfo
    pmem_attr = 0x0a | (3 << 5) | (4 << 13)
    records << SyntheticPDB.cv_rec(0x1002, [0x1002, pmem_attr, 0x100C, 5, 0].pack("VVVvv"))

    # 0x1005: LF_BITFIELD (uint32, length 5, position 3)
    records << SyntheticPDB.cv_rec(0x1205, [0x0075, 5, 3].pack("VCC"))

    # 0x1006: LF_ARGLIST (int32, Color)
    records << SyntheticPDB.cv_rec(0x1201, [2, 0x0074, 0x1001].pack("VVV"))

    # 0x1007: LF_PROCEDURE int32 (*)(int32, Color)
    records << SyntheticPDB.cv_rec(0x1008, [0x0074, 0, 0, 2, 0x1006].pack("VCCvV"))

    # 0x1008: LF_MFUNCTION void (Widget::*)(int32, Color)
    records << SyntheticPDB.cv_rec(0x1009, [0x0003, 0x100C, 0x1003, 0x0b, 0, 2, 0x1006, 0].pack("VVVCCvVl<"))

    # 0x1009: LF_METHODLIST with two entries (one intro_virt with vtable offset, one vanilla)
    ml_bytes = [0x0003 | (4 << 2), 0, 0x1008, 8].pack("vvVV") +
               [0x0003, 0, 0x1008].pack("vvV")
    records << SyntheticPDB.cv_rec(0x1206, ml_bytes)

    # 0x100A: LF_ARRAY int32[4] -> byte_size 16
    records << SyntheticPDB.cv_rec(0x1503, [0x0074, 0x0075].pack("VV") + SyntheticPDB.pack_leaf_int(16) + "\x00".b)

    # 0x100B: LF_FIELDLIST for Widget (DataMember + StaticDataMember + OverloadedMethod + OneMethod)
    fl_w = "".b
    fl_w << [0x150d, 0x0003, 0x1005].pack("vvV") + SyntheticPDB.pack_leaf_int(0) + "bits\x00".b
    fl_w << [0x150e, 0x0003, 0x0074].pack("vvV") + "s_count\x00".b
    fl_w << [0x150f, 2, 0x1009].pack("vvV") + "overloaded\x00".b
    fl_w << [0x1511, 0x0003, 0x1008].pack("vvV") + "compute\x00".b
    records << SyntheticPDB.cv_rec(0x1203, fl_w)

    # 0x100C: LF_STRUCTURE Widget (size 12, has_unique_name=1)
    records << SyntheticPDB.cv_rec(
      0x1505,
      [4, 0x0200, 0x100B, 0, 0].pack("vvVVV") + SyntheticPDB.pack_leaf_int(12) + "Widget\x00UWidget@@\x00".b
    )

    # 0x100D: LF_VTSHAPE (3 slots)
    records << SyntheticPDB.cv_rec(0x000a, [3, 0x51, 0x05].pack("vCC"))

    # 0x100E: LF_FUNC_ID (IPI style record)
    records << SyntheticPDB.cv_rec(0x1601, [0, 0x1007].pack("VV") + "free_func\x00".b)

    # Build TPI (Stream 2) + Hash Stream (Stream 5, keeping DBI Slot 3 unused)
    off_100c = records[0...12].sum(&:bytesize)
    tpi_bytes, hash_bytes = SyntheticPDB.build_tpi_stream(
      records,
      hash_stream_index: 5,
      hash_offsets: [[0x1000, 0], [0x100C, off_100c]],
      hash_values: (0...records.length).to_a,
      hash_adj: [[12, 0x100C, 1]]
    )

    raw_pdb = SyntheticPDB.build_msf(
      [nil, SyntheticPDB.build_info_stream, tpi_bytes, nil, nil, hash_bytes],
      block_size: 1024
    )

    pdb = PDB::File.load(StringIO.new(raw_pdb, "rb"))
    tpi = pdb.tpi_stream
    assert_equal records.length, tpi.type_count
    assert_empty tpi.verify_index_offsets
    assert_equal({ 12 => 0x100C }, tpi.hash_stream.hash_adjustments.to_h)

    ptr_normal = tpi[0x1003].payload
    assert_equal :near64, ptr_normal.pointer_kind
    assert_equal :pointer, ptr_normal.pointer_mode
    assert ptr_normal.const?
    assert_equal 8, ptr_normal.size
    assert_nil ptr_normal.member_info

    ptr_mem = tpi[0x1004].payload
    assert_equal :pointer_to_member_func, ptr_mem.pointer_mode
    assert_equal 0x100C, ptr_mem.member_info.containing_class
    assert_equal :func_single_inh, ptr_mem.member_info.representation

    ml = tpi[0x1009].payload
    assert_equal 2, ml.entries.length
    assert ml.entries[0].introducing_virtual?
    assert_equal 8, ml.entries[0].vtable_offset
    refute ml.entries[1].introducing_virtual?

    widget = tpi[0x100C].payload
    assert widget.has_unique_name?
    assert_equal "UWidget@@", widget.unique_name.delete_suffix("\0")
    assert_equal 12, widget.byte_size.value

    vt = tpi[0x100D].payload
    assert_equal %i[far near32 near32], vt.slots

    fid = tpi[0x100E].payload
    assert_equal 0x1007, fid.function_type
    assert_equal "free_func", fid.name.delete_suffix("\0")
  end
end
