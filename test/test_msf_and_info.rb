# frozen_string_literal: true

require_relative "test_helper"

class TestMsfAndInfo < Minitest::Test
  def test_msf_superblock_multi_block_nil_and_empty_streams
    s0 = "OLD_DIR".b
    s1 = SyntheticPDB.build_info_stream(named: { "/names" => 5, "/dropped" => 4 }, feature_sigs: [20140508, 0x4D544F4E])
    s5 = SyntheticPDB.build_name_stream(["src/main.cpp", "include/widget.h"])
    s6 = "B".b * 1300 # Spans 3 x 512B blocks
    raw = SyntheticPDB.build_msf([s0, s1, nil, nil, "".b, s5, s6], block_size: 512)

    io = StringIO.new(raw, "rb")
    pdb = PDB::File.load(io)
    assert_equal 512, pdb.super_block.block_size
    assert_equal 7, pdb.stream_directory.num_streams
    assert_equal "OLD_DIR", pdb.streams[0].read
    assert_equal 0, pdb.streams[2].size
    assert_equal 0, pdb.streams[3].size
    assert_equal 0, pdb.streams[4].size
    assert_equal s6, pdb.streams[6].read

    info = pdb.info_stream
    assert_equal :vc70, info.header.version
    assert_equal 2, info.header.age
    assert_equal "11223344-5566-7788-0102-030405060708", info.header.guid.to_s
    assert_equal({ "/names" => 5, "/dropped" => 4 }, info.named_streams)
    assert_equal %i[vc140 no_type_merge], info.feature_sigs

    assert_equal ["src/main.cpp", "include/widget.h"], pdb.names.non_empty_strings
  end

  def test_string_hash_excludes_deleted_entries
    raw = SyntheticPDB.build_string_hash({ "/keep" => 7, "/gone" => 8 }, deleted_keys: ["/gone"])
    sh = PDB::StringHash.load(StringIO.new(raw, "rb"))
    assert_equal({ "/keep" => 7 }, sh.to_h)
  end

  def test_bitvector_indexing_and_formatting
    raw = SyntheticPDB.build_bitvector([0, 5, 33, 63])
    bv = PDB::BitVector.load(StringIO.new(raw, "rb"))
    assert_equal [0, 5, 33, 63], bv.indices
    assert bv.set?(33)
    refute bv.set?(34)
    assert_equal 64, bv.to_s.length
  end

  def test_truncated_stream_raises
    assert_raises(RuntimeError) do
      PDB::MSF.read_stream(StringIO.new("short".b, "rb"), 512, 512, [0])
    end
  end

  def test_src_header_block_parsing
    hdr = [1, 64, 0x01D00000_00000000, 3].pack("VVQ<V") + ("\x00".b * 44)
    entry = [48, 19980827, 0xAABBCCDD, 1024, 1, 2, 0, 1, 0, 0].pack("VVVVVVVCCv") + ("\x00".b * 8)
    entries_hash = [1, 4].pack("VV") +
                   SyntheticPDB.build_bitvector([0]) +
                   SyntheticPDB.build_bitvector([]) +
                   [1].pack("V") + entry
    block = PDB::SrcHeaderBlock.load(StringIO.new(hdr + entries_hash, "rb"))
    assert_equal 3, block.header.age
    parsed = block.entries_hash.to_h
    assert_equal 1024, parsed[1].file_size
    assert_equal :run_length_encoded, parsed[1].compression
  end
end
