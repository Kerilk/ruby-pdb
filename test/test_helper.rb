# frozen_string_literal: true

require "minitest/autorun"
require "stringio"
require "digest/md5"
require "ruby-pdb"

module SyntheticPDB
  module_function

  def align4(str)
    rem = str.bytesize % 4
    rem.zero? ? str : str + ("\x00".b * (4 - rem))
  end

  def pad_to_block(str, block_size)
    rem = str.bytesize % block_size
    rem.zero? ? str : str + ("\x00".b * (block_size - rem))
  end

  # Builds a complete in-memory MSF v7.00 PDB image from an array of stream payloads
  # (`String` or `nil` for 0xFFFFFFFF absent streams).
  def build_msf(streams, block_size: 512)
    next_block = 3 # 0 = superblock, 1..2 = FPMs
    stream_sizes = []
    stream_block_lists = []
    block_payloads = {}

    streams.each do |data|
      if data.nil?
        stream_sizes << PDB::MSF::NIL_STREAM_SIZE
        next
      end

      stream_sizes << data.bytesize
      n_blocks = (data.bytesize + block_size - 1) / block_size
      blocks = []
      n_blocks.times do |i|
        blk = next_block
        next_block += 1
        blocks << blk
        chunk = data.byteslice(i * block_size, block_size) || "".b
        block_payloads[blk] = chunk.ljust(block_size, "\x00".b)
      end
      stream_block_lists << blocks
    end

    dir = [streams.length].pack("V") + stream_sizes.pack("V*")
    stream_block_lists.each { |blks| dir << blks.pack("V*") }

    dir_blocks = []
    dir_chunks = (dir.bytesize + block_size - 1) / block_size
    [dir_chunks, 1].max.times do |i|
      blk = next_block
      next_block += 1
      dir_blocks << blk
      chunk = dir.byteslice(i * block_size, block_size) || "".b
      block_payloads[blk] = chunk.ljust(block_size, "\x00".b)
    end

    block_map_addr = next_block
    next_block += 1
    block_payloads[block_map_addr] = dir_blocks.pack("V*").ljust(block_size, "\x00".b)

    superblock = [
      PDB::MSF::MAGIC,
      block_size,
      1, # free_block_map_block
      next_block, # num_blocks
      dir.bytesize,
      0,
      block_map_addr
    ].pack("a32VVVVVV").ljust(block_size, "\x00".b)

    block_payloads[0] = superblock
    block_payloads[1] = ("\xFF".b * block_size)
    block_payloads[2] = ("\xFF".b * block_size)

    out = +"".b
    next_block.times { |i| out << (block_payloads[i] || ("\x00".b * block_size)) }
    out
  end

  def build_bitvector(indices)
    return [0].pack("V") if indices.empty?

    max_word = (indices.max / 32) + 1
    words = Array.new(max_word, 0)
    indices.each { |idx| words[idx / 32] |= (1 << (idx % 32)) }
    ([words.length] + words).pack("V*")
  end

  def build_hash_table(entries, capacity: 8, deleted: [])
    # entries: Array of [key, value, present_bucket_index]
    present_idx = entries.map { |e| e[2] }.sort
    out = [entries.length, capacity].pack("VV")
    out << build_bitvector(present_idx)
    out << build_bitvector(deleted)
    entries.sort_by { |e| e[2] }.each do |k, v, _|
      out << [k, v].pack("VV")
    end
    out
  end

  def build_string_hash(map, deleted_keys: [])
    str_buf = +"\x00".b
    table_entries = []
    deleted = []
    map.each_with_index do |(str, val), idx|
      off = str_buf.bytesize
      str_buf << str.b << "\x00".b
      bucket = idx * 2 + 1
      table_entries << [off, val, bucket]
      deleted << bucket if deleted_keys.include?(str)
    end
    [str_buf.bytesize].pack("V") + str_buf + build_hash_table(table_entries, capacity: 16, deleted: deleted)
  end

  def build_info_stream(version: 20000404, signature: 0x12345678, age: 2, named: {}, feature_sigs: [])
    guid_bytes = [0x11223344, 0x5566, 0x7788, 1, 2, 3, 4, 5, 6, 7, 8].pack("VvvC8")
    out = [version, signature, age].pack("VVV") + guid_bytes + build_string_hash(named)
    out << feature_sigs.pack("V*") unless feature_sigs.empty?
    out
  end

  def build_name_stream(strings, hash_version: 1)
    str_buf = +"\x00".b
    offsets = []
    strings.each do |s|
      offsets << str_buf.bytesize
      str_buf << s.b << "\x00".b
    end
    slots = [0] + offsets
    [
      PDB::NameStream::SIGNATURE,
      hash_version,
      str_buf.bytesize
    ].pack("VVV") + str_buf + [slots.length].pack("V") + slots.pack("V*") + [strings.length].pack("V")
  end

  def cv_rec(kind, body)
    # Pad body to maintain 4-byte record size multiple (2 + 2 + body.bytesize)
    rem = (body.bytesize + 4) % 4
    pad_len = rem.zero? ? 0 : (4 - rem)
    padding = if kind == 0x1203 && pad_len > 0
                pad_len.downto(1).map { |k| 0xF0 + k }.pack("C*")
              else
                "\x00".b * pad_len
              end
    padded_body = body + padding
    [2 + padded_body.bytesize, kind].pack("vv") + padded_body
  end

  def build_tpi_stream(records_bytes, version: 20040203, type_index_begin: 0x1000, hash_stream_index: -1, hash_offsets: [], hash_values: [], hash_adj: nil)
    records_blob = records_bytes.join
    hash_val_off = 0
    hash_val_len = hash_values.length * 4
    idx_off = hash_val_len
    idx_len = hash_offsets.length * 8
    adj_off = idx_off + idx_len
    adj_bytes = hash_adj ? build_hash_table(hash_adj, capacity: 8) : "".b

    header = [
      version,
      56,
      type_index_begin,
      type_index_begin + records_bytes.length,
      records_blob.bytesize,
      hash_stream_index,
      -1,
      4,
      hash_stream_index >= 0 ? 16 : 0,
      hash_val_off,
      hash_val_len,
      idx_off,
      idx_len,
      adj_off,
      adj_bytes.bytesize
    ].pack("VVVVVs<s<VVl<Vl<Vl<V")

    hash_stream = if hash_stream_index >= 0
                    hash_values.pack("V*") + hash_offsets.flatten.pack("V*") + adj_bytes
                  end
    [header + records_blob, hash_stream]
  end

  def pack_leaf_int(n)
    return [n].pack("v") if n >= 0 && n < 0x8000
    return [0x8003, n].pack("vl<") if n >= -0x8000_0000 && n < 0x8000_0000

    [0x8004, n].pack("vV")
  end

  def c13_subsection(kind, body)
    sub = [kind, body.bytesize].pack("VV") + body
    rem = sub.bytesize % 4
    rem.zero? ? sub : sub + ("\x00".b * (4 - rem))
  end
end
