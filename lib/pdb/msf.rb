# frozen_string_literal: true

require "stringio"
require "libbin"

module PDB
  # Microsoft Multi-Stream File (MSF v7.00) container structures.
  module MSF
    MAGIC = "Microsoft C/C++ MSF 7.00\r\n\x1ADS\x00\x00\x00".b
    NIL_STREAM_SIZE = 0xFFFFFFFF

    # Reassembles a fragmented MSF stream from `blocks` into a readable StringIO.
    def self.read_stream(io, size, block_size, blocks)
      return StringIO.new("".b, "rb") if size.nil? || size.zero? || size == NIL_STREAM_SIZE

      str = String.new(capacity: size, encoding: Encoding::BINARY)
      remaining = size
      block_idx = 0
      while remaining > 0
        block = blocks[block_idx]
        raise "Missing MSF block #{block_idx} for stream of size #{size}" unless block

        io.seek(block * block_size)
        chunk_len = remaining < block_size ? remaining : block_size
        chunk = io.read(chunk_len)
        raise "Unexpected EOF reading block #{block} (wanted #{chunk_len} bytes)" if chunk.nil? || chunk.bytesize != chunk_len

        str << chunk
        remaining -= chunk_len
        block_idx += 1
      end
      StringIO.new(str, "rb")
    end

    # MSF v7.00 56-byte file header at byte offset 0.
    class SuperBlock < LibBin::Structure
      string    :file_magic, 0x20, expect: MAGIC
      uint32_le :block_size
      uint32_le :free_block_map_block
      uint32_le :num_blocks
      uint32_le :num_directory_bytes
      uint32_le :unknown
      uint32_le :block_map_addr

      def num_directory_blocks
        (num_directory_bytes + block_size - 1) / block_size
      end
    end

    # Stream Directory listing every stream's byte length and its MSF block indices.
    class StreamDirectory < LibBin::Structure
      uint32_le :num_streams
      uint32_le :stream_sizes, length: "num_streams"
      uint32_le :stream_blocks,
                length: '(stream_sizes[__iterator] + ..\super_block\block_size - 1) / ..\super_block\block_size',
                count: "num_streams",
                sequence: true,
                condition: "stream_sizes[__iterator] != 0xFFFFFFFF"
    end
  end
end
