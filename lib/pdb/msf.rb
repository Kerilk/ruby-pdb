# frozen_string_literal: true

require "libbin"
require_relative "primitives"

module PDB
  # Microsoft Multi-Stream File (MSF v7.00) container structures.
  module MSF
    MAGIC = "Microsoft C/C++ MSF 7.00\r\n\x1ADS\x00\x00\x00".b
    NIL_STREAM_SIZE = 0xFFFFFFFF

    # Reassembles a fragmented MSF stream from `blocks` into a readable StringIO,
    # coalescing runs of contiguous blocks into single reads.
    def self.read_stream(io, size, block_size, blocks)
      return StringIO.new("".b, "rb") if size.nil? || size.zero? || size == NIL_STREAM_SIZE

      str = String.new(capacity: size, encoding: Encoding::BINARY)
      remaining = size
      block_idx = 0
      while remaining > 0
        start_block = blocks[block_idx]
        raise "Missing MSF block #{block_idx} for stream of size #{size}" unless start_block

        run = 1
        while run * block_size < remaining && blocks[block_idx + run] == start_block + run
          run += 1
        end

        io.seek(start_block * block_size)
        run_bytes = run * block_size
        chunk_len = remaining < run_bytes ? remaining : run_bytes
        chunk = io.read(chunk_len)
        if chunk.nil? || chunk.bytesize != chunk_len
          raise "Unexpected EOF reading block #{start_block} (wanted #{chunk_len} bytes)"
        end

        str << chunk
        remaining -= chunk_len
        block_idx += run
      end
      StringIO.new(str, "rb")
    end

    # MSF v7.00 56-byte file header at byte offset 0.
    class SuperBlock < Structure
      string :file_magic, 0x20, expect: MAGIC
      uint32 :block_size
      uint32 :free_block_map_block
      uint32 :num_blocks
      uint32 :num_directory_bytes
      uint32 :unknown
      uint32 :block_map_addr

      def num_directory_blocks
        (num_directory_bytes + block_size - 1) / block_size
      end
    end

    # Stream Directory listing every stream's byte length and its MSF block indices.
    class StreamDirectory < Structure
      uint32 :num_streams
      uint32 :stream_sizes, length: :num_streams
      uint32 :stream_blocks,
             length: '(stream_sizes[__iterator] + ..\super_block\block_size - 1) / ..\super_block\block_size',
             count: :num_streams,
             sequence: true,
             condition: "stream_sizes[__iterator] != 0xFFFFFFFF"
    end
  end
end
