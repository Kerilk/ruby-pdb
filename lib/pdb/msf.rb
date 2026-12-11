# frozen_string_literal: true

require "libbin"
require_relative "primitives"

module PDB
  # Microsoft Multi-Stream File (MSF v7.00) container structures.
  module MSF
    MAGIC = "Microsoft C/C++ MSF 7.00\r\n\x1ADS\x00\x00\x00".b
    NIL_STREAM_SIZE = 0xFFFFFFFF

    # Reassembles a fragmented MSF stream from `blocks` into a binary String,
    # coalescing runs of contiguous blocks into single reads.
    def self.read_stream_bytes(io, size, block_size, blocks)
      return "".b if size.nil? || size.zero? || size == NIL_STREAM_SIZE

      buf_src = io.is_a?(String) ? io : (io.is_a?(StringIO) ? io.string : nil)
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

        run_bytes = run * block_size
        chunk_len = remaining < run_bytes ? remaining : run_bytes
        byte_offset = start_block * block_size
        chunk = if buf_src
                  buf_src.byteslice(byte_offset, chunk_len)
                else
                  io.seek(byte_offset)
                  io.read(chunk_len)
                end
        if chunk.nil? || chunk.bytesize != chunk_len
          raise "Unexpected EOF reading block #{start_block} (wanted #{chunk_len} bytes)"
        end

        str << chunk
        remaining -= chunk_len
        block_idx += run
      end
      str
    end

    # Reassembles a fragmented MSF stream from `blocks` into a readable StringIO,
    # coalescing runs of contiguous blocks into single reads.
    def self.read_stream(io, size, block_size, blocks)
      StringIO.new(read_stream_bytes(io, size, block_size, blocks), "rb")
    end

    # Lazy, memoized stream accessor backed by an MSF container's `StreamDirectory`.
    class StreamList
      include Enumerable

      def initialize(io, stream_directory, block_size, source_path: nil)
        @io = io
        @stream_directory = stream_directory
        @block_size = block_size
        @source_path = source_path
        @bytes_cache = {}
      end

      def size
        @stream_directory.num_streams
      end
      alias length size

      def byte_size(idx)
        return 0 if idx.nil? || idx < 0 || idx >= size

        sz = @stream_directory.stream_sizes[idx]
        sz.nil? || sz == NIL_STREAM_SIZE ? 0 : sz
      end

      def loaded?(idx)
        @bytes_cache.key?(idx)
      end

      def bytes(idx)
        return nil if idx.nil? || idx < 0 || idx >= size

        @bytes_cache.fetch(idx) { @bytes_cache[idx] = read_bytes_for(idx) }
      end

      def [](idx)
        data = bytes(idx)
        data ? StringIO.new(data, "rb") : nil
      end

      def each
        return enum_for(:each) unless block_given?

        size.times { |i| yield self[i] }
      end

      private

      def read_bytes_for(idx)
        sz = @stream_directory.stream_sizes[idx]
        return "".b if sz.nil? || sz.zero? || sz == NIL_STREAM_SIZE

        blocks = @stream_directory.stream_blocks[idx]
        if @io.respond_to?(:closed?) && @io.closed? && @source_path
          ::File.open(@source_path, "rb") { |fh| MSF.read_stream_bytes(fh, sz, @block_size, blocks) }
        else
          MSF.read_stream_bytes(@io, sz, @block_size, blocks)
        end
      end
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
