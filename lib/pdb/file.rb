# frozen_string_literal: true

require "libbin"
require_relative "version"
require_relative "primitives"
require_relative "msf"
require_relative "info_stream"
require_relative "tpi_stream"
require_relative "dbi_stream"
require_relative "debug_streams"
require_relative "symbol_streams"
require_relative "resolver"
require_relative "header_emitter"

module PDB
  # Top-level reader for Microsoft PDB v7.00 files stored in an MSF container.
  class File < Structure
    STREAM_OLD_DIRECTORY = 0
    STREAM_INFO          = 1
    STREAM_TPI           = 2
    STREAM_DBI           = 3
    STREAM_IPI           = 4

    field  :super_block, MSF::SuperBlock
    uint32 :stream_directory_block_map,
           offset: "super_block\\block_map_addr * super_block\\block_size",
           count:  "(super_block\\num_directory_bytes + super_block\\block_size - 1) / super_block\\block_size"

    attr_accessor :stream_directory, :streams
    attr_writer   :info_stream,
                  :names,
                  :src_header_block,
                  :tpi_stream,
                  :ipi_stream,
                  :dbi_stream

    def self.open(path, &block)
      ::File.open(path, "rb") do |f|
        pdb = load(f)
        block ? yield(pdb) : pdb
      end
    end

    def self.load(input, endian: nil, length: nil, offset: nil, limit: nil, parent: nil, index: nil)
      io = PDB.to_io(input)
      res = super(io, endian: endian, length: length, offset: offset, limit: limit, parent: parent, index: index)
      sb = res.super_block

      dir_bytes = MSF.read_stream_bytes(io, sb.num_directory_bytes, sb.block_size, res.stream_directory_block_map)
      res.stream_directory = MSF::StreamDirectory.load(dir_bytes, endian: endian, parent: res)

      source_path = input.respond_to?(:path) ? input.path : nil
      backing_io = input.is_a?(String) ? input : io
      res.streams = MSF::StreamList.new(backing_io, res.stream_directory, sb.block_size, source_path: source_path)

      res
    end

    def stream_size(idx)
      return 0 if idx.nil? || streams.nil?
      return streams.byte_size(idx) if streams.is_a?(MSF::StreamList)

      streams[idx]&.size.to_i
    end

    def stream_bytes(idx)
      return nil if idx.nil? || streams.nil?
      return streams.bytes(idx) if streams.is_a?(MSF::StreamList)

      s = streams[idx]
      return nil unless s

      s.is_a?(String) ? s : s.string
    end

    def stream_non_empty?(idx)
      stream_size(idx) > 0
    end

    # Lazily loaded PDB Info Stream (`STREAM_INFO`, Stream 1).
    def info_stream
      return @info_stream if defined?(@info_stream)

      @info_stream = stream_non_empty?(STREAM_INFO) ? InfoStream.load(stream_bytes(STREAM_INFO)) : nil
    end

    # Lazily loaded `/names` string table stream.
    def names
      return @names if defined?(@names)

      idx = info_stream&.named_streams&.[]("/names")
      @names = idx && stream_non_empty?(idx) ? NameStream.load(stream_bytes(idx)) : nil
    end

    # Lazily loaded `/src/headerblock` stream.
    def src_header_block
      return @src_header_block if defined?(@src_header_block)

      idx = info_stream&.named_streams&.[]("/src/headerblock")
      @src_header_block = idx && stream_non_empty?(idx) ? SrcHeaderBlock.load(stream_bytes(idx)) : nil
    end

    # Lazily loaded Type Program Information stream (`STREAM_TPI`, Stream 2).
    def tpi_stream
      return @tpi_stream if defined?(@tpi_stream)

      @tpi_stream = stream_non_empty?(STREAM_TPI) ? self.class.send(:load_tpi_family, self, STREAM_TPI) : nil
    end

    # Lazily loaded ID Program Information stream (`STREAM_IPI`, Stream 4).
    def ipi_stream
      return @ipi_stream if defined?(@ipi_stream)

      # Note: some older PDBs assign stream 4 to `/LinkInfo` instead of IPI
      @ipi_stream = if stream_size(STREAM_IPI) >= 56 && !info_stream&.named_streams&.value?(STREAM_IPI)
                      self.class.send(:load_tpi_family, self, STREAM_IPI)
                    end
    end

    # Lazily loaded Debug Information stream (`STREAM_DBI`, Stream 3).
    def dbi_stream
      return @dbi_stream if defined?(@dbi_stream)

      @dbi_stream = stream_non_empty?(STREAM_DBI) ? DbiStream.load(stream_bytes(STREAM_DBI)) : nil
    end

    # Lazily loaded Global Symbol Index (GSI) stream (`snGSSyms`).
    def gsi_stream
      return @gsi_stream if defined?(@gsi_stream)

      idx = dbi_stream&.header&.global_symbols_stream
      @gsi_stream = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                      GsiStream.load(stream_bytes(idx))
                    end
    end

    # Lazily loaded Public Symbol Index (PSI) stream (`snPSSyms`).
    def psi_stream
      return @psi_stream if defined?(@psi_stream)

      idx = dbi_stream&.header&.public_symbols_stream
      @psi_stream = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                      PsiStream.load(stream_bytes(idx))
                    end
    end

    # Lazily loaded Global Symbol Record stream (`snSymRecs`).
    def symbol_records
      return @symbol_records if defined?(@symbol_records)

      idx = dbi_stream&.header&.sym_records_stream
      @symbol_records = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                          SymbolRecordStream.load(stream_bytes(idx))
                        end
    end

    # Lazily loaded optional DBI DebugHeader streams.
    def fpo_stream       = memoize_debug_header_stream(:@fpo_stream, :fpo_stream, FpoStream)
    def exception_stream = memoize_debug_header_stream(:@exception_stream, :exception_stream, ExceptionStream)
    def fixup_stream     = memoize_debug_header_stream(:@fixup_stream, :fixup_stream, FixupStream)
    def omap_to_src      = memoize_debug_header_stream(:@omap_to_src, :omap_to_src_stream, OmapStream)
    def omap_from_src    = memoize_debug_header_stream(:@omap_from_src, :omap_from_src_stream, OmapStream)
    def token_rid_map    = memoize_debug_header_stream(:@token_rid_map, :token_rid_map_stream, TokenRidMapStream)
    def xdata_stream     = memoize_debug_header_stream(:@xdata_stream, :xdata_stream, XdataStream)
    def pdata_stream     = memoize_debug_header_stream(:@pdata_stream, :pdata_stream, PdataStream)
    def new_fpo_stream   = memoize_debug_header_stream(:@new_fpo_stream, :new_fpo_stream, NewFpoStream)

    # Lazily loaded COFF section headers (`section_header_stream`).
    def section_headers
      return @section_headers if defined?(@section_headers)

      @section_headers = load_debug_header_stream(:section_header_stream, SectionHeadersStream)&.entries || []
    end

    # Lazily loaded pre-OMAP original COFF section headers (`section_header_orig_stream`).
    def section_headers_orig
      return @section_headers_orig if defined?(@section_headers_orig)

      @section_headers_orig = load_debug_header_stream(:section_header_orig_stream, SectionHeadersStream)&.entries || []
    end

    # Returns the parsed {ModuleStream} for 0-based `module_index`, or `nil` if absent.
    def module_stream(module_index)
      @module_streams_cache ||= {}
      return @module_streams_cache[module_index] if @module_streams_cache.key?(module_index)

      mod_info = dbi_stream&.modules&.[](module_index)
      @module_streams_cache[module_index] =
        if mod_info && mod_info.has_stream? && stream_non_empty?(mod_info.stream_index)
          ModuleStream.load(stream_bytes(mod_info.stream_index), mod_info)
        end
    end

    def module_streams
      count = dbi_stream&.modules&.length || 0
      Array.new(count) { |i| module_stream(i) }
    end

    def load_all_modules!
      count = dbi_stream&.modules&.length || 0
      count.times { |i| module_stream(i) }
      @module_streams_cache
    end

    def resolver
      @resolver ||= Resolver.new(self)
    end

    private

    def memoize_debug_header_stream(ivar, header_method, klass)
      return instance_variable_get(ivar) if instance_variable_defined?(ivar)

      instance_variable_set(ivar, load_debug_header_stream(header_method, klass))
    end

    def load_debug_header_stream(header_method, klass)
      hdr = dbi_stream&.debug_header
      return nil unless hdr

      idx = hdr.public_send(header_method)
      return nil if idx.nil? || idx == DbiStream::NIL_STREAM || !stream_non_empty?(idx)

      klass.load(stream_bytes(idx))
    end

    def self.load_tpi_family(pdb, stream_idx)
      tpi = TpiStream.load(pdb.stream_bytes(stream_idx))
      hs_idx = tpi.header.hash_stream_index
      if tpi.header.has_hash_stream? && pdb.stream_non_empty?(hs_idx)
        tpi.hash_stream = TpiStream::HashStream.load(pdb.stream_bytes(hs_idx), tpi.header)
      end
      tpi
    end
    private_class_method :load_tpi_family
  end
end
