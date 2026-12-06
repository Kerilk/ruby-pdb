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

    attr_accessor :stream_directory,
                  :streams,
                  :info_stream,
                  :names,
                  :src_header_block,
                  :tpi_stream,
                  :ipi_stream,
                  :dbi_stream,
                  :section_headers

    def self.open(path, &block)
      ::File.open(path, "rb") do |f|
        pdb = load(f)
        block ? yield(pdb) : pdb
      end
    end

    def self.load(input, input_big = nil, *args, **kwargs)
      io = PDB.to_io(input)
      res = super(io, input_big, *args, **kwargs)
      sb = res.super_block

      dir_io = MSF.read_stream(io, sb.num_directory_bytes, sb.block_size, res.stream_directory_block_map)
      res.stream_directory = MSF::StreamDirectory.load(dir_io, input_big, res)

      sizes = res.stream_directory.stream_sizes
      blocks = res.stream_directory.stream_blocks
      res.streams = Array.new(res.stream_directory.num_streams) do |i|
        MSF.read_stream(io, sizes[i], sb.block_size, blocks[i])
      end

      if res.streams[STREAM_INFO]&.size.to_i > 0
        res.streams[STREAM_INFO].rewind
        res.info_stream = InfoStream.load(res.streams[STREAM_INFO])
      end

      if res.info_stream
        named = res.info_stream.named_streams
        if (idx = named["/names"]) && res.stream_non_empty?(idx)
          res.streams[idx].rewind
          res.names = NameStream.load(res.streams[idx])
        end
        if (idx = named["/src/headerblock"]) && res.stream_non_empty?(idx)
          res.streams[idx].rewind
          res.src_header_block = SrcHeaderBlock.load(res.streams[idx])
        end
      end

      if res.stream_non_empty?(STREAM_TPI)
        res.tpi_stream = load_tpi_family(res, STREAM_TPI)
      end

      if res.stream_non_empty?(STREAM_IPI) && res.streams[STREAM_IPI].size >= 56
        # Note: some older PDBs assign stream 4 to `/LinkInfo` instead of IPI
        unless res.info_stream&.named_streams&.value?(STREAM_IPI)
          res.ipi_stream = load_tpi_family(res, STREAM_IPI)
        end
      end

      if res.stream_non_empty?(STREAM_DBI)
        res.streams[STREAM_DBI].rewind
        res.dbi_stream = DbiStream.load(res.streams[STREAM_DBI])
        res.section_headers = res.send(:load_section_header_array, res.dbi_stream.debug_header&.section_header_stream)
      end

      res
    end

    def stream_non_empty?(idx)
      s = streams[idx]
      !s.nil? && s.size > 0
    end

    # Lazily loaded Global Symbol Index (GSI) stream (`snGSSyms`).
    def gsi_stream
      return @gsi_stream if defined?(@gsi_stream)

      idx = dbi_stream&.header&.global_symbols_stream
      @gsi_stream = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                      streams[idx].rewind
                      GsiStream.load(streams[idx])
                    end
    end

    # Lazily loaded Public Symbol Index (PSI) stream (`snPSSyms`).
    def psi_stream
      return @psi_stream if defined?(@psi_stream)

      idx = dbi_stream&.header&.public_symbols_stream
      @psi_stream = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                      streams[idx].rewind
                      PsiStream.load(streams[idx])
                    end
    end

    # Lazily loaded Global Symbol Record stream (`snSymRecs`).
    def symbol_records
      return @symbol_records if defined?(@symbol_records)

      idx = dbi_stream&.header&.sym_records_stream
      @symbol_records = if idx && idx != DbiStream::NIL_STREAM && stream_non_empty?(idx)
                          streams[idx].rewind
                          SymbolRecordStream.load(streams[idx])
                        end
    end

    # Lazily loaded optional DBI DebugHeader streams.
    def fpo_stream       = @fpo_stream       = defined?(@fpo_stream)       ? @fpo_stream       : load_debug_header_stream(:fpo_stream, FpoStream)
    def exception_stream = @exception_stream = defined?(@exception_stream) ? @exception_stream : load_debug_header_stream(:exception_stream, ExceptionStream)
    def fixup_stream     = @fixup_stream     = defined?(@fixup_stream)     ? @fixup_stream     : load_debug_header_stream(:fixup_stream, FixupStream)
    def omap_to_src      = @omap_to_src      = defined?(@omap_to_src)      ? @omap_to_src      : load_debug_header_stream(:omap_to_src_stream, OmapStream)
    def omap_from_src    = @omap_from_src    = defined?(@omap_from_src)    ? @omap_from_src    : load_debug_header_stream(:omap_from_src_stream, OmapStream)
    def token_rid_map    = @token_rid_map    = defined?(@token_rid_map)    ? @token_rid_map    : load_debug_header_stream(:token_rid_map_stream, TokenRidMapStream)
    def xdata_stream     = @xdata_stream     = defined?(@xdata_stream)     ? @xdata_stream     : load_debug_header_stream(:xdata_stream, XdataStream)
    def pdata_stream     = @pdata_stream     = defined?(@pdata_stream)     ? @pdata_stream     : load_debug_header_stream(:pdata_stream, PdataStream)
    def new_fpo_stream   = @new_fpo_stream   = defined?(@new_fpo_stream)   ? @new_fpo_stream   : load_debug_header_stream(:new_fpo_stream, NewFpoStream)

    # Lazily loaded pre-OMAP original COFF section headers (`section_header_orig_stream`).
    def section_headers_orig
      return @section_headers_orig if defined?(@section_headers_orig)

      @section_headers_orig = load_section_header_array(dbi_stream&.debug_header&.section_header_orig_stream)
    end

    # Returns the parsed {ModuleStream} for 0-based `module_index`, or `nil` if absent.
    def module_stream(module_index)
      @module_streams_cache ||= {}
      return @module_streams_cache[module_index] if @module_streams_cache.key?(module_index)

      mod_info = dbi_stream&.modules&.[](module_index)
      @module_streams_cache[module_index] =
        if mod_info && mod_info.has_stream? && stream_non_empty?(mod_info.stream_index)
          ModuleStream.load(streams[mod_info.stream_index], mod_info)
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

    def load_debug_header_stream(header_method, klass)
      hdr = dbi_stream&.debug_header
      return nil unless hdr

      idx = hdr.public_send(header_method)
      return nil if idx.nil? || idx == DbiStream::NIL_STREAM || !stream_non_empty?(idx)

      io = streams[idx]
      io.rewind
      klass.load(io)
    end

    def load_section_header_array(idx)
      return [] if idx.nil? || idx == DbiStream::NIL_STREAM || !stream_non_empty?(idx)

      sh_io = streams[idx]
      sh_io.rewind
      ImageSectionHeader.load(sh_io, nil, nil, nil, sh_io.size / 40)
    end

    def self.load_tpi_family(pdb, stream_idx)
      io = pdb.streams[stream_idx]
      io.rewind
      tpi = TpiStream.load(io)
      hs_idx = tpi.header.hash_stream_index
      if tpi.header.has_hash_stream? && pdb.stream_non_empty?(hs_idx)
        tpi.hash_stream = TpiStream::HashStream.load(pdb.streams[hs_idx], tpi.header)
      end
      tpi
    end
    private_class_method :load_tpi_family
  end
end
