# frozen_string_literal: true

require_relative "pdb/version"
require_relative "pdb/primitives"
require_relative "pdb/msf"
require_relative "pdb/info_stream"
require_relative "pdb/codeview/numeric"
require_relative "pdb/codeview/type_records"
require_relative "pdb/codeview/symbol_records"
require_relative "pdb/codeview/debug_subsections"
require_relative "pdb/tpi_stream"
require_relative "pdb/dbi_stream"
require_relative "pdb/debug_streams"
require_relative "pdb/symbol_streams"
require_relative "pdb/resolver"
require_relative "pdb/header_emitter"
require_relative "pdb/file"

# Backwards-compatible top-level alias matching the initial prototype.
PDBFile = PDB::File
