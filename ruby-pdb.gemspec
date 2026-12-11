# frozen_string_literal: true

require_relative "lib/pdb/version"

Gem::Specification.new do |spec|
  spec.name          = "ruby-pdb"
  spec.version       = PDB::VERSION
  spec.authors       = ["Brice Videau"]
  spec.email         = ["brice.videau@gmail.com"]
  spec.summary       = "A clean, modular Microsoft PDB v7.00 / CodeView reader written with libbin"
  spec.description   = "Parses Microsoft MSF v7.00 containers and PDB streams (Info, /names, TPI/IPI, DBI, GSI/PSI, Global/Module Symbols, optional FPO/NewFPO, Exception/PDATA, XDATA, Fixup, OMAP, and TokenRidMap debug streams, VC14+ symbols, and C13 line, checksum, string table, frame data, inlinee lines, and cross-scope subsections), validates and repairs split LF_FIELDLIST seam corruption, and emits C/C++ type headers."
  spec.homepage      = "https://github.com/Kerilk/ruby-pdb"
  spec.license       = "BSD-2-Clause"
  spec.required_ruby_version = ">= 3.1"

  spec.metadata = {
    "homepage_uri"    => spec.homepage,
    "source_code_uri" => spec.homepage,
    "bug_tracker_uri" => "#{spec.homepage}/issues"
  }

  spec.files         = Dir["lib/**/*.rb", "bin/*", "LICENSE", "README.md"]
  spec.bindir        = "bin"
  spec.executables   = ["pdb-dump"]
  spec.require_paths = ["lib"]

  spec.add_dependency "libbin", "~> 3.0"
end
