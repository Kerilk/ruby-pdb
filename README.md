# ruby-pdb

A clean, modular Microsoft PDB v7.00 / CodeView reader implemented in Ruby on top of [`libbin`](https://github.com/Kerilk/libbin).

## Features

- **MSF v7.00 Container (`PDB::MSF`)**: SuperBlock, StreamDirectory, and fragmented stream reassembly (`nil` / `0xFFFFFFFF` and multi-block streams).
- **Info & String Streams (`PDB::InfoStream`, `PDB::NameStream`, `PDB::SrcHeaderBlock`)**: Version, signature, age, GUID, named stream map (`StringHash`), optional feature signatures, and `/names` + DBI `ECInfo` string tables.
- **TPI / IPI Streams (`PDB::TpiStream`)**: Full CodeView type records (`LF_CLASS`, `LF_STRUCTURE`, `LF_UNION`, `LF_ENUM`, `LF_INTERFACE`, `LF_FIELDLIST`, `LF_METHODLIST`, `LF_POINTER`, `LF_MODIFIER`, `LF_PROCEDURE`, `LF_MFUNCTION`, `LF_ARGLIST`, `LF_BITFIELD`, `LF_ARRAY`, `LF_VTSHAPE`, `LF_VFTABLE`, plus IPI `0x1601..0x1607` IDs), `NumericLeaf` scalars, `SimpleType` primitives, and auxiliary TPI Hash Stream verification (`hash_values`, `index_offsets`, `hash_adjustments`).
- **DBI Stream (`PDB::DbiStream`)**: Header, `ModuleInfo` (4-byte aligned), `SectionContribution` / `SectionContribution2`, `SegmentMap`, `FileInfo`, `ECInfo` (`NameStream`), `DebugHeader` optional streams (`FpoStream`, `NewFpoStream`, `ExceptionStream`, `PdataStream`, `XdataStream`, `FixupStream`, `OmapStream`, `TokenRidMapStream`), and PE `IMAGE_SECTION_HEADER` tables.
- **Symbols & Line Info (`PDB::GsiStream`, `PDB::PsiStream`, `PDB::SymbolRecordStream`, `PDB::ModuleStream`, `PDB::CodeView::DebugSubsections`)**: GSI/PSI hash tables and address maps, Global Symbol Record stream, per-module CodeView symbols including VC14+ records (`S_GPROC32`, `S_LPROC32`, `S_FRAMEPROC`, `S_REGREL32`, `S_CONSTANT`, `S_UDT`, `S_PROCREF`, `S_COMPILE2`, `S_COMPILE3`, `S_INLINESITE`, `S_FILESTATIC`, etc.), and C13 `DEBUG_S_LINES`, `DEBUG_S_FILECHKSMS`, `DEBUG_S_STRINGTABLE`, `DEBUG_S_FRAMEDATA`, `DEBUG_S_INLINEELINES`, `DEBUG_S_CROSSSCOPEIMPORTS`, and `DEBUG_S_CROSSSCOPEEXPORTS` subsections.
- **Resolution, Integrity Repair & Header Emission (`PDB::Resolver`, `PDB::HeaderEmitter`)**:
  - `SimpleType` and forward-reference resolution (`unique_name` / `name`), `LF_INDEX` continuation flattening, `(segment, offset)` -> RVA mapping, and RVA/line queries.
  - Automatic detection and repair of the VC8 (`mspdb80`) split-`LF_FIELDLIST` seam corruption where method entries (`LF_ONEMETHOD` / `LF_METHOD`) across an `LF_INDEX` continuation shift left by one method slot — recovering the dropped first method type index from module symbol records.
  - Readable C/C++ type header generation.

## Installation

Install the gem (requires Ruby `>= 3.1` and `libbin ~> 3.0`):

```bash
gem install ruby-pdb
```

Or add it to your `Gemfile`:

```ruby
gem "ruby-pdb"
```

Usage:

```ruby
require "ruby-pdb"

PDB::File.open("example.pdb") do |pdb|
  puts pdb.info_stream.header.guid
  issues = pdb.resolver.validate_tpi
  pdb.resolver.repair_split_fieldlists! unless issues.empty?
  puts PDB::HeaderEmitter.new(pdb).emit
end
```

CLI inspection tool:

```bash
pdb-dump example.pdb --summary --validate
pdb-dump example.pdb --repair --headers > types.h
```
