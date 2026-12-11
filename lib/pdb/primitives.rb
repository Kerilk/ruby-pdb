# frozen_string_literal: true

require "set"
require "stringio"
require "libbin"

module PDB
  class Error < StandardError; end

  # Normalizes raw binary `String` inputs to a readable `StringIO` for IO-based loaders.
  def self.to_io(input)
    input.is_a?(String) ? StringIO.new(input, "rb") : input
  end

  # Resolves `(buffer, start_pos, end_pos)` for zero-copy scanning of `String`/`StringIO`/`IO`.
  def self.buffer_slice_bounds(input, offset: nil, limit: nil)
    if input.is_a?(String)
      start_pos = offset ? Integer(offset) : 0
      end_pos = limit ? [start_pos + Integer(limit), input.bytesize].min : input.bytesize
      [input, start_pos, end_pos]
    elsif input.is_a?(StringIO)
      buf = input.string
      start_pos = offset ? Integer(offset) : input.pos
      end_pos = limit ? [start_pos + Integer(limit), buf.bytesize].min : buf.bytesize
      [buf, start_pos, end_pos]
    else
      input.seek(Integer(offset)) if offset
      buf = (limit ? input.read(Integer(limit)) : input.read) || "".b
      [buf, 0, buf.bytesize]
    end
  end

  # Base structure class for little-endian Microsoft PDB / CodeView formats.
  class Structure < LibBin::Structure
    endian :little
  end

  Enum     = LibBin::Enum
  Bitfield = LibBin::Bitfield

  # 128-bit UUID / GUID stored in mixed-endian Microsoft format (UUID).
  class GUID < Structure
    uint32 :data1
    uint16 :data2
    uint16 :data3
    uint8  :data4, length: 8

    def to_s
      format(
        "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        data1, data2, data3, *data4
      )
    end
  end

  # Sparse bitset serialized as a 32-bit word count followed by little-endian
  # uint32 words (`SparseBitVector` in LLVM / `BitVector` in MS PDB).
  class BitVector < Structure
    uint32 :word_count
    uint32 :words, length: :word_count

    def [](index)
      word = words[index / 32]
      return 0 unless word

      (word >> (index % 32)) & 1
    end

    def set?(index)
      self[index] == 1
    end

    def indices
      @indices ||= begin
        out = []
        words.each_with_index do |word, word_idx|
          next if word.zero?

          base = word_idx * 32
          32.times do |bit|
            out << (base + bit) if ((word >> bit) & 1) == 1
          end
        end
        out
      end
    end

    def to_s
      words.reverse_each.map { |v| format("%032b", v) }.join
    end
  end

  # Entry pair inside a serialized PDB HashTable (`uint32 key, uint32 value`).
  class HashTableEntry < Structure
    uint32 :key
    uint32 :value
  end

  # Generic PDB open-addressed hash table (`HashTable<uint32_t>` in LLVM / `Map` in MS PDB).
  class HashTable < Structure
    uint32 :size
    uint32 :capacity
    field  :present, BitVector
    field  :deleted, BitVector
    field  :entries, HashTableEntry, count: :size

    def to_h
      @to_h ||= begin
        deleted_set = deleted.indices.to_set
        present_list = present.indices
        result = {}
        entries.each_with_index do |entry, i|
          bucket = present_list[i]
          next if bucket.nil? || deleted_set.include?(bucket)

          result[entry.key] = entry.value
        end
        result
      end
    end
  end

  # Serialized string-keyed hash table stored in PDB Info Stream (`named_stream_map`).
  # Keys in `hash_table` are byte offsets into `string_buffer`.
  class StringHash < Structure
    uint32 :string_buffer_size
    string :string_buffer, :string_buffer_size
    field  :hash_table, HashTable

    def to_h
      @to_h ||= hash_table.to_h.each_with_object({}) do |(offset, value), out|
        name = string_at(offset)
        out[name] = value if name
      end
    end

    def string_at(offset)
      return nil if offset.nil? || offset >= string_buffer.bytesize

      string_buffer.unpack1("@#{offset}Z*")
    end
  end

  # Global string table stream (`/names`, and DBI `ECInfo` substream).
  # Format: magic `0xEFFEEFFE`, hash_version (1 or 2), packed NUL-terminated
  # strings, hash-bucket index array, and active string count.
  class NameStream < Structure
    SIGNATURE = 0xEFFEEFFE

    uint32 :signature, expect: SIGNATURE
    uint32 :hash_version
    uint32 :string_buffer_size
    string :string_buffer, :string_buffer_size
    uint32 :num_slots
    uint32 :string_offsets, length: :num_slots
    uint32 :name_count

    def string_at(offset)
      return nil if offset.nil? || offset >= string_buffer.bytesize

      string_buffer.unpack1("@#{offset}Z*")
    end

    def strings
      @strings ||= string_offsets.each_with_object({}) do |offset, out|
        next if offset.zero? && out.key?(0)

        s = string_at(offset)
        out[offset] = s if s
      end
    end

    def non_empty_strings
      @non_empty_strings ||= string_offsets.filter_map do |offset|
        next if offset.zero?

        string_at(offset)
      end
    end
  end

  # PE COFF machine architectures (`IMAGE_FILE_MACHINE_*`).
  class MachineType < Enum
    type :uint16
    map(
      unknown:      0x0000,
      target_host:  0x0001,
      i386:         0x014c,
      r3000_be:     0x0160,
      r3000:        0x0162,
      r4000:        0x0166,
      r10000:       0x0168,
      wcemipsv2:    0x0169,
      alpha:        0x0184,
      sh3:          0x01a2,
      sh3dsp:       0x01a3,
      sh3e:         0x01a4,
      sh4:          0x01a6,
      sh5:          0x01a8,
      arm:          0x01c0,
      thumb:        0x01c2,
      armnt:        0x01c4,
      am33:         0x01d3,
      powerpc:      0x01f0,
      powerpcfp:    0x01f1,
      powerpc_x360: 0x01f2,
      ia64:         0x0200,
      mips16:       0x0266,
      alpha64:      0x0284,
      mipsfpu:      0x0366,
      mipsfpu16:    0x0466,
      tricore:      0x0520,
      cef:          0x0CEF,
      ebc:          0x0EBC,
      amd64:        0x8664,
      m32r:         0x9041,
      arm64:        0xAA64,
      cee:          0xC0EE
    )
  end

  # CodeView CPU types (`CV_CFL_*` used in `S_COMPILE2` / `S_COMPILE3`).
  class CPUType < Enum
    type :uint16
    map(
      i8080:        0x00,
      i8086:        0x01,
      i80286:       0x02,
      i80386:       0x03,
      i80486:       0x04,
      pentium:      0x05,
      pentium_ii:   0x06,
      pentium_iii:  0x07,
      mips_r4000:   0x10,
      mips16:       0x11,
      mips32:       0x12,
      mips64:       0x13,
      mips_i:       0x14,
      mips_ii:      0x15,
      mips_iii:     0x16,
      mips_iv:      0x17,
      mips_v:       0x18,
      m68000:       0x20,
      m68010:       0x21,
      m68020:       0x22,
      m68030:       0x23,
      m68040:       0x24,
      alpha_21064:  0x30,
      alpha_21164:  0x31,
      alpha_21164a: 0x32,
      alpha_21264:  0x33,
      alpha_21364:  0x34,
      ppc601:       0x40,
      ppc603:       0x41,
      ppc604:       0x42,
      ppc620:       0x43,
      ppcfp:        0x44,
      ppcbe:        0x45,
      sh3:          0x50,
      sh3e:         0x51,
      sh3dsp:       0x52,
      sh4:          0x53,
      shmedia:      0x54,
      arm3:         0x60,
      arm4:         0x61,
      arm4t:        0x62,
      arm5:         0x63,
      arm5t:        0x64,
      arm6:         0x65,
      arm_xmac:     0x66,
      arm_wmmx:     0x67,
      arm7:         0x68,
      omni:         0x70,
      ia64_1:       0x80,
      ia64_2:       0x81,
      cee:          0x90,
      am33:         0xA0,
      m32r:         0xB0,
      tricore:      0xC0,
      amd64:        0xD0,
      ebc:          0xE0,
      thumb:        0xF0,
      armnt:        0xF4,
      arm64:        0xF6,
      d3d11_shader: 0x100
    )
  end

  # PE section header flags (`IMAGE_SCN_*`).
  class ImageCharacteristics < Bitfield
    type :uint32
    map(
      reserved1:              3,
      type_no_pad:            1,
      reserved2:              1,
      cnt_code:               1,
      cnt_initialized_data:   1,
      cnt_uninitialized_data: 1,
      lnk_other:              1,
      lnk_info:               1,
      reserved3:              1,
      lnk_remove:             1,
      lnk_comdat:             1,
      reserved4:              1,
      no_defer_spec_exc:      1,
      gprel:                  1,
      reserved5:              1,
      mem_purgeable:          1,
      mem_locked:             1,
      mem_preload:            1,
      align:                  4,
      lnk_nreloc_ovfl:        1,
      mem_discardable:        1,
      mem_not_cached:         1,
      mem_not_paged:          1,
      mem_shared:             1,
      mem_execute:            1,
      mem_read:               1,
      mem_write:              1
    )
  end

  # 40-byte PE COFF `IMAGE_SECTION_HEADER` stored in DBI debug header streams
  # (`section_header_stream` / `section_header_orig_stream`).
  class ImageSectionHeader < Structure
    zstring  :name, 8
    uint32   :virtual_size
    uint32   :virtual_address
    uint32   :raw_data_size
    uint32   :raw_data_pointer
    uint32   :relocations_pointer
    uint32   :line_numbers_pointer
    uint16   :num_relocations
    uint16   :num_line_numbers
    field    :characteristics, ImageCharacteristics
  end
end
