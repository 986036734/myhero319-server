"""Disassemble a PE file around a raw file offset without loading the binary."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, Cs


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("offset", type=lambda value: int(value, 0))
    parser.add_argument("--before", type=lambda value: int(value, 0), default=0x80)
    parser.add_argument("--after", type=lambda value: int(value, 0), default=0x100)
    args = parser.parse_args()

    data = args.binary.read_bytes()
    pe = u32(data, 0x3C)
    section_count = u16(data, pe + 6)
    optional_size = u16(data, pe + 20)
    optional = pe + 24
    image_base = u32(data, optional + 28)
    section_table = optional + optional_size

    section = None
    for index in range(section_count):
        header = section_table + index * 40
        raw_size = u32(data, header + 16)
        raw_pointer = u32(data, header + 20)
        if raw_pointer <= args.offset < raw_pointer + raw_size:
            section = (u32(data, header + 12), raw_pointer)
            break
    if section is None:
        raise SystemExit("offset is not in a PE section")

    virtual_address, raw_pointer = section
    start = max(raw_pointer, args.offset - args.before)
    end = min(len(data), args.offset + args.after)
    address = image_base + virtual_address + (start - raw_pointer)

    disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
    for instruction in disassembler.disasm(data[start:end], address):
        file_offset = raw_pointer + instruction.address - image_base - virtual_address
        marker = "=>" if file_offset <= args.offset < file_offset + instruction.size else "  "
        raw = instruction.bytes.hex(" ")
        print(
            f"{marker} file+0x{file_offset:08x} va=0x{instruction.address:08x} "
            f"{raw:<24} {instruction.mnemonic:<8} {instruction.op_str}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
