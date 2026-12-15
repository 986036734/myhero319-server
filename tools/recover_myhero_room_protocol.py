"""Recover and re-verify the MyHero room protocol (family 0x0e) facts.

Reads the shipped EngineCore.dll statically (PE section table + Capstone) and the
real gateway capture log. Never executes the client, never touches the Ghidra
project, never writes outside stdout.

Examples
    python tools/recover_myhero_room_protocol.py evidence
    python tools/recover_myhero_room_protocol.py disasm 0x100c0c00 --length 0x100
    python tools/recover_myhero_room_protocol.py create-room 0x100c0c00
    python tools/recover_myhero_room_protocol.py log artifacts/runtime/myhero_gateway.character_probe.stderr.log
    python tools/recover_myhero_room_protocol.py decode 0e0000e4b990...
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DLL = ROOT / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll"
DEFAULT_LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.character_probe.stderr.log"

sys.path.insert(0, str(ROOT))
from server.myhero_room_codec import (  # noqa: E402
    CREATE_ROOM_LENGTH,
    ROOM_INFO_LENGTH,
    RoomCodecError,
    decode_create_room_request,
    decode_room_info,
)

CREATE_ROOM_VA = 0x100C0C00
CREATE_ROOM_END = 0x100C12F0
ROOM_INFO_VA = 0x10082902
DISPATCH_VA = 0x10082890
DISPATCH_BYTE_TABLE = 0x10082F08
DISPATCH_DWORD_TABLE = 0x10082ECC
JUMP_TABLE_SIZE = 15

#: (va, expected instruction bytes, what it proves). Each entry is re-read from the
#: shipped binary, so the report never rests on a remembered byte string.
EVIDENCE: tuple[tuple[int, str, str], ...] = (
    (0x100C0CD4, "c684242c0100000e", "wire[0]=0x0e (family)"),
    (0x100C0CDC, "c684242d01000000", "wire[1]=0x00 (command)"),
    (0x100C12DC, "888c242e010000", "wire[2]=game_mode byte from [[0x1002ea40]+0x20c]"),
    (0x100C0D11, "8d942437010000", "lea dest wire+3 while esp is 8 below the frame base"),
    (0x100C0D18, "6a20", "sprintf_s size 0x20 for the name field at wire+3"),
    (0x100C0D92, "8d842457010000", "lea dest wire+0x23 for the second 32 byte text field"),
    (0x100C0DB5, "668984246f010000", "u16 store at wire+0x43"),
    (0x100C1187, "c784247101000000000000", "u32 store at wire+0x45 (zero branch)"),
    (0x100C11C7, "89842471010000", "u32 store at wire+0x45 (atoi branch)"),
    (0x100C11F7, "89842475010000", "u32 store at wire+0x49 (atoi)"),
    (0x100C109A, "88842479010000", "byte store at wire+0x4d"),
    (0x100C1180, "8884247a010000", "byte store at wire+0x4e"),
    (0x100C11CE, "c684247a01000000", "byte store at wire+0x4e (zero branch)"),
    (0x100C12B8, "668984247b010000", "u16 store at wire+0x4f"),
    (0x100C12E3, "b951000000", "send length 0x51 = 81 bytes"),
    (0x10082893, "0fb64701", "0e dispatcher: cmd = frame[1]"),
    (0x10082897, "83c0fd", "index = cmd - 3"),
    (0x100828A3, "0fb680082f0810", "byte table lookup at 0x10082f08"),
    (0x100828AA, "ff2485cc2e0810", "dword jump table at 0x10082ecc"),
    (0x10082907, "8b4f02", "room_id = u32 wire[2..5]"),
    (0x1008290A, "8908", "room_id stored to manager+0x00"),
    (0x10082917, "8b5706", "host_char_id = u32 wire[6..9]"),
    (0x10082921, "895004", "host_char_id stored to manager+0x04"),
    (0x1008291A, "8d4f0a", "room_name = NUL terminated at wire[0x0a]"),
    (0x1008290C, "807f2a03", "room_type = u8 wire[0x2a], compared with 3"),
)


class PeImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        pe = struct.unpack_from("<I", self.data, 0x3C)[0]
        section_count = struct.unpack_from("<H", self.data, pe + 6)[0]
        optional_size = struct.unpack_from("<H", self.data, pe + 20)[0]
        optional = pe + 24
        self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
        table = optional + optional_size
        self.sections = []
        for index in range(section_count):
            header = table + index * 40
            name = self.data[header : header + 8].rstrip(b"\x00").decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, header + 8
            )
            self.sections.append(
                (name, self.image_base + virtual_address, virtual_size, raw_pointer, raw_size)
            )

    def offset(self, va: int) -> int:
        for _name, start, virtual_size, raw_pointer, raw_size in self.sections:
            if start <= va < start + max(virtual_size, raw_size):
                return raw_pointer + (va - start)
        raise SystemExit(f"0x{va:08x} is not mapped by any section")

    def read(self, va: int, size: int) -> bytes:
        offset = self.offset(va)
        return self.data[offset : offset + size]

    def cstring(self, va: int) -> bytes:
        offset = self.offset(va)
        end = self.data.index(b"\x00", offset)
        return self.data[offset:end]


def disassemble(image: PeImage, va: int, length: int):
    return list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(image.read(va, length), va))


def cmd_evidence(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    results = []
    failures = 0
    for va, expected, claim in EVIDENCE:
        actual = image.read(va, len(expected) // 2).hex()
        ok = actual == expected
        failures += 0 if ok else 1
        results.append(
            {"va": f"0x{va:08x}", "expected": expected, "actual": actual, "ok": ok, "claim": claim}
        )
    groups = {}
    for index in range(0x63):
        group = image.read(DISPATCH_BYTE_TABLE + index, 1)[0]
        groups.setdefault(group, []).append(index + 3)
    jump = [
        struct.unpack_from("<I", image.read(DISPATCH_DWORD_TABLE + 4 * g, 4))[0]
        for g in range(JUMP_TABLE_SIZE)
    ]
    table = {
        f"0x{group:02x}": {
            "handler": f"0x{jump[group]:08x}",
            "commands": [f"0x{cmd:02x}" for cmd in cmds],
        }
        for group, cmds in sorted(groups.items())
        if group < JUMP_TABLE_SIZE
    }
    json.dump(
        {
            "dll": str(Path(args.dll)),
            "image_base": f"0x{image.image_base:08x}",
            "checks": results,
            "failures": failures,
            "family_0e_command_table": table,
            "room_info_handler": f"0x{jump[0]:08x}",
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 1 if failures else 0


def cmd_disasm(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    for instruction in disassemble(image, args.va, args.length):
        print(
            f"{instruction.address:08x} {instruction.bytes.hex():<20} "
            f"{instruction.mnemonic:<7} {instruction.op_str}"
        )
    return 0


def cmd_create_room(args: argparse.Namespace) -> int:
    """Annotate every store into the 81 byte create-room frame buffer."""
    image = PeImage(Path(args.dll))
    frame_offset = args.frame_offset
    hits = []
    for instruction in disassemble(image, args.va, args.length):
        text = f"{instruction.mnemonic} {instruction.op_str}"
        marker = f"esp + 0x{frame_offset:x}]"
        if marker in text or ("esp + " in text and _frame_delta(text, frame_offset) is not None):
            hits.append(
                {
                    "va": f"0x{instruction.address:08x}",
                    "bytes": instruction.bytes.hex(),
                    "text": text,
                    "wire_offset": _frame_delta(text, frame_offset),
                    "esp_adjust": _pushed_since_entry(image, args.va, instruction.address),
                }
            )
    json.dump({"frame_offset_in_esp": f"0x{frame_offset:x}", "stores": hits}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _frame_delta(text: str, frame_offset: int) -> int | None:
    marker = "esp + 0x"
    index = text.find(marker)
    if index < 0:
        return None
    end = text.find("]", index)
    if end < 0:
        return None
    try:
        value = int(text[index + len(marker) : end], 16)
    except ValueError:
        return None
    delta = value - frame_offset
    return delta if -0x40 <= delta < 0x200 else None


def _pushed_since_entry(image: PeImage, start: int, stop: int) -> int:
    """Bytes pushed between ``start`` and ``stop`` (positive means stack grew down)."""
    total = 0
    for instruction in disassemble(image, start, stop - start):
        if instruction.mnemonic == "push":
            total += 4
        elif instruction.mnemonic == "sub" and instruction.op_str.startswith("esp,"):
            total += int(instruction.op_str.split(",")[1].strip(), 16)
    return total


def _decode_and_dump(frame: bytes) -> dict:
    try:
        if len(frame) == CREATE_ROOM_LENGTH:
            return {"kind": "create_room", **decode_create_room_request(frame).to_dict()}
        if len(frame) >= ROOM_INFO_LENGTH:
            return {"kind": "room_info", **decode_room_info(frame, allow_longer=True).to_dict()}
        command = frame[1] if len(frame) > 1 else None
        return {"kind": "short", "command": command, "length": len(frame), "hex": frame.hex()}
    except RoomCodecError as exc:
        return {"kind": "error", "length": len(frame), "hex": frame.hex(), "error": str(exc)}


def cmd_decode(args: argparse.Namespace) -> int:
    frames = [bytes.fromhex(value) for value in args.hex]
    json.dump([_decode_and_dump(frame) for frame in frames], sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    path = Path(args.log)
    decoded = []
    families: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("event") != "rx_frame" or record.get("role") != "game":
            continue
        family = record.get("family")
        families[str(family)] = families.get(str(family), 0) + 1
        if family != 0x0E:
            continue
        frame = bytes.fromhex(record["payload_hex"])
        entry = _decode_and_dump(frame)
        entry.update(
            {
                "conn_id": record.get("conn_id"),
                "header_hex": record.get("header_hex"),
                "declared_length": record.get("length"),
                "ts": record.get("ts"),
            }
        )
        decoded.append(entry)
    summary = {
        "log": str(path),
        "family_counts": families,
        "room_frames": len(decoded),
        "frames": decoded,
        "create_room_lengths": sorted(
            {entry["length"] for entry in decoded if entry.get("kind") == "create_room"}
        ),
        "unknown_commands": sorted(
            {entry["command"] for entry in decoded if entry.get("kind") == "short"}
        ),
    }
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", default=str(DEFAULT_DLL))
    sub = parser.add_subparsers(dest="command", required=True)

    evidence = sub.add_parser("evidence", help="re-read every claimed instruction byte")
    evidence.set_defaults(func=cmd_evidence)

    disasm = sub.add_parser("disasm", help="disassemble a virtual address range")
    disasm.add_argument("va", type=lambda value: int(value, 0))
    disasm.add_argument("--length", type=lambda value: int(value, 0), default=0x100)
    disasm.set_defaults(func=cmd_disasm)

    create = sub.add_parser("create-room", help="annotate stores into the 81 byte frame")
    create.add_argument("va", nargs="?", type=lambda value: int(value, 0), default=CREATE_ROOM_VA)
    create.add_argument("--length", type=lambda value: int(value, 0), default=CREATE_ROOM_END - CREATE_ROOM_VA)
    create.add_argument("--frame-offset", type=lambda value: int(value, 0), default=0x12C)
    create.set_defaults(func=cmd_create_room)

    decode = sub.add_parser("decode", help="decode 0x0e frames given as hex")
    decode.add_argument("hex", nargs="+")
    decode.set_defaults(func=cmd_decode)

    log = sub.add_parser("log", help="decode every family 0x0e frame from a capture log")
    log.add_argument("log", nargs="?", default=str(DEFAULT_LOG))
    log.set_defaults(func=cmd_log)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
