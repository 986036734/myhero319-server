"""Recover and re-verify the MyHero prepare-room action protocol (family 0x0e).

Reads the shipped legacy EngineCore.dll statically (PE section table + Capstone
32 bit disassembly) and the real gateway capture log. Never executes the client,
never runs the PE or any Lua, never touches the Ghidra project or the gateway,
and never writes outside stdout.

The claim being verified is that the prepare / cancel-prepare / start messages
are per-command cases of the *in-room* family 0x0e switch at 0x100b0810, and
that each case is identified by the UI event id it pushes:

    cmd 0x14 -> 0x100b0875 SetRoomSize          cmd 0x1f -> 0x100b08ea PlayerReady
    cmd 0x16 -> 0x100b1180 SetTeamLife          cmd 0x21 -> 0x100b0906 CancelReady
    cmd 0x18 -> 0x100b0895 PrepareTime/Ready    cmd 0x22 -> 0x100b0922 CareerPerm
    cmd 0x1a -> 0x100b08d0 StartGame            cmd 0x23 -> 0x100b093c SetTimeWide
    cmd 0x2f -> 0x100b10d8 SetRoomOwner         cmd 0x24 -> 0x100b095a ItemPerm

Examples
    python tools/recover_myhero_prepare_actions.py evidence
    python tools/recover_myhero_prepare_actions.py actions
    python tools/recover_myhero_prepare_actions.py events
    python tools/recover_myhero_prepare_actions.py log
    python tools/recover_myhero_prepare_actions.py disasm 0x100b08ea --length 0x40
    python tools/recover_myhero_prepare_actions.py decode 0e1f01000000
    python tools/recover_myhero_prepare_actions.py report
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.rooms.stderr.log"

sys.path.insert(0, str(ROOT))
from server.myhero_prepare_actions_codec import (  # noqa: E402
    IGNORED_BY_ROOM_LIST_LAYER,
    IGNORED_BY_COMPONENT,
    PREPARE_ACTION_SPECS,
    PREPARE_FAMILY,
    PrepareActionCodecError,
    decode_prepare_action,
    describe_actions,
)

#: The one build every address below is valid for.
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

#: In-room component switch: index = cmd - 0x12, byte table then dword table.
COMPONENT_DISPATCH_VA = 0x100B0810
COMPONENT_CMD_BASE = 0x12
COMPONENT_CMD_SPAN = 0x55
COMPONENT_BYTE_TABLE = 0x100B14FC
COMPONENT_DWORD_TABLE = 0x100B14A4
#: The jump table lives directly below the byte table, so at most this many
#: dwords can be read before the two tables would overlap.
COMPONENT_GROUP_CAPACITY = (COMPONENT_BYTE_TABLE - COMPONENT_DWORD_TABLE) // 4

#: Room-list switch: index = cmd - 3, used to show what the outer layer ignores.
ROOMLIST_DISPATCH_VA = 0x10082890
ROOMLIST_BYTE_TABLE = 0x10082F08
ROOMLIST_DWORD_TABLE = 0x10082ECC
ROOMLIST_GROUP_COUNT = 15
ROOMLIST_IGNORE_STUB = 0x10082EA4

#: The 0x0e/0x2a snapshot consumer, reached from both dispatch layers.
SNAPSHOT_CONSUMER_VA = 0x100B18E0

#: (va, expected bytes, claim). Every entry is re-read from the shipped binary so
#: no conclusion below rests on a remembered byte string.
EVIDENCE: tuple[tuple[int, str, str], ...] = (
    # in-room component dispatch
    (0x100B0853, "0fb64301", "component: command = frame[1]"),
    (0x100B0857, "83c0ee", "component: index = command - 0x12"),
    (0x100B085E, "83f855", "component: bound cmp index,0x55"),
    (0x100B0867, "0fb680fc140b10", "component: byte table at 0x100b14fc"),
    (0x100B086E, "ff2485a4140b10", "component: dword jump table at 0x100b14a4"),
    # ready / cancel-ready
    (0x100B08EF, "8b4b02", "cmd 0x1f reads dword frame[2] (player_id)"),
    (0x100B08F8, "68d4040000", "cmd 0x1f pushes event 0x4d4"),
    (0x100B090B, "8b4b02", "cmd 0x21 reads dword frame[2] (player_id)"),
    (0x100B0914, "68d5040000", "cmd 0x21 pushes event 0x4d5"),
    # ready progress / start
    (0x100B089A, "0fb74b04", "cmd 0x18 word frame[4] -> PrepareTime"),
    (0x100B08A4, "68e2040000", "cmd 0x18 pushes event 0x4e2"),
    (0x100B08B2, "0fb74b02", "cmd 0x18 word frame[2] -> ReadyStart addend"),
    (0x100B08BF, "03ce", "cmd 0x18 adds the two u16 fields"),
    (0x100B08C2, "68e1040000", "cmd 0x18 pushes event 0x4e1"),
    (0x100B08DE, "68d6040000", "cmd 0x1a pushes event 0x4d6 (StartGame)"),
    # settings cases
    (0x100B087A, "0fb64b02", "cmd 0x14 byte frame[2] (room_size)"),
    (0x100B088B, "68d0040000", "cmd 0x14 pushes event 0x4d0"),
    (0x100B1185, "0fb74b02", "cmd 0x16 word frame[2] (team_life)"),
    (0x100B119B, "68f8040000", "cmd 0x16 pushes event 0x4f8"),
    (0x100B0941, "8b4b02", "cmd 0x23 dword frame[2]"),
    (0x100B0950, "68d1040000", "cmd 0x23 pushes event 0x4d1"),
    (0x100B10DD, "8b4b02", "cmd 0x2f dword frame[2] (owner id)"),
    (0x100B10E0, "894804", "cmd 0x2f stores to manager+0x04"),
    # component <-> global agreement on 0x2a
    (0x100B0AAC, "e82f0e0000", "component cmd 0x2a tail-calls 0x100b18e0"),
    (0x10082989, "a190ab9c10", "room-list loads the PrepareRoom object 0x109cab90"),
    (0x10082990, "e84bef0200", "room-list cmd 0x2a calls the same 0x100b18e0"),
    # room-list layer: most action commands land on the ignore stub
    (0x10082897, "83c0fd", "room-list: index = command - 3"),
    (0x100828A3, "0fb680082f0810", "room-list: byte table at 0x10082f08"),
    (0x100828AA, "ff2485cc2e0810", "room-list: dword jump table at 0x10082ecc"),
    (0x10082EA4, "b001", "ignore stub: mov al,1 then return"),
    # event registration pairs (id, name)
    (0x100EE05D, "68d60400006828578610", "(0x4d6, ege_PrepareRoom_StartGame)"),
    (0x100EE0E2, "68d40400006844578610", "(0x4d4, ege_PrepareRoom_PlayerReady)"),
    (0x100EE167, "68d50400006860578610", "(0x4d5, ege_PrepareRoom_PlayerCancelReady)"),
    (0x100EE1EC, "68d90400006884578610", "(0x4d9, ege_PrepareRoom_AddUser)"),
    (0x100EE2F6, "68db04000068b8578610", "(0x4db, ege_PrepareRoom_AddUserEnd)"),
    (0x100EE37B, "68dc04000068d4578610", "(0x4dc, ege_PrepareRoom_ClearUser)"),
    (0x100EE400, "68dd04000068f0578610", "(0x4dd, ege_PrepareRoom_SetMap)"),
    (0x100EE828, "68e104000068dc588610", "(0x4e1, ege_PrepareRoom_ReadyStart)"),
)


class PeImage:
    """Minimal read-only PE32 section mapper (no pefile dependency)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        pe = struct.unpack_from("<I", self.data, 0x3C)[0]
        section_count = struct.unpack_from("<H", self.data, pe + 6)[0]
        optional_size = struct.unpack_from("<H", self.data, pe + 20)[0]
        optional = pe + 24
        self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
        table = optional + optional_size
        self.sections: list[tuple[str, int, int, int, int]] = []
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

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.read(va, 4), 0)[0]

    def section_of(self, va: int) -> str:
        for name, start, virtual_size, _raw_pointer, raw_size in self.sections:
            if start <= va < start + max(virtual_size, raw_size):
                return name
        return "?"

    def cstring(self, va: int, limit: int = 0x50) -> str | None:
        """Return a printable ASCII string at ``va`` or None if it is not one."""
        offset = self.offset(va)
        end = self.data.find(b"\x00", offset, offset + limit)
        if end < 0:
            return None
        blob = self.data[offset:end]
        if not blob or not all(0x20 <= byte < 0x7F for byte in blob):
            return None
        return blob.decode("ascii")


def disassemble(image: PeImage, va: int, length: int):
    return list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(image.read(va, length), va))


def recover_component_table(image: PeImage) -> dict[str, Any]:
    """Map every in-room command to its case address through the two tables."""
    groups: dict[int, list[int]] = {}
    for index in range(COMPONENT_CMD_SPAN + 1):
        group = image.read(COMPONENT_BYTE_TABLE + index, 1)[0]
        groups.setdefault(group, []).append(COMPONENT_CMD_BASE + index)
    # The byte table uses group values up to 0x13, so the count is derived from
    # the table itself rather than assumed.
    group_count = min(max(groups) + 1, COMPONENT_GROUP_CAPACITY)
    jump = {
        group: image.u32(COMPONENT_DWORD_TABLE + 4 * group)
        for group in range(group_count)
    }
    cases: dict[int, int] = {}
    for group, commands in groups.items():
        target = jump.get(group, 0)
        for command in commands:
            cases[command] = target
    return {
        "dispatch_va": f"0x{COMPONENT_DISPATCH_VA:08x}",
        "index_base": f"0x{COMPONENT_CMD_BASE:02x}",
        "byte_table": f"0x{COMPONENT_BYTE_TABLE:08x}",
        "dword_table": f"0x{COMPONENT_DWORD_TABLE:08x}",
        "jump_groups": {f"0x{g:02x}": f"0x{t:08x}" for g, t in jump.items()},
        "cases": {
            f"0x{command:02x}": f"0x{target:08x}" if target else None
            for command, target in sorted(cases.items())
        },
    }


def recover_roomlist_table(image: PeImage) -> dict[str, Any]:
    """Map every room-list command to its handler, to show the outer layer."""
    groups: dict[int, list[int]] = {}
    for index in range(0x63):
        group = image.read(ROOMLIST_BYTE_TABLE + index, 1)[0]
        groups.setdefault(group, []).append(index + 3)
    jump = {
        group: image.u32(ROOMLIST_DWORD_TABLE + 4 * group)
        for group in range(ROOMLIST_GROUP_COUNT)
    }
    return {
        "dispatch_va": f"0x{ROOMLIST_DISPATCH_VA:08x}",
        "ignore_stub": f"0x{ROOMLIST_IGNORE_STUB:08x}",
        "ignored_commands": [
            f"0x{command:02x}"
            for group, commands in sorted(groups.items())
            if jump.get(group) == ROOMLIST_IGNORE_STUB
            for command in sorted(commands)
        ],
    }


def recover_event_names(image: PeImage) -> dict[int, str]:
    """Recover ``(event id, ege_* name)`` from the ``push id; push name`` pairs."""
    text = next(section for section in image.sections if section[0] == ".text")
    _name, _start, _virtual_size, raw_pointer, raw_size = text
    blob = image.data[raw_pointer : raw_pointer + raw_size]
    found: dict[int, str] = {}
    cursor = 0
    while True:
        cursor = blob.find(b"\x68", cursor + 1)
        if cursor < 0 or cursor + 10 >= len(blob):
            break
        if blob[cursor + 5] != 0x68:
            continue
        event_id = struct.unpack_from("<I", blob, cursor + 1)[0]
        pointer = struct.unpack_from("<I", blob, cursor + 6)[0]
        if not 0x400 <= event_id <= 0x700:
            continue
        if image.section_of(pointer) != ".rdata":
            continue
        name = image.cstring(pointer)
        if name and name.startswith("ege_"):
            found.setdefault(event_id, name)
    return found


def verify_binary_evidence(dll_path: Path = DEFAULT_DLL) -> dict[str, Any]:
    """Re-read every claimed instruction byte and rebuild both dispatch tables."""
    image = PeImage(dll_path)
    digest = hashlib.sha256(image.data).hexdigest()
    checks = []
    failures = 0
    for va, expected, claim in EVIDENCE:
        actual = image.read(va, len(expected) // 2).hex()
        ok = actual == expected
        failures += 0 if ok else 1
        checks.append(
            {"va": f"0x{va:08x}", "expected": expected, "actual": actual, "ok": ok, "claim": claim}
        )
    component = recover_component_table(image)
    roomlist = recover_roomlist_table(image)
    events = recover_event_names(image)

    mismatches = []
    for command, spec in PREPARE_ACTION_SPECS.items():
        binary_case = component["cases"].get(f"0x{command:02x}")
        if binary_case != f"0x{spec.case_va:08x}":
            mismatches.append(
                {
                    "command": f"0x{command:02x}",
                    "codec_case_va": f"0x{spec.case_va:08x}",
                    "binary_case_va": binary_case,
                }
            )
        binary_event = events.get(spec.event_id)
        if binary_event is None:
            mismatches.append(
                {"command": f"0x{command:02x}", "missing_event_id": f"0x{spec.event_id:04x}"}
            )

    return {
        "dll": str(dll_path),
        "dll_sha256": digest,
        "dll_sha256_matches_expected": digest == EXPECTED_DLL_SHA256,
        "image_base": f"0x{image.image_base:08x}",
        "checks": checks,
        "failures": failures,
        "component_table": component,
        "roomlist_table": roomlist,
        "event_names": {
            f"0x{event_id:04x}": name for event_id, name in sorted(events.items())
        },
        "codec_vs_binary_mismatches": mismatches,
        "ignored_by_roomlist_from_codec": [f"0x{c:02x}" for c in IGNORED_BY_ROOM_LIST_LAYER],
        "ignored_by_component_from_codec": [f"0x{c:02x}" for c in IGNORED_BY_COMPONENT],
    }


def verify_capture_log(log_path: Path = DEFAULT_LOG) -> dict[str, Any]:
    """Summarise the real capture: what the server sent and what the client sent."""
    received: list[dict[str, Any]] = []
    sent: list[dict[str, Any]] = []
    unparsed = 0
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            unparsed += 1
            continue
        event = record.get("event")
        if event not in ("rx_frame", "tx_frame") or record.get("role") != "game":
            continue
        payload = record.get("payload_hex", "")
        if not payload or "redacted" in payload:
            continue
        frame = bytes.fromhex(payload)
        entry = {
            "conn_id": record.get("conn_id"),
            "command": record.get("command"),
            "family": record.get("family"),
            "length": record.get("length"),
            "hex": frame.hex(),
            "ts": record.get("ts"),
        }
        (received if event == "rx_frame" else sent).append(entry)

    client_family_0e = [entry for entry in received if entry["family"] == PREPARE_FAMILY]
    server_family_0e = [entry for entry in sent if entry["family"] == PREPARE_FAMILY]
    parameterless_client = [entry for entry in client_family_0e if entry["length"] == 2]

    # The log is appended live by the running gateway, so anything derived from it
    # is computed at call time rather than asserted from a remembered count.
    frames_by_conn: dict[Any, list[dict[str, Any]]] = {}
    for entry in received:
        frames_by_conn.setdefault(entry["conn_id"], []).append(entry)
    per_connection = []
    for conn_id, sequence in sorted(frames_by_conn.items(), key=lambda item: item[0] or 0):
        sequence.sort(key=lambda item: item["ts"] or 0)
        last_041a: float | None = None
        delays: list[float] = []
        occurrences = 0
        for entry in sequence:
            if entry["hex"] == "041a":
                last_041a = entry["ts"]
            elif entry["hex"] == "0e17":
                occurrences += 1
                if last_041a is not None:
                    delays.append(round(entry["ts"] - last_041a, 3))
        per_connection.append(
            {
                "conn_id": conn_id,
                "room_entries": sum(1 for entry in sequence if entry["hex"].startswith("0e00")),
                "0e17_count": occurrences,
                "0e17_delay_after_041a_s": delays,
            }
        )
    never_sent = [
        f"0x{command:02x}"
        for command in sorted(PREPARE_ACTION_SPECS)
        if not any(entry["hex"][2:4] == f"{command:02x}" for entry in server_family_0e)
    ]
    return {
        "log": str(log_path),
        "unparsable_lines": unparsed,
        "connections": sorted({entry["conn_id"] for entry in received + sent}),
        "client_frames": len(received),
        "server_frames": len(sent),
        "client_family_0e_count": len(client_family_0e),
        "server_family_0e_count": len(server_family_0e),
        "client_family_0e_commands": sorted(
            {f"0x{entry['hex'][2:4]}" for entry in client_family_0e}
        ),
        "server_family_0e_commands": sorted(
            {f"0x{entry['hex'][2:4]}" for entry in server_family_0e}
        ),
        "client_parameterless_family_0e": [
            {"command": f"0x{entry['hex'][2:4]}", "hex": entry["hex"], "conn_id": entry["conn_id"]}
            for entry in parameterless_client
        ],
        "client_0e17_occurrences": [
            {
                "conn_id": entry["conn_id"],
                "length": entry["length"],
                "hex": entry["hex"],
                "ts": entry["ts"],
            }
            for entry in client_family_0e
            if entry["hex"].startswith("0e17")
        ],
        "client_0e17_per_connection": per_connection,
        "action_commands_never_sent_by_server": never_sent,
    }

def cmd_evidence(args: argparse.Namespace) -> int:
    result = verify_binary_evidence(Path(args.dll))
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if result["failures"] or not result["dll_sha256_matches_expected"] else 0


def cmd_actions(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    table = recover_component_table(image)
    rows = []
    for entry in describe_actions():
        command = entry["command"]
        rows.append(
            {
                **entry,
                "binary_case_va": table["cases"].get(f"0x{command:02x}"),
                "agrees_with_binary": table["cases"].get(f"0x{command:02x}")
                == entry["case_va"],
            }
        )
    json.dump({"component": table, "actions": rows}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    events = recover_event_names(image)
    json.dump(
        {f"0x{event_id:04x}": name for event_id, name in sorted(events.items())},
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    json.dump(verify_capture_log(Path(args.log)), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_disasm(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    for instruction in disassemble(image, args.va, args.length):
        print(
            f"{instruction.address:08x} {instruction.bytes.hex():<24} "
            f"{instruction.mnemonic:<7} {instruction.op_str}"
        )
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    out = []
    for value in args.hex:
        frame = bytes.fromhex(value)
        try:
            out.append(decode_prepare_action(frame, allow_longer=True).to_dict())
        except PrepareActionCodecError as exc:
            out.append({"hex": frame.hex(), "error": str(exc)})
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def build_report(dll_path: Path = DEFAULT_DLL, log_path: Path = DEFAULT_LOG) -> dict[str, Any]:
    binary = verify_binary_evidence(dll_path)
    log = verify_capture_log(log_path)
    return {
        "binary": {
            key: binary[key]
            for key in (
                "dll_sha256",
                "dll_sha256_matches_expected",
                "failures",
                "codec_vs_binary_mismatches",
            )
        },
        "component_table": binary["component_table"],
        "roomlist_table": binary["roomlist_table"],
        "event_names": binary["event_names"],
        "actions": describe_actions(),
        "log": log,
    }


def cmd_report(args: argparse.Namespace) -> int:
    json.dump(
        build_report(Path(args.dll), Path(args.log)), sys.stdout, indent=2, ensure_ascii=False
    )
    sys.stdout.write("\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", default=str(DEFAULT_DLL))
    sub = parser.add_subparsers(dest="command", required=True)

    evidence = sub.add_parser("evidence", help="re-read every claimed instruction byte")
    evidence.set_defaults(func=cmd_evidence)

    actions = sub.add_parser("actions", help="list modelled actions and their binary cases")
    actions.set_defaults(func=cmd_actions)

    events = sub.add_parser("events", help="recover event id -> ege_* name pairs")
    events.set_defaults(func=cmd_events)

    log = sub.add_parser("log", help="summarise a gateway capture log")
    log.add_argument("log", nargs="?", default=str(DEFAULT_LOG))
    log.set_defaults(func=cmd_log)

    disasm = sub.add_parser("disasm", help="disassemble a virtual address range")
    disasm.add_argument("va", type=lambda value: int(value, 0))
    disasm.add_argument("--length", type=lambda value: int(value, 0), default=0x100)
    disasm.set_defaults(func=cmd_disasm)

    decode = sub.add_parser("decode", help="decode 0x0e action frames given as hex")
    decode.add_argument("hex", nargs="+")
    decode.set_defaults(func=cmd_decode)

    report = sub.add_parser("report", help="emit the full JSON report body")
    report.add_argument("log", nargs="?", default=str(DEFAULT_LOG))
    report.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
