"""Recover and re-verify the MyHero S2C 0x0e/0x2a prepare-room frame layout.

Reads the shipped EngineCore.dll statically (PE section table + Capstone) and
never executes the client, never touches the Ghidra project, and only writes to
stdout. This file is deliberately pure ASCII so no console code page can corrupt
it; the GBK strings it checks are spelled with unicode escapes.

Every claim from the initial handler/SceneObjectDataManager recovery
(artifacts/reports/deepseek_prepare_room_protocol_20261128.json) and the
complete 70-byte UI consumer recovery
(artifacts/reports/gemini_prepare_roster_20261128.json and
artifacts/reports/gemini_prepare_codec_semantic_update_20261128.json) is tied
to a (virtual address, expected instruction bytes) anchor below or reused
read-only from tools/recover_myhero_prepare_roster.py, so ``evidence`` re-reads
the shipped binary directly instead of trusting remembered bytes.

Examples
    python tools/recover_myhero_prepare_room.py evidence
    python tools/recover_myhero_prepare_room.py disasm 0x100b18e0 --length 0x140
    python tools/recover_myhero_prepare_room.py scan 0x82 0x83 0xbc 0xc0
    python tools/recover_myhero_prepare_room.py xcallers 0x101e3720
    python tools/recover_myhero_prepare_room.py rtti GamePro_PrepareRoom
    python tools/recover_myhero_prepare_room.py frames
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
#: The task's single source of truth. artifacts/myhero_original_baseline_v3/EngineCore.dll
#: has the same SHA256, so every VA below applies to both files.
DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"

sys.path.insert(0, str(ROOT))
from server.myhero_prepare_room_codec import (  # noqa: E402
    CAMP_BLUE,
    CAMP_NONE,
    CAMP_RED,
    FLAG_AVOID_KICK,
    FLAG_HIDE_NAME,
    FLAG_REVERSE_KICK,
    HEADER_LENGTH,
    MAX_NAME_BYTES,
    NAME_CAPACITY,
    PLAYER_COUNT_OFFSET,
    PLAYER_ENTRY_LENGTH,
    SEX_FEMALE,
    SEX_MALE,
    PreparePlayer,
    PrepareRoomCodecError,
    decode_prepare_room,
    encode_prepare_room,
)
from tools import recover_myhero_prepare_roster as roster_evidence  # noqa: E402

#: S2C 0x0e/0x2a handler entered from the family 0x0e dispatcher (0x10082989).
PREPARE_HANDLER_VA = 0x100B18E0
PREPARE_HANDLER_END = 0x100B1A16

#: Consumer of one 0x46 byte player entry: SceneObjectDataManager vtable slot +0x18.
ENTRY_CONSUMER_VA = 0x101E0FD0
ENTRY_CONSUMER_END = 0x101E113B

#: MSVC std::vector<70 byte entry>::push_back, called once per entry.
ENTRY_VECTOR_PUSH_VA = 0x100B3C00

#: (va, expected instruction bytes, what it proves). Every entry is re-read from
#: the shipped binary by the `evidence` command. Additional UI consumer anchors
#: (0x4d9 EventParm marshaller, UserDataManager::+0x0c, eCampType enum,
#: Character/SceneObject camp/colour/VIP/HideName chains) are reused read-only
#: from tools/recover_myhero_prepare_roster.py.
EVIDENCE: tuple[tuple[int, str, str], ...] = (
    # ---- 0x0e/2a header -------------------------------------------------
    (0x100B18E0, "83ec0c53", "handler prologue of S2C 0e/2a"),
    (0x100B18E4, "8b5c2418", "ebx = arg2 = frame base"),
    (0x100B1927, "807b1200", "cmp byte [ebx+0x12],0 -> player_count at wire[0x12]"),
    (0x100B192D, "8d7b13", "player array starts at wire[0x13] = 19"),
    (0x100B1938, "8b0db4ab9c10", "SceneObjectDataManager loaded from 0x109cabb4"),
    (0x100B1940, "8b4218", "SceneObjectDataManager vtable +0x18 called per entry"),
    (0x100B1943, "57", "the 70 byte entry pointer is that call's argument"),
    (0x100B1952, "8b0db0ab9c10", "UserDataManager loaded from 0x109cabb0"),
    (0x100B1958, "0fb64310", "u8 wire[0x10] (main player camp) pushed to UserDataManager::+0x0c"),
    (0x100B195E, "8b520c", "UserDataManager vtable +0x0c (0x10264da0) writes +0xf8 main camp"),
    (0x100B194B, "83c746", "add edi,0x46 -> player entry stride 70"),
    (0x100B196E, "0fb77302", "map_id = u16 wire[2..3]"),
    (0x100B1977, "39b070020000", "map_id compared with GameMain+0x270"),
    (0x100B1988, "897038", "map_id stored to GameMain+0x38, previous value at +0x270"),
    (0x100B1990, "8b5304", "u32 wire[4..7]"),
    (0x100B1993, "89500c", "u32 wire[4..7] stored to GameMain+0x0c"),
    (0x100B199B, "8b4b08", "u32 wire[8..0x0b]"),
    (0x100B199E, "894810", "u32 wire[8..0x0b] stored to GameMain+0x10"),
    (0x100B19A6, "0fb6530d", "u8 wire[0x0d]"),
    (0x100B19AA, "895014", "u8 wire[0x0d] stored to GameMain+0x14"),
    (0x100B19B2, "0fb74b0e", "u16 wire[0x0e..0x0f]"),
    (0x100B19B6, "894818", "u16 wire[0x0e] stored to GameMain+0x18"),
    (0x100B19BE, "0fb74b0e", "u16 wire[0x0e] read again for the log call"),
    (0x100B19F6, "384b11", "cmp byte [ebx+0x11],cl -> header[0x11] room_locked read"),
    (0x100B19F9, "0f95c1", "setne cl -> header[0x11] becomes a boolean argument"),
    (0x100B1A07, "c7442404ea040000", "event 0x4ea receives that boolean"),
    (0x100B19E4, "68dd040000", "event 0x4dd receives map_id"),
    # ---- 0x46 byte player entry consumer (SceneObjectDataManager slot +0x18) --
    (0x101E100A, "8b08", "entry[0x00] dword (m_nCharID) is the scene object lookup key"),
    (0x101E102D, "7561", "an already known key skips creation but is still refreshed"),
    (0x101E1034, "e86a311900", "stCharacterData allocated with 0x128 bytes"),
    (0x101E1096, "8a5145", "entry[0x45] u8 (m_nCampType)"),
    (0x101E1099, "885050", "entry[0x45] -> stCharacterData+0x50 (camp)"),
    (0x101E10A2, "50", "stCharacterData+0x34 is the name destination"),
    (0x101E10A6, "83c209", "entry+0x09 (36B name field 0x09..0x2c) is the name source"),
    (0x101E10A9, "e842e7e3ff", "name assigned by the byte-wise reader 0x1001f7f0"),
    (0x101E10B7, "8a4204", "entry[0x04] u8 (m_nSex)"),
    (0x101E10BA, "884130", "entry[0x04] -> stCharacterData+0x30 (SexType)"),
    (0x101E10C3, "8a4242", "entry[0x42] u8 (m_NameColour index)"),
    (0x101E10C6, "888182000000", "entry[0x42] -> stCharacterData+0x82 (NameColour)"),
    (0x101E10D2, "8a4241", "entry[0x41] u8 (item-buff flags bit0..2)"),
    (0x101E10D5, "888183000000", "entry[0x41] -> stCharacterData+0x83 (flags)"),
    (0x101E10DE, "0fb75105", "entry[0x05] u16 LE (m_nLevel)"),
    (0x101E10E5, "895028", "entry[0x05] -> stCharacterData+0x28 (level)"),
    (0x101E10E8, "33c9", "xor ecx,ecx before the per-player reset"),
    (0x101E10ED, "66898a88000000", "object+0x88 word zeroed by every snapshot"),
    (0x101E10F7, "c6808000000000", "object+0x80 byte zeroed by every snapshot"),
    (0x101E1101, "c6818100000000", "object+0x81 byte zeroed by every snapshot"),
    (0x101E110B, "0fb64243", "entry[0x43] u8 (m_VipLevel)"),
    (0x101E1112, "8981bc000000", "entry[0x43] -> stCharacterData+0xbc (VipLevel)"),
    (0x101E111B, "0fb64244", "entry[0x44] u8 (m_VipType)"),
    (0x101E1122, "8981c0000000", "entry[0x44] -> stCharacterData+0xc0 (VipType)"),
    # ---- sibling consumer of the same 0x46 byte layout --------------------
    (0x101E12E6, "8a5145", "sibling reader: entry[0x45] (m_nCampType)"),
    (0x101E12E9, "889085000000", "sibling reader: entry[0x45] -> object+0x85, not +0x50"),
    (0x101E130A, "8a4204", "sibling reader: entry[0x04] (m_nSex) again"),
    (0x101E1331, "0fb75105", "sibling reader: entry[0x05] (m_nLevel) again"),
    # ---- 07/01 MainUserData consumer (slot +0x20): proves +0x30 sex & +0x28 level
    (0x101E29E9, "8a4826", "07/01 wire[0x26] read as one byte"),
    (0x101E29EC, "884a30", "07/01 wire[0x26] -> object+0x30, the same field entry[0x04] uses"),
    (0x101E29F2, "0fb74227", "07/01 wire[0x27] u16"),
    (0x101E29F9, "894128", "07/01 wire[0x27] -> object+0x28, the same level field entry[0x05] uses"),
    (0x101E29C9, "8b4df0", "07/01 consumer loads the object it just resolved"),
    (0x101E29CF, "e84c42e4ff", "07/01 name assigned into object+0x34"),
    # ---- SexType model selection: only 1 and 2 are legal ------------------
    (0x10073DCF, "83e801", "SexType value 1 handled"),
    (0x10073DD4, "83e801", "SexType value 2 handled"),
    (0x10073DE8, "6834fc8510", "rejection logs FakeObjectManager::UpdateFakeCharacterSex"),
    (0x10073DED, "6860fc8510", "rejection format is SexType:%d ContainerType:%d"),
    # ---- boot binding of the two objects the handler uses ----------------
    (0x1007FA73, "a3b0ab9c10", "0x109cabb0 = UserDataManager bound from id 0x46e"),
    (0x1007FA94, "a3b4ab9c10", "0x109cabb4 = SceneObjectDataManager bound from id 0x46f"),
    (0x10082989, "a190ab9c10", "global dispatcher passes the GamePro_PrepareRoom instance"),
    (0x1007FBE9, "a390ab9c10", "0x109cab90 = GamePro_PrepareRoom instance, created once"),
    # ---- sibling 0x0e/0x12 case in GamePro_PrepareRoom::+0x20 (0x100b0810) ---
    (0x100B0C2F, "0fb6530c", "0x0e/0x12 reads wire[0x0c], which 0x0e/2a never reads"),
    (0x100B0C33, "895008", "0x0e/0x12 stores wire[0x0c] to GameMain+0x08"),
    (0x100B0C6F, "807b0c07", "0x0e/0x12 skips its UI event when wire[0x0c] == 7"),
    # ---- name handling ---------------------------------------------------
    (0x1001F80B, "8bc2", "name assign walks bytes until NUL"),
    (0x1001F811, "8a08", "byte-wise strlen over the entry name"),
    (0x1001F814, "84c9", "no wide-char or encoding conversion in the read path"),
    # ---- the 0x46 copy into the vector ----------------------------------
    (0x100B3C6D, "83c346", "push_back advances by 0x46"),
    (0x100B3C70, "895e10", "vector last pointer updated"),
    (0x100B3C19, "b8eba00eea", "container divides by 0x46 to get element count"),
    (0x100B3C22, "c1fa06", "sar 6 after the 0xea0ea0eb magic -> /70"),
    (0x100B3C7A, "c20400", "push_back takes one stack argument, no count"),
    # ---- snapshot semantics: the list is erased before it is refilled ---
    (0x100B191B, "50", "last argument of the erase call is the vector base"),
    (0x100B1920, "e87b250000", "erase(first,last) called before the player loop"),
    (0x100B3F1C, "894610", "erase writes the new last pointer back"),
)

#: GBK strings that name a field of the 0x0e/2a frame. Written as escapes so the
#: source file stays ASCII and no console code page can corrupt it.
GBK_STRINGS: tuple[tuple[int, bytes, str], ...] = (
    (
        0x10861904,
        b"SendRoomPreapareData"
        + "\u670d\u52a1\u5668\u8bbe\u7f6e\u56e2\u961f\u751f\u547d\u4e3a\uff1a%d".encode("gbk"),
        "0x0e/2a reader logs header[0x0e] as the team life it just stored",
    ),
    (
        0x1085FC60,
        b"%s " + "\u610f\u5916\u7684SexType:%d ContainerType:%d".encode("gbk"),
        "model selector 0x10073db0 rejects a SexType outside 1 and 2",
    ),
)

#: (vtable address, expected RTTI name, {slot offset: expected function}). The name
#: is re-read through the MSVC CompleteObjectLocator that sits just before the
#: vtable, so a wrong table cannot pass by accident.
VTABLE_CHECKS: tuple[tuple[int, str, dict[int, int]], ...] = (
    (
        0x1087E664,
        ".?AVSceneObjectDataManager@@",
        {0x0C: 0x101E1220, 0x18: 0x101E0FD0, 0x20: 0x101E28E0},
    ),
    (0x10861994, ".?AVGamePro_PrepareRoom@@", {0x00: 0x100B0660, 0x20: 0x100B0810}),
    (0x1088BCF4, ".?AVUserDataManager@@", {0x04: 0x10264500, 0x0C: 0x10264DA0}),
    (0x1087E488, ".?AUstCharacterData@@", {}),
    (0x1087E640, ".?AUstCharacterBaseData@@", {}),
)

#: ASCII strings that name the objects and events the 0x0e/2a handler uses.
ASCII_STRINGS: tuple[tuple[int, bytes, str], ...] = (
    (0x10867664, b"ege_PrepareRoom_AddMapInfo", "widget name of event 0x4e9"),
    (0x10867680, b"ege_PrepareRoom_SetRoomLock", "widget name of event 0x4ea"),
    (
        0x1085FC34,
        b"FakeObjectManager::UpdateFakeCharacterSex",
        "owner of that rejection log",
    ),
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

    def dword(self, va: int) -> int:
        return struct.unpack_from("<I", self.read(va, 4))[0]

    def cstring(self, va: int) -> bytes:
        offset = self.offset(va)
        end = self.data.index(b"\x00", offset)
        return self.data[offset:end]

    def wstring(self, va: int, limit: int = 1024) -> str:
        offset = self.offset(va)
        end = offset
        while end + 2 <= min(len(self.data), offset + limit) and self.data[end : end + 2] != b"\x00\x00":
            end += 2
        return self.data[offset:end].decode("utf-16le", "replace")

    def span(self, name: str) -> tuple[int, int]:
        for section_name, start, virtual_size, _raw_pointer, _raw_size in self.sections:
            if section_name == name:
                return start, virtual_size
        raise SystemExit(f"no {name} section")


def disassemble(image: PeImage, va: int, length: int):
    return list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(image.read(va, length), va))


def sweep(image: PeImage):
    """Linear sweep of .text that stays in sync on embedded data.

    A plain Capstone sweep stops at the first undecodable byte and then silently
    skips whole functions, so every whole-section scan here enables ``skipdata``.
    Hits are still leads: confirm a claim by disassembling from an anchor with
    ``disasm``.
    """
    start, size = image.span(".text")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True
    return decoder.disasm(image.read(start, size), start)


def describe(instruction) -> str:
    return f"{instruction.mnemonic:<7} {instruction.op_str}"


def _va_of_offset(image: PeImage, file_offset: int) -> int | None:
    for _name, start, _virtual_size, raw_pointer, raw_size in image.sections:
        if raw_pointer <= file_offset < raw_pointer + raw_size:
            return start + (file_offset - raw_pointer)
    return None


def _rtti_name(image: PeImage, vtable: int) -> str | None:
    """Read the class name of a vtable through its CompleteObjectLocator."""
    locator = image.dword(vtable - 4)
    if not 0x10000000 <= locator < 0x11000000:
        return None
    descriptor = image.dword(locator + 0xC)
    if not 0x10000000 <= descriptor < 0x11000000:
        return None
    return image.cstring(descriptor + 8).decode("ascii", "replace")


def _combined_instruction_anchors() -> list[tuple[int, str, str, str]]:
    """Combine handler/SODM anchors with read-only UI consumer anchors from roster tool."""
    merged: list[tuple[int, str, str, str]] = []
    seen_vas: set[int] = set()
    for va, expected, claim in EVIDENCE:
        seen_vas.add(va)
        merged.append((va, expected, claim, "prepare_room"))
    for va, expected, claim in roster_evidence.INSTRUCTION_ANCHORS:
        if va in seen_vas:
            continue
        seen_vas.add(va)
        merged.append((va, expected, claim, "prepare_roster"))
    return merged


def cmd_evidence(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    checks = []
    failures = 0
    for va, expected, claim, source in _combined_instruction_anchors():
        actual = image.read(va, len(expected) // 2).hex()
        ok = actual == expected
        failures += 0 if ok else 1
        checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual,
                "ok": ok,
                "source": source,
                "claim": claim,
                "insn": describe(disassemble(image, va, len(expected) // 2 or 1)[0]),
            }
        )
    strings = []
    for va, expected, claim in GBK_STRINGS:
        actual = image.cstring(va)
        ok = actual.startswith(expected)
        failures += 0 if ok else 1
        strings.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected.hex(),
                "actual_hex": actual.hex(),
                "text_gbk": actual.decode("gbk", "replace").encode("unicode_escape").decode("ascii"),
                "ok": ok,
                "claim": claim,
            }
        )
    seen_ascii_vas: set[int] = set()
    for va, expected, claim in ASCII_STRINGS:
        seen_ascii_vas.add(va)
        actual = image.cstring(va)
        ok = actual.startswith(expected)
        failures += 0 if ok else 1
        strings.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected.hex(),
                "actual_hex": actual.hex(),
                "text_ascii": actual.decode("ascii", "replace"),
                "ok": ok,
                "claim": claim,
            }
        )
    for va, expected_text in roster_evidence.ASCII_STRING_ANCHORS:
        if va in seen_ascii_vas:
            continue
        seen_ascii_vas.add(va)
        expected = expected_text.encode("ascii")
        actual = image.cstring(va)
        ok = actual == expected
        failures += 0 if ok else 1
        strings.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected.hex(),
                "actual_hex": actual.hex(),
                "text_ascii": actual.decode("ascii", "replace"),
                "ok": ok,
                "claim": f"roster UI/camp anchor from recover_myhero_prepare_roster: {expected_text}",
            }
        )
    utf16_strings = []
    for va, expected_text in roster_evidence.UTF16_STRING_ANCHORS:
        actual_text = image.wstring(va)
        ok = actual_text == expected_text
        failures += 0 if ok else 1
        utf16_strings.append(
            {
                "va": f"0x{va:08x}",
                "text": actual_text,
                "ok": ok,
                "source": "prepare_roster",
            }
        )
    vtables = []
    seen_vtables: set[int] = set()
    for vtable, expected_name, slots in VTABLE_CHECKS:
        seen_vtables.add(vtable)
        actual_name = _rtti_name(image, vtable)
        slot_ok = True
        slot_readings = []
        for offset, target in sorted(slots.items()):
            actual_target = image.dword(vtable + offset)
            slot_readings.append(
                {
                    "offset": f"0x{offset:02x}",
                    "expected": f"0x{target:08x}",
                    "actual": f"0x{actual_target:08x}",
                    "ok": actual_target == target,
                }
            )
            slot_ok = slot_ok and actual_target == target
        ok = actual_name == expected_name and slot_ok
        failures += 0 if ok else 1
        vtables.append(
            {
                "vtable": f"0x{vtable:08x}",
                "expected_name": expected_name,
                "actual_name": actual_name,
                "slots": slot_readings,
                "ok": ok,
            }
        )
    for cls_name, vtable, slots in roster_evidence.VTABLE_SLOTS:
        if vtable in seen_vtables:
            continue
        seen_vtables.add(vtable)
        actual_name = _rtti_name(image, vtable)
        slot_ok = True
        slot_readings = []
        for offset, target in sorted(slots.items()):
            actual_target = image.dword(vtable + offset)
            slot_readings.append(
                {
                    "offset": f"0x{offset:02x}",
                    "expected": f"0x{target:08x}",
                    "actual": f"0x{actual_target:08x}",
                    "ok": actual_target == target,
                }
            )
            slot_ok = slot_ok and actual_target == target
        ok = slot_ok
        failures += 0 if ok else 1
        vtables.append(
            {
                "vtable": f"0x{vtable:08x}",
                "expected_name": cls_name,
                "actual_name": actual_name,
                "slots": slot_readings,
                "ok": ok,
                "source": "prepare_roster",
            }
        )
    ui_switches = []
    for ev_id, exp_grp, exp_target in roster_evidence.UI_SWITCH_CHECKS:
        idx = ev_id - 0x4CD
        grp = image.read(0x1011CFF0 + idx, 1)[0]
        target = image.dword(0x1011CF4C + grp * 4)
        ok = grp == exp_grp and target == exp_target
        failures += 0 if ok else 1
        ui_switches.append(
            {
                "event_id": f"0x{ev_id:04x}",
                "index": idx,
                "group": grp,
                "target": f"0x{target:08x}",
                "ok": ok,
                "source": "prepare_roster",
            }
        )
    json.dump(
        {
            "dll": str(Path(args.dll)),
            "image_base": f"0x{image.image_base:08x}",
            "checks": checks,
            "strings": strings,
            "utf16_strings": utf16_strings,
            "vtables": vtables,
            "ui_switches": ui_switches,
            "counts": {
                "instructions": len(checks),
                "strings": len(strings),
                "utf16_strings": len(utf16_strings),
                "vtables": len(vtables),
                "ui_switches": len(ui_switches),
            },
            "failures": failures,
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 1 if failures else 0


def cmd_disasm(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    for instruction in disassemble(image, args.va, args.length):
        print(f"{instruction.address:08x} {instruction.bytes.hex():<20} {describe(instruction)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """List every instruction in .text that touches the given struct offsets.

    The sweep keeps decoding through embedded data, so a hit is never missed; a
    hit is still only a lead, because an unaligned decode can invent one. Confirm
    with `disasm <function entry>` before calling it evidence.
    """
    image = PeImage(Path(args.dll))
    wanted = {f"+ 0x{offset:x}]" for offset in args.offsets}
    hits = []
    for instruction in sweep(image):
        if any(marker in instruction.op_str for marker in wanted):
            hits.append(
                {
                    "va": f"0x{instruction.address:08x}",
                    "bytes": instruction.bytes.hex(),
                    "text": describe(instruction),
                }
            )
    json.dump({"offsets": args.offsets, "hits": hits, "count": len(hits)}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _call_sites(image: PeImage, target: int) -> list[int]:
    start, size = image.span(".text")
    blob = image.read(start, size)
    calls = []
    for offset in range(0, size - 5):
        if blob[offset] != 0xE8:
            continue
        relative = struct.unpack_from("<i", blob, offset + 1)[0]
        if (start + offset + 5 + relative) & 0xFFFFFFFF == target:
            calls.append(start + offset)
    return calls


def cmd_xcallers(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    sites = _call_sites(image, args.va)
    out = []
    for site in sites:
        begin = max(site - args.before, image.span(".text")[0])
        window = [
            {
                "va": f"0x{instruction.address:08x}",
                "bytes": instruction.bytes.hex(),
                "text": describe(instruction),
            }
            for instruction in disassemble(image, begin, (site - begin) + args.after)
        ]
        out.append({"call_va": f"0x{site:08x}", "window": window})
    json.dump({"target": f"0x{args.va:08x}", "callers": len(sites), "sites": out}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_rtti(args: argparse.Namespace) -> int:
    """Locate the vtable of a class by walking its RTTI type descriptor.

    MSVC layout: TypeDescriptor = {vfptr, spare, char name[]}, so the dword that
    points at the name sits at descriptor+8. CompleteObjectLocator =
    {signature, offset, cdOffset, pTypeDescriptor, pClassDescriptor}, so the dword
    that points at the descriptor sits at locator+0xc. The vtable's slot -1 holds
    the locator address, so the vtable starts right after that dword.
    """
    image = PeImage(Path(args.dll))
    needle = f".?AV{args.name}@@".encode("ascii")
    results = []
    for match in re.finditer(re.escape(needle), image.data):
        name_va = _va_of_offset(image, match.start())
        if name_va is None:
            continue
        # TypeDescriptor keeps the decorated name inline at +8, so the descriptor
        # itself starts eight bytes before the name and is never pointed at by the
        # name bytes.
        descriptor = name_va - 8
        locators = []
        for found in re.finditer(re.escape(struct.pack("<I", descriptor)), image.data):
            candidate = _va_of_offset(image, found.start())
            if candidate is not None:
                locators.append(candidate - 0xC)
        vtables = []
        for locator in locators:
            try:
                if image.dword(locator) not in (0, 1):
                    continue
            except SystemExit:
                continue
            for found in re.finditer(re.escape(struct.pack("<I", locator)), image.data):
                candidate = _va_of_offset(image, found.start())
                if candidate is None:
                    continue
                first = image.dword(candidate + 4)
                if 0x10000000 <= first < 0x11000000:
                    vtables.append(candidate + 4)
        results.append(
            {
                "class": args.name,
                "name_va": f"0x{name_va:08x}",
                "type_descriptor": None if descriptor is None else f"0x{descriptor:08x}",
                "locators": [f"0x{value:08x}" for value in locators],
                "vtables": [f"0x{value:08x}" for value in vtables],
            }
        )
    json.dump(results, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_strings(args: argparse.Namespace) -> int:
    """Find a GBK string in any section and every dword reference to it."""
    image = PeImage(Path(args.dll))
    needle = args.gbk.encode("gbk")
    hits = []

    def printable(value: int) -> bool:
        return 0x20 <= value < 0x7F or value >= 0x81

    for section_name, _start, _virtual_size, raw_pointer, raw_size in image.sections:
        blob = image.data[raw_pointer : raw_pointer + raw_size]
        for found in re.finditer(re.escape(needle), blob):
            begin = found.start()
            while begin > 0 and printable(blob[begin - 1]):
                begin -= 1
            end = found.start()
            while end < len(blob) and printable(blob[end]):
                end += 1
            va = _va_of_offset(image, raw_pointer + begin)
            hits.append(
                {
                    "va": f"0x{va:08x}" if va else None,
                    "section": section_name,
                    "raw_hex": blob[begin:end].hex(),
                    "text_gbk": blob[begin:end]
                    .decode("gbk", "replace")
                    .encode("unicode_escape")
                    .decode("ascii"),
                }
            )
    refs = []
    for hit in hits:
        if not hit["va"]:
            continue
        packed = struct.pack("<I", int(hit["va"], 16))
        for section_name, _start, _virtual_size, raw_pointer, raw_size in image.sections:
            blob = image.data[raw_pointer : raw_pointer + raw_size]
            for found in re.finditer(re.escape(packed), blob):
                refs.append(
                    {
                        "string_va": hit["va"],
                        "ref_va": f"0x{_va_of_offset(image, raw_pointer + found.start()):08x}",
                        "section": section_name,
                    }
                )
    json.dump({"term": args.gbk, "hits": hits, "refs": refs}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _sample_frame(player_count: int) -> bytes:
    players = []
    for index in range(player_count):
        players.append(
            PreparePlayer.from_text(
                player_id=1001 + index,
                name="\u623f\u4e3b" if index == 0 else f"\u73a9\u5bb6{index}",
                encoding="gbk",
                sex=SEX_MALE if index % 2 == 0 else SEX_FEMALE,
                level=7 + index,
                label_id=index,
                win_time=10 + index,
                lose_time=2 + index,
                name_colour=0,
                camp=CAMP_BLUE if index % 2 == 0 else CAMP_RED,
            )
        )
    return encode_prepare_room(
        map_id=1001,
        field_04=1200,
        field_08=24,
        field_0d=1,
        team_life=1200,
        main_camp=CAMP_BLUE if player_count else CAMP_NONE,
        room_locked=1,
        players=players,
    )


def _accepted(case: str, frame: bytes, expectation: str) -> dict:
    decoded = decode_prepare_room(frame)
    rebuilt = encode_prepare_room(**decoded.to_kwargs())
    return {
        "case": case,
        "expected": expectation,
        "outcome": "ok",
        "ok": rebuilt == frame,
        "length": len(frame),
        "length_matches_count": len(frame)
        == HEADER_LENGTH + frame[PLAYER_COUNT_OFFSET] * PLAYER_ENTRY_LENGTH,
        "round_trip": rebuilt == frame,
        "map_id": decoded.map_id,
        "main_camp": decoded.main_camp,
        "room_locked": decoded.room_locked,
        "is_room_locked": decoded.is_room_locked,
        "players": [player.to_dict() for player in decoded.players],
    }


def _rejected(case: str, func, expectation: str) -> dict:
    try:
        func()
    except PrepareRoomCodecError as exc:
        return {
            "case": case,
            "expected": expectation,
            "outcome": "error",
            "ok": expectation == "error",
            "detail": str(exc),
        }
    return {
        "case": case,
        "expected": expectation,
        "outcome": "ok",
        "ok": expectation != "error",
        "detail": "no exception",
    }


def _edge_cases() -> list[dict]:
    out = []
    for count in (0, 1, 2):
        frame = _sample_frame(count)
        out.append(_accepted(f"{count}_players", frame, "ok"))

    # 35 usable bytes + NUL fits in entry[0x09..0x2c] (36B); 36 bytes rejected.
    max_name = PreparePlayer(
        player_id=1, name_raw=b"A" * MAX_NAME_BYTES, field_45=CAMP_BLUE, win_time=99
    )
    out.append(
        _accepted(
            "name_at_35_max",
            encode_prepare_room(map_id=1, players=[max_name], main_camp=CAMP_BLUE),
            "ok",
        )
    )
    out.append(
        _rejected(
            "name_over_35_max",
            lambda: encode_prepare_room(
                map_id=1,
                players=[
                    PreparePlayer(
                        player_id=1,
                        name_raw=b"A" * (MAX_NAME_BYTES + 1),
                        field_45=CAMP_BLUE,
                    )
                ],
                main_camp=CAMP_BLUE,
            ),
            "error",
        )
    )

    one = _sample_frame(1)
    out.append(_rejected("header_18_bytes", lambda: decode_prepare_room(one[:18]), "error"))
    out.append(_rejected("body_short_one_byte", lambda: decode_prepare_room(one[:-1]), "error"))
    out.append(_rejected("one_trailing_byte", lambda: decode_prepare_room(one + b"\x00"), "error"))

    high = bytearray(one)
    high[PLAYER_COUNT_OFFSET] = 2
    out.append(_rejected("declared_two_body_one", lambda: decode_prepare_room(bytes(high)), "error"))
    low = bytearray(one)
    low[PLAYER_COUNT_OFFSET] = 0
    out.append(_rejected("declared_zero_body_one", lambda: decode_prepare_room(bytes(low)), "error"))

    out.append(
        _rejected(
            "sex_zero_rejected",
            lambda: encode_prepare_room(
                map_id=1,
                players=[PreparePlayer(player_id=1, name_raw=b"x", sex=0, field_45=CAMP_BLUE)],
                main_camp=CAMP_BLUE,
            ),
            "error",
        )
    )
    zero_sex_frame = encode_prepare_room(
        map_id=1,
        players=[PreparePlayer(player_id=1, name_raw=b"x", sex=0, field_45=CAMP_BLUE)],
        main_camp=CAMP_BLUE,
        allow_invalid_sex=True,
    )
    out.append(_accepted("sex_zero_mirrored", zero_sex_frame, "ok"))

    out.append(
        _rejected(
            "camp_none_rejected",
            lambda: encode_prepare_room(
                map_id=1,
                players=[PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_NONE)],
                main_camp=CAMP_BLUE,
            ),
            "error",
        )
    )
    out.append(
        _rejected(
            "main_camp_none_nonempty_rejected",
            lambda: encode_prepare_room(
                map_id=1,
                players=[PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_BLUE)],
                main_camp=CAMP_NONE,
            ),
            "error",
        )
    )
    zero_camp_frame = encode_prepare_room(
        map_id=1,
        players=[PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_NONE)],
        main_camp=CAMP_NONE,
        allow_invalid_camp=True,
    )
    out.append(_accepted("camp_none_mirrored", zero_camp_frame, "ok"))

    locked = encode_prepare_room(
        map_id=1,
        room_locked=7,
        main_camp=CAMP_BLUE,
        players=[PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_BLUE)],
    )
    out.append(_accepted("room_locked_nonzero", locked, "ok"))

    full_ui = encode_prepare_room(
        map_id=1,
        field_0c=0xAB,
        main_camp=CAMP_RED,
        players=[
            PreparePlayer.from_raw(
                player_id=9,
                name_raw=b"hi  ",
                name_padding=b"\xee\xee",
                level=300,
                label_id=0x1234,
                win_time=15,
                lose_time=5,
                reserved_35=0xDEADBEEF,
                runout_numerator=1,
                runout_denominator=20,
                flags=FLAG_HIDE_NAME | FLAG_AVOID_KICK | FLAG_REVERSE_KICK | 0x80,
                name_colour=2,
                vip_level=4,
                vip_type=1,
                camp=CAMP_RED,
            )
        ],
    )
    out.append(_accepted("full_ui_semantics_and_opaque_bytes", full_ui, "ok"))

    packed = [
        PreparePlayer(
            player_id=index,
            name_raw=bytes([0x41 + index % 26]),
            field_45=CAMP_BLUE if index % 2 == 0 else CAMP_RED,
        )
        for index in range(0xFF)
    ]
    out.append(
        _accepted(
            "max_255_players",
            encode_prepare_room(map_id=1, players=packed, main_camp=CAMP_BLUE),
            "ok",
        )
    )
    out.append(
        _rejected(
            "players_256",
            lambda: encode_prepare_room(
                map_id=1,
                players=[
                    PreparePlayer(player_id=index, name_raw=b"x", field_45=CAMP_BLUE)
                    for index in range(256)
                ],
                main_camp=CAMP_BLUE,
            ),
            "error",
        )
    )
    return out


def cmd_frames(args: argparse.Namespace) -> int:
    cases = _edge_cases()
    failures = sum(0 if case["ok"] else 1 for case in cases)
    json.dump(
        {
            "header_length": HEADER_LENGTH,
            "entry_length": PLAYER_ENTRY_LENGTH,
            "name_capacity": NAME_CAPACITY,
            "max_name_bytes": MAX_NAME_BYTES,
            "cases": cases,
            "failures": failures,
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 1 if failures else 0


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

    scan = sub.add_parser("scan", help="find instructions touching struct offsets in .text")
    scan.add_argument("offsets", nargs="+", type=lambda value: int(value, 0))
    scan.set_defaults(func=cmd_scan)

    xcallers = sub.add_parser("xcallers", help="show every call site of an address")
    xcallers.add_argument("va", type=lambda value: int(value, 0))
    xcallers.add_argument("--before", type=lambda value: int(value, 0), default=0x60)
    xcallers.add_argument("--after", type=lambda value: int(value, 0), default=0x40)
    xcallers.set_defaults(func=cmd_xcallers)

    rtti = sub.add_parser("rtti", help="resolve a class name to its vtable")
    rtti.add_argument("name")
    rtti.set_defaults(func=cmd_rtti)

    strings = sub.add_parser("strings", help="find a GBK string and its address references")
    strings.add_argument("--gbk", required=True)
    strings.set_defaults(func=cmd_strings)

    frames = sub.add_parser("frames", help="round trip 0, 1 and 2 player frames")
    frames.set_defaults(func=cmd_frames)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
