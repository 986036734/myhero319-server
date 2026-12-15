"""Static recovery and anchor verification for the MyHero battlefield resource loop.

Read-only analysis of the shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) plus the paired v3 ``Resource.data`` /
``Data.index.txt`` archive. Nothing here executes a PE, a Lua/Flash script, a
service, the network, or a database.

What is verified
----------------
1. ``E``/``X`` carry eligibility branches on the scene-object kind: ``2`` takes the
   ``NpcBase.SubType`` whitelist, ``3`` returns ``true`` unconditionally, anything
   else returns ``false``. There is no ``ItemBase`` filter on the ``kind=3`` path,
   so a harvested material is carry-eligible by construction.
2. ``S2C 04/1f`` is a 14-byte "character now carries object" frame. It writes
   ``Character+0x104/0x106/0x108/0x10c`` from ``[frame+0xa]/[frame+0xb]/[frame+6]/
   [frame+0xd]`` and then calls ``vtable+0x254`` = ``Character::OnCarry``
   (``0x1021c710``), which re-reads the descriptor at ``this+0x104``.
3. ``Character::OnCarry`` resolves ``kind=2`` through ``tableNpcBase`` and
   ``kind=3`` through ``tableItemBase``, and rejects any other kind with
   尝试抱起错误的物件 Type:%u. A ``kind=3`` object therefore needs a real
   ``ItemBase`` row.
4. ``ItemObject::Init`` (``0x10291f00``) resolves the ground object's base row the
   same way (``tableNpcBase`` / ``tableItemBase`` into ``+0x140``).
5. ``S2C 04/20`` (6B) zeroes the same four descriptor bytes; ``C2S 04/43`` (2B) is
   what ``E`` sends while ``Character+0x1fc`` is set, and ``C2S 04/42`` (6B) is its
   payload-carrying sibling.
6. ``ItemBase`` has no equip column: ``EquipBase`` (143 rows) covers exactly the
   Type-2 items, so the four Type-1 materials cannot be equipped. ``NpcBase`` has
   ten columns and none references an item, and no ``table*`` drop / gather /
   produce table exists among the 60 table literals in the DLL. The harvest ->
   produce link is *not* in shipped data.
7. ``server/myhero_world_resource_codec.py`` round-trips and refuses the modelled
   error cases; ``06/01`` is never produced by it.
8. When the separately recovered native-frame report is present, the three
   ``C2S 08/01`` frames that target a ``kind=2`` ore deposit are summarised here so
   the report does not claim the kind-2 boundary is unobserved. Produce routing is
   still not evidenced by those frames.

Usage::

    python tools/recover_myhero_world_resource_protocol.py
    python tools/recover_myhero_world_resource_protocol.py --write-report
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import sys
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_world_pickup_codec import (  # noqa: E402
    encode_add_non_character,
    encode_remove_non_character,
    encode_pickup_carry_release,
)
from server.myhero_world_resource_codec import (  # noqa: E402
    CARRY_DESCRIPTOR_KINDS,
    CARRY_FLAG_OFFSET,
    CARRY_VARIANT_DEFAULT_SUFFIX,
    CARRY_VARIANT_SUFFIXES,
    CarryAttachCommand,
    ITEM_ORE,
    ITEM_WOOD,
    OBJECT_KIND_NON_CHARACTER,
    WORLD_RESOURCES,
    WorldResourceCodecError,
    build_ground_resource_spawn,
    decode_carry_attach,
    decode_carry_clear,
    decode_drop_request,
    decode_put_down_request,
    describe_carry_state,
    encode_carry_attach,
    encode_carry_clear,
    encode_drop_request,
    encode_put_down_request,
    is_carry_eligible,
    resolve_world_resource,
)
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

DLL_PATHS: Tuple[Path, ...] = (
    REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll",
    REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll",
)
V3_DIR = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT_PATH = (
    REPO_ROOT / "artifacts" / "reports" / "deepseek_world_resource_protocol_20261201.json"
)
NATIVE_FRAMES_REPORT = (
    REPO_ROOT / "artifacts" / "reports" / "myhero_gather_existing_native_frames_20261201.json"
)

TEXT_VA = 0x10001000
TEXT_SIZE = 8191092

#: SODM and MainPlayer/Character vtable bases already used by the pickup lane.
SODM_VTABLE = 0x1087E664
MAINPLAYER_VTABLE = 0x1088DF8C

#: ``(va, exact bytes, exact disasm, claim)``. Every anchor is re-read from the DLL.
INSTRUCTION_ANCHORS: Tuple[Tuple[int, str, str, str], ...] = (
    (
        0x1028E6F0,
        "807dbc03",
        "cmp byte ptr [ebp - 0x44], 3",
        "E/X carry eligibility tests scene-object kind == 3",
    ),
    (
        0x1028E6FB,
        "b001",
        "mov al, 1",
        "kind == 3 returns true unconditionally: no ItemBase filter on carry eligibility",
    ),
    (
        0x101E7DD7,
        "8b5508",
        "mov edx, dword ptr [ebp + 8]",
        "04/1f reader takes the frame pointer from [ebp+8]",
    ),
    (
        0x101E7DDA,
        "8a420d",
        "mov al, byte ptr [edx + 0xd]",
        "04/1f field [13] -> descriptor variant (Character+0x10c)",
    ),
    (
        0x101E7DE9,
        "8a420a",
        "mov al, byte ptr [edx + 0xa]",
        "04/1f field [10] -> descriptor kind (Character+0x104)",
    ),
    (
        0x101E7DF8,
        "8b4206",
        "mov eax, dword ptr [edx + 6]",
        "04/1f field [6..9] -> carried object id (Character+0x108)",
    ),
    (
        0x101E7E07,
        "668b420b",
        "mov ax, word ptr [edx + 0xb]",
        "04/1f field [11..12] -> base id (Character+0x106)",
    ),
    (
        0x101E7E12,
        "e849750100",
        "call 0x101ff360",
        "04/1f resolves the carrier a second time via 0x101ff360",
    ),
    (
        0x101E7EA7,
        "c6810c01000000",
        "mov byte ptr [ecx + 0x10c], 0",
        "04/20 zeroes the carry descriptor (variant byte first)",
    ),
    (
        0x1021C769,
        "8b853cfcffff",
        "mov eax, dword ptr [ebp - 0x3c4]",
        "OnCarry loads `this`",
    ),
    (
        0x1021C77F,
        "0504010000",
        "add eax, 0x104",
        "OnCarry's descriptor pointer is exactly Character+0x104",
    ),
    (
        0x1021C809,
        "83fa02",
        "cmp edx, 2",
        "OnCarry branches on descriptor kind: 2 -> NpcBase branch",
    ),
    (
        0x1021CD30,
        "0fb64208",
        "movzx eax, byte ptr [edx + 8]",
        "OnCarry passes descriptor variant (Character+0x10c) to the factory",
    ),
    (
        0x1021CD3C,
        "e82f3a0700",
        "call 0x10290770",
        "OnCarry calls 0x10290770(handle, variant) to build the carried visual",
    ),
    (
        0x10294F8A,
        "8a80fc010000",
        "mov al, byte ptr [eax + 0x1fc]",
        "carry flag getter reads Character+0x1fc",
    ),
    (
        0x10296EFC,
        "e87fe0ffff",
        "call 0x10294f80",
        "E handler asks the carry flag before choosing a command",
    ),
    (
        0x10296F0B,
        "e8b0010000",
        "call 0x102970c0",
        "E while carrying builds the 04/43 packet",
    ),
    (
        0x10296F10,
        "b902000000",
        "mov ecx, 2",
        "04/43 is forced to 2 bytes",
    ),
    (
        0x10296F54,
        "e887010000",
        "call 0x102970e0",
        "E with no target builds the 04/42 packet",
    ),
    (
        0x10296F5F,
        "b906000000",
        "mov ecx, 6",
        "04/42 is forced to 6 bytes",
    ),
    (
        0x10029530,
        "c60004",
        "mov byte ptr [eax], 4",
        "packet prefix writer always emits family 0x04",
    ),
    (
        0x1029FCF7,
        "b110",
        "mov cl, 0x10",
        "C2S 04/10 pickup writer",
    ),
    (
        0x1029FD97,
        "b142",
        "mov cl, 0x42",
        "C2S 04/42 drop writer",
    ),
    (
        0x1029FDB7,
        "b143",
        "mov cl, 0x43",
        "C2S 04/43 put-down writer",
    ),
    (
        0x10291F4A,
        "8b4250",
        "mov eax, dword ptr [edx + 0x50]",
        "ItemObject::Init reads the kind byte via +0x50",
    ),
    (
        0x10291F56,
        "80bd70ffffff02",
        "cmp byte ptr [ebp - 0x90], 2",
        "ItemObject::Init kind == 2 branch",
    ),
    (
        0x10291F5F,
        "80bd70ffffff03",
        "cmp byte ptr [ebp - 0x90], 3",
        "ItemObject::Init kind == 3 branch",
    ),
    (
        0x10291F89,
        "68506e8510",
        "push 0x10856e50",
        "kind 2 resolves tableNpcBase for the ground object",
    ),
    (
        0x10291FDC,
        "68606e8510",
        "push 0x10856e60",
        "kind 3 resolves tableItemBase for the ground object",
    ),
    (
        0x10292017,
        "83b84001000000",
        "cmp dword ptr [eax + 0x140], 0",
        "ItemObject::Init requires a resolved base row (else logs and bails)",
    ),
)

#: ``(vtable_base, slot, expected_va, label)``
VTABLE_SLOTS: Tuple[Tuple[int, int, int, str], ...] = (
    (SODM_VTABLE, 0x30, 0x101E32F0, "SODM+0x30 = 04/18 HandleAddNonCharacter"),
    (SODM_VTABLE, 0x3C, 0x101E5950, "SODM+0x3c = 04/19 RemoveSceneObject"),
    (SODM_VTABLE, 0x9C, 0x101E7DA0, "SODM+0x9c = 04/1f CarryAttach"),
    (SODM_VTABLE, 0xA8, 0x101E7E70, "SODM+0xa8 = 04/20 CarryClear"),
    (MAINPLAYER_VTABLE, 0x254, 0x1021C710, "Character+0x254 = OnCarry"),
    (MAINPLAYER_VTABLE, 0x4F4, 0x1029FA90, "MainPlayer+0x4f4 = carry lock setter"),
)

#: ``GameProcedure::fam04`` byte table 0x100827A8 (indexed cmd-1) / dword table 0x10082748.
GP_FAM04_BYTE_TABLE = 0x100827A8
GP_FAM04_DWORD_TABLE = 0x10082748
NO_S2C_HANDLER = 0x10082724

FAM04_EXPECTATIONS: Mapping[int, int] = {
    0x18: 0x100822E7,
    0x19: 0x100822CA,
    0x1F: 0x100823B9,
    0x20: 0x10082404,
    0x2E: 0x10082346,
}

#: Dispatch targets for the two C2S-only commands: they must stay unhandled S2C.
FAM04_NOT_HANDLED: Tuple[int, ...] = (0x42, 0x43)

#: Direct ``E8`` callers that must exist for the carry loop to hang together.
#: The first element is the address of the ``call`` instruction itself.
CALL_EDGES: Tuple[Tuple[int, int, str], ...] = (
    (0x102970CA, 0x1029FDB0, "04/43 wrapper called from the send helper 0x102970c0"),
    (0x102970EA, 0x1029FD90, "04/42 wrapper called from the send helper 0x102970e0"),
    (0x10296F0B, 0x102970C0, "E handler -> 04/43 send helper"),
    (0x10296F54, 0x102970E0, "E handler -> 04/42 send helper"),
)

ITEM_BASE_TABLE = "ItemBase.tbl32"
NPC_BASE_TABLE = "NpcBase.tbl32"
EQUIP_BASE_TABLE = "EquipBase.tbl32"

#: Exact ``NpcBase`` gather rows: (id, name, Type, SubType, objfile, OSMfile, ObjList).
NPC_GATHER_ROWS: Tuple[Tuple[int, str, int, int, str, str, str], ...] = (
    (20000, "树木", 1, 5, "shumuA.jbo", "cj_use_shumu_A.osm", "90-shumuB.jbo"),
    (20001, "树桩", 1, 21, "shuzhuang.jbo", "cj_use_shuzhuang.osm", ""),
    (20002, "矿堆1", 1, 6, "kuangduiA.jbo", "cj_use_kuangdui_A.osm", ""),
    (20005, "矿堆4", 1, 6, "kuangduiD.jbo", "cj_use_kuangdui_D.osm", ""),
    (20006, "椰子树", 1, 5, "yezishuA.jbo", "cj_use_yezishu_A.osm", "90-yezishuB.jbo"),
    (20007, "椰子树桩", 1, 21, "shuzhuang_yezi.jbo", "cj_use_shuzhuang.osm", ""),
    (20008, "蘑菇树", 1, 5, "mogushuA.jbo", "cj_use_mogushu_A.osm", "90-mogushuB.jbo"),
    (20009, "蘑菇树桩", 1, 21, "shuzhuang_mogu.jbo", "cj_use_mogushuzhuang.osm", ""),
)

#: ``ItemBase`` material rows: (id, name, Type, subType, subTypeDesc, objfile, osmfile).
ITEM_MATERIAL_ROWS: Tuple[Tuple[int, str, int, int, str, str, str], ...] = (
    (2, "蘑菇木材", 1, 1, "木材", "mucai_mogu.jbo", "cj_use_mogumucai.osm"),
    (7, "木材", 1, 1, "木材", "mucai.jbo", "cj_use_mucai.osm"),
    (8, "矿石", 1, 2, "矿石", "kuangshi.jbo", "cj_use_kuangshi.osm"),
    (501, "椰子木材", 1, 1, "椰子木材", "mucai_yezi.jbo", "cj_use_mucai_yezi.osm"),
)

#: ``(item_base_id, equipPos, EquipName, professionID)`` for the deployed worker axe.
EQUIP_WORKER_AXE = (10, 129, "斧头", 2)

#: Field names that would carry a node -> item link if the data had one.
FORBIDDEN_NPC_FIELD_PATTERN = re.compile(
    r"item|drop|produce|reward|harvest|resource|loot", re.IGNORECASE
)
FORBIDDEN_TABLE_PATTERN = re.compile(
    r"drop|gather|harvest|produce|resource|loot", re.IGNORECASE
)


class VerifyError(RuntimeError):
    """Raised when an anchor, table row, or codec expectation does not match."""


# ---------------------------------------------------------------------------
# Binary verification
# ---------------------------------------------------------------------------

def _disasm(pe: PeImage, va: int, length: int) -> List[str]:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    return [
        f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}".strip()
        for ins in md.disasm(pe.read(va, length), va)
    ]


def _direct_callers(code: bytes, target: int) -> List[int]:
    out: List[int] = []
    for i in range(len(code) - 5):
        if code[i] == 0xE8:
            rel = struct.unpack_from("<i", code, i + 1)[0]
            if TEXT_VA + i + 5 + rel == target:
                out.append(TEXT_VA + i)
    return out


def _gp_fam04_target(pe: PeImage, cmd: int) -> int:
    idx = pe.read(GP_FAM04_BYTE_TABLE + (cmd - 1), 1)[0]
    return pe.dword(GP_FAM04_DWORD_TABLE + idx * 4)


def verify_binary() -> Dict[str, Any]:
    dll_sources: List[Dict[str, Any]] = []
    pe: PeImage | None = None
    for path in DLL_PATHS:
        if not path.exists():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != EXPECTED_DLL_SHA256:
            raise VerifyError(f"{path} sha256 {digest} != {EXPECTED_DLL_SHA256}")
        if pe is None:
            pe = PeImage(path)
            if pe.image_base != EXPECTED_IMAGE_BASE:
                raise VerifyError(f"image base 0x{pe.image_base:08x} != 0x10000000")
        dll_sources.append(
            {
                "path": str(path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "sha256": digest,
                "size_bytes": path.stat().st_size,
            }
        )
    if pe is None:
        raise VerifyError("no EngineCore.dll copy found")

    code = pe.read(TEXT_VA, TEXT_SIZE)

    anchor_results: List[Dict[str, Any]] = []
    for va, expected_hex, expected_text, claim in INSTRUCTION_ANCHORS:
        actual = pe.read(va, len(expected_hex) // 2)
        if actual.hex() != expected_hex:
            raise VerifyError(
                f"0x{va:08x} bytes {actual.hex()} != {expected_hex} ({claim})"
            )
        disasm = _disasm(pe, va, len(expected_hex) // 2)
        if not disasm:
            raise VerifyError(f"0x{va:08x} does not decode ({claim})")
        if not disasm[0].endswith(expected_text):
            raise VerifyError(
                f"0x{va:08x} disasm {disasm[0]!r} != *{expected_text!r} ({claim})"
            )
        anchor_results.append(
            {
                "va": f"0x{va:08x}",
                "bytes_hex": expected_hex,
                "claim": claim,
                "disasm": disasm,
                "matched": True,
            }
        )

    vtable_results: List[Dict[str, Any]] = []
    for base, slot, expected, label in VTABLE_SLOTS:
        actual = pe.dword(base + slot)
        if actual != expected:
            raise VerifyError(
                f"{label}: 0x{actual:08x} != 0x{expected:08x}"
            )
        vtable_results.append(
            {
                "vtable": f"0x{base:08x}",
                "slot": f"0x{slot:x}",
                "target": f"0x{actual:08x}",
                "label": label,
                "matched": True,
            }
        )

    fam04_results: Dict[str, str] = {}
    for cmd, expected in FAM04_EXPECTATIONS.items():
        actual = _gp_fam04_target(pe, cmd)
        if actual != expected:
            raise VerifyError(
                f"GameProcedure::fam04 0x{cmd:02x}: 0x{actual:08x} != 0x{expected:08x}"
            )
        fam04_results[f"04/{cmd:02x}"] = f"0x{actual:08x}"
    for cmd in FAM04_NOT_HANDLED:
        actual = _gp_fam04_target(pe, cmd)
        if actual != NO_S2C_HANDLER:
            raise VerifyError(
                f"04/{cmd:02x} unexpectedly dispatches to 0x{actual:08x}; "
                "it must stay a C2S-only command"
            )
        fam04_results[f"04/{cmd:02x}"] = f"0x{actual:08x} (no S2C handler)"

    for caller, target, label in CALL_EDGES:
        callers = _direct_callers(code, target)
        if caller not in callers:
            raise VerifyError(
                f"{label}: 0x{caller:08x} does not call 0x{target:08x} "
                f"(actual callers: {[hex(c) for c in callers]})"
            )

    if CARRY_FLAG_OFFSET != 0x1FC or CARRY_DESCRIPTOR_KINDS != (2, 3):
        raise VerifyError("codec carry constants drifted from the binary")
    if CARRY_VARIANT_SUFFIXES != {1: "B", 2: "R"}:
        raise VerifyError("carry variant suffix table drifted")
    if CARRY_VARIANT_DEFAULT_SUFFIX != "Z":
        raise VerifyError("carry variant default suffix drifted")

    return {
        "dll": dll_sources,
        "instruction_anchors": anchor_results,
        "vtables": vtable_results,
        "fam04_switch": fam04_results,
        "call_edges": [
            {
                "caller": f"0x{caller:08x}",
                "target": f"0x{target:08x}",
                "claim": label,
                "matched": True,
            }
            for caller, target, label in CALL_EDGES
        ],
        "text_range": {"va": f"0x{TEXT_VA:08x}", "size": TEXT_SIZE},
    }


# ---------------------------------------------------------------------------
# Archive / table verification
# ---------------------------------------------------------------------------

def _table(archive: PairedArchive, name: str) -> Dict[str, Any]:
    key = dual_crc(name)
    if key not in archive.by_key:
        raise VerifyError(f"{name} is missing from the paired archive")
    record, entry = archive.by_key[key]
    return parse_tblx_rows(archive.read_record(record, entry))


def verify_tables() -> Dict[str, Any]:
    if not (V3_DIR / "Resource.data").exists():
        raise VerifyError("paired v3 Resource.data is missing")
    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        item = _table(archive, ITEM_BASE_TABLE)
        equip = _table(archive, EQUIP_BASE_TABLE)
        npc = _table(archive, NPC_BASE_TABLE)

        item_rows = {row["id"]: row for row in item["rows"]}
        material_rows: List[Dict[str, Any]] = []
        for item_id, name, item_type, subtype, desc, objfile, osmfile in ITEM_MATERIAL_ROWS:
            row = item_rows.get(item_id)
            if row is None:
                raise VerifyError(f"ItemBase {item_id} missing")
            for field, expected in (
                ("name", name),
                ("Type", item_type),
                ("subType", subtype),
                ("subTypeDesc", desc),
                ("objfile", objfile),
                ("osmfile", osmfile),
            ):
                if row[field] != expected:
                    raise VerifyError(
                        f"ItemBase {item_id}.{field} {row[field]!r} != {expected!r}"
                    )
            if row["iconName"] != "":
                raise VerifyError(
                    f"ItemBase {item_id}.iconName {row['iconName']!r} is no longer empty"
                )
            spec = WORLD_RESOURCES.get(item_id)
            if spec is None:
                raise VerifyError(f"codec has no WorldResourceSpec for {item_id}")
            if spec.objfile != objfile or spec.osmfile != osmfile:
                raise VerifyError(f"codec spec for {item_id} drifted")
            material_rows.append(
                {
                    "item_base_id": item_id,
                    "name": row["name"],
                    "Type": row["Type"],
                    "subType": row["subType"],
                    "subTypeDesc": row["subTypeDesc"],
                    "objfile": row["objfile"],
                    "osmfile": row["osmfile"],
                    "iconName": row["iconName"],
                    "maxOverlayNum": row["maxOverlayNum"],
                    "sellPrice": row["sellPrice"],
                }
            )

        equip_ids = {row["ID"] for row in equip["rows"]}
        for item_id, *_rest in ITEM_MATERIAL_ROWS:
            if item_id in equip_ids:
                raise VerifyError(
                    f"ItemBase {item_id} unexpectedly has an EquipBase row"
                )
        type_two = [row["id"] for row in item["rows"] if row["Type"] == 2]
        if len(type_two) != len(equip["rows"]):
            raise VerifyError(
                f"EquipBase rows {len(equip['rows'])} != ItemBase Type-2 rows {len(type_two)}"
            )
        axe_id, axe_pos, axe_name, axe_profession = EQUIP_WORKER_AXE
        axe = next((row for row in equip["rows"] if row["ID"] == axe_id), None)
        if axe is None:
            raise VerifyError(f"EquipBase {axe_id} missing")
        if (
            axe["equipPos"] != axe_pos
            or axe["EquipName"] != axe_name
            or axe["professionID"] != axe_profession
        ):
            raise VerifyError(f"EquipBase {axe_id} row drifted: {axe}")

        npc_fields = [field["code"] for field in npc["fields"]]
        if len(npc_fields) != 10:
            raise VerifyError(f"NpcBase now has {len(npc_fields)} columns, expected 10")
        offenders = [f for f in npc_fields if FORBIDDEN_NPC_FIELD_PATTERN.search(f)]
        if offenders:
            raise VerifyError(f"NpcBase gained a node->item column: {offenders}")
        npc_rows = {row["ID"]: row for row in npc["rows"]}
        gather_rows: List[Dict[str, Any]] = []
        for (
            base_id,
            name,
            npc_type,
            subtype,
            objfile,
            osmfile,
            obj_list,
        ) in NPC_GATHER_ROWS:
            row = npc_rows.get(base_id)
            if row is None:
                raise VerifyError(f"NpcBase {base_id} missing")
            for field, expected in (
                ("name", name),
                ("Type", npc_type),
                ("SubType", subtype),
                ("objfile", objfile),
                ("OSMfile", osmfile),
                ("ObjList", obj_list),
            ):
                if row[field] != expected:
                    raise VerifyError(
                        f"NpcBase {base_id}.{field} {row[field]!r} != {expected!r}"
                    )
            gather_rows.append(
                {
                    "base_id": base_id,
                    "name": row["name"],
                    "Type": row["Type"],
                    "SubType": row["SubType"],
                    "objfile": row["objfile"],
                    "OSMfile": row["OSMfile"],
                    "ObjList": row["ObjList"],
                    "canBeAttack": row["canBeAttack"],
                }
            )

        return {
            "archive": {
                "resource_data": "artifacts/myhero_original_baseline_v3/Resource.data",
                "data_index": "artifacts/myhero_original_baseline_v3/Data.index.txt",
            },
            "item_base": {
                "table": ITEM_BASE_TABLE,
                "field_count": len(item["fields"]),
                "row_size": item["row_size"],
                "row_count": len(item["rows"]),
                "fields": [field["code"] for field in item["fields"]],
                "material_rows": material_rows,
                "claim": (
                    "ItemBase has no equip column; the four Type-1 materials carry "
                    "objfile+cj_use_* osmfile, an empty iconName and no EquipBase row, "
                    "so they can exist as world objects but can never be equipped. "
                    "Nothing in ItemBase says where a harvest puts them."
                ),
            },
            "equip_base": {
                "table": EQUIP_BASE_TABLE,
                "row_count": len(equip["rows"]),
                "worker_axe": dict(axe),
                "material_rows_present": sorted(equip_ids.intersection(
                    {row[0] for row in ITEM_MATERIAL_ROWS}
                )),
                "claim": (
                    "EquipBase covers exactly the ItemBase Type-2 rows (weapons and "
                    "armour). Materials are absent."
                ),
            },
            "npc_base": {
                "table": NPC_BASE_TABLE,
                "field_count": len(npc_fields),
                "fields": npc_fields,
                "row_count": len(npc["rows"]),
                "gather_rows": gather_rows,
                "claim": (
                    "NpcBase has ten columns and none of them references an item: the "
                    "node -> produce link is not in shipped data at schema level."
                ),
            },
        }
    finally:
        archive.close()


def verify_table_inventory() -> Dict[str, Any]:
    """Every ``table*`` literal in the DLL, and whether a drop table exists."""
    dll = DLL_PATHS[0]
    if not dll.exists():
        raise VerifyError(f"{dll} is missing")
    pe = PeImage(dll)
    literals = sorted(
        {m.group(0).decode("ascii") for m in re.finditer(rb"table[A-Za-z0-9_]+", pe.data)}
    )
    if "tableItemBase" not in literals or "tableNpcBase" not in literals:
        raise VerifyError("tableItemBase / tableNpcBase literals disappeared")
    if "tableEquipBase" not in literals:
        raise VerifyError("tableEquipBase literal disappeared")

    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    present: List[str] = []
    absent: List[str] = []
    try:
        for literal in literals:
            stem = literal[len("table"):]
            hit = any(
                dual_crc(stem + suffix) in archive.by_key
                for suffix in (".tbl32", ".tbl")
            )
            (present if hit else absent).append(literal)
    finally:
        archive.close()

    suspicious = [name for name in present if FORBIDDEN_TABLE_PATTERN.search(name)]
    if suspicious:
        raise VerifyError(
            f"a drop/gather/produce table appeared in the archive: {suspicious}"
        )

    return {
        "literal_count": len(literals),
        "present_in_archive": present,
        "absent_from_archive": absent,
        "drop_like_tables": [],
        "claim": (
            "None of the recovered table names is a drop, gather, harvest, produce "
            "or resource table, so no shipped table can carry node -> item."
        ),
    }


# ---------------------------------------------------------------------------
# Codec verification
# ---------------------------------------------------------------------------

CARRIER_ID = 0x7A000001
GROUND_OBJ_ID = 0x7F000001


def verify_codec() -> Dict[str, Any]:
    attach = CarryAttachCommand(
        carrier_obj_id=CARRIER_ID,
        carried_object_id=GROUND_OBJ_ID,
        carried_kind=OBJECT_KIND_NON_CHARACTER,
        base_id=ITEM_WOOD,
        carry_variant=1,
    )
    attach_hex = attach.encode().hex()
    if attach_hex != "041f0100007a0100007f03070001":
        raise VerifyError(f"04/1f fixture drifted: {attach_hex}")
    if len(attach.encode()) != 14:
        raise VerifyError("04/1f must be 14 bytes")

    clear_hex = encode_carry_clear(CARRIER_ID).hex()
    if clear_hex != "04200100007a":
        raise VerifyError(f"04/20 fixture drifted: {clear_hex}")
    put_down_hex = encode_put_down_request().hex()
    if put_down_hex != "0443":
        raise VerifyError(f"04/43 fixture drifted: {put_down_hex}")
    drop_hex = encode_drop_request(GROUND_OBJ_ID).hex()
    if drop_hex != "04420100007f":
        raise VerifyError(f"04/42 fixture drifted: {drop_hex}")

    for frame, decoder in (
        (attach.encode(), decode_carry_attach),
        (encode_carry_clear(CARRIER_ID), decode_carry_clear),
        (encode_put_down_request(), decode_put_down_request),
        (encode_drop_request(GROUND_OBJ_ID), decode_drop_request),
    ):
        if decoder(frame).encode() != frame:
            raise VerifyError(f"round-trip failed for {frame.hex()}")

    if decode_carry_attach(attach.encode()).base_id != ITEM_WOOD:
        raise VerifyError("04/1f base id did not survive the round-trip")

    # The 04/18 spawn must be byte-identical to the reuse path.
    spawn = build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_ORE, 41.5, 8.25)
    reused = encode_add_non_character(
        obj_id=GROUND_OBJ_ID, item_base_id=ITEM_ORE, x=41.5, z=8.25
    )
    if spawn != reused:
        raise VerifyError("build_ground_resource_spawn diverged from 04/18 reuse")
    if len(spawn) != 19:
        raise VerifyError("04/18 spawn must be 19 bytes")

    refuse_cases: List[Dict[str, Any]] = []
    for label, thunk in (
        (
            "carried_kind outside (2, 3)",
            lambda: CarryAttachCommand(
                carrier_obj_id=CARRIER_ID,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=1,
                base_id=ITEM_WOOD,
            ),
        ),
        ("unknown material id", lambda: resolve_world_resource(999)),
        (
            "raw material without a world model",
            lambda: build_ground_resource_spawn(GROUND_OBJ_ID, 0, 0.0, 0.0),
        ),
        (
            "carry attach with zero carrier",
            lambda: CarryAttachCommand(
                carrier_obj_id=0,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=ITEM_WOOD,
            ),
        ),
        ("short 04/20 frame", lambda: decode_carry_clear(b"\x04\x20\x01\x00")),
        ("04/43 with a payload", lambda: decode_put_down_request(b"\x04\x43\x00\x00")),
    ):
        try:
            thunk()
        except WorldResourceCodecError as exc:
            refuse_cases.append({"case": label, "refused": True, "detail": str(exc)})
        else:
            raise VerifyError(f"{label} was not refused")

    produced = [
        attach.encode(),
        encode_carry_clear(CARRIER_ID),
        encode_put_down_request(),
        encode_drop_request(GROUND_OBJ_ID),
        spawn,
        encode_remove_non_character(GROUND_OBJ_ID),
        encode_pickup_carry_release(GROUND_OBJ_ID),
    ]
    families = sorted({frame[0] for frame in produced})
    if families != [0x04]:
        raise VerifyError(f"the loop must only emit family 0x04, saw {families}")

    if len(CARRY_DESCRIPTOR_KINDS) != 2:
        raise VerifyError("descriptor kinds drifted")

    return {
        "frames": {
            "carry_attach_04_1f": attach_hex,
            "carry_clear_04_20": clear_hex,
            "put_down_04_43": put_down_hex,
            "drop_04_42": drop_hex,
            "ground_spawn_04_18": spawn.hex(),
            "ground_remove_04_19": encode_remove_non_character(GROUND_OBJ_ID).hex(),
            "carry_lock_release_04_2e": encode_pickup_carry_release(GROUND_OBJ_ID).hex(),
        },
        "lengths": {
            "04/1f": len(attach.encode()),
            "04/20": len(encode_carry_clear(CARRIER_ID)),
            "04/43": len(encode_put_down_request()),
            "04/42": len(encode_drop_request(GROUND_OBJ_ID)),
            "04/18": len(spawn),
        },
        "carry_state": describe_carry_state(attach),
        "refusals": refuse_cases,
        "families_emitted": [f"0x{f:02x}" for f in families],
        "eligibility": {
            "kind_2": is_carry_eligible(2),
            "kind_3": is_carry_eligible(3),
            "kind_1": is_carry_eligible(1),
        },
        "claim": (
            "The loop round-trips, every emitted frame is family 0x04, and 06/01 "
            "never appears."
        ),
    }


# ---------------------------------------------------------------------------
# Native frame cross-check (read-only summary of the recovered gateway log)
# ---------------------------------------------------------------------------

def _decode_c2s_attack(payload: bytes) -> Dict[str, Any]:
    """Decode ``C2S 08/01`` as observed in the recovered gateway log.

    ``08 01 | skill | field_03 | level_byte | x(f32) | z(f32) | count | (u32 id, u8 kind)*``
    -- the count lives at ``[13]`` and the frame is consumed exactly. ``[4]`` tracks
    the skill level reported by the recovered summariser (1 for skill 13, 4 for
    skill 14 here); ``[3]`` stays ``0x00`` in every sample and is left unnamed.
    """
    if len(payload) < 14 or payload[0] != 0x08 or payload[1] != 0x01:
        raise VerifyError(f"not a C2S 08/01 frame: {payload.hex()}")
    count = payload[13]
    expected = 14 + 5 * count
    if len(payload) != expected:
        raise VerifyError(
            f"08/01 length {len(payload)} != 14 + 5*{count} = {expected} for {payload.hex()}"
        )
    x, z = struct.unpack_from("<ff", payload, 5)
    targets = [
        (
            struct.unpack_from("<I", payload, 14 + 5 * index)[0],
            payload[14 + 5 * index + 4],
        )
        for index in range(count)
    ]
    return {
        "hex": payload.hex(),
        "skill": payload[2],
        "field_03": payload[3],
        "level_byte": payload[4],
        "origin": [round(x, 6), round(z, 6)],
        "target_count": count,
        "targets": targets,
    }


def _scan_attack_frames(paths: Sequence[str]) -> List[Dict[str, Any]]:
    frames: List[Dict[str, Any]] = []
    for rel in paths:
        log_path = REPO_ROOT / rel
        if not log_path.exists():
            continue
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if '"rx_frame"' not in line or '"family": 8' not in line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            payload_hex = record.get("payload_hex") or ""
            if not payload_hex.startswith("0801"):
                continue
            decoded = _decode_c2s_attack(bytes.fromhex(payload_hex))
            decoded["ts"] = record.get("ts")
            decoded["log"] = rel
            frames.append(decoded)
    return frames


def verify_native_frames() -> Dict[str, Any]:
    if not NATIVE_FRAMES_REPORT.exists():
        return {
            "status": "missing",
            "path": str(NATIVE_FRAMES_REPORT.relative_to(REPO_ROOT)).replace("\\", "/"),
            "note": "no recovered native-frame report on disk; nothing summarised",
        }
    payload = json.loads(NATIVE_FRAMES_REPORT.read_text(encoding="utf-8"))
    samples = payload.get("worker_samples") or []
    kind_two = [
        sample
        for sample in samples
        for target in (sample.get("targets") or [])
        if target[1] == 2
    ]
    target_ids = sorted(
        {
            target[0]
            for sample in kind_two
            for target in sample.get("targets") or []
            if target[1] == 2
        }
    )
    empty_targets = [sample for sample in samples if not (sample.get("targets") or [])]

    # Independent re-decode straight from the gateway log, so the report does not
    # merely trust the summariser above.
    decoded = _scan_attack_frames(payload.get("paths") or [])
    decoded_kind_two = [
        frame
        for frame in decoded
        if any(kind == 2 for _oid, kind in frame["targets"])
    ]
    decoded_empty = [frame for frame in decoded if frame["target_count"] == 0]
    if not decoded_kind_two:
        raise VerifyError(
            "the gateway log no longer contains any kind-2 C2S 08/01 frame"
        )
    for frame in decoded:
        for _oid, kind in frame["targets"]:
            if kind not in (1, 2, 3):
                raise VerifyError(f"unexpected target kind {kind} in {frame['hex']}")
        for value in frame["origin"]:
            if not math.isfinite(value):
                raise VerifyError(f"non-finite origin in {frame['hex']}")

    return {
        "status": "present",
        "path": str(NATIVE_FRAMES_REPORT.relative_to(REPO_ROOT)).replace("\\", "/"),
        "source_logs": payload.get("paths") or [],
        "total_worker_samples": payload.get("total_worker_samples"),
        "skill_counts": payload.get("skill_counts"),
        "kind_two_request_count": len(kind_two),
        "kind_two_target_ids": target_ids,
        "kind_two_timestamps": [sample.get("ts") for sample in kind_two],
        "zero_target_sample_count": len(empty_targets),
        "zero_target_skills": sorted(
            {sample.get("skill") for sample in empty_targets if sample.get("skill") in (13, 14)}
        ),
        "independent_decode": {
            "frames_decoded": len(decoded),
            "kind_two_frames": [
                {
                    "ts": frame["ts"],
                    "hex": frame["hex"],
                    "skill": frame["skill"],
                    "origin": frame["origin"],
                    "targets": [list(target) for target in frame["targets"]],
                }
                for frame in decoded_kind_two
            ],
            "zero_target_frames": {
                "count": len(decoded_empty),
                "skills": sorted({frame["skill"] for frame in decoded_empty}),
                "example_hex": decoded_empty[0]["hex"] if decoded_empty else None,
                "example_origin": decoded_empty[0]["origin"] if decoded_empty else None,
            },
            "layout": "08 01 | skill | field_03 | level_byte | x(f32) | z(f32) | count | (u32 id, u8 kind)*",
            "note": "the log frame is consumed exactly; count sits at [13]",
        },
        "claim": (
            "The raw log holds seven C2S 08/01 frames that target a kind=2 scene "
            "object across three ore deposits (the summariser above capped its "
            "sample list at three), so the kind-2 harvest boundary is natively "
            "observed. Several skill 13/14/4 frames carry zero targets, which an "
            "'exactly one target' policy would wrongly refuse."
        ),
        "produce_evidence": "none: these C2S frames say nothing about where produce goes",
    }


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

CLAIMS: Tuple[Dict[str, str], ...] = (
    {
        "id": "W1",
        "zh": "E/X 搬运资格按场景对象 kind 分流：kind 2 走 NpcBase.SubType 白名单，kind 3 直接返回 true，其余返回 false。kind 3 路径没有任何 ItemBase 过滤。",
        "evidence": "0x1028e6f0 cmp kind,3 / 0x1028e6fb mov al,1 / 0x1028e7bb xor al,al",
        "confidence": "proven",
    },
    {
        "id": "W2",
        "zh": "S2C 04/1f 是 14 字节“某角色现在抱着某物”帧：u32 角色 id、u32 被抱物 id、u8 kind(2/3)、u16 base id、u8 variant，分别写入 Character+0x108/+0x104/+0x106/+0x10c。",
        "evidence": "0x101e7df8 / 0x101e7de9 / 0x101e7e07 / 0x101e7dda",
        "confidence": "proven",
    },
    {
        "id": "W3",
        "zh": "04/1f 写完描述符后立刻调用 vtable+0x254 = Character::OnCarry(0x1021c710)，而 OnCarry 读取的描述符指针正是 this+0x104，因此 04/1f 与 OnCarry 是同一套字段。",
        "evidence": "0x101e7e37/0x101e7e47 + 0x1088df8c+0x254=0x1021c710 + 0x1021c77f add eax,0x104",
        "confidence": "proven",
    },
    {
        "id": "W4",
        "zh": "OnCarry 对 kind 2 查 tableNpcBase、对 kind 3 查 tableItemBase，查不到就只写日志（尝试抱起错误的Item BaseID）并放弃；kind 非 2/3 直接报“错误的物件 Type”。",
        "evidence": "0x1021c809 cmp 2 / 0x1021cc2c push tableItemBase / 0x1021cd49 分支",
        "confidence": "proven",
    },
    {
        "id": "W5",
        "zh": "地面 kind 3 物体的基表同样来自 ItemBase：ItemObject::Init 按 kind 选 tableNpcBase/tableItemBase 存入 +0x140，取不到就报错退出。",
        "evidence": "0x10291f56 / 0x10291f5f / 0x10291fdc push 0x10856e60 / 0x10292017",
        "confidence": "proven",
    },
    {
        "id": "W6",
        "zh": "S2C 04/20（6B）把同一组四个描述符字段清零；随后101e7efe/101e7f04调用actor+0x254(OnCarry)，101e7f10/101e7f16调用actor+0x1dc(0)。root读取完整函数纠正此前遗漏。",
        "evidence": "0x10082404 -> SODM+0xa8 0x101e7e70 -> 0x101e7ea7 ...",
        "confidence": "proven",
    },
    {
        "id": "W7",
        "zh": "C2S 04/43 是 2 字节、无载荷；C2S 04/42 是 6 字节、+2 起一个 u32。二者都由 E 键在 0x1fc 搬运标志的不同状态下发出。",
        "evidence": "0x10296efc / 0x10296f0b+0x10296f10 / 0x10296f54+0x10296f5f",
        "confidence": "proven",
    },
    {
        "id": "W8",
        "zh": "ItemBase 没有 equip 列；EquipBase 恰好覆盖 ItemBase 的 143 个 Type-2 行。四种 Type-1 材料（2/7/8/501）有 objfile 与 cj_use_* osmfile、icon 为空、无 EquipBase 行，所以只能作为世界物体存在、永远不可装备。",
        "evidence": "ItemBase.tbl32 / EquipBase.tbl32 行数与字段比对",
        "confidence": "proven",
    },
    {
        "id": "W9",
        "zh": "NpcBase 只有 10 列且没有任何一列引用物品；DLL 里 60 个 table* 字面量中也没有掉落/采集/产出表。节点→产物在随包数据里不存在。",
        "evidence": "NpcBase schema + table 字面量清单",
        "confidence": "proven",
    },
    {
        "id": "W10",
        "zh": "06/01 只是通用入包帧；没有任何恢复出的链路把采集接到它上面。D3 第 7 步“木材 7 入主背包”是 local_policy，不是恢复出的原版行为。",
        "evidence": "W9 的反证 + server/myhero_inventory_codec.py 的既有结论",
        "confidence": "proven_negative",
    },
    {
        "id": "W11",
        "zh": "04/31 是职业建筑附着生成武器的 AttachBuildingWeapon，不是搬运帧；D3 的 N4 表述应作废。",
        "evidence": "SODM+0xbc 0x101e8490（既有 pickup lane 已建模）",
        "confidence": "proven",
    },
    {
        "id": "W12",
        "zh": "原客户端确有 kind 2 目标的 08/01，且不止一处：直接重解码日志得到 7 条，覆盖三处矿堆 1610612762/1610612774/1610612764；root 摘要只列了 1610612762 的 3 条（样本表截断）。kind 2 采集请求边界已是实机证据。",
        "evidence": "artifacts/reports/myhero_gather_existing_native_frames_20261201.json 所列日志的独立重解码（native_frames.independent_decode）",
        "confidence": "native_log",
    },
    {
        "id": "W13",
        "zh": "同一份日志里 skills 4/13/14 存在 targets 为空的 08/01（12 条），且仍带合法施法者坐标。D3 服务端“必须恰好 1 个目标，否则 target_count 拒绝”的规则与原客户端行为冲突。",
        "evidence": "worker_samples 中 targets=[] 的条目",
        "confidence": "native_log",
    },
    {
        "id": "W14",
        "zh": "采集产物最终落到地面/抱持还是持久背包，仍然未知：没有节点死亡后的 S2C 抓包，也没有任何表列。",
        "evidence": "W9/W10 的空白",
        "confidence": "unknown",
    },
)


NOT_CLOSED: Tuple[Dict[str, str], ...] = (
    {
        "id": "WN1",
        "zh": "最早未知点：节点 09/00 归零之后，原服到底发什么给采集者。已恢复的日志只有 C2S，没有一条采集后的 S2C 产物帧。",
        "where": "artifacts/runtime/myhero_gateway.oneclick_20261201_113215_632394.stderr.log 只含 C2S 侧；需要一次带动画/S2C 的实机抓包",
    },
    {
        "id": "WN2",
        "zh": "04/1f 的 variant 字节（Character+0x10c）对材料应取什么值未证。0 走工厂默认 'Z' 分支，1→'B'、2→'R'；本站默认 0，需实机比对。",
        "where": "0x1029081b/0x10290834/0x1029084d 后缀选择",
    },
    {
        "id": "WN3",
        "zh": "原服是否真的会因砍树/采矿而在客户端生成 kind 3 地面物，属服务端策略，客户端侧无法证伪；本站把材料做成地面物是“被客户端完整支持”的一种实现，不是“原版已证”。",
        "where": "只有 04/18 消费者与 OnCarry 消费者，没有原服决定",
    },
    {
        "id": "WN4",
        "zh": "C2S 04/42 的 u32 载荷语义未证（MainPlayer vt[0x20] 的返回值），本 codec 只按 opaque 处理。",
        "where": "0x10296f48/0x10296f59",
    },
    {
        "id": "WN5",
        "zh": "E 锁复位仍依赖 04/2e；pickup lane 只对武器做过实机验收，材料抱持下的连续 E 未验。",
        "where": "EUP-1（pickup lane）",
    },
    {
        "id": "WN6",
        "zh": "静态锚点全通过不等于实机接受：木材 7 的 mucai.jbo 是否被客户端渲染为抱持物，需要在原客户端里用只读观测确认。",
        "where": "实机：worker 走到地面 04/18 木材旁按 E",
    },
)


def build_flow() -> List[Dict[str, Any]]:
    spawn = build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_WOOD, 41.5, 8.25)
    attach = encode_carry_attach(
        CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD, carried_kind=3, carry_variant=0
    )
    clear = encode_carry_clear(CARRIER_ID)
    respawn = build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_WOOD, 41.9, 8.1)
    steps = [
        ("S2C", "04/18", spawn, "节点砍倒后在原地生成木材 7 的地面 kind 3 物体"),
        ("C2S", "04/10", struct.pack("<BBIB", 4, 0x10, GROUND_OBJ_ID, 3), "玩家按 E 请求抱持该地面物"),
        ("S2C", "04/19", encode_remove_non_character(GROUND_OBJ_ID), "移走地面物（delete flag=1 才会真正删除）"),
        ("S2C", "04/1f", attach, "告诉所有客户端：该角色抱着木材 7"),
        ("S2C", "04/2e", encode_pickup_carry_release(GROUND_OBJ_ID), "解锁 MainPlayer+0x5f4，允许下一次 E"),
        ("C2S", "04/43", encode_put_down_request(), "玩家再按 E 放下"),
        ("S2C", "04/20", clear, "清空抱持描述符"),
        ("S2C", "04/18", respawn, "在放下位置重新生成地面木材"),
    ]
    return [
        {
            "step": index,
            "dir": direction,
            "frame": frame,
            "bytes": len(payload),
            "hex": payload.hex(),
            "note": note,
        }
        for index, (direction, frame, payload, note) in enumerate(steps, start=1)
    ]


def build_report() -> Dict[str, Any]:
    binary = verify_binary()
    tables = verify_tables()
    inventory = verify_table_inventory()
    codec = verify_codec()
    native = verify_native_frames()
    return {
        "schema_version": 1,
        "kind": "myhero_world_resource_protocol_recovery",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": "D3-correction",
        "scope": (
            "one harvested wood/ore ItemBase material as a battlefield kind=3 object: "
            "ground spawn -> E carry -> put down; no backpack claim"
        ),
        "correction_of": {
            "report": "artifacts/reports/deepseek_gather_protocol_20261201.json",
            "withdrawn": [
                "flow step 7 (S2C 06/01 grants 木材 into the main backpack) is local_policy, "
                "not recovered behaviour",
                "N4 calling 04/31 a 搬运 frame: 04/31 is AttachBuildingWeapon",
            ],
            "confirmed": [
                "G9: node -> item is naming correlation only, now proven at schema level",
                "G1: kind byte shared by 04/10, 04/18, 09/00 and the 04/1f descriptor",
            ],
        },
        "claims": [dict(claim) for claim in CLAIMS],
        "binary": binary,
        "tables": tables,
        "table_inventory": inventory,
        "frames": codec["frames"],
        "lengths": codec["lengths"],
        "flow": build_flow(),
        "codec_checks": codec,
        "native_frames": native,
        "integration": {
            "deployable_now": [
                "server/myhero_world_resource_codec.py as a pure module (no gateway edit)",
                "S2C 04/18 spawn of ItemBase 2/7/8/501 on a node's death tile",
                "C2S 04/10 accept -> S2C 04/19 + 04/1f + 04/2e",
                "C2S 04/43 accept -> S2C 04/20 + 04/18 at the carrier position",
            ],
            "not_deployable_yet": [
                "any 06/01 grant from this loop (unproven; would also reopen the D3 ABI)",
                "04/43 without a proven E-lock reset for materials",
            ],
            "root_boundary": [
                "gateway: dispatch C2S 04/10 / 04/43 (/ 04/42) into a resource service; do not reuse the weapon pickup state machine",
                "battle_service: keep the item->object registry; gate on ItemBase row existence via resolve_world_resource",
                "must not touch: myhero_gather_codec/service, gateway internals beyond one dispatch arm, equipment module, live DB",
            ],
            "api": [
                "resolve_world_resource(item_base_id) -> WorldResourceSpec",
                "is_carry_eligible(object_kind) -> bool",
                "build_ground_resource_spawn(obj_id, item_base_id, x, z, *, camp_type=0) -> bytes",
                "encode_carry_attach(carrier_obj_id, carried_object_id, base_id, *, carried_kind=3, carry_variant=0) -> bytes",
                "encode_carry_clear(carrier_obj_id) -> bytes",
                "encode_put_down_request() -> bytes",
                "encode_drop_request(payload) -> bytes  # opaque, not needed by the minimal loop",
                "decode_carry_attach / decode_carry_clear / decode_put_down_request / decode_drop_request",
                "CarryDescriptor(object_kind, base_id, object_id, variant) mirrors Character+0x104..+0x10c",
                "reused: encode_add_non_character / encode_remove_non_character / "
                "encode_pickup_carry_release / decode_carry_pickup_request",
            ],
            "never": "the codec emits family 0x04 only; it can neither grant nor remove backpack items",
        },
        "answer": {
            "question": "木材/矿石 是战场掉落/搬运对象，还是账号背包物品？",
            "verdict": (
                "未定，但“战场物”一侧现在有完整的客户端闭环证据，“入包”一侧没有任何链路证据。"
            ),
            "for_battlefield_object": [
                "kind 3 的 E 资格无任何物品过滤（W1）",
                "04/1f+OnCarry 用 ItemBase 行构建抱持模型（W2..W5）",
                "材料有 objfile/cj_use_* 但无 EquipBase 行（W8）",
                "04/18+04/10+04/19+04/1f+04/2e+04/43+04/20 全部是已证消费者（W6/W7）",
            ],
            "against_backpack": [
                "NpcBase 无物品列，DLL 无掉落/产出表（W9）",
                "06/01 只是通用入包帧，没有采集链路（W10）",
            ],
            "still_unknown": [
                "原服在节点死亡后到底发什么（WN1）",
                "variant 取值（WN2）",
                "材料抱持的实机渲染与连续 E（WN5/WN6）",
            ],
        },
        "not_closed": [dict(item) for item in NOT_CLOSED],
        "test_command": "python -m unittest tests.test_myhero_world_resource_codec -v",
        "tool_command": "python tools/recover_myhero_world_resource_protocol.py --write-report",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-report",
        action="store_true",
        help=f"write the JSON report to {DEFAULT_REPORT_PATH}",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the whole report instead of a summary",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        report = build_report()
    except VerifyError as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 1

    if args.write_report:
        DEFAULT_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_REPORT_PATH.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"wrote {DEFAULT_REPORT_PATH}")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    anchors = report["binary"]["instruction_anchors"]
    print(f"instruction anchors : {len(anchors)}/{len(anchors)} matched")
    print(f"vtable slots        : {len(report['binary']['vtables'])} matched")
    print(f"fam04 switch        : {len(report['binary']['fam04_switch'])} checked")
    print(f"call edges          : {len(report['binary']['call_edges'])} matched")
    print(f"frames              : {report['frames']}")
    print(f"table literals      : {report['table_inventory']['literal_count']}"
          f" (drop-like: {len(report['table_inventory']['drop_like_tables'])})")
    print(f"native kind-2 08/01 : {report['native_frames'].get('kind_two_request_count')}")
    print(f"claims              : {len(report['claims'])}"
          f" (unknown: {sum(1 for c in report['claims'] if c['confidence'] == 'unknown')})")
    print(f"open questions      : {len(report['not_closed'])}")
    for step in report["flow"]:
        print(f"  {step['step']}. {step['dir']} {step['frame']:>6} {step['bytes']:>2}B "
              f"{step['hex']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
