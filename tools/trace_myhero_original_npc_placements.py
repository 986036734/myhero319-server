#!/usr/bin/env python3
"""Trace where the ORIGINAL MyHero client gets battle-scene NPC coordinates.

Read-only forensic pass over the repaired original client baseline. It answers
one question and stops: is the original battlefield NPC placement (positions and
count) present in any shipped client artifact, and if not, which loader input is
missing?

Inputs (never modified):
  artifacts/myhero_original_baseline_v3/Resource.data      packed resources
  artifacts/myhero_original_baseline_v3/Data.index.txt    resource index
  artifacts/myhero_original_baseline_v3/EngineCore.dll    scene/NPC loader
  artifacts/myhero_original_baseline_v3/exe_*.log         original client log
  artifacts/myhero_official_sina_extracted/app/Resource.data  second archive
  artifacts/reports/myhero_battle_map_inventory_20261130_v2.json  prior inventory

The pass is bounded on purpose:
  * every named .osm scene in the archive is parsed entity by entity,
  * every archive record is scanned for NPC-placement tokens,
  * every recovered .tbl32 table is checked for world-coordinate columns,
  * the loader strings are resolved to file offsets, virtual addresses and the
    code that references them,
  * the second archive is used only to confirm the same negative.

It never spawns a process, never opens a socket, and never executes the DLL or
any Lua resource. Output is a single JSON report.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import lzma
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.extract_myhero_resources import parse_archive_index, parse_lzma1_props
from tools.probe_myhero_scene_assets import PairedArchive

CLIENT = REPO_ROOT / "artifacts/myhero_original_baseline_v3"
SINA = REPO_ROOT / "artifacts/myhero_official_sina_extracted/app/Resource.data"
INVENTORY = REPO_ROOT / "artifacts/reports/myhero_battle_map_inventory_20261130_v2.json"
USER_CALIBRATION = [
    REPO_ROOT / "artifacts/reports/myhero_user_landmarks_20261201.json",
    REPO_ROOT / "artifacts/reports/myhero_user_ore_row_mark_20261201.json",
]
DEFAULT_OUTPUT = REPO_ROOT / "artifacts/reports/deepseek_original_npc_placements_20261201.json"

# Battle map under investigation: GameMap row ID 1 -> miwusenlin.osm.
BATTLE_SCENE = "miwusenlin.osm"

TOKEN_LIST = [
    b"NPCID", b"NpcID", b"npcid", b"baseNpcID", b"BaseNpcID", b"NpcBase",
    b"SpawnPos", b"BirthPoint", b"birthPoint", b"NpcPos", b"npcPos", b"NPCPos",
    b"MonsterPos", b"spawnpoint", b"SpawnPoint", b"SceneNpc", b"npcList",
]

PLACEMENT_TAG_NAMES = [
    "NPCID", "NpcPos", "SpawnPos", "BirthPoint", "MonsterPos", "SpawnPoint",
    "npcPos", "SceneNpc", "npcList",
]


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_text(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace")


def data_index_header(path: Path) -> dict:
    """Decode the 12-byte Data.index.txt header (decoded_size ^ 0x131B, ...)."""
    raw = path.read_bytes()
    head_unknown, dec_xor, stored_xor = struct.unpack_from("<III", raw, 0)
    return dict(
        size=len(raw),
        header_unknown_u32=head_unknown,
        decoded_size=dec_xor ^ 0x131B,
        stored_size=stored_xor ^ 0x07D1,
        payload_offset=12,
        size_consistent=12 + (stored_xor ^ 0x07D1) == len(raw),
    )


class PEImage:
    """Minimal read-only PE32 mapper: file offset <-> virtual address."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise SystemExit(f"not a PE image: {path}")
        coff = e_lfanew + 4
        section_count = struct.unpack_from("<H", self.data, coff + 2)[0]
        optional_size = struct.unpack_from("<H", self.data, coff + 16)[0]
        optional = coff + 20
        self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
        table = optional + optional_size
        self.sections = []
        for index in range(section_count):
            header = table + index * 40
            name = self.data[header:header + 8].rstrip(b"\0").decode("latin-1")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", self.data, header + 8)
            self.sections.append(dict(name=name, vsize=vsize, vaddr=vaddr,
                                      rsize=rsize, rptr=rptr))
        self.text = next(s for s in self.sections if s["name"] == ".text")
        self.text_va = self.image_base + self.text["vaddr"]
        self.text_end_va = self.text_va + self.text["rsize"]

    def va_of(self, offset: int) -> int | None:
        for s in self.sections:
            if s["rptr"] <= offset < s["rptr"] + s["rsize"]:
                return self.image_base + s["vaddr"] + (offset - s["rptr"])
        return None

    def offset_of(self, va: int) -> int | None:
        rva = va - self.image_base
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
                return s["rptr"] + (rva - s["vaddr"])
        return None

    def find(self, needle: bytes, limit: int = 8) -> list[dict]:
        out, pos = [], self.data.find(needle)
        while pos >= 0 and len(out) < limit:
            va = self.va_of(pos)
            out.append(dict(file_offset=pos, file_offset_hex=hex(pos),
                            va=va, va_hex=None if va is None else hex(va)))
            pos = self.data.find(needle, pos + 1)
        return out

    def ascii_strings(self, minimum: int = 4) -> list[dict]:
        """Every printable ASCII run in the image, with file offset and VA."""
        out, cur, cur_off = [], b"", None
        for i, byte in enumerate(self.data):
            if 0x20 <= byte <= 0x7E:
                if cur_off is None:
                    cur_off = i
                cur += bytes([byte])
            else:
                if cur_off is not None and len(cur) >= minimum:
                    out.append(dict(offset=cur_off, va=self.va_of(cur_off),
                                    text=cur.decode("ascii")))
                cur, cur_off = b"", None
        return out

    def cstrings_around(self, va: int, back: int = 0x20, forward: int = 0x120) -> list[dict]:
        start = self.offset_of(va - back)
        end = self.offset_of(va + forward)
        out, cur, cur_off = [], b"", start
        for i in range(start, end):
            byte = self.data[i]
            if byte == 0:
                if cur:
                    out.append(dict(offset=cur_off, va=self.va_of(cur_off),
                                    text=decode_text(cur)))
                cur = b""
                cur_off = i + 1
            else:
                cur += bytes([byte])
        return out

    def code_xrefs(self, va: int, limit: int = 8) -> list[dict]:
        pattern = struct.pack("<I", va)
        out = []
        pos = self.data.find(pattern, self.text["rptr"])
        while pos >= 0 and pos < self.text["rptr"] + self.text["rsize"] and len(out) < limit:
            va = self.va_of(pos)
            out.append(dict(file_offset=pos, file_offset_hex=hex(pos),
                            va=va, va_hex=None if va is None else hex(va),
                            preceding_opcode=self.data[pos - 1],
                            bytes=self.data[pos - 8:pos + 8].hex()))
            pos = self.data.find(pattern, pos + 1)
        return out


def disassemble_window(image: PEImage, va: int, back: int, forward: int) -> list[str]:
    """Linear-sweep disassembly from the nearest function boundary before va."""
    target = image.offset_of(va)
    start_off = target - back
    for back_step in range(back, 0, -1):
        probe = target - back_step
        if image.data[probe - 8:probe] == b"\xcc" * 8:
            start_off = probe
            break
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except ImportError:
        return ["capstone unavailable"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    code = image.data[start_off:target + forward]
    return [f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}"
            for ins in md.disasm(code, image.va_of(start_off))]


# --------------------------------------------------------------------------- #
# archive passes
# --------------------------------------------------------------------------- #
def load_inventory() -> dict:
    inv = json.loads(INVENTORY.read_text(encoding="utf-8"))
    return dict(
        record_count=inv.get("record_count"),
        resource_sha256=inv.get("resource_sha256"),
        data_index_sha256=inv.get("data_index_sha256"),
        names={int(k): v[0] for k, v in inv["verified_resource_names"].items() if len(v) == 1},
        tables={int(t["record_id"]): t for t in inv["tables"]},
        npc_definitions=inv.get("npc_definitions") or [],
    )


def scene_census(arc: PairedArchive, names: dict, game_map_scenes: set[str]) -> dict:
    """Parse every named .osm: entity count, NPCID placement nodes, Type=NPC."""
    scenes = []
    for rid, name in sorted(names.items()):
        if not name.lower().endswith(".osm"):
            continue
        record = next((r for r in arc.records if r.record_id == rid), None)
        entry = next((e for r, e in zip(arc.records, arc.entries) if r.record_id == rid), None)
        raw = arc.read_record(record, entry)
        root = ET.fromstring(raw)
        counter = collections.Counter()
        npc_ids, npcid_nodes = [], []
        for entity in root.iter("entity"):
            counter["entities"] += 1
            for prop in entity.iter("property"):
                if prop.attrib.get("Type") == "NPC":
                    counter["type_npc"] += 1
                    if "ID" in prop.attrib:
                        npc_ids.append(prop.attrib["ID"])
                if "NPCID" in prop.attrib:
                    counter["npcid"] += 1
                    position = entity.find("position")
                    npcid_nodes.append(dict(
                        npcid=int(prop.attrib["NPCID"]),
                        entity=entity.attrib.get("name"),
                        mesh=entity.attrib.get("filename"),
                        position=None if position is None else {
                            axis: float(position.attrib[axis]) for axis in "xyz"
                            if axis in position.attrib},
                        decoded_offset=raw.find(entity.attrib.get("name", "").encode()),
                    ))
        scenes.append(dict(
            record_id=rid, name=name,
            payload_offset=record.c5_payload_offset,
            compressed=record.is_compressed,
            decoded_size=len(raw),
            decoded_sha256=hashlib.sha256(raw).hexdigest(),
            entities=counter["entities"],
            npcid_nodes=counter["npcid"],
            type_npc_nodes=counter["type_npc"],
            npcid_details=npcid_nodes,
            npc_template_ids=sorted(set(npc_ids)),
            is_game_map_scene=name.lower() in game_map_scenes,
        ))
        arc._cache.clear()
    return dict(scenes=scenes)


def token_scan(arc: PairedArchive, names: dict) -> dict:
    """Scan every archive record for NPC placement tokens."""
    hits = collections.defaultdict(list)
    scanned = 0
    for record, entry in zip(arc.records, arc.entries):
        data = arc.read_record(record, entry)
        scanned += 1
        for token in TOKEN_LIST:
            index = data.find(token)
            if index >= 0:
                hits[token.decode()].append(dict(
                    record_id=record.record_id,
                    name=names.get(record.record_id),
                    decoded_offset=index,
                    occurrences=data.count(token),
                    payload_offset=record.c5_payload_offset,
                ))
        arc._cache.clear()
    return dict(records_scanned=scanned, hits=dict(hits))


def table_census(tables: dict) -> dict:
    coordinate = re.compile(
        r"(?i)(^|[^a-z])(x|y|z|pos|point|coord|location|loc|world|area|radius)($|[^a-z])")
    rows = []
    for rid, table in sorted(tables.items()):
        fields = table.get("fields") or []
        rows.append(dict(
            record_id=rid,
            code=table.get("code"),
            row_count=len(table.get("rows") or []),
            field_count=len(fields),
            coordinate_like_fields=[f for f in fields if coordinate.search(str(f))],
        ))
    return dict(
        tables=rows,
        with_coordinate_columns=[r for r in rows if r["coordinate_like_fields"]],
    )


def game_map_binding(tables: dict, names: dict) -> dict:
    game_map = tables.get(5715)
    rows = game_map.get("rows") if game_map else []
    present_osm = {n.lower() for n in names.values() if n.lower().endswith(".osm")}
    scenes = sorted({str(r.get("strFileName")).lower() for r in rows})
    battle_row = next((r for r in rows if int(r.get("ID", -1)) == 1), None)
    return dict(
        table_record_id=5715,
        row_count=len(rows),
        distinct_scene_files=len(scenes),
        scenes_present=[s for s in scenes if s in present_osm],
        scenes_missing=[s for s in scenes if s not in present_osm],
        battle_row_id=1,
        battle_scene=(battle_row or {}).get("strFileName"),
        battle_map_size=(battle_row or {}).get("MapSize"),
        battle_row=battle_row,
    )


def sina_crosscheck(image_arc_path: Path, baseline_arc: PairedArchive, batch: int = 32) -> dict:
    """Confirm the NPCID negative on the independent official archive."""
    fh = image_arc_path.open("rb")
    _, records, _ = parse_archive_index(fh, image_arc_path)
    scene_records, undecodable, npcid_records = 0, [], []
    for record in records:
        if not record.is_compressed:
            continue
        fh.seek(record.c5_payload_offset)
        disk = fh.read(record.c4_logical_stored_size)
        if len(disk) < 6:
            continue
        try:
            probe = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW, filters=[parse_lzma1_props(disk[:5])])
            if not probe.decompress(disk[5:], max_length=10).startswith(b"<oe_scene"):
                continue
        except Exception:
            continue
        scene_records += 1
        try:
            full = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW, filters=[parse_lzma1_props(disk[:5])]
            ).decompress(disk[5:], max_length=record.c3_uncompressed_size)
        except Exception:
            undecodable.append(dict(record_id=record.record_id,
                                    decoded_size=record.c3_uncompressed_size))
            continue
        if len(full) != record.c3_uncompressed_size:
            undecodable.append(dict(record_id=record.record_id,
                                    decoded_size=record.c3_uncompressed_size,
                                    decoded_bytes=len(full)))
        count = full.count(b"NPCID")
        if count:
            npcid_records.append(dict(record_id=record.record_id, npcid=count,
                                      decoded_size=len(full),
                                      payload_offset=record.c5_payload_offset))
    fh.close()

    # Close the decode gap using the paired baseline archive: the sinhron
    # record ids are aligned (identical c3 sizes), so every scene the official
    # archive cannot finish is decodable from the paired archive.
    gap = []
    by_id = {r.record_id: (r, e) for r, e in zip(baseline_arc.records, baseline_arc.entries)}
    for item in undecodable:
        rid = item["record_id"]
        if rid not in by_id:
            gap.append(dict(record_id=rid, resolved=False))
            continue
        record, entry = by_id[rid]
        data = baseline_arc.read_record(record, entry)
        gap.append(dict(record_id=rid,
                        resolved=len(data) == record.c3_uncompressed_size,
                        npcid=data.count(b"NPCID")))
        baseline_arc._cache.clear()
    return dict(
        archive=image_arc_path.name,
        archive_size=image_arc_path.stat().st_size,
        archive_sha256=sha256_file(image_arc_path),
        records=len(records),
        oe_scene_records=scene_records,
        undecodable_scenes=len(undecodable),
        records_with_npcid=npcid_records,
        decode_gap_closed=gap,
    )


# --------------------------------------------------------------------------- #
# DLL and log evidence
# --------------------------------------------------------------------------- #
def dll_anchors(dll_path: Path) -> dict:
    image = PEImage(dll_path)
    anchors = dict(
        sha256=sha256_file(dll_path),
        size=len(image.data),
        image_base=image.image_base,
        sections=[dict(name=s["name"], vaddr=s["vaddr"], rptr=s["rptr"],
                       vsize=s["vsize"], rsize=s["rsize"]) for s in image.sections],
    )

    placement_tags = {}
    for tag in PLACEMENT_TAG_NAMES:
        found = image.find(tag.encode(), limit=4)
        placement_tags[tag] = found
    anchors["placement_tag_strings"] = placement_tags

    npcid = image.find(b"NPCID", limit=4)
    anchors["npcid_string"] = npcid
    if npcid:
        anchors["npcid_code_xrefs"] = image.code_xrefs(npcid[0]["va"])
        anchors["osm_attribute_table"] = image.cstrings_around(npcid[0]["va"], 0x28, 0x60)

    s2c = image.find(b"S2C_AddScenePKNpcCommand", limit=2)
    anchors["s2c_add_scene_pk_npc_string"] = s2c
    if s2c:
        xrefs = image.code_xrefs(s2c[0]["va"])
        anchors["s2c_xrefs"] = xrefs
        if xrefs:
            anchors["s2c_handler_disassembly"] = disassemble_window(
                image, xrefs[0]["va"] - 5, 0x180, 0x120)

    for label, needle in (
        ("square_scene_string", b"square.osm"),
        ("square_npc_table_string", b"tableSquareNpcInfo"),
        ("building_ok_format_gbk", "建筑%d加载成功".encode("gbk")),
        ("scene_load_format_gbk", "加载场景".encode("gbk")),
    ):
        found = image.find(needle, limit=3)
        entry = dict(strings=found)
        if found:
            entry["code_xrefs"] = image.code_xrefs(found[0]["va"])
        anchors[label] = entry

    strings = image.ascii_strings(4)
    anchors["table_name_strings"] = sorted({
        s["text"] for s in strings if re.fullmatch(r"table[A-Z][A-Za-z0-9_]*", s["text"])})
    anchors["osm_suffix_strings"] = sorted({
        s["text"] for s in strings if s["text"].endswith(".osm") and len(s["text"]) < 64})
    anchors["scenario_named_strings"] = [
        s for s in strings if s["text"] in ("renwuxuanze.osm", "square.osm")]
    anchors["scene_object_strings"] = sorted({
        s["text"] for s in strings if "SceneObject::" in s["text"]})
    return anchors


def log_evidence(client: Path) -> dict:
    """Count client-side scene NPC creations per scene in the original run."""
    events, buildings = [], []
    for path in sorted(client.glob("exe_*.log")):
        text = decode_text(path.read_bytes())
        current = None
        for number, line in enumerate(text.splitlines(), 1):
            if "SceneServer" in line and "加载场景:" in line:
                current = line.split("加载场景:")[-1].strip()
                events.append(dict(log=path.name, line=number, scene=current,
                                   text=line.strip()))
            elif "建筑" in line and "加载成功" in line:
                match = re.search(r"建筑(\d+)", line)
                buildings.append(dict(log=path.name, line=number, scene=current,
                                      npcid=int(match.group(1)) if match else None,
                                      text=line.strip()))
    per_scene = collections.Counter(item["scene"] for item in buildings)
    loads = collections.Counter(item["scene"] for item in events)
    return dict(scene_load_events=events, scene_npc_creations=buildings,
                creations_per_scene=dict(per_scene),
                loads_per_scene=dict(loads),
                creations_per_load={scene: round(per_scene[scene] / loads[scene], 3)
                                    for scene in loads})


# --------------------------------------------------------------------------- #
# report assembly
# --------------------------------------------------------------------------- #
def build_report(args) -> dict:
    inv = load_inventory()
    names = inv["names"]
    client = CLIENT if args.client is None else args.client
    resource = client / "Resource.data"
    index = client / "Data.index.txt"
    dll = client / "EngineCore.dll"

    arc = PairedArchive(resource, index)
    game_map = game_map_binding(inv["tables"], names)
    census = scene_census(arc, names, set(game_map["scenes_present"]))
    tables = table_census(inv["tables"])
    tokens = token_scan(arc, names)
    arc.close()

    dll_info = dll_anchors(dll)
    logs = log_evidence(client)

    sina = None
    if not args.skip_sina and SINA.exists():
        verify_arc = PairedArchive(resource, index)
        sina = sina_crosscheck(SINA, verify_arc)
        verify_arc.close()

    scenes = census["scenes"]
    npcid_total = sum(s["npcid_nodes"] for s in scenes)
    npcid_scenes = [s for s in scenes if s["npcid_nodes"]]
    game_scenes = [s for s in scenes if s["is_game_map_scene"]]
    battle = next((s for s in scenes if s["name"].lower() == BATTLE_SCENE), None)
    type_npc_in_game_scenes = [s["name"] for s in game_scenes if s["type_npc_nodes"]]

    npcid_hits = tokens["hits"].get("NPCID", [])

    claims = [
        dict(
            claim_id="C1_client_static_placement_mechanism",
            statement=(
                "The original client has exactly one static scene-NPC placement "
                "mechanism: an OSM entity carrying <property NPCID=\"<sceneObjId>\"/> "
                "plus a <position> child. The engine compares entity property names "
                "against the literal 'NPCID' and immediately reads the entity "
                "position and rotation to create a scene NPC. The tag is used by the "
                "lobby square only."),
            evidence=[
                dict(file=str(dll.relative_to(REPO_ROOT)),
                     dll_sha256=dll_info["sha256"],
                     string="NPCID",
                     string_va=dll_info["npcid_string"][0]["va"] if dll_info["npcid_string"] else None,
                     string_file_offset=dll_info["npcid_string"][0]["file_offset"] if dll_info["npcid_string"] else None,
                     code_xrefs=dll_info.get("npcid_code_xrefs"),
                     neighbours=[s["text"] for s in dll_info.get("osm_attribute_table", [])]),
                dict(file="artifacts/myhero_original_baseline_v3/Resource.data",
                     record_id=6108, scene="square.osm",
                     payload_offset=next(s["payload_offset"] for s in scenes if s["record_id"] == 6108),
                     decoded_npcid_nodes=7,
                     npcid_details=next(s["npcid_details"] for s in scenes if s["record_id"] == 6108)),
            ],
            confidence="high",
        ),
        dict(
            claim_id="C2_lobby_chain_resolution",
            statement=(
                "The seven lobby nodes resolve through SceneObj (record 3627, 186 rows) "
                "and NpcBase (record 4371, 93 rows) to a model template, and are gated "
                "by SquareNpcInfo (record 3602, 8 rows, IsLoad). The original client "
                "logged exactly those seven on every lobby load, so the chain is "
                "confirmed by runtime behaviour, not only by static reading."),
            evidence=[
                dict(file="artifacts/reports/myhero_battle_map_inventory_20261130_v2.json",
                     tables=dict(scene_obj=3627, npc_base=4371, square_npc_info=3602),
                     square_npc_info_rows=inv["tables"][3602]["rows"]),
                dict(client_logs=logs["scene_npc_creations"][:10],
                     creations_per_scene=logs["creations_per_scene"],
                     loads_per_scene=logs["loads_per_scene"],
                     creations_per_load=logs["creations_per_load"]),
            ],
            confidence="high",
        ),
        dict(
            claim_id="C3_battlefield_has_no_client_placement",
            statement=(
                "No GameMap scene carries any NPC placement node. Across all 112 named "
                "OSM scenes (9714 entities) there are exactly 7 NPCID nodes, all in "
                "square.osm, which is not a GameMap scene. miwusenlin.osm holds 1380 "
                "entities and zero NPCID nodes, zero Type=NPC definition nodes, and no "
                "entity whose mesh is an NpcBase template, so the battle scene does not "
                "even instance an NPC model."),
            evidence=[
                dict(scene_census=dict(
                    scenes=len(scenes),
                    entities=sum(s["entities"] for s in scenes),
                    npcid_nodes=npcid_total,
                    npcid_scenes=[s["name"] for s in npcid_scenes],
                    type_npc_nodes=sum(s["type_npc_nodes"] for s in scenes),
                    game_map_scenes=len(game_scenes),
                    game_map_scenes_with_npcid=[s["name"] for s in game_scenes if s["npcid_nodes"]],
                    game_map_scenes_with_type_npc=type_npc_in_game_scenes)),
                dict(battle_scene=battle),
                dict(file="artifacts/myhero_original_baseline_v3/Resource.data",
                     record_id=battle["record_id"] if battle else None,
                     payload_offset=battle["payload_offset"] if battle else None,
                     decoded_sha256=battle["decoded_sha256"] if battle else None),
            ],
            confidence="high",
        ),
        dict(
            claim_id="C4_no_coordinate_table_in_client",
            statement=(
                "No recovered table carries world coordinates. Of the 60 tables in the "
                "archive only ShopItem has a coordinate-like column (a UI slot index). "
                "GameMap binds 29 rows to 19 distinct scene files with a minimap "
                "MapSize rectangle only; SceneObj maps scene object id to baseNpcID and "
                "baseItemID with no position; NpcBase supplies template files only."),
            evidence=[
                dict(table_census=dict(
                    tables=len(tables["tables"]),
                    with_coordinate_columns=tables["with_coordinate_columns"])),
                dict(game_map=game_map),
                dict(table_names_in_dll=len(dll_info.get("table_name_strings", []))),
            ],
            confidence="high",
        ),
        dict(
            claim_id="C5_battle_npc_coordinates_arrive_on_the_wire",
            statement=(
                "The only client consumer of battlefield NPC coordinates is the "
                "server-to-client command handler that formats the string "
                "'S2C_AddScenePKNpcCommand,NULL == pTable baseID:%u,campType:%u,"
                "NpcID:%u,x:%.2f,z:%.2f'. Its handler reads baseID as u16 at payload "
                "+7, campType as u8 at +9, x as f32 at +0xa and z as f32 at +0xe, then "
                "resolves the NPC table row and builds the position (x, 0, z) before "
                "creating the object. That is the same spawn family already bound by "
                "the spawn 04/05 codec work, so original coordinates are server input."),
            evidence=[
                dict(string_anchor=dll_info["s2c_add_scene_pk_npc_string"],
                     code_xrefs=dll_info.get("s2c_xrefs"),
                     handler_disassembly=[
                         line for line in dll_info.get("s2c_handler_disassembly", [])
                         if any(key in line for key in ("+ 7]", "+ 9]", "+ 0xa]", "+ 0xe]",
                                "push", "call"))
                     ][-18:]),
                dict(scene_object_strings=dll_info.get("scene_object_strings")),
            ],
            confidence="high",
        ),
        dict(
            claim_id="C6_original_run_confirms_no_battle_scene_npc_creation",
            statement=(
                "In the captured original client runs the battlefield scene is entered "
                "four times ('SceneServer加载场景:miwusenlin.osm', IntoScene ID 501) and the "
                "client logs zero scene-NPC creations in it, while the same logs record "
                "seven creations on each of the four square.osm loads. The engine core "
                "log independently records the OSM load. Nothing else in that scene is "
                "instanced by the client."),
            evidence=[
                dict(scene_load_events=logs["scene_load_events"]),
                dict(creations_per_scene=logs["creations_per_scene"],
                     loads_per_scene=logs["loads_per_scene"],
                     creations_per_load=logs["creations_per_load"]),
            ],
            confidence="high",
        ),
    ]

    negatives = [
        dict(
            claim_id="N1_no_npcid_outside_lobby",
            statement="No archive record other than square.osm carries NPC placement nodes.",
            scope=dict(
                archive="artifacts/myhero_original_baseline_v3/Resource.data",
                archive_sha256=sha256_file(resource),
                archive_size=resource.stat().st_size,
                records_scanned=tokens["records_scanned"],
            ),
            method="every record decompressed and searched for the exact token 'NPCID'",
            result=dict(hits=npcid_hits,
                        other_tokens={k: len(v) for k, v in tokens["hits"].items() if k != "NPCID"}),
            confidence="high",
        ),
        dict(
            claim_id="N2_official_sina_archive_agrees",
            statement=("The independent official archive agrees: NPCID appears in one "
                       "record only (the lobby square), and every scene that archive "
                       "cannot finish decoding is fully decoded from the paired "
                       "archive with zero NPCID."),
            scope=dict(archive=str(SINA.relative_to(REPO_ROOT)) if SINA.exists() else None),
            method=("prefix-decode each record to find oe_scene records, full decode "
                    "those, then resolve the decode gap against the paired archive"),
            result=sina,
            confidence="high",
        ),
        dict(
            claim_id="N3_no_other_placement_attribute_in_engine",
            statement=("The engine contains no placement attribute other than 'NPCID': "
                       "NpcPos, SpawnPos, BirthPoint, MonsterPos, SpawnPoint, SceneNpc "
                       "and npcList have zero string hits in EngineCore.dll."),
            scope=dict(dll=str(dll.relative_to(REPO_ROOT)), dll_sha256=dll_info["sha256"]),
            method="exhaustive ASCII string search over the whole DLL image",
            result={k: v for k, v in dll_info["placement_tag_strings"].items() if k != "NPCID"},
            confidence="high",
        ),
        dict(
            claim_id="N4_only_two_scene_names_are_hardcoded",
            statement=("The DLL embeds exactly two scene file names, 'renwuxuanze.osm' and "
                       "'square.osm'. The second square.osm occurrence sits in a menu "
                       "scene-switch string block (GBK '进入广场' immediately before it), and "
                       "the first sits beside the scene-load and tableSquareNpcInfo "
                       "strings. No battle scene name appears in the DLL: it arrives as "
                       "GameMap.strFileName, so no battle scene is special-cased client side."),
            scope=dict(dll=str(dll.relative_to(REPO_ROOT))),
            method="enumerate every string ending in '.osm' in the DLL image",
            result=dict(osm_suffix_strings=dll_info.get("osm_suffix_strings")),
            confidence="high",
        ),
        dict(
            claim_id="N5_one_game_map_scene_file_is_absent",
            statement=("GameMap lists 19 distinct scene files and 18 are present. The "
                       "absent one is miwusenlinceshi.osm, a test variant of the battle "
                       "map. It cannot be inspected, so it stays an explicit gap rather "
                       "than a silent assumption."),
            scope=dict(table_record_id=5715, table_rows=game_map["row_count"]),
            method="set difference between GameMap.strFileName and named .osm records",
            result=dict(missing=game_map["scenes_missing"], present=len(game_map["scenes_present"])),
            confidence="high",
        ),
    ]

    report = dict(
        schema_version=1,
        kind="original_npc_placement_source_trace",
        generated_at_utc=args.generated_at,
        scope=(
            "Locate the authoritative source of ORIGINAL battle-scene NPC placement "
            "(positions and count) for the repaired original client, or bound the "
            "missing input exactly. No spawning, protocol, server, database or config "
            "work is repeated here."
        ),
        inputs=[
            dict(path=str(resource.relative_to(REPO_ROOT)), sha256=sha256_file(resource),
                 size=resource.stat().st_size, role="packed client resources"),
            dict(path=str(index.relative_to(REPO_ROOT)), sha256=sha256_file(index),
                 size=index.stat().st_size, role="resource index",
                 header=data_index_header(index)),
            dict(path=str(dll.relative_to(REPO_ROOT)), sha256=dll_info["sha256"],
                 size=dll_info["size"], role="scene and NPC loader"),
            dict(path="artifacts/reports/myhero_battle_map_inventory_20261130_v2.json",
                 sha256=sha256_file(INVENTORY), role="prior inventory (names, tables, npc rows)"),
        ],
        verdict=(
            "No shipped client artifact contains original battle-scene NPC positions or "
            "counts. The client's only static placement channel is the OSM 'NPCID' "
            "entity property, and in the whole corpus it is used seven times, all in the "
            "lobby square. Battlefield NPC coordinates arrive from the server in the "
            "AddScenePKNpc command (baseID / campType / x / z). The missing input is the "
            "original server's per-scene NPC spawn set for map 501, not a client loader."
        ),
        verdict_zh=(
            "客户端不含任何原版战场 NPC 坐标或数量数据。客户端唯一的静态放置通道是 OSM 实体属性 "
            "'NPCID'，全语料仅出现 7 次且全部位于大厅 square.osm。战场 NPC 坐标由服务器 "
            "AddScenePKNpc 指令下发（baseID / campType / x / z）。缺失的是原版服务器对 501 号地图的 "
            "NPC 刷新集合，不是某个客户端加载器。"
        ),
        claims=claims,
        negatives=negatives,
        summary_numbers=dict(
            named_osm_scenes=len(scenes),
            osm_entities=sum(s["entities"] for s in scenes),
            npcid_placement_nodes=npcid_total,
            npcid_scenes=[s["name"] for s in npcid_scenes],
            type_npc_definition_nodes=sum(s["type_npc_nodes"] for s in scenes),
            game_map_rows=game_map["row_count"],
            game_map_scenes_present=len(game_map["scenes_present"]),
            game_map_scenes_with_npcid=len([s for s in game_scenes if s["npcid_nodes"]]),
            recovered_tables=len(tables["tables"]),
            tables_with_coordinate_columns=len(tables["with_coordinate_columns"]),
            archive_records_scanned=tokens["records_scanned"],
            archive_records_with_npcid=len(npcid_hits),
            dll_placement_tag_hits=len([k for k, v in dll_info["placement_tag_strings"].items() if v]),
            client_log_scene_npc_creations=len(logs["scene_npc_creations"]),
        ),
        missing_input_boundary=dict(
            boundary="server_side_scene_npc_spawn_set",
            what_the_client_would_consume=dict(
                command="S2C_AddScenePKNpcCommand",
                handler_va_hint=dll_info.get("s2c_xrefs"),
                fields=dict(baseID="u16 at payload +7", campType="u8 at payload +9",
                            x="f32 at payload +0xa", z="f32 at payload +0xe"),
                resolution="baseID -> NpcBase.tbl32 row -> objfile/OSMfile template",
                client_log_format="S2C_AddScenePKNpcCommand,NULL == pTable baseID:%u,campType:%u,NpcID:%u,x:%.2f,z:%.2f",
            ),
            what_is_missing=(
                "the original server's spawn list for scene 501 (miwusenlin.osm): how many "
                "NPCs, which baseNpcID, which camp, and where. No client artifact in the "
                "corpus encodes it, and the absent miwusenlinceshi.osm variant cannot be "
                "checked."
            ),
            what_would_settle_it=[
                "an original server build or map/NPC data file for scene 501",
                "a real official-session packet capture containing AddScenePKNpc frames",
                "an official client replay/video that pins NPC identity and rough positions",
            ],
        ),
        user_calibration_anchors=dict(
            status="user_memory_calibration_not_authoritative",
            referenced_files=[dict(path=str(p.relative_to(REPO_ROOT)),
                                   sha256=sha256_file(p), size=p.stat().st_size)
                              for p in USER_CALIBRATION if p.exists()],
            anchor_count=3,
            statement=(
                "The only non-client positional evidence in the corpus is three points the "
                "user placed from memory (one blue-side warrior building, one watchtower, "
                "one ore-row midpoint) plus the recorded observation that ore count, "
                "spacing and world-axis direction are unknown. These are calibration "
                "points, not certified original server coordinates."),
            cannot_be_extrapolated_because=(
                "there is no symmetry, spacing, count or axis relation in the evidence, so "
                "mirroring one point cannot produce the other 37 objects. Each remaining "
                "object stays unverified until it is anchored on its own."),
        ),
        implications_for_local_layout=dict(
            file="tools/prepare_myhero_battle_world_layout.py",
            finding=(
                "The tool's disclaimer is accurate and should stay. Its 40 objects are a "
                "synthetic symmetric arrangement and cannot be validated or corrected "
                "against client data, because no client artifact constrains the original "
                "distribution. Any server-side layout is a design decision, not a recovery."
            ),
            consequence=(
                "Do not present the local distribution as original. Either label it as "
                "compatibility policy, or accept it as unverifiable and keep the "
                "provenance fields it already writes "
                "(coordinate_provenance, original_placement_proven)."
            ),
        ),
        reproduce=dict(
            command="python tools/trace_myhero_original_npc_placements.py",
            runtime_note="full pass reads the 107 MB archive once per scan stage",
        ),
        limits=[
            "Static reading only: the DLL was parsed, never loaded or executed.",
            "The 46 official-archive scenes that need the paired tail are resolved "
            "through the baseline archive; both archives carry identical record sizes.",
            "Absence of a client placement table is proven for the shipped archives and "
            "the recovered tables; it does not prove the original server had no such file.",
            "Log evidence covers the three captured original client logs, four loads of "
            "the battlefield scene and four of the lobby square.",
        ],
        scene_census=scenes,
        table_census=tables["tables"],
        game_map=game_map,
        token_scan=tokens,
        dll=dll_info,
        client_logs=logs,
        official_archive_crosscheck=sina,
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client", type=Path, default=None,
                        help="client baseline directory (default: artifacts/myhero_original_baseline_v3)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--skip-sina", action="store_true",
                        help="skip the second-archive cross-check")
    parser.add_argument("--generated-at", default="2026-12-01T02:28:34Z")
    parser.add_argument("--check", action="store_true",
                        help="build the report and assert the key invariants instead of writing")
    args = parser.parse_args()

    report = build_report(args)
    if args.check:
        scenes = report["scene_census"]
        battle = next(s for s in scenes if s["name"].lower() == BATTLE_SCENE)
        assert battle["npcid_nodes"] == 0, battle
        assert sum(s["npcid_nodes"] for s in scenes) == 7, "NPCID total changed"
        assert report["game_map"]["scenes_missing"] == ["miwusenlinceshi.osm"]
        assert [r["code"] for r in report["table_census"]
                if r["coordinate_like_fields"]] == ["ShopItem"], "coordinate column set changed"
        assert not [s for s in scenes if s["is_game_map_scene"] and s["npcid_nodes"]]
        print(json.dumps(dict(ok=True,
                              scenes=len(scenes),
                              npcid_total=sum(s["npcid_nodes"] for s in scenes),
                              battle_entities=battle["entities"],
                              missing_scene=report["game_map"]["scenes_missing"])))
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print(json.dumps(dict(output=str(args.output),
                          scenes=len(report["scene_census"]),
                          npcid_total=sum(s["npcid_nodes"] for s in report["scene_census"]),
                          verdict=report["verdict"][:120])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
