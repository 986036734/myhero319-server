#!/usr/bin/env python3
"""Read-only all-map, all-record resource ledger for the MyHeroes client baseline.

Scope and policy:

* The only inputs are the 6426-record paired archive ``Resource.data`` +
  ``Data.index.txt`` of the current client baseline, the already verified
  ``myhero_battle_map_inventory_20261130_v2.json`` report (reused only after its
  recorded SHA-256 pair matches the files on disk), the shipped ``resources.cfg``,
  the shipped client ``core_*.log`` and the staged script candidate directory.
* Nothing is deployed, started, stopped, executed or packed.  Payload bytes are
  only read and decompressed in memory.
* A resource name is accepted only when both filename CRC32 keys (lower and
  upper case of the name) match the same archive entry.  No name is guessed
  from a suffix, from mojibake or by completing a partial string.  Everything a
  document mentions that cannot be resolved this way stays in
  ``unresolved_dependencies``.
* An entry without a static reference is reported as *unlocated* or *no static
  reference found*.  That is never the same as "unused" or "absent on the
  server"; the vocabulary is enforced below and the distinction is restated in
  every summary section.
* ``record_id`` is the 0-based archive order.  Every lookup goes through the
  ``IndexRecord.record_id`` mapping, so no report row can be shifted by one.

The report is written to a new path only.  An existing report is never replaced
unless ``--overwrite`` is passed explicitly.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.analyze_myhero_battle_water import TYPE_TABLE as ENGINE_TYPE_TABLE
from tools.audit_myhero_battle_map_inventory import TEXT_TYPES, file_refs
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc

EXPECTED_RESOURCE_SHA256 = "9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e"
EXPECTED_DATA_INDEX_SHA256 = "18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6"
EXPECTED_RECORD_COUNT = 6426

DEFAULT_CLIENT = ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_INVENTORY = ROOT / "artifacts" / "reports" / "myhero_battle_map_inventory_20261130_v2.json"
DEFAULT_MANIFEST = ROOT / "artifacts" / "recovered_resource_names_sina" / "manifest.csv"
DEFAULT_CANDIDATES = ROOT / "artifacts" / "myhero_battle_script_candidates_20261130_v2"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "myhero_all_maps_resource_audit_20261201.json"

# Status vocabulary.  "unused" and "missing_on_server" are deliberately absent.
STATUS_REFERENCED = "statically_referenced"
STATUS_NAMED_ONLY = "named_no_static_reference_found"
STATUS_UNLOCATED = "unnamed_unlocated"
USAGE_STATUSES = (STATUS_REFERENCED, STATUS_NAMED_ONLY, STATUS_UNLOCATED)

# How a record got its name.  The reused inventory only knows names that appear as
# extension-bearing literals, so a scene effect node or a material declaration can
# still prove a name by dual CRC while staying outside that map.  Such records keep
# their own basis instead of being reported as unnamed.
NAME_SOURCE_DUAL_CRC = "dual_crc_filename_match"
NAME_SOURCE_DERIVED = "derived_token_dual_crc_match"
NAME_SOURCE_MATERIAL_LIBRARY = "material_library_record"
NAME_SOURCE_NONE = "no_name_resolved"
NAME_BEARING_BASES = frozenset({
    "exact_dual_crc",
    "internal_effect_declaration_matches_template",
    "effect_suffix_dual_crc_unconfirmed",
})

# Scene property vocabulary observed in the shipped oe_scene documents.
WATER_TYPES = {"water"}
COLLISION_TYPES = {"collision", "scenecollision", "collionforcamp", "collionforserver"}
CREATURE_TYPES = {"npc"}
SPAWN_TYPES = {"bornpoint"}
ROCK_MAGMA_TYPE = "rockmagma"

# Attribute names that carry a resource name inside Ogre-family documents.
RESOURCE_ATTRIBUTES = {
    "file", "filename", "material", "skeleton", "animations", "texture",
    "texture_name", "mesh", "osm", "objfile", "src", "path",
}

FILE_TOKEN = re.compile(
    r"^[A-Za-z0-9_./\\@+-]+\.(?:tbl32|jbo|osm|mesh|skeleton|material|effect|skill|"
    r"dds|tga|png|jpg|jpeg|ogg|wav|xml|layout|lua|cfg|ini|program|cg|hlsl|swf|"
    r"ani|cur|bmp|ttf)$",
    re.IGNORECASE,
)
MATERIAL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_\-]{2,120}$")
MATERIAL_DECL = re.compile(r"(?m)^[ \t]*material[ \t]+([^\s{]+)")
MYGUI_RESOURCE = re.compile(r"<Resource\b([^>]*)>")
MYGUI_ATTR = re.compile(r'(\w+)\s*=\s*"([^"]*)"')

MAX_REFERENCES_PER_RECORD = 12
MAX_DERIVED_NAMES = 6
MAX_UNRESOLVED_SOURCES = 6

# Category labels are derived from table text plus mode references; they are
# inferences, not shipped facts, and carry their basis in the report.
MODE_TYPE_CATEGORY = {
    1: ("battle", "battle_objective"),
    2: ("battle", "battle_deathmatch"),
    3: ("prepare", "prepare_room"),
    4: ("room", "idle_room"),
    5: ("tutorial", "tutorial_stage"),
    6: ("battle", "battle_survival"),
    7: ("battle", "battle_collect"),
    8: ("battle", "battle_team"),
    9: ("battle", "battle_stage"),
}
CATEGORY_LABEL = {
    "menu": "菜单",
    "prepare": "准备",
    "battle": "战斗",
    "tutorial": "教学",
    "test": "测试",
    "room": "房间",
}
# Rows whose mode type alone would mislead, with the evidence that overrides it.
MAP_CATEGORY_OVERRIDES = {
    800: ("tutorial", "first_experience",
          "strName 首次体验 and MapDesc describe a first-experience walkthrough; "
          "ModeType 8 is the team-battle type but no GameMode row lists map 800"),
    904: ("test", "test_scene",
          "strFileName miwusenlinceshi.osm marks a test scene; the record is absent "
          "from the archive and no GameMode row lists map 904"),
    301: ("room", "idle_room",
          "strName 挂机房 with ModeType 4; no GameMode row lists map 301"),
    201: ("prepare", "prepare_room",
          "strName 准备房间 with ModeType 3; no GameMode row lists map 201"),
    202: ("prepare", "prepare_room",
          "strName 准备房间2 with ModeType 3; no GameMode row lists map 202"),
}

SERVER_ITEM_ORDER = (
    "spawn_points",
    "terrain_collision",
    "npc_placement",
    "resource_nodes",
    "profession_nodes",
    "mode_rules",
    "water_magma",
    "ai_behaviour",
    "native_rendering",
)

CITATIONS = (
    ("inventory_v2", ROOT / "artifacts" / "reports" / "myhero_battle_map_inventory_20261130_v2.json"),
    ("battle_combat_integration_20261130", ROOT / "artifacts" / "reports" / "myhero_battle_combat_integration_20261130.json"),
    ("bot_support_20261130", ROOT / "artifacts" / "reports" / "deepseek_bot_support_20261130.json"),
    ("battle_ground_calibration_20261130", ROOT / "artifacts" / "reports" / "myhero_battle_ground_calibration_20261130.json"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_text_document(path: Path) -> str:
    """Decode a shipped text file: UTF-8 when possible, otherwise the GBK family."""
    data = path.read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("gb18030", errors="replace")


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def verify_baseline(client_dir: Path) -> dict:
    """Hash the resource pair and refuse to continue on a different baseline."""
    resource = client_dir / "Resource.data"
    index = client_dir / "Data.index.txt"
    resource_sha = sha256_file(resource)
    index_sha = sha256_file(index)
    if resource_sha != EXPECTED_RESOURCE_SHA256:
        raise SystemExit(f"unexpected Resource.data SHA-256: {resource_sha}")
    if index_sha != EXPECTED_DATA_INDEX_SHA256:
        raise SystemExit(f"unexpected Data.index.txt SHA-256: {index_sha}")
    return {
        "client_dir": rel(client_dir),
        "resource_data": rel(resource),
        "resource_data_sha256": resource_sha,
        "resource_data_size": resource.stat().st_size,
        "data_index": rel(index),
        "data_index_sha256": index_sha,
        "data_index_size": index.stat().st_size,
        "expected_resource_data_sha256": EXPECTED_RESOURCE_SHA256,
        "expected_data_index_sha256": EXPECTED_DATA_INDEX_SHA256,
        "baseline_verified": True,
    }


def load_reused_inventory(path: Path, baseline: dict) -> dict:
    """Reuse the verified record/name/table inventory instead of recomputing it."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if document["resource_sha256"] != baseline["resource_data_sha256"]:
        raise SystemExit("inventory was built from a different Resource.data")
    if document["data_index_sha256"] != baseline["data_index_sha256"]:
        raise SystemExit("inventory was built from a different Data.index.txt")
    if document["record_count"] != EXPECTED_RECORD_COUNT:
        raise SystemExit(f"inventory record count is not {EXPECTED_RECORD_COUNT}")
    if document["disk_crc_verified"] != EXPECTED_RECORD_COUNT:
        raise SystemExit("inventory did not verify every payload CRC")
    return document


def load_name_manifest(path: Path) -> dict:
    rows = []
    with path.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            rows.append(row)
    return {"rows": rows, "sha256": sha256_file(path)}


def load_script_candidates(directory: Path) -> dict:
    manifest_path = directory / "manifest.json"
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_record: dict[int, dict] = {}
    for script in document["scripts"]:
        by_record[int(script["record_id"])] = {
            "template_names": list(script.get("template_names") or []),
            "name_basis": script.get("name_basis"),
            "derived_reason": script.get("derived_reason"),
            "quarantined": bool(script.get("quarantined")),
            "output_relpath": script.get("output_relpath"),
        }
    return {
        "manifest_path": rel(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "counts": document.get("counts"),
        "quarantine": document.get("quarantine"),
        "by_record": by_record,
    }


def parse_resources_cfg(text: str) -> dict:
    """Split resources.cfg into sections and their FileSystem locations."""
    sections: dict[str, list[dict]] = {}
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
            continue
        key, _, value = line.partition("=")
        sections.setdefault(current, []).append({"key": key.strip(), "value": value.strip()})
    filesystems: dict[str, list[str]] = {}
    for name, entries in sections.items():
        filesystems[name] = [e["value"] for e in entries if e["key"].lower() == "filesystem"]
    duplicates = {}
    for name, locations in filesystems.items():
        counts = Counter(locations)
        duplicated = {loc: count for loc, count in counts.items() if count > 1}
        if duplicated:
            duplicates[name] = duplicated
    return {
        "sections": {name: len(entries) for name, entries in sections.items()},
        "filesystem_locations": filesystems,
        "filesystem_count": {name: len(locations) for name, locations in filesystems.items()},
        "duplicate_locations": duplicates,
        "other_keys": {
            name: [e for e in entries if e["key"].lower() != "filesystem"]
            for name, entries in sections.items()
        },
    }


def scan_client_log(client_dir: Path) -> dict | None:
    """Read the shipped startup log for resource-registrar evidence."""
    logs = sorted(client_dir.glob("core_*.log"))
    if not logs:
        return None
    path = logs[-1]
    text = path.read_text(encoding="utf-8", errors="replace")
    locations = []
    scripts: list[str] = []
    error_kinds: Counter[str] = Counter()
    error_examples: list[str] = []
    scene_loaded = 0
    for line in text.splitlines():
        if "Added resource location" in line:
            locations.append(line.split("Added resource location", 1)[1].strip())
        elif "Parsing script " in line:
            scripts.append(line.split("Parsing script ", 1)[1].strip())
        elif "Compiler error" in line:
            kind = line.rsplit("): ", 1)[-1].strip() if "): " in line else line
            error_kinds[kind] += 1
            if len(error_examples) < 3:
                error_examples.append(line.strip())
        elif "Scene loaded" in line:
            scene_loaded += 1
    groups = Counter(
        item.split("' to resource group '", 1)[-1].rstrip("'").strip()
        for item in locations
        if "' to resource group '" in item
    )
    return {
        "path": rel(path),
        "sha256": sha256_file(path),
        "added_resource_locations": len(locations),
        "resource_group_counts": dict(sorted(groups.items())),
        "data_collection_locations": [item for item in locations if "of type 'Data'" in item][:4],
        "parsing_script_count": len(scripts),
        "parsing_scripts": scripts[:25],
        "compiler_errors": sum(error_kinds.values()),
        "compiler_error_kinds": dict(error_kinds.most_common(6)),
        "compiler_error_examples": error_examples,
        "scene_loaded_lines": scene_loaded,
    }


def loose_file_inventory(client_dir: Path) -> dict:
    resource_root = client_dir / "resource"
    directories: dict[str, dict] = {}
    if resource_root.is_dir():
        for directory in sorted({p.parent for p in resource_root.rglob("*") if p.is_file()}):
            files = sorted(p for p in directory.iterdir() if p.is_file())
            by_extension = Counter(p.suffix.lower() for p in files)
            directories[rel(directory)] = {
                "files": len(files),
                "by_extension": dict(sorted(by_extension.items())),
                "examples": [p.name for p in files[:12]],
            }
    return {"resource_root_present": resource_root.is_dir(), "directories": directories}


def decode_xml(raw: bytes) -> tuple[ET.Element | None, str | None]:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("gb18030", errors="replace")
    try:
        return ET.fromstring(text), None
    except ET.ParseError as error:
        return None, str(error)


def strip_cr(text: str) -> str:
    return text.replace("\r", "")


def scene_document(root: ET.Element) -> dict:
    """Structure of one oe_scene document: nodes, markers and coordinate candidates."""
    entities = root.findall("entities/entity")
    meshes = Counter(e.get("filename") for e in entities if e.get("filename"))
    type_counts: Counter[str] = Counter()
    property_attributes: Counter[str] = Counter()
    npc_ids: list[str] = []
    npc_tagged: list[dict] = []
    nonzero_positions = 0
    axis_bounds: dict[str, list[float]] = {"x": [0.0, 0.0], "y": [0.0, 0.0], "z": [0.0, 0.0]}
    seen_axis = {"x": False, "y": False, "z": False}
    underwater = 0
    fake_water = 0
    npcid_attr = 0
    for entity in entities:
        properties = entity.findall("properties/property")
        types = []
        npc_entity = False
        for prop in properties:
            for key in prop.attrib:
                property_attributes[key] += 1
            if "Type" in prop.attrib:
                type_counts[prop.attrib["Type"]] += 1
                types.append(prop.attrib["Type"])
            if "Underwater" in prop.attrib:
                underwater += 1
            if "FakeWater" in prop.attrib:
                fake_water += 1
            if "NPCID" in prop.attrib:
                npcid_attr += 1
                npc_ids.append(prop.attrib["NPCID"])
            if CREATURE_TYPES.intersection({t.lower() for t in types}):
                npc_entity = True
                if "ID" in prop.attrib:
                    npc_ids.append(prop.attrib["ID"])
        position = entity.find("position")
        if position is not None:
            values = {axis: float(position.get(axis, 0.0)) for axis in ("x", "y", "z")}
            if any(value != 0.0 for value in values.values()):
                nonzero_positions += 1
            for axis, value in values.items():
                if not seen_axis[axis]:
                    axis_bounds[axis] = [value, value]
                    seen_axis[axis] = True
                else:
                    axis_bounds[axis][0] = min(axis_bounds[axis][0], value)
                    axis_bounds[axis][1] = max(axis_bounds[axis][1], value)
        if npc_entity:
            npc_tagged.append(
                {
                    "name": entity.get("name"),
                    "filename": entity.get("filename"),
                    "ids": sorted({prop.attrib["ID"] for prop in properties if "ID" in prop.attrib}),
                    "position": dict(position.attrib) if position is not None else None,
                }
            )
    shapes = [
        {
            "name": shape.get("name"),
            "run_time": shape.get("RunTime"),
            "points": len(shape.findall("points/point")),
        }
        for shape in root.findall("shapes/shape")
    ]
    effects = [
        {
            "name": effect.get("name"),
            "position": dict(effect.find("position").attrib) if effect.find("position") is not None else None,
        }
        for effect in root.findall("Effects/Effect")
    ]
    lower_types = {name.lower(): value for name, value in type_counts.items()}
    npc_like_names = sorted(
        {e.get("name") for e in entities if e.get("name") and "npc" in e.get("name").lower()}
    )
    return {
        "entities": len(entities),
        "distinct_entity_names": len({e.get("name") for e in entities if e.get("name")}),
        "meshes": dict(sorted(meshes.items())),
        "type_counts": dict(sorted(type_counts.items())),
        "property_attributes": dict(sorted(property_attributes.items())),
        "water_nodes": lower_types.get("water", 0),
        "underwater_attribute_nodes": underwater,
        "fake_water_attribute_nodes": fake_water,
        "rock_magma_nodes": lower_types.get(ROCK_MAGMA_TYPE, 0),
        "collision_nodes": sum(lower_types.get(name, 0) for name in COLLISION_TYPES),
        "collision_type_attribute_nodes": property_attributes.get("CollisionType", 0),
        "scene_collision_nodes": lower_types.get("scenecollision", 0),
        "removed_nodes": lower_types.get("removed", 0),
        "npc_property_nodes": lower_types.get("npc", 0),
        "npcid_attribute_nodes": npcid_attr,
        "npc_like_entity_names": npc_like_names[:10],
        "npc_ids": sorted({value for value in npc_ids if value}),
        "npc_tagged_nodes": npc_tagged,
        "born_point_nodes": lower_types.get("bornpoint", 0),
        "point_nodes": lower_types.get("point", 0),
        "trigger_nodes": lower_types.get("trigger", 0),
        "shapes": shapes,
        "effects": effects,
        "coordinates": {
            "nonzero_position_entities": nonzero_positions,
            "entity_position_attributes": ["x", "y", "z"],
            "rotation_attribute_names": sorted(
                key for key in property_attributes if key.lower().startswith("rot")
            ),
            "axis_bounds": {
                axis: [round(low, 4), round(high, 4)]
                for axis, (low, high) in axis_bounds.items()
            },
            "basis": "entity <position> elements only; shape control points and jbo locator "
                     "coordinates are separate and were not converted into placements",
        },
    }


def split_reference_tokens(value: str) -> list[str]:
    tokens = []
    for part in re.split(r"[;,\s|]+", value):
        part = part.strip().strip("\"'")
        if len(part) >= 4:
            tokens.append(part)
    return tokens


def material_declarations(text: str) -> list[str]:
    return sorted({match.group(1) for match in MATERIAL_DECL.finditer(strip_cr(text))})


def mygui_resources(text: str) -> list[dict]:
    out = []
    for match in MYGUI_RESOURCE.finditer(strip_cr(text)):
        attributes = dict(MYGUI_ATTR.findall(match.group(1)))
        name = attributes.get("name")
        if not name:
            continue
        out.append(
            {
                "type": attributes.get("type"),
                "name": name,
                "texture": attributes.get("texture"),
            }
        )
    return out


def build_reference_index(archive: PairedArchive, inventory: dict, scripts: dict,
                          scene_ids: list[int], text_ids: list[int],
                          material_record: int | None) -> dict:
    """Collect every static reference that resolves through a dual-CRC name match."""
    references: dict[int, list[dict]] = defaultdict(list)
    unresolved: dict[str, dict] = {}
    seen: set[tuple] = set()
    ui_declarations: dict[str, list[dict]] = defaultdict(list)
    scene_bytes: dict[int, bytes] = {}

    def resolve(token: str) -> int | None:
        hit = archive.by_key.get(dual_crc(token))
        return None if hit is None else hit[0].record_id

    def register(target: int, src: str, record: int, detail: str, value: str,
                 basis: str, candidate: bool) -> None:
        marker = (target, src, record, detail)
        if marker in seen:
            return
        seen.add(marker)
        references[target].append({"src": src, "record": record, "detail": detail,
                                   "value": value, "basis": basis, "candidate": candidate})

    def miss(token: str, src: str, record: int, detail: str) -> None:
        item = unresolved.setdefault(token, {"token": token, "source_count": 0, "sources": []})
        item["source_count"] += 1
        if len(item["sources"]) < MAX_UNRESOLVED_SOURCES:
            item["sources"].append({"src": src, "record": record, "detail": detail})

    material_names: dict[str, int] = {}
    if material_record is not None:
        text = archive.read_record(archive.records[material_record],
                                   archive.entries[material_record]).decode("utf-8", "replace")
        for name in material_declarations(text):
            material_names[name] = material_record

    # 1. Table cells: every token that resolves exactly is a table-level reference.
    for table in inventory["tables"]:
        table_record = int(table["record_id"])
        code = table.get("code") or f"record{table_record}"
        for row in table["rows"]:
            row_key = row.get("ID", row.get("id", row.get("baseID")))
            for field, value in row.items():
                if not isinstance(value, str) or field in ("ID", "id", "baseID"):
                    continue
                for token in split_reference_tokens(value):
                    detail = f"{code}.{field} row {row_key}"
                    target = resolve(token)
                    if target is not None:
                        register(target, "table_field", table_record, detail, token,
                                 "exact_dual_crc", False)
                        continue
                    if token in material_names:
                        register(material_names[token], "table_material", table_record, detail,
                                 token, "material_declaration_in_library", False)
                        continue
                    if FILE_TOKEN.match(token):
                        miss(token, "table_field", table_record, detail)

    # 2. Scene documents: entity meshes and effect template nodes.
    for record_id in scene_ids:
        raw = archive.read_record(archive.records[record_id], archive.entries[record_id])
        scene_bytes[record_id] = raw
        root, _ = decode_xml(raw)
        if root is None:
            continue
        for entity in root.findall("entities/entity"):
            name = entity.get("filename")
            if not name:
                continue
            detail = f"scene {record_id} entity {entity.get('name')}"
            target = resolve(name)
            if target is not None:
                register(target, "scene_entity", record_id, detail, name,
                         "exact_dual_crc", False)
            else:
                miss(name, "scene_entity", record_id, detail)
        for effect in root.findall("Effects/Effect"):
            name = effect.get("name")
            if not name:
                continue
            detail = f"scene {record_id} Effects node {name}"
            token = f"{name}.effect"
            target = resolve(token)
            confirmed = (target is not None and target in scripts
                         and name in scripts[target]["template_names"])
            if target is not None:
                register(target, "scene_effect_node", record_id, detail, token,
                         "internal_effect_declaration_matches_template" if confirmed
                         else "effect_suffix_dual_crc_unconfirmed", not confirmed)
            else:
                miss(token, "scene_effect_node", record_id, detail)

    # 3. Free filename literals, document attributes and MyGUI skin declarations.
    table_ids = {int(table['record_id']) for table in inventory['tables']}
    structured = set(scene_ids) | table_ids
    for record_id in text_ids:
        if record_id in structured:
            continue
        raw = scene_bytes.get(record_id)
        if raw is None:
            raw = archive.read_record(archive.records[record_id], archive.entries[record_id])
        for token in file_refs(raw):
            detail = f"decoded text literal in record {record_id}"
            target = resolve(token)
            if target is not None:
                register(target, "text_literal", record_id, detail, token, "exact_dual_crc", True)
            else:
                miss(token, "text_literal", record_id, detail)
        if not raw.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
            continue
        text = strip_cr(raw.decode("utf-8", "replace"))
        for resource in mygui_resources(text):
            ui_declarations[resource["name"]].append(
                {"record": record_id, "type": resource["type"], "texture": resource["texture"]}
            )
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            continue
        for element in root.iter():
            for key, value in element.attrib.items():
                if key not in RESOURCE_ATTRIBUTES or not value:
                    continue
                detail = f"<{element.tag} {key}> in record {record_id}"
                target = resolve(value)
                if target is not None:
                    register(target, "document_attribute", record_id, detail, value,
                             "exact_dual_crc", True)
                elif value in material_names:
                    register(material_names[value], "document_material", record_id, detail,
                             value, "material_declaration_in_library", False)
                elif FILE_TOKEN.match(value):
                    miss(value, "document_attribute", record_id, detail)

    for name, declarations in ui_declarations.items():
        for declaration in declarations:
            if not declaration["texture"]:
                continue
            target = resolve(declaration["texture"])
            if target is not None:
                register(target, "ui_skin_texture", declaration["record"],
                         f"MyGUI skin {name}", declaration["texture"], "exact_dual_crc", False)
            else:
                miss(declaration["texture"], "ui_skin_texture", declaration["record"],
                     f"MyGUI skin {name}")

    return {
        "references": references,
        "unresolved": unresolved,
        "material_names": len(material_names),
        "ui_declarations": {name: value for name, value in ui_declarations.items()},
    }


def mode_reference_table(game_mode_rows: list[dict]) -> dict[int, list[dict]]:
    """Map id -> GameMode rows that list it, keeping the table fields verbatim."""
    by_map: dict[int, list[dict]] = defaultdict(list)
    for row in game_mode_rows:
        listed = [value.strip() for value in str(row.get("MapIDList") or "").split(";") if value.strip()]
        primary = row.get("MapID")
        targets = {int(value) for value in listed if value.isdigit()}
        if isinstance(primary, int):
            targets.add(primary)
        for map_id in sorted(targets):
            by_map[map_id].append(
                {
                    "mode_id": row.get("ID"),
                    "mode_name": row.get("strName"),
                    "via": "MapID" if map_id == primary else "MapIDList",
                    "need_open": row.get("NeedOpen"),
                    "neen_show": row.get("NeenShow"),
                    "time_mode": row.get("TimeMode"),
                    "create_room_index": row.get("CreateRoomIndex"),
                    "victory_conditions": row.get("VictoryConditions"),
                }
            )
    return by_map


def classify_map(row: dict, references: list[dict]) -> dict:
    map_id = row["ID"]
    mode_type = row.get("ModeType")
    basis = [f"ModeType {mode_type}"]
    if references:
        basis.append("GameMode " + ", ".join(
            f"{ref['mode_id']} {ref['mode_name']} via {ref['via']}" for ref in references
        ))
    else:
        basis.append("no GameMode row lists this map id")
    if map_id in MAP_CATEGORY_OVERRIDES:
        category, family, note = MAP_CATEGORY_OVERRIDES[map_id]
        basis.append(note)
    else:
        category, family = MODE_TYPE_CATEGORY.get(mode_type, ("battle", "unmapped_mode_type"))
    basis.append(f"strName {row.get('strName')}")
    return {
        "category": category,
        "label": CATEGORY_LABEL.get(category, category),
        "family": family,
        "derived": True,
        "basis": basis,
    }


def asset_entry(name: str | None, archive: PairedArchive) -> dict:
    if not name:
        return {"name": None, "present": False, "record_id": None}
    hit = archive.read_by_name(name)
    if hit is None:
        return {"name": name, "present": False, "record_id": None}
    record = hit[0]
    return {
        "name": name,
        "present": True,
        "record_id": record.record_id,
        "logical_bytes": record.c3_uncompressed_size,
    }


def ui_skin_entry(skin_id: str | None, index: dict, archive: PairedArchive) -> dict:
    if not skin_id:
        return {"id": None, "kind": None, "declared_by": [], "textures": [], "present": False}
    declarations = index["ui_declarations"].get(skin_id, [])
    textures: list[dict] = []
    for declaration in declarations:
        if not declaration["texture"]:
            continue
        entry = asset_entry(declaration["texture"], archive)
        if entry["name"] not in {texture["name"] for texture in textures}:
            textures.append(entry)
    return {
        "id": skin_id,
        "kind": "mygui_resource_skin" if declarations else "unresolved_ui_identifier",
        "declared_by": sorted({declaration["record"] for declaration in declarations}),
        "textures": textures,
        "present": bool(declarations),
    }


def map_acceptance(map_id: int, stats: dict | None, references: list[dict]) -> dict:
    """Per-map list of server-side items that still need acceptance."""
    def entry(item: str, status: str, observed: dict, blocker: str) -> dict:
        return {"item": item, "status": status, "observed": observed, "blocker": blocker}

    accepted = map_id == 501
    items = []
    for item in SERVER_ITEM_ORDER:
        if item == "spawn_points":
            items.append(entry(item, "not_accepted",
                               {"born_point_nodes": (stats or {}).get("born_point_nodes"),
                                "npc_nodes": (stats or {}).get("npc_property_nodes")},
                               "No spawn is derived from the scene; the only accepted entry is map 501"))
        elif item == "terrain_collision":
            nodes = (stats or {}).get("collision_nodes", 0)
            items.append(entry(item, "static_evidence_only" if nodes else "not_accepted",
                               {"collision_nodes": nodes,
                                "scene_collision_nodes": (stats or {}).get("scene_collision_nodes")},
                               "Collision markers are scene data only; no server terrain was derived "
                               "for this map and the ground calibration covers map 501 alone"))
        elif item == "npc_placement":
            items.append(entry(item, "not_accepted",
                               {"npc_nodes": (stats or {}).get("npc_property_nodes"),
                                "npc_ids": (stats or {}).get("npc_ids")},
                               "The scene carries no creature placement and original building "
                               "coordinates were not recovered"))
        elif item == "resource_nodes":
            items.append(entry(item, "not_accepted",
                               {"scene_nodes": 0, "table_basis": "SceneObj / NpcBase / SceneBuildBase"},
                               "No resource-node coordinate exists in the scene; the tables define "
                               "catalogue rows only"))
        elif item == "profession_nodes":
            items.append(entry(item, "not_accepted",
                               {"scene_nodes": 0, "table_basis": "ProfessionLevel rows 17"},
                               "Profession data is table level; no per-map profession point exists"))
        elif item == "mode_rules":
            items.append(entry(item,
                               "static_evidence_only" if references else "not_accepted",
                               {"mode_rows": len(references),
                                "time_mode": [ref["time_mode"] for ref in references],
                                "victory_conditions": [ref["victory_conditions"] for ref in references]},
                               "The client table states the rules; no server implements them for "
                               "this map"))
        elif item == "water_magma":
            water = (stats or {}).get("water_nodes")
            items.append(entry(item, "static_evidence_only" if water else "not_accepted",
                               {"water_nodes": water,
                                "underwater_attribute_nodes": (stats or {}).get("underwater_attribute_nodes"),
                                "fake_water_attribute_nodes": (stats or {}).get("fake_water_attribute_nodes"),
                                "rock_magma_nodes": (stats or {}).get("rock_magma_nodes")},
                               "Water markup exists in the scene but no slowdown is accepted at runtime"))
        elif item == "ai_behaviour":
            items.append(entry(item, "not_accepted", {"client_ai": False, "ai_table": False},
                               "The client ships no autonomous AI and no AI table; current bots are "
                               "local steering, not recovered official AI"))
        elif item == "native_rendering":
            items.append(entry(item,
                               "user_accepted" if accepted else "not_accepted",
                               {"accepted": accepted,
                                "evidence": ("myhero_battle_combat_integration_20261130.json "
                                             "native_verified") if accepted else None},
                               "Only map 501 has a user-accepted native load; every other map is "
                               "unrendered"))
    return {
        "items": items,
        "accepted_items": [
            {"item": "map_entry", "status": "user_accepted",
             "evidence": "myhero_battle_combat_integration_20261130.json native_verified: "
                         "map501_battle_entry, nearby_bot_visible_and_moves"}
        ] if accepted else [],
        "playable_claim": False,
        "note": "Listed items are open work, not acceptance results. No map other than 501 may be "
                "described as playable and no original building coordinate is claimed.",
    }


def build_report(client_dir: Path = DEFAULT_CLIENT,
                 inventory_path: Path = DEFAULT_INVENTORY,
                 manifest_path: Path = DEFAULT_MANIFEST,
                 candidates_dir: Path = DEFAULT_CANDIDATES) -> dict:
    baseline = verify_baseline(client_dir)
    inventory = load_reused_inventory(inventory_path, baseline)
    manifest = load_name_manifest(manifest_path)
    candidates = load_script_candidates(candidates_dir)

    archive = PairedArchive(client_dir / "Resource.data", client_dir / "Data.index.txt")
    try:
        if len(archive.records) != EXPECTED_RECORD_COUNT:
            raise SystemExit("archive record count changed")
        for position, record in enumerate(archive.records):
            if record.record_id != position:
                raise SystemExit(f"record id {record.record_id} is not archive position {position}")
        verified_names = {int(key): value for key, value in inventory["verified_resource_names"].items()}
        hints = {int(item["record_id"]): item["content_type_hint"] for item in inventory["records"]}
        sizes = {int(item["record_id"]): item["c3"] for item in inventory["records"]}
        keys = {int(item["record_id"]): item["key"] for item in inventory["records"]}

        scene_ids = sorted(int(item["record_id"]) for item in inventory["xml_records"]
                           if item.get("root") == "oe_scene")
        text_ids = sorted(record_id for record_id, hint in hints.items() if hint in TEXT_TYPES)
        material_records = [record_id for record_id, hint in hints.items() if hint == "ogre_material"]
        material_record = material_records[0] if material_records else None

        index = build_reference_index(archive, inventory, candidates["by_record"],
                                      scene_ids, text_ids, material_record)
        references = index["references"]

        table_by_code = {table["code"]: table for table in inventory["tables"]}
        game_map = table_by_code["GameMap"]
        game_mode = table_by_code["GameMode"]
        mode_refs = mode_reference_table(game_mode["rows"])

        scene_documents = {}
        for record_id in scene_ids:
            scene_documents[record_id] = decode_xml(
                archive.read_record(archive.records[record_id], archive.entries[record_id])
            )

        maps = []
        osm_groups: dict[str, list[int]] = defaultdict(list)
        for row in game_map["rows"]:
            map_id = row["ID"]
            osm_name = row.get("strFileName")
            references_for_map = mode_refs.get(map_id, [])
            osm_entry = asset_entry(osm_name, archive)
            scene_stats = None
            strict_error = None
            scene_record = osm_entry.get("record_id")
            if scene_record is not None and scene_record in scene_documents:
                root, strict_error = scene_documents[scene_record]
                if root is not None:
                    scene_stats = scene_document(root)
            missing_dependencies = []
            if scene_stats is not None:
                for mesh in scene_stats["meshes"]:
                    if archive.read_by_name(mesh) is None:
                        missing_dependencies.append({"name": mesh, "kind": "entity_mesh"})
                for effect in scene_stats["effects"]:
                    token = f"{effect['name']}.effect"
                    if archive.read_by_name(token) is None:
                        missing_dependencies.append({"name": token, "kind": "scene_effect_template"})
            elif osm_name:
                missing_dependencies.append({"name": osm_name, "kind": "scene_document"})
            music = asset_entry(row.get("BackgroundMusic"), archive)
            if row.get("BackgroundMusic") and not music["present"]:
                missing_dependencies.append({"name": row["BackgroundMusic"], "kind": "background_music"})
            classification = classify_map(row, references_for_map)
            visible = any(ref["need_open"] != 999 and ref["neen_show"] == 0
                          for ref in references_for_map)
            maps.append(
                {
                    "map_id": map_id,
                    "name": row.get("strName"),
                    "mode_type": row.get("ModeType"),
                    "classification": classification,
                    "osm": {
                        **osm_entry,
                        "strict_xml_ok": strict_error is None and scene_stats is not None,
                        "strict_xml_error": strict_error,
                    },
                    "background_music": music,
                    "mini_map_skin": ui_skin_entry(row.get("SmallMapRes"), index, archive),
                    "map_image_button": ui_skin_entry(row.get("MapImgBtn"), index, archive),
                    "mode_references": references_for_map,
                    "visible_in_room_list": visible,
                    "visibility_basis": (
                        "a GameMode row lists the map with NeedOpen != 999 and NeenShow == 0"
                        if visible else
                        "no GameMode row lists the map, or the only row sets NeedOpen 999"
                    ),
                    "scene_reuse": {"osm": osm_name, "map_ids": [], "count": 0},
                    "scene_stats": scene_stats,
                    "direct_dependencies_missing": missing_dependencies,
                    "declared": {
                        "time_limit_list": row.get("timeLimitList"),
                        "user_num_max_limit_list": row.get("userNumMaxLimitList"),
                        "map_size": row.get("MapSize"),
                        "map_size_note": "raw declaration; axis order not verified",
                        "deathline": row.get("Deathline"),
                        "bout_times_list": row.get("BoutTimesList"),
                        "time_of_one_bout_in_sec": row.get("TimeOfOneBoutInSec"),
                        "map_desc": (row.get("MapDesc") or "").strip()[:120],
                        "map_button_icon": row.get("MapBtnIcon"),
                        "mini_map_skin_id": row.get("SmallMapRes"),
                        "background_music_name": row.get("BackgroundMusic"),
                    },
                    "server_acceptance": map_acceptance(map_id, scene_stats, references_for_map),
                }
            )
            if osm_name:
                osm_groups[osm_name].append(map_id)

        by_map_id = {entry["map_id"]: entry for entry in maps}
        for osm_name, map_ids in osm_groups.items():
            for map_id in map_ids:
                by_map_id[map_id]["scene_reuse"] = {
                    "osm": osm_name,
                    "map_ids": sorted(map_ids),
                    "count": len(map_ids),
                }
        reuse_groups = [
            {
                "osm": osm_name,
                "map_ids": sorted(map_ids),
                "map_count": len(map_ids),
                "present": asset_entry(osm_name, archive)["present"],
                "record_id": asset_entry(osm_name, archive)["record_id"],
                "mode_types": sorted({by_map_id[map_id]["mode_type"] for map_id in map_ids}),
            }
            for osm_name, map_ids in sorted(osm_groups.items(), key=lambda kv: min(kv[1]))
        ]

        map_osm_records = {
            asset_entry(row.get("strFileName"), archive)["record_id"] for row in game_map["rows"]
        }
        map_osm_records.discard(None)
        templates = []
        for record_id in scene_ids:
            if record_id in map_osm_records:
                continue
            root, error = scene_documents[record_id]
            stats = scene_document(root) if root is not None else None
            templates.append(
                {
                    "record_id": record_id,
                    "names": verified_names.get(record_id, []),
                    "strict_xml_ok": error is None,
                    "strict_xml_error": error,
                    "entities": stats["entities"] if stats else None,
                    "effects": len(stats["effects"]) if stats else None,
                    "shapes": len(stats["shapes"]) if stats else None,
                    "water_nodes": stats["water_nodes"] if stats else None,
                    "collision_nodes": stats["collision_nodes"] if stats else None,
                    "npc_property_nodes": stats["npc_property_nodes"] if stats else None,
                    "born_point_nodes": stats["born_point_nodes"] if stats else None,
                    "npc_ids": stats["npc_ids"] if stats else None,
                    "npc_tagged_nodes": len(stats["npc_tagged_nodes"]) if stats else None,
                    "npc_tagged_max_abs_coordinate": (
                        round(max(abs(float(node["position"].get(axis, 0.0)))
                                  for node in stats["npc_tagged_nodes"]
                                  for axis in ("x", "y", "z")), 6)
                        if stats and stats["npc_tagged_nodes"] else None
                    ),
                    "npc_tagged_positions_at_origin": (
                        all(
                            node["position"] is None
                            or not any(float(node["position"].get(axis, 0.0)) for axis in ("x", "y", "z"))
                            for node in stats["npc_tagged_nodes"]
                        )
                        if stats and stats["npc_tagged_nodes"] else None
                    ),
                    "referenced_by": [
                        {"src": ref["src"], "record": ref["record"], "detail": ref["detail"]}
                        for ref in references.get(record_id, [])[:6]
                    ],
                    "reference_count": len(references.get(record_id, [])),
                }
            )

        status_counts: Counter[str] = Counter()
        name_source_counts: Counter[str] = Counter()
        confirmed_edges = 0
        candidate_edges = 0
        ledger = []
        for record_id in range(len(archive.records)):
            names = verified_names.get(record_id, [])
            entries = sorted(references.get(record_id, []),
                             key=lambda item: (item["src"], str(item["record"]), item["detail"]))
            confirmed = sum(1 for item in entries if not item["candidate"])
            pending = len(entries) - confirmed
            confirmed_edges += confirmed
            candidate_edges += pending
            if entries:
                status = STATUS_REFERENCED
            elif names:
                status = STATUS_NAMED_ONLY
            else:
                status = STATUS_UNLOCATED
            status_counts[status] += 1
            if names:
                name_basis = NAME_SOURCE_DUAL_CRC
            elif any(entry["basis"] in NAME_BEARING_BASES for entry in entries):
                name_basis = NAME_SOURCE_DERIVED
            elif entries:
                name_basis = NAME_SOURCE_MATERIAL_LIBRARY
            else:
                name_basis = NAME_SOURCE_NONE
            name_source_counts[name_basis] += 1
            item = {
                "record_id": record_id,
                "key": keys.get(record_id),
                "size_logical": sizes.get(record_id),
                "type_hint": hints.get(record_id),
                "names": names,
                "name_basis": name_basis,
                "status": status,
                "reference_count": len(entries),
                "confirmed_reference_count": confirmed,
                "candidate_reference_count": pending,
                "references": entries[:MAX_REFERENCES_PER_RECORD],
            }
            if len(entries) > MAX_REFERENCES_PER_RECORD:
                item["references_truncated"] = True
            if name_basis in (NAME_SOURCE_DERIVED, NAME_SOURCE_MATERIAL_LIBRARY):
                derived = sorted({entry["value"] for entry in entries})
                item["derived_names"] = derived[:MAX_DERIVED_NAMES]
                if len(derived) > MAX_DERIVED_NAMES:
                    item["derived_names_truncated"] = True
            script = candidates["by_record"].get(record_id)
            if script:
                item["internal_declaration"] = {
                    "template_names": script["template_names"],
                    "name_basis": script["name_basis"],
                    "quarantined": script["quarantined"],
                    "output_relpath": script["output_relpath"],
                }
            ledger.append(item)

        unresolved_entries = [
            {
                "token": token,
                "kind": "file" if FILE_TOKEN.match(token) else "material_or_identifier",
                "source_count": value["source_count"],
                "sources": value["sources"],
            }
            for token, value in sorted(index["unresolved"].items(),
                                       key=lambda kv: (-kv[1]["source_count"], kv[0]))
        ]
        # A document that fails to parse is an unresolved dependency too: it is kept
        # verbatim instead of being dropped from the ledger vocabulary.
        document_errors = [
            {"record_id": record_id, "scope": "oe_scene", "error": error}
            for record_id, (root, error) in sorted(scene_documents.items())
            if root is None and error
        ]

        cfg_path = client_dir / "resources.cfg"
        cfg = parse_resources_cfg(cfg_path.read_text(encoding="utf-8", errors="replace"))
        log = scan_client_log(client_dir)
        loose = loose_file_inventory(client_dir)
        general = cfg["filesystem_locations"].get("General", [])
        effects_named = sum(1 for rid in candidates["by_record"]
                            if hints.get(rid) == "effect_script"
                            and candidates["by_record"][rid]["name_basis"] == "internal_name_dual_crc")
        skills_named = sum(1 for rid in candidates["by_record"]
                           if hints.get(rid) == "skill_script"
                           and candidates["by_record"][rid]["name_basis"] == "internal_name_dual_crc")
        effect_records = [rid for rid, hint in hints.items() if hint == "effect_script"]
        skill_records = [rid for rid, hint in hints.items() if hint == "skill_script"]
        # Both extensions are staged into resource/Effect/effect by the candidate
        # manifest, so a deployed file has to be counted in either directory.
        effect_directories = [client_dir / "resource" / "Effect" / "effect",
                              client_dir / "resource" / "Effect" / "skill"]
        staged_effects = sum(len(list(directory.glob("*.effect")))
                             for directory in effect_directories if directory.is_dir())
        staged_skills = sum(len(list(directory.glob("*.skill")))
                            for directory in effect_directories if directory.is_dir())
        candidate_effect_files = len(list((candidates_dir / "resource" / "Effect" / "effect").glob("*.effect")))
        candidate_skill_files = len(list((candidates_dir / "resource" / "Effect" / "effect").glob("*.skill")))
        material_loose = client_dir / "resource" / "myhero_recovered_scene.material"
        registrar = {
            "resources_cfg": {
                "path": rel(cfg_path),
                "sha256": sha256_file(cfg_path),
                "sections": cfg["sections"],
                "filesystem_count": cfg["filesystem_count"],
                "duplicate_locations": cfg["duplicate_locations"],
                "general_locations": general,
                "building_location_count": len(cfg["filesystem_locations"].get("Building", [])),
                "map_directories": sorted(location for location in general if "/Map/" in location),
                "effect_directories": sorted(location for location in general if "/Effect/" in location),
            },
            "archive_location": (log or {}).get("data_collection_locations", []),
            "loose_files": loose,
            "material_library": {
                "archive_record_id": material_record,
                "declarations_in_archive_record": index["material_names"],
                "loose_path": rel(material_loose) if material_loose.is_file() else None,
                "loose_sha256": sha256_file(material_loose) if material_loose.is_file() else None,
                "loose_declarations": (
                    len(material_declarations(material_loose.read_text(encoding="utf-8", errors="replace")))
                    if material_loose.is_file() else None
                ),
                "registered_by": "./resource FileSystem location in resources.cfg group General",
            },
            "scripts": {
                "effect_script_records": len(effect_records),
                "skill_script_records": len(skill_records),
                "effect_named_by_internal_declaration": effects_named,
                "skill_named_by_internal_declaration": skills_named,
                "staged_effect_files_in_client": staged_effects,
                "staged_skill_files_in_client": staged_skills,
                "candidate_effect_files": candidate_effect_files,
                "candidate_skill_files": candidate_skill_files,
                "candidates_installed_in_client": (staged_effects == candidate_effect_files
                                                   and staged_skills == candidate_skill_files),
                "quarantined_records": candidates["quarantine"],
                "effect_directory_registered": "./resource/Effect/effect" in general,
                "skill_directory_registered": "./resource/Effect/skill" in general,
            },
            "startup_log": log,
        }
        registration_layers = {
            "L1_present_in_archive": len(archive.records),
            "L2_name_resolved_by_dual_crc": len(verified_names),
            "L3_static_reference_found": status_counts[STATUS_REFERENCED],
            "L4_loose_file_in_registered_directory": {
                "effect": staged_effects,
                "material": 1 if material_loose.is_file() else 0,
                "skill": staged_skills,
            },
            "L5_startup_discovery_observed": {
                "resource_locations_added": (log or {}).get("added_resource_locations"),
                "scripts_parsed": (log or {}).get("parsing_script_count"),
                "material_script_discovered": bool(log) and any(
                    "myhero_recovered_scene.material" in line
                    for line in (log or {}).get("parsing_scripts", [])
                ),
                "material_compile_errors": (log or {}).get("compiler_errors"),
                "note": "A script can be discovered and still fail to register every material; a "
                        "file on disk is not a startup registration.",
            },
            "L6_runtime_accepted": {
                "material_library_visible": "user accepted in main square and PrepareRoom "
                                            "(myhero_scene_material_library_stage_20261128.json)",
                "map_entry": [501],
                "bot_movement": [501],
            },
            "note": "L1-L5 are static or shipped-log facts. Only L6 has user acceptance, and only "
                    "for map 501 plus the loose material library.",
        }

        osm_names = sorted(osm_groups)
        osm_present = [name for name in osm_names if asset_entry(name, archive)["present"]]
        scene_type_values: Counter[str] = Counter()
        rock_magma_total = 0
        for record_id in scene_ids:
            root, _ = scene_documents[record_id]
            if root is None:
                continue
            for prop in root.iter("property"):
                type_value = prop.get("Type")
                if type_value is None:
                    continue
                scene_type_values[type_value] += 1
                if type_value.lower() == ROCK_MAGMA_TYPE:
                    rock_magma_total += 1
        engine_types = {name for name in ENGINE_TYPE_TABLE if name}
        game_map_ids = {row["ID"] for row in game_map["rows"]}
        mode_map_ids = set(mode_refs)
        skin_texture_files = [
            texture
            for entry in maps
            for skin in (entry["mini_map_skin"], entry["map_image_button"])
            for texture in skin["textures"]
        ]
        skin_texture_extensions = Counter(
            texture["name"].rsplit(".", 1)[-1].lower()
            for texture in skin_texture_files if texture["name"]
        )
        npc_base_ids = {str(row.get("ID")) for row in table_by_code.get("NpcBase", {"rows": []})["rows"]}
        coverage = {
            "archive_records_total": len(archive.records),
            "disk_crc_verified": inventory["disk_crc_verified"],
            "records_with_dual_crc_name": len(verified_names),
            "records_with_derived_name_only": (name_source_counts[NAME_SOURCE_DERIVED]
                                               + name_source_counts[NAME_SOURCE_MATERIAL_LIBRARY]),
            "records_without_any_name": name_source_counts[NAME_SOURCE_NONE],
            "records_unnamed_unlocated": status_counts[STATUS_UNLOCATED],
            "records_statically_referenced": status_counts[STATUS_REFERENCED],
            "records_named_without_static_reference": status_counts[STATUS_NAMED_ONLY],
            "reference_edges_confirmed": confirmed_edges,
            "reference_edges_candidate": candidate_edges,
            "unresolved_dependency_tokens": len(unresolved_entries),
            "unresolved_document_errors": len(document_errors),
            "game_map_rows": len(game_map["rows"]),
            "game_map_distinct_osm": len(osm_names),
            "game_map_osm_present": len(osm_present),
            "game_map_osm_missing": [name for name in osm_names if name not in osm_present],
            "game_mode_rows": len(game_mode["rows"]),
            "map_ids_referenced_by_a_mode": len(mode_map_ids & game_map_ids),
            "mode_referenced_ids_not_in_game_map": sorted(mode_map_ids - game_map_ids),
            "map_ids_visible_in_room_list": sum(1 for entry in maps if entry["visible_in_room_list"]),
            "oe_scene_records": len(scene_ids),
            "oe_scene_used_by_game_map": len(map_osm_records & set(scene_ids)),
            "oe_scene_templates_not_in_game_map": len(templates),
            "oe_scene_templates_with_npc_node": sum(
                1 for entry in templates if entry["npc_tagged_nodes"]
            ),
            "scene_property_types_observed": dict(sorted(scene_type_values.items())),
            "engine_type_table": list(ENGINE_TYPE_TABLE),
            "engine_type_table_basis": "the scene Type pointer table the water analysis reads "
                                       "from the engine image; a Type outside it is unclassified "
                                       "here, not invalid markup",
            "scene_types_outside_engine_table": sorted(
                name for name in scene_type_values if name.lower() not in engine_types
            ),
            "rock_magma_nodes_in_all_scenes": rock_magma_total,
            "maps_with_user_accepted_entry": [501],
            "ui_skin_ids_referenced": len(
                {row.get("SmallMapRes") for row in game_map["rows"] if row.get("SmallMapRes")}
                | {row.get("MapImgBtn") for row in game_map["rows"] if row.get("MapImgBtn")}
            ),
            "ui_skin_ids_declared_in_layouts": len(index["ui_declarations"]),
            "ui_skin_texture_files": {
                "declared": len(skin_texture_files),
                "present": sum(1 for texture in skin_texture_files if texture["present"]),
                "missing": [texture["name"] for texture in skin_texture_files
                            if not texture["present"]],
                "by_extension": dict(sorted(skin_texture_extensions.items())),
                "basis": "a skin id is an internal MyGUI <Resource> declaration in a layout "
                         "document; only the texture names it declares are files in the archive",
            },
        }

        citations = {}
        for label, path in CITATIONS:
            citations[label] = {
                "path": rel(path),
                "present": path.is_file(),
                "sha256": sha256_file(path) if path.is_file() else None,
            }

        template_npc_ids = sorted({npc_id for entry in templates
                                   for npc_id in (entry["npc_ids"] or [])})
        npc_osm_resolved = []
        npc_osm_missing = []
        for row in table_by_code.get("NpcBase", {"rows": []})["rows"]:
            osm_name = row.get("OSMfile")
            if not osm_name:
                continue
            entry = asset_entry(osm_name, archive)
            if not entry["present"]:
                npc_osm_missing.append(osm_name)
                continue
            npc_osm_resolved.append(
                {
                    "npc_id": row.get("ID"),
                    "osm": osm_name,
                    "record_id": entry["record_id"],
                    "is_oe_scene": entry["record_id"] in set(scene_ids),
                    "used_by_game_map": entry["record_id"] in map_osm_records,
                }
            )
        npc_evidence = {
            "map_scenes_with_npc_property_nodes": sorted(
                entry["map_id"] for entry in maps
                if (entry["scene_stats"] or {}).get("npc_property_nodes")
            ),
            "map_scene_npc_property_nodes": sum(
                (entry["scene_stats"] or {}).get("npc_property_nodes") or 0 for entry in maps
            ),
            "map_scene_npc_ids": sorted(
                {npc_id for entry in maps
                 for npc_id in ((entry["scene_stats"] or {}).get("npc_ids") or [])}
            ),
            "template_scenes_with_npc_nodes": sum(1 for entry in templates if entry["npc_tagged_nodes"]),
            "template_npc_tagged_nodes": sum(entry["npc_tagged_nodes"] or 0 for entry in templates),
            "template_nodes_at_origin": sum(
                1 for entry in templates if entry["npc_tagged_positions_at_origin"]
            ),
            "template_npc_max_abs_coordinate": max(
                (entry["npc_tagged_max_abs_coordinate"] or 0.0 for entry in templates),
                default=0.0,
            ),
            "template_npc_ids_count": len(template_npc_ids),
            "template_npc_ids": template_npc_ids[:24],
            "template_npc_ids_matching_npc_base": sorted(set(template_npc_ids) & npc_base_ids),
            "npc_base_rows": len(table_by_code.get("NpcBase", {"rows": []})["rows"]),
            "npc_base_osmfile_resolved": len(npc_osm_resolved),
            "npc_base_osmfile_missing": sorted(set(npc_osm_missing))[:12],
            "npc_base_osmfile_scene_records": sum(
                1 for item in npc_osm_resolved if item["is_oe_scene"]
            ),
            "npc_base_osmfile_used_by_game_map": sum(
                1 for item in npc_osm_resolved if item["used_by_game_map"]
            ),
            "npc_base_ids": len(npc_base_ids),
            "conclusion": "No GameMap scene carries an NPC placement and no original NPC "
                          "coordinate was recovered. NpcBase rows point at per-NPC OSM "
                          "fragments: the ones that resolve are oe_scene records and none of "
                          "them is a GameMap scene. Those fragments hold a single NPC-tagged "
                          "object near the origin, so the NPC-tagged template nodes are asset "
                          "fragments, not placements.",
        }

        return {
            "schema_version": 1,
            "kind": "myhero_all_maps_resource_audit",
            "generator": {
                "tool": "tools/audit_myhero_all_maps.py",
                "read_only": True,
                "deploys": False,
                "executes_payloads": False,
                "network": False,
                "writes_only": "the requested report path",
            },
            "source": baseline,
            "reused_inputs": {
                "inventory_report": {
                    "path": rel(inventory_path),
                    "sha256": sha256_file(inventory_path),
                    "record_count": inventory["record_count"],
                    "disk_crc_verified": inventory["disk_crc_verified"],
                    "decoded_text_records": inventory["decoded_text_records"],
                    "verified_resource_names": len(inventory["verified_resource_names"]),
                    "xml_records": len(inventory["xml_records"]),
                    "tables": len(inventory["tables"]),
                    "npc_definitions": len(inventory["npc_definitions"]),
                    "sha_pair_matches_baseline": True,
                },
                "name_manifest": {
                    "path": rel(manifest_path),
                    "sha256": manifest["sha256"],
                    "rows": len(manifest["rows"]),
                    "named_rows": sum(1 for row in manifest["rows"] if row["name"]),
                    "note": "Archive key inventory: its name column is filled for only a few "
                            "entries, so the resolved names come from scanning the text records, "
                            "not from this file.",
                },
                "script_candidates": {
                    "manifest": candidates["manifest_path"],
                    "sha256": candidates["manifest_sha256"],
                    "counts": candidates["counts"],
                    "quarantine": candidates["quarantine"],
                },
            },
            "coverage": coverage,
            "table_basis": {
                "GameMap": {"record_id": game_map["record_id"], "rows": len(game_map["rows"]),
                            "fields": game_map["fields"]},
                "GameMode": {"record_id": game_mode["record_id"], "rows": len(game_mode["rows"]),
                             "fields": game_mode["fields"]},
            },
            "maps": maps,
            "map_reuse_groups": reuse_groups,
            "scene_templates_not_in_game_map": templates,
            "archive_usage": {
                "vocabulary": {
                    STATUS_REFERENCED: "at least one table row, scene node or document attribute "
                                       "names this record through a dual-CRC match",
                    STATUS_NAMED_ONLY: "the record has a dual-CRC name but no shipped document "
                                       "references it in this pass",
                    STATUS_UNLOCATED: "no name could be resolved; usage unknown",
                    "name_basis": {
                        NAME_SOURCE_DUAL_CRC: "the reused inventory resolves this record's name",
                        NAME_SOURCE_DERIVED: "no inventory name, but a scene effect node or entity "
                                             "filename resolved to this record by dual CRC; the "
                                             "resolving token is listed under derived_names",
                        NAME_SOURCE_MATERIAL_LIBRARY: "referenced only through material "
                                                      "declarations, so it has no filename",
                        NAME_SOURCE_NONE: "nothing resolved a name",
                    },
                    "note": "Neither of the last two states means unused or missing on the server.",
                },
                "records": ledger,
            },
            "unresolved_dependencies": unresolved_entries,
            "unresolved_document_errors": document_errors,
            "npc_placement_evidence": npc_evidence,
            "registrar": registrar,
            "registration_layers": registration_layers,
            "citations": citations,
            "limits": [
                "Presence in the archive and discovery at startup are different layers; only the "
                "loose material library and map 501 have user acceptance.",
                "No record is called unused or missing on the server. Records without a static "
                "reference are unlocated or unreferenced in this pass only.",
                "Unresolved dependency tokens are kept as-is; no name was guessed from a suffix, "
                "from mojibake or by completing a partial string.",
                "Entity mesh names and effect template names resolve only through a dual-CRC "
                "filename match; the effect suffix link is confirmed only when the target record "
                "declares the same template name internally.",
                "A record named only through a scene node or a material declaration keeps its own "
                "name basis and lists the resolving token; it is not counted as an inventory name.",
                "MyGUI skin ids are internal <Resource> declarations inside layout documents. Only "
                "the texture names a skin declares are checked as real files in the archive.",
                "Classification into menu/prepare/battle/tutorial/test/room is derived from "
                "ModeType, the GameMode references and the table text; it is not a shipped enum.",
                "Scene coordinates are entity <position> values only. Shape control points and jbo "
                "locator coordinates were not converted into placements.",
                "The GameMap scenes carry no NPC placement and the original building, NPC and "
                "resource-node coordinates were not recovered.",
                "Only map 501 has a native entry and bot movement accepted by the user; no other "
                "map may be called playable.",
                "The archive is the experimental 6426-entry paired baseline, not certified "
                "original bytes.",
            ],
            "reproduce": {
                "cli": "python tools/audit_myhero_all_maps.py --output <new-report.json>",
                "defaults": {
                    "client_dir": rel(DEFAULT_CLIENT),
                    "inventory": rel(DEFAULT_INVENTORY),
                    "manifest": rel(DEFAULT_MANIFEST),
                    "candidates": rel(DEFAULT_CANDIDATES),
                    "report": rel(DEFAULT_REPORT),
                },
                "overwrite_policy": "an existing report is refused unless --overwrite is passed",
            },
        }

    finally:
        archive.close()


def summarise(report: dict) -> str:
    coverage = report["coverage"]
    return json.dumps(
        {
            "records": coverage["archive_records_total"],
            "crc_verified": coverage["disk_crc_verified"],
            "named": coverage["records_with_dual_crc_name"],
            "named_derived_only": coverage["records_with_derived_name_only"],
            "referenced": coverage["records_statically_referenced"],
            "named_without_reference": coverage["records_named_without_static_reference"],
            "unlocated": coverage["records_unnamed_unlocated"],
            "unresolved_tokens": coverage["unresolved_dependency_tokens"],
            "game_map_rows": coverage["game_map_rows"],
            "distinct_osm": coverage["game_map_distinct_osm"],
            "osm_present": coverage["game_map_osm_present"],
            "osm_missing": coverage["game_map_osm_missing"],
            "game_mode_rows": coverage["game_mode_rows"],
            "scene_templates": coverage["oe_scene_templates_not_in_game_map"],
            "accepted_map": coverage["maps_with_user_accepted_entry"],
            "staged_effects": report["registrar"]["scripts"]["staged_effect_files_in_client"],
            "staged_skills": report["registrar"]["scripts"]["staged_skill_files_in_client"],
        },
        ensure_ascii=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--client-dir", type=Path, default=DEFAULT_CLIENT)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--candidates", type=Path, default=DEFAULT_CANDIDATES)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true",
                        help="replace an existing report instead of refusing")
    args = parser.parse_args(argv)
    if args.output.exists() and not args.overwrite:
        parser.error(f"refusing to overwrite existing report: {args.output}")
    report = build_report(args.client_dir, args.inventory, args.manifest, args.candidates)
    with args.output.open("w" if args.overwrite else "x", encoding="utf-8") as target:
        json.dump(report, target, ensure_ascii=True, indent=2)
        target.write("\n")
    print(summarise(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())



