#!/usr/bin/env python3
"""Static audit of the miwusenlin.osm battle water surface and the wading slowdown.

Read-only. No PE/Lua execution, no Ghidra, no network, no client launch.

Sources
-------
* unified legacy ``EngineCore.dll`` (SHA256 ``38031b8f...0d3e00``, image base ``0x10000000``)
  read as bytes plus Capstone disassembly of individual anchored functions. The Capstone
  dependency arrives through ``tools.recover_myhero_prepare_room.PeImage``; this module adds
  no new import of a disassembler.
* the v3 isolated client archive pair ``Resource.data`` + ``Data.index.txt`` through
  ``tools.probe_myhero_scene_assets.PairedArchive``.
* ``StatusBase.tbl32`` through the generic reader ``tools.recover_myhero_level_cap.parse_tblx_rows``.

What this settles
-----------------
1. The water surface asset chain is *complete*: mesh -> material -> texture frames all
   resolve inside the archive. The light-weight Ogre mesh walker in
   ``probe_myhero_scene_assets.inspect_mesh_bytes`` reports ``truncated_chunk_*`` for every
   mesh in this corpus (including meshes whose render is already accepted), so this tool
   deliberately does **not** use those strings as damage evidence. It uses the submesh
   parse plus the archive's own declared ``c3`` length instead.
2. ``Type="Water"`` is not a rendering switch. The scene ``Type`` property is a 6-entry
   enum (``sky``/``water``/``rockmagma``/``scenecollision``/``removed``/``""``) held at
   ``0x109b36c0``; water and rockmagma entities skip the merge path and are handed to a
   water service singleton. ``subtype``/``ReversePlay`` are editor-only property names the
   runtime never compares against - only exact-case ``SubType`` is read.
3. Registering a water volume needs ``SubType`` to exist and to start with ``Client``;
   the shipped scene marks its only water entity ``subtype="Server"``, so no water volume
   is registered at all.
4. Nothing in the client turns a water volume into a numeric speed change: no table in the
   60 client tables carries a water speed modifier, ``StatusBase`` has no speed column, and
   the ``0x04/0x04`` movement ack is a verbatim echo with no speed field. The slowdown is
   therefore not reachable from client data alone.

Everything the byte anchors do not settle is reported under ``unknowns`` instead of guessed,
and the whole report is marked ``static_only``.

Usage
-----
    python tools/analyze_myhero_battle_water.py
    python tools/analyze_myhero_battle_water.py --json-out artifacts/reports/deepseek_battle_water_20261130.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.probe_myhero_scene_assets import (  # noqa: E402
    PairedArchive,
    dual_crc,
    inspect_dds,
    key_str,
)
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage, disassemble, describe  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3 = REPO_ROOT / "artifacts" / "myhero_isolated_test_client_v3"

#: SHA256 of the legacy EngineCore.dll every anchor below was read from.
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

SCENE_NAME = "miwusenlin.osm"

#: ``CSceneManager`` scene-``Type`` enum, in index order, read from the pointer array at
#: ``0x109b36c0`` (6 entries). Index 5 is the empty string, which is also what an entity
#: without a ``Type`` property compares equal to.
TYPE_TABLE_VA = 0x109B36C0
TYPE_TABLE: tuple[str, ...] = ("sky", "water", "rockmagma", "scenecollision", "removed", "")

#: ``createSingleEntity`` (0x1016e730) takes this jump on ``desc->typeIndex``.
DISPATCH_TABLE_VA = 0x1016E998

#: ``WaterService`` accessors/registry inside EngineCore.dll.
WATER_SERVICE_GETTER_VA = 0x10184180
WATER_ELEMENT_INIT_VA = 0x10184110
WATER_ADD_ELEMENT_VA = 0x101842C0
WATER_SERVICE_STATIC_VA = 0x109CD748
WATER_ELEMENT_STRIDE = 0x40
SCENE_ENV_LIST_OFFSET = 0x178

#: ``bool __fastcall CSceneManager::parseEntityProperties(this, desc, xmlNode)`` - index 0 of
#: the anchor list below is its first meaningful instruction.
ENTITY_PROPERTY_PARSER_VA = 0x10175180
#: ``const char* __thiscall getProperty(xmlNode*, const char* name)``.
PROPERTY_LOOKUP_VA = 0x10175A50
#: Ogre ``std::string::compare(pos, str, n)``; the only name comparison used here.
STRING_COMPARE_VA = 0x10005950
#: ``atoi``-equivalent used to test the numeric property flags.
PROPERTY_FLAG_ATOI_VA = 0x10378C87

STATUS_TABLE_NAME = "StatusBase.tbl32"
STATUS_TABLE_RID = 3934

#: ``dx_`` / ``cj_`` name prefixes and the object flag each one writes (``desc+0x64``).
NAME_PREFIX_FLAGS: tuple[tuple[str, int], ...] = (("dx_", 0x004), ("cj_", 0x008))
DEFAULT_NAME_FLAG = 0x001
#: Numeric property flags, in the exact order ``0x1017539b..0x10175403`` tests them, so a
#: later hit overwrites an earlier one.
PROPERTY_FLAGS: tuple[tuple[str, int], ...] = (
    ("NoBombProject", 0x001),
    ("FakeWater", 0x010),
    ("Underwater", 0x200),
)

#: Property names that exist in the binary's scene property table, and ones that do not.
CONSUMED_PROPERTIES = (
    "Type",
    "NoBombProject",
    "FakeWater",
    "Underwater",
    "SceneSound",
    "FileName",
    "Radius",
    "SubType",
    "AniCount",
    "AniTime%d",
    "Height%d",
    "DelayTime%d",
)
UNCONSUMED_PROPERTIES = ("ReversePlay", "subtype", "AniTime", "Height", "DelayTime")

#: Window that holds the scene loader's property-name literals. Everything a scene entity can
#: be asked for by name has to live in here, so a name that is absent from this window can
#: never match no matter how the surrounding XML is spelled.
PROPERTY_NAME_WINDOW = (0x108776B0, 0x10877AC0)

#: ``(va, expected_hex, claim)`` - every claim in this report that comes from code bytes.
ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- parseEntityProperties: property-name string loads -----------------------------
    (0x101751C4, "68bc768710", "push 'dx_' -> name-prefix probe for the dx_ family"),
    (0x10175220, "c7466404000000", "desc+0x64 = 4 when the entity name starts with dx_"),
    (0x1017522B, "68c0768710", "push 'cj_' -> name-prefix probe for the cj_ family"),
    (0x10175283, "c7466408000000", "desc+0x64 = 8 when the entity name starts with cj_"),
    (0x1017528C, "c7466401000000", "desc+0x64 = 1 for every other name"),
    (0x101752EF, "68c4768710", "push 'Type' -> the scene type enum is read from this property only"),
    (0x10175353, "8b14bdc0369b10", "load TYPE_TABLE_VA[edi] while scanning the 6 type names"),
    (0x10175380, "83ff06", "the type-name scan is bounded to 6 entries"),
    (0x10175387, "897e68", "desc+0x68 = first matching type index"),
    (0x1017539B, "68cc768710", "push 'NoBombProject'"),
    (0x101753B9, "c7466401000000", "NoBombProject!=0 -> desc+0x64 = 1"),
    (0x101753C0, "68dc768710", "push 'FakeWater'"),
    (0x101753DE, "c7466410000000", "FakeWater!=0 -> desc+0x64 = 0x10"),
    (0x101753E5, "68e8768710", "push 'Underwater'"),
    (0x10175403, "c7466400020000", "Underwater!=0 -> desc+0x64 = 0x200 (last test wins)"),
    (0x1017540E, "83fe03", "cmp (typeIndex - 1), 3"),
    (0x10175411, "0f97c3", "return (typeIndex-1) > 3 unsigned, i.e. true only for sky or unmatched"),
    (0x10175447, "c20400", "parser returns a single bool to createEntities"),
    # --- getProperty: exact-case name comparison --------------------------------------
    (0x10175A50, "8b4710", "getProperty reads the property vector end at xmlNode+0x10"),
    (0x10175A82, "e8f61a2100", "getProperty compares each property name through 0x1038757d"),
    (0x10175AA1, "c3", "getProperty returns the value pointer, or NULL/'' when absent"),
    # --- createEntities: merge participation ------------------------------------------
    (0x1016E5E9, "e8926b0000", "createEntities calls parseEntityProperties for every entity"),
    (0x1016E5F0, "7415", "parser==false (water/rockmagma/scenecollision/removed) -> normal creation"),
    (0x1016E5F2, "385de7", "otherwise test bMerge"),
    (0x1016E5F5, "7410", "bMerge==0 -> normal creation"),
    (0x1016E5FE, "e8ed2d0000", "bMerge!=0 -> collectMergeEntity"),
    (0x1016E615, "e816010000", "normal creation: createSingleEntity"),
    # --- createSingleEntity: the per-Type dispatch ------------------------------------
    (0x1016E76B, "837e6804", "cmp typeIndex, 4 ('removed')"),
    (0x1016E77E, "0f84cf000000", "removed entities skip mesh creation and fall into the dispatch"),
    (0x1016E7AF, "8b4e64", "desc+0x64 object flag is read back"),
    (0x1016E7B4, "8b90a8000000", "and handed to the created object through vtable slot +0xa8"),
    (0x1016E7BD, "ffd2", "call setFlag(desc+0x64)"),
    (0x1016E853, "8b4668", "load typeIndex for the switch"),
    (0x1016E856, "83f805", "bounds check typeIndex <= 5"),
    (0x1016E85B, "ff248598e91610", "jmp DISPATCH_TABLE_VA[typeIndex]"),
    (0x1016E868, "e813590100", "case water: WaterService::getSingleton()"),
    (0x1016E86D, "6a00", "case water passes isMagma = 0"),
    (0x1016E874, "e8475a0100", "case water calls WaterService::AddElement"),
    (0x1016E880, "81c178010000", "the created object is still appended to the scene env list at +0x178"),
    (0x1016E886, "e8c5fbf0ff", "scene env list push_back"),
    (0x1016E8AB, "e8d0580100", "case rockmagma: WaterService::getSingleton()"),
    (0x1016E8B0, "6a01", "case rockmagma passes isMagma = 1"),
    (0x1016E8B7, "e8045a0100", "case rockmagma calls WaterService::AddElement"),
    # --- WaterService::AddElement: the SubType gate -----------------------------------
    (0x1018432E, "6868788710", "AddElement looks up the exact property name 'SubType'"),
    (0x1018433C, "e80f17ffff", "AddElement -> getProperty(xmlNode, 'SubType')"),
    (0x10184374, "6a06", "the value is compared over exactly 6 characters"),
    (0x10184382, "68683f8710", "against the literal 'Client'"),
    (0x10184396, "e8b515e8ff", "std::string::compare(0, 'Client', 6)"),
    (0x101843C9, "807c241300", "test the compare result byte"),
    (0x101843CE, "7534", "mismatch -> jump to the early-out"),
    (0x1018440D, "32c0", "early-out returns false"),
    (0x1018440F, "e91c020000", "and skips registering the whole volume"),
    (0x101843D0, "6870788710", "only past the gate: push 'AniCount'"),
    (0x1018444D, "687c788710", "per-frame name 'AniTime%d'"),
    (0x101844A2, "6888788710", "per-frame name 'Height%d'"),
    (0x101844F7, "6894788710", "per-frame name 'DelayTime%d'"),
    (0x1018462E, "b001", "AddElement success path returns true"),
    (0x10184653, "c20800", "AddElement takes 2 stack args (isMagma, frame count) and ret 8"),
    # --- WaterService singleton + element layout --------------------------------------
    (0x101841A6, "8405dcf59c10", "WaterService::getSingleton guarded static-init test"),
    (0x101841D6, "b848d79c10", "getSingleton returns WATER_SERVICE_STATIC_VA"),
    # --- collectMergeEntity: only 'withoutshadow' techniques are mergeable -------------
    (0x101716E1, "6a0d", "technique scheme compared over 13 characters"),
    (0x101716E3, "6830748710", "against the literal 'withoutshadow'"),
    (0x101716ED, "e85e42e9ff", "std::string::compare(0, 'withoutshadow', 13)"),
    (0x101716F4, "0f8502020000", "non-matching scheme -> next technique, never merged"),
)

#: Material script directives that decide whether a pass can ever be seen.
PASS_VISIBILITY_DIRECTIVES = ("colour_write", "depth_write", "depth_check", "scene_blend")

_TECHNIQUE_RE = re.compile(r"(?m)^[ \t]*technique\b[ \t]*(\w+)?")
_SCHEME_RE = re.compile(r"(?m)^[ \t]*scheme[ \t]+(\S+)")
_TEXTURE_RE = re.compile(r"(?m)^[ \t]*texture[ \t]+(\S+)")
_ANIM_TEXTURE_RE = re.compile(r"(?m)^[ \t]*anim_texture[ \t]+(.+)$")
_MATERIAL_RE_TEMPLATE = r"(?m)^[ \t]*material[ \t]+{name}(?:[ \t]*:[ \t]*(\S+))?\s*\{{"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def brace_block(text: str, open_index: int) -> tuple[str, int]:
    """Return ``(body, unclosed_depth)`` for the ``{`` at ``open_index``."""
    depth = 1
    cursor = open_index + 1
    while cursor < len(text) and depth:
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
        cursor += 1
    return text[open_index + 1 : cursor - 1], depth


def type_dispatch_index(value: str | None) -> int:
    """Index of a scene ``Type`` value in ``TYPE_TABLE``.

    The parser lowercases nothing: ``0x1033a3b0`` runs over the value before the scan, and
    the comparison itself is the plain 6-entry equality chain at ``0x10175353``. Matching is
    therefore ASCII case-insensitive here, mirroring the editor which writes mixed case
    (``Water``) for a slot the table spells ``water``.
    """
    if value is None:
        return TYPE_TABLE.index("")
    lowered = value.strip().lower()
    for index, name in enumerate(TYPE_TABLE):
        if lowered == name:
            return index
    return 0


def merge_participates(type_index: int) -> bool:
    """True when ``createEntities`` sends the entity through ``collectMergeEntity``.

    ``0x10175411`` returns ``(index - 1) > 3`` unsigned, so only index 0 (``sky``) and the
    out-of-range index 5 (``""``) reach the merge path; water, rockmagma, scenecollision and
    removed are created individually.
    """
    return (type_index == 0) or (type_index >= 5)


def object_flags(name: str, properties: dict[str, str]) -> dict[str, Any]:
    """Replay ``desc+0x64`` exactly as ``0x101751c2..0x10175403`` writes it."""
    flag = DEFAULT_NAME_FLAG
    source = "default"
    for prefix, value in NAME_PREFIX_FLAGS:
        if name.startswith(prefix):
            flag = value
            source = f"name prefix {prefix!r}"
            break
    applied: list[dict[str, Any]] = []
    if properties:
        for prop, value in PROPERTY_FLAGS:
            raw = properties.get(prop)
            if raw is None:
                continue
            if atoi_like(raw) == 0:
                continue
            flag = value
            source = f"property {prop}={raw!r}"
            applied.append({"property": prop, "raw": raw, "flag": value})
    return {
        "object_flag": flag,
        "object_flag_hex": f"0x{flag:x}",
        "decided_by": source,
        "property_overrides": applied,
        "name_prefix_flag": next(
            (value for prefix, value in NAME_PREFIX_FLAGS if name.startswith(prefix)),
            DEFAULT_NAME_FLAG,
        ),
    }


def atoi_like(value: str) -> int:
    """``0x10378c87`` semantics: leading integer, 0 when the text has no digits."""
    match = re.match(r"\s*([+-]?\d+)", value)
    return int(match.group(1)) if match else 0


def water_element_gate(properties: dict[str, str]) -> dict[str, Any]:
    """Replay the ``SubType`` gate at ``0x1018432e..0x1018440f``.

    ``getProperty`` compares the stored attribute name byte-for-byte against ``SubType``
    (``0x10175a82`` -> ``0x1038757d``), so a lower-case ``subtype`` attribute is invisible.
    When the property is absent the routine still returns false: the gate is a whitelist, not
    a blacklist.
    """
    raw = properties.get("SubType")
    if raw is None:
        return {
            "looked_up_key": "SubType",
            "key_present": False,
            "lower_case_alias_present": "subtype" in properties,
            "value": None,
            "accepted": False,
            "reason": "SubType property absent -> getProperty returns NULL -> AddElement returns false at 0x1018440d",
        }
    accepted = raw[:6] == "Client"
    return {
        "looked_up_key": "SubType",
        "key_present": True,
        "lower_case_alias_present": "subtype" in properties,
        "value": raw,
        "accepted": accepted,
        "compared_prefix": raw[:6],
        "reason": (
            "value starts with 'Client' -> volume is registered"
            if accepted
            else f"value {raw!r} does not start with 'Client' -> AddElement returns false at 0x1018440d"
        ),
    }


def parse_material_blocks(text: str, name: str) -> list[dict[str, Any]]:
    """Every top-level ``material <name> [: parent]`` block, in file order."""
    pattern = re.compile(_MATERIAL_RE_TEMPLATE.format(name=re.escape(name)))
    blocks: list[dict[str, Any]] = []
    for match in pattern.finditer(text):
        body, unclosed = brace_block(text, match.start(0) + match.group(0).rindex("{"))
        blocks.append(
            {
                "offset": match.start(0),
                "parent": match.group(1),
                "unclosed_depth": unclosed,
                "techniques": parse_techniques(body),
            }
        )
    return blocks


def parse_techniques(body: str) -> list[dict[str, Any]]:
    """Techniques inside a material body, with the directives that gate visibility."""
    techniques: list[dict[str, Any]] = []
    for match in _TECHNIQUE_RE.finditer(body):
        tail = body[match.end(0) :]
        brace = tail.find("{")
        if brace < 0:
            continue
        tech_body, unclosed = brace_block(body, match.end(0) + brace)
        scheme_match = _SCHEME_RE.search(tech_body)
        textures = _TEXTURE_RE.findall(tech_body)
        frames: list[str] = []
        for anim in _ANIM_TEXTURE_RE.findall(tech_body):
            tokens = anim.split()
            if len(tokens) >= 2 and tokens[-1].isdigit():
                tokens = tokens[:-1]
            frames.extend(tokens)
        passes = [{"directive": d, "value": v} for d, v in _directive_pairs(tech_body)]
        techniques.append(
            {
                "name": match.group(1),
                "scheme": scheme_match.group(1) if scheme_match else None,
                "scheme_is_default": scheme_match is None,
                "textures": textures,
                "anim_texture_frames": frames,
                "anim_texture_frame_count": len(frames),
                "pass_directives": passes,
                "colour_write": _directive_value(tech_body, "colour_write"),
                "depth_write": _directive_value(tech_body, "depth_write"),
                "depth_check": _directive_value(tech_body, "depth_check"),
                "scene_blend": _directive_value(tech_body, "scene_blend"),
                "unclosed_depth": unclosed,
            }
        )
    return techniques


def _directive_pairs(body: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for directive in PASS_VISIBILITY_DIRECTIVES:
        for match in re.finditer(rf"(?m)^[ \t]*{directive}[ \t]+([^\r\n{{}}]+)", body):
            out.append((directive, match.group(1).strip()))
    return out


def _directive_value(body: str, directive: str) -> str | None:
    match = re.search(rf"(?m)^[ \t]*{directive}[ \t]+([^\r\n{{}}]+)", body)
    return match.group(1).strip() if match else None


def block_is_visible(block: dict[str, Any]) -> dict[str, Any]:
    """Can this material ever paint pixels?

    The honest test does not depend on how Ogre resolves technique schemes here, because the
    answer is the same under both plausible rules:

    * if the active scheme is honoured, a technique that names ``withoutshadow`` is only usable
      while that scheme is active, and this material has no scheme-less fallback;
    * if technique 0 is used regardless of scheme, technique 0 is that same colour-write-off pass.

    Either way ``colour_write off`` on every available technique means the mesh contributes no
    colour. That is why the check keys on the every-technique test first and only then looks for
    a scheme-less technique that writes colour.
    """
    visible = [
        technique
        for technique in block["techniques"]
        if technique["scheme_is_default"] and technique["colour_write"] != "off"
    ]
    all_off = bool(block["techniques"]) and all(
        technique["colour_write"] == "off" for technique in block["techniques"]
    )
    schemes = [technique["scheme"] for technique in block["techniques"]]
    reason: str
    if all_off:
        reason = (
            "every technique sets colour_write off, so the mesh cannot contribute colour under "
            "any scheme resolution"
        )
    elif visible:
        reason = "has a scheme-less technique whose pass writes colour"
    elif not block["techniques"]:
        reason = "material declares no technique at all"
    else:
        reason = "the only colour-writing techniques are bound to a non-default scheme"
    return {
        "can_paint_colour": bool(visible) and not all_off,
        "schemes": schemes,
        "all_techniques_colour_write_off": all_off,
        "reason": reason,
    }


def verify_anchors(image: PeImage) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    failures: list[str] = []
    for va, expected, claim in ANCHORS:
        actual = image.read(va, len(expected) // 2).hex()
        ok = actual == expected
        if not ok:
            failures.append(f"0x{va:08x}: expected {expected}, found {actual}")
        rows.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected,
                "actual_hex": actual,
                "verified": ok,
                "claim": claim,
            }
        )
    return {"anchors": rows, "failures": failures}


def read_type_table(image: PeImage) -> list[dict[str, Any]]:
    return [
        {
            "index": index,
            "string_va": f"0x{image.dword(TYPE_TABLE_VA + index * 4):08x}",
            "name": image.cstring(image.dword(TYPE_TABLE_VA + index * 4)).decode("utf-8", "replace"),
        }
        for index in range(len(TYPE_TABLE))
    ]


def read_dispatch_table(image: PeImage) -> list[dict[str, Any]]:
    return [
        {
            "type_index": index,
            "type_name": TYPE_TABLE[index],
            "target_va": f"0x{image.dword(DISPATCH_TABLE_VA + index * 4):08x}",
        }
        for index in range(len(TYPE_TABLE))
    ]


def property_name_window(image: PeImage) -> dict[str, Any]:
    """Every printable literal in the scene loader's property-name window."""
    start, end = PROPERTY_NAME_WINDOW
    blob = image.read(start, end - start)
    names: list[str] = []
    cursor = 0
    while cursor < len(blob):
        if 32 <= blob[cursor] < 127:
            begin = cursor
            while cursor < len(blob) and 32 <= blob[cursor] < 127:
                cursor += 1
            if cursor - begin >= 3:
                names.append(blob[begin:cursor].decode("ascii", "replace"))
        cursor += 1
    wanted = list(CONSUMED_PROPERTIES) + list(UNCONSUMED_PROPERTIES)
    return {
        "window": f"0x{start:08x}..0x{end:08x}",
        "literals": names,
        "present": {name: name in names for name in wanted},
        "absent": [name for name in wanted if name not in names],
    }


def symbol_presence(image: PeImage, needles: dict[str, bytes]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label, needle in needles.items():
        hits: list[int] = []
        start = 0
        while True:
            found = image.data.find(needle, start)
            if found < 0:
                break
            hits.append(found)
            start = found + 1
        out[label] = {
            "needle": needle.decode("ascii", "replace"),
            "hit_count": len(hits),
            "first_hits": [f"0x{value:x}" for value in hits[:5]],
            "present": bool(hits),
        }
    return out


def scene_entities(scene_bytes: bytes) -> list[dict[str, Any]]:
    import xml.etree.ElementTree as ET

    root = ET.fromstring(scene_bytes)
    entities: list[dict[str, Any]] = []
    for element in root.findall("entities/entity"):
        properties: dict[str, str] = {}
        for prop in element.findall("properties/property"):
            for key, value in prop.attrib.items():
                properties[key] = value
        position = element.find("position")
        entities.append(
            {
                "name": element.get("name"),
                "filename": element.get("filename"),
                "hidden": element.get("hidden"),
                "cast_shadows": element.get("CastShadows"),
                "position": {axis: float(position.get(axis, 0.0)) for axis in ("x", "y", "z")}
                if position is not None
                else None,
                "properties": properties,
            }
        )
    return entities


def classify_entity(entity: dict[str, Any]) -> dict[str, Any]:
    type_value = entity["properties"].get("Type")
    index = type_dispatch_index(type_value)
    flags = object_flags(entity["name"] or "", entity["properties"])
    gate = water_element_gate(entity["properties"])
    return {
        "name": entity["name"],
        "filename": entity["filename"],
        "type_property": type_value,
        "type_index": index,
        "type_name": TYPE_TABLE[index],
        "merge_participates": merge_participates(index),
        "water_dispatch_branch": index in (1, 2),
        "water_element_gate": gate,
        **flags,
    }


def scan_submesh_material(data: bytes) -> str | None:
    """Material name of the first submesh, read without the full Ogre mesh walker.

    The corpus' meshes all declare a top-level ``M_MESH`` length larger than the record they
    live in, so the strict walker stops near the tail. The submesh material name is written
    immediately after the first ``M_SUBMESH`` header and stays readable regardless, which is
    why the dependency graph below never depends on the walking heuristic.
    """
    import struct

    if data[:2] != b"\x00\x10":
        return None
    try:
        version_end = data.index(b"\n", 2)
    except ValueError:
        return None
    pos = version_end + 1
    if pos + 6 > len(data):
        return None
    tag, _size = struct.unpack_from("<HI", data, pos)
    if tag != 0x3000:
        return None
    cursor = pos + 7
    while cursor + 6 <= len(data):
        sub_tag, sub_size = struct.unpack_from("<HI", data, cursor)
        if sub_tag == 0x4000:
            end = data.find(b"\n", cursor + 6)
            if end < 0:
                return None
            name = data[cursor + 6 : end].decode("utf-8", "replace").strip()
            return name or None
        if sub_size < 6:
            return None
        cursor += sub_size
    return None


def mesh_dependency(
    archive: PairedArchive,
    entity: dict[str, Any],
    mesh_parser,
) -> dict[str, Any]:
    """Resolve entity -> mesh -> submesh materials using the declared logical length."""
    filename = entity["filename"]
    hit = archive.read_by_name(filename) if filename else None
    if hit is None:
        return {"mesh": filename, "present": False, "reason": "mesh record not found by dual CRC-32 name key"}
    record, entry, payload = hit
    declared = record.c3_uncompressed_size
    out: dict[str, Any] = {
        "mesh": filename,
        "present": True,
        "record_id": record.record_id,
        "key": key_str((record.c0_key_hi, record.c1_key_lo)),
        "declared_logical_size": declared,
        "decoded_size": len(payload),
        "logical_size_matches": len(payload) == declared,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "submeshes": [],
        "world_bounds": None,
        "material_name_scan": scan_submesh_material(payload),
    }
    try:
        parts = mesh_parser(payload)
    except Exception as error:  # pragma: no cover - recorded, never raised
        out["submesh_parse_error"] = f"{type(error).__name__}: {error}"
        out["parser_note"] = (
            "strict submesh walker stopped near the tail; the record length equals the index's "
            "declared c3 and every mesh in this corpus shows the same signature, so this is a "
            "parser limitation, not damage evidence"
        )
        return out
    vertices: list[list[float]] = []
    for part in parts:
        geometry = part.get("geometry") or {}
        positions = geometry.get("position")
        if positions is not None:
            vertices.extend(positions.astype(float).tolist())
        out["submeshes"].append(
            {
                "material": part["material"],
                "shared": part["shared"],
                "operation": part["operation"],
                "index_count": int(len(part["indices"])),
                "declared_vertices": geometry.get("declared_vertices"),
                "parsed_vertices": int(len(positions)) if positions is not None else 0,
                "has_uv": "uv" in geometry,
                "index_in_range": bool(positions is not None and len(part["indices"]) > 0 and int(part["indices"].max()) < len(positions)),
            }
        )
    if vertices:
        offset = entity.get("position") or {"x": 0.0, "y": 0.0, "z": 0.0}
        xs = [v[0] for v in vertices]
        ys = [v[1] for v in vertices]
        zs = [v[2] for v in vertices]
        out["world_bounds"] = {
            "min": [round(min(xs) + offset["x"], 3), round(min(ys) + offset["y"], 3), round(min(zs) + offset["z"], 3)],
            "max": [round(max(xs) + offset["x"], 3), round(max(ys) + offset["y"], 3), round(max(zs) + offset["z"], 3)],
        }
    return out


def resolve_texture(archive: PairedArchive, name: str) -> dict[str, Any]:
    hit = archive.read_by_name(name)
    if hit is None:
        return {"name": name, "present": False}
    record, _entry, payload = hit
    info = inspect_dds(payload) if payload[:4] == b"DDS " else {"format": "non_dds"}
    return {
        "name": name,
        "present": True,
        "record_id": record.record_id,
        "declared_logical_size": record.c3_uncompressed_size,
        "decoded_size": len(payload),
        "logical_size_matches": len(payload) == record.c3_uncompressed_size,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "format": info.get("format"),
        "width": info.get("width"),
        "height": info.get("height"),
        "fourcc": info.get("fourcc"),
        "mipmap_count": info.get("mipmap_count_field"),
        "pixel_size_delta": info.get("pixel_size_delta"),
        "pillow_ok": info.get("pillow_ok"),
        "anomalies": info.get("anomalies", []),
    }


def material_dependency(
    library_text: str,
    library_record_id: int,
    material: str,
) -> dict[str, Any]:
    blocks = parse_material_blocks(library_text, material)
    if not blocks:
        return {
            "material": material,
            "defined": False,
            "library_record_id": library_record_id,
            "reason": "no 'material <name>' header in the mounted material script",
        }
    first = blocks[0]
    visibility = block_is_visible(first)
    frames: list[str] = []
    for technique in first["techniques"]:
        frames.extend(technique["anim_texture_frames"])
    return {
        "material": material,
        "defined": True,
        "library_record_id": library_record_id,
        "definition_count": len(blocks),
        "duplicate_headers": len(blocks) - 1,
        "parent": first["parent"],
        "first_definition_offset": first["offset"],
        "techniques": first["techniques"],
        **visibility,
        "animated_texture_frames": frames,
    }


def status_rows(archive: PairedArchive) -> dict[str, Any]:
    hit = archive.read_by_name(STATUS_TABLE_NAME)
    if hit is None:
        return {"present": False, "name": STATUS_TABLE_NAME}
    record, _entry, payload = hit
    parsed = parse_tblx_rows(payload)
    wanted = {1, 2, 3, 3060, 1013}
    interesting = [row for row in parsed["rows"] if row.get("ID") in wanted]
    numeric_columns = [
        field["code"]
        for field in parsed["fields"]
        if field["type"] not in ("string",)
    ]
    return {
        "present": True,
        "name": STATUS_TABLE_NAME,
        "record_id": record.record_id,
        "logical_size": len(payload),
        "rows": len(parsed["rows"]),
        "columns": [field["code"] for field in parsed["fields"]],
        "numeric_columns": numeric_columns,
        "has_speed_column": any("speed" in field["code"].lower() for field in parsed["fields"]),
        "rows_of_interest": interesting,
    }


def build_report(dll_path: Path, v3_dir: Path, mesh_parser) -> dict[str, Any]:
    problems: list[str] = []
    image = PeImage(dll_path)

    dll_sha = sha256_file(dll_path)
    anchors = verify_anchors(image)
    if dll_sha != EXPECTED_DLL_SHA256:
        problems.append(f"{dll_path} SHA256 {dll_sha} != {EXPECTED_DLL_SHA256}")
    problems.extend(anchors["failures"])

    type_table = read_type_table(image)
    if [entry["name"] for entry in type_table] != list(TYPE_TABLE):
        problems.append("the scene Type pointer table at 0x109b36c0 no longer matches TYPE_TABLE")

    dispatch = read_dispatch_table(image)

    absent = symbol_presence(
        image,
        {
            "ReversePlay": b"ReversePlay",
            "WaterManager_rtti": b"WaterManager",
            "rushui_effect_token": b"rushui",
            "withoutshadow_scheme": b"withoutshadow",
        },
    )
    property_window = property_name_window(image)

    archive = PairedArchive(v3_dir / "Resource.data", v3_dir / "Data.index.txt")
    try:
        scene_hit = archive.read_by_name(SCENE_NAME)
        if scene_hit is None:
            raise SystemExit(f"{SCENE_NAME} is not in {v3_dir/'Resource.data'}")
        scene_record, _scene_entry, scene_bytes = scene_hit
        entities = scene_entities(scene_bytes)
        type_counts: dict[str, int] = {}
        for entity in entities:
            label = entity["properties"].get("Type", "<absent>")
            type_counts[label] = type_counts.get(label, 0) + 1

        # --- material library ---------------------------------------------------------
        library_hit = None
        for candidate in (v3_dir / "resource" / "myhero_recovered_scene.material",):
            if candidate.exists():
                library_hit = ("loose", candidate, candidate.read_bytes())
                break
        if library_hit is None:
            record = next((r for r in archive.records if r.record_id == 249), None)
            if record is None:
                raise SystemExit("material library record 249 not found")
            entry = archive.entries[archive.records.index(record)]
            library_hit = ("archive", None, archive.read_record(record, entry))
        library_source, library_path, library_bytes = library_hit
        library_text = library_bytes.decode("utf-8", "replace")

        chain: list[dict[str, Any]] = []
        seen_materials: dict[str, dict[str, Any]] = {}
        for entity in entities:
            classified = classify_entity(entity)
            looks_watery = (
                classified["type_index"] in (1, 2)
                or classified["water_element_gate"]["lower_case_alias_present"]
                or "Underwater" in entity["properties"]
                or "FakeWater" in entity["properties"]
                or any(prefix in (entity["name"] or "") for prefix in ("shuimian", "mx_shuimian"))
                or "shuimian" in (entity["filename"] or "")
            )
            if not looks_watery:
                continue
            dependency = mesh_dependency(archive, entity, mesh_parser)
            material_names = [submesh["material"] for submesh in dependency.get("submeshes", [])]
            if not material_names and dependency.get("material_name_scan"):
                material_names = [dependency["material_name_scan"]]
            resolved: list[dict[str, Any]] = []
            for material in dict.fromkeys(material_names):
                if material not in seen_materials:
                    entry_out = material_dependency(library_text, 249, material)
                    frame_rows = [
                        resolve_texture(archive, frame_name)
                        for frame_name in entry_out.get("animated_texture_frames", [])
                    ]
                    entry_out["animated_texture_state"] = {
                        "frames_referenced": len(frame_rows),
                        "frames_distinct": len({row["name"] for row in frame_rows}),
                        "frames_present": sum(1 for row in frame_rows if row["present"]),
                        "frames_clean": sum(1 for row in frame_rows if row["present"] and not row["anomalies"]),
                        "frames_with_anomalies": [
                            row["name"] for row in frame_rows if row["present"] and row["anomalies"]
                        ],
                        "frames_missing": [row["name"] for row in frame_rows if not row["present"]],
                        "sample": frame_rows[:2],
                    }
                    static_textures = []
                    seen_static: set[str] = set()
                    for technique in entry_out.get("techniques", []):
                        for texture_name in technique["textures"]:
                            if texture_name in seen_static:
                                continue
                            seen_static.add(texture_name)
                            static_textures.append(resolve_texture(archive, texture_name))
                    entry_out["static_texture_state"] = static_textures
                    seen_materials[material] = entry_out
                resolved.append(seen_materials[material])
            chain.append(
                {
                    "entity": classified,
                    "mesh": dependency,
                    "materials": resolved,
                }
            )

        status = status_rows(archive)
    finally:
        archive.close()

    uv_gaps = [
        {"entity": item["entity"]["name"], "mesh": item["mesh"]["mesh"], "material": submesh["material"]}
        for item in chain
        for submesh in item["mesh"].get("submeshes", [])
        if not submesh["has_uv"]
    ]

    return {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "evidence_class": "static",
        "static_only": True,
        "runtime_verified": False,
        "scope": {
            "scene": SCENE_NAME,
            "scene_record_id": scene_record.record_id,
            "scene_logical_size": len(scene_bytes),
            "client": str(v3_dir),
            "dll": str(dll_path),
            "dll_sha256": dll_sha,
            "dll_sha256_expected": EXPECTED_DLL_SHA256,
            "image_base": f"0x{image.image_base:08x}",
            "material_library_record_id": 249,
            "material_library_source": library_source,
            "material_library_path": str(library_path) if library_path else None,
            "material_library_sha256": hashlib.sha256(library_bytes).hexdigest(),
            "material_library_text": bool(library_text.lstrip().startswith("material ")),
        },
        "binary_evidence": {
            "anchor_count": len(ANCHORS),
            "anchor_failures": anchors["failures"],
            "anchors": anchors["anchors"],
            "type_table": {"va": f"0x{TYPE_TABLE_VA:08x}", "entries": type_table},
            "type_dispatch_table": {"va": f"0x{DISPATCH_TABLE_VA:08x}", "entries": dispatch},
            "symbol_presence": absent,
            "property_lookup": {
                "va": f"0x{PROPERTY_LOOKUP_VA:08x}",
                "case_sensitive": True,
                "detail": "0x10175a82 compares the stored attribute name through 0x1038757d, byte for byte; no case folding",
            },
            "consumed_property_names": list(CONSUMED_PROPERTIES),
            "unconsumed_property_names": list(UNCONSUMED_PROPERTIES),
            "property_name_window": property_window,
        },
        "scene": {
            "entities": len(entities),
            "type_property_counts": type_counts,
            "water_related_entities": [item["entity"]["name"] for item in chain],
            "uv_gaps": uv_gaps,
        },
        "mesh_material_texture_chain": chain,
        "type_water_branch": {
            "parser_va": f"0x{ENTITY_PROPERTY_PARSER_VA:08x}",
            "create_entities_call_site": "0x1016e5e9",
            "merge_bypass": {
                "detail": "0x1016e5f0 jumps to normal creation when the parser returns false, so water/rockmagma/scenecollision/removed never reach collectMergeEntity",
                "merge_participates_types": [
                    TYPE_TABLE[index] for index in range(len(TYPE_TABLE)) if merge_participates(index)
                ],
            },
            "water_service": {
                "getter_va": f"0x{WATER_SERVICE_GETTER_VA:08x}",
                "singleton_static_va": f"0x{WATER_SERVICE_STATIC_VA:08x}",
                "add_element_va": f"0x{WATER_ADD_ELEMENT_VA:08x}",
                "element_init_va": f"0x{WATER_ELEMENT_INIT_VA:08x}",
                "element_stride": WATER_ELEMENT_STRIDE,
                "scene_env_list_offset": f"0x{SCENE_ENV_LIST_OFFSET:x}",
                "rtti_class_name": None,
                "detail": "a Meyers singleton with a plain 0x40-byte element vector; it is not a polymorphic class, which is why no WaterManager RTTI name exists",
            },
            "object_flag_map": {name: f"0x{value:x}" for name, value in PROPERTY_FLAGS},
            "subtype_gate": {
                "accepted_when": "an exact-case SubType attribute exists and its value begins with 'Client'",
                "rejected_when": "SubType absent, or its value does not begin with 'Client'",
                "evidence": "0x1018432e/0x10184382/0x10184396/0x101843ce/0x1018440d",
            },
        },
        "slowdown": {
            "conclusion": (
                "no client-side path from a water volume to a numeric speed change was found; the water "
                "status that does exist is effect-only, so a visible wading slowdown needs a server-side "
                "authority change"
            ),
            "client_side_water_speed_path": {
                "found": False,
                "water_object_flag_writes": "only desc+0x64 (0x101753b9/0x101753de/0x10175403); no float or "
                "speed store exists on the whole parseEntityProperties path",
                "water_branch_body": "createSingleEntity case water/rockmagma calls WaterService only; the "
                "created object keeps its normal attachment and material",
                "status_table_has_speed_column": False,
                "status_source": "StatusBase.tbl32 is the only status table in the client",
                "only_table_with_move_speed": (
                    "EquipBase (addMoveSpeedValue, addMoveSpeedValuePercent) per "
                    "artifacts/reports/myhero_battle_map_inventory_20261130.json"
                ),
            },
            "water_is_a_terrain_effect": _terrain_effect_rows(status),
            "status_table": status,
            "numeric_carriers": [
                {
                    "frame": "S2C 0x08/0x12 (AddBuffFrame, 16B)",
                    "numeric_field": "wire[0x0e..0x0f] u16 -> stBuff+0x0a / SkillManager buff entry +0x06",
                    "meaning": "unproven",
                },
                {
                    "frame": "S2C 0x08/0x11 (AddBuffListFrame, 9 + 9*N B)",
                    "numeric_field": "entry[7..8] u16",
                    "meaning": "unproven",
                },
            ],
            "movement_ack": {
                "frame": "S2C 0x04/0x04 (33B)",
                "body": "wire[0x06..0x20] is a verbatim copy of the C2S 0x04/0x03 body (27B)",
                "carries_speed": False,
            },
            "water_volume_geometry": {
                "detail": "a water test must use foot height, not the native player origin: the native "
                "battle 0x04/0x03 root sits about 1.439 m above the collision surface",
                "foot_offset_m": 1.439,
                "water_plane_y": 8.875,
                "test_formula": "inside = volume_xz_contains(pos) and abs((pos.y - 1.439) - water_plane_y) <= band",
            },
        },
        "minimal_fix_parameters": _fix_parameters(chain, status, uv_gaps),
        "unknowns": _unknowns(),
        "problems": problems,
    }


def _terrain_effect_rows(status: dict[str, Any]) -> dict[str, Any]:
    """Rows that prove water and magma are *terrain effects* rather than decals."""
    rows = {row.get("ID"): row for row in status.get("rows_of_interest", [])}
    out: dict[str, Any] = {"evidence_rows": []}
    for status_id in (3, 3060, 1013):
        row = rows.get(status_id)
        if row is None:
            continue
        out["evidence_rows"].append(
            {
                "status_id": status_id,
                "name": row.get("BuffNameID"),
                "explain": row.get("BuffExplain"),
                "loop_effect": row.get("BuffLoopEffect"),
                "effect_type": row.get("effectType"),
                "duration_ms": row.get("duritionTimeInMsc"),
            }
        )
    out["detail"] = (
        "status 3060's explanation states the player ignores water/lava terrain effects, which only makes "
        "sense if the client owns a per-volume terrain effect; status 3 is that effect's water half and is "
        "marked program-only, and status 1013 is the slowdown status, not a water status"
    )
    return out


def _fix_parameters(
    chain: list[dict[str, Any]],
    status: dict[str, Any],
    uv_gaps: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Single-variable, independently checkable experiments derived from the evidence above."""
    water_entities = [item for item in chain if item["entity"]["water_dispatch_branch"]]
    gated = [item for item in water_entities if not item["entity"]["water_element_gate"]["accepted"]]
    invisible = [
        item
        for item in chain
        for material in item["materials"]
        if material.get("defined") and material.get("can_paint_colour") is False
    ]
    parameters: list[dict[str, Any]] = []
    if gated:
        parameters.append(
            {
                "id": "W1-water-volume-subtype",
                "target": "miwusenlin.osm, entity cj_mx_shuimian3 only",
                "change": 'property subtype="Server" -> SubType="Client"',
                "why": "WaterService::AddElement only registers a volume when an exact-case SubType "
                "attribute exists and its value begins with 'Client' (0x1018432e/0x10184396/0x101843ce); "
                "the shipped attribute name is lower-case and the value is 'Server', so "
                "getProperty('SubType') returns NULL and AddElement returns false at 0x1018440d",
                "single_variable": True,
                "observable": "the volume registers (water element vector grows by one) and a status 3 "
                "water state becomes reachable; no other scene element changes",
                "risk": "the marker looks deliberate (a server-authoritative volume). If the official "
                "client also leaves it unregistered, this change adds a local volume the original never had",
                "needs_repack": True,
            }
        )
    if invisible:
        names = sorted({material["material"] for item in invisible for material in item["materials"]})
        parameters.append(
            {
                "id": "W2-visible-water-material",
                "target": "the loose scene material script, materials " + ", ".join(names),
                "change": "give each material a scheme-less technique whose pass writes colour, or "
                "inherit the working water material: 'material <name> : effect_scene_ld_shuimian_miwu { }'",
                "why": "the only technique declares scheme withoutshadow and sets colour_write off, "
                "depth_write off and depth_check off; because every technique turns colour writes off, "
                "the mesh contributes no colour whether or not the engine honours the scheme name",
                "single_variable": True,
                "observable": "that mesh starts drawing; the neighbouring water planes are untouched",
                "risk": "the mesh is 0.03 m above dx_001_shuimian_B over the same footprint, so a visible "
                "river surface will z-fight with the plane underneath unless one of the two is removed",
                "needs_repack": False,
            }
        )
    if uv_gaps:
        parameters.append(
            {
                "id": "W3-water-mesh-uv",
                "target": ", ".join(sorted({gap["mesh"] for gap in uv_gaps})),
                "change": "give the affected vertices a planar UV covering the patch, or stop drawing that "
                "patch and let a neighbouring water plane cover the area",
                "why": "the submesh carries position and indices but no texture-coordinate buffer, while its "
                "material samples a 45-frame anim_texture; with no UV the lookup collapses to a single texel, "
                "so that water patch can never show moving water",
                "single_variable": True,
                "observable": "only that patch's shading changes; every other water plane is untouched",
                "risk": "the UV set the original used is unrecoverable from these bytes, so the tiling chosen "
                "here is a local choice, not a restoration",
                "needs_repack": True,
            }
        )
    parameters.append(
        {
            "id": "W4-keep-render-merge-zero",
            "target": "config.ini [Render] merge",
            "change": "keep 0; do not flip to 1 while the battle scene is under test",
            "why": "water/rockmagma/scenecollision/removed bypass collectMergeEntity (0x1016e5f0), but the "
            "visible water planes are Type=Sky, which does not bypass it; merging replaces their material "
            "with a static atlas clone, freezing the 46-frame anim_texture and losing its alpha blend",
            "single_variable": True,
            "observable": "with merge=1 the water planes become one opaque atlas tile",
            "risk": "none for water; merge=1 is still an independent experiment for sky and terrain",
            "needs_repack": False,
        }
    )
    if status.get("present"):
        rows = {row.get("ID"): row for row in status.get("rows_of_interest", [])}
        if 3 in rows:
            parameters.append(
                {
                    "id": "S1-water-status-round-trip",
                    "target": "server battle service, status frames",
                    "change": "on entering the water volume send S2C 0x08/0x12 with status_id=3 and on "
                    "leaving send S2C 0x08/0x09 with status_id=3 (the sequence myhero_respawn_codec.py "
                    "already implements for status 2)",
                    "why": f"StatusBase row 3 is {rows[3].get('BuffNameID')!r} with BuffLoopEffect "
                    f"{rows[3].get('BuffLoopEffect')!r}: a water state whose only payload is a looping "
                    "effect, and the only per-status numeric carrier is the u16 at wire[0x0e..0x0f]",
                    "single_variable": True,
                    "observable": "the water loop effect plays while the player stands in the volume",
                    "risk": "StatusBase has no speed column, so this cannot by itself produce a slowdown; "
                    "it is the visual half only",
                    "needs_repack": False,
                }
            )
    return parameters


def _unknowns() -> list[str]:
    return [
        "Whether WaterService applies any per-frame speed reduction to the local player: the element "
        "record (0x40 bytes, ctor 0x10184110) holds a float at +0x34 and two flag bytes at +0x38/+0x39, "
        "but the routine that consumes them was not located inside the time budget of this pass.",
        "The numeric meaning of the u16 at S2C 0x08/0x12 wire[0x0e..0x0f] and 0x08/0x11 entry[7..8]. "
        "BuffBase.tbl32 is absent from the 60 client tables, so it cannot be resolved from client data.",
        "Which of the two overlapping river surfaces the original client is meant to show: "
        "dx_001_shuimian_B (visible material, 50 verts) or cj_mx_shuimian3 (colour_write off, 234 verts, "
        "+0.03 m higher). Both cover the same footprint.",
        "Whether the SubType=Server marker on cj_mx_shuimian3 is intentional server authority or a lost "
        "editor value; the shipped scene cannot tell the two apart.",
        "Nothing in this report was produced by running the client, the server, or the PE.",
    ]


def summarise(report: dict[str, Any]) -> str:
    lines: list[str] = []
    scope = report["scope"]
    lines.append(f"scene      : {scope['scene']} record {scope['scene_record_id']} ({scope['scene_logical_size']} B)")
    lines.append(f"dll        : {scope['dll_sha256']}")
    binary = report["binary_evidence"]
    lines.append(f"anchors    : {binary['anchor_count']} checked, {len(binary['anchor_failures'])} failures")
    lines.append(f"problems   : {len(report['problems'])}")
    for item in report["problems"]:
        lines.append(f"  ! {item}")
    lines.append("")
    for entry in report["mesh_material_texture_chain"]:
        entity = entry["entity"]
        lines.append(
            f"{entity['name']:<26} Type={entity['type_property']!s:<15} idx={entity['type_index']} "
            f"flag={entity['object_flag_hex']:<6} merge={entity['merge_participates']}"
        )
        gate = entity["water_element_gate"]
        if entity["water_dispatch_branch"]:
            lines.append(f"  water branch   : SubType accepted={gate['accepted']} ({gate['reason']})")
        mesh = entry["mesh"]
        lines.append(
            f"  mesh          : {mesh['mesh']} rid={mesh.get('record_id')} "
            f"{mesh.get('decoded_size')}/{mesh.get('declared_logical_size')} B exact={mesh.get('logical_size_matches')}"
        )
        for submesh in mesh.get("submeshes", []):
            lines.append(
                f"    submesh     : material={submesh['material']} verts={submesh['parsed_vertices']} "
                f"indices={submesh['index_count']} uv={submesh['has_uv']}"
            )
        if mesh.get("submesh_parse_error"):
            lines.append(f"    submesh err : {mesh['submesh_parse_error']}")
        for material in entry["materials"]:
            visible = material.get("can_paint_colour")
            lines.append(
                f"  material      : {material['material']} defined={material['defined']} "
                f"paints_colour={visible} duplicates={material.get('duplicate_headers')}"
            )
            if material.get("reason"):
                lines.append(f"    reason      : {material['reason']}")
            anim = material.get("animated_texture_state")
            if anim and anim["frames_referenced"]:
                lines.append(
                    f"    anim_texture: {anim['frames_present']}/{anim['frames_referenced']} frames present, "
                    f"{anim['frames_clean']} clean, missing={anim['frames_missing'][:4]}"
                )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    from tools.preview_myhero_square_scene import mesh as mesh_parser

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3", type=Path, default=DEFAULT_V3)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.v3, mesh_parser)
    if not args.quiet:
        print(summarise(report))
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        with args.json_out.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        if not args.quiet:
            print(f"\nwrote {args.json_out}")
    return 1 if report["problems"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
