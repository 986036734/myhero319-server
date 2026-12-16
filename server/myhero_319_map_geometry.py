"""3.19 Verified Local Map Geometry, Building Mechanisms, Plaintext Physics & Guide Index.

Authoritative data sources (all from `artifacts/myhero_319_baseline/` — [原版已验证]):
1. 34 `resource/Map/*/*.shapes` files (197 3D spline trajectories, 114 `Tanhuang` big springs,
   secret passages, conveyor/camera routes) — reuses `server.myhero_319_world_index._parse_shapes_file`.
2. 34 `resource/Map/*/*.osm` water & hazard entities:
   - 27 `Type=Water` entities (`Server`/`Client`, `FakeWater`, plus periodic tidal wave animation
     on `gongren`, `longbandao`, `longqundao`: AniTime1=10, Height1=2, DelayTime1=10, AniTime2=10, Height2=0, DelayTime2=10).
   - 14 `NoBombProject` zones across 9 maps (bomb projectiles fizzle over these zones).
   - 6 `Underwater` zones across 4 maps.
3. 205 `resource/Building/*/*.osm` mechanism prefabs:
   - 27 `Trigger` buildings (including `chuansongmen/cj_use_chuansongmen.osm` -> NPC `17014`).
   - 9 `CollionForCamp` one-way camp collision prefabs + 2 `CollionForServer` prefabs.
   - 64 `BornPoint` helpers in `Building/longgudilao/cj_use_longgudilao.osm` (`ID=10005`, dungeon box points).
4. `square.osm` 8 functional NPCs (`11011, 11012, 11013, 11015-11019`), `paoku.osm` duplicate `60004` dedup,
   and client-local NPC dedup rules (`GameProcedure.cpp:1386-1394`, `CharacterService.cpp:1021-1058`):
   - Mode 7 / Map 206: client locally pools 150× coin NPC `16008` (`0x3e88`).
   - Mode 17 / Maps 207, 208: client locally pools 300× gem NPCs `40144`/`40145` (`0x9cd0`/`0x9cd1`).
5. `myhero.ini` plaintext physics constants (`[BigSping]`, `[TelescopicBridge]`, `[interval]`,
   `[player]`, `[skill]`, `[tigermachine]`, `[princess1]`, `[bomb]`, `[superbomb]`, `[cake]`)
   and `resource/Guide.xml` out-of-battle guide segments.

Generates & loads a lightweight runtime cache at `artifacts/runtime_319/map_geometry_319.json` so
headless/VPS deployments get identical verified geometry without shipping raw `.osm`/`.mesh` files.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
import re
import xml.etree.ElementTree as ET

import numpy as np

from server.myhero_319_world_index import (
    MAPS_319_DIR,
    _extract_entity_triangles,
    _parse_shapes_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BASELINE_319_DIR = REPO_ROOT / "artifacts/myhero_319_baseline"
BUILDING_319_DIR = BASELINE_319_DIR / "resource/Building"
MYHERO_INI_319 = BASELINE_319_DIR / "myhero.ini"
GUIDE_XML_319 = BASELINE_319_DIR / "resource/Guide.xml"
GEOMETRY_CACHE_319 = REPO_ROOT / "artifacts/runtime_319/map_geometry_319.json"

# [原版已验证] Building prefab -> NpcBase ID hints verified from 3.19 OSM + NpcBase.tbl32
BUILDING_TRIGGER_NPC_HINTS: dict[str, int] = {
    "chuansongmen/cj_use_chuansongmen.osm": 17014,
}

# [原版已验证] Building keys that carry CollionForCamp one-way camp collision
CAMP_COLLISION_KEYWORDS = (
    "diaobao", "tashao", "youdamen", "zuodamen", "bunker", "tower", "gate",
)

# [原版已验证] square.osm functional building NPC IDs (client-local via square.osm)
SQUARE_LOCAL_NPC_IDS = frozenset({11011, 11012, 11013, 11015, 11016, 11017, 11018, 11019})


@dataclass(frozen=True)
class ShapeTrajectory319:
    map_stem: str
    name: str
    kind: str  # "spring" | "passage" | "camera" | "other"
    run_time_sec: float
    point_count: int
    arc_length: float
    start: tuple[float, float, float]
    end: tuple[float, float, float]
    apex_y: float


@dataclass(frozen=True)
class WaterZone319:
    map_stem: str
    entity_name: str
    subtype: str  # "Server" | "Client" | ""
    fake_water: bool
    min_x: float
    max_x: float
    min_z: float
    max_z: float
    base_y: float
    ani_time1: float = 0.0
    height1: float = 0.0
    delay_time1: float = 0.0
    ani_time2: float = 0.0
    height2: float = 0.0
    delay_time2: float = 0.0

    @property
    def is_tidal(self) -> bool:
        return (self.ani_time1 + self.delay_time1 + self.ani_time2 + self.delay_time2) > 0.0 and (
            self.height1 != self.height2
        )

    def effective_y(self, elapsed_sec: float) -> float:
        """[原版已验证] Piecewise-linear tidal water surface height from OSM AniTime/Height/DelayTime."""
        if not self.is_tidal:
            return self.base_y
        t1 = max(0.0, self.ani_time1)
        d1 = max(0.0, self.delay_time1)
        t2 = max(0.0, self.ani_time2)
        d2 = max(0.0, self.delay_time2)
        period = t1 + d1 + t2 + d2
        if period <= 0.0:
            return self.base_y
        phase = elapsed_sec % period
        if phase < t1 and t1 > 0.0:
            frac = phase / t1
            offset = self.height2 + (self.height1 - self.height2) * frac
        elif phase < t1 + d1:
            offset = self.height1
        elif phase < t1 + d1 + t2 and t2 > 0.0:
            frac = (phase - t1 - d1) / t2
            offset = self.height1 + (self.height2 - self.height1) * frac
        else:
            offset = self.height2
        return self.base_y + offset

    def contains_xz(self, x: float, z: float) -> bool:
        return self.min_x <= x <= self.max_x and self.min_z <= z <= self.max_z


@dataclass(frozen=True)
class TaggedZone319:
    map_stem: str
    entity_name: str
    tag: str  # "NoBombProject" | "Underwater"
    min_x: float
    max_x: float
    min_z: float
    max_z: float
    mean_y: float

    def contains_xz(self, x: float, z: float) -> bool:
        return self.min_x <= x <= self.max_x and self.min_z <= z <= self.max_z


@dataclass(frozen=True)
class BuildingTrigger319:
    rel_osm: str
    entity_name: str
    trigger_id: int
    pos: tuple[float, float, float]
    npc_id_hint: int = 0


@dataclass(frozen=True)
class BuildingCampCollision319:
    rel_osm: str
    entity_name: str
    collision_type: str  # "CollionForCamp" | "CollionForServer"
    pos: tuple[float, float, float]


@dataclass(frozen=True)
class BuildingBornPoint319:
    rel_osm: str
    helper_name: str
    born_id: int
    pos: tuple[float, float, float]


@dataclass(frozen=True)
class SquareNpcAnchor319:
    entity_name: str
    npc_id: int
    pos: tuple[float, float, float]
    camera_route: str
    route_in_shapes: bool


@dataclass(frozen=True)
class GuideSegment319:
    segment_id: int
    name: str
    single: int
    first_step_id: int
    key_step_id: int
    step_ids: tuple[int, ...]


def _classify_shape_kind(name: str) -> str:
    low = name.lower()
    if "tanhuang" in low or "spring" in low:
        return "spring"
    if "camera" in low:
        return "camera"
    if any(k in low for k in ("chuansong", "midao", "passage", "route", "path")):
        return "passage"
    return "other"


def _arc_length(pts: tuple[tuple[float, float, float], ...]) -> float:
    if len(pts) < 2:
        return 0.0
    total = 0.0
    for a, b in zip(pts, pts[1:]):
        total += math.sqrt((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2 + (b[2] - a[2]) ** 2)
    return total


def _entity_aabb(osm_path: Path, ent: ET.Element) -> tuple[float, float, float, float, float]:
    """Compute world-space (min_x, max_x, min_z, max_z, mean_y) from entity mesh or fallback position."""
    try:
        tris = _extract_entity_triangles(osm_path, ent)
    except Exception:
        tris = []
    if tris:
        pts = np.asarray(tris, dtype=np.float64).reshape(-1, 3)
        return (
            float(pts[:, 0].min()),
            float(pts[:, 0].max()),
            float(pts[:, 2].min()),
            float(pts[:, 2].max()),
            float(pts[:, 1].mean()),
        )
    pos = ent.find("position")
    px = float(pos.get("x", 0.0)) if pos is not None else 0.0
    py = float(pos.get("y", 0.0)) if pos is not None else 0.0
    pz = float(pos.get("z", 0.0)) if pos is not None else 0.0
    return (px - 5.0, px + 5.0, pz - 5.0, pz + 5.0, py)


def _merge_props(ent: ET.Element) -> dict[str, str]:
    merged: dict[str, str] = {}
    for prop in ent.findall("./properties/property"):
        for k, v in prop.attrib.items():
            merged[k] = v
    return merged


def _parse_myhero_ini(ini_path: Path) -> dict[str, dict[str, float]]:
    """[原版已验证] Parse numeric physics constants from 3.19 myhero.ini."""
    defaults: dict[str, dict[str, float]] = {
        "BigSping": {"Index": -0.74, "Fov": 1.74},
        "TelescopicBridge": {"revPosX": 0.0, "revPosY": 0.0, "revPosZ": -14.965662},
        "interval": {"Keytime": 1000.0, "sitinterval": 3000.0},
        "player": {
            "movespd": 18.0, "jump": 6.0, "bigjump": 10.0, "bigjumpEx": 10.0,
            "CarryDis": 4.0, "HelpCarryDistance": 3.0, "CarryUpTime": 500.0,
            "ThrowAwayTime": 500.0, "StandUpTime": 500.0, "PutDownTime": 200.0,
            "DeathLine": 20.0, "VerticalSpeed": 10.0, "compressedvaule": 0.5,
        },
        "tigermachine": {"EatDis": 6.0},
        "skill": {
            "flygravity": 7.0, "FlyTimeDef": 200.0,
            "sprintSpdRate01": 60.0, "sprintSpdRate02": 33.0, "sprintAttDis": 100.0,
        },
        "princess1": {"throwpower": 13.0, "throwAxaf": 547.0, "flygravity": 18.0, "EatDis": 2.0, "PutDownPositionDist": 1.8},
        "bomb": {"throwpower": 21.0, "throwAxaf": 1047.0, "flygravity": 50.0, "StopTime": 3000.0, "PutDownPositionDist": 1.4},
        "superbomb": {"throwpower": 16.0, "throwAxaf": 1047.0, "flygravity": 21.0, "StopTime": 3000.0, "PutDownPositionDist": 2.0},
        "cake": {"throwpower": 12.0, "throwAxaf": 600.0, "flygravity": 26.0, "PutDownPositionDist": 1.4},
    }
    if not ini_path.is_file():
        return defaults
    wanted = set(defaults.keys())
    cur_sec = ""
    for raw_line in ini_path.read_text(encoding="gb18030", errors="replace").splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur_sec = line[1:-1].strip()
            continue
        if cur_sec in wanted and "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            try:
                defaults[cur_sec][k] = float(v)
            except ValueError:
                pass
    return defaults


def _parse_guide_xml(guide_path: Path) -> list[GuideSegment319]:
    """[原版已验证] Parse out-of-battle guide segments from 3.19 resource/Guide.xml."""
    if not guide_path.is_file():
        return []
    try:
        root = ET.fromstring(guide_path.read_text(encoding="utf-8", errors="replace"))
    except ET.ParseError:
        return []
    out: list[GuideSegment319] = []
    for seg in root.findall("./GuideSegment"):
        try:
            sid = int(seg.get("id", "0"))
        except ValueError:
            continue
        steps = []
        for st in seg.findall("./GuideStep"):
            try:
                steps.append(int(st.get("id", "0")))
            except ValueError:
                pass
        out.append(
            GuideSegment319(
                segment_id=sid,
                name=(seg.get("name") or "").strip(),
                single=int(seg.get("single", "0") or 0),
                first_step_id=int(seg.get("firststepid", "1") or 1),
                key_step_id=int(seg.get("keystepid", "0") or 0),
                step_ids=tuple(steps),
            )
        )
    return out


class MapGeometry319:
    """Unified 3.19 map geometry, spline trajectories, tidal/NoBomb water, building triggers & physics index."""

    def __init__(
        self,
        *,
        maps_dir: Path = MAPS_319_DIR,
        building_dir: Path = BUILDING_319_DIR,
        ini_path: Path = MYHERO_INI_319,
        guide_path: Path = GUIDE_XML_319,
        cache_path: Path = GEOMETRY_CACHE_319,
        force_rebuild: bool = False,
    ):
        self.shapes_by_map: dict[str, list[ShapeTrajectory319]] = {}
        self.waters_by_map: dict[str, list[WaterZone319]] = {}
        self.no_bomb_by_map: dict[str, list[TaggedZone319]] = {}
        self.underwater_by_map: dict[str, list[TaggedZone319]] = {}
        self.building_triggers: list[BuildingTrigger319] = []
        self.building_camp_collisions: list[BuildingCampCollision319] = []
        self.building_born_points: list[BuildingBornPoint319] = []
        self.square_npcs: dict[int, SquareNpcAnchor319] = {}
        self.paoku_pathline_raw_count: int = 0
        self.paoku_pathline_deduped: list[dict[str, object]] = []
        self.physics: dict[str, dict[str, float]] = {}
        self.guide_segments: dict[int, GuideSegment319] = {}
        self.source_mode: str = "cache"

        if not force_rebuild and cache_path.is_file():
            self._load_cache(cache_path)
            return

        if maps_dir.is_dir() and building_dir.is_dir():
            self._build_from_baseline(maps_dir, building_dir, ini_path, guide_path)
            self.source_mode = "baseline"
            if cache_path:
                self.save_cache(cache_path)
        elif cache_path.is_file():
            self._load_cache(cache_path)
        else:
            self.physics = _parse_myhero_ini(ini_path)
            self.source_mode = "defaults"

    def _build_from_baseline(
        self, maps_dir: Path, building_dir: Path, ini_path: Path, guide_path: Path
    ) -> None:
        self.physics = _parse_myhero_ini(ini_path)
        for seg in _parse_guide_xml(guide_path):
            self.guide_segments[seg.segment_id] = seg

        # 1. All 34 Map/*/*.osm & *.shapes (reusing _parse_shapes_file from WorldIndex319)
        square_shape_names: set[str] = set()
        for osm_path in sorted(maps_dir.rglob("*.osm")):
            stem = osm_path.stem
            # 1a. Shapes via reused _parse_shapes_file + RunTime attribute
            parsed_shapes = _parse_shapes_file(osm_path)
            run_times: dict[str, float] = {}
            shapes_path = osm_path.with_suffix(".shapes")
            if shapes_path.is_file():
                try:
                    sroot = ET.fromstring(shapes_path.read_text(encoding="utf-8", errors="replace"))
                    for sh in sroot.findall("./shape"):
                        sname = (sh.get("name") or "").strip()
                        if sname:
                            try:
                                run_times[sname] = float(sh.get("RunTime", "0.0") or 0.0)
                            except ValueError:
                                run_times[sname] = 0.0
                except ET.ParseError:
                    pass
            if stem == "square":
                square_shape_names = set(parsed_shapes.keys())
            traj_list: list[ShapeTrajectory319] = []
            for sname, pts in parsed_shapes.items():
                if not pts:
                    continue
                traj_list.append(
                    ShapeTrajectory319(
                        map_stem=stem,
                        name=sname,
                        kind=_classify_shape_kind(sname),
                        run_time_sec=run_times.get(sname, 0.0),
                        point_count=len(pts),
                        arc_length=round(_arc_length(pts), 4),
                        start=pts[0],
                        end=pts[-1],
                        apex_y=max(p[1] for p in pts),
                    )
                )
            if traj_list:
                self.shapes_by_map[stem] = traj_list

            # 1b. OSM entities: Water, NoBombProject, Underwater, square NPCs, paoku dedup
            tree = ET.parse(osm_path)
            paoku_seen: set[tuple[int, int, int, int]] = set()
            for ent in tree.findall("./entities/entity"):
                props = _merge_props(ent)
                ename = ent.get("name") or ""
                ptype = (props.get("Type") or "").strip()

                if ptype.lower() == "water":
                    min_x, max_x, min_z, max_z, mean_y = _entity_aabb(osm_path, ent)
                    sub = props.get("SubType") or props.get("subtype") or ""
                    wz = WaterZone319(
                        map_stem=stem,
                        entity_name=ename,
                        subtype=sub,
                        fake_water=str(props.get("FakeWater", "0")) == "1",
                        min_x=min_x,
                        max_x=max_x,
                        min_z=min_z,
                        max_z=max_z,
                        base_y=mean_y,
                        ani_time1=float(props.get("AniTime1", 0.0) or 0.0),
                        height1=float(props.get("Height1", 0.0) or 0.0),
                        delay_time1=float(props.get("DelayTime1", 0.0) or 0.0),
                        ani_time2=float(props.get("AniTime2", 0.0) or 0.0),
                        height2=float(props.get("Height2", 0.0) or 0.0),
                        delay_time2=float(props.get("DelayTime2", 0.0) or 0.0),
                    )
                    self.waters_by_map.setdefault(stem, []).append(wz)

                if str(props.get("NoBombProject", "0")) == "1":
                    min_x, max_x, min_z, max_z, mean_y = _entity_aabb(osm_path, ent)
                    self.no_bomb_by_map.setdefault(stem, []).append(
                        TaggedZone319(stem, ename, "NoBombProject", min_x, max_x, min_z, max_z, mean_y)
                    )

                if str(props.get("Underwater", "0")) == "1":
                    min_x, max_x, min_z, max_z, mean_y = _entity_aabb(osm_path, ent)
                    self.underwater_by_map.setdefault(stem, []).append(
                        TaggedZone319(stem, ename, "Underwater", min_x, max_x, min_z, max_z, mean_y)
                    )

                if stem == "square" and "NPCID" in props:
                    nid = int(props["NPCID"])
                    pos_el = ent.find("position")
                    pos = (
                        float(pos_el.get("x", 0.0)) if pos_el is not None else 0.0,
                        float(pos_el.get("y", 0.0)) if pos_el is not None else 0.0,
                        float(pos_el.get("z", 0.0)) if pos_el is not None else 0.0,
                    )
                    croute = props.get("CameraRoute", "")
                    self.square_npcs[nid] = SquareNpcAnchor319(
                        entity_name=ename,
                        npc_id=nid,
                        pos=pos,
                        camera_route=croute,
                        route_in_shapes=(croute in square_shape_names) if croute else False,
                    )

                if stem == "paoku" and ptype == "NPC" and props.get("ID") == "60004":
                    self.paoku_pathline_raw_count += 1
                    pos_el = ent.find("position")
                    px = float(pos_el.get("x", 0.0)) if pos_el is not None else 0.0
                    py = float(pos_el.get("y", 0.0)) if pos_el is not None else 0.0
                    pz = float(pos_el.get("z", 0.0)) if pos_el is not None else 0.0
                    dedup_key = (60004, round(px * 10), round(py * 10), round(pz * 10))
                    if dedup_key not in paoku_seen:
                        paoku_seen.add(dedup_key)
                        self.paoku_pathline_deduped.append(
                            {"entity_name": ename, "npc_id": 60004, "pos": [px, py, pz]}
                        )

        # 2. All 205 Building/*/*.osm prefabs
        for bosm in sorted(building_dir.rglob("*.osm")):
            rel = bosm.relative_to(building_dir).as_posix()
            try:
                btree = ET.parse(bosm)
            except ET.ParseError:
                continue
            for node in btree.findall("./entities/entity") + btree.findall("./helpers/helper"):
                props = _merge_props(node)
                ptype = (props.get("Type") or "").strip()
                nname = node.get("name") or ""
                pos_el = node.find("position")
                pos = (
                    float(pos_el.get("x", 0.0)) if pos_el is not None else 0.0,
                    float(pos_el.get("y", 0.0)) if pos_el is not None else 0.0,
                    float(pos_el.get("z", 0.0)) if pos_el is not None else 0.0,
                )
                if ptype == "Trigger":
                    self.building_triggers.append(
                        BuildingTrigger319(
                            rel_osm=rel,
                            entity_name=nname,
                            trigger_id=int(props.get("ID", 1) or 1),
                            pos=pos,
                            npc_id_hint=BUILDING_TRIGGER_NPC_HINTS.get(rel, 0),
                        )
                    )
                elif ptype in ("CollionForCamp", "CollionForServer"):
                    self.building_camp_collisions.append(
                        BuildingCampCollision319(
                            rel_osm=rel,
                            entity_name=nname,
                            collision_type=ptype,
                            pos=pos,
                        )
                    )
                elif ptype == "BornPoint":
                    self.building_born_points.append(
                        BuildingBornPoint319(
                            rel_osm=rel,
                            helper_name=nname,
                            born_id=int(props.get("ID", 0) or 0),
                            pos=pos,
                        )
                    )

    def save_cache(self, cache_path: Path) -> None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "shapes_by_map": {k: [asdict(x) for x in v] for k, v in self.shapes_by_map.items()},
            "waters_by_map": {k: [asdict(x) for x in v] for k, v in self.waters_by_map.items()},
            "no_bomb_by_map": {k: [asdict(x) for x in v] for k, v in self.no_bomb_by_map.items()},
            "underwater_by_map": {k: [asdict(x) for x in v] for k, v in self.underwater_by_map.items()},
            "building_triggers": [asdict(x) for x in self.building_triggers],
            "building_camp_collisions": [asdict(x) for x in self.building_camp_collisions],
            "building_born_points": [asdict(x) for x in self.building_born_points],
            "square_npcs": {str(k): asdict(v) for k, v in self.square_npcs.items()},
            "paoku_pathline_raw_count": self.paoku_pathline_raw_count,
            "paoku_pathline_deduped": self.paoku_pathline_deduped,
            "physics": self.physics,
            "guide_segments": {str(k): asdict(v) for k, v in self.guide_segments.items()},
        }
        cache_path.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    def _load_cache(self, cache_path: Path) -> None:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        self.shapes_by_map = {
            k: [
                ShapeTrajectory319(
                    map_stem=d["map_stem"], name=d["name"], kind=d["kind"],
                    run_time_sec=float(d["run_time_sec"]), point_count=int(d["point_count"]),
                    arc_length=float(d["arc_length"]),
                    start=tuple(float(c) for c in d["start"]),
                    end=tuple(float(c) for c in d["end"]),
                    apex_y=float(d["apex_y"]),
                )
                for d in v
            ]
            for k, v in raw.get("shapes_by_map", {}).items()
        }
        self.waters_by_map = {
            k: [WaterZone319(**d) for d in v]
            for k, v in raw.get("waters_by_map", {}).items()
        }
        self.no_bomb_by_map = {
            k: [TaggedZone319(**d) for d in v]
            for k, v in raw.get("no_bomb_by_map", {}).items()
        }
        self.underwater_by_map = {
            k: [TaggedZone319(**d) for d in v]
            for k, v in raw.get("underwater_by_map", {}).items()
        }
        self.building_triggers = [
            BuildingTrigger319(
                rel_osm=d["rel_osm"], entity_name=d["entity_name"],
                trigger_id=int(d["trigger_id"]),
                pos=tuple(float(c) for c in d["pos"]),
                npc_id_hint=int(d.get("npc_id_hint", 0)),
            )
            for d in raw.get("building_triggers", [])
        ]
        self.building_camp_collisions = [
            BuildingCampCollision319(
                rel_osm=d["rel_osm"], entity_name=d["entity_name"],
                collision_type=d["collision_type"],
                pos=tuple(float(c) for c in d["pos"]),
            )
            for d in raw.get("building_camp_collisions", [])
        ]
        self.building_born_points = [
            BuildingBornPoint319(
                rel_osm=d["rel_osm"], helper_name=d["helper_name"],
                born_id=int(d["born_id"]),
                pos=tuple(float(c) for c in d["pos"]),
            )
            for d in raw.get("building_born_points", [])
        ]
        self.square_npcs = {
            int(k): SquareNpcAnchor319(
                entity_name=d["entity_name"], npc_id=int(d["npc_id"]),
                pos=tuple(float(c) for c in d["pos"]),
                camera_route=d["camera_route"],
                route_in_shapes=bool(d["route_in_shapes"]),
            )
            for k, v in raw.get("square_npcs", {}).items()
            for d in (v,)
        }
        self.paoku_pathline_raw_count = int(raw.get("paoku_pathline_raw_count", 0))
        self.paoku_pathline_deduped = list(raw.get("paoku_pathline_deduped", []))
        self.physics = raw.get("physics", {})
        self.guide_segments = {
            int(k): GuideSegment319(
                segment_id=int(d["segment_id"]), name=d["name"],
                single=int(d["single"]), first_step_id=int(d["first_step_id"]),
                key_step_id=int(d["key_step_id"]),
                step_ids=tuple(int(s) for s in d["step_ids"]),
            )
            for k, d in raw.get("guide_segments", {}).items()
        }

    # ---- Runtime Gameplay Queries ----

    def big_spring_curve_factor(self, u: float) -> float:
        """[原版已验证] myhero.ini [BigSping]: f(u) = Index*u^2 + Fov*u = -0.74*u^2 + 1.74*u."""
        sec = self.physics.get("BigSping", {})
        a = float(sec.get("Index", -0.74))
        b = float(sec.get("Fov", 1.74))
        u_clamped = max(0.0, min(1.0, float(u)))
        return a * (u_clamped ** 2) + b * u_clamped

    def telescopic_bridge_offset(self) -> tuple[float, float, float]:
        """[原版已验证] myhero.ini [TelescopicBridge] revPos = (0, 0, -14.965662)."""
        sec = self.physics.get("TelescopicBridge", {})
        return (
            float(sec.get("revPosX", 0.0)),
            float(sec.get("revPosY", 0.0)),
            float(sec.get("revPosZ", -14.965662)),
        )

    def small_spring_jump_height(self, mode_type: int = 1) -> float:
        """[原版已验证] myhero.ini [player] bigjump (10.0) / bigjumpEx (10.0 for zombie mode 6)."""
        sec = self.physics.get("player", {})
        return float(sec.get("bigjumpEx" if mode_type == 6 else "bigjump", 10.0))

    def prof_switch_cd_sec(self) -> float:
        """[原版已验证] myhero.ini [interval] Keytime = 1000 ms."""
        return float(self.physics.get("interval", {}).get("Keytime", 1000.0)) / 1000.0

    def sit_heal_interval_sec(self) -> float:
        """[原版已验证] myhero.ini [interval] sitinterval = 3000 ms."""
        return float(self.physics.get("interval", {}).get("sitinterval", 3000.0)) / 1000.0

    def find_nearest_spring(
        self, map_stem: str, x: float, z: float, *, max_dist: float = 9999.0
    ) -> ShapeTrajectory319 | None:
        springs = [s for s in self.shapes_by_map.get(map_stem, ()) if s.kind == "spring"]
        if not springs:
            return None
        best = min(springs, key=lambda s: math.hypot(s.start[0] - x, s.start[2] - z))
        if math.hypot(best.start[0] - x, best.start[2] - z) > max_dist:
            return None
        return best

    def find_nearest_passage(
        self, map_stem: str, x: float, z: float, *, max_dist: float = 9999.0
    ) -> ShapeTrajectory319 | None:
        passages = [s for s in self.shapes_by_map.get(map_stem, ()) if s.kind == "passage"]
        if not passages:
            return None
        best = min(passages, key=lambda s: math.hypot(s.start[0] - x, s.start[2] - z))
        if math.hypot(best.start[0] - x, best.start[2] - z) > max_dist:
            return None
        return best

    def spring_flight_ms(self, traj: ShapeTrajectory319) -> int:
        """Compute flight duration in ms from `.shapes` RunTime or arc length vs `[player] movespd`."""
        if traj.run_time_sec > 0.05:
            return max(300, int(round(traj.run_time_sec * 1000.0)))
        spd = max(8.0, float(self.physics.get("player", {}).get("movespd", 18.0)))
        return max(400, min(4000, int(round((max(6.0, traj.arc_length) / spd) * 1000.0))))

    def check_water_submersion(
        self, map_stem: str, x: float, y: float, z: float, elapsed_sec: float
    ) -> tuple[bool, float | None]:
        """Check all 3.19 OSM `Type=Water` zones (preferring `Server` subtype, evaluating tidal height)."""
        zones = self.waters_by_map.get(map_stem, ())
        if not zones:
            return False, None
        server_zones = [w for w in zones if w.subtype.lower() != "client" and not w.fake_water]
        candidates = server_zones or zones
        for wz in candidates:
            if wz.contains_xz(x, z):
                wy = wz.effective_y(elapsed_sec)
                if y <= wy + 0.8:
                    return True, wy
        return False, None

    def is_no_bomb_zone(self, map_stem: str, x: float, z: float) -> bool:
        """[原版已验证] Check OSM `NoBombProject=1` zones where bomb projectiles cannot land/detonate."""
        return any(z_ent.contains_xz(x, z) for z_ent in self.no_bomb_by_map.get(map_stem, ()))

    def is_underwater_zone(self, map_stem: str, x: float, z: float) -> bool:
        """[原版已验证] Check OSM `Underwater=1` terrain zones."""
        return any(z_ent.contains_xz(x, z) for z_ent in self.underwater_by_map.get(map_stem, ()))

    def can_pass_camp_barrier(self, building_key: str, player_camp: int, building_camp: int) -> bool:
        """[原版已验证] `CollionForCamp` one-way camp collision: friendly camp passes, enemy camp blocked."""
        if building_camp not in (1, 2):
            return True
        low = building_key.lower()
        has_camp_coll = any(k in low for k in CAMP_COLLISION_KEYWORDS) or any(
            c.collision_type == "CollionForCamp" and (low in c.rel_osm.lower() or low in c.entity_name.lower())
            for c in self.building_camp_collisions
        )
        if not has_camp_coll:
            return True
        return player_camp == building_camp

    @staticmethod
    def is_client_local_npc(mode_type: int, map_id: int, base_id: int) -> bool:
        """[原版已验证] GameProcedure.cpp:1386-1394 & CharacterService.cpp:1021-1058 client-local NPC dedup.
        Prevents server `04/05` from duplicate-spawning NPCs that the 3.19 client already creates locally:
        - Mode 7 / Map 206: client pools 150× coin NPC `16008` (`0x3e88`).
        - Mode 17 / Maps 207, 208: client pools 300× gem NPCs `40144`/`40145` (`0x9cd0`/`0x9cd1`).
        - Square (map 0): client creates the 8 functional building NPCs from `square.osm`.
        """
        if (mode_type == 7 or map_id == 206) and base_id == 16008:
            return True
        if mode_type == 17 and map_id in (207, 208) and base_id in (40144, 40145):
            return True
        if map_id == 0 and base_id in SQUARE_LOCAL_NPC_IDS:
            return True
        return False

    def is_valid_guide_segment(self, segment_id: int) -> bool:
        return segment_id in self.guide_segments

    def summary(self) -> dict[str, int]:
        all_shapes = [s for lst in self.shapes_by_map.values() for s in lst]
        all_waters = [w for lst in self.waters_by_map.values() for w in lst]
        return {
            "maps_with_shapes": len(self.shapes_by_map),
            "total_shapes": len(all_shapes),
            "spring_shapes": sum(1 for s in all_shapes if s.kind == "spring"),
            "water_zones": len(all_waters),
            "tidal_water_zones": sum(1 for w in all_waters if w.is_tidal),
            "no_bomb_zones": sum(len(v) for v in self.no_bomb_by_map.values()),
            "underwater_zones": sum(len(v) for v in self.underwater_by_map.values()),
            "building_triggers": len(self.building_triggers),
            "building_camp_collisions": sum(
                1 for c in self.building_camp_collisions if c.collision_type == "CollionForCamp"
            ),
            "building_server_collisions": sum(
                1 for c in self.building_camp_collisions if c.collision_type == "CollionForServer"
            ),
            "building_born_points": len(self.building_born_points),
            "square_npcs": len(self.square_npcs),
            "paoku_pathline_raw": self.paoku_pathline_raw_count,
            "paoku_pathline_deduped": len(self.paoku_pathline_deduped),
            "guide_segments": len(self.guide_segments),
        }


_DEFAULT_MAP_GEOMETRY: MapGeometry319 | None = None


def default_map_geometry319() -> MapGeometry319:
    global _DEFAULT_MAP_GEOMETRY
    if _DEFAULT_MAP_GEOMETRY is None:
        _DEFAULT_MAP_GEOMETRY = MapGeometry319()
    return _DEFAULT_MAP_GEOMETRY


if __name__ == "__main__":
    geom = MapGeometry319(force_rebuild=True)
    print("MAP_GEOMETRY_319 BUILT:", json.dumps(geom.summary(), ensure_ascii=False))
    print("CACHE:", GEOMETRY_CACHE_319, GEOMETRY_CACHE_319.stat().st_size, "bytes")
