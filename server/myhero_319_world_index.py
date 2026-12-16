"""Read-only 3.19 34-map OSM collision, water, and static anchor index.

Evidence basis:
- EV-0031: Static building origins in huangjincheng.osm (Blue/Red Thrones & Prisons)
- EV-0034 / GAP-0012: 11/12 shared maps changed SceneCollision triangle counts between 2013 and 3.19
  (e.g., huangjincheng 1680 -> 3076 tris); 2013 collision meshes MUST NOT be reused for 3.19.
- GAP-0001 / UNOB-02: Dynamic profession buildings, watchtowers, ores/trees, and spawns are NOT in
  OSM files and are NOT fabricated here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import struct
from typing import Any
import xml.etree.ElementTree as ET

import numpy as np

from server.myhero_ground import BattleGround
from tools.preview_myhero_square_scene import rotation as _osm_rotation, vector as _osm_vector

ROOT = Path(__file__).resolve().parents[1]
MAPS_319_DIR = ROOT / "artifacts/myhero_319_baseline/resource/Map"
WATER_CACHE_319 = ROOT / "artifacts/runtime_319/water_planes_319.json"
EXPECTED_OSM_COUNT = 34


def _read_geometry_sequential(data: bytes, pos: int) -> tuple[dict[str, Any], int]:
    """Read OGRE M_GEOMETRY (0x5000) sequentially starting at the chunk header offset."""
    tag, _declared_sz = struct.unpack_from("<HI", data, pos)
    if tag != 0x5000:
        raise ValueError(f"Expected M_GEOMETRY 0x5000 at {pos}, got 0x{tag:04x}")
    vcount = struct.unpack_from("<I", data, pos + 6)[0]
    cur = pos + 10
    elements: list[tuple[int, int, int, int, int]] = []
    buffers: dict[int, tuple[int, bytes]] = {}
    end = len(data)
    while cur + 6 <= end:
        ctag, csz = struct.unpack_from("<HI", data, cur)
        if ctag == 0x5100:  # M_GEOMETRY_VERTEX_DECLARATION
            ecur = cur + 6
            eend = min(cur + csz, end)
            while ecur + 6 <= eend:
                etag, esz = struct.unpack_from("<HI", data, ecur)
                if etag == 0x5110 and esz >= 16:
                    elements.append(struct.unpack_from("<5H", data, ecur + 6))
                if esz < 6:
                    break
                ecur += esz
            cur = cur + csz
        elif ctag == 0x5200:  # M_GEOMETRY_VERTEX_BUFFER
            binding, stride = struct.unpack_from("<HH", data, cur + 6)
            dtag, dsz = struct.unpack_from("<HI", data, cur + 10)
            if dtag != 0x5210:
                raise ValueError(f"Expected M_GEOMETRY_VERTEX_BUFFER_DATA 0x5210 at {cur + 10}, got 0x{dtag:04x}")
            raw_start = cur + 16
            raw_len = vcount * stride
            buffers[binding] = (stride, data[raw_start : raw_start + raw_len])
            # Advance by exact byte payload (matches OGRE MeshSerializerImpl::readGeometryVertexBuffer)
            cur = raw_start + raw_len
        else:
            break
    result: dict[str, Any] = {"declared_vertices": vcount}
    for binding, typ, semantic, offset, index in elements:
        if binding not in buffers or typ not in (0, 1, 2, 3):
            continue
        stride, raw = buffers[binding]
        width = typ + 1
        usable = min(vcount, len(raw) // stride) if stride else 0
        if not usable or offset + width * 4 > stride:
            continue
        values = np.ndarray((usable, width), dtype="<f4", buffer=raw, strides=(stride, 4), offset=offset).copy()
        if semantic == 1 and width >= 3:
            result["position"] = values[:, :3]
        elif semantic == 7 and index == 0 and width >= 2:
            result["uv"] = values[:, :2]
    return result, cur


def parse_ogre_mesh_sequential(data: bytes) -> list[dict[str, Any]]:
    """Parse OGRE MeshSerializer_v1.40 sequentially without trusting under-reported outer container sizes.

    Fixes P0 blocker where OgreMax-exported collision meshes (square, renwuxuanze, null) declare an
    M_SUBMESH/M_MESH chunk size 54 bytes shorter than their actual vertex buffer stream.
    """
    if data[:2] != b"\x00\x10":
        raise ValueError("not an Ogre serialized mesh")
    cur = data.index(b"\n", 2) + 1
    end = len(data)
    shared = None
    submeshes: list[dict[str, Any]] = []

    while cur + 6 <= end:
        tag, sz = struct.unpack_from("<HI", data, cur)
        if tag == 0x3000:  # M_MESH: 1-byte skeletallyAnimated flag, then sequential child chunks
            cur += 7
            continue
        if tag == 0x5000:  # Shared M_GEOMETRY
            shared, cur = _read_geometry_sequential(data, cur)
            continue
        if tag == 0x4000:  # M_SUBMESH
            p = cur + 6
            nl = data.index(b"\n", p)
            material = data[p:nl].decode("utf-8", "replace")
            p = nl + 1
            use_shared = data[p] != 0
            num = struct.unpack_from("<I", data, p + 1)[0]
            wide = data[p + 5] != 0
            idx_size = 4 if wide else 2
            p += 6
            indices = np.frombuffer(data, dtype="<u4" if wide else "<u2", count=num, offset=p).astype(np.int32)
            p += num * idx_size
            geom = None
            operation = 4
            # Read submesh child chunks sequentially
            while p + 6 <= end:
                stag, ssz = struct.unpack_from("<HI", data, p)
                if stag == 0x5000:
                    geom, p = _read_geometry_sequential(data, p)
                elif stag == 0x4010:  # M_SUBMESH_OPERATION
                    operation = struct.unpack_from("<H", data, p + 6)[0]
                    p += max(ssz, 8)
                elif stag in (0x4100, 0x4200):  # bone assignments / texture alias
                    if ssz < 6:
                        break
                    p += ssz
                else:
                    break
            submeshes.append({
                "material": material,
                "shared": use_shared,
                "geometry": geom,
                "indices": indices,
                "operation": operation,
            })
            cur = p
            continue
        if sz < 6:
            break
        cur += sz

    for sub in submeshes:
        if sub["shared"]:
            sub["geometry"] = shared
    return submeshes


@dataclass(frozen=True)
class WaterPlane319:
    entity_name: str
    mesh_file: str
    min_x: float
    max_x: float
    min_z: float
    max_z: float
    mean_y: float


@dataclass(frozen=True)
class MapWorldInfo319:
    stem: str
    osm_rel_path: str
    entity_count: int
    collision_entity_count: int
    collision_triangle_count: int
    water_entity_count: int
    water_planes: tuple[WaterPlane319, ...]
    static_anchors: dict[str, tuple[float, float, float]]
    shapes: dict[str, tuple[tuple[float, float, float], ...]] = field(default_factory=dict)


def _extract_entity_triangles(osm_path: Path, ent: ET.Element) -> list[list[list[float]]]:
    mesh_rel = ent.get("filename")
    if not mesh_rel:
        return []
    mesh_path = (osm_path.parent / mesh_rel).resolve(strict=True)
    if osm_path.parent.resolve() not in mesh_path.parents:
        raise ValueError(f"unexpected mesh path outside map directory: {mesh_path}")
    scale = _osm_vector(ent.find("scale"), (1.0, 1.0, 1.0))
    rot = _osm_rotation(ent.find("rotation"))
    pos = _osm_vector(ent.find("position"), (0.0, 0.0, 0.0))
    triangles: list[list[list[float]]] = []
    for section in parse_ogre_mesh_sequential(mesh_path.read_bytes()):
        if section["operation"] != 4 or not section["geometry"] or "position" not in section["geometry"]:
            continue
        scaled = np.asarray(section["geometry"]["position"]) * scale
        world = scaled @ rot.T + pos
        triangles.extend(world[section["indices"].reshape(-1, 3)].tolist())
    return triangles


def _is_water_entity(ent: ET.Element) -> bool:
    name = (ent.get("name") or "").lower()
    fname = (ent.get("filename") or "").lower()
    if "effect_" in name or "pubu" in name or "shuibo" in name or "shuilongtou" in name or "yaoshui" in name:
        return False
    if any(k in name or k in fname for k in ("water", "shuimian", "shuichi", "he_shui")):
        return True
    for prop in ent.findall("./properties/property"):
        if "water" in (prop.get("Type") or "").lower():
            return True
    return False


def _parse_shapes_file(osm_path: Path) -> dict[str, tuple[tuple[float, float, float], ...]]:
    shapes_path = osm_path.with_suffix(".shapes")
    if not shapes_path.is_file():
        return {}
    try:
        root = ET.fromstring(shapes_path.read_text(encoding="utf-8", errors="replace"))
    except ET.ParseError:
        return {}
    out: dict[str, tuple[tuple[float, float, float], ...]] = {}
    for sh in root.findall("./shape"):
        sname = (sh.get("name") or "").strip()
        if not sname:
            continue
        base_pos = _osm_vector(sh.find("position"), (0.0, 0.0, 0.0))
        pts: list[tuple[float, float, float]] = []
        for pt in sh.findall(".//point"):
            px = float(pt.get("x", 0.0)) + base_pos[0]
            py = float(pt.get("y", 0.0)) + base_pos[1]
            pz = float(pt.get("z", 0.0)) + base_pos[2]
            pts.append((px, py, pz))
        if not pts:
            pts.append((float(base_pos[0]), float(base_pos[1]), float(base_pos[2])))
        out[sname] = tuple(pts)
    return out


class WorldIndex319:
    """Full 34-map 3.19 OSM collision, water, and static anchor index."""

    def __init__(self, maps_dir: Path = MAPS_319_DIR):
        self.maps_dir = Path(maps_dir)
        self.osm_paths: dict[str, Path] = {}
        self.maps: dict[str, MapWorldInfo319] = {}
        self._grounds: dict[str, BattleGround] = {}
        self._triangles_cache: dict[str, list[list[list[float]]]] = {}

        if self.maps_dir.is_dir():
            for osm_path in sorted(self.maps_dir.rglob("*.osm")):
                stem = osm_path.stem
                if stem in self.osm_paths:
                    raise ValueError(f"Duplicate 3.19 OSM stem: {stem}")
                self.osm_paths[stem] = osm_path
                self.maps[stem] = self._parse_osm_summary(osm_path)
        elif WATER_CACHE_319.is_file():
            self._load_water_cache(WATER_CACHE_319)

    def _load_water_cache(self, cache_path: Path) -> None:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        for stem, planes in raw.items():
            wps = tuple(
                WaterPlane319(
                    entity_name=str(p["entity_name"]),
                    mesh_file=str(p.get("mesh_file", "")),
                    min_x=float(p["min_x"]),
                    max_x=float(p["max_x"]),
                    min_z=float(p["min_z"]),
                    max_z=float(p["max_z"]),
                    mean_y=float(p["mean_y"]),
                )
                for p in planes
            )
            self.maps[stem] = MapWorldInfo319(
                stem=stem,
                osm_rel_path=f"resource/Map/{stem}/{stem}.osm",
                entity_count=0,
                collision_entity_count=0,
                collision_triangle_count=0,
                water_entity_count=len(wps),
                water_planes=wps,
                static_anchors={},
                shapes={},
            )

    def _parse_osm_summary(self, osm_path: Path) -> MapWorldInfo319:
        tree = ET.parse(osm_path)
        ents = tree.findall("./entities/entity")
        coll_ents = 0
        coll_tris: list[list[list[float]]] = []
        water_planes: list[WaterPlane319] = []
        anchors: dict[str, tuple[float, float, float]] = {}

        for ent in ents:
            name = ent.get("name") or ""
            pos_el = ent.find("position")
            if pos_el is not None and name:
                anchors[name] = (
                    float(pos_el.get("x", 0.0)),
                    float(pos_el.get("y", 0.0)),
                    float(pos_el.get("z", 0.0)),
                )
            is_coll = any(p.get("Type") == "SceneCollision" for p in ent.findall("./properties/property"))
            if is_coll:
                coll_ents += 1
                coll_tris.extend(_extract_entity_triangles(osm_path, ent))
            if _is_water_entity(ent):
                wtris = _extract_entity_triangles(osm_path, ent)
                if wtris:
                    pts = np.asarray(wtris, dtype=np.float64).reshape(-1, 3)
                    water_planes.append(
                        WaterPlane319(
                            entity_name=name,
                            mesh_file=ent.get("filename") or "",
                            min_x=float(pts[:, 0].min()),
                            max_x=float(pts[:, 0].max()),
                            min_z=float(pts[:, 2].min()),
                            max_z=float(pts[:, 2].max()),
                            mean_y=float(pts[:, 1].mean()),
                        )
                    )

        self._triangles_cache[osm_path.stem] = coll_tris
        rel = osm_path.relative_to(self.maps_dir.parent.parent).as_posix()
        return MapWorldInfo319(
            stem=osm_path.stem,
            osm_rel_path=rel,
            entity_count=len(ents),
            collision_entity_count=coll_ents,
            collision_triangle_count=len(coll_tris),
            water_entity_count=len(water_planes),
            water_planes=tuple(water_planes),
            static_anchors=anchors,
            shapes=_parse_shapes_file(osm_path),
        )

    @property
    def map_count(self) -> int:
        return len(self.maps)

    def ground_for(self, map_stem: str) -> BattleGround:
        if map_stem not in self._grounds:
            tris = self._triangles_cache[map_stem]
            self._grounds[map_stem] = BattleGround(tris, actor_height_offset=1.44)
        return self._grounds[map_stem]

    def height_at(
        self,
        map_stem: str,
        x: float,
        z: float,
        y_hint: float,
        *,
        vertical_window: float = 10.0,
    ) -> float | None:
        return self.ground_for(map_stem).height_at(x, z, y_hint, vertical_window=vertical_window)


_CACHED_WATER_INDEX: WorldIndex319 | None = None


def default_water_world_index319() -> WorldIndex319:
    """Fast runtime water-plane index: prefers compact JSON cache (fast on VPS & tests), falls back to full OSM parse."""
    global _CACHED_WATER_INDEX
    if _CACHED_WATER_INDEX is None:
        if WATER_CACHE_319.is_file():
            idx = WorldIndex319.__new__(WorldIndex319)
            idx.maps_dir = MAPS_319_DIR
            idx.osm_paths = {}
            idx.maps = {}
            idx._grounds = {}
            idx._triangles_cache = {}
            idx._load_water_cache(WATER_CACHE_319)
            _CACHED_WATER_INDEX = idx
        else:
            _CACHED_WATER_INDEX = WorldIndex319()
    return _CACHED_WATER_INDEX
