"""Batch B generator: extract 3.19 native water planes, safe 34-map spawns, and
native-coordinate default dynamic layouts for all playable GameMaps.

Evidence policy:
- Water planes, static `.osm` entity anchors, `.shapes` portal/spring curves, and
  `SceneCollision` walkable floor heights are [原版已验证] directly from 3.19 client files.
- Dynamic building/resource/tower/monster slot choices on maps without a hand-tuned `/ed`
  layout are explicitly marked [重构版自定] inside each JSON file and remain fully editable
  via admin `/ed` live commands.
- Hand-tuned `data/maps_319/huangjincheng_id3.json` is preserved untouched.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from server.myhero_319_catalog import default_catalog319
from server.myhero_319_map_editor import DEFAULT_MAPS_DIR, ENTITY_PRESETS
from server.myhero_319_world_index import WATER_CACHE_319, WorldIndex319

ROOT = Path(__file__).resolve().parents[1]
SCENE_STARTS_PATH = ROOT / "artifacts/runtime_319/scene_starts.json"

# Profession building rotation for balanced 5-per-side or arena layouts
BLUE_RED_BUILDINGS = ("worker", "warrior", "archer", "fire", "priest", "bomb", "knight", "gunner", "ice", "dark")


def _floor_points_from_ground(ground) -> list[tuple[float, float, float]]:
    """Extract centroid (x, y, z) of every walkable floor triangle in a BattleGround."""
    pts: list[tuple[float, float, float]] = []
    for idx in ground.floor:
        a, b, c = ground.triangles[idx]
        cx = (a[0] + b[0] + c[0]) / 3.0
        cy = (a[1] + b[1] + c[1]) / 3.0
        cz = (a[2] + b[2] + c[2]) / 3.0
        if abs(cx) <= 450.0 and abs(cz) <= 450.0 and -200.0 <= cy <= 300.0:
            pts.append((cx, cy, cz))
    return pts


def _is_above_water(x: float, y: float, z: float, water_planes) -> bool:
    for wp in water_planes:
        if wp.min_x <= x <= wp.max_x and wp.min_z <= z <= wp.max_z and y <= wp.mean_y + 0.8:
            return False
    return True


def _snap_to_floor(
    ground,
    floor_pts: list[tuple[float, float, float]],
    tx: float,
    tz: float,
    y_hint: float | None = None,
    water_planes=(),
) -> tuple[float, float, float]:
    """Snap (tx, tz) onto the nearest solid walkable floor triangle, preferring dry ground."""
    if y_hint is not None:
        h = ground.height_at(tx, tz, y_hint, vertical_window=25.0)
        if h is not None and _is_above_water(tx, h, tz, water_planes):
            return (round(tx, 3), round(h, 3), round(tz, 3))
    # Search nearest walkable floor centroid (dry first, then any walkable)
    best_dry: tuple[float, tuple[float, float, float]] | None = None
    best_any: tuple[float, tuple[float, float, float]] | None = None
    for px, py, pz in floor_pts:
        d2 = (px - tx) ** 2 + (pz - tz) ** 2
        if best_any is None or d2 < best_any[0]:
            best_any = (d2, (px, py, pz))
        if _is_above_water(px, py, pz, water_planes):
            if best_dry is None or d2 < best_dry[0]:
                best_dry = (d2, (px, py, pz))
    chosen = (best_dry or best_any)[1]
    h = ground.height_at(chosen[0], chosen[2], chosen[1] + 1.44, vertical_window=6.0)
    final_y = h if h is not None else (chosen[1] + 1.44)
    return (round(chosen[0], 3), round(final_y, 3), round(chosen[2], 3))


def _pick_spread_spawns(
    ground,
    floor_pts: list[tuple[float, float, float]],
    water_planes,
    *,
    count: int = 12,
    anchor_blue: tuple[float, float, float] | None = None,
    anchor_red: tuple[float, float, float] | None = None,
) -> list[list[float]]:
    """Build `count` alternating Blue/Red safe spawn points strictly on solid dry floor triangles."""
    if not floor_pts:
        return [[round(-6.0 + (i % 6) * 2.4, 3), 10.0, round(-4.0 + (i // 6) * 2.4, 3)] for i in range(count)]
    dry = [p for p in floor_pts if _is_above_water(p[0], p[1], p[2], water_planes)] or floor_pts
    xs = sorted(p[0] for p in dry)
    zs = sorted(p[2] for p in dry)
    mid_z = zs[len(zs) // 2]
    x_lo = xs[max(0, int(len(xs) * 0.12))]
    x_hi = xs[min(len(xs) - 1, int(len(xs) * 0.88))]

    bx, by, bz = anchor_blue if anchor_blue else _snap_to_floor(ground, dry, x_lo, mid_z, None, water_planes)
    rx, ry, rz = anchor_red if anchor_red else _snap_to_floor(ground, dry, x_hi, mid_z, None, water_planes)

    pts: list[list[float]] = []
    for i in range(count):
        side = i % 2  # 0=Blue, 1=Red
        ring = i // 2
        angle = ring * 1.15
        rad = 0.0 if ring == 0 else min(8.0, 2.2 + (ring // 3) * 2.0)
        cx, cy, cz = (bx, by, bz) if side == 0 else (rx, ry, rz)
        tx = cx + math.cos(angle) * rad
        tz = cz + math.sin(angle) * rad
        sx, sy, sz = _snap_to_floor(ground, dry, tx, tz, cy, water_planes)
        pts.append([sx, sy, sz])
    return pts


def _extract_osm_markers(info) -> dict[str, list[tuple[str, tuple[float, float, float]]]]:
    buckets: dict[str, list[tuple[str, tuple[float, float, float]]]] = {
        "wuqijia": [], "tanhuang": [], "chuansong": [], "yaoshuitai": [],
        "junqi": [], "born": [], "baoxiang": [], "qiao": [],
    }
    for name, pos in info.static_anchors.items():
        nl = name.lower()
        if "wuqijia" in nl or "bingqiku" in nl:
            buckets["wuqijia"].append((name, pos))
        elif "tanhuang" in nl:
            buckets["tanhuang"].append((name, pos))
        elif "chuansong" in nl:
            buckets["chuansong"].append((name, pos))
        elif "yaoshuitai" in nl:
            buckets["yaoshuitai"].append((name, pos))
        elif "chengmenjunqi" in nl or "throne" in nl:
            buckets["junqi"].append((name, pos))
        elif "born" in nl or "birth" in nl:
            buckets["born"].append((name, pos))
        elif "baoxiang" in nl:
            buckets["baoxiang"].append((name, pos))
        elif "qiao" in nl:
            buckets["qiao"].append((name, pos))
    return buckets


def _make_entity(eid: int, preset_key: str, camp: int, pos: tuple[float, float, float], *, pair_id: int = 0) -> dict[str, Any]:
    pr = ENTITY_PRESETS[preset_key]
    ent: dict[str, Any] = {
        "id": eid,
        "kind": pr["kind"],
        "base_id": int(pr["base_id"]),
        "camp": camp,
        "x": round(pos[0], 3),
        "y": round(pos[1], 3),
        "z": round(pos[2], 3),
        "hp": int(pr["hp"]),
    }
    if pr.get("weapon_item_id"):
        ent["weapon_item_id"] = int(pr["weapon_item_id"])
    if pair_id:
        ent["pair_id"] = pair_id
    return ent


def build_layout_for_map(
    map_row: dict[str, Any],
    info,
    ground,
    floor_pts: list[tuple[float, float, float]],
    spawns: list[list[float]],
    maya_ref: dict[str, Any] | None,
) -> dict[str, Any]:
    mid = int(map_row["ID"])
    mname = str(map_row.get("strName") or f"Map_{mid}")
    osm_file = str(map_row.get("strFileName") or "null.osm")
    mode = int(map_row.get("ModeType") or 1)
    stem = Path(osm_file).stem

    # Reuse hand-verified Maya layout for alternate Maya map IDs (503 TeamPK, 808/809 Challenge)
    if stem == "huangjincheng" and maya_ref is not None and mid != 3:
        ents = [dict(e) for e in maya_ref["entities"] if (mode == 1 or e.get("kind") != "princess")]
        return {
            "schema_version": 1,
            "map_id": mid,
            "map_name": mname,
            "osm_file": osm_file,
            "mode_type": mode,
            "provenance": {
                "camp_anchors": "[原版已验证] huangjincheng.osm 蓝红王座与监牢坐标",
                "dynamic_entities": "[重构版自定] 复用玛雅基准布点（可由管理员 /ed 实时调整）",
            },
            "camp_anchors": dict(maya_ref.get("camp_anchors", {})),
            "entities": ents,
        }

    dry = [p for p in floor_pts if _is_above_water(p[0], p[1], p[2], info.water_planes)] or floor_pts
    blue_base = tuple(spawns[0]) if spawns else (-25.0, 10.0, 0.0)
    red_base = tuple(spawns[1]) if len(spawns) > 1 else (25.0, 10.0, 0.0)
    mid_x = (blue_base[0] + red_base[0]) * 0.5
    mid_z = (blue_base[2] + red_base[2]) * 0.5
    center_pt = _snap_to_floor(ground, dry, mid_x, mid_z, (blue_base[1] + red_base[1]) * 0.5, info.water_planes)

    markers = _extract_osm_markers(info)
    entities: list[dict[str, Any]] = []
    eid = 5001

    def add(preset: str, camp: int, tx: float, tz: float, yh: float | None = None, *, pair_id: int = 0) -> int:
        nonlocal eid
        pos = _snap_to_floor(ground, dry, tx, tz, yh, info.water_planes)
        entities.append(_make_entity(eid, preset, camp, pos, pair_id=pair_id))
        cur = eid
        eid += 1
        return cur

    # 1. Native .shapes portals (`chuansong_line*`) -> paired portals (17014)
    for sname, pts in sorted(info.shapes.items()):
        if "chuansong" in sname.lower() and len(pts) >= 2:
            p_start = _snap_to_floor(ground, dry, pts[0][0], pts[0][2], pts[0][1], info.water_planes)
            p_end = _snap_to_floor(ground, dry, pts[-1][0], pts[-1][2], pts[-1][1], info.water_planes)
            id_a, id_b = eid, eid + 1
            entities.append(_make_entity(id_a, "portal", 0, p_start, pair_id=id_b))
            entities.append(_make_entity(id_b, "portal", 0, p_end, pair_id=id_a))
            eid += 2

    # 2. Native .shapes or .osm springs (`Tanhuang_*`) -> springs (17005 / 17020)
    spring_added = 0
    seen_spring_xz: list[tuple[float, float]] = []
    for sname, pts in sorted(info.shapes.items()):
        if "tanhuang" in sname.lower() and pts:
            sx, sy, sz = pts[0]
            if any(math.hypot(sx - ox, sz - oz) < 6.0 for ox, oz in seen_spring_xz):
                continue
            seen_spring_xz.append((sx, sz))
            sp_preset = "spring"
            add(sp_preset, 0, sx, sz, sy)
            spring_added += 1
            if spring_added >= 6:
                break
    if spring_added == 0:
        for _nm, (sx, sy, sz) in markers["tanhuang"][:4]:
            add("spring", 0, sx, sz, sy)
            spring_added += 1

    # 3. Mode-specific structures
    dx_sign = 1.0 if red_base[0] >= blue_base[0] else -1.0
    if mode in (1, 8, 10):  # Save Princess (1), TeamPK (8), Challenge PvP (10)
        # 5 profession weapon buildings per side near Blue & Red bases (anchored to wuqijia if present)
        for idx, bkey in enumerate(("worker", "warrior", "archer", "fire", "priest")):
            off_z = (idx - 2) * 5.5
            add(bkey, 1, blue_base[0] + dx_sign * 9.0, blue_base[2] + off_z, blue_base[1])
            add(bkey, 2, red_base[0] - dx_sign * 9.0, red_base[2] + off_z, red_base[1])
        # Second-tier buildings slightly further forward
        for idx, bkey in enumerate(("bomb", "knight", "gunner", "ice", "dark")):
            off_z = (idx - 2) * 6.0
            add(bkey, 1, blue_base[0] + dx_sign * 16.0, blue_base[2] + off_z, blue_base[1])
            add(bkey, 2, red_base[0] - dx_sign * 16.0, red_base[2] + off_z, red_base[1])
        # 3 watchtowers (Blue front, Center, Red front)
        add("tower", 0, center_pt[0], center_pt[2], center_pt[1])
        add("tower", 0, (blue_base[0] + center_pt[0]) * 0.5, center_pt[2] - 8.0, center_pt[1])
        add("tower", 0, (red_base[0] + center_pt[0]) * 0.5, center_pt[2] + 8.0, center_pt[1])
        # Neutral trees & ores (4 trees, 4 ores)
        for ox, oz in ((-14, -12), (-14, 12), (14, -12), (14, 12)):
            add("tree", 0, center_pt[0] + ox, center_pt[2] + oz, center_pt[1])
        for ox, oz in ((-8, -16), (-8, 16), (8, -16), (8, 16)):
            add("ore", 0, center_pt[0] + ox, center_pt[2] + oz, center_pt[1])
        # Princesses for Mode 1
        if mode == 1:
            add("princess", 1, blue_base[0] - dx_sign * 4.0, blue_base[2], blue_base[1])
            add("princess", 2, red_base[0] + dx_sign * 4.0, red_base[2], red_base[1])

    elif mode == 2:  # FreePK Arena
        for idx, bkey in enumerate(("warrior", "archer", "fire", "bomb", "knight", "priest")):
            ang = idx * (math.tau / 6.0)
            add(bkey, 0, center_pt[0] + math.cos(ang) * 14.0, center_pt[2] + math.sin(ang) * 14.0, center_pt[1])
        add("tower", 0, center_pt[0], center_pt[2], center_pt[1])
        add("box", 0, center_pt[0] + 6.0, center_pt[2], center_pt[1])
        add("box", 0, center_pt[0] - 6.0, center_pt[2], center_pt[1])

    elif mode == 6:  # Zombie Mode
        for idx, bkey in enumerate(("gunner", "archer", "fire", "ice", "bomb", "priest")):
            ang = idx * (math.tau / 6.0)
            add(bkey, 1, center_pt[0] + math.cos(ang) * 12.0, center_pt[2] + math.sin(ang) * 12.0, center_pt[1])
        for ox, oz in ((-18, 0), (18, 0), (0, -14), (0, 14)):
            add("box", 0, center_pt[0] + ox, center_pt[2] + oz, center_pt[1])

    elif mode in (7, 17):  # GrabGold / Gift Mode
        for idx, bkey in enumerate(("warrior", "archer", "bomb", "fire")):
            ang = idx * (math.tau / 4.0)
            add(bkey, 0, center_pt[0] + math.cos(ang) * 16.0, center_pt[2] + math.sin(ang) * 16.0, center_pt[1])
        for idx in range(6):
            ang = idx * (math.tau / 6.0)
            add("gold", 0, center_pt[0] + math.cos(ang) * 9.0, center_pt[2] + math.sin(ang) * 9.0, center_pt[1])
        add("box", 0, center_pt[0], center_pt[2], center_pt[1])

    elif mode == 14:  # Race / Parkour
        for idx, bkey in enumerate(("worker", "knight")):
            add(bkey, 0, blue_base[0] + (idx + 1) * 4.0, blue_base[2], blue_base[1])
        add("box", 0, center_pt[0], center_pt[2], center_pt[1])

    elif mode in (15, 16):  # Pirate Invasion / Elemental Throne PVE Expedition
        for idx, bkey in enumerate(("warrior", "archer", "fire", "priest", "bomb", "gunner")):
            off_z = (idx - 2.5) * 4.5
            add(bkey, 1, blue_base[0] + 6.0, blue_base[2] + off_z, blue_base[1])
        add("tower", 1, blue_base[0] + 12.0, blue_base[2], blue_base[1])
        # Enemy PVE wave monsters & boss toward red/far side
        for idx in range(5):
            off_z = (idx - 2) * 5.0
            add("monster", 2, red_base[0] - 4.0, red_base[2] + off_z, red_base[1])
        add("boss", 2, red_base[0], red_base[2], red_base[1])

    else:  # Guide / Tutorial / Rest / Other (5, 9, 11, 12, 13)
        for idx, bkey in enumerate(("worker", "warrior", "archer", "fire", "priest")):
            add(bkey, 1, center_pt[0] + (idx - 2) * 5.0, center_pt[2] - 6.0, center_pt[1])
        add("tree", 0, center_pt[0] - 8.0, center_pt[2] + 6.0, center_pt[1])
        add("ore", 0, center_pt[0] + 8.0, center_pt[2] + 6.0, center_pt[1])
        add("tower", 0, center_pt[0], center_pt[2] + 8.0, center_pt[1])

    # Camp anchors (for princess return & throne logic)
    camp_anchors = {
        "blue_throne": [round(blue_base[0], 3), round(blue_base[1], 3), round(blue_base[2], 3)],
        "red_throne": [round(red_base[0], 3), round(red_base[1], 3), round(red_base[2], 3)],
        "blue_prison": [round(blue_base[0] + dx_sign * 4.0, 3), round(blue_base[1], 3), round(blue_base[2], 3)],
        "red_prison": [round(red_base[0] - dx_sign * 4.0, 3), round(red_base[1], 3), round(red_base[2], 3)],
    }
    return {
        "schema_version": 1,
        "map_id": mid,
        "map_name": mname,
        "osm_file": osm_file,
        "mode_type": mode,
        "provenance": {
            "collision_and_water": f"[原版已验证] 来自 3.19 {osm_file} SceneCollision 与水体/曲线 (.shapes)",
            "dynamic_entities": "[重构版自定] 基于 3.19 碰撞地面与原生点位生成的默认布点（可用 /ed 实时修改）",
        },
        "camp_anchors": camp_anchors,
        "entities": entities,
    }


def main() -> None:
    wi = WorldIndex319()
    cat = default_catalog319()
    gmaps = cat.tables["GameMap"]["rows"]

    # 1. Export compact water_planes_319.json for fast VPS/runtime use
    water_export: dict[str, list[dict[str, Any]]] = {}
    total_wp = 0
    for stem, info in sorted(wi.maps.items()):
        planes = [
            {
                "entity_name": wp.entity_name,
                "mesh_file": wp.mesh_file,
                "min_x": round(wp.min_x, 3),
                "max_x": round(wp.max_x, 3),
                "min_z": round(wp.min_z, 3),
                "max_z": round(wp.max_z, 3),
                "mean_y": round(wp.mean_y, 3),
            }
            for wp in info.water_planes
        ]
        if planes:
            water_export[stem] = planes
            total_wp += len(planes)
    WATER_CACHE_319.parent.mkdir(parents=True, exist_ok=True)
    WATER_CACHE_319.write_text(json.dumps(water_export, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {WATER_CACHE_319} ({len(water_export)} maps with {total_wp} water planes)")

    # 2. Load & complete scene_starts.json for ALL 34 maps
    starts: dict[str, list[list[float]]] = json.loads(SCENE_STARTS_PATH.read_text(encoding="utf-8"))
    floor_cache: dict[str, tuple[Any, list[tuple[float, float, float]]]] = {}
    added_starts = 0
    for stem, info in sorted(wi.maps.items()):
        ground = wi.ground_for(stem)
        fpts = _floor_points_from_ground(ground)
        floor_cache[stem] = (ground, fpts)
        if stem not in starts or not starts[stem]:
            # Prefer native bornquyu / wuqijia anchors if available
            mk = _extract_osm_markers(info)
            a_blue = a_red = None
            if len(mk["wuqijia"]) >= 2:
                pts_w = sorted((p for _, p in mk["wuqijia"]), key=lambda t: t[0])
                a_blue, a_red = pts_w[0], pts_w[-1]
            elif mk["born"]:
                a_blue = mk["born"][0][1]
            starts[stem] = _pick_spread_spawns(
                ground, fpts, info.water_planes, count=12, anchor_blue=a_blue, anchor_red=a_red
            )
            added_starts += 1
        else:
            # Verify every existing spawn sits on real solid floor (snap any off-cliff point!)
            fixed_pts = []
            for pt in starts[stem]:
                h = ground.height_at(pt[0], pt[2], pt[1], vertical_window=12.0)
                if h is None and fpts:
                    sx, sy, sz = _snap_to_floor(ground, fpts, pt[0], pt[2], pt[1], info.water_planes)
                    fixed_pts.append([sx, sy, sz])
                else:
                    fixed_pts.append(pt)
            starts[stem] = fixed_pts
    SCENE_STARTS_PATH.write_text(json.dumps(starts, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Updated {SCENE_STARTS_PATH}: total {len(starts)} maps (+{added_starts} newly generated)")

    # 3. Generate per-map layouts under data/maps_319/ for all playable maps (preserve huangjincheng_id3.json!)
    DEFAULT_MAPS_DIR.mkdir(parents=True, exist_ok=True)
    maya_path = DEFAULT_MAPS_DIR / "huangjincheng_id3.json"
    maya_ref = json.loads(maya_path.read_text(encoding="utf-8")) if maya_path.is_file() else None
    written = 0
    for r in gmaps:
        mid = int(r["ID"])
        osm_file = str(r.get("strFileName") or "").strip()
        mode = int(r.get("ModeType") or 0)
        stem = Path(osm_file).stem
        if stem in ("null", "ready_leyuan", "ready2_leyuan", "ready3_match", "rest_cake") or mode in (3, 4):
            continue
        out_path = DEFAULT_MAPS_DIR / f"{stem}_id{mid}.json"
        if mid == 3 and out_path.is_file():
            continue  # Preserve hand-verified Maya ID 3
        info = wi.maps.get(stem)
        if info is None:
            continue
        ground, fpts = floor_cache[stem]
        layout = build_layout_for_map(r, info, ground, fpts, starts.get(stem, []), maya_ref)
        out_path.write_text(json.dumps(layout, ensure_ascii=False, indent=2), encoding="utf-8")
        written += 1
    print(f"Generated {written} playable map layouts in {DEFAULT_MAPS_DIR} (preserved huangjincheng_id3.json)")


if __name__ == "__main__":
    main()
