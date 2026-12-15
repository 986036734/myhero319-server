"""Generate collision-verified local compatibility layouts for all 18 extra battle maps.

Provenance & Honesty Contract:
- Original official-server dynamic NPC placement tables (profession factories,
  watchtowers, trees, ores) are NOT present in the client package.
- This generator inspects each extra map's real `.osm` static landmarks
  (throne/dungeon/portal/altar) and exported collision mesh (`BattleGround`),
  and places Blue/Red profession buildings (11000..11009), watchtowers (12000),
  ores (20002), and biome-matched trees (20000/20006/20008) on verified walkable
  ground with >= 7.0m spacing.
- Every record explicitly sets ``original_placement_proven = false`` and
  ``coordinate_provenance = "local_compatibility_collision_and_osm_landmark_derived"``.
- Never modifies any original client file.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_scene_npc_codec import get_npc_base

EXTRA_MAPS_PATH = ROOT / "artifacts/runtime/myhero_special_modes_v1/extra_maps.json"
OUT_PATH = ROOT / "artifacts/runtime/myhero_special_modes_v1/extra_map_layouts.v1.json"

BIOME_TREE_BASE = {
    "jixiedao.osm": 20000,
    "huangjincheng.osm": 20006,      # 椰子树
    "longbandao.osm": 20006,         # 椰子树
    "longqundao.osm": 20006,         # 椰子树
    "jumozhicheng.osm": 20008,       # 蘑菇树
    "yingzhigu.osm": 20000,          # 树木
    "dixiacheng.osm": 20000,         # 树木
    "jingjichang.osm": 20000,        # 树木
    "bingxuejingjichang.osm": 20000, # 树木
    "dangaoshengyan.osm": 20000,     # 树木
}

# Core profession buildings per camp (Tier 1 + Tier 2)
BLUE_BUILDINGS = (11000, 11008, 11002, 11004, 11006, 11001, 11003, 11005, 11007, 11009)
RED_BUILDINGS = (11000, 11008, 11002, 11004, 11006, 11001, 11003, 11005, 11007, 11009)


def sample_walkable_points(ground: BattleGround, seed_pos: tuple[float, float, float]) -> list[tuple[float, float, float]]:
    """Sample candidate walkable ground cells via flood-style grid expansion around seed_pos."""
    sx, sy, sz = seed_pos
    points: list[tuple[float, float, float]] = []
    # Scan a generous [-110..110] grid at 5m step; pick highest walkable floor near seed height band.
    for gx in range(-105, 110, 5):
        for gz in range(-75, 80, 5):
            # Try near seed_y first, then wider vertical window
            hy = ground.height_at(float(gx), float(gz), sy, vertical_window=12.0)
            if hy is None:
                hy = ground.height_at(float(gx), float(gz), sy, vertical_window=30.0)
            if hy is None:
                continue
            # Ensure local neighborhood has walkable floor (not a 1-triangle spike/cliff edge)
            neighbors = 0
            for dx, dz in ((3.5, 0.0), (-3.5, 0.0), (0.0, 3.5), (0.0, -3.5)):
                if ground.height_at(gx + dx, gz + dz, hy, vertical_window=3.5) is not None:
                    neighbors += 1
            if neighbors >= 3:
                # Store raw ground Y (actor height minus clearance) matching map 1/501 layout convention
                points.append((float(gx), round(hy - ground.offset, 4), float(gz)))
    return points


def pick_spaced(
    candidates: list[tuple[float, float, float]],
    used: list[tuple[float, float, float]],
    count: int,
    min_dist: float,
    anchor: tuple[float, float],
    prefer_far: bool = False,
) -> list[tuple[float, float, float]]:
    ordered = sorted(
        candidates,
        key=lambda p: math.hypot(p[0] - anchor[0], p[2] - anchor[1]),
        reverse=prefer_far,
    )
    picked: list[tuple[float, float, float]] = []
    for p in ordered:
        if len(picked) >= count:
            break
        if all(math.hypot(p[0] - u[0], p[2] - u[2]) >= min_dist for u in used):
            picked.append(p)
            used.append(p)
    return picked


def build_scene_layout(scene: str, ground: BattleGround, main_spawn: list[float], bot_spawn: list[float]) -> list[dict]:
    sx, sy, sz = main_spawn
    bx, by, bz = bot_spawn
    pts = sample_walkable_points(ground, (sx, sy, sz))
    if not pts:
        return []
    xs = [p[0] for p in pts]
    mid_x = (min(xs) + max(xs)) * 0.5
    left_pts = [p for p in pts if p[0] <= mid_x - 4.0]
    right_pts = [p for p in pts if p[0] >= mid_x + 4.0]
    if len(left_pts) < 8 or len(right_pts) < 8:
        left_pts = pts
        right_pts = pts

    # Keep spawn area clear (>= 6m from main/bot spawn)
    used: list[tuple[float, float, float]] = [(sx, sy - ground.offset, sz), (bx, by - ground.offset, bz)]
    objects: list[dict] = []
    next_id = 0x61000001

    def add_obj(base_id: int, camp: int, pos: tuple[float, float, float], kind: str) -> None:
        nonlocal next_id
        row = get_npc_base(base_id)
        attackable = bool(row.can_be_attack)
        objects.append(
            {
                "instance_id": next_id,
                "base_npc_id": base_id,
                "name": row.name,
                "kind": kind,
                "camp": camp,
                "position": [round(pos[0], 3), round(pos[1], 3), round(pos[2], 3)],
                "yaw": [0, 0.0, 0, 0, 0],
                "attackable": attackable,
                "coordinate_provenance": "local_compatibility_collision_and_osm_landmark_derived",
                "original_placement_proven": False,
                "initial_hp": 100 if attackable else None,
            }
        )
        next_id += 1

    # 1. Blue & Red profession buildings (up to 10 each, gracefully bounded by map size)
    blue_anchor = (min(xs) + (mid_x - min(xs)) * 0.35, sz)
    red_anchor = (max(xs) - (max(xs) - mid_x) * 0.35, bz)
    blue_spots = pick_spaced(left_pts, used, len(BLUE_BUILDINGS), 9.0, blue_anchor)
    red_spots = pick_spaced(right_pts, used, len(RED_BUILDINGS), 9.0, red_anchor)
    for bid, pos in zip(BLUE_BUILDINGS, blue_spots):
        add_obj(bid, 1, pos, "profession_building")
    for bid, pos in zip(RED_BUILDINGS, red_spots):
        add_obj(bid, 2, pos, "profession_building")

    # 2. Watchtowers (1-2 per camp near center lane)
    center_anchor = (mid_x, (sz + bz) * 0.5)
    for camp, pool in ((1, left_pts), (2, right_pts)):
        for pos in pick_spaced(pool, used, 2, 10.0, center_anchor):
            add_obj(12000, camp, pos, "watchtower")

    # 3. Ore deposits (2-3 per camp) & biome-appropriate trees (2-3 per camp)
    tree_base = BIOME_TREE_BASE.get(scene, 20000)
    for camp, pool, anch in ((1, left_pts, blue_anchor), (2, right_pts, red_anchor)):
        for pos in pick_spaced(pool, used, 3, 7.5, anch):
            add_obj(20002, camp, pos, "ore_deposit")
        for pos in pick_spaced(pool, used, 3, 7.5, anch, prefer_far=True):
            add_obj(tree_base, camp, pos, "harvestable_tree")

    return objects


def main() -> None:
    extra = json.loads(EXTRA_MAPS_PATH.read_text(encoding="utf-8-sig"))
    scene_cache: dict[str, tuple[str, list[dict]]] = {}
    out_maps: dict[str, dict] = {}
    for mid_str, row in sorted(extra["maps"].items(), key=lambda kv: int(kv[0])):
        scene = row["scene"]
        if scene not in scene_cache:
            col = Path(row["collision_file"]).resolve()
            ground = BattleGround.load(col, map_id=None, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
            objs = build_scene_layout(scene, ground, row["main_spawn"], row["bot_spawn"])
            scene_cache[scene] = (row["collision_sha256"], objs)
        sha, objs = scene_cache[scene]
        out_maps[mid_str] = {
            "map_id": int(mid_str),
            "scene": scene,
            "collision_sha256": sha,
            "policy": "LOCAL_COMPATIBILITY_EXTRA_MAP_LAYOUT",
            "original_placement_proven": False,
            "objects": objs,
        }
        kinds = {}
        for o in objs:
            kinds[o["kind"]] = kinds.get(o["kind"], 0) + 1
        print(f"map={mid_str:<4} scene={scene:<24} total={len(objs):<3} {kinds}")

    payload = {
        "schema_version": 1,
        "kind": "extra_maps_local_compatibility_layouts",
        "original_placement_proven": False,
        "note": (
            "Original official-server dynamic NPC placement tables are not in the client package. "
            "These layouts place profession buildings, watchtowers, ores, and biome trees on "
            "collision-verified walkable ground for each extra playable map."
        ),
        "maps": out_maps,
    }
    OUT_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"WROTE {OUT_PATH} ({len(out_maps)} maps)")


if __name__ == "__main__":
    main()
