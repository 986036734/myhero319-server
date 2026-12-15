"""Export verified SceneCollision meshes and walkable spawns for all 18 additional
playable GameMap.tbl32 maps (10 distinct .osm scenes) from pinned v3 archives.

Leaves ``artifacts/runtime/myhero_special_modes_v1/profiles.json`` untouched so
existing special-mode tests and hashes remain invariant; writes sibling
``extra_maps.json`` + shared ``scene_<stem>_collision.json`` files.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.probe_myhero_scene_assets import PairedArchive
from tools.recover_myhero_gather_protocol import V3_DIR
from tools.preview_myhero_square_scene import mesh, rotation, vector
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE

# Exact GameMap.tbl32 rows for the 21 additional playable maps across 13 .osm scenes.
EXTRA_MAPS_SPEC: tuple[tuple[int, int, str, tuple[int, ...], tuple[int, ...], tuple[int, ...]], ...] = (
    # (map_id, mode_type, scene_osm, capacities, time_limits, team_lives)
    (2, 1, "jixiedao.osm", (6, 10), (600, 1200), (0,)),
    (3, 1, "huangjincheng.osm", (6, 10), (600, 1200), (0,)),
    (4, 1, "longbandao.osm", (6, 10), (600, 1200), (0,)),
    (5, 1, "longqundao.osm", (6, 10, 24), (600, 1200), (0,)),
    (6, 1, "jumozhicheng.osm", (6, 10, 24), (600, 1200), (0,)),
    (7, 1, "yingzhigu.osm", (6, 10, 24), (600, 1200), (0,)),
    (8, 1, "dixiacheng.osm", (6, 10, 24), (600, 1200), (0,)),
    (101, 2, "jingjichang.osm", (6, 10), (300, 600), (0,)),
    (102, 2, "bingxuejingjichang.osm", (6, 10), (300, 600), (0,)),
    (103, 2, "dangaoshengyan.osm", (6, 10), (300, 600), (0,)),
    (206, 7, "maliao.osm", (24,), (240, 0), (0,)),
    (502, 8, "jixiedao.osm", (6, 10), (600, 1200), (50, 100, 150)),
    (503, 8, "huangjincheng.osm", (6, 10), (600, 1200), (50, 100, 150)),
    (504, 8, "longbandao.osm", (6, 10), (600, 1200), (50, 100, 150)),
    (505, 8, "longqundao.osm", (6, 10, 24), (600, 1200), (50, 100, 150)),
    (506, 8, "jingjichang.osm", (6, 10), (300, 600), (50, 100, 150)),
    (507, 8, "bingxuejingjichang.osm", (6, 10), (300, 600), (50, 100, 150)),
    (508, 8, "dangaoshengyan.osm", (6, 10), (300, 600), (50, 100, 150)),
    (509, 8, "jumozhicheng.osm", (6, 10), (300, 600), (50, 100, 150)),
    (801, 5, "xinshou.osm", (1,), (300, 0), (0,)),
    (802, 9, "xiaoji.osm", (1,), (300, 0), (0,)),
)


def _walkable_chain(ground: BattleGround, p1: tuple[float, float, float], x2: float, z2: float, steps: int = 4):
    cur = p1
    for i in range(1, steps + 1):
        t = i / steps
        nx = p1[0] + (x2 - p1[0]) * t
        nz = p1[2] + (z2 - p1[2]) * t
        nxt = ground.walk_step(cur, nx, nz)
        if nxt is None:
            return None
        cur = (nx, float(nxt), nz)
    return cur


def _find_spawns(ground: BattleGround, triangles: list) -> tuple[list[float], list[float]]:
    xs = [v[0] for tri in triangles for v in tri]
    ys = [v[1] for tri in triangles for v in tri]
    zs = [v[2] for tri in triangles for v in tri]
    min_x, max_x = int(max(-120, math.floor(min(xs)))), int(min(120, math.ceil(max(xs))))
    min_z, max_z = int(max(-80, math.floor(min(zs)))), int(min(80, math.ceil(max(zs))))
    mid_y = (min(ys) + max(ys)) / 2.0
    vwin = max(60.0, (max(ys) - min(ys)) + 20.0)

    best = None
    for cx in range(min_x, max_x + 1, 3):
        for cz in range(min_z, max_z + 1, 3):
            y1 = ground.height_at(float(cx), float(cz), mid_y, vertical_window=vwin)
            if y1 is None:
                continue
            p1 = (float(cx), float(y1), float(cz))
            # Check bot spawn 6m away along +X or +Z via multi-step walkability
            for dx, dz in ((6.0, 0.0), (0.0, 6.0), (-6.0, 0.0), (0.0, -6.0)):
                p2 = _walkable_chain(ground, p1, cx + dx, cz + dz, steps=4)
                if p2 is None:
                    continue
                # Verify both points pass strict 0.05m vertical_window check
                if ground.height_at(p1[0], p1[2], p1[1], vertical_window=0.05) is None:
                    continue
                if ground.height_at(p2[0], p2[2], p2[1], vertical_window=0.05) is None:
                    continue
                score = abs(cx) + abs(cz)
                if best is None or score < best[0]:
                    best = (score, list(p1), list(p2))
                    break
    if best is None:
        raise ValueError("could not find walkable spawn pair on collision mesh")
    return best[1], best[2]


def main() -> None:
    for name, sha in (
        ("Resource.data", "9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e"),
        ("Data.index.txt", "18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6"),
    ):
        with (V3_DIR / name).open("rb") as f:
            assert hashlib.file_digest(f, "sha256").hexdigest() == sha

    out = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1"
    out.mkdir(parents=True, exist_ok=True)
    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")

    scene_cache: dict[str, dict] = {}
    evidence = []
    try:
        for scene in sorted({row[2] for row in EXTRA_MAPS_SPEC}):
            rec, _, raw = archive.read_by_name(scene)
            root = ET.fromstring(raw.decode("utf-8-sig"))
            triangles = []
            sources = []
            for entity in root.findall("./entities/entity"):
                if not any(p.get("Type") == "SceneCollision" for p in entity.findall("./properties/property")):
                    continue
                fn = entity.get("filename")
                mr, _, mb = archive.read_by_name(fn)
                sources.append(dict(mesh=fn, record_id=mr.record_id, sha256=hashlib.sha256(mb).hexdigest()))
                for sm in mesh(mb):
                    positions = sm["geometry"]["position"]
                    world = (
                        (positions * vector(entity.find("scale"), (1, 1, 1)))
                        @ rotation(entity.find("rotation")).T
                        + vector(entity.find("position"), (0, 0, 0))
                    )
                    indices = sm["indices"]
                    assert sm["operation"] == 4 and len(indices) % 3 == 0
                    assert len(world) == sm["geometry"]["declared_vertices"] and int(indices.max()) < len(world)
                    triangles.extend(world[indices.reshape(-1, 3)].tolist())
            ground = BattleGround(triangles, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
            main_spawn, bot_spawn = _find_spawns(ground, triangles)
            stem = Path(scene).stem
            col_path = out / f"scene_{stem}_collision.json"
            col_data = dict(
                schema_version=1,
                scene=scene,
                scene_record_id=rec.record_id,
                source_meshes=sources,
                coordinate_space="world",
                triangles=triangles,
            )
            col_path.write_text(json.dumps(col_data, separators=(",", ":")), encoding="utf-8")
            col_sha = hashlib.sha256(col_path.read_bytes()).hexdigest()
            scene_cache[scene] = dict(
                scene=scene,
                collision_file=str(col_path),
                collision_sha256=col_sha,
                main_spawn=main_spawn,
                bot_spawn=bot_spawn,
                triangles=len(triangles),
                floor_triangles=len(ground.floor),
                sources=sources,
            )
            evidence.append(
                dict(
                    scene=scene,
                    triangles=len(triangles),
                    floor_triangles=len(ground.floor),
                    main_spawn=main_spawn,
                    bot_spawn=bot_spawn,
                    collision_sha256=col_sha,
                )
            )
            print(f"EXPORTED {scene:24s} tris={len(triangles):5d} floor={len(ground.floor):4d} main={main_spawn} bot={bot_spawn}")
    finally:
        archive.close()

    maps_out = {}
    for map_id, mode_type, scene, caps, times, lives in EXTRA_MAPS_SPEC:
        sc = scene_cache[scene]
        maps_out[str(map_id)] = dict(
            map_id=map_id,
            mode_type=mode_type,
            scene=scene,
            collision_file=sc["collision_file"],
            collision_sha256=sc["collision_sha256"],
            main_spawn=sc["main_spawn"],
            bot_spawn=sc["bot_spawn"],
            capacities=list(caps),
            time_limits=list(times),
            team_lives=list(lives),
            policy="LOCAL_SOLO_COMPATIBILITY_SPAWNS_ON_ORIGINAL_SCENE_COLLISION_NOT_ORIGINAL_SERVER_LAYOUT",
        )

    extra_path = out / "extra_maps.json"
    extra_path.write_text(
        json.dumps(dict(schema_version=1, maps=maps_out), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    report_path = ROOT / "artifacts" / "reports" / "myhero_extra_battle_maps_20261202.json"
    report_path.write_text(
        json.dumps(
            dict(
                extra_maps_file=str(extra_path),
                extra_maps_sha256=hashlib.sha256(extra_path.read_bytes()).hexdigest(),
                map_count=len(maps_out),
                scene_count=len(evidence),
                scenes=evidence,
            ),
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"EXTRA_MAPS_OK: {len(maps_out)} maps across {len(evidence)} scenes -> {extra_path}")


if __name__ == "__main__":
    main()
