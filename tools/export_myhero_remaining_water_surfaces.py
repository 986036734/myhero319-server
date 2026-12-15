"""Export verified planar water surfaces for the remaining 4 water-bearing scenes:
  - yingzhigu.osm (Map 7)
  - maliao.osm    (Map 206)
  - xinshou.osm   (Map 801)
  - xiaoji.osm    (Map 802)

Extracts horizontal water pool triangles (tri Y span <= 0.35 m) directly from
the pinned v3 Resource.data + Data.index.txt archive, clusters multi-tier pools
into near-planar bands (<= 0.45 m each), validates every sheet through
``WaterSurface.from_triangles``, and updates the 4 candidate environment JSONs
while preserving ``enabled: false`` and leaving ``catalog.json`` invariant.
"""
from __future__ import annotations

import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.probe_myhero_scene_assets import PairedArchive
from tools.preview_myhero_square_scene import mesh, rotation, vector
from tools.recover_myhero_gather_protocol import V3_DIR
from server.myhero_environment import MapEnvironment
from server.myhero_terrain_codec import WaterSurface

SCENE_WATER_MESHES: dict[str, tuple[str, ...]] = {
    "yingzhigu.osm": ("yingzhigucj_zhongjianchishui.mesh", "yingzhigucj_rixishuichangliu.mesh"),
    "maliao.osm": ("maliaodx_shuiyu.mesh", "maliaodx_206_shuiyu02.mesh"),
    "xinshou.osm": ("xinshoudx_801_shuimian.mesh",),
    "xiaoji.osm": ("xiaojidx_802_shuimian.mesh",),
}


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _cluster_planar_triangles(
    triangles: list[list[list[float]]],
    *,
    max_tri_span: float = 0.35,
    max_band_span: float = 0.45,
) -> list[list[list[list[float]]]]:
    """Keep horizontal water triangles and partition them into <=0.45 m planar tiers."""
    horizontal: list[tuple[float, list[list[float]]]] = []
    for tri in triangles:
        ys = [v[1] for v in tri]
        if max(ys) - min(ys) > max_tri_span:
            continue
        ax, az = tri[0][0], tri[0][2]
        bx, bz = tri[1][0], tri[1][2]
        cx, cz = tri[2][0], tri[2][2]
        if abs((bx - ax) * (cz - az) - (cx - ax) * (bz - az)) < 1e-6:
            continue
        horizontal.append((sum(ys) / 3.0, tri))
    horizontal.sort(key=lambda pair: pair[0])
    clusters: list[list[list[list[float]]]] = []
    cur: list[list[list[float]]] = []
    cur_min = 0.0
    for avg_y, tri in horizontal:
        if not cur:
            cur = [tri]
            cur_min = avg_y
        elif avg_y - cur_min <= max_band_span:
            cur.append(tri)
        else:
            clusters.append(cur)
            cur = [tri]
            cur_min = avg_y
    if cur:
        clusters.append(cur)
    return clusters


def main() -> None:
    env_dir = ROOT / "artifacts" / "runtime" / "myhero_map_environment_candidates_v1"
    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        for scene, mesh_names in SCENE_WATER_MESHES.items():
            target_path = env_dir / (Path(scene).stem + ".json")
            item = json.loads(target_path.read_text(encoding="utf-8-sig"))
            rec, _, raw = archive.read_by_name(scene)
            assert _digest(raw) == item["scene_sha256"], f"scene sha mismatch for {scene}"
            tree = ET.fromstring(raw.decode("utf-8-sig"))
            surfaces = []
            for entity in tree.findall("entities/entity"):
                fn = entity.get("filename") or ""
                if fn not in mesh_names:
                    continue
                mh = archive.read_by_name(fn)
                assert mh is not None, f"missing water mesh {fn}"
                scale = vector(entity.find("scale"), (1, 1, 1))
                rot = rotation(entity.find("rotation"))
                pos = vector(entity.find("position"), (0, 0, 0))
                all_tris: list[list[list[float]]] = []
                materials: list[str] = []
                for sub in mesh(mh[2]):
                    geo = sub.get("geometry")
                    if not geo or "position" not in geo or sub["operation"] != 4:
                        continue
                    verts = (geo["position"] * scale) @ rot.T + pos
                    idx = sub["indices"]
                    for n in range(0, len(idx), 3):
                        all_tris.append([verts[int(i)].tolist() for i in idx[n : n + 3]])
                    materials.append(sub["material"])
                clusters = _cluster_planar_triangles(all_tris)
                for tier_idx, cluster in enumerate(clusters):
                    ws = WaterSurface.from_triangles(cluster)
                    tier_name = entity.get("name") if len(clusters) == 1 else f"{entity.get('name')}#tier{tier_idx}"
                    surfaces.append(
                        dict(
                            entity=tier_name,
                            mesh=fn,
                            properties=[p.attrib for p in entity.findall("properties/property")],
                            record_id=mh[0].record_id,
                            mesh_sha256=_digest(mh[2]),
                            materials=materials,
                            plane_y=ws.plane_y,
                            world_triangles=cluster,
                        )
                    )
            assert surfaces, f"no planar water surfaces extracted for {scene}"
            item["water_surfaces"] = surfaces
            item["issues"] = []
            target_path.write_text(json.dumps(item, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
            loaded = MapEnvironment.load(target_path, allow_candidate=True)
            print(
                f"WATER_OK {scene:18s} map_ids={loaded.map_ids} surfaces={len(loaded.surfaces)} "
                f"planes={[round(s.plane_y, 3) for s in loaded.surfaces]}"
            )
    finally:
        archive.close()


if __name__ == "__main__":
    main()
