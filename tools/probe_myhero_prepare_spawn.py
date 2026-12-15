"""Read map 201's local collision triangles and derive a candidate spawn point.

Static geometry evidence only: this does not prove native visibility or original
server spawn policy. Reads the current experimental Resource.data/Data.index pair.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive
from tools.preview_myhero_square_scene import mesh, rotation, vector


def ground_hits(triangles, x: float, z: float) -> list[dict]:
    result = []
    for index, points in enumerate(triangles):
        a, b, c = points[:, [0, 2]]
        u, v, p = b - a, c - a, np.array([x, z]) - a
        determinant = u[0] * v[1] - u[1] * v[0]
        if abs(determinant) < 1e-9:
            continue
        s = (p[0] * v[1] - p[1] * v[0]) / determinant
        t = (u[0] * p[1] - u[1] * p[0]) / determinant
        if s < -1e-7 or t < -1e-7 or s + t > 1 + 1e-7:
            continue
        normal = np.cross(points[1] - points[0], points[2] - points[0])
        normal /= np.linalg.norm(normal)
        if normal[1] < 0.9:
            continue
        height = points[0, 1] + s * (points[1, 1] - points[0, 1]) + t * (points[2, 1] - points[0, 1])
        result.append(dict(triangle=index, world_y=float(height), normal_y=float(normal[1]),
                           barycentric_margin=float(min(1 - s - t, s, t))))
    return result


def probe(client_dir: Path) -> dict:
    archive = PairedArchive(client_dir / 'Resource.data', client_dir / 'Data.index.txt')
    try:
        scene = ET.fromstring(archive.read_by_name('ready_leyuan.osm')[2])
        entity = next(e for e in scene.findall('entities/entity')
                      if e.get('name') == 'Scene_201_collision')
        record, _, raw_mesh = archive.read_by_name(entity.get('filename'))
        assert len(raw_mesh) == record.c3_uncompressed_size
        position = vector(entity.find('position'), (0, 0, 0))
        scale = vector(entity.find('scale'), (1, 1, 1))
        rotate = rotation(entity.find('rotation'))
        triangles = []
        for part in mesh(raw_mesh):
            geometry = part['geometry']
            vertices = geometry['position'].astype(float)
            assert len(vertices) == geometry['declared_vertices']
            assert part['operation'] == 4 and len(part['indices']) % 3 == 0
            assert np.isfinite(vertices).all() and max(part['indices']) < len(vertices)
            world = (vertices * scale) @ rotate.T + position
            triangles.extend(world[part['indices'].reshape(-1, 3)])
        triangles = np.array(triangles)
        at_origin = ground_hits(triangles, 0, 0)
        candidate = ground_hits(triangles, 7, 20)
        assert not at_origin, 'origin now intersects a floor; revisit the previous diagnosis'
        assert len(candidate) == 1 and candidate[0]['barycentric_margin'] > 0.1
        # Also check a small neighbourhood, rather than an isolated edge/vertex.
        for x, z in [(6.5, 19.5), (7.5, 19.5), (6.5, 20.5), (7.5, 20.5)]:
            neighbours = ground_hits(triangles, x, z)
            assert len(neighbours) == 1
            assert abs(neighbours[0]['world_y'] - candidate[0]['world_y']) < 0.01
        return dict(
            kind='static_collision_spawn_candidate', map_id=201,
            collision_mesh=entity.get('filename'), record_id=record.record_id,
            logical_bytes=len(raw_mesh), logical_sha256=hashlib.sha256(raw_mesh).hexdigest(),
            triangle_count=len(triangles), bounds_min=triangles.min(axis=(0, 1)).tolist(),
            bounds_max=triangles.max(axis=(0, 1)).tolist(),
            old_origin_hits=at_origin, candidate_hits=candidate,
            spawn_file=dict(prepare_map_id=201, x=7.0,
                            y=candidate[0]['world_y'] - 1.5, z=20.0),
            height_policy='Compensate verified 04/01 +1.5 bias to place the actor root at the floor; native result still needs verification.',
            review_correction='Square dummy user[8] at (-6.8,1.9,21) is not evidence of PrepareRoom floor height.',
            native_visibility_verified=False, movement_verified=False,
        )
    finally:
        archive.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-dir', type=Path,
                        default=ROOT / 'artifacts/myhero_original_baseline_v3')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = probe(args.client_dir)
    if args.output:
        with args.output.open('x', encoding='utf8') as stream:
            json.dump(result, stream, indent=2)
    print(json.dumps(result, indent=2))
