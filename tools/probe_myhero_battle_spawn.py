"""Derive map 1 test positions from the installed scene's collision mesh.

This reads the current experimental archive pair. Geometry and candidate floor
heights are evidence; the positions are local test policy, not official spawns.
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
from tools.probe_myhero_prepare_spawn import ground_hits


def probe(client_dir: Path, *, triangle_output: Path | None = None) -> dict:
    archive = PairedArchive(client_dir / 'Resource.data', client_dir / 'Data.index.txt')
    try:
        scene_record, _, scene_bytes = archive.read_by_name('miwusenlin.osm')
        scene = ET.fromstring(scene_bytes)
        entity = next(e for e in scene.findall('entities/entity')
                      if e.find("properties/property[@Type='SceneCollision']") is not None)
        record, _, raw = archive.read_by_name(entity.get('filename'))
        if len(raw) != record.c3_uncompressed_size:
            raise ValueError('collision mesh decoded length mismatch')
        pos = vector(entity.find('position'), (0, 0, 0))
        scale = vector(entity.find('scale'), (1, 1, 1))
        rot = rotation(entity.find('rotation'))
        triangles = []
        for part in mesh(raw):
            vertices = part['geometry']['position'].astype(float)
            if (part['operation'] != 4 or len(part['indices']) % 3
                    or not np.isfinite(vertices).all()
                    or max(part['indices']) >= len(vertices)):
                raise ValueError('invalid triangle geometry')
            world = (vertices * scale) @ rot.T + pos
            triangles.extend(world[part['indices'].reshape(-1, 3)])
        triangles = np.array(triangles)
        if triangle_output is not None:
            with triangle_output.open('x', encoding='utf8') as stream:
                json.dump(dict(schema_version=1, map_id=1,
                               source_mesh=entity.get('filename'),
                               source_sha256=hashlib.sha256(raw).hexdigest(),
                               coordinate_space='world', triangles=triangles.tolist()), stream)
        candidates = []
        for label, x, z in [('blue_test', -40., 0.), ('red_test', 40., 0.)]:
            centre = ground_hits(triangles, x, z)
            if len(centre) != 1 or centre[0]['barycentric_margin'] < .1:
                raise ValueError('candidate does not have an unambiguous floor')
            neighbours = []
            for dx, dz in [(-1, -1), (-1, 1), (1, -1), (1, 1)]:
                hits = ground_hits(triangles, x + dx, z + dz)
                if len(hits) != 1 or abs(hits[0]['world_y'] - centre[0]['world_y']) > .1:
                    raise ValueError('candidate neighbourhood has a gap or step')
                neighbours.append(dict(x=x + dx, z=z + dz, **hits[0]))
            candidates.append(dict(label=label, x=x, z=z, **centre[0],
                                   neighbours=neighbours))
        return dict(map_id=1, scene='miwusenlin.osm', scene_record=scene_record.record_id,
                    scene_sha256=hashlib.sha256(scene_bytes).hexdigest(),
                    collision_mesh=entity.get('filename'), collision_record=record.record_id,
                    collision_sha256=hashlib.sha256(raw).hexdigest(),
                    collision_entity_position=pos.tolist(), triangle_count=len(triangles),
                    bounds_min=triangles.min(axis=(0, 1)).tolist(),
                    bounds_max=triangles.max(axis=(0, 1)).tolist(),
                    origin_hits=ground_hits(triangles, 0, 0), candidates=candidates,
                    policy='Local test points, not recovered official spawn locations.',
                    wire_y_policy='Apply packet-specific height semantics only after verifying its consumer.',
                    native_visibility_verified=False)
    finally:
        archive.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-dir', type=Path,
                        default=ROOT / 'artifacts/myhero_original_baseline_v3')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--triangle-output', type=Path)
    args = parser.parse_args()
    report = probe(args.client_dir, triangle_output=args.triangle_output)
    if args.output:
        with args.output.open('x', encoding='utf8') as stream:
            json.dump(report, stream, indent=2)
    print(json.dumps(report, indent=2))
