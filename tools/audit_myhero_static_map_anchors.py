"""Read original map landmarks without treating model pivots as NPC spawns.

This audit records transforms and byte-backed geometry. Asset-name matches
are spatial candidates only; they do not bind a landmark to an NPC base id.
No game configuration, archive, database or running process is changed.
"""
from __future__ import annotations

import argparse
from collections import Counter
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
from tools.recover_myhero_level_cap import parse_tblx_rows


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def audit(client: Path, scene_name: str, *, archive=None, source_pair=None) -> dict:
    owned_archive = archive is None
    if owned_archive:
        archive = PairedArchive(client / 'Resource.data', client / 'Data.index.txt')
    try:
        hit = archive.read_by_name(scene_name)
        if hit is None:
            raise ValueError('scene is absent from the current paired archive')
        record, _, raw = hit
        scene = ET.fromstring(raw.decode('utf-8-sig'))
        groups = {
            'tower_pillar_name': 'dx_001_tazhu.mesh',
            'round_platform_name': 'dx_001_yuanpan.mesh',
            'throne_floor_name': 'dx_001_wangzuoquyu_floor.mesh',
            'cannon_name': 'cj_huopao.mesh',
            'catapult_name': 'cj_toushepao.mesh',
        }
        landmarks = []
        for entity in scene.findall('entities/entity'):
            filename = entity.get('filename', '')
            category = next((k for k, suffix in groups.items()
                             if filename.endswith(suffix)), None)
            if category is None:
                continue
            model = archive.read_by_name(filename)
            if model is None:
                raise ValueError('landmark mesh is missing: ' + filename)
            points = []
            for sub in mesh(model[2]):
                geometry = sub.get('geometry')
                if geometry is None or 'position' not in geometry:
                    raise ValueError('unsupported landmark geometry: ' + filename)
                points.append(geometry['position'])
            if not points:
                raise ValueError('landmark mesh contains no readable vertices')
            local = np.concatenate(points).astype(np.float64)
            pivot = vector(entity.find('position'), (0, 0, 0))
            scale = vector(entity.find('scale'), (1, 1, 1))
            rot = rotation(entity.find('rotation'))
            world = (local * scale) @ rot.T + pivot
            if not np.isfinite(world).all():
                raise ValueError('non-finite landmark world coordinates')
            low, high = world.min(axis=0), world.max(axis=0)
            landmarks.append(dict(
                entity=entity.get('name'), category=category, filename=filename,
                xml_path="entities/entity[@name=%s]" % repr(entity.get('name')),
                mesh_record_id=model[0].record_id,
                mesh_key=f'{model[0].c0_key_hi:08x}:{model[0].c1_key_lo:08x}',
                mesh_sha256=sha(model[2]), vertex_count=len(world),
                entity_pivot=pivot.tolist(),
                rotation=entity.find('rotation').attrib,
                scale=scale.tolist(), world_aabb=[low.tolist(), high.tolist()],
                world_aabb_center=((low + high) * .5).tolist(),
                pivot_height_above_lowest_mesh_vertex=float(pivot[1] - low[1]),
                npc_base_binding=None, original_npc_spawn_proven=False,
            ))
        shape_counts = Counter()
        for shape in scene.findall('shapes/shape'):
            name = shape.get('name', '')
            kind = ('camera' if name == 'CameraTrack' else
                    'named_spring_trajectory' if name.startswith('Tanhuang_') else
                    'unnamed_line_semantics' if name.startswith('Line') else 'other')
            shape_counts[kind] += 1
        return dict(
            schema_version=1, kind='static_map_landmark_geometry_not_npc_layout',
            scene=scene_name, scene_record_id=record.record_id,
            scene_key=f'{record.c0_key_hi:08x}:{record.c1_key_lo:08x}',
            scene_sha256=sha(raw),
            source_pair=source_pair or {
                name: sha((client / name).read_bytes())
                for name in ('Resource.data', 'Data.index.txt')},
            shape_counts=dict(shape_counts),
            landmark_counts=dict(Counter(x['category'] for x in landmarks)),
            landmarks=landmarks,
            limitations=[
                'Matching a mesh filename is a candidate classification, not an NPC binding.',
                'Entity pivots and AABB centers are not authenticated spawn points.',
                'NPC instance counts and original profession/ore/tree positions remain unresolved.',
                'A named trajectory or camera control point must not be reused as a building position.',
                'No live layout is changed by this audit.',
            ],
        )
    finally:
        if owned_archive:
            archive.close()


def audit_maps(client: Path) -> dict:
    """Deduplicate map variants by their original scene, never by guessed layout."""
    source_pair = {name: sha((client / name).read_bytes())
                   for name in ('Resource.data', 'Data.index.txt')}
    archive = PairedArchive(client / 'Resource.data', client / 'Data.index.txt')
    try:
        hit = archive.read_by_name('GameMap.tbl32')
        if hit is None:
            raise ValueError('GameMap.tbl32 is absent')
        rows = parse_tblx_rows(hit[2])['rows']
        scene_rows = {}
        for row in rows:
            scene_rows.setdefault(row['strFileName'], []).append(row)
        profiles = []
        for filename, variants in scene_rows.items():
            identity = [dict(map_id=x['ID'], mode_type=x['ModeType'], name=x['strName'])
                        for x in variants]
            if archive.read_by_name(filename) is None:
                profiles.append(dict(scene=filename, variants=identity,
                    status='scene_absent', original_npc_layout_proven=False))
                continue
            data = audit(client, filename, archive=archive, source_pair=source_pair)
            # These are exact, shared mesh identities, not a transferable NPC layout.
            data.update(variants=identity, status='static_landmarks_only',
                        original_npc_layout_proven=False)
            profiles.append(data)
        repeated = {}
        for profile in profiles:
            for item in profile.get('landmarks', []):
                repeated.setdefault(item['mesh_sha256'], []).append(
                    dict(scene=profile['scene'], entity=item['entity'],
                         mesh=item['filename'], world_aabb=item['world_aabb']))
        return dict(schema_version=1, kind='all_map_static_landmark_catalog_not_npc_layout',
            source_pair=source_pair, game_map_record_id=hit[0].record_id,
            game_map_sha256=sha(hit[2]), map_rows=len(rows), distinct_scenes=len(profiles),
            missing_scenes=[p['scene'] for p in profiles if p['status']=='scene_absent'],
            profiles=profiles,
            shared_meshes=[dict(mesh_sha256=key, instances=value)
                           for key, value in repeated.items()
                           if len({x['scene'] for x in value}) > 1],
            limitations=[
                'Matching landmarks do not establish original NPC placement or count.',
                'Shared scenes can have different game modes and dynamic NPC rules.',
                'Landmark selection uses only five literal filename suffix families; '
                'an unselected mesh is not evidence of a missing landmark.',
                'All outputs are evidence candidates; none change the live server.',
            ])
    finally:
        archive.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-dir', type=Path,
                        default=ROOT / 'artifacts/myhero_original_baseline_v3')
    parser.add_argument('--scene', default='miwusenlin.osm')
    parser.add_argument('--all-maps', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('refusing to overwrite existing evidence')
    result = audit_maps(args.client_dir) if args.all_maps else audit(args.client_dir, args.scene)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as target:
        json.dump(result, target, ensure_ascii=True, indent=2)
        target.write('\n')
    keys = ('map_rows', 'distinct_scenes', 'missing_scenes') if args.all_maps else (
        'scene', 'shape_counts', 'landmark_counts')
    print(json.dumps({k: result[k] for k in keys}))


if __name__ == '__main__':
    main()
