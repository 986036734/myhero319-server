"""Read a copied archive, keep NPC, scene-object and helper IDs separate, and check terrain."""
from pathlib import Path
from collections import Counter, defaultdict
import argparse
import csv
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.audit_myhero_wave31 import PairedArchive, decode, parse_tblx_rows
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_special_mode_assets import SpecialModeAssets

POINT_GROUPS = {10001: 'red_spawn_10001', 10002: 'blue_spawn_10002',
                10005: 'center_box_10005', 10006: 'box_rolepoint_10006'}
NPC_IDS = (16005, 16006, 16007, 16008, 16009, 16016)


def born_points(root):
    for helper in root.findall('helpers/helper'):
        props = {k: v for p in helper.findall('properties/property') for k, v in p.attrib.items()}
        if props.get('Type') != 'BornPoint':
            continue
        pos = tuple(float(helper.find('position').attrib[k]) for k in 'xyz')
        rot = tuple(float(helper.find('rotation').attrib[k]) for k in 'xyzw')
        yield int(props['ID']), helper.attrib['name'], pos, rot


def csv_file(path, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerows(rows)


def square_placements(archive, tables):
    from server.myhero_progression_economy_catalog import SQUARE_NPC_CATALOG
    from tools.audit_myhero_wave31 import compare
    rows = tables['SquareNpcInfo']
    check = compare('SquareNpcInfo', rows)
    if any(check[k] for k in ('differences', 'untested_columns', 'unmatched_server_fields', 'server_only_keys')):
        raise ValueError(check)
    root = ET.fromstring(archive.read_by_name('square.osm')[2])
    side = ET.fromstring(archive.read_by_name('square.shapes')[2])
    placements = {}
    for entity in root.findall('.//entity'):
        props = {k: v for p in entity.findall('properties/property') for k, v in p.items()}
        if 'NPCID' not in props:
            continue
        npc = int(props['NPCID'])
        if npc in placements:
            raise ValueError(f'duplicate square NPC {npc}')
        placements[npc] = (entity, props)
    if set(placements) != {r['NpcID'] for r in rows if r['IsLoad']}:
        raise ValueError('loaded NPCs and square placements differ')
    result = [['id','npc_id','name','active','load','click','name_offset','disable_image',
               'entity','type','x','y','z','qx','qy','qz','qw','camera_route',
               'embedded_point_count','sidecar_point_count']]
    names = {r['ID']: r['name'] for r in tables['NpcBase']}
    for row in rows:
        entry = SQUARE_NPC_CATALOG[row['ID']]
        npc = entry.npc_id
        values = [entry.id, npc, names[npc], entry.is_active, entry.is_load, entry.can_click,
                  entry.name_offset, entry.disable_image_raw]
        if npc in placements:
            entity, props = placements[npc]
            route = props.get('CameraRoute')
            values.extend([entity.get('name'), props.get('Type')])
            for key, fields in [('position','xyz'), ('rotation','xyzw')]:
                values.extend(entity.find(key).attrib[k] for k in fields)
            values.append(route)
            for shapes in (root.find('shapes'), side):
                shape = next((s for s in shapes if route and s.get('name') == route), None)
                values.append(len(shape.findall('points/point')) if shape is not None else None)
        result.append(values + [None] * (len(result[0]) - len(values)))
    return result


def scan(client, out):
    out.mkdir(parents=True, exist_ok=True)
    archive = PairedArchive(client/'Resource.data', client/'Data.index.txt')
    prior = json.loads((ROOT/'artifacts/reports/myhero_native_map_bundle_20261202/archive_records.json').read_text('utf8'))
    if len(prior) != len(archive.records):
        raise ValueError('unexpected archive version')
    tables, records, raw_points = {}, {}, []
    try:
        for rec, entry in zip(archive.records, archive.entries):
            raw = archive.read_record(rec, entry)
            rid = rec.record_id
            archive.fh.seek(rec.c5_payload_offset)
            disk = archive.fh.read(rec.disk_payload_size)
            if (zlib.crc32(disk) != rec.c2_crc32 or len(raw) != rec.c3_uncompressed_size
                    or hashlib.sha256(raw).hexdigest() != prior[rid]['sha256']):
                raise ValueError(f'changed archive record {rid}')
            if raw.startswith(b'tblx'):
                table = parse_tblx_rows(raw)
                tables[table['root_attributes']['code']] = table['rows']
            if b'BornPoint' in raw or b'B\x00o\x00r\x00n\x00P\x00o\x00i\x00n\x00t\x00' in raw:
                text = decode(raw, force=True)[0]
                if '<oe_scene' in text:
                    records[rid] = hashlib.sha256(raw).hexdigest()
                    raw_points.extend((rid, *point) for point in born_points(ET.fromstring(text)))
        csv_file(out/'square_placements.csv', square_placements(archive, tables))
        npcs = {r['ID']:r for r in tables['NpcBase']}
        from server.myhero_scene_npc_codec import NPC_BASE_CATALOG
        npc_report = [['id','name','type','subtype','jbo','jbo_record','osm','osm_record',
                       'scene_obj_refs','server_matches_all_fields','declared_meshes','missing_meshes']]
        for bid,row in npcs.items():
            server = NPC_BASE_CATALOG.get(bid)
            expected = tuple(row[k] for k in ('ID','name','Type','SubType','objfile','OSMfile',
                                               'MatList','ObjList','IsTempMesh','canBeAttack'))
            matched = server is not None and expected == (
                server.id, server.name, server.type, server.subtype, server.objfile, server.osmfile,
                server.mat_list, server.obj_list, server.is_temp_mesh, server.can_be_attack)
            jbo = archive.read_by_name(row['objfile'])
            osm = archive.read_by_name(row['OSMfile'])
            refs = [str(r['id']) for r in tables['SceneObj'] if r['baseNpcID']==bid]
            meshes = []
            if jbo:
                doc = ET.fromstring(decode(jbo[2], force=True)[0])
                meshes = [e.attrib['file'] for e in doc.findall('.//Entity') if e.get('file')]
            missing = [n for n in meshes if not archive.read_by_name(n)]
            npc_report.append([bid,row['name'],row['Type'],row['SubType'],row['objfile'],
                               jbo[0].record_id if jbo else None, row['OSMfile'],
                               osm[0].record_id if osm else None, ';'.join(refs), matched,
                               ';'.join(meshes), ';'.join(missing)])
        csv_file(out/'npc_assets.csv',npc_report)
        candidates = []
        for bid in NPC_IDS:
            row = npcs[bid]
            template = archive.read_by_name(row['OSMfile'])
            refs = [r for r in tables['SceneObj'] if r['baseNpcID']==bid]
            aliases = [r['baseNpcID'] for r in tables['SceneObj'] if r['id']==bid]
            candidates.append(dict(id=bid, name=row['name'], subtype=row['SubType'],
                attackable=row['canBeAttack'], model=row['OSMfile'],
                template_record=template[0].record_id if template else None,
                scene_obj_matching_base=refs, scene_obj_same_number_points_to=aliases))
        source = archive.read_by_name('cj_use_longgudilao.osm')
        if source is None or source[0].record_id != 341:
            raise ValueError('unexpected helper source')
        if npcs[14003]['OSMfile'].casefold() != 'cj_use_longgudilao.osm':
            raise ValueError('unexpected mapping for 14003')
        maps = tables['GameMap']
        scene_ids = {}
        for scene in {r['strFileName'] for r in maps}:
            result=archive.read_by_name(scene)
            scene_ids[scene]=result[0].record_id if result else None
    finally:
        archive.fh.close()

    runtime = ROOT/'artifacts/runtime'
    assets = SpecialModeAssets(runtime/'myhero_special_modes_v1/profiles.json')
    ground1 = BattleGround.load(runtime/'myhero_battle_map1_collision.json', map_id=1,
                                actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    points = [['record','helper_id','name','x','y','z','qx','qy','qz','qw']]
    catalog = defaultdict(list)
    for rid, helper_id, name, position, rotation in raw_points:
        points.append([rid, helper_id, name, *position, *rotation])
        if rid==341:
            catalog[POINT_GROUPS[helper_id]].append(position)
    csv_file(out/'born_points.csv',points)
    detail = [['map_id','helper_name','x','raw_y','z','ground_y','raw_minus_ground_y']]
    summary = [['map_id','name','scene','scene_record','status','has_ground','within_5m','count']]
    for row in maps:
        map_id = row['ID']
        scene = row['strFileName']
        rec = scene_ids[scene]
        ground = ground1 if scene=='miwusenlin.osm' else assets.grounds.get(map_id)
        found, near = 0, 0
        status = 'missing scene' if rec is None else 'no ground' if ground is None else 'candidate only'
        if ground is not None:
            for rid, helper_id, name, (x,y,z), rotation in raw_points:
                gy = ground.height_at(x, z, y, vertical_window=50)
                if gy is not None:
                    found += 1
                    near += abs(y-gy) <= 5
                detail.append([map_id,name,x,y,z,gy,y-gy if gy is not None else None])
        summary.append([map_id,row['strName'],scene,rec,status,found if ground else None,
                        near if ground else None,len(raw_points)])
    csv_file(out/'placement_terrain.csv',detail)
    csv_file(out/'map_candidates.csv',summary)
    evidence = dict(checked_records=len(prior),tables=len(tables),records=records,
                    npc_candidates=candidates,helper_counts=Counter(r[1] for r in raw_points),
                    direct_map_records=[m['ID'] for m in maps if scene_ids[m['strFileName']] in records],
                    positions=catalog)
    (out/'point_evidence.json').write_text(json.dumps(evidence,indent=2,ensure_ascii=False),'utf8')
    print(len(raw_points), 'points;', len(maps), 'maps;', len(detail)-1, 'projections')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--client-copy',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    scan(args.client_copy,args.output)
