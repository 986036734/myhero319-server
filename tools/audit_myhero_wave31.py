"""Re-read a copied client, compare table values and generate verified map route names."""
from pathlib import Path
import argparse
from collections import Counter, defaultdict
from dataclasses import asdict
import csv
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive
from tools.audit_myhero_native_map_bundle import vec, decode, parse_tblx_rows, quat_rotate_vec
from tools.recover_myhero_prepare_room import PeImage
from server import myhero_social_vip_suite_codec as social
from server import myhero_progression_economy_catalog as econ
from server import myhero_item_equip_message_catalog as item
from server.myhero_skill_levels import SKILL_LEVEL_ROWS, STATUS_BASE_ROWS
from server.myhero_scene_npc_codec import get_npc_base
from server.myhero_profession_weapons import WEAPON_TRANSITIONS

CATALOGS = {
    'ActionRule': (social.ACTION_RULE_CATALOG, 'ID'),
    'Suite': (social.SUITE_CATALOG, 'ID'),
    'SuitTab': (social.SUIT_TAB_CATALOG, 'ID'),
    'FriendRecommend': (social.FRIEND_RECOMMEND_CATALOG, 'ID'),
    'VipOpen': (social.VIP_OPEN_CATALOG, 'id'),
    'ItemBase': (item.ITEM_BASE_CATALOG, 'id'),
    'EquipBase': (item.EQUIP_BASE_CATALOG, 'ID'),
    'TableMessageInfo': (item.TABLE_MESSAGE_CATALOG, 'ID'),
    'SystemMessageStringInfo': (item.SYSTEM_MESSAGE_CATALOG, 'ID'),
    'GameMode': (econ.GAME_MODE_CATALOG, 'ID'),
    'CharacterLevel': (econ.CHARACTER_LEVEL_CATALOG, 'ID'),
    'VipLevel': (econ.VIP_LEVEL_CATALOG, 'ID'),
    'LoginSignReward': (econ.LOGIN_SIGN_REWARD_CATALOG, 'ID'),
    'UserReward': (econ.USER_REWARD_CATALOG, 'ID level'),
    'PackageOpen': (econ.PACKAGE_OPEN_CATALOG, 'ID stage'),
    'Label': (econ.LABEL_CATALOG, 'ID'),
    'ArsenalData': (econ.ARSENAL_DATA_CATALOG, 'ID Level'),
    'Guide': (econ.GUIDE_REWARD_CATALOG, 'ID'),
    'SquareNpcInfo': (econ.SQUARE_NPC_CATALOG, 'ID'),
    'NpcBase': (econ.NPC_BASE_CATALOG, 'ID'),
    'ItemBuffEffect': (econ.ITEM_BUFF_EFFECT_CATALOG, 'BuffOverTimeType ID'),
    'ShopTab': (econ.SHOP_TAB_CATALOG, 'ID TabID'),
    'ShopItem': (econ.SHOP_ITEM_CATALOG, 'ID firstPageID secondPageID pos'),
    'SkillBase': (SKILL_LEVEL_ROWS, 'ID baseLevel'),
    'StatusBase': (STATUS_BASE_ROWS, 'ID'),
}
ALIASES = dict(item_type='Type', npc_type='Type', overdue_time_sec='overduelTimeInSec',
               cold_time_sec='coldTimeInSec', need_show='NeenShow', grab_gold_exp_on_time='grabGoldModeGetExpOnTime',
               is_active='IsAvtive', overtime_type='BuffOverTimeType', title='MessageTitle')
for stat in ('hp', 'move_speed', 'attack', 'defence'):
    ALIASES[f'add_{stat}_percent'] = f'add_{stat}_value_percent'


def normalize(key):
    return key.lower().removesuffix('_raw').replace('_', '')


def compare(code, rows):
    stats = dict(rows=len(rows), compared=0, differences=[], untested_columns=[], unmatched_server_fields=[])
    if code not in CATALOGS:
        stats['untested_columns'] = list(rows[0]) if rows else []
        return stats
    catalog, keys = CATALOGS[code]
    tested, unmatched, seen = set(), set(), set()
    for row in rows:
        ids = tuple(row[k] for k in keys.split())
        key = ids[0] if len(ids) == 1 else ids
        if key in seen:
            stats['differences'].append([key, 'duplicate-client-key'])
        seen.add(key)
        entry = catalog.get(key)
        if entry is None:
            stats['differences'].append([key, 'missing-on-server'])
            continue
        fields = entry if isinstance(entry, dict) else asdict(entry)
        if code == 'NpcBase':
            fields.update(asdict(get_npc_base(key)))
        if code in ('ActionRule', 'Suite', 'SuitTab', 'FriendRecommend', 'VipOpen'):
            for alias in ('action_id', 'suite_id', 'tab_id', 'rec_id', 'plan_id'):
                if alias in fields:
                    fields['ID'] = fields.pop(alias)
            if code == 'VipOpen':
                fields['VipTimeInDay'] = fields.pop('vip_time_days')
            if code == 'Suite':
                fields['groupList'] = fields.pop('item_ids')
                fields['buffIDList'] = fields.pop('buff_ids')
        names = {normalize(k): k for k in row}
        for field, val in fields.items():
            name = field
            if code == 'ItemBuffEffect':
                name = {'name': 'BuffName', 'desc': 'BuffDest'}.get(field, name)
            if code == 'GameMode' and field == 'name':
                name = 'strName'
            if field == 'text':
                name = 'SystemMessageText' if code.startswith('System') else 'MessageText'
            column = names.get(normalize(ALIASES.get(name, name)))
            if not column:
                unmatched.add(field)
                continue
            tested.add(column)
            stats['compared'] += 1
            raw = row[column]
            if isinstance(val, tuple):
                parse = int if code == 'Suite' else str
                raw = tuple(parse(x) for x in raw.split(';') if x)
            if val != raw:
                stats['differences'].append([key, field, row[column], val])
    stats['untested_columns'] = sorted(set(rows[0]) - tested)
    stats['unmatched_server_fields'] = sorted(unmatched)
    stats['server_only_keys'] = sorted(set(catalog) - seen)
    return stats


def world_point(shape, point):
    base = vec(shape.find('position'))
    q = vec(shape.find('rotation'), ('x', 'y', 'z', 'w'), (0, 0, 0, 1))
    scale = vec(shape.find('scale'), default=(1, 1, 1))
    local = tuple(x*s for x, s in zip(vec(point), scale))
    return tuple(round(x+y, 5) for x, y in zip(base, quat_rotate_vec(tuple(q), local)))



def extract_comments(rid, kind, text):
    # Include multi-line XML comments and inline Lua/C-like comments. Skip string literals.
    strings = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
    if kind in ('xml', 'text'):
        pattern = r'(?P<body><!--[\s\S]*?-->)'
    elif kind == 'lua':
        pattern = strings + r'|(?P<body>--\[(?P<eq>=*)\[[\s\S]*?\](?P=eq)\]|--[^\n]*)|\[(?P<q>=*)\[[\s\S]*?\](?P=q)\]'
    else:
        pattern = strings + r'|(?P<body>/\*[\s\S]*?\*/|//[^\n]*|--[^\n]*)'
    no, offset = 1, 0
    for match in re.finditer(pattern, text):
        if not match['body']:
            continue
        no += text.count('\n', offset, match.start())
        offset = match.start()
        for i, line in enumerate(match['body'].splitlines()):
            if line.strip():
                yield rid, no+i, line.strip()


def compare_files(out, tables):
    def snapshot(name):
        return json.loads((out/'before'/('myhero_'+name+'.json')).read_text('utf-8-sig'))
    def index(rows, keys):
        result = {tuple(r[k] for k in keys.split()):r for r in rows}
        if len(result) != len(rows):
            raise ValueError('duplicate keys in ' + keys)
        return result
    def check(native, server):
        diff = []
        count = 0
        for key, row in server.items():
            for col, value in row.items():
                count += 1
                if native.get(key, {}).get(col) != value:
                    diff.append([key, col, native.get(key, {}).get(col), value])
        return dict(rows=len(server), compared=count, differences=diff,
                    client_only=sorted(set(native)-set(server)), server_only=sorted(set(server)-set(native)))
    results = {}
    for name, table in snapshot('battle_catalog.v1')['tables'].items():
        code = name.split('.')[0]
        keys = {'ProfessionLevel':'id level','EquipBase':'ID','SkillBase':'ID baseLevel'}[code]
        results['battle/'+code] = check(index(tables[code], keys), index(table['rows'], keys))
    shop = snapshot('shop_catalog.v2')
    keys = 'ID firstPageID secondPageID pos'
    results['shop/offers'] = check(index(tables['ShopItem'], keys), index(shop['rows'], keys))
    items = index(tables['ItemBase'], 'id')
    results['shop/stack'] = check({k:dict(limit=max(1, r['maxOverlayNum'])) for k, r in items.items()
                                  if k[0] in {row['itemBaseID'] for row in tables['ShopItem'] if row['ID'] == 1}},
                                 {(int(k),):dict(limit=v) for k, v in shop['item_limits'].items()})
    equ = index(tables['EquipBase'], 'ID')
    native = {k:dict(item_id=k[0], name=items[k]['name'], item_type=items[k]['Type'], equip_pos=r['equipPos'],
                     profession_id=r['professionID'], profession_level=r['professionLevel'],
                     user_level=items[k]['userlevel'], attribute_name=r['AttributeName'],
                     objfile=items[k]['objfile'], equip_group_id=r['EquipGroupID']) for k, r in equ.items()}
    fields = next(iter(native.values()))
    results['equipment'] = check(native, index([{k:r[k] for k in fields}
                                      for r in snapshot('equipment_catalog.v1')['equip_items']], 'item_id'))
    daily = index(snapshot('signin_catalog.v1')['rows'], 'reward_id')
    rewards = {}
    for row in tables['LoginSignReward']:
        rewards[row['ID'],] = dict(exp=row['exp'], star=row['star'], diamond=row['diamond'],
            blue_stone=row['blueStone'], items=[list(map(int, x.split('-'))) for x in row['itemList'].split(';') if x])
    results['signin/day_mod_10'] = check(rewards, {(group*10+k[0],):dict(
        exp=v['exp'], star=v['star'], diamond=v['diamond'], blue_stone=v['blue_stone'],
        items=[[x['item_id'], x['quantity'], x['bound'], x['duration_seconds']] for x in v['items']])
        for k, v in daily.items() for group in range(4)})
    return results


def main(out):
    client = out/'client'
    baseline = ROOT/'artifacts/reports/myhero_native_map_bundle_20261202'
    prior = json.loads((baseline/'archive_records.json').read_text('utf8'))
    archive = PairedArchive(client/'Resource.data', client/'Data.index.txt')
    tables, summaries, routes, kinds = {}, {}, {}, Counter()
    comments = []
    try:
        if len(archive.records) != len(prior):
            raise ValueError('different archive version')
        for rec, entry in zip(archive.records, archive.entries):
            archive.fh.seek(rec.c5_payload_offset)
            disk = archive.fh.read(rec.disk_payload_size)
            raw = archive.read_record(rec, entry)
            rid = rec.record_id
            if (zlib.crc32(disk) != rec.c2_crc32 or len(raw) != rec.c3_uncompressed_size
                    or hashlib.sha256(raw).hexdigest() != prior[rid]['sha256']):
                raise ValueError(f'archive check failed at {rid}')
            kinds[prior[rid]['kind']] += 1
            if raw.startswith(b'tblx'):
                doc = parse_tblx_rows(raw)
                name = doc['root_attributes']['code']
                tables[name] = doc['rows']
                summaries[name] = dict(record=rid, fields=doc['fields'], **compare(name, doc['rows']))
            kind = prior[rid]['kind']
            if kind in ('xml', 'text', 'lua', 'skill_script', 'effect_script', 'ogre_material', 'maxscript'):
                comments.extend(extract_comments(rid, kind, decode(raw, force=True)[0]))
        maps = defaultdict(list)
        for row in tables['GameMap']:
            maps[row['strFileName']].append(row['ID'])
        missing = []
        for scene, ids in maps.items():
            hit = archive.read_by_name(scene)
            if hit is None:
                missing.append(scene)
                continue
            root = ET.fromstring(decode(hit[2], force=True)[0])
            paths = {}
            for shape in root.findall('shapes/shape'):
                name = shape.get('name', '')
                if re.fullmatch(r'(?:Line|chuansong_line)\d+', name):
                    points = shape.findall('.//point')
                    paths[name] = (world_point(shape, points[0]), world_point(shape, points[-1]))
            if paths:
                routes[scene] = dict(record=hit[0].record_id, maps=ids, paths=paths)
    finally:
        archive.close()
    pe = PeImage(client/'EngineCore.dll')
    anchors = json.loads((baseline/'native_scalar_field_correction.json').read_text('utf8'))['anchors']
    for anchor in anchors:
        expected = bytes.fromhex(anchor['expected'])
        anchor['actual'] = pe.read(int(anchor['va'], 16), len(expected)).hex()
        anchor['ok'] = anchor['actual'] == anchor['expected']
    if not all(a['ok'] for a in anchors):
        raise ValueError('native scalar anchors changed')
    roles = {}
    for transition in WEAPON_TRANSITIONS.values():
        preset = transition.loadout_preset
        roles[preset.profession_id, preset.profession_level] = sorted(preset.skill_ids)
    skills = []
    for row in tables['ProfessionLevel']:
        native = sorted({v for k, v in row.items() if 'skill' in k.lower() and v})
        skills.append(dict(id=row['id'], level=row['level'], name=row['name'], client=native,
                           weapon_skills=roles.get((row['id'], row['level']))))
    file_checks = compare_files(out, tables)
    data = dict(file_checks=file_checks, record_count=sum(kinds.values()), kinds=kinds, tables=summaries, routes=routes,
                missing_scenes=missing, scalar_anchors=anchors, profession_skills=skills, comment_lines=len(comments))
    (out/'parity.json').write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf8')
    with (out/'comments.csv').open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(['record_id', 'line', 'comment'])
        w.writerows(comments)
    module = ['"""Generated from paired client OSM shape paths by tools/audit_myhero_wave31.py."""',
              '', 'PORTAL_PATHS = {}']
    for name, entry in routes.items():
        module.append(f"\n# {name}, Resource.data record {entry['record']}")
        module.append(f"for _map in {tuple(entry['maps'])}:")
        module.append('    PORTAL_PATHS[_map] = (')
        for route, (start, end) in entry['paths'].items():
            module.append(f'        ({route!r}, {start}, {end}),')
        module.append('    )')
    (out/'myhero_portal_paths.py').write_text('\n'.join(module)+'\n', encoding='utf8')
    print(len(summaries), len(comments), sum(t['compared'] for t in summaries.values()))
    for name in CATALOGS:
        t = summaries[name]
        print(name, len(t['differences']), t['differences'][:1], t['unmatched_server_fields'], t['untested_columns'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    main(parser.parse_args().out)
