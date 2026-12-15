"""Read-only inventory of every archive entry and the battle map dependency graph.

Resource names are accepted only when both filename CRC32 keys match an entry.
Historical content-type labels are hints, not proof of the current bytes. Every
current disk payload is CRC checked; text/config records are decoded for schema,
placement and asset-reference discovery. No original placement is invented.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc
from tools.recover_myhero_level_cap import parse_tblx_rows

REFERENCE = re.compile(rb'[A-Za-z0-9_./\\@+\-]{1,180}\.(?:tbl32|jbo|osm|mesh|skeleton|material|effect|skill|dds|tga|png|jpg|jpeg|ogg|wav|xml|layout|lua|cfg|ini|program|cg|hlsl)(?![A-Za-z0-9_])', re.I)
TEXT_TYPES = {'xml', 'ogre_scene_xml', 'ogre_mesh_xml', 'shapes_xml', 'tblx',
              'lua', 'text', 'effect_script', 'skill_script', 'ogre_material', 'maxscript'}
PLACEMENT = re.compile(r'npc|spawn|birth|building|position|location|mapid', re.I)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_refs(raw):
    return sorted({m.group().decode('ascii').replace('\\', '/') for m in REFERENCE.finditer(raw)})


def audit(client_dir, hints_path):
    with Path(hints_path).open(encoding='utf-8-sig', newline='') as source:
        hints = {(int(r['c0'], 16), int(r['c1'], 16)): r['content_type']
                 for r in csv.DictReader(source)}
    archive = PairedArchive(client_dir/'Resource.data', client_dir/'Data.index.txt')
    try:
        by_key = archive.by_key
        inventory, tables, xml_records, ref_sources = [], [], [], defaultdict(set)
        binary_details = []
        decoded = {}
        for record, entry in zip(archive.records, archive.entries):
            key = (record.c0_key_hi, record.c1_key_lo)
            archive.fh.seek(record.c5_payload_offset)
            disk = archive.fh.read(record.c4_logical_stored_size-4)
            crc_ok = (len(disk) == record.c4_logical_stored_size-4
                      and zlib.crc32(disk)&0xffffffff == record.c2_crc32)
            if not crc_ok:
                raise ValueError(f'current payload CRC failed at record {record.record_id}')
            kind = hints.get(key, 'unclassified')
            item = dict(record_id=record.record_id, key=f'{key[0]:08x}:{key[1]:08x}',
                        c3=record.c3_uncompressed_size, content_type_hint=kind, disk_crc_ok=True)
            inventory.append(item)
            if kind in ('binary', 'ole2'):
                raw = archive.read_record(record, entry)
                if kind == 'ole2':
                    sector = 1 << struct.unpack_from('<H', raw, 30)[0]
                    first = struct.unpack_from('<I', raw, 48)[0]
                    directory = raw[(first+1)*sector:(first+2)*sector]
                    names = [directory[i:i+max(0, struct.unpack_from('<H',directory,i+64)[0]-2)]
                             .decode('utf-16le', errors='replace')
                             for i in range(0, len(directory), 128)
                             if struct.unpack_from('<H', directory, i+64)[0]]
                    binary_details.append(dict(record_id=record.record_id,
                        kind='compound_file_directory', directory_names=names))
                else:
                    width, height = struct.unpack_from('<HH', raw, 12)
                    if (raw[2] in (1,2,3,9,10,11) and width and height
                            and raw[16] in (8,16,24,32)):
                        binary_details.append(dict(record_id=record.record_id,
                            kind='tga_header', width=width, height=height))
                    else:
                        count, = struct.unpack_from('<I', raw)
                        valid = 0 < count <= 10000 and 4+count*16 <= len(raw)
                        parts = [struct.unpack_from('<4I',raw,4+i*16) for i in range(count)] if valid else []
                        valid = valid and all(4+count*16 <= off and off+size <= len(raw)
                                               for _,_,off,size in parts)
                        binary_details.append(dict(record_id=record.record_id,
                            kind='indexed_image_collection' if valid else 'unclassified',
                            entry_count=count if valid else None,
                            all_payload_ranges_valid=bool(valid),
                            first_payload_magic=raw[parts[0][2]:parts[0][2]+4].hex() if valid else None))
            if kind not in TEXT_TYPES:
                continue
            raw = archive.read_record(record, entry)
            decoded[record.record_id] = raw
            item['logical_sha256'] = sha(raw)
            for name in file_refs(raw):
                ref_sources[name].add(record.record_id)
            if raw.startswith(b'tblx'):
                table = parse_tblx_rows(raw)
                tables.append(dict(record_id=record.record_id, logical_sha256=sha(raw),
                                   code=table['root_attributes'].get('code'),
                                   fields=[f['code'] for f in table['fields']], rows=table['rows']))
            elif raw.lstrip(b'\xef\xbb\xbf \r\n\t').startswith(b'<'):
                detail = dict(record_id=record.record_id)
                try:
                    # Unicode parsing avoids rejecting the known utf-16 metadata
                    # on files whose actual, shipped representation is UTF-8.
                    text = raw.decode('utf-8-sig')
                except UnicodeDecodeError:
                    text = raw.decode('gb18030', errors='replace')
                try:
                    tree = ET.fromstring(text)
                    detail.update(root=tree.tag, root_attributes=tree.attrib,
                                  entities=len(tree.findall('.//entity')),
                                  placement_markers=sorted({tag for n in tree.iter()
                                      for tag in (n.tag, *n.attrib) if PLACEMENT.search(tag)})[:30])
                except ET.ParseError as error:
                    detail['strict_xml_note'] = str(error)
                xml_records.append(detail)

        # Executable literals give table/map names; map and object documents give
        # model, mesh and texture names. All accepted links still require both CRCs.
        dll = ROOT/'artifacts/myhero_client_extracted/app/EngineCore.dll'
        for name in file_refs(dll.read_bytes()):
            ref_sources[name].add('EngineCore.dll')
        name_map = defaultdict(list)
        for name, sources in sorted(ref_sources.items()):
            for candidate in {name, name.rsplit('/', 1)[-1]}:
                hit = by_key.get(dual_crc(candidate))
                if hit:
                    rid = hit[0].record_id
                    if candidate not in name_map[rid]:
                        name_map[rid].append(candidate)
        table_by_code = {t['code']: t for t in tables}
        npc_table = table_by_code['NpcBase']

        def resolve(name):
            hit = archive.read_by_name(name)
            return None if hit is None else hit[0].record_id

        def xml_model(name):
            hit = archive.read_by_name(name)
            if hit is None:
                return dict(name=name, present=False, refs=[])
            rec, _, raw = hit
            refs = file_refs(raw)
            return dict(name=name, present=True, record_id=rec.record_id,
                        logical_sha256=sha(raw), refs=[dict(name=n, record_id=resolve(n)) for n in refs])

        npcs = []
        for row in npc_table['rows']:
            row = dict(row)
            row['dependencies'] = [xml_model(n) for n in (row['objfile'], row['OSMfile']) if n]
            row['placement_proven'] = False
            npcs.append(row)
        scene_rec, _, scene_raw = archive.read_by_name('miwusenlin.osm')
        scene = ET.fromstring(scene_raw)
        meshes = sorted({e.get('filename') for e in scene.findall('entities/entity')})
        shapes = [dict(name=s.get('name'), point_count=len(s.findall('points/point')),
                       position=s.find('position').attrib) for s in scene.findall('shapes/shape')]
        special_entities = [dict(attributes=e.attrib,
                                 properties=[p.attrib for p in e.findall('properties/property')],
                                 position=e.find('position').attrib)
            for e in scene.findall('entities/entity')
            if any(p.get('Type') in ('Water','SceneCollision') or
                   any(k in p.attrib for k in ('Underwater','FakeWater','NoBombProject'))
                   for p in e.findall('properties/property'))]
        core = archive.read_by_name('core.dat')
        bootstrap = None
        if core:
            import io, zipfile
            with zipfile.ZipFile(io.BytesIO(bytes(b^0xf1 for b in core[2]))) as z:
                bootstrap = dict(record_id=core[0].record_id, members=z.namelist())
        return dict(schema_version=1, source_client=str(client_dir),
            resource_sha256=sha((client_dir/'Resource.data').read_bytes()),
            data_index_sha256=sha((client_dir/'Data.index.txt').read_bytes()),
            record_count=len(inventory), disk_crc_verified=len(inventory),
            decoded_text_records=len(decoded), classification_hints=str(hints_path),
            type_counts=dict(Counter(i['content_type_hint'] for i in inventory)),
            records=inventory, verified_resource_names=dict(name_map),
            nontext_binary_details=binary_details,
            xml_root_counts=dict(Counter(i.get('root', 'strict_parse_note') for i in xml_records)),
            xml_records=xml_records, tables=tables,
            coordinate_table_candidates=[dict(record_id=t['record_id'], code=t['code'], fields=t['fields'])
                for t in tables if any(re.search(r'pos|coord|mapid|npcid|birth|spawn', f, re.I) for f in t['fields'])],
            map=dict(name='miwusenlin.osm', record_id=scene_rec.record_id,
                     logical_sha256=sha(scene_raw), entity_count=len(scene.findall('entities/entity')),
                     meshes=[dict(name=n, record_id=resolve(n)) for n in meshes], shapes=shapes,
                     special_entities=special_entities,
                     effects=[e.attrib for e in scene.findall('Effects/Effect')],
                     contains_npc_nodes=any('npc' in n.tag.lower() for n in scene.iter())),
            npc_definitions=npcs, bootstrap=bootstrap,
            limits=['NPC model definitions do not establish original map placement/count/HP or interaction rules.',
                    'Current archive is the experimental 6426-entry paired resource baseline, not certified original bytes.',
                    'Native rendering, server NPC creation and water slowing require separate runtime acceptance.'])
    finally:
        archive.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-dir', type=Path, default=ROOT/'artifacts/myhero_original_baseline_v3')
    parser.add_argument('--hints', type=Path, default=ROOT/'artifacts/recovered_resource_names_sina/manifest.csv')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('refusing to overwrite existing report')
    result = audit(args.client_dir, args.hints)
    with args.output.open('x', encoding='utf-8') as target:
        json.dump(result, target, ensure_ascii=True, indent=2)
        target.write('\n')
    print(json.dumps(dict(records=result['record_count'], crc_ok=result['disk_crc_verified'],
        text_decoded=result['decoded_text_records'], tables=len(result['tables']),
        npc_definitions=len(result['npc_definitions']), map_entities=result['map']['entity_count'],
        mesh_missing=sum(x['record_id'] is None for x in result['map']['meshes']),
        coordinate_tables=result['coordinate_table_candidates'])))


if __name__ == '__main__':
    main()
