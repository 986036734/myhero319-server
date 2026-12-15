"""Resolve unnamed scene companions and audit previously uncategorized records on a copy."""
from pathlib import Path
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc, key_str
from tools.audit_myhero_native_map_bundle import decode, parse_tblx_rows
from tools.audit_myhero_wave31 import world_point


def shape_tuple(node):
    return (node.get('name'), tuple(tuple(sorted(n.attrib.items())) for n in
            [node.find('position'), node.find('rotation'), node.find('scale'), *node.findall('.//point')]))


def image_info(raw):
    try:
        with Image.open(io.BytesIO(raw)) as im:
            im.load()
            return {'format': im.format, 'size': im.size, 'pixels_sha256': hashlib.sha256(im.tobytes()).hexdigest()}
    except (OSError, ValueError, NotImplementedError) as exc:
        return {'error': str(exc)}


def inspect(out):
    def load(path):
        return json.loads(path.read_text('utf-8-sig'))
    bundle = ROOT/'artifacts/reports/myhero_native_map_bundle_20261202'
    records = load(bundle/'archive_records.json')
    legacy = load(out/'before/myhero_feature_resource_coverage_20261201.json')
    pending = legacy['ledger']['unresolved']['record_ids']
    archive = PairedArchive(out/'client/Resource.data', out/'client/Data.index.txt')

    def raw(rid):
        data = archive.read_record(archive.records[rid], archive.entries[rid])
        assert hashlib.sha256(data).hexdigest() == records[rid]['sha256']
        return data
    maps = defaultdict(list)
    for row in parse_tblx_rows(raw(5715))['rows']:
        maps[Path(row['strFileName']).stem].append(row['ID'])
    known = {key_str(dual_crc(n+'.shapes')): n for n in (*maps, 'square', 'renwuxuanze')}
    shapes, objects, images, curves = [], [], [], []
    for rid in pending:
        rec = records[rid]
        if rec['kind'] in ('png','jpeg','dds','tga'):
            data = raw(rid)
            info = image_info(data)
            if 'error' in info and data.startswith(b'\xff\xd8') and data.endswith(b'\0'*4):
                # In-memory diagnostic only. Original entropy-coded tail bytes are unknown.
                info['with_synthetic_eoi'] = image_info(data[:-4]+b'\xff\xd9')
            images.append(dict(rid=rid, **info))
            continue
        if rec['kind'] != 'xml':
            continue
        data = decode(raw(rid), force=True)[0]
        if data.strip().startswith('<shapes'):
            stem = known.get(rec['key'])
            row = dict(rid=rid, key=rec['key'], name=stem+'.shapes' if stem else None, maps=maps.get(stem, []))
            shapes.append(row)
            try:
                doc = ET.fromstring(data)
            except ET.ParseError as exc:
                row.update(error=str(exc), raw_hex=raw(rid).hex())
                continue
            nodes = doc.findall('shape')
            row.update(shapes=[n.get('name') for n in nodes])
            match = archive.read_by_name(stem+'.osm') if stem else None
            if match:
                other = ET.fromstring(decode(match[2], force=True)[0]).findall('shapes/shape')
                a, b = ({n.get('name'): shape_tuple(n) for n in group} for group in (nodes,other))
                assert len(a)==len(nodes) and len(b)==len(other)
                row.update(osm_record=match[0].record_id, same_transform_and_points=a==b,
                           order_matches=list(a)==list(b),
                           different_names=sorted(k for k in set(a)|set(b) if a.get(k)!=b.get(k)))
            for n in nodes:
                pts=n.findall('.//point')
                if pts:
                    curves.append((rid, row['name'], ','.join(map(str,row['maps'])), n.get('name'), len(pts),
                                   *world_point(n,pts[0]), *world_point(n,pts[-1]), (n.get('name') not in row['different_names']) if match else None))
        else:
            doc = ET.fromstring(data)
            name = doc.get('name')
            files = [e.get('file') for e in doc.findall('EntityList/Entity') if e.get('file')]
            objects.append(dict(rid=rid, name=name, name_verified=key_str(dual_crc(name))==rec['key'],
                                meshes={f:archive.by_key[dual_crc(f)][0].record_id if dual_crc(f) in archive.by_key
                                        else None for f in files}))
    atlas = raw(3852)
    count, = struct.unpack_from('<I', atlas)
    entries = load(bundle/'indexed_image_archives.json')[0]['entries']
    assert len(entries) == count
    nested = []
    for i, ref in enumerate(entries):
        hi, lo, offset, length = struct.unpack_from('<4I', atlas, 4+16*i)
        data=atlas[offset:offset+length]
        assert len(data)==length and hashlib.sha256(data).hexdigest()==ref['sha256']
        nested.append(dict(index=i, key=key_str((hi,lo)), **image_info(data)))
    archive.close()
    def summary(rows):
        return dict(count=len(rows), formats=Counter(r.get('format','error') for r in rows))
    audit = dict(legacy_count=len(pending), kinds=Counter(records[r]['kind'] for r in pending),
                 objects=objects, shapes=shapes, images=summary(images), nested=summary(nested))
    for name, obj in (('companions',audit),('image_checks',dict(outer=images, indexed_3852=nested))):
        (out/(name+'.json')).write_text(json.dumps(obj,ensure_ascii=False,indent=2),'utf8')
    with (out/'scene_curves.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f)
        w.writerow(['record','file','map_ids','path','points','x0','y0','z0','x1','y1','z1','same_as_osm'])
        w.writerows(curves)
    print('JBO', len(objects), sum(o['name_verified'] for o in objects))
    print('curves', len(curves), 'shape files', len(shapes), 'named', sum(bool(s['name']) for s in shapes),
          'matches', Counter(s.get('same_transform_and_points') for s in shapes))
    print('images',audit['images'], audit['nested'])


if __name__=='__main__':
    inspect(Path(sys.argv[1]))
