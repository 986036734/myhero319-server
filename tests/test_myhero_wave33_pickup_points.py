"""Check every candidate position against the archive. Never activate a map from an ID coincidence."""
import hashlib
from collections import defaultdict
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

from server.myhero_wave17_systems import LONGBANDAO_ORIGINAL_BORNPOINTS
from tools.audit_myhero_pickup_points import POINT_GROUPS, PairedArchive, born_points, decode, parse_tblx_rows

ROOT = Path(__file__).resolve().parents[1]


class PickupPointSourceTests(unittest.TestCase):
    def setUp(self):
        client = ROOT / 'artifacts/myhero_original_baseline_v3'
        self.archive = PairedArchive(client/'Resource.data', client/'Data.index.txt')
        self.addCleanup(self.archive.fh.close)

    def test_all_positions_and_rotations_from_original_dungeon_template(self):
        rec, _, raw = self.archive.read_by_name('cj_use_longgudilao.osm')
        self.assertEqual(rec.record_id, 341)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'c7aaa682fd9a1d414340677d7d1d086cc728d0a30cb9bf5807dacc67cb6b03ed')
        root = ET.fromstring(decode(raw, force=True)[0])
        groups = defaultdict(list)
        for hid, name, pos, quat in born_points(root):
            groups[hid].append(pos)
            self.assertEqual(quat, (0., 0., 0., -1.), name)
        self.assertEqual({k:len(v) for k,v in groups.items()}, {10001:10,10002:9,10005:30,10006:15})
        self.assertEqual({POINT_GROUPS[k]:tuple(v) for k,v in groups.items()},
                         LONGBANDAO_ORIGINAL_BORNPOINTS)

    def test_scene_obj_16007_is_a_dungeon_reference_not_a_chest_placement(self):
        rows = parse_tblx_rows(self.archive.read_record(
            self.archive.records[3627], self.archive.entries[3627]))['rows']
        self.assertEqual([r['baseNpcID'] for r in rows if r['id']==16007], [14003])
        self.assertFalse(any(r['baseNpcID']==16007 for r in rows))
        self.assertEqual(self.archive.read_by_name('cj_use_baoxiang_A.osm')[0].record_id, 3980)

    def test_square_placements_are_separate_from_camera_points(self):
        from tools.audit_myhero_pickup_points import square_placements
        tables = {}
        for rid in (3602, 4371):
            raw = self.archive.read_record(self.archive.records[rid], self.archive.entries[rid])
            table = parse_tblx_rows(raw)
            tables[table['root_attributes']['code']] = table['rows']
        header, *rows = square_placements(self.archive, tables)
        by_id = {row[1]: dict(zip(header, row, strict=True)) for row in rows}
        self.assertEqual(len(by_id), 8)
        self.assertEqual(sum(bool(r['entity']) for r in by_id.values()), 7)
        self.assertFalse(by_id[11020]['load'])
        self.assertIsNone(by_id[11020]['x'])
        shop = by_id[11012]
        self.assertEqual(tuple(float(shop[k]) for k in 'xyz'), (18.880585, 4.3632374, 10.572945))
        self.assertEqual((shop['embedded_point_count'], shop['sidecar_point_count']), (2, 1))
        self.assertEqual({k for k, v in by_id.items() if v['load'] and v['embedded_point_count'] is None},
                         {11016, 11018})
