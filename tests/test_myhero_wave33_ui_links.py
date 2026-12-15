"""Check actual archive identities, animation indexing and image table bounds."""
import json
import struct
import unittest

from tools import audit_myhero_feature_coverage as audit
from tools.myhero_ui_image_links import index_entries, tga_info


class UiReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(audit.DEFAULT_OUTPUT.read_text('utf8'))
        cls.archive = audit.PairedArchive(audit.DEFAULT_CLIENT/'Resource.data',
                                         audit.DEFAULT_CLIENT/'Data.index.txt')
        cls.addClassCleanup(cls.archive.fh.close)

    def test_index_has_no_orphans_and_preserves_unknown_use(self):
        meta = self.report['relationships']['image_index']
        self.assertEqual(meta['formats'], dict(dds=1393, png=146, tga=118, jpeg=19))
        raw = self.archive.read_record(self.archive.records[3852], self.archive.entries[3852])
        entries = index_entries(raw, self.archive.by_key)
        self.assertEqual(meta['entries'], list(map(list, entries)))
        self.assertEqual(len(set(e[0] for e in entries)), 1676)
        self.assertEqual(len(meta['outer_tga']), 118)
        self.assertEqual(meta['outer_tga']['4824']['width'], 256)
        self.assertEqual(self.report['records'][4824]['consumer_count'], 0)
        swapped = raw[:20] + raw[4:20] + raw[36:]
        for broken in (raw[:-1], raw + b'x', swapped, raw[:4], b''):
            with self.assertRaises(ValueError):
                index_entries(broken, self.archive.by_key)

    def test_tga_cannot_consume_truncated_or_oversized_runs(self):
        header = struct.pack('<BBB9xHHBB', 0, 0, 10, 2, 1, 32, 8)
        self.assertTrue(tga_info(header + b'\x81abcd')['rle'])
        for run in (b'', b'\x81abc', b'\x82abcd', b'\x01abcd'):
            with self.assertRaises(ValueError):
                tga_info(header + run)

    def test_ui_references_and_actual_emote_indices(self):
        ui = self.report['relationships']['mygui']
        self.assertEqual(len(ui['resources']), 97)
        self.assertEqual(len({row['token'] for row in ui['missing']}), 6)
        for row in ui['missing']:
            self.assertNotIn(audit.dual_crc(row['token']), self.archive.by_key)
        emotes = ui['emotes']
        self.assertEqual(len(emotes), 50)
        animated = [e for e in emotes if e['animation']]
        self.assertEqual(len(animated), 34)
        self.assertTrue(all(e['animation']['frames'] and e['animation']['texture_id'] == 1928
                            for e in animated))
        self.assertEqual({e['ID']: e['EmoticonRes'] for e in animated
                          if e['ID'] != int(e['EmoticonRes'])}, {28:'33', 33:'34', 34:'35'})
        self.assertTrue(all(not e['IconRes'] and not e['EmoticonRes'] for e in emotes if not e['animation']))
        table, = (t for t in self.report['tables'] if t['code'] == 'EmoticonInfo')
        self.assertEqual(table['asset_links']['image_set:group_and_index'], 34)
        self.assertEqual(self.report['records'][1326]['consumer_count'], 34)
