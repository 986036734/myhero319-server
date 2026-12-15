import json
import struct
import unittest
from collections import Counter

from tools import audit_myhero_feature_coverage as audit


class ModelLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(audit.DEFAULT_OUTPUT.read_text('utf8'))
        cls.links = cls.report["relationships"]["model_links"]
        cls.archive = audit.PairedArchive(audit.DEFAULT_CLIENT/'Resource.data', audit.DEFAULT_CLIENT/'Data.index.txt')
        cls.addClassCleanup(cls.archive.fh.close)

    def test_exact_names_and_types(self):
        for kind, expected in (("slot", "jbo_model"), ("guide_preview", "jbo_model"),
                               ("mesh_name", "ogre_mesh"), ("skeleton", "ogre_skeleton"),
                               ("anim_texture", "dds")):
            for item in self.links[kind]:
                match = self.archive.by_key.get(audit.dual_crc(item["name"]))
                if item["target"] is None:
                    self.assertEqual(kind, "skeleton")
                    self.assertIsNone(match)
                else:
                    self.assertEqual(match[0].record_id, item["target"])
                    self.assertEqual(self.report["records"][item["target"]]["type"], expected)

    def test_skeleton_headers_and_unmatched_links(self):
        links = self.links["skeleton"]
        self.assertEqual(len(links), 254)
        self.assertEqual({i["source"] for i in links if i["target"] is None}, {770,3515,4560,4855})
        for item in links:
            rid, pos = item["source"], item["offset"]
            b = self.archive.read_record(self.archive.records[rid], self.archive.entries[rid])
            tag, size = struct.unpack_from("<HI", b, pos)
            self.assertEqual(tag, 0x6000)
            self.assertEqual(b[pos+6:pos+size], item["name"].encode() + b"\n")
            self.assertEqual(struct.unpack_from("<HI", b, pos+size), (0x9000,34))

    def test_arbitrary_skeleton_text_is_not_a_link(self):
        name = b'object.skeleton\n'
        head = b'\0\x10[MeshSerializer_v1.40]\n'
        tail = name + struct.pack('<HI', 0x9000, 34) + bytes(28)
        for broken in (head + tail, head + struct.pack('<HI', 0x6000, 7) + tail,
                       head + struct.pack('<HI', 0x6000, len(name)+6) + tail[:-1]):
            self.assertIsNone(audit.skeleton_trailer(broken))

    def test_frame_order_and_repeated_frames_preserved(self):
        sequences = self.report['relationships']['material_animations']
        self.assertEqual(len(sequences), 23)
        frames = self.links['anim_texture']
        self.assertEqual(len(frames), 914)
        self.assertEqual(len({r['target'] for r in frames}), 163)
        self.assertEqual([f["name"] for f in frames], [f for s in sequences for f in s["frames"]])
        self.assertEqual(sequences[4]["frames"][:2], ["fs_001.dds"]*2)
        self.assertEqual(len(self.links['mesh_name']), 122)

    def test_preview_is_a_ui_reference_and_not_a_placement(self):
        ids = [entry["message_id"] for entry in self.links["guide_preview"]]
        self.assertEqual(ids, [base+i for base in (6000,6020) for i in (1,2,3,4,5,7)])
        self.assertEqual(Counter(i['source'] for i in self.links['slot']), {2019:1,2675:2,5580:1})
        self.assertEqual(self.report["records"][2708]["consumer_count"], 0)
        self.assertTrue(self.report["relationships"]["texture_sizes"]["2708"]["matches_header"])
