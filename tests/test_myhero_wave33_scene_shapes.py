import json
import unittest
import xml.etree.ElementTree as ET
from collections import Counter

from tools import audit_myhero_feature_coverage as audit


class SceneShapeTests(unittest.TestCase):
    def test_points_are_ordered_and_track_multiplicity_matters(self):
        a = '<shape name="a"><points><point x="1"/><point x="2"/></points></shape>'
        b = '<shape name="b"/>'
        embedded = ET.fromstring(f"<shapes>{a}{b}{b}</shapes>")

        def compare(body):
            return audit.compare_shapes(embedded, f"<shapes>{body}</shapes>")["comparison"]

        self.assertEqual(compare(a + b + b), "equal")
        self.assertEqual(compare(b + a + b), "reordered_tracks")
        self.assertEqual(compare(a + b), "different")
        swapped = a.replace('x="1"', 'x="2"', 1).replace('x="2"/></points>', 'x="1"/></points>')
        self.assertEqual(compare(swapped + b + b), "different")

    def test_placeholder_is_never_parsed_as_valid_xml(self):
        empty, full = ET.fromstring("<shapes/>"), ET.fromstring("<shapes><shape/></shapes>")
        stub = "<shapes     "
        self.assertEqual(audit.compare_shapes(empty, stub)["comparison"], "empty_scene_and_incomplete_stub")
        self.assertEqual(audit.compare_shapes(full, stub)["comparison"], "parse_error")
        self.assertEqual(audit.compare_shapes(empty, "<shap")["comparison"], "parse_error")
        self.assertIsNone(audit.exporter_evidence("Creating resource group General"))

    def test_report_keeps_square_discrepancy_and_does_not_invent_consumers(self):
        report = json.loads(audit.DEFAULT_OUTPUT.read_text("utf8"))
        rel = report["relationships"]
        archive = audit.PairedArchive(audit.DEFAULT_CLIENT / "Resource.data", audit.DEFAULT_CLIENT / "Data.index.txt")
        self.addCleanup(archive.fh.close)
        for rid, evidence in rel["mesh_prefix_scene_names"].items():
            self.assertEqual(archive.by_key[audit.dual_crc(evidence["name"])][0].record_id, int(rid))
        pairs = rel["scene_shapes"]
        self.assertEqual(Counter(p["comparison"] for p in pairs),
                         {"equal": 11, "reordered_tracks": 2, "different": 1, "empty_scene_and_incomplete_stub": 7})
        for p in pairs:
            rid = p["record_id"]
            self.assertEqual(archive.by_key[audit.dual_crc(p["name"])][0].record_id, rid)
            self.assertEqual(report["records"][rid]["consumer_count"], 0)
        square, = (p for p in pairs if p["comparison"] == "different")
        self.assertEqual(square["scene"], "square.osm")
        self.assertEqual(square["embedded_only"][0]["name"], "shangdian_route")
        self.assertEqual(len(square["embedded_only"][0]["points"]), 2)
        self.assertEqual(len(square["sidecar_only"][0]["points"]), 1)
