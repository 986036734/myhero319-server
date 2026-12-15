"""P0 Foundation tests for 3.19 primary-line reconstruction (zero real client launch)."""
from __future__ import annotations

import hashlib
import io
import json
import logging
from pathlib import Path
import tempfile
import unittest

from server.myhero_319_catalog import (
    EXPECTED_TABLE_COUNT,
    EXPECTED_TOTAL_ROWS,
    TableCatalog319,
    default_catalog319,
)
from server.myhero_319_gateway import Gateway319
from server.myhero_319_protocol import (
    DISABLED_REAL_MONEY_OPCODES,
    Protocol319,
    ProtoRegistry319,
    default_proto_registry319,
    default_protocol319,
)
from server.myhero_319_world_index import EXPECTED_OSM_COUNT, WorldIndex319

ROOT = Path(__file__).resolve().parents[1]
FREEZE_JSON = ROOT / "artifacts/reports/myhero_baseline_audit_20261215/BASELINE_FREEZE.json"


class P0Foundation319Test(unittest.TestCase):
    def test_p0_gate0_frozen_baseline_hashes_intact(self):
        manifest = json.loads(FREEZE_JSON.read_text(encoding="utf-8"))
        checked = 0
        for group, entries in manifest["groups"].items():
            for entry in entries:
                path = ROOT / entry["path"]
                self.assertTrue(path.exists(), f"Missing frozen baseline file ({group}): {entry['path']}")
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertEqual(actual, entry["sha256"], f"Frozen hash drift ({group}): {entry['path']}")
                checked += 1
        self.assertEqual(checked, 49)

    def test_p0_gate1_protocol_725_and_version_guards(self):
        proto = default_protocol319()
        self.assertEqual(len(proto), 725)

        # EV-0036: 3.19 C2S 08/01 has 18B header (2013 was 14B)
        ok_0801 = proto.inspect_frame(b"\x08\x01" + bytes(16), expected_direction="C2S")
        bad_0801_2013 = proto.inspect_frame(b"\x08\x01" + bytes(12), expected_direction="C2S")
        self.assertTrue(ok_0801.known and ok_0801.size_ok and ok_0801.direction_ok)
        self.assertEqual(ok_0801.base_size, 18)
        self.assertFalse(bad_0801_2013.size_ok)

        # EV-0037: 3.19 S2C 04/14 is 14B (2013 was 5B)
        ok_0414 = proto.inspect_frame(b"\x04\x14" + bytes(12), expected_direction="S2C")
        bad_0414_2013 = proto.inspect_frame(b"\x04\x14" + bytes(3), expected_direction="S2C")
        self.assertTrue(ok_0414.known and ok_0414.size_ok and ok_0414.direction_ok)
        self.assertFalse(bad_0414_2013.size_ok)

        # EV-0006 & EV-0035: 01/03 (116B), 04/03 (30B), 04/2c (33B), 04/47 (3B)
        self.assertEqual(proto.get("01/03").base_size, 116)
        self.assertEqual(proto.get("04/03").base_size, 30)
        self.assertEqual(proto.get("04/2c").base_size, 33)
        self.assertEqual(proto.get("04/47").base_size, 3)

        # Permanent real-money recharge opcode blocks
        self.assertEqual(set(DISABLED_REAL_MONEY_OPCODES), {(0x1A, 0x01), (0x1A, 0x02), (0x18, 0x25)})
        for fam, sub in DISABLED_REAL_MONEY_OPCODES:
            insp = proto.inspect_frame(bytes((fam, sub)) + bytes(4))
            self.assertIsNotNone(insp.blocked_reason)

    def test_p0_gate1_all_11_protos_66_messages_wire_roundtrip(self):
        reg = default_proto_registry319()
        self.assertEqual(len(reg.files), 11)
        self.assertEqual(len(reg.messages), 66)
        rt = reg.roundtrip_all()
        self.assertEqual(len(rt), 66)
        # Verify concrete LoginData & Club & Mail messages serialize non-empty wire bytes
        self.assertGreater(rt["command.login.AccountData"], 0)
        self.assertGreater(rt["command.club.ClubDetailData"], 0)
        self.assertGreater(rt["command.mail.MailTitleList"], 0)

    def test_p0_gate2_all_76_tbl32_tables_and_fk_integrity(self):
        cat = default_catalog319()
        rep = cat.validate_integrity()
        self.assertEqual(rep.table_count, EXPECTED_TABLE_COUNT)
        self.assertEqual(rep.total_rows, EXPECTED_TOTAL_ROWS)
        self.assertTrue(rep.tbl32_7z_sha256_ok)
        self.assertTrue(rep.version_guards_ok)
        self.assertEqual(rep.issues, ())
        self.assertTrue(rep.ok)
        # Non-room scene modes (prepare/cake/tutorial) transparently recorded, not silently dropped
        self.assertEqual(len(rep.non_room_scene_modes), 11)
        # EV-0024 guard: 3.19 ID 9401 exists, 2013 ID 9994 does not
        items = cat.by_id("ItemBase")
        self.assertIn(9401, items)
        self.assertNotIn(9994, items)

    def test_p0_gate3_all_34_osm_maps_collision_and_height_samples(self):
        wi = WorldIndex319()
        self.assertEqual(wi.map_count, EXPECTED_OSM_COUNT)

        # Regression check: OgreMax under-reported container sizes (square, renwuxuanze, null) now parse cleanly
        for stem in ("square", "renwuxuanze", "null"):
            self.assertEqual(wi.maps[stem].collision_triangle_count, 12, f"{stem} collision tris")

        # EV-0034: 3.19 huangjincheng MUST have 3,076 triangles (NOT 2013's 1,680)
        hjc = wi.maps["huangjincheng"]
        self.assertEqual(hjc.collision_triangle_count, 3076)

        # EV-0031: Static throne origins preserved verbatim from OSM
        blue_throne = hjc.static_anchors["dx_003_wangzuoB"]
        red_throne = hjc.static_anchors["dx_003_wangzuoR"]
        self.assertAlmostEqual(blue_throne[0], -65.006332, places=3)
        self.assertAlmostEqual(red_throne[0], 66.122253, places=3)

        # Ground height queries on square, ready_leyuan (prepare room), and huangjincheng thrones
        sq_h = wi.height_at("square", -22.302, -47.789, -7.355, vertical_window=20.0)
        self.assertIsNotNone(sq_h)
        self.assertAlmostEqual(sq_h, -2.603141, places=3)

        ready_h = wi.height_at("ready_leyuan", 11.468, 18.886, 25.389, vertical_window=20.0)
        self.assertIsNotNone(ready_h)
        self.assertAlmostEqual(ready_h, 19.759878, places=3)

        blue_h = wi.height_at("huangjincheng", -65.006, -43.531, 16.053, vertical_window=10.0)
        red_h = wi.height_at("huangjincheng", 66.122, -43.564, 19.452, vertical_window=10.0)
        self.assertIsNotNone(blue_h)
        self.assertIsNotNone(red_h)
        self.assertAlmostEqual(blue_h, 17.4808, places=2)
        self.assertAlmostEqual(red_h, 18.5779, places=2)

    def test_p0_gate4_gateway_blocks_real_money_and_enriches_frame_logs(self):
        buf = io.StringIO()
        logger = logging.getLogger("test_p0_gateway_trace")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = logging.StreamHandler(buf)
        logger.addHandler(handler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                gw = Gateway319(Path(tmp) / "p0.sqlite3", 0, 0, logger)
                from server.myhero_319_gateway import Game319
                sess = Game319(
                    1, ("127.0.0.1", 50000), gw.config, logger,
                    account_store=gw.account_store, auth_tickets=gw.auth_tickets,
                    character_store=gw.character_store, level_store=gw.level_store,
                    rooms319=gw.rooms319, wallet319=gw.wallet319,
                    protocol319=gw.protocol319, sessions_registry=gw._sessions,
                )
                # Send permanently blocked real-money charge opcode 1a/01
                out = sess.handle_packet(None, 0, b"\x1a\x01\x64\x00\x00\x00")
                self.assertEqual(out, [])
                logs = buf.getvalue()
                self.assertIn("blocked_real_money_319", logs)
                self.assertIn("C2S_RequestChargeCommand", logs)
        finally:
            logger.removeHandler(handler)


if __name__ == "__main__":
    unittest.main()
