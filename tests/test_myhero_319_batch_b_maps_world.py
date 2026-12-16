"""Automated regression for Batch B: 52-map native .osm/.shapes layouts, 34-map safe spawns & water planes."""
from __future__ import annotations

import asyncio
import io
import json
import logging
import struct
import tempfile
import unittest
from pathlib import Path

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_catalog import default_catalog319
from server.myhero_319_map_editor import MapLayoutStore319
from server.myhero_319_p4_combat import BattleCombat319, STATUS_WATER
from server.myhero_319_world_index import WATER_CACHE_319, default_water_world_index319
from tests.test_myhero_319_batch1_live_fixes import _Client

ROOT = Path(__file__).resolve().parents[1]


class BatchBMapsWorld319Test(unittest.IsolatedAsyncioTestCase):
    def test_b1_all_playable_maps_have_layouts_valid_npcs_and_safe_spawns(self):
        cat = default_catalog319()
        valid_npc_ids = {int(r["ID"]) for r in cat.tables["NpcBase"]["rows"]}
        starts = json.loads((ROOT / "artifacts/runtime_319/scene_starts.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(starts), 34)

        store = MapLayoutStore319()
        playable_checked = 0
        for row in cat.tables["GameMap"]["rows"]:
            mid = int(row["ID"])
            fn = str(row.get("strFileName") or "")
            mode = int(row.get("ModeType") or 0)
            stem = Path(fn).stem
            if stem in ("null", "ready_leyuan", "ready2_leyuan", "ready3_match", "rest_cake") or mode in (3, 4):
                continue
            self.assertIn(stem, starts, f"Missing safe spawns for {stem}")
            self.assertGreaterEqual(len(starts[stem]), 12)
            layout = store.load(mid, fn)
            self.assertIsNotNone(layout, f"Missing layout JSON for map {mid} ({fn})")
            ents = layout.get("entities", [])
            self.assertGreater(len(ents), 0, f"Empty layout for map {mid} ({fn})")
            for ent in ents:
                self.assertIn(int(ent["base_id"]), valid_npc_ids, f"Invalid NpcBase ID {ent['base_id']} in map {mid}")
            playable_checked += 1
        self.assertGreaterEqual(playable_checked, 45)

    def test_b2_water_planes_cache_and_water_hazard_status3(self):
        self.assertTrue(WATER_CACHE_319.is_file())
        wi = default_water_world_index319()
        self.assertGreaterEqual(len(wi.maps), 20)
        # Pick miwusenlin water plane and verify Status 3 applies for normal player and skips water-immune player
        miwu = wi.maps["miwusenlin"]
        self.assertGreater(len(miwu.water_planes), 0)
        wp = miwu.water_planes[0]
        wx = (wp.min_x + wp.max_x) * 0.5
        wz = (wp.min_z + wp.max_z) * 0.5
        wy = wp.mean_y

        combat = BattleCombat319(
            1, "miwusenlin.osm", {1: 1, 2: 2}, {1: (wx, wy, wz), 2: (wx, wy, wz)},
            mode_type=1, world_index=wi, water_immune_chars={2},
        )
        # Normal player steps into water -> Status 3 added
        f_in = combat.check_water_hazard(1, wx, wy, wz)
        self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == STATUS_WATER for f in f_in))
        # Normal player leaves water -> Status 3 removed
        f_out = combat.check_water_hazard(1, wx, wy + 20.0, wz)
        self.assertTrue(any(f[:2] == b"\x08\x09" and struct.unpack_from("<H", f, 7)[0] == STATUS_WATER for f in f_out))
        # Water-immune player steps into water -> immune (no Status 3)
        self.assertEqual(combat.check_water_hazard(2, wx, wy, wz), [])

    async def test_b3_non_maya_maps_spawn_real_world_entities_zero_violations(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "batch_b.sqlite3"
            log_buf = io.StringIO()
            logger = logging.getLogger(f"test_batch_b_{id(self)}")
            logger.setLevel(logging.INFO)
            logger.handlers.clear()
            logger.propagate = False
            logger.addHandler(logging.StreamHandler(log_buf))
            gw = gw319.Gateway319(
                db, login_port=0, game_port=0, logger=logger,
                initial_level=30, initial_unbind=5000, push_p2_on_login=True,
            )
            await gw.start()
            clients: list[_Client] = []
            try:
                async def login(acct: str, nm: str):
                    gw.account_store.register(acct, "Pass319!")
                    import hashlib
                    pwd = (hashlib.md5(b"Pass319!").hexdigest()[:31] + "\0").encode("ascii")
                    r, w = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                    c1 = _Client(r, w)
                    red = await c1.ask(struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, gw.config.servers[0].index)
                                       + post.encode_fixed_cstring(acct, 48, encoding="ascii") + pwd)
                    c1.writer.close()
                    tkt = red[68:].split(b"\0", 1)[0].decode("ascii")
                    r2, w2 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                    c2 = _Client(r2, w2)
                    clients.append(c2)
                    await c2.ask(struct.pack("<BBI", 2, 1, gw319.GATEWAY_VERSION) + post.encode_fixed_cstring(tkt, 48, encoding="ascii"))
                    cl = await c2.ask(b"\x03\x0a")
                    if cl == b"\x03\x01\x00":
                        await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(nm, 32, encoding="utf8"))
                        await c2.ask(b"\x03\x02\x01")
                        cl = await c2.ask(b"\x03\x0a")
                    cid = struct.unpack_from("<I", cl, 3)[0]
                    await c2.send(struct.pack("<BBI", 3, 6, cid))
                    await c2.send(b"\x00\x01")
                    while await c2.receive() != b"\x00\x01":
                        pass
                    return c2, cid

                async def drain(cli: _Client) -> list[bytes]:
                    await cli.send(b"\x00\x01")
                    out = []
                    while True:
                        f = await cli.receive()
                        if f == b"\x00\x01":
                            return out
                        out.append(f)

                a, cid_a = await login("bb_a", "厨房甲")
                b, cid_b = await login("bb_b", "厨房乙")
                await a.send(b"\x02\x06"); await drain(a)
                await b.send(b"\x02\x06"); await drain(b)
                # Create Giant Kitchen (jurenchufang.osm, ID=8, Mode=1)
                opts_8 = struct.pack("<HIIBBHB", 8, 1200, 6, 1, 0, 0, 0)
                await a.send(struct.pack("<BBB32s32s", 14, 0, 2, "巨人厨房房".encode("utf-8"), b"") + opts_8)
                cr = await drain(a)
                rid = next(struct.unpack_from("<I", f, 2)[0] for f in cr if f[:2] == b"\x0e\x03")
                await b.send(struct.pack("<BBIB", 14, 2, rid, 0)); await drain(b)
                await a.send(b"\x04\x1a"); await drain(a)
                await b.send(b"\x04\x1a"); await drain(b)
                await b.send(b"\x0e\x1b"); await drain(b)
                await asyncio.sleep(0.15); await drain(a)
                await a.send(b"\x0e\x17"); await drain(a)
                await asyncio.sleep(0.15); await drain(b)
                await a.send(struct.pack("<BBH", 14, 0x37, 8)); await drain(a)
                await b.send(struct.pack("<BBH", 14, 0x37, 8)); await drain(b)
                await asyncio.sleep(0.15); await drain(a)
                # Send 04/1a scene ack -> must spawn Giant Kitchen buildings, towers, trees, ores, weapons, princesses!
                await a.send(b"\x04\x1a")
                scene_frames = await drain(a)
                npcs = [f for f in scene_frames if f[:2] == b"\x04\x05"]
                items = [f for f in scene_frames if f[:2] == b"\x04\x18"]
                self.assertGreaterEqual(len(npcs), 20, f"Giant Kitchen should spawn >=20 world NPCs, got {len(npcs)}")
                self.assertGreaterEqual(len(items), 10, f"Giant Kitchen should spawn >=10 weapon items, got {len(items)}")
                self.assertNotIn("tx_319_protocol_violation", log_buf.getvalue())
            finally:
                for c in clients:
                    c.writer.close()
                await gw.stop()


if __name__ == "__main__":
    unittest.main()
