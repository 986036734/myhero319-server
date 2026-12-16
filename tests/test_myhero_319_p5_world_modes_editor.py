"""3.19 P5 Automated Verification: Interactive Maya Gold City (ID 3), Neutral Multi-Stage Ore/Tree,
Cross-Team 1.5s Delayed Weapon Pickup, 15s (+1/s) Watchtower & Portal, Princess E-Carry & Settlement/Box,
Cake Rest Room (ID 301), Extended Modes (Zombie/Yingzhigu/Parkour/Expedition/Random), and Admin `/ed` Map Editor.

Note: Automated protocol tests do NOT substitute for real 3.19 MyHeroes.exe verification.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
from pathlib import Path
import struct
import tempfile
import time
import unittest

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, Gateway319, PLATFORM_VERSION, ZONE_ID
from server.myhero_319_map_editor import MapLayoutStore319
from server.myhero_319_p5_world import ITEM_ORE, ORE_STAGES
from tests.test_myhero_319_gateway import Wire as _Client


def _encode_chat(text: str, channel: int = 1) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<BBBH", 5, 3, channel, len(raw)) + raw


class P5WorldModesEditor319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p5.sqlite3"
        self.maps_dir = Path(self.tmp.name) / "maps_319"
        self.maps_dir.mkdir(parents=True, exist_ok=True)
        # Copy sample populated huangjincheng_id3 fixture into temp layout store so `/ed save` never dirties repo
        src_layout = Path(__file__).resolve().parent / "fixtures" / "huangjincheng_id3_sample.json"
        (self.maps_dir / "huangjincheng_id3.json").write_bytes(src_layout.read_bytes())

        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p5_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger, acceptance=True, initial_level=30, push_p2_on_login=True,
        )
        # Configure fast pickup delay (0.3s) and temp layout store for deterministic test timing
        self.gateway.rooms319.layout_store = MapLayoutStore319(self.maps_dir)
        self.gateway.rooms319.map_editor.store = self.gateway.rooms319.layout_store
        self.gateway.rooms319.pickup_delay_sec = 0.30
        await self.gateway.start()
        self.clients: list[_Client] = []

    async def asyncTearDown(self):
        for cli in self.clients:
            try:
                cli.writer.close()
            except Exception:
                pass
        await self.gateway.stop()
        self.logger.removeHandler(self.handler)
        self.tmp.cleanup()

    async def _connect_game(self) -> _Client:
        r, w = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        cli = _Client(r, w)
        self.clients.append(cli)
        return cli

    async def _collect_until_ping(self, cli: _Client) -> list[bytes]:
        await cli.send(b"\x00\x01")
        out = []
        while True:
            f = await cli.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def _login_hall(self, account: str, char_name: str):
        self.gateway.account_store.register(account, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game()
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c1.writer.close()

        c2 = await self._connect_game()
        await c2.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid_bytes = clist[3:7]
        cid, = struct.unpack("<I", cid_bytes)
        await c2.send(b"\x03\x06" + cid_bytes)
        await self._collect_until_ping(c2)
        await c2.send(b"\x02\x06")
        await self._collect_until_ping(c2)
        return c2, cid

    async def _start_match(self, a_cli: _Client, b_cli: _Client | None, map_opts: bytes, map_id: int):
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, b"P5Room", b"") + map_opts)
        frames = await self._collect_until_ping(a_cli)
        info = next(f for f in frames if f[:2] == b"\x0e\x03")
        rid, = struct.unpack_from("<I", info, 2)
        await a_cli.send(b"\x04\x1a")
        await self._collect_until_ping(a_cli)

        if b_cli is not None:
            await b_cli.send(struct.pack("<BBIB", 14, 2, rid, 0))
            await self._collect_until_ping(b_cli)
            await b_cli.send(b"\x04\x1a", b"\x0e\x1b")
            await self._collect_until_ping(b_cli)
            await self._collect_until_ping(a_cli)

        await a_cli.send(b"\x0e\x17")
        await self._collect_until_ping(a_cli)
        await a_cli.send(struct.pack("<BBH", 14, 0x37, map_id))
        if b_cli is not None:
            await self._collect_until_ping(b_cli)
            await b_cli.send(struct.pack("<BBH", 14, 0x37, map_id))
            await self._collect_until_ping(b_cli)
        await self._collect_until_ping(a_cli)

        await a_cli.send(b"\x04\x1a")
        a_init = await self._collect_until_ping(a_cli)
        b_init = []
        if b_cli is not None:
            await b_cli.send(b"\x04\x1a")
            b_init = await self._collect_until_ping(b_cli)
        return rid, a_init, b_init

    async def test_p5_01_maya_id3_world_harvest_cross_team_weapon_delay_tower_and_princess_settlement(self):
        a_cli, a_id = await self._login_hall("p5alpha", "金城蓝")
        b_cli, b_id = await self._login_hall("p5bravo", "金城红")

        # Maya Gold City ID 3 (Mode 1 SavePrincess) — strictly distinct from ID 503 Mode 8 TeamPK
        opts_id3 = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        rid, a_init, _ = await self._start_match(a_cli, b_cli, opts_id3, 3)

        # Verify initial world sync: 0e/0b camp data, 0e/56 princess data, 04/05 NPCs, 04/18 weapons
        self.assertTrue(any(f[:2] == b"\x0e\x0b" and len(f) == 35 for f in a_init))
        self.assertTrue(any(f[:2] == b"\x0e\x56" and len(f) == 24 for f in a_init))
        self.assertTrue(any(f[:2] == b"\x04\x05" and len(f) == 34 for f in a_init))
        self.assertTrue(any(f[:2] == b"\x04\x18" and len(f) == 19 for f in a_init))

        settings = self.gateway.rooms319.settings[rid]
        world = settings.current.world
        combat = settings.current.combat
        self.assertEqual(world.map_id, 3)
        self.assertEqual(world.mode_type, 1)

        # 1) Multi-stage Neutral Ore harvesting (NO instant vanish on hit 1!): Red hits neutral ore 9403
        ore = world.npcs[9403]
        self.assertEqual(ore.base_id, ORE_STAGES[0])  # 20002
        hit_ore = struct.pack("<BBHBfffBIB?", 8, 1, 2, 1, ore.x, ore.z, ore.y, 1, 9403, 2, False)
        await b_cli.send(hit_ore)
        hit_frames = await self._collect_until_ping(b_cli)
        # Ore stepped to 20003 (not vanished!) and spawned neutral ore item (baseID=8)
        self.assertEqual(world.npcs[9403].base_id, ORE_STAGES[1])
        ore_drop = next(it for it in world.items.values() if it.base_id == ITEM_ORE)
        self.assertTrue(any(f[:2] == b"\x04\x18" and struct.unpack_from("<H", f, 7)[0] == ITEM_ORE for f in hit_frames))

        # Red carries ore (04/10) -> ore slowdown applied, then delivers to Red building 9111 (04/3e) -> 0e/0d mineral=1
        spd_before_ore = combat.combatants[b_id].move_speed
        await b_cli.send(struct.pack("<BBIB", 4, 0x10, ore_drop.item_id, 3))
        carry_ore_frames = await self._collect_until_ping(b_cli)
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in carry_ore_frames))
        self.assertLess(combat.combatants[b_id].move_speed, spd_before_ore)
        bld9111 = world.npcs[9111]
        settings.current.positions[b_id] = (bld9111.x, bld9111.y, bld9111.z)
        await b_cli.send(struct.pack("<BBBIffI", 4, 0x3E, 3, ore_drop.item_id, bld9111.x, bld9111.z, 9111))
        deliv_frames = await self._collect_until_ping(b_cli)
        self.assertTrue(any(f[:2] == b"\x0e\x0d" and struct.unpack_from("<I", f, 2)[0] == 1 for f in deliv_frames))
        self.assertEqual(world.camp_mineral[2], 1)

        # 2) Cross-team weapon pickup with 1.5s (0.3s in test) animation delay: Blue picks up Red's warrior sword (bld 9113)
        red_sword_id = world.npcs[9113].spawned_item_id
        self.assertEqual(combat.combatants[a_id].prof_id, 1)
        self.assertEqual(combat.combatants[a_id].max_hp, 100)
        await a_cli.send(struct.pack("<BBIB", 4, 0x10, red_sword_id, 3))
        await self._collect_until_ping(a_cli)
        # Immediately after pickup request, animation hasn't finished yet -> still villager (1, 1)!
        self.assertEqual(combat.combatants[a_id].prof_id, 1)
        self.assertEqual(combat.combatants[a_id].max_hp, 100)
        # Wait past pickup delay so server's live poll tick finishes the 1.5s (0.3s) animation!
        await asyncio.sleep(0.55)
        pickup_done = await self._collect_until_ping(a_cli)
        self.assertEqual(combat.combatants[a_id].prof_id, 3)  # Warrior!
        self.assertEqual(combat.combatants[a_id].max_hp, 180)
        self.assertTrue(any(f[:2] == b"\x07\x0c" for f in pickup_done))
        self.assertTrue(any(f[:2] == b"\x08\x03" for f in pickup_done))

        # 3) Watchtower 15s continuous capture (+1 score/sec) + Friendly heal & teleport + Portal teleport
        tower = world.npcs[9202]  # neutral center tower
        settings.current.positions[a_id] = (tower.x, tower.y, tower.z)
        score_before = world.camp_scores[1]
        # Tick 1 second -> +1 score during capture, NOT yet flipped!
        t1_bc, _ = world.tick(1.0, settings.current.positions)
        self.assertEqual(world.camp_scores[1], score_before + 1)
        self.assertEqual(tower.camp, 0)
        self.assertTrue(any(f[:2] == b"\x04\x32" for f in t1_bc))
        # Tick remaining 14 seconds -> +14 more score (total +15) AND flips tower to camp 1!
        for _ in range(14):
            world.tick(1.0, settings.current.positions)
        self.assertEqual(world.camp_scores[1], score_before + 15)
        self.assertEqual(tower.camp, 1)

        # Injured Blue enters allied tower 9202 (04/1d) -> heals HP & teleports to allied tower 9201!
        combat.combatants[a_id].cur_hp = 100
        await a_cli.send(struct.pack("<BBI", 4, 0x1D, 9202))
        tw_frames = await self._collect_until_ping(a_cli)
        self.assertGreater(combat.combatants[a_id].cur_hp, 100)
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in tw_frames))

        # Neutral portal 9301 -> move within range & teleport to paired 9302!
        p9301 = world.npcs[9301]
        settings.current.positions[a_id] = (p9301.x, p9301.y, p9301.z)
        await a_cli.send(struct.pack("<BBI", 4, 0x2B, 9301))
        pt_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in pt_frames))
        self.assertAlmostEqual(settings.current.positions[a_id][0], 16.0, places=1)

        # 4) Princess E-Carry (04/10) -> slowdown -> Put down at Blue throne (-65.006, -43.531) -> Victory & Settlement!
        spd_before_pr = combat.combatants[a_id].move_speed
        await a_cli.send(struct.pack("<BBIB", 4, 0x10, 9001, 2))
        pr_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in pr_frames))
        self.assertTrue(any(f[:2] == b"\x0e\x09" for f in pr_frames))
        self.assertLess(combat.combatants[a_id].move_speed, spd_before_pr)

        star_before = self.gateway.wallet319.get_for_account("p5alpha").cash
        await a_cli.send(struct.pack("<BBBIffI", 4, 0x3E, 2, 9001, -65.0, -43.5, 0))
        win_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(world.finished)
        self.assertEqual(world.win_camp, 1)
        self.assertTrue(any(f == b"\x0e\x30\x01" for f in win_frames))
        self.assertTrue(any(f[:2] == b"\x0e\x3b" and len(f) == 68 for f in win_frames))
        self.assertTrue(any(f[:2] == b"\x0e\x3c" for f in win_frames))
        self.assertTrue(any(f[:2] == b"\x0e\x3d" for f in win_frames))
        # Star currency persisted!
        self.assertGreater(self.gateway.wallet319.get_for_account("p5alpha").cash, star_before)

        # Open War-End Box (04/2b) -> 04/52 + persistent bag reward
        bag_before = len(self.gateway.p2.store.list_items(a_id))
        await a_cli.send(struct.pack("<BBI", 4, 0x2B, 16005))
        box_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f == struct.pack("<BBI", 4, 0x52, a_id) for f in box_frames))
        self.assertEqual(len(self.gateway.p2.store.list_items(a_id)), bag_before + 1)

        # Finalize settlement return -> room returns cleanly to PREPARE_ROOM ready for match 2!
        self.gateway.rooms319.complete_settlement_return(rid)
        await asyncio.sleep(0.12)
        ret_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x0e\x2a" for f in ret_frames))
        self.assertIsNone(self.gateway.rooms319.settings[rid].current)

        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())

    async def test_p5_02_cake_rest_room_extended_modes_and_admin_map_editor(self):
        adm_cli, adm_id = await self._login_hall("admin", "管地图")
        usr_cli, usr_id = await self._login_hall("p5guest", "普通玩")

        # 1) Cake Rest Room (0e/47 -> Map 301 rest_cake.osm -> C2S 04/1a -> 04/05+04/77) + construct cake (04/72)
        await usr_cli.send(b"\x0e\x47")
        cake_enter = await self._collect_until_ping(usr_cli)
        self.assertTrue(any(f[:2] == b"\x04\x14" and struct.unpack_from("<H", f, 2)[0] == 301 for f in cake_enter))
        self.assertTrue(any(f[:2] == b"\x04\x7a" for f in cake_enter))
        self.assertTrue(any(f[:2] == b"\x0e\x48" and len(f) == 117 for f in cake_enter))
        await usr_cli.send(b"\x04\x1a")
        cake_ack = await self._collect_until_ping(usr_cli)
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in cake_ack))
        self.assertTrue(any(f[:2] == b"\x04\x77" and len(f) == 19 for f in cake_ack))
        await usr_cli.send(struct.pack("<BBI", 4, 0x72, 88001))
        cake_build = await self._collect_until_ping(usr_cli)
        self.assertTrue(any(f[:2] == b"\x04\x76" for f in cake_build))
        self.assertTrue(any(f[:2] == b"\x04\x78" for f in cake_build))
        # Return guest to hall
        await usr_cli.send(b"\x02\x06")
        await self._collect_until_ping(usr_cli)

        # 2) Extended modes validation: Zombie (401 Mode 6), Yingzhigu (7 Mode 1 & 511 Mode 8),
        #    Parkour (601 Mode 14), Expedition (2000 Mode 15), Random (9000 Mode 1)
        cat = self.gateway.rooms319.catalog
        for mid, mode_id in ((401, 6), (402, 6), (7, 1), (511, 8), (601, 14), (2000, 15), (9000, 1)):
            row = cat.maps[mid]
            cap = int(str(row["userNumMaxLimitList"]).split(";")[0]) if row["userNumMaxLimitList"] else 6
            secs = int(str(row["timeLimitList"]).split(";")[0]) if row["timeLimitList"] else 0
            bouts = int(str(row["BoutTimesList"]).split(";")[0]) if row["BoutTimesList"] else 0
            lives = int(str(row["TeamLifeList"]).split(";")[0]) if row["TeamLifeList"] else 0
            diff = int(row["difficulty"])
            raw = struct.pack("<HIIBBHB", mid, secs, cap, mode_id, bouts, lives, diff)
            res = cat.validate_map(raw, 30, allow_extended=True)
            self.assertEqual(res["map_id"], mid)
            self.assertEqual(res["game_mode"], mode_id)

        # Launch actual Zombie Mode 6 (ID 401) match and verify 04/88 + 04/57 + 04/6f + 04/a3
        z_row = cat.maps[401]
        z_opts = struct.pack(
            "<HIIBBHB", 401,
            int(str(z_row["timeLimitList"]).split(";")[0]) if z_row["timeLimitList"] else 0,
            int(str(z_row["userNumMaxLimitList"]).split(";")[0]),
            6,
            int(str(z_row["BoutTimesList"]).split(";")[0]) if z_row["BoutTimesList"] else 0,
            0, int(z_row["difficulty"]),
        )
        rid, z_init, _ = await self._start_match(adm_cli, usr_cli, z_opts, 401)
        self.assertTrue(any(f[:2] == b"\x04\x57" and len(f) == 11 for f in z_init))
        self.assertTrue(any(f[:2] == b"\x04\x6f" and len(f) == 6 for f in z_init))
        self.assertTrue(any(f[:2] == b"\x04\xa3" and len(f) == 4 for f in z_init))

        # 3) Admin-only live `/ed` map editor
        world = self.gateway.rooms319.settings[rid].current.world
        # Non-admin denied!
        await usr_cli.send(_encode_chat("/ed place tower 1 5 5"))
        denied = await self._collect_until_ping(usr_cli)
        self.assertTrue(any("权限不足" in f.decode("utf-8", "ignore") for f in denied))
        self.assertEqual(len(world.npcs), 0)

        # Admin clears, places tower & ore, moves tower, saves to temp JSON, clears, reloads!
        await adm_cli.send(_encode_chat("/ed place tower 1 12.5 -8.0"))
        pl1 = await self._collect_until_ping(adm_cli)
        self.assertEqual(len(world.npcs), 1)
        tid = next(iter(world.npcs))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in pl1))

        await adm_cli.send(_encode_chat(f"/ed move {tid} 20.0 -4.0"))
        mv1 = await self._collect_until_ping(adm_cli)
        self.assertAlmostEqual(world.npcs[tid].x, 20.0, places=1)
        self.assertTrue(any(f[:2] == b"\x04\x22" for f in mv1))

        await adm_cli.send(_encode_chat("/ed place ore 0 4.0 6.0"))
        await self._collect_until_ping(adm_cli)
        self.assertEqual(len(world.npcs), 2)

        await adm_cli.send(_encode_chat("/ed publish"))
        sv = await self._collect_until_ping(adm_cli)
        self.assertTrue(any("已发布 2 个静态布局实体" in f.decode("utf-8", "ignore") for f in sv))
        self.assertTrue((self.maps_dir / "jiangshisenlin_id401.json").is_file())

        await adm_cli.send(_encode_chat("/ed clear"))
        await self._collect_until_ping(adm_cli)
        self.assertEqual(len(world.npcs), 0)

        await adm_cli.send(_encode_chat("/ed reload"))
        await self._collect_until_ping(adm_cli)
        self.assertEqual(len(world.npcs), 2)
        self.assertAlmostEqual(world.npcs[tid].x, 20.0, places=1)

        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
