"""Batch 3 Automated Verification: 3.19 Local Map Geometry, Building Mechanisms, Plaintext Physics & Guide.xml.

Verifies:
1. Full 3.19 baseline geometry cache (`artifacts/runtime_319/map_geometry_319.json`):
   - 197 3D `.shapes` curves (114 `Tanhuang` springs) via reused `_parse_shapes_file`
   - 27 `Type=Water` zones (5 tidal on `gongren`/`longbandao`/`longqundao`), 14 `NoBombProject`, 6 `Underwater`
   - 27 Building `Trigger` prefabs (`chuansongmen` -> NPC `17014`), 9 `CollionForCamp`, 2 `CollionForServer`,
     64 `longgudilao` `BornPoint` helpers (`ID=10005`)
   - `square.osm` 8 functional NPCs (`11011..11019`, `dangaofang_route`/`mohe_route` absent in `square.shapes`)
   - `paoku.osm` duplicate `60004` `pathline` dedup (2 -> 1)
   - `myhero.ini` plaintext physics (`[BigSping]`, `[TelescopicBridge]`, `[interval]`, `[player]`, `[princess1]`, `[bomb]`)
     and `resource/Guide.xml` segments
2. Live gameplay integration:
   - `gongren` 40s tidal water cycle (0s dry -> 15s high-tide Status 3 -> 35s low-tide clear)
   - `NoBombProject` water bomb fizzle (`08/18` & `04/ab`)
   - Real `.shapes` `Tanhuang` spring launch (`04/3a` + `04/3c` + `04/28` + `04/45`) & `chuansong_line` passage (`04/29` + `04/2a`)
   - `CollionForCamp` one-way camp barrier + `GameProcedure.cpp:1386-1394` client-local NPC dedup (`206/16008`, `207-208/40144-40145`)
   - `[interval] Keytime=1000ms` profession switch CD
3. End-to-end TCP Gateway test with 0 `tx_319_protocol_violation` and 0 `unmapped_319`.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_gateway import Gateway319
from server.myhero_319_map_editor import MapLayoutStore319
from server.myhero_319_map_geometry import GEOMETRY_CACHE_319, MapGeometry319
from server.myhero_319_p4_combat import BattleCombat319, STATUS_WATER
from server.myhero_319_p5_world import BattleWorld319, WorldNpc319
from tests.test_myhero_319_batch1_live_fixes import _Client


class DeepBatch3Geometry319Test(unittest.IsolatedAsyncioTestCase):
    def test_b3_01_baseline_geometry_counts_physics_and_dedup(self) -> None:
        geom = MapGeometry319(cache_path=GEOMETRY_CACHE_319)
        s = geom.summary()
        self.assertEqual(s["total_shapes"], 197)
        self.assertEqual(s["spring_shapes"], 114)
        self.assertEqual(s["water_zones"], 27)
        self.assertEqual(s["tidal_water_zones"], 5)
        self.assertEqual(s["no_bomb_zones"], 14)
        self.assertEqual(s["underwater_zones"], 6)
        self.assertEqual(s["building_triggers"], 27)
        self.assertEqual(s["building_camp_collisions"], 9)
        self.assertEqual(s["building_server_collisions"], 2)
        self.assertEqual(s["building_born_points"], 64)
        self.assertEqual(s["square_npcs"], 8)
        self.assertEqual(s["paoku_pathline_raw"], 2)
        self.assertEqual(s["paoku_pathline_deduped"], 1)
        self.assertGreaterEqual(s["guide_segments"], 20)

        # Building Trigger hint & longgudilao BornPoints
        csm = next(t for t in geom.building_triggers if t.rel_osm == "chuansongmen/cj_use_chuansongmen.osm")
        self.assertEqual(csm.npc_id_hint, 17014)
        self.assertEqual({bp.born_id for bp in geom.building_born_points}, {10001, 10002, 10005, 10006})
        self.assertTrue(all(bp.rel_osm == "longgudilao/cj_use_longgudilao.osm" for bp in geom.building_born_points))

        # Square functional NPCs & missing camera routes in square.shapes
        self.assertEqual(set(geom.square_npcs.keys()), {11011, 11012, 11013, 11015, 11016, 11017, 11018, 11019})
        self.assertFalse(geom.square_npcs[11018].route_in_shapes)  # dangaofang_route
        self.assertFalse(geom.square_npcs[11016].route_in_shapes)  # mohe_route
        self.assertTrue(geom.square_npcs[11011].route_in_shapes)   # jingjichang_route

        # myhero.ini plaintext physics constants
        self.assertAlmostEqual(geom.big_spring_curve_factor(0.5), 0.685, places=4)
        self.assertAlmostEqual(geom.telescopic_bridge_offset()[2], -14.965662, places=5)
        self.assertAlmostEqual(geom.prof_switch_cd_sec(), 1.0, places=4)
        self.assertAlmostEqual(geom.sit_heal_interval_sec(), 3.0, places=4)
        self.assertAlmostEqual(geom.small_spring_jump_height(1), 10.0, places=4)
        self.assertAlmostEqual(geom.small_spring_jump_height(6), 10.0, places=4)
        self.assertAlmostEqual(geom.physics["tigermachine"]["EatDis"], 6.0, places=4)
        self.assertAlmostEqual(geom.physics["princess1"]["EatDis"], 2.0, places=4)
        self.assertAlmostEqual(geom.physics["bomb"]["throwpower"], 21.0, places=4)

        # Client-local NPC dedup rules (GameProcedure.cpp:1386-1394)
        self.assertTrue(geom.is_client_local_npc(7, 206, 16008))
        self.assertFalse(geom.is_client_local_npc(7, 206, 16007))
        self.assertTrue(geom.is_client_local_npc(17, 207, 40144))
        self.assertTrue(geom.is_client_local_npc(17, 208, 40145))
        self.assertFalse(geom.is_client_local_npc(1, 3, 16008))

        # CollionForCamp one-way camp collision
        self.assertTrue(geom.can_pass_camp_barrier("diaobao", player_camp=1, building_camp=1))
        self.assertFalse(geom.can_pass_camp_barrier("diaobao", player_camp=2, building_camp=1))
        self.assertTrue(geom.can_pass_camp_barrier("tashao", player_camp=2, building_camp=2))
        self.assertFalse(geom.can_pass_camp_barrier("tashao", player_camp=1, building_camp=2))

    def test_b3_02_tidal_water_nobomb_shapes_and_local_npc_dedup(self) -> None:
        geom = MapGeometry319(cache_path=GEOMETRY_CACHE_319)

        # 1. gongren tidal water cycle: AniTime1=10, Height1=2, DelayTime1=10, AniTime2=10, Height2=0, DelayTime2=10
        wz = geom.waters_by_map["gongren"][0]
        self.assertTrue(wz.is_tidal)
        cx = (wz.min_x + wz.max_x) / 2.0
        cz = (wz.min_z + wz.max_z) / 2.0
        # Standing 1.5m above base water surface: dry at low tide (+0m), submerged at high tide (+2m)
        y_mid = wz.base_y + 1.5
        combat = BattleCombat319(
            map_id=6, map_filename="gongren.osm",
            camps={101: 1, 102: 2}, spawns={101: (cx, y_mid, cz), 102: (cx + 2.0, y_mid, cz)},
            map_geometry=geom,
        )
        t0 = combat.match_started_at
        f_low = combat.check_water_hazard(101, cx, y_mid, cz, now=t0 + 0.0)
        self.assertEqual(f_low, [])
        self.assertFalse(combat.combatants[101].in_water)

        f_high = combat.check_water_hazard(101, cx, y_mid, cz, now=t0 + 15.0)
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in f_high))
        self.assertTrue(combat.combatants[101].in_water)
        self.assertIn(STATUS_WATER, combat.combatants[101].statuses)

        f_ebb = combat.check_water_hazard(101, cx, y_mid, cz, now=t0 + 35.0)
        self.assertTrue(any(f[:2] == b"\x08\x09" for f in f_ebb))
        self.assertFalse(combat.combatants[101].in_water)

        # 2. Profession switch 1000ms CD (myhero.ini [interval] Keytime=1000)
        bc1, pv1 = combat.handle_change_profession_level(101, 2, 1, enforce_cd=True, now=t0 + 10.0)
        self.assertTrue(bc1 and pv1)
        bc2, pv2 = combat.handle_change_profession_level(101, 2, 2, enforce_cd=True, now=t0 + 10.3)
        self.assertEqual((bc2, pv2), ([], []))  # blocked within 1000ms CD
        bc3, pv3 = combat.handle_change_profession_level(101, 2, 2, enforce_cd=True, now=t0 + 11.2)
        self.assertTrue(bc3 and pv3)

        # 3. NoBombProject suppression on haizeilaixi
        nb = geom.no_bomb_by_map["haizeilaixi"][0]
        nbx = (nb.min_x + nb.max_x) / 2.0
        nbz = (nb.min_z + nb.max_z) / 2.0
        combat_hz = BattleCombat319(
            map_id=901, map_filename="haizeilaixi.osm",
            camps={201: 1, 202: 2}, spawns={201: (nbx, 10.0, nbz), 202: (nbx + 0.5, 10.0, nbz)},
            map_geometry=geom,
        )
        hp_before = combat_hz.combatants[202].cur_hp
        bomb_0818 = struct.pack("<BBHB?Bffffff", 8, 0x18, 28, 1, False, 1, nbx, 10.0, nbz, nbx + 0.5, 10.0, nbz)
        bc_nb, _ = combat_hz.handle_fly_effect(201, bomb_0818, {201: (nbx, 10.0, nbz), 202: (nbx + 0.5, 10.0, nbz)})
        self.assertTrue(any(f[:2] == b"\x08\x19" for f in bc_nb))
        self.assertEqual(combat_hz.combatants[202].cur_hp, hp_before, "NoBombProject must suppress bomb AoE damage")

        # 4. Real .shapes spring (Tanhuang on jixiedao) & passage (chuansong_line on dangaoshengyan)
        world_jx = BattleWorld319(
            map_id=2, map_name="悬空飞艇", osm_file="jixiedao.osm",
            mode_type=1, combat=combat, map_geometry=geom,
        )
        sp_traj = geom.find_nearest_spring("jixiedao", 0.0, 0.0)
        self.assertIsNotNone(sp_traj)
        world_jx.npcs[9601] = WorldNpc319(
            npc_id=9601, kind="spring", base_id=17001, camp=0,
            x=sp_traj.start[0], y=sp_traj.start[1], z=sp_traj.start[2],
            cur_hp=100, max_hp=100,
        )
        world_jx.npcs[9603] = WorldNpc319(
            npc_id=9603, kind="tower", base_id=13001, camp=1,
            x=0.0, y=0.0, z=0.0, cur_hp=500, max_hp=500,
        )
        positions = {101: (sp_traj.start[0], sp_traj.start[1], sp_traj.start[2])}
        sp_frames = world_jx.handle_trigger_npc(101, 101, 1, 9601, positions)
        self.assertIn(b"\x04\x3a", {f[:2] for f in sp_frames})
        f_3c = next(f for f in sp_frames if f[:2] == b"\x04\x3c")
        self.assertIn(sp_traj.name.encode("ascii"), f_3c)
        self.assertAlmostEqual(positions[101][0], sp_traj.end[0], places=3)
        self.assertAlmostEqual(positions[101][2], sp_traj.end[2], places=3)

        world_ds = BattleWorld319(
            map_id=103, map_name="蛋糕盛宴", osm_file="dangaoshengyan.osm",
            mode_type=2, combat=combat, map_geometry=geom,
        )
        world_ds.npcs[9602] = WorldNpc319(
            npc_id=9602, kind="passage", base_id=17014, camp=0,
            x=-10.0, y=0.0, z=2.0,
            cur_hp=100, max_hp=100,
        )
        ps_frames = world_ds.handle_trigger_npc(101, 101, 1, 9602, positions)
        f_29 = next(f for f in ps_frames if f[:2] == b"\x04\x29")
        self.assertIn(b"chuansong_line", f_29)

        # CollionForCamp on BattleWorld319 tower
        self.assertTrue(world_jx.can_pass_building_camp_barrier(101, 9603))
        self.assertFalse(world_jx.can_pass_building_camp_barrier(102, 9603))

        # 5. Client-local NPC dedup when loading maliao_id206.json (mode 7 / map 206 -> skip 16008)
        world_206 = BattleWorld319(
            map_id=206, map_name="金币大作战", osm_file="maliao.osm",
            mode_type=7, combat=combat, layout_store=MapLayoutStore319(), map_geometry=geom,
        )
        self.assertFalse(
            any(n.base_id == 16008 for n in world_206.npcs.values()),
            "Mode 7 map 206 must NOT server-spawn client-local 16008 coin NPCs",
        )
        self.assertTrue(
            any(n.base_id == 16007 for n in world_206.npcs.values()),
            "Non-client-local 16007 treasure boxes should remain spawned",
        )

    async def _collect_until_ping(self, c: _Client) -> list[bytes]:
        await c.send(b"\x00\x01")
        out: list[bytes] = []
        while True:
            f = await c.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def test_b3_03_e2e_tcp_shapes_spring_bridge_and_guide_xml_zero_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_buf = io.StringIO()
            logger = logging.getLogger(f"test_deep_b3_{id(self)}")
            logger.handlers.clear()
            logger.propagate = False
            logger.setLevel(logging.INFO)
            logger.addHandler(logging.StreamHandler(log_buf))
            gw = Gateway319(
                Path(td) / "b3_geom.sqlite3",
                login_port=0,
                game_port=0,
                logger=logger,
                initial_level=30,
                initial_unbind=5000,
                push_p2_on_login=False,
            )
            await gw.start()
            conns: list[_Client] = []
            try:
                gw.account_store.register("b3_geom_user", "Pass319!")
                md5_hex = hashlib.md5(b"Pass319!").hexdigest()
                pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
                r1, w1 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                c1 = _Client(r1, w1)
                conns.append(c1)
                redir = await c1.ask(
                    struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, gw.config.servers[0].index)
                    + post.encode_fixed_cstring("b3_geom_user", 48, encoding="ascii")
                    + pwd_slot
                )
                ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")

                r2, w2 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                cli = _Client(r2, w2)
                conns.append(cli)
                await cli.ask(
                    struct.pack("<BBI", 2, 1, gw319.GATEWAY_VERSION)
                    + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
                )
                clist = await cli.ask(b"\x03\x0a")
                if clist == b"\x03\x01\x00":
                    await cli.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring("GeomHero", 32, encoding="utf8"))
                    await cli.ask(b"\x03\x02\x01")
                    clist = await cli.ask(b"\x03\x0a")
                cid = struct.unpack_from("<I", clist, 3)[0]
                await cli.send(struct.pack("<BBI", 3, 6, cid))
                await self._collect_until_ping(cli)
                await cli.send(b"\x04\x1a")
                await self._collect_until_ping(cli)

                # 07/8e Guide.xml segment 2 key step 5
                await cli.send(struct.pack("<BBHi", 7, 0x8E, 2, 5))
                await self._collect_until_ping(cli)
                flags = gw.p2.store.list_func_used(cid)
                self.assertIn((97, 2), flags, "Guide.xml segment 2 key step 5 should mark key completion")

                # Enter hall -> create room directly on map 2 (jixiedao.osm, 18 Tanhuang springs) -> start battle
                await cli.send(struct.pack("<BB", 2, 6))
                await self._collect_until_ping(cli)
                create_0e00 = (
                    struct.pack("<BBB32s32s", 14, 0, 2, b"GeomTest", b"")
                    + struct.pack("<HIIBBHB", 2, 1200, 6, 1, 0, 0, 0)
                )
                await cli.send(create_0e00)
                await self._collect_until_ping(cli)
                # Enter prepare scene (04/1a) -> Start battle (0e/17) -> Load map 2 done (0e/37) -> CompleteIntoScene (04/1a)
                await cli.send(struct.pack("<BB", 4, 0x1A))
                await self._collect_until_ping(cli)
                await cli.send(struct.pack("<BB", 14, 0x17))
                await self._collect_until_ping(cli)
                await asyncio.sleep(0.1)
                await cli.send(struct.pack("<BBH", 14, 0x37, 2))
                await self._collect_until_ping(cli)
                await asyncio.sleep(0.1)
                await cli.send(struct.pack("<BB", 4, 0x1A))
                await self._collect_until_ping(cli)

                # 04/25 small spring -> height must match myhero.ini [player] bigjump=10.0
                await cli.send(struct.pack("<BBI", 4, 0x25, 17001))
                f_small = await self._collect_until_ping(cli)
                f_28 = next((f for f in f_small if f[:2] == b"\x04\x28"), None)
                self.assertIsNotNone(f_28)
                _, _, _cid, jh, _jx, _jz = struct.unpack("<BBIfff", f_28)
                self.assertAlmostEqual(jh, 10.0, places=3)

                # 04/26 big spring compress -> real .shapes Tanhuang line via 04/3a + 04/3c + 04/45
                await cli.send(struct.pack("<BBI", 4, 0x26, 17001))
                f_big = await self._collect_until_ping(cli)
                ops_big = {f[:2] for f in f_big}
                self.assertIn(b"\x04\x3a", ops_big)
                self.assertIn(b"\x04\x3c", ops_big)
                self.assertIn(b"\x04\x45", ops_big)
                f_3c = next(f for f in f_big if f[:2] == b"\x04\x3c")
                self.assertIn(b"Tanhuang", f_3c)

                # 04/5f telescopic bridge -> 04/8b applying myhero.ini [TelescopicBridge] revPosZ=-14.965662
                await cli.send(struct.pack("<BBI", 4, 0x5F, 17009))
                f_br = await self._collect_until_ping(cli)
                self.assertTrue(any(f[:2] == b"\x04\x8b" for f in f_br))

                # Verify 0 protocol violations & 0 unmapped frames
                logs = log_buf.getvalue()
                self.assertNotIn("tx_319_protocol_violation", logs)
                self.assertNotIn("unmapped_319", logs)
            finally:
                for c in conns:
                    try:
                        c.writer.close()
                        await c.writer.wait_closed()
                    except Exception:
                        pass
                await gw.stop()


if __name__ == "__main__":
    unittest.main()
