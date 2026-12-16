"""Regression tests for 2026-12-16 live playtest bugfixes:
1. Quest (`16/03` AllQuestData loop/freshTime, `16/01` AllQuestData) & Active Value (`07/80` on login + turn-in).
2. Cake Room `04/1a` scene-ready NPC 11021 + Cake Masters 11022-11024 at `cj_dangaozhantai`, `04/72`->`04/73` & EXP feedback.
3. Watchtower `04/1d` roof launch/teleport/capture, Profession Building `04/40`+`04/34` Lv1->Lv2 upgrade, Suite/EquipBase HP+buffs.
4. Expedition PVE authentic Pirate (`40106..40114`) & Elemental (`40137..40143`) rosters + active chase & attack AI.
5. Upgraded `/ed` Chinese/English building placement system authorized for all registered accounts (`near`/`mirror`/`undo`/`pos`).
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

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_map_editor import AdminMapEditor319, MapLayoutStore319
from server.myhero_319_p4_combat import BattleCombat319, ENTITY_NPC, STATUS_SUITE_REVIVE_BOOST
from server.myhero_319_p5_world import BattleWorld319, ITEM_ORE, ITEM_WOOD, SceneItem319, WorldNpc319
from tests.test_myhero_319_batch1_live_fixes import _Client


class LivePlaytestBugfixes319Test(unittest.IsolatedAsyncioTestCase):
    async def _collect_until_ping(self, c: _Client) -> list[bytes]:
        await c.send(b"\x00\x01")
        out: list[bytes] = []
        while True:
            f = await c.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def test_01_quest_active_value_and_cake_room_041a_render_and_baking_exp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_buf = io.StringIO()
            logger = logging.getLogger(f"test_livefix_1_{id(self)}")
            logger.handlers.clear()
            logger.propagate = False
            logger.setLevel(logging.INFO)
            logger.addHandler(logging.StreamHandler(log_buf))
            gw = gw319.Gateway319(
                Path(td) / "livefix1.sqlite3",
                login_port=0,
                game_port=0,
                logger=logger,
                initial_level=30,
                initial_unbind=5000,
                push_p2_on_login=True,
            )
            await gw.start()
            conns: list[_Client] = []
            try:
                gw.account_store.register("test11", "Pass319!")
                md5_hex = hashlib.md5(b"Pass319!").hexdigest()
                pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
                r1, w1 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                c1 = _Client(r1, w1)
                conns.append(c1)
                redir = await c1.ask(
                    struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, gw.config.servers[0].index)
                    + post.encode_fixed_cstring("test11", 48, encoding="ascii")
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
                    await cli.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring("LiveHero", 32, encoding="utf8"))
                    await cli.ask(b"\x03\x02\x01")
                    clist = await cli.ask(b"\x03\x0a")
                cid = struct.unpack_from("<I", clist, 3)[0]
                await cli.send(struct.pack("<BBI", 3, 6, cid))
                boot = await self._collect_until_ping(cli)

                # 1. Verify 07/80 ActiveValue pushed on login with active=10/100 + 16/03 AllQuestData loop/freshTime
                f_80 = next((f for f in boot if f[:2] == b"\x07\x80"), None)
                self.assertIsNotNone(f_80, "Login must push 07/80 S2C_SendActiveValueCommand")
                val, max_val = struct.unpack_from("<II", f_80, 2)
                self.assertEqual((val, max_val), (10, 100))

                f_1603 = next((f for f in boot if f[:2] == b"\x16\x03"), None)
                self.assertIsNotNone(f_1603)
                all_cls = gw.p6.protos.get_message_class("command.quest.AllQuestData")
                parsed_q = all_cls()
                parsed_q.ParseFromString(f_1603[4:])
                self.assertGreaterEqual(len(parsed_q.questData), 2)
                self.assertEqual(parsed_q.dayChallengeQuestLoop, 1)
                self.assertGreater(parsed_q.freshDayChallengeQuestTimeInSec, int(time.time()))

                # Verify 16/11 accept next daily returns valid AllQuestData in 16/01
                await cli.send(b"\x16\x11")
                add_q_frames = await self._collect_until_ping(cli)
                f_1601 = next((f for f in add_q_frames if f[:2] == b"\x16\x01"), None)
                self.assertIsNotNone(f_1601)
                parsed_add = all_cls()
                parsed_add.ParseFromString(f_1601[4:])
                self.assertEqual(len(parsed_add.questData), 1)

                # Complete square sync then enter Cake Room (0e/47) -> send 04/1a AFTER rest_cake.osm loads!
                await cli.send(b"\x04\x1a")
                await self._collect_until_ping(cli)
                await cli.send(b"\x0e\x47")
                await self._collect_until_ping(cli)

                # 2. Verify 04/1a re-emits Cake NPC 11021 (at cj_dangaozhantai) + Cake Masters 11022..11024 + 04/77 + 04/78
                await cli.send(b"\x04\x1a")
                ready_cake = await self._collect_until_ping(cli)
                spawned_bases = {
                    struct.unpack_from("<H", f, 7)[0]
                    for f in ready_cake
                    if f[:2] == b"\x04\x05" and len(f) == 34
                }
                self.assertTrue({11021, 11022, 11023, 11024}.issubset(spawned_bases), f"Missing cake NPCs: {spawned_bases}")
                self.assertTrue(any(f[:2] == b"\x04\x77" for f in ready_cake))
                self.assertTrue(any(f[:2] == b"\x04\x78" for f in ready_cake))

                # Start baking (04/72) -> verify 04/73 baking animation + 04/76 progress + 05/09 feedback
                await cli.send(struct.pack("<BBI", 4, 0x72, 88001))
                bake_start = await self._collect_until_ping(cli)
                self.assertTrue(any(f[:2] == b"\x04\x73" for f in bake_start))
                self.assertTrue(any(f[:2] == b"\x04\x76" for f in bake_start))
                self.assertTrue(any(f[:2] == b"\x05\x09" for f in bake_start))

                # Advance baking ticks -> verify 04/78 + 04/79 EXP + 07/0f + 05/09 completion feedback
                ch = gw.rooms319.rest_room.channel_of(cid)
                t_sim = time.monotonic() + 2.0
                for step in range(11):
                    gw.rooms319.rest_room.tick(
                        t_sim + step * 1.1,
                        level_store=gw.level_store,
                        level_table=gw.rooms319.catalog.levels,
                    )
                await asyncio.sleep(0.15)
                bake_done = await self._collect_until_ping(cli)
                self.assertTrue(any(f[:2] == b"\x04\x79" for f in bake_done), "Cake completion must emit 04/79 EXP sum")
                self.assertTrue(any(f[:2] == b"\x04\x78" for f in bake_done))
                self.assertTrue(any(f[:2] == b"\x07\x0f" for f in bake_done))
                self.assertGreater(gw.rooms319.rest_room._player_stats(cid).exp_sum, 0)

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

    def test_02_tower_building_upgrade_suite_and_expedition_ai(self) -> None:
        # 1. Suite + EquipBase HP bonus in BattleCombat319
        combat = BattleCombat319(
            2000, "haizeilaixi.osm", {1: 1}, {1: (-72.0, 34.0, -17.0)},
            mode_type=15,
            suite_buffs_by_char={1: {STATUS_SUITE_REVIVE_BOOST}},
            equip_hp_bonus_by_char={1: {0: 35, 3: 25}},
        )
        c1 = combat.combatants[1]
        self.assertEqual(c1.max_hp, 135)  # 100 base + 35 global equip HP
        self.assertGreater(c1.attack, 15)  # Suite 3030 +15% attack boost
        c1.apply_profession(3, 1, keep_ratio=False)
        self.assertEqual(c1.max_hp, 240)  # 180 warrior + 35 global + 25 warrior equip HP

        # 2. Pirate expedition roster & active chase/attack AI + single-tower roof boost
        world_hz = BattleWorld319(
            2000, "海贼来袭", "haizeilaixi.osm", 15, combat, layout_store=MapLayoutStore319()
        )
        mob_bases = {n.base_id for n in world_hz.npcs.values() if n.kind == "monster"}
        self.assertTrue({40106, 40107, 40108, 40114}.issubset(mob_bases), f"Pirate roster missing diversity: {mob_bases}")

        # Single friendly tower 04/1d must launch player onto roof (04/28 + 04/21), NEVER empty []
        tower = next(n for n in world_hz.npcs.values() if n.kind == "tower")
        positions = {1: (tower.x, tower.y, tower.z)}
        tw_frames = world_hz.handle_into_tower(1, tower.npc_id, positions)
        self.assertTrue(any(f[:2] == b"\x04\x28" for f in tw_frames))
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in tw_frames))
        self.assertGreater(positions[1][1], tower.y + 4.0)

        # Initial scene emits 04/40 SetIsBuilt + 04/34 ProfessionBuildingData(2,2)
        init_f = world_hz.initial_scene_frames(1, 1, int(time.time()))
        self.assertTrue(any(f[:2] == b"\x04\x40" for f in init_f))
        self.assertTrue(any(f[:2] == b"\x04\x34" for f in init_f))

        # Deliver 2 wood + 2 ore via 04/64 -> weapon_building upgrades Lv1->Lv2 (weapon 11->16)!
        bld = next(n for n in world_hz.npcs.values() if n.kind == "weapon_building" and n.weapon_item_id == 11)
        up_frames: list[bytes] = []
        for idx, mat in enumerate((ITEM_WOOD, ITEM_WOOD, ITEM_ORE, ITEM_ORE), start=1):
            iid = 40000 + idx
            world_hz.items[iid] = SceneItem319(item_id=iid, base_id=mat, x=bld.x, y=bld.y, z=bld.z)
            up_frames.extend(world_hz.handle_trigger_npc(1, iid, 3, bld.npc_id, positions))
        self.assertEqual(bld.building_level, 2)
        self.assertEqual(bld.weapon_item_id, 16)
        self.assertTrue(any(f[:2] == b"\x04\x40" for f in up_frames))

        # Expedition monster AI: chases distant player (04/07) and attacks nearby player (08/02 ENTITY_NPC + 07/02)
        mob = next(n for n in world_hz.npcs.values() if n.kind == "monster" and n.base_id == 40106)
        positions[1] = (mob.x - 20.0, mob.y, mob.z)
        t_ai = time.monotonic() + 10.0
        ai_bc1, _ = world_hz.tick(0.5, positions, now=t_ai)
        self.assertTrue(any(f[:2] == b"\x04\x07" for f in ai_bc1), "Expedition monster must chase player via 04/07")

        positions[1] = (mob.x - 2.0, mob.y, mob.z)
        hp_before = c1.cur_hp
        ai_bc2, _ = world_hz.tick(0.5, positions, now=t_ai + 3.0)
        atk_frames = [f for f in ai_bc2 if f[:2] == b"\x08\x02" and f[6] == ENTITY_NPC]
        self.assertTrue(atk_frames, "Expedition monster must attack player via 08/02 with attackerType=ENTITY_NPC")
        self.assertLess(c1.cur_hp, hp_before)

        # Elemental Throne roster check (40137..40143, NO pirate 40106!)
        world_el = BattleWorld319(
            2003, "元素王座", "yuansuwangzuo.osm", 16, combat, layout_store=MapLayoutStore319()
        )
        el_bases = {n.base_id for n in world_el.npcs.values() if n.kind == "monster"}
        self.assertNotIn(40106, el_bases)
        self.assertTrue({40137, 40138, 40139, 40140, 40141, 40143}.issubset(el_bases))

    def test_03_map_editor_chinese_aliases_near_mirror_undo_and_all_registered_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = MapLayoutStore319(Path(td))
            ed = AdminMapEditor319(layout_store=store, allow_all_registered=True, auto_save=True)
            combat = BattleCombat319(3, "huangjincheng.osm", {1: 1}, {1: (-15.0, 10.0, 5.0)}, mode_type=1)
            world = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, combat)

            # Any registered account is authorized
            self.assertTrue(ed.is_admin("new_friend_99"))
            r_pos, _ = ed.handle_command("test11", 1, "/ed 坐标", world, (-15.0, 10.0, 5.0))
            self.assertIn("-15.00", r_pos)

            # Place Chinese preset + camp -> auto-saved + 04/40 & 04/34 emitted
            r_p, f_p = ed.handle_command("test11", 1, "/ed 放 战士 蓝", world, (-15.0, 10.0, 5.0))
            self.assertIn("已放置", r_p)
            self.assertIn("已自动保存", r_p)
            self.assertTrue(any(f[:2] == b"\x04\x40" for f in f_p))
            self.assertEqual(len(world.npcs), 1)

            # Mirror to opposite camp (+15.0, 5.0, camp=2)
            r_m, _ = ed.handle_command("test6", 1, "/ed 对称", world, (-15.0, 10.0, 5.0))
            self.assertIn("已对称放置", r_m)
            self.assertEqual(len(world.npcs), 2)
            camps = {n.camp for n in world.npcs.values()}
            self.assertEqual(camps, {1, 2})

            # Delete nearest entity within 20m
            r_d, _ = ed.handle_command("p1testa", 1, "/ed 删 最近", world, (-14.5, 10.0, 5.0))
            self.assertIn("已删除", r_d)
            self.assertEqual(len(world.npcs), 1)

            # Undo restores deleted entity
            r_u, _ = ed.handle_command("p1testa", 1, "/ed 撤销", world, (-14.5, 10.0, 5.0))
            self.assertIn("已撤销", r_u)
            self.assertEqual(len(world.npcs), 2)

            # Disk JSON matches auto-saved state
            saved = store.load(3, "huangjincheng.osm")
            self.assertIsNotNone(saved)
            self.assertEqual(len(saved["entities"]), 2)


if __name__ == "__main__":
    unittest.main()
