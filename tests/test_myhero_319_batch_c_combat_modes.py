"""Automated regression for Batch C: 5 native Suite buffs (incl. Captain America 3030),
SkillTarget (22 rows), water extinguishes fire, worker building repair, princess drop-on-death,
and 10-mode scene/settlement mechanics (Mode 1/2/6/7/8/15/16).
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import struct
import tempfile
import time
import unittest
from pathlib import Path

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_map_editor import MapLayoutStore319
from server.myhero_319_p2 import PKG_EQUIP
from server.myhero_319_p4_combat import (
    BattleCombat319,
    CombatCatalog319,
    ENTITY_NPC,
    STATUS_BURN_BASE,
    STATUS_REVIVE_INVINCIBLE,
    STATUS_SUITE_FAST_RESPAWN,
    STATUS_SUITE_PORTAL_BUFF,
    STATUS_SUITE_REVIVE_BOOST,
    STATUS_SUITE_WATER_IMMUNE,
    STATUS_TREE_FORM,
    STATUS_WATER,
)
from server.myhero_319_p5_world import BattleWorld319
from server.myhero_319_world_index import default_water_world_index319
from tests.test_myhero_319_batch1_live_fixes import _Client


class BatchCCombatModes319Test(unittest.IsolatedAsyncioTestCase):
    def test_c1_skill_target_full_prof_skills_suites_water_fire_and_modes(self):
        cat = CombatCatalog319()
        self.assertEqual(len(cat.skill_targets), 22)
        # ProfessionLevel now includes skillChargeLockBuilding & SpecialSkillID!
        self.assertIn(6, cat.skills_for_profession(5, 1))   # Fire Mage charge lock building
        self.assertIn(15, cat.skills_for_profession(2, 1))  # Worker repair building
        self.assertIn(104, cat.skills_for_profession(51, 5)) # Zombie Lv5 special skill (native profID=51)

        wi = default_water_world_index319()
        miwu = wi.maps["miwusenlin"]
        wp = miwu.water_planes[0]
        wx, wy, wz = (wp.min_x + wp.max_x) * 0.5, wp.mean_y, (wp.min_z + wp.max_z) * 0.5

        combat = BattleCombat319(
            1, "miwusenlin.osm",
            {1: 1, 2: 2, 3: 1, 4: 2},
            {1: (0, 10, 0), 2: (2, 10, 0), 3: (4, 10, 0), 4: (6, 10, 0)},
            mode_type=1,
            world_index=wi,
            suite_buffs_by_char={
                1: {STATUS_SUITE_REVIVE_BOOST},   # Captain America 3030
                2: {STATUS_SUITE_FAST_RESPAWN},   # Mercenary 3050
                3: {STATUS_SUITE_WATER_IMMUNE},   # Ace/Meowrio 3060
                4: {STATUS_SUITE_PORTAL_BUFF, STATUS_TREE_FORM},  # 3040 + 3080
            },
        )
        init_suites = combat.initial_suite_status_frames()
        self.assertGreaterEqual(len(init_suites), 5)

        # Captain America (3030): revive after countdown gives 6s invincibility (Status 8) + timed 3031 haste!
        combat.handle_suicide(1, allow_during_invincible=True)
        rev1, _ = combat.handle_relive(1, now=combat.combatants[1].dead_until + 0.1)
        inv_frame = next(f for f in rev1 if f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == STATUS_REVIVE_INVINCIBLE)
        self.assertEqual(struct.unpack_from("<H", inv_frame, 14)[0], 6)
        self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == 3031 for f in rev1))

        # Mercenary (3050): death respawn countdown is 3s instead of 5s!
        die2, _ = combat.handle_suicide(2, allow_during_invincible=True)
        die_pkt = next(f for f in die2 if f[:2] == b"\x04\x15")
        self.assertEqual(struct.unpack_from("<H", die_pkt, 6)[0], 3)

        # Water extinguishes Fire Burn (Status 303) even for Suite 3060 water-immune player (and applies no Status 3!)
        combat.combatants[3].statuses[STATUS_BURN_BASE] = (2, time.monotonic() + 10.0, time.monotonic() + 1.0)
        wf = combat.check_water_hazard(3, wx, wy, wz)
        self.assertTrue(any(f[:2] == b"\x08\x09" and struct.unpack_from("<H", f, 7)[0] == STATUS_BURN_BASE for f in wf))
        self.assertFalse(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == STATUS_WATER for f in wf))

        # Native Tree Form uses Status 3080 (NOT 540 Zombie Rage!)
        tf = combat.handle_tree_form(4, True)
        self.assertEqual(struct.unpack_from("<H", tf[0], 7)[0], STATUS_TREE_FORM)

        # World mechanics: Worker repair (Skill 15), Princess drop on death, Suite 3040 portal buff
        with tempfile.TemporaryDirectory() as fix_tmp:
            fix_dir = Path(fix_tmp)
            sample_id3 = Path(__file__).resolve().parent / "fixtures" / "huangjincheng_id3_sample.json"
            (fix_dir / "huangjincheng_id3.json").write_bytes(sample_id3.read_bytes())
            world = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, combat, layout_store=MapLayoutStore319(fix_dir))
        blue_bld = next(n for n in world.npcs.values() if n.kind == "weapon_building" and n.camp == 1)
        blue_bld.cur_hp = 200
        rep_frames, rep_won = world.handle_npc_hit(1, blue_bld.npc_id, 20, skill_id=15)
        self.assertFalse(rep_won)
        self.assertGreater(blue_bld.cur_hp, 200)
        self.assertTrue(any(f[:2] == b"\x04\x40" for f in rep_frames))

        # Princess carried by player 1 -> player 1 dies -> Princess automatically dropped!
        princess = next(n for n in world.npcs.values() if n.kind == "princess")
        world.handle_carry_request(1, princess.npc_id, 2)
        self.assertIn(1, world.carrying)
        death_bc, _, _ = world.on_player_death(1, 2, {1: (10.0, 10.0, -5.0)})
        self.assertNotIn(1, world.carrying)
        self.assertEqual(princess.carrier_id, 0)
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in death_bc))

        # Suite 3040 portal buff
        portal = next(n for n in world.npcs.values() if n.kind == "portal")
        combat.combatants[4].cur_hp = 50
        p_frames = world.handle_portal_trigger(4, portal.npc_id, {4: (portal.x, portal.y, portal.z)})
        self.assertGreater(combat.combatants[4].cur_hp, 50)
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in p_frames))

    def test_c2_zombie_infection_teampk_lives_and_pve_expedition_victory(self):
        # 1. Mode 6 Zombie: Mother Zombie infection + human killed -> infected -> Zombie wins!
        c_z = BattleCombat319(401, "jiangshisenlin.osm", {1: 1, 2: 1}, {1: (0, 10, 0), 2: (2, 10, 0)}, mode_type=6)
        w_z = BattleWorld319(401, "僵尸森林", "jiangshisenlin.osm", 6, c_z, layout_store=MapLayoutStore319())
        w_z.mother_zombie_at = 1.0
        bc_m, priv_m = w_z.tick(0.25, {1: (0, 10, 0), 2: (2, 10, 0)}, now=2.0)
        self.assertIn(2, w_z.zombie_chars)
        self.assertTrue(any(f[:2] == b"\x04\x55" for f in bc_m))
        self.assertIn(2, priv_m)
        # Zombie 2 kills human 1 -> human 1 infected -> 0 humans left -> Zombie wins!
        d_bc, d_priv, z_won = w_z.on_player_death(1, 2, {1: (0, 10, 0), 2: (2, 10, 0)})
        self.assertTrue(z_won)
        self.assertEqual(w_z.win_camp, 2)
        self.assertIn(1, w_z.zombie_chars)

        # 2. Mode 16 Elemental Throne PVE: 04/a0 initial -> clear 3 waves -> 04/a2 + Co-op PVE victory!
        c_pve = BattleCombat319(2003, "yuansuwangzuo.osm", {1: 1}, {1: (0, 80, 0)}, mode_type=16)
        w_pve = BattleWorld319(2003, "元素王座", "yuansuwangzuo.osm", 16, c_pve, layout_store=MapLayoutStore319())
        init_f = w_pve.initial_scene_frames(1, 1, int(time.time()))
        self.assertTrue(any(f[:2] == b"\x04\xa0" and len(f) == 22 for f in init_f))
        won_pve = False
        for _wave in range(w_pve.pve_total_waves):
            monsters = [n for n in list(w_pve.npcs.values()) if n.kind == "monster" and n.cur_hp > 0]
            self.assertGreaterEqual(len(monsters), 5)
            for m in monsters:
                m.cur_hp = 10
                nf, wflag = w_pve.handle_npc_hit(1, m.npc_id, 50)
                self.assertTrue(any(f[:2] == b"\x04\xa2" and len(f) == 11 for f in nf))
                won_pve = won_pve or wflag
        self.assertTrue(won_pve)
        self.assertEqual(w_pve.win_camp, 1)

        # 3. Mode 8 TeamPK: lives reach 0 -> opponent wins!
        c_t = BattleCombat319(503, "huangjincheng.osm", {1: 1, 2: 2}, {1: (0, 10, 0), 2: (2, 10, 0)}, mode_type=8, camp_lives={1: 1, 2: 5})
        w_t = BattleWorld319(503, "玛雅黄金城", "huangjincheng.osm", 8, c_t, layout_store=MapLayoutStore319())
        c_t.handle_suicide(1, allow_during_invincible=True)
        bc_t, _, won_t = w_t.on_player_death(1, 2, {1: (0, 10, 0), 2: (2, 10, 0)})
        self.assertTrue(won_t)
        self.assertEqual(w_t.win_camp, 2)
        self.assertTrue(any(f[:2] == b"\x04\x5b" for f in bc_t))

    async def test_c3_captain_america_suite_live_battle_zero_violations(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "batch_c.sqlite3"
            log_buf = io.StringIO()
            logger = logging.getLogger(f"test_batch_c_{id(self)}")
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

                a, cid_a = await login("bc_cap", "美队甲")
                b, cid_b = await login("bc_opp", "对手乙")
                # Equip full Captain America Suite (ID=1002: 10053, 10054, 10055, 10056) on A!
                for slot_idx, base_id in enumerate((10053, 10054, 10055, 10056), start=1):
                    it = gw.p2.store.add_item(cid_a, base_id, 1)
                    gw.p2.store.move_item(cid_a, it.serial_id, PKG_EQUIP, slot_idx)
                active_suites = gw.p2.active_suite_buffs(cid_a)
                self.assertTrue(any(3030 in s.buff_ids for s in active_suites), f"Captain America suite not active: {active_suites}")

                # Enter Maya battle and verify 08/12 AddStatus(3030) is emitted automatically!
                await a.send(b"\x02\x06"); await drain(a)
                await b.send(b"\x02\x06"); await drain(b)
                opts = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
                await a.send(struct.pack("<BBB32s32s", 14, 0, 2, "美队验证".encode("utf-8"), b"") + opts)
                cr = await drain(a)
                rid = next(struct.unpack_from("<I", f, 2)[0] for f in cr if f[:2] == b"\x0e\x03")
                await b.send(struct.pack("<BBIB", 14, 2, rid, 0)); await drain(b)
                await a.send(b"\x04\x1a"); await drain(a)
                await b.send(b"\x04\x1a"); await drain(b)
                await b.send(b"\x0e\x1b"); await drain(b)
                await asyncio.sleep(0.15); await drain(a)
                await a.send(b"\x0e\x17"); await drain(a)
                await asyncio.sleep(0.15); await drain(b)
                await a.send(struct.pack("<BBH", 14, 0x37, 3)); await drain(a)
                await b.send(struct.pack("<BBH", 14, 0x37, 3)); await drain(b)
                await asyncio.sleep(0.15)
                battle_boot = await drain(a)
                self.assertTrue(
                    any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == 3030 for f in battle_boot),
                    "Battle start must push 08/12 AddStatus(3030) for equipped Captain America Suite!",
                )
                self.assertNotIn("tx_319_protocol_violation", log_buf.getvalue())
            finally:
                for c in clients:
                    c.writer.close()
                await gw.stop()


if __name__ == "__main__":
    unittest.main()
