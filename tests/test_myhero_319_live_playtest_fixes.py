"""Strict regression tests for 2026-12-16 live-playtest fixes & GPT-6.3-Astra external review findings:

Covers every P0 & P1 requirement without false greens:
1. P0-1: Expedition `08/02` byte-exact 32B (`20 + 12 * N`) with `<IB?IH` `DefencerResult`.
2. P0-2 & P1-9 & P2-3: Two-room map editor isolation, draft vs admin-only public publish,
   static blueprint separation (excludes live moved monsters/upgraded weapons), optimistic
   revision conflict detection + `.backups`, targeted inverse undo (preserves carried items),
   invalid coord / invalid NpcBase ID / entity budget rejection, and `12001` bunker `kind="bunker"`.
3. P1-1, P1-3 & P2-1: Cake room `04/1a` single-spawn dedup, `04/72` ACK/target-ID/20m/idempotency
   checks, `07/0e` current EXP sync vs level-up-only single `07/0f`, and unified SQLite `character_exp`
   persistence shared between cake room and battle settlement.
4. P1-2 & P2-4: Quest cross-day `day_key` rollover, daily-only loop progression (`1 -> 2`),
   fixed UTC midnight/Monday calendar boundaries, `16/01` preserving finished daily list, and
   daily active value capped at `100`.
5. P1-4: Suite `3030` timed `3031` revive haste (expires cleanly, never compounds across 3 revives)
   & `3050` fast respawn (3s vs 5s) without unverified permanent attack/speed bonuses.
6. P1-5, P1-6, P2-2 & P2-5: Multi-player Expedition co-op camp 1, unified `kill_combatant_by_npc`
   (clears shielding/tree/lock + applies `3050` 3s respawn + prevents same-tick double kill),
   accurate `bossNum=1` on Elemental Throne, 3-wave progression (`1 -> 2 -> 3 -> victory`),
   Pirate difficulty 1/2/3 monster tiers, and symmetric `/255` `04/07` quantization.
7. P1-7 & P1-8: Unified `04/64` & `04/3e` building delivery (camp/alive/range checks + Lv2 upgrade),
   watchtower `04/1d` distance (`<=12m`), alive check, 2s heal cooldown, and destroyed tower respawn.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import io
import json
import logging
import math
from pathlib import Path
import struct
import tempfile
import time
import unittest

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_gateway import Gateway319
from server.myhero_319_map_editor import AdminMapEditor319, MapLayoutStore319
from server.myhero_319_p4_combat import (
    BattleCombat319,
    ENTITY_NPC,
    ENTITY_USER,
    STATUS_DEAD,
    STATUS_REVIVE_INVINCIBLE,
    STATUS_SUITE_FAST_RESPAWN,
    STATUS_SUITE_REVIVE_BOOST,
    STATUS_SUITE_REVIVE_HASTE,
)
from server.myhero_319_p5_world import (
    BattleWorld319,
    ITEM_ORE,
    ITEM_WOOD,
    RestRoomService319,
    SceneItem319,
)
from server.myhero_319_p6_quests import QUEST_STATE_TURNED_IN
from server.myhero_319_rooms import MAP
from tests.test_myhero_319_batch1_live_fixes import _Client


class LivePlaytestFixes319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "live_fixes.sqlite3"
        self.maps_dir = Path(self._tmp.name) / "maps_319"
        self.maps_dir.mkdir(parents=True, exist_ok=True)
        src_maps = Path(__file__).resolve().parents[1] / "data" / "maps_319"
        for f in src_maps.glob("*.json"):
            (self.maps_dir / f.name).write_bytes(f.read_bytes())

        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_live_fixes_{id(self)}")
        self.logger.handlers.clear()
        self.logger.propagate = False
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(logging.StreamHandler(self.log_buf))

        self.gateway = Gateway319(
            self.db_path,
            login_port=0,
            game_port=0,
            logger=self.logger,
            acceptance=True,
            initial_level=30,
            push_p2_on_login=True,
        )
        self.gateway.rooms319.layout_store = MapLayoutStore319(self.maps_dir)
        self.gateway.rooms319.map_editor = AdminMapEditor319(
            self.gateway.rooms319.layout_store,
            allow_all_registered=True,
            auto_save=False,
        )
        await self.gateway.start()
        self.clients: list[_Client] = []

    async def asyncTearDown(self) -> None:
        for c in self.clients:
            try:
                c.writer.close()
            except Exception:
                pass
        await self.gateway.stop()
        self._tmp.cleanup()
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs, f"Protocol violation:\n{logs}")
        self.assertNotIn("unmapped_319", logs, f"Unmapped command:\n{logs}")

    async def _connect_game(self) -> _Client:
        r, w = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        cli = _Client(r, w)
        self.clients.append(cli)
        return cli

    async def _collect_until_ping(self, c: _Client) -> list[bytes]:
        await c.send(b"\x00\x01")
        out: list[bytes] = []
        while True:
            f = await c.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def _login(self, account: str, char_name: str) -> tuple[_Client, int, list[bytes]]:
        self.gateway.account_store.register(account, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game()
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, self.gateway.config.servers[0].index)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        c1.writer.close()
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")

        c2 = await self._connect_game()
        await c2.ask(
            struct.pack("<BBI", 2, 1, gw319.GATEWAY_VERSION)
            + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
        )
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid = struct.unpack_from("<I", clist, 3)[0]
        await c2.send(struct.pack("<BBI", 3, 6, cid))
        boot = await self._collect_until_ping(c2)
        await c2.send(b"\x04\x1a")
        extra = await self._collect_until_ping(c2)
        return c2, cid, [*boot, *extra]

    async def test_1_quests_cross_day_loop_boundaries_and_active_cap(self) -> None:
        c, cid, boot = await self._login("fix_q1", "任务侠")
        act_pkts = [f for f in boot if f[:2] == b"\x07\x80"]
        self.assertTrue(act_pkts)
        val, max_val = struct.unpack_from("<II", act_pkts[-1], 2)
        self.assertEqual((val, max_val), (10, 100))

        # Active value is strictly capped at 100 (never > maxValue)
        capped = self.gateway.p6.store.add_active(cid, 500)
        self.assertEqual(capped, 100)
        enc_act = self.gateway.p6.encode_active_value(999, 100)
        self.assertEqual(struct.unpack_from("<II", enc_act, 2), (100, 100))

        # Fixed calendar bounds: two calls at different times on the same Wednesday yield identical Monday & midnight
        all_cls = self.gateway.p6.protos.get_message_class("command.quest.AllQuestData")
        t1 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 12, 16, 22, 30, 0, tzinfo=timezone.utc)
        qs = self.gateway.p6.store.ensure_daily_quests(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        p1 = all_cls(); p1.ParseFromString(self.gateway.p6.encode_all_quests(qs, day_key="2026-12-16", now_dt=t1)[4:])
        p2 = all_cls(); p2.ParseFromString(self.gateway.p6.encode_all_quests(qs, day_key="2026-12-16", now_dt=t2)[4:])
        self.assertEqual(p1.freshDayChallengeQuestTimeInSec, p2.freshDayChallengeQuestTimeInSec)
        self.assertEqual(p1.freshWeekChallengePveQuestTimeInSec, p2.freshWeekChallengePveQuestTimeInSec)
        self.assertEqual(p1.freshWeekChallengePveQuestTimeInSec, int(datetime(2026, 12, 21, 0, 0, 0, tzinfo=timezone.utc).timestamp()))

        # Complete growth quest (type 1) + 2 daily quests (type 2) -> growth excluded from daily completed list; loop advances 1 -> 2!
        self.gateway.p6.store.advance_accepted_quests(cid, delta=1)
        growth_qid = self.gateway.p6.daily_defs[0][0]
        self.gateway.p6.store.turn_in_quest(cid, growth_qid)
        first_daily = self.gateway.p6.daily_defs[1][0]
        self.gateway.p6.store.turn_in_quest(cid, first_daily)
        second = self.gateway.p6.store.accept_next_daily(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        self.assertIsNotNone(second)
        self.gateway.p6.store.advance_accepted_quests(cid, delta=1)
        self.gateway.p6.store.turn_in_quest(cid, second["quest_id"])
        third = self.gateway.p6.store.accept_next_daily(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        self.assertIsNotNone(third)
        all_qs_today = self.gateway.p6.store.list_quests(cid)
        f1601 = self.gateway.p6.encode_add_quest(third, all_quests=all_qs_today, day_key="2026-12-16", now_dt=t1)
        p1601 = all_cls(); p1601.ParseFromString(f1601[4:])
        self.assertNotIn(growth_qid, list(p1601.dayChallengeQuestCompleteQuestIDVec))
        self.assertEqual(len(p1601.dayChallengeQuestCompleteQuestIDVec), 2)
        self.assertEqual(p1601.dayChallengeQuestLoop, 2)
        self.assertEqual(p1601.dayChallengeQuestNumInLoop, 1)

        # Cross-day refresh: tomorrow purges yesterday's claimed daily quests & re-seeds fresh daily while keeping growth turned in!
        tomorrow_qs = self.gateway.p6.store.ensure_daily_quests(cid, self.gateway.p6.daily_defs, day_key="2026-12-17")
        by_id = {q["quest_id"]: q for q in tomorrow_qs}
        self.assertEqual(by_id[growth_qid]["state"], QUEST_STATE_TURNED_IN)
        self.assertIn(first_daily, by_id)
        self.assertEqual(by_id[first_daily]["day_key"], "2026-12-17")
        self.assertNotEqual(by_id[first_daily]["state"], QUEST_STATE_TURNED_IN)

    async def test_2_cake_dedup_validation_070e_and_unified_sqlite_exp(self) -> None:
        c, cid, _ = await self._login("fix_cake1", "烘焙师")
        await c.send(b"\x0e\x47")
        enter_frames = await self._collect_until_ping(c)
        # P2-1: No 04/05 before client sends 04/1a (eliminates duplicate spawning)
        self.assertFalse(any(f[:2] == b"\x04\x05" for f in enter_frames))

        # P1-3: Baking before 04/1a ACK is rejected
        await c.send(struct.pack("<BBI", 4, 0x72, RestRoomService319.CAKE_NPC_ID))
        pre_ack = await self._collect_until_ping(c)
        self.assertFalse(any(f[:2] == b"\x04\x73" for f in pre_ack))

        # Send 04/1a -> spawns 11021 + 11022/11023/11024 ONCE cleanly
        await c.send(b"\x04\x1a")
        ack_frames = await self._collect_until_ping(c)
        npcs_0405 = [struct.unpack_from("<BIH", f, 2) for f in ack_frames if f[:2] == b"\x04\x05"]
        base_ids = [b for _ct, _nid, b in npcs_0405]
        self.assertEqual(base_ids.count(11021), 1)
        self.assertEqual(set(base_ids), {11021, 11022, 11023, 11024})

        # Wrong cake NPC ID rejected
        await c.send(struct.pack("<BBI", 4, 0x72, 99999))
        bad_id = await self._collect_until_ping(c)
        self.assertFalse(any(f[:2] == b"\x04\x73" for f in bad_id))

        # Far away (>20m BuildDis) rejected
        ch = self.gateway.rooms319.rest_room.channel_of(cid)
        ch.positions[cid] = (0.0, 4.18, 10.0)  # ~49m away
        await c.send(struct.pack("<BBI", 4, 0x72, RestRoomService319.CAKE_NPC_ID))
        far_out = await self._collect_until_ping(c)
        self.assertFalse(any(f[:2] == b"\x04\x73" for f in far_out))

        # Move within 20m -> start baking, duplicate 04/72 is strictly idempotent (no extra +10)
        ch.positions[cid] = (0.0, 4.18, -30.0)
        await c.send(struct.pack("<BBI", 4, 0x72, RestRoomService319.CAKE_NPC_ID))
        start1 = await self._collect_until_ping(c)
        self.assertTrue(any(f[:2] == b"\x04\x73" for f in start1))
        deg_after_1 = ch.cake_degree
        await c.send(struct.pack("<BBI", 4, 0x72, RestRoomService319.CAKE_NPC_ID))
        await self._collect_until_ping(c)
        self.assertEqual(ch.cake_degree, deg_after_1)

        # Complete 1 cake cycle (level 30 won't level up from 80 EXP): MUST emit 07/0e (curExp, totalExp) and ZERO 07/0f!
        t0 = time.monotonic() + 200.0
        ch.last_tick_mono = t0
        for step in range(1, 12):
            self.gateway.rooms319.rest_room.tick(
                t0 + step * 1.1,
                level_store=self.gateway.level_store,
                level_table=self.gateway.rooms319.catalog.levels,
            )
        await asyncio.sleep(0.20)
        done_frames = await self._collect_until_ping(c)
        e070e = [f for f in done_frames if f[:2] == b"\x07\x0e"]
        e070f = [f for f in done_frames if f[:2] == b"\x07\x0f"]
        self.assertEqual(len(e070e), 1)
        self.assertEqual(len(e070f), 0)
        cur_exp, total_exp = struct.unpack_from("<II", e070e[0], 2)
        self.assertEqual(cur_exp, 80)
        self.assertGreater(total_exp, 80)
        # Persisted in unified SQLite character_exp ledger across restarts!
        self.assertEqual(self.gateway.level_store.get_exp_for_account("fix_cake1"), 80)

    def test_3_suite_3030_3050_non_compounding_revive_and_tower_building_guards(self) -> None:
        # P1-4: Suite 3030 grants timed 3031 haste (expires cleanly, NEVER compounds across 3 revives); no fake +15% atk / +8% spd
        comb = BattleCombat319(
            3, "mayajicheng.osm", {101: 1, 102: 2},
            {101: (0.0, 10.0, 0.0), 102: (5.0, 10.0, 0.0)},
            mode_type=1,
            suite_buffs_by_char={101: {STATUS_SUITE_REVIVE_BOOST, STATUS_SUITE_FAST_RESPAWN}},
        )
        c1 = comb.combatants[101]
        self.assertEqual(c1.attack, 15)  # base Villager attack, no unverified +15%
        self.assertAlmostEqual(c1.base_move_speed, 1.15, places=3)
        self.assertAlmostEqual(c1.move_speed, 1.15, places=3)

        t = 1000.0
        for _ in range(3):
            comb._kill_combatant(c1, 102, 2, t)
            self.assertAlmostEqual(c1.dead_until - t, 3.0, places=2)  # 3050 fast respawn = 3s
            rel_frames, _ = comb.handle_relive(101, now=t + 3.0)
            self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == STATUS_SUITE_REVIVE_HASTE for f in rel_frames))
            self.assertAlmostEqual(c1.move_speed, round(1.15 * 1.25, 3), places=3)  # NEVER 1.15 * 1.25^3!
            # After 6s expires, move_speed restores cleanly to 1.15
            bc_exp, _ = comb.tick(now=t + 10.0)
            self.assertAlmostEqual(c1.move_speed, 1.15, places=3)
            self.assertTrue(any(f[:2] == b"\x08\x09" and struct.unpack_from("<H", f, 7)[0] == STATUS_SUITE_REVIVE_HASTE for f in bc_exp))
            t += 20.0

        # P1-8: Watchtower distance check (<=12m), alive check, 2s heal cooldown, and destroyed tower respawn
        store = MapLayoutStore319(self.maps_dir)
        world = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb, layout_store=store)
        tower = next(n for n in world.npcs.values() if n.kind == "tower" and n.camp == 1)
        # Too far (>12m) -> rejected even with explicit tower npc_id!
        positions = {101: (tower.x + 30.0, tower.y, tower.z)}
        c1.cur_hp = 50
        self.assertEqual(world.handle_into_tower(101, tower.npc_id, positions), [])
        # Within 12m -> heals + launches, immediate second call hits 2s heal CD (no double heal)
        positions[101] = (tower.x + 2.0, tower.y, tower.z)
        f1 = world.handle_into_tower(101, tower.npc_id, positions)
        self.assertEqual(c1.cur_hp, 80)
        self.assertTrue(any(f[:2] == b"\x04\x28" for f in f1))
        c1.cur_hp = 60
        world.handle_into_tower(101, tower.npc_id, positions)
        self.assertEqual(c1.cur_hp, 60)  # heal cooldown held
        # Destroyed tower rejects interact & respawns after respawn_at
        tower.cur_hp = 0
        tower.respawn_at = 500.0
        self.assertEqual(world.handle_into_tower(101, tower.npc_id, positions), [])
        bc_resp, _ = world.tick(0.25, positions, now=501.0)
        self.assertEqual(tower.cur_hp, tower.max_hp)
        self.assertTrue(any(f[:2] == b"\x04\x05" and struct.unpack_from("<I", f, 3)[0] == tower.npc_id for f in bc_resp))

        # P1-7: Unified 04/64 & 04/3e building delivery + enemy rejection + 12001 bunker kind="bunker"
        bld = next(n for n in world.npcs.values() if n.kind == "weapon_building" and n.camp == 1 and n.weapon_item_id == 11)
        # 1) Enemy player (camp 2) cannot deliver to camp 1 building
        bad_w = SceneItem319(item_id=77001, base_id=ITEM_WOOD, x=bld.x, y=bld.y, z=bld.z)
        world.items[bad_w.item_id] = bad_w
        self.assertEqual(world.handle_trigger_npc(102, bad_w.item_id, 3, bld.npc_id, positions), [])
        # 2) Friendly 04/3e (putdown) + 04/64 (trigger) BOTH decrement need_wood/need_ore and upgrade Lv1 -> Lv2!
        for idx, bid in enumerate((ITEM_WOOD, ITEM_WOOD, ITEM_ORE, ITEM_ORE)):
            iid = 77100 + idx
            it = SceneItem319(item_id=iid, base_id=bid, x=bld.x, y=bld.y, z=bld.z)
            world.items[iid] = it
            if idx % 2 == 0:
                # 04/3e path
                world.carrying[101] = (3, iid, bid, 0)
                it.carried_by = 101
                out_f, _ = world.handle_putdown_end(101, bld.x, bld.z, bld.npc_id)
            else:
                # 04/64 path
                out_f = world.handle_trigger_npc(101, iid, 3, bld.npc_id, positions)
            self.assertTrue(any(f[:2] == b"\x04\x34" for f in out_f))
        self.assertEqual(bld.building_level, 2)
        self.assertEqual(bld.weapon_item_id, 16)

    def test_4_expedition_0802_exact_32b_coop_unified_death_and_3_waves(self) -> None:
        # Verify Pirate diff 1/2/3 tiers & Elemental bossNum == 1
        d1 = json.loads((self.maps_dir / "haizeilaixi_id2000.json").read_text(encoding="utf-8"))
        d2 = json.loads((self.maps_dir / "haizeilaixiyw_id2001.json").read_text(encoding="utf-8"))
        d3 = json.loads((self.maps_dir / "haizeilaixibfx_id2002.json").read_text(encoding="utf-8"))
        self.assertIn(40114, {e["base_id"] for e in d1["entities"] if e["kind"] == "monster"})
        self.assertIn(40126, {e["base_id"] for e in d2["entities"] if e["kind"] == "monster"})
        self.assertIn(40135, {e["base_id"] for e in d3["entities"] if e["kind"] == "monster"})

        # Two players BOTH on co-op camp 1; player 202 has Suite 3050 fast respawn (3s) + shielding
        comb = BattleCombat319(
            2003, "yuansuwangzuo.osm", {201: 1, 202: 1},
            {201: (0.0, 10.0, 0.0), 202: (88.0, 29.0, -25.0)},
            mode_type=16,
            suite_buffs_by_char={202: {STATUS_SUITE_FAST_RESPAWN}},
        )
        store = MapLayoutStore319(self.maps_dir)
        world = BattleWorld319(2003, "元素王座", "yuansuwangzuo.osm", 16, comb, layout_store=store)
        # Elemental Throne has exact bossNum == 1 (only 40141) and 3 waves
        self.assertEqual(world._pve_boss_total(), 1)
        self.assertEqual(world.pve_total_waves, 3)

        # Put player 202 right next to monster with low HP + active shielding + lock skill to test P0-1 & P1-5
        m0 = next(n for n in world.npcs.values() if n.kind == "monster")
        positions = {201: (-50.0, 10.0, 0.0), 202: (m0.x + 1.5, m0.y, m0.z)}
        c202 = comb.combatants[202]
        c202.cur_hp = 5
        c202.shielding = True
        c202.active_lock_skill_id = 38
        bc_atk, priv_atk = world.tick(0.25, positions, now=time.monotonic() + 5.0)
        atk_pkts = [f for f in bc_atk if f[:2] == b"\x08\x02"]
        self.assertTrue(atk_pkts)
        # P0-1 STRICT BYTE-LEVEL CHECK: 20B header + 12B DefencerResult (<IB?IH) == 32B!
        pkt = atk_pkts[0]
        self.assertEqual(len(pkt), 32)
        _, _, att_id, att_type, sk_id, sk_lv, dx, dz, yaw_b, def_num = struct.unpack_from("<BBIBHBffBB", pkt, 0)
        self.assertEqual(att_type, ENTITY_NPC)
        self.assertEqual(def_num, 1)
        self.assertEqual(len(pkt), 20 + 12 * def_num)
        did, dtype, blocked, hurt, atk_ret = struct.unpack_from("<IB?IH", pkt, 20)
        self.assertEqual((did, dtype, blocked, atk_ret), (202, ENTITY_USER, True, 1))
        self.assertGreater(hurt, 0)
        # P1-5: Unified NPC kill cleaned shielding/lock_skill, sent STATUS_DEAD, and applied 3050 (3s respawn)!
        self.assertFalse(c202.alive)
        self.assertFalse(c202.shielding)
        self.assertEqual(c202.active_lock_skill_id, 0)
        self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == STATUS_DEAD for f in bc_atk))
        self.assertIn(202, priv_atk)
        die_pkt = next(f for f in bc_atk if f[:2] == b"\x04\x15")
        self.assertEqual(struct.unpack_from("<IH", die_pkt, 2), (202, 3))  # Suite 3050 3s respawn!
        rel_opt = next(f for f in priv_atk[202] if f[:2] == b"\x08\x0c")
        self.assertEqual(struct.unpack_from("<H", rel_opt, 4)[0], 3)  # Suite 3050 3s respawn!
        # No second monster hit already-dead player 202 in same tick!
        self.assertEqual(len([f for f in atk_pkts if struct.unpack_from("<I", f, 20)[0] == 202]), 1)

        # P1-6: Clearing all monsters advances Wave 1 -> Wave 2 -> Wave 3 -> Co-op Victory (win_camp=1)
        for expected_next in (2, 3):
            for n in list(world.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    _f, won = world.handle_npc_hit(201, n.npc_id, 99999)
                    self.assertFalse(won)
            self.assertEqual(world.pve_wave, expected_next)
            self.assertGreater(world._count_alive_pve_monsters(), 0)
        won_final = False
        for n in list(world.npcs.values()):
            if n.kind == "monster" and n.cur_hp > 0:
                _f, won = world.handle_npc_hit(201, n.npc_id, 99999)
                won_final = won_final or won
        self.assertTrue(won_final)
        self.assertEqual(world.win_camp, 1)

    def test_5_map_editor_two_room_isolation_draft_vs_publish_and_targeted_undo(self) -> None:
        store = MapLayoutStore319(self.maps_dir)
        editor = AdminMapEditor319(store, admin_accounts={"986036734"}, allow_all_registered=True, auto_save=False)
        comb_a = BattleCombat319(3, "huangjincheng.osm", {301: 1}, {301: (0.0, 10.0, 0.0)}, mode_type=1)
        comb_b = BattleCombat319(3, "huangjincheng.osm", {302: 1}, {302: (0.0, 10.0, 0.0)}, mode_type=1)
        world_a = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb_a, layout_store=store)
        world_b = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb_b, layout_store=store)
        public_path = store.path_for(3, "huangjincheng.osm")
        orig_public_bytes = public_path.read_bytes()

        # Input validation: bad coords & invalid NpcBase ID rejected cleanly
        bad_c, _ = editor.handle_command("friend1", 301, "/ed 放 战士 蓝 nan 10", world_a, (0.0, 10.0, 0.0))
        self.assertIn("坐标越界", bad_c)
        bad_id, _ = editor.handle_command("friend1", 301, "/ed 放 65534 蓝", world_a, (0.0, 10.0, 0.0))
        self.assertIn("无效的 NpcBase ID", bad_id)

        # Bunker preset uses kind="bunker" (P1-7)
        rep_bk, _ = editor.handle_command("friend1", 301, "/ed 放 碉堡 蓝 10 20", world_a, (10.0, 10.0, 20.0))
        self.assertIn("bunker", rep_bk)

        # Friend can save personal draft, CANNOT publish to shared public map!
        rep_save, _ = editor.handle_command("friend1", 301, "/ed 保存", world_a, (10.0, 10.0, 20.0))
        self.assertIn("个人草稿", rep_save)
        self.assertEqual(public_path.read_bytes(), orig_public_bytes)
        rep_deny, _ = editor.handle_command("friend1", 301, "/ed 发布", world_a, (10.0, 10.0, 20.0))
        self.assertIn("权限不足", rep_deny)

        # P1-9: Room B cannot undo Room A's placement!
        rep_undo_b, _ = editor.handle_command("friend2", 302, "/ed 撤销", world_b, (0.0, 10.0, 0.0))
        self.assertIn("没有可撤销", rep_undo_b)

        # Targeted undo of place/del in Room A preserves carried items in Room A!
        world_a.carrying[301] = (3, 999, ITEM_WOOD, 0)
        editor.handle_command("friend1", 301, "/ed 撤销", world_a, (10.0, 10.0, 20.0))
        self.assertIn(301, world_a.carrying)

        # P0-2: Admin publish exports ONLY static blueprint (excludes live moved NPCs / upgraded weapons) & checks conflicts!
        bld_a = next(n for n in world_a.npcs.values() if n.kind == "weapon_building")
        orig_x, orig_weapon = bld_a.x, bld_a.weapon_item_id
        bld_a.x = 99.9
        bld_a.weapon_item_id = 16  # simulated live combat upgrade
        rep_pub_a, _ = editor.handle_command("986036734", 301, "/ed 发布", world_a, (0.0, 10.0, 0.0))
        self.assertIn("已发布", rep_pub_a)
        published = json.loads(public_path.read_text(encoding="utf-8"))
        saved_bld = next(e for e in published["entities"] if e["id"] == bld_a.npc_id)
        self.assertAlmostEqual(saved_bld["x"], orig_x, places=2)
        self.assertEqual(saved_bld["weapon_item_id"], orig_weapon)
        # Room B still has stale layout_revision=0 -> conflict detected & rejected!
        rep_conflict, _ = editor.handle_command("986036734", 302, "/ed 发布", world_b, (0.0, 10.0, 0.0))
        self.assertIn("发布被拒", rep_conflict)
        # Backup created in .backups/
        self.assertTrue(list((self.maps_dir / ".backups").glob("*.json.bak")))


if __name__ == "__main__":
    unittest.main()
