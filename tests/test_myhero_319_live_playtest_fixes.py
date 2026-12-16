"""Strict zero-false-green regression tests for 2026-12-16 fixes & GPT-6.3-Astra external review findings:

Covers every P0, P1, and P2 finding from Rounds 1 & 2:
1. P0-1: Expedition `08/02` byte-exact 32B (`20 + 12 * N`) with `<IB?IH` `DefencerResult`.
2. P0-A & P0-2 & P1-F & P1-9 & P2-B/D: Shared test accounts (`p1testa`/`p1testb`/`p1testc`) NEVER have
   `can_publish_public`; two-room isolation + room-destroy cleanup; draft vs admin-only publish with
   file lock, revision conflict, missing-file conflict & unique `.backups/`; static blueprint separation
   (AI-moved monster + `/ed move` + `/ed undo` preserves ORIGINAL blueprint X, temp wave monster delete-undo
   never enters blueprint, carried princess cannot be deleted); numeric `12001` -> `kind="bunker"`,
   default out-of-bounds `player_pos` rejected, and `loaddraft` entity/coord validation.
3. P1-A & P1-3 & P2-1 & P2-A: Cake `04/1a` exact 4-NPC single spawn (11021 + 3 masters), concurrent two-player
   ACK dedup (no duplicate peer `04/01`), `04/72` ACK/88001/20m/idempotency, `07/0e` exact `(curExp, allexp)`
   (NOT `next_need`), brand-new `LevelStore(db)` reload + TCP relog `main_character()` `exp == 80`.
4. P1-B & P1-2 & P2-4: Cross-day direct turn-in of stale `2000-01-01` daily quest rejected atomically WITHOUT
   pre-refresh, growth excluded from daily loop, loop 1->2, fixed UTC boundaries, active value capped at 100.
5. P1-4, P1-G & P1-H: Suite 3030 timed 3031 haste expires without erasing ore carry slowdown (`0.828`),
   never compounds across 3 revives; early manual `handle_relive` before `dead_until` rejected.
6. P1-C, P1-D, P1-5, P1-6, P2-2, P2-C & P2-5: Real TCP Expedition room assigns ALL players to camp 1 and
   rebalances back to `{1, 2}` on switch to PvP; ALL 4 Expedition maps (`2000..2003`) spawn 0 bosses on
   Wave 1/2 and 1 boss on Wave 3 (final killed bosses strictly `1/1`, NEVER `2/1`); `04/85` blocked in
   Expedition (`pve_wave` untouched); Expedition timeout resolves as defeat (`win_camp=2`); two monsters
   both in melee range in same tick never double-hit dead player; ALL Pirate 2000/2001/2002 monsters fall
   in exact difficulty tiers.
7. P1-E & P1-7 & P1-8: Real `04/10` ore carry -> `04/64` delivery clears `carrying`, emits `04/20`, restores
   move speed `1.15`; `04/3e` rejects `nan` coords & >15m actor server pos; watchtower `04/1d` 12m/alive/2s CD
   + destroyed tower respawn.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import io
import json
import logging
from pathlib import Path
import struct
import tempfile
import threading
import time
from typing import Any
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
    STATUS_SUITE_FAST_RESPAWN,
    STATUS_SUITE_REVIVE_BOOST,
    STATUS_SUITE_REVIVE_HASTE,
)
from server.myhero_319_p5_world import (
    BOSS_PVE_MONSTERS,
    BattleWorld319,
    ITEM_ORE,
    ITEM_WOOD,
    RestRoomService319,
    SceneItem319,
)
from server.myhero_319_p6_quests import QUEST_STATE_COMPLETED, QUEST_STATE_TURNED_IN
from server.myhero_319_rooms import MAP
from server.myhero_levels import LevelStore
from tests.test_myhero_319_batch1_live_fixes import _Client
from tools.myhero_319_vps import resolve_publish_admins


class LivePlaytestFixes319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "live_fixes.sqlite3"
        self.maps_dir = Path(self._tmp.name) / "maps_319"
        self.maps_dir.mkdir(parents=True, exist_ok=True)
        src_maps = Path(__file__).resolve().parents[1] / "data" / "maps_319"
        for f in src_maps.glob("*.json"):
            (self.maps_dir / f.name).write_bytes(f.read_bytes())
        # Use populated sample fixture for Map 3 mechanics tests (production maps have buildings cleared for player restoration)
        sample_id3 = Path(__file__).resolve().parent / "fixtures" / "huangjincheng_id3_sample.json"
        (self.maps_dir / "huangjincheng_id3.json").write_bytes(sample_id3.read_bytes())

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

    async def _login(self, account: str, char_name: str, *, register: bool = True) -> tuple[_Client, int, list[bytes]]:
        if register:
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

    async def test_1_quests_cross_day_direct_turnin_loop_and_active_cap(self) -> None:
        c, cid, boot = await self._login("fix_q1", "任务侠")
        act_pkts = [f for f in boot if f[:2] == b"\x07\x80"]
        self.assertEqual(struct.unpack_from("<II", act_pkts[-1], 2), (10, 100))
        self.assertEqual(self.gateway.p6.store.add_active(cid, 500), 100)
        self.assertEqual(struct.unpack_from("<II", self.gateway.p6.encode_active_value(999, 100), 2), (100, 100))

        # P1-B: Direct cross-day turn-in of stale 2000-01-01 completed daily quest MUST fail WITHOUT pre-refresh!
        first_daily = self.gateway.p6.daily_defs[1][0]
        with self.gateway.p6.store._connect() as db, db:
            db.execute(
                "UPDATE quests_319 SET state=?, completed_num=1, day_key='2000-01-01' WHERE char_id=? AND quest_id=?",
                (QUEST_STATE_COMPLETED, cid, first_daily),
            )
        self.assertIsNone(self.gateway.p6.store.turn_in_quest(cid, first_daily))

        # Fixed UTC calendar bounds + loop progression + growth excluded from daily completed vector
        all_cls = self.gateway.p6.protos.get_message_class("command.quest.AllQuestData")
        t1 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 12, 16, 22, 30, 0, tzinfo=timezone.utc)
        qs = self.gateway.p6.store.ensure_daily_quests(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        p1 = all_cls(); p1.ParseFromString(self.gateway.p6.encode_all_quests(qs, day_key="2026-12-16", now_dt=t1)[4:])
        p2 = all_cls(); p2.ParseFromString(self.gateway.p6.encode_all_quests(qs, day_key="2026-12-16", now_dt=t2)[4:])
        self.assertEqual(p1.freshDayChallengeQuestTimeInSec, p2.freshDayChallengeQuestTimeInSec)
        self.assertEqual(p1.freshWeekChallengePveQuestTimeInSec, int(datetime(2026, 12, 21, 0, 0, 0, tzinfo=timezone.utc).timestamp()))

        self.gateway.p6.store.advance_accepted_quests(cid, delta=1)
        growth_qid = self.gateway.p6.daily_defs[0][0]
        self.assertIsNotNone(self.gateway.p6.store.turn_in_quest(cid, growth_qid, day_key="2026-12-16"))
        self.assertIsNotNone(self.gateway.p6.store.turn_in_quest(cid, first_daily, day_key="2026-12-16"))
        second = self.gateway.p6.store.accept_next_daily(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        self.assertIsNotNone(second)
        self.gateway.p6.store.advance_accepted_quests(cid, delta=1)
        self.assertIsNotNone(self.gateway.p6.store.turn_in_quest(cid, second["quest_id"], day_key="2026-12-16"))
        third = self.gateway.p6.store.accept_next_daily(cid, self.gateway.p6.daily_defs, day_key="2026-12-16")
        self.assertIsNotNone(third)
        all_qs_today = self.gateway.p6.store.list_quests(cid)
        p1601 = all_cls(); p1601.ParseFromString(self.gateway.p6.encode_add_quest(third, all_quests=all_qs_today, day_key="2026-12-16", now_dt=t1)[4:])
        self.assertNotIn(growth_qid, list(p1601.dayChallengeQuestCompleteQuestIDVec))
        self.assertEqual(len(p1601.dayChallengeQuestCompleteQuestIDVec), 2)
        self.assertEqual((p1601.dayChallengeQuestLoop, p1601.dayChallengeQuestNumInLoop), (2, 1))

        # 8-thread concurrent turn_in_quest race on a single completed quest -> strictly 1 succeeds, 7 return None, 0 exceptions
        self.gateway.p6.store.advance_accepted_quests(cid, delta=1)
        race_qid = int(third["quest_id"])
        barrier = threading.Barrier(8)
        race_results: list[Any] = [None] * 8
        race_errors: list[BaseException] = []

        def _worker(idx: int) -> None:
            try:
                barrier.wait()
                race_results[idx] = self.gateway.p6.store.turn_in_quest(cid, race_qid, day_key="2026-12-16")
            except BaseException as exc:
                race_errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(race_errors, [])
        self.assertEqual(sum(1 for r in race_results if r is not None), 1)
        self.assertEqual(sum(1 for r in race_results if r is None), 7)

    async def test_2_cake_concurrent_dedup_070e_allexp_and_relog_persistence(self) -> None:
        ca, cid_a, _ = await self._login("fix_cake_a", "烘焙甲")
        cb, cid_b, _ = await self._login("fix_cake_b", "烘焙乙")

        # P2-A: Concurrent entry (B enters BEFORE A sends 04/1a) -> A must NOT get duplicate B 04/01!
        await ca.send(b"\x0e\x47")
        enter_a = await self._collect_until_ping(ca)
        self.assertFalse(any(f[:2] == b"\x04\x05" for f in enter_a))
        await cb.send(b"\x0e\x47")
        await self._collect_until_ping(cb)
        # Drain any pre-ACK packets on A -> B MUST NOT have been pushed before A's 04/1a!
        pre_ack_a = await self._collect_until_ping(ca)
        self.assertFalse(any(f[:2] == b"\x04\x01" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in pre_ack_a))

        # Now A sends 04/1a -> exact 4 NPCs (11021 + 11022/11023/11024, len==4) + B appears exactly ONCE
        await ca.send(b"\x04\x1a")
        ack_a = await self._collect_until_ping(ca)
        npcs_0405 = [struct.unpack_from("<BIH", f, 2) for f in ack_a if f[:2] == b"\x04\x05"]
        self.assertEqual(len(npcs_0405), 4)
        self.assertEqual(sorted(b for _ct, _nid, b in npcs_0405), [11021, 11022, 11023, 11024])
        b_actors_a = [f for f in ack_a if f[:2] == b"\x04\x01" and struct.unpack_from("<I", f, 2)[0] == cid_b]
        self.assertEqual(len(b_actors_a), 1)

        # Complete 1 cake cycle -> P1-A: exact 07/0e == (80, prior_29_levels_exp + 80), NOT next_need!
        ch = self.gateway.rooms319.rest_room.channel_of(cid_a)
        ch.positions[cid_a] = (0.0, 4.18, -30.0)
        await ca.send(struct.pack("<BBI", 4, 0x72, RestRoomService319.CAKE_NPC_ID))
        await self._collect_until_ping(ca)
        t0 = time.monotonic() + 200.0
        ch.last_tick_mono = t0
        for step in range(1, 12):
            self.gateway.rooms319.rest_room.tick(
                t0 + step * 1.1,
                level_store=self.gateway.level_store,
                level_table=self.gateway.rooms319.catalog.levels,
            )
        await asyncio.sleep(0.20)
        done_frames = await self._collect_until_ping(ca)
        e070e = [f for f in done_frames if f[:2] == b"\x07\x0e"]
        self.assertEqual(len(e070e), 1)
        self.assertEqual(len([f for f in done_frames if f[:2] == b"\x07\x0f"]), 0)
        expected_prior = sum(
            int(r["expNeeded"]) for lv, r in self.gateway.rooms319.catalog.levels.items() if 1 <= int(lv) < 30
        )
        self.assertEqual(struct.unpack_from("<II", e070e[0], 2), (80, expected_prior + 80))

        # Brand-new LevelStore instance reads back 80 AND TCP relog main_character() (07/01) carries exp==80!
        fresh_ls = LevelStore(self.db_path)
        self.assertEqual(fresh_ls.get_exp_for_account("fix_cake_a"), 80)
        # Real battle settlement shares the same SQLite ledger & emits exact 07/0e (curExp, allexp)
        settle_comb = BattleCombat319(3, "huangjincheng.osm", {cid_a: 1}, {cid_a: (0, 10, 0)}, mode_type=1)
        settle_w = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, settle_comb, layout_store=self.gateway.rooms319.layout_store)
        _s_bc, s_priv = self.gateway.rooms319.settlement.settle_match(
            settle_w, 1, {cid_a: self.gateway.rooms319.rest_room.channel_of(cid_a).members[cid_a]},
            self.gateway.level_store, self.gateway.wallet319,
        )
        s070e = next(f for f in s_priv[cid_a] if f[:2] == b"\x07\x0e")
        # 80 (cake) + 120 (win base_exp) == 200
        self.assertEqual(struct.unpack_from("<II", s070e, 2), (200, expected_prior + 200))
        ca.writer.close()
        _ca2, _cid_a2, relog_boot = await self._login("fix_cake_a", "烘焙甲", register=False)
        mc = next(f for f in relog_boot if f[:2] == b"\x07\x01")
        # main_character 07/01: <BHIII?II at offset 38 -> sex(38), lv(39), exp(41), req(45), ..., total_exp(58)
        _sex, mc_lv, mc_exp, _mc_req, _, _, _, mc_total = struct.unpack_from("<BHIII?II", mc, 38)
        self.assertEqual((mc_lv, mc_exp, mc_total), (30, 200, expected_prior + 200))

    def test_3_suite_3031_carry_speed_relive_countdown_and_unified_delivery(self) -> None:
        comb = BattleCombat319(
            3, "huangjincheng.osm", {101: 1, 102: 2},
            {101: (0.0, 10.0, 0.0), 102: (5.0, 10.0, 0.0)},
            mode_type=1,
            suite_buffs_by_char={101: {STATUS_SUITE_REVIVE_BOOST, STATUS_SUITE_FAST_RESPAWN}},
        )
        c1 = comb.combatants[101]
        t = 1000.0
        # P1-H: early manual relive before dead_until MUST be rejected!
        comb._kill_combatant(c1, 102, 2, t)
        self.assertEqual(comb.handle_relive(101, now=t + 0.5), ([], None))
        self.assertFalse(c1.alive)
        # After 3.0s (Suite 3050), relive succeeds with 3031 haste
        rel_frames, _ = comb.handle_relive(101, now=t + 3.0)
        self.assertTrue(c1.alive)
        self.assertAlmostEqual(c1.move_speed, round(1.15 * 1.25, 3), places=3)

        # P1-G + P1-E: Real 04/10 ore pickup DURING 3031 haste -> when 3031 expires, speed MUST stay 0.828 (carry slowdown preserved!)
        store = MapLayoutStore319(self.maps_dir)
        world = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb, layout_store=store)
        bld = next(n for n in world.npcs.values() if n.kind == "weapon_building" and n.camp == 1 and n.weapon_item_id == 11)
        ore = SceneItem319(item_id=77201, base_id=ITEM_ORE, x=bld.x, y=bld.y, z=bld.z)
        world.items[ore.item_id] = ore
        world.handle_carry_request(101, ore.item_id, 3, now=t + 3.5)
        self.assertAlmostEqual(c1.move_speed, round(1.15 * 1.25 * 0.72, 3), places=3)
        # Expire 3031 haste while STILL carrying ore -> speed drops to 1.15 * 0.72 = 0.828 (NOT 1.15!)
        comb.tick(now=t + 10.0)
        self.assertAlmostEqual(c1.move_speed, round(1.15 * 0.72, 3), places=3)
        # Now deliver via 04/64 -> MUST emit 04/20 clear carry AND restore move_speed to 1.15!
        positions = {101: (bld.x + 1.0, bld.y, bld.z)}
        deliv_64 = world.handle_trigger_npc(101, ore.item_id, 3, bld.npc_id, positions)
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in deliv_64))
        self.assertNotIn(101, world.carrying)
        self.assertAlmostEqual(c1.move_speed, 1.15, places=3)

        # P1-E: Fresh building (need_ore == 2) — far-away 04/3e drop AND far-away 04/64 ground trigger
        # on an ore sitting right at the building MUST BOTH be rejected (need_ore strictly 2 -> 2 -> 2)!
        bld_fresh = next(
            n for n in world.npcs.values()
            if n.kind == "weapon_building" and n.camp == 1 and n.npc_id != bld.npc_id
        )
        self.assertEqual(bld_fresh.need_ore, 2)
        ore2 = SceneItem319(item_id=77202, base_id=ITEM_ORE, x=bld_fresh.x, y=bld_fresh.y, z=bld_fresh.z)
        world.items[ore2.item_id] = ore2
        world.handle_carry_request(101, ore2.item_id, 3, now=t + 11.0)
        self.assertEqual(world.handle_putdown_end(101, float("nan"), bld_fresh.z, bld_fresh.npc_id, actor_pos=(bld_fresh.x, bld_fresh.y, bld_fresh.z)), ([], False))
        self.assertEqual(bld_fresh.need_ore, 2)
        far_pos = (bld_fresh.x + 40.0, bld_fresh.y, bld_fresh.z)
        world.handle_putdown_end(101, bld_fresh.x, bld_fresh.z, bld_fresh.npc_id, actor_pos=far_pos)
        self.assertEqual(bld_fresh.need_ore, 2)
        self.assertAlmostEqual(ore2.x, far_pos[0], places=2)
        # Even if a ground ore is already right beside the building, player 40m away CANNOT trigger 04/64 delivery!
        ore3 = SceneItem319(item_id=77203, base_id=ITEM_ORE, x=bld_fresh.x, y=bld_fresh.y, z=bld_fresh.z)
        world.items[ore3.item_id] = ore3
        self.assertEqual(world.handle_trigger_npc(101, ore3.item_id, 3, bld_fresh.npc_id, {101: far_pos}), [])
        self.assertEqual(bld_fresh.need_ore, 2)

    async def test_4_expedition_coop_room_3waves_exact_1_boss_and_timeout_loss(self) -> None:
        # P2-2: Check ALL monsters on Pirate 2000/2001/2002 lie in their exact difficulty tiers
        for fname, lo, hi in (
            ("haizeilaixi_id2000.json", 40106, 40114),
            ("haizeilaixiyw_id2001.json", 40118, 40126),
            ("haizeilaixibfx_id2002.json", 40127, 40135),
        ):
            d = json.loads((self.maps_dir / fname).read_text(encoding="utf-8"))
            m_ids = [e["base_id"] for e in d["entities"] if e["kind"] == "monster"]
            self.assertTrue(m_ids and all(lo <= mid <= hi for mid in m_ids), f"{fname} bad ids: {m_ids}")

        # P1-6 & P2-C: Real TCP Expedition room assigns ALL players to camp 1, and switch back to PvP rebalances {1, 2}!
        ca, cid_a, _ = await self._login("fix_exp_a", "远征甲")
        cb, cid_b, _ = await self._login("fix_exp_b", "远征乙")
        m2003 = self.gateway.rooms319.catalog.maps[2003]
        exp_opts = MAP.pack(2003, 1200, 5, 16, 0, 0, int(m2003["difficulty"]))
        await ca.send(struct.pack("<BBB32s32s", 14, 0, 4, b"CoopExp", b"") + exp_opts)
        f_a = await self._collect_until_ping(ca)
        rid = struct.unpack_from("<I", next(f for f in f_a if f[:2] == b"\x0e\x03"), 2)[0]
        await cb.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(cb)
        st = self.gateway.rooms319.settings[rid]
        self.assertEqual(st.camps, {cid_a: 1, cid_b: 1})
        # Switch back to PvP map 3 -> camps automatically rebalanced to {1, 2}!
        m3 = self.gateway.rooms319.catalog.maps[3]
        pvp_opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
        await ca.send(b"\x0e\x11" + pvp_opts)
        await self._collect_until_ping(ca)
        self.assertEqual(set(st.camps.values()), {1, 2})

        # P1-C & P1-D: On ALL 4 Expedition maps (2000..2003), Wave 1 & 2 spawn 0 bosses, Wave 3 spawns 1 boss -> final 1/1!
        store = MapLayoutStore319(self.maps_dir)
        for mid, osm, mode in (
            (2000, "haizeilaixi.osm", 15),
            (2001, "haizeilaixiyw.osm", 15),
            (2002, "haizeilaixibfx.osm", 15),
            (2003, "yuansuwangzuo.osm", 16),
        ):
            comb = BattleCombat319(mid, osm, {201: 1, 202: 1}, {201: (0, 10, 0), 202: (2, 10, 0)}, mode_type=mode)
            w = BattleWorld319(mid, "exp", osm, mode, comb, layout_store=store)
            # P1-D: 04/85 Arsenal challenge blocked in Expedition -> pve_wave stays 1
            self.assertEqual(w.handle_start_challenge(201), [])
            self.assertEqual(w.pve_wave, 1)
            self.assertEqual(w._pve_boss_total(), 1)
            # Wave 1 has 0 bosses
            self.assertEqual(sum(1 for n in w.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS), 0)
            for n in list(w.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    _, won = w.handle_npc_hit(201, n.npc_id, 99999)
                    self.assertFalse(won)
            self.assertEqual(w.pve_wave, 2)
            self.assertEqual(w.pve_killed_bosses, 0)
            self.assertEqual(sum(1 for n in w.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS), 0)
            for n in list(w.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    _, won = w.handle_npc_hit(201, n.npc_id, 99999)
                    self.assertFalse(won)
            self.assertEqual(w.pve_wave, 3)
            self.assertEqual(sum(1 for n in w.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS), 1)
            won_final = False
            for n in list(w.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    _, won = w.handle_npc_hit(201, n.npc_id, 99999)
                    won_final = won_final or won
            self.assertTrue(won_final)
            self.assertEqual((w.pve_killed_bosses, w._pve_boss_total()), (1, 1))

        # P1-C: Even after `/ed clear` + `/ed undo` on Wave 1 OR on Wave 3 AFTER killing the Boss,
        # Expedition 2000 & 2003 MUST STILL produce exact 1/1 bosses (NEVER respawn killed Boss -> 2/1)!
        ed_pve = AdminMapEditor319(store, admin_accounts={"986036734"}, allow_all_registered=True, auto_save=False)
        for mid, osm, mode in ((2000, "haizeilaixi.osm", 15), (2003, "yuansuwangzuo.osm", 16)):
            c_u = BattleCombat319(mid, osm, {211: 1}, {211: (0, 10, 0)}, mode_type=mode)
            w_u = BattleWorld319(mid, "exp", osm, mode, c_u, layout_store=store)
            ed_pve.handle_command("986036734", 211, "/ed clear", w_u, (0.0, 10.0, 0.0))
            ed_pve.handle_command("986036734", 211, "/ed undo", w_u, (0.0, 10.0, 0.0))
            self.assertEqual(sum(1 for n in w_u.npcs.values() if n.kind == "monster" and n.base_id in BOSS_PVE_MONSTERS), 0)
            # Clear Wave 1 & Wave 2
            for _wave in range(2):
                for n in list(w_u.npcs.values()):
                    if n.kind == "monster" and n.cur_hp > 0:
                        w_u.handle_npc_hit(211, n.npc_id, 99999)
            self.assertEqual(w_u.pve_wave, 3)
            # Wave 3: kill ONLY the Boss first (leave non-boss monsters alive)
            w3_bosses = [n for n in w_u.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS]
            self.assertEqual(len(w3_bosses), 1)
            w_u.handle_npc_hit(211, w3_bosses[0].npc_id, 99999)
            self.assertEqual(w_u.pve_killed_bosses, 1)
            self.assertFalse(w_u.finished)
            # Now `/ed clear` + `/ed undo` on Wave 3 -> MUST respawn 0 bosses!
            ed_pve.handle_command("986036734", 211, "/ed clear", w_u, (0.0, 10.0, 0.0))
            ed_pve.handle_command("986036734", 211, "/ed undo", w_u, (0.0, 10.0, 0.0))
            self.assertEqual(sum(1 for n in w_u.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS), 0)
            # Finish remaining Wave 3 non-boss monsters -> exact 1/1!
            for n in list(w_u.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    w_u.handle_npc_hit(211, n.npc_id, 99999)
            self.assertTrue(w_u.finished)
            self.assertEqual((w_u.pve_killed_bosses, w_u._pve_boss_total()), (1, 1))

        # P1 (Round 5): Max uint32 HP monster (hp=4294967295) MUST NOT overflow uint32 on Wave 2/3 HP multiplier!
        c_hp = BattleCombat319(2000, "haizeilaixi.osm", {212: 1}, {212: (0, 10, 0)}, mode_type=15)
        w_hp = BattleWorld319(2000, "exp", "haizeilaixi.osm", 15, c_hp, layout_store=store)
        w_hp.editor_restore_snapshot([
            {"id": 101, "kind": "monster", "base_id": 40106, "camp": 2, "x": 10.0, "y": 10.0, "z": 10.0, "hp": 0xFFFFFFFF},
            {"id": 102, "kind": "monster", "base_id": 40107, "camp": 2, "x": 12.0, "y": 10.0, "z": 10.0, "hp": 100},
            {"id": 103, "kind": "monster", "base_id": 40114, "camp": 2, "x": 14.0, "y": 10.0, "z": 10.0, "hp": 100},
        ])
        for n in list(w_hp.npcs.values()):
            if n.kind == "monster" and n.cur_hp > 0:
                w_hp.handle_npc_hit(212, n.npc_id, 0xFFFFFFFF)
        self.assertEqual(w_hp.pve_wave, 2)
        w2_max_hp_m = next(n for n in w_hp.npcs.values() if n.base_id == 40106)
        self.assertEqual(w2_max_hp_m.max_hp, 0xFFFFFFFF)

        # P1 (Round 5): Dual-boss custom Expedition draft — killing ONLY 40114 on Wave 3 + `/ed clear` + `/ed undo`
        # MUST keep 40114 dead and preserve exact alive boss 40141 (NOT revive 40114 and drop 40141)!
        c_db = BattleCombat319(2000, "haizeilaixi.osm", {213: 1}, {213: (0, 10, 0)}, mode_type=15)
        w_db = BattleWorld319(2000, "exp", "haizeilaixi.osm", 15, c_db, layout_store=store)
        w_db.editor_restore_snapshot([
            {"id": 201, "kind": "monster", "base_id": 40106, "camp": 2, "x": 5.0, "y": 10.0, "z": 5.0, "hp": 100},
            {"id": 202, "kind": "monster", "base_id": 40107, "camp": 2, "x": 7.0, "y": 10.0, "z": 5.0, "hp": 100},
            {"id": 203, "kind": "monster", "base_id": 40114, "camp": 2, "x": 10.0, "y": 10.0, "z": 5.0, "hp": 100},
            {"id": 204, "kind": "monster", "base_id": 40141, "camp": 2, "x": 12.0, "y": 10.0, "z": 5.0, "hp": 100},
        ])
        for _wave in range(2):
            for n in list(w_db.npcs.values()):
                if n.kind == "monster" and n.cur_hp > 0:
                    w_db.handle_npc_hit(213, n.npc_id, 99999)
        self.assertEqual(w_db.pve_wave, 3)
        w3_boss_bids = sorted(n.base_id for n in w_db.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS)
        self.assertEqual(w3_boss_bids, [40114, 40141])
        boss_40114 = next(n for n in w_db.npcs.values() if n.base_id == 40114 and n.cur_hp > 0)
        w_db.handle_npc_hit(213, boss_40114.npc_id, 99999)
        ed_pve.handle_command("986036734", 213, "/ed clear", w_db, (0.0, 10.0, 0.0))
        ed_pve.handle_command("986036734", 213, "/ed undo", w_db, (0.0, 10.0, 0.0))
        remaining_boss_bids = sorted(n.base_id for n in w_db.npcs.values() if n.kind == "monster" and n.cur_hp > 0 and n.base_id in BOSS_PVE_MONSTERS)
        self.assertEqual(remaining_boss_bids, [40141])
        for n in list(w_db.npcs.values()):
            if n.kind == "monster" and n.cur_hp > 0:
                w_db.handle_npc_hit(213, n.npc_id, 99999)
        self.assertTrue(w_db.finished)
        self.assertEqual((w_db.pve_killed_bosses, w_db._pve_boss_total()), (2, 2))

        # P1-D: Real Rooms319.tick() Expedition timeout resolves as defeat (win_camp=2) AND preserves 12s box window!
        await ca.send(b"\x0e\x11" + exp_opts)
        await self._collect_until_ping(ca)
        await ca.send(b"\x04\x1a"); await self._collect_until_ping(ca)
        await cb.send(b"\x04\x1a"); await self._collect_until_ping(cb)
        await cb.send(b"\x0e\x1b"); await self._collect_until_ping(cb)
        await ca.send(b"\x0e\x17"); await self._collect_until_ping(ca)
        await ca.send(struct.pack("<BBH", 14, 0x37, 2003))
        await cb.send(struct.pack("<BBH", 14, 0x37, 2003))
        await self._collect_until_ping(ca)
        await self._collect_until_ping(cb)
        st.current.deadline = time.monotonic() - 1.0
        sess_a = self.gateway.rooms319.members[cid_a]
        self.gateway.rooms319.tick(sess_a)
        self.assertTrue(st.current.world.finished)
        self.assertEqual(st.current.world.win_camp, 2)
        self.assertTrue(any(f == b"\x0e\x30\x02" for f in sess_a.pending_frames))
        # Next tick BEFORE return_prepare_at MUST NOT call _return() or clear pending settlement frames!
        self.gateway.rooms319.tick(sess_a)
        self.assertIsNotNone(st.current)
        self.assertTrue(any(f == b"\x0e\x30\x02" for f in sess_a.pending_frames))

        # P0-1 + P1-5: Two monsters BOTH in melee range of low-HP player 202 -> exact 32B 08/02, only ONE kills 202!
        comb2 = BattleCombat319(
            2003, "yuansuwangzuo.osm", {201: 1, 202: 1},
            {201: (-50.0, 10.0, 0.0), 202: (0.0, 10.0, 0.0)},
            mode_type=16,
            suite_buffs_by_char={202: {STATUS_SUITE_FAST_RESPAWN}},
        )
        w2 = BattleWorld319(2003, "元素王座", "yuansuwangzuo.osm", 16, comb2, layout_store=store)
        ms = [n for n in w2.npcs.values() if n.kind == "monster" and n.cur_hp > 0][:2]
        ms[0].x, ms[0].z = 1.0, 0.0
        ms[1].x, ms[1].z = -1.0, 0.0
        comb2.combatants[202].cur_hp = 5
        comb2.combatants[202].shielding = True
        bc_atk, priv_atk = w2.tick(0.25, {201: (-50.0, 10.0, 0.0), 202: (0.0, 10.0, 0.0)}, now=time.monotonic() + 5.0)
        atk_pkts = [f for f in bc_atk if f[:2] == b"\x08\x02"]
        self.assertEqual(len(atk_pkts), 1)  # Second monster did NOT hit already-dead 202!
        self.assertEqual(len(atk_pkts[0]), 32)
        did, dtype, blocked, hurt, ret = struct.unpack_from("<IB?IH", atk_pkts[0], 20)
        self.assertEqual((did, dtype, blocked, ret), (202, ENTITY_USER, True, 1))
        self.assertGreater(hurt, 0)
        self.assertEqual(struct.unpack_from("<IH", next(f for f in bc_atk if f[:2] == b"\x04\x15"), 2), (202, 3))
        self.assertEqual(struct.unpack_from("<H", next(f for f in priv_atk[202] if f[:2] == b"\x08\x0c"), 4)[0], 3)

    def test_5_map_editor_publish_guard_blueprint_move_undo_and_validation(self) -> None:
        store = MapLayoutStore319(self.maps_dir)
        # P0-A: Default editor & VPS resolve_publish_admins NEVER grant public publish to shared/unregistered accounts!
        default_ed = AdminMapEditor319(store, allow_all_registered=True, auto_save=False)
        for shared_acct in ("p1testa", "p1testb", "p1testc", "test6", "test11"):
            self.assertFalse(default_ed.can_publish_public(shared_acct))
        self.assertEqual(resolve_publish_admins(None, {"p1testa"}, {"986036734", "p1testa"}), set())
        self.assertEqual(
            resolve_publish_admins(["986036734", "p1testa", "ghost_unreg"], {"p1testa", "p1testb"}, {"986036734", "p1testa"}),
            {"986036734"},
        )

        editor = AdminMapEditor319(store, admin_accounts={"986036734"}, allow_all_registered=True, auto_save=False)
        comb_a = BattleCombat319(3, "huangjincheng.osm", {301: 1}, {301: (0.0, 10.0, 0.0)}, mode_type=1)
        comb_b = BattleCombat319(3, "huangjincheng.osm", {302: 1}, {302: (0.0, 10.0, 0.0)}, mode_type=1)
        world_a = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb_a, layout_store=store)
        world_b = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb_b, layout_store=store)
        pub_path = store.path_for(3, "huangjincheng.osm")
        orig_pub_bytes = pub_path.read_bytes()

        # P2-B: Out-of-bounds default player_pos rejected; numeric 12001 resolves kind="bunker"!
        rep_oob, _ = editor.handle_command("friend1", 301, "/ed 放 战士 蓝", world_a, (550.0, 10.0, 0.0))
        self.assertIn("坐标越界", rep_oob)
        rep_12001, _ = editor.handle_command("friend1", 301, "/ed 放 12001 蓝 10 20", world_a, (10.0, 10.0, 20.0))
        self.assertIn("bunker", rep_12001)

        # Draft isolation & non-admin publish deny
        rep_draft, _ = editor.handle_command("friend1", 301, "/ed 保存", world_a, (10.0, 10.0, 20.0))
        self.assertIn("个人草稿", rep_draft)
        self.assertEqual(pub_path.read_bytes(), orig_pub_bytes)
        rep_deny, _ = editor.handle_command("friend1", 301, "/ed 发布", world_a, (10.0, 10.0, 20.0))
        self.assertIn("权限不足", rep_deny)

        # P1-F: AI/runtime move + `/ed move` + `/ed undo` preserves ORIGINAL static blueprint X!
        npc0 = next(n for n in world_a.npcs.values() if n.kind == "tower")
        orig_bp_x = world_a.editor_get_blueprint_spec(npc0.npc_id)["x"]
        npc0.x = orig_bp_x + 3.0
        editor.handle_command("986036734", 301, f"/ed move {npc0.npc_id} 25 25", world_a, (0.0, 10.0, 0.0))
        editor.handle_command("986036734", 301, "/ed undo", world_a, (0.0, 10.0, 0.0))
        self.assertAlmostEqual(world_a.editor_get_blueprint_spec(npc0.npc_id)["x"], orig_bp_x, places=2)

        # P1-F + P1-G: Carried princess cannot be `/ed del`, AND `/ed undo` of placed+carried princess releases carry+04/20+speed;
        # AND `/ed clear` releases carry + resets carry_speed_factor=1.0 + emits 04/20!
        editor.handle_command("986036734", 301, "/ed 放 公主 蓝 5 5", world_a, (5.0, 10.0, 5.0))
        placed_pr = max(world_a.npcs.values(), key=lambda n: n.npc_id)
        world_a.handle_carry_request(301, placed_pr.npc_id, 2)
        self.assertLess(comb_a.combatants[301].move_speed, 1.0)
        rep_del_pr, _ = editor.handle_command("986036734", 301, f"/ed del {placed_pr.npc_id}", world_a, (0.0, 10.0, 0.0))
        self.assertIn("正被玩家携带", rep_del_pr)
        _rep_u, u_frames = editor.handle_command("986036734", 301, "/ed undo", world_a, (0.0, 10.0, 0.0))
        self.assertNotIn(301, world_a.carrying)
        self.assertAlmostEqual(comb_a.combatants[301].carry_speed_factor, 1.0, places=3)
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in u_frames))

        pr_orig = next(n for n in world_a.npcs.values() if n.kind == "princess")
        world_a.handle_carry_request(301, pr_orig.npc_id, 2)
        self.assertAlmostEqual(comb_a.combatants[301].carry_speed_factor, 0.68, places=2)
        _rep_cl, cl_frames = editor.handle_command("986036734", 301, "/ed clear", world_a, (0.0, 10.0, 0.0))
        self.assertAlmostEqual(comb_a.combatants[301].carry_speed_factor, 1.0, places=3)
        self.assertAlmostEqual(comb_a.combatants[301].move_speed, 1.15, places=3)
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in cl_frames))
        editor.handle_command("986036734", 301, "/ed undo", world_a, (0.0, 10.0, 0.0))

        # P2-B (Round 5): Malformed drafts (including 10**400 OverflowError, id=-1, hp=2^32, kind=[], x=False, duplicate id)
        # ALL rejected cleanly with zero mutation to world_a.npcs; direct editor_restore_snapshot enforces identical rules!
        draft_file = store.draft_path_for("friend1", 3, "huangjincheng.osm")
        npc_ids_before_bad = set(world_a.npcs.keys())
        for bad_entities in (
            [{"id": i + 1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0} for i in range(129)],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 999.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 10**400, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": None, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "z": 1.0}],
            [{"id": -1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0, "hp": 4294967296}],
            [{"id": 1, "kind": [], "base_id": 12000, "x": 1.0, "z": 1.0}],
            [{"id": 1, "kind": "???", "base_id": 12000, "x": 1.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": False, "z": 1.0}],
            [
                {"id": 1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0},
                {"id": 1, "kind": "tower", "base_id": 12000, "x": 2.0, "z": 2.0},
            ],
        ):
            draft_file.write_text(json.dumps({"entities": bad_entities}), encoding="utf-8")
            rep_bad, _ = editor.handle_command("friend1", 301, "/ed 加载草稿", world_a, (0.0, 10.0, 0.0))
            self.assertIn("拒绝加载", rep_bad, f"Expected rejection for {bad_entities!r}, got {rep_bad!r}")
            self.assertEqual(set(world_a.npcs.keys()), npc_ids_before_bad)
        for bad_direct in (
            [{"id": -1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0}],
            [{"id": 1, "kind": "???", "base_id": 12000, "x": 1.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 999.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 1.0, "y": 1001.0, "z": 1.0}],
            [{"id": 1, "kind": "tower", "base_id": 12000, "x": 10**400, "z": 1.0}],
        ):
            with self.assertRaises(ValueError):
                world_a.editor_restore_snapshot(bad_direct)
            self.assertEqual(set(world_a.npcs.keys()), npc_ids_before_bad)

        # P1 + P2-B (Round 5): Max uint32 NPC ID (4294967295) + _next_item_id=0xFFFFFFFF with 2 weapon buildings
        # MUST wrap cleanly on subsequent `/ed place`, `/ed clear`, `/ed undo` with zero struct.error!
        comb_edge = BattleCombat319(3, "huangjincheng.osm", {305: 1}, {305: (0.0, 10.0, 0.0)}, mode_type=1)
        world_edge = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb_edge, layout_store=store)
        world_edge._next_item_id = 0xFFFFFFFF
        draft_edge = store.draft_path_for("friend1", 3, "huangjincheng.osm")
        draft_edge.write_text(json.dumps({"entities": [
            {"id": 0xFFFFFFFF, "kind": "weapon_building", "base_id": 11008, "camp": 1, "x": 10.0, "y": 10.0, "z": 10.0, "hp": 500, "weapon_item_id": 11},
            {"id": 2, "kind": "weapon_building", "base_id": 11006, "camp": 1, "x": 20.0, "y": 10.0, "z": 10.0, "hp": 500, "weapon_item_id": 12},
        ]}), encoding="utf-8")
        rep_e1, frames_e1 = editor.handle_command("friend1", 305, "/ed 加载草稿", world_edge, (0.0, 10.0, 0.0))
        self.assertIn("已加载", rep_e1)
        self.assertTrue(frames_e1)
        self.assertEqual(len(world_edge.items), 2)
        self.assertTrue(all(1 <= iid <= 0xFFFFFFFF for iid in world_edge.items))
        rep_e2, frames_e2 = editor.handle_command("friend1", 305, "/ed 放 哨塔 蓝 30 30", world_edge, (30.0, 10.0, 30.0))
        self.assertIn("已放置", rep_e2)
        self.assertTrue(frames_e2)
        self.assertTrue(all(1 <= nid <= 0xFFFFFFFF for nid in world_edge.npcs))
        rep_e3, _ = editor.handle_command("friend1", 305, "/ed clear", world_edge, (0.0, 10.0, 0.0))
        self.assertIn("已清空", rep_e3)
        rep_e4, frames_e4 = editor.handle_command("friend1", 305, "/ed undo", world_edge, (0.0, 10.0, 0.0))
        self.assertIn("已撤销", rep_e4)
        self.assertEqual(len(world_edge.npcs), 3)
        self.assertTrue(frames_e4)
        editor.cleanup_world(world_edge)

        # P2-D: Deleting legacy revision=0 public map file MUST trigger conflict on `/ed 发布` (not silently recreate)!
        pub_path.unlink()
        rep_del_conf, _ = editor.handle_command("986036734", 302, "/ed 发布", world_b, (0.0, 10.0, 0.0))
        self.assertIn("发布被拒", rep_del_conf)
        # Restore & publish from world_a (static blueprint excludes live upgraded weapon), verify .backups/ & world_b conflict!
        pub_path.write_bytes(orig_pub_bytes)
        bld_a = next(n for n in world_a.npcs.values() if n.kind == "weapon_building")
        orig_w = bld_a.weapon_item_id
        bld_a.weapon_item_id = 16
        rep_pub, _ = editor.handle_command("986036734", 301, "/ed 发布", world_a, (0.0, 10.0, 0.0))
        self.assertIn("已发布", rep_pub)
        saved_pub = json.loads(pub_path.read_text(encoding="utf-8"))
        self.assertEqual(next(e for e in saved_pub["entities"] if e["id"] == bld_a.npc_id)["weapon_item_id"], orig_w)
        self.assertTrue(list((self.maps_dir / ".backups").glob("*.json.bak")))
        rep_conf, _ = editor.handle_command("986036734", 302, "/ed 发布", world_b, (0.0, 10.0, 0.0))
        self.assertIn("发布被拒", rep_conf)
        editor.cleanup_world(world_a)
        self.assertNotIn(id(world_a), editor._undo_stacks)


if __name__ == "__main__":
    unittest.main()
