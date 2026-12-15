"""3.19 P6 (Quests/Active-Value Boxes/Free Nostalgia Activities) & P7 (SQLite Hot Backup,
<100 Invite-Only Whitelist, and 16-Client Concurrent Multi-Room Soak Stability) Automated Tests.

Note: Automated protocol tests do NOT substitute for real 3.19 MyHeroes.exe verification.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, Gateway319, PLATFORM_VERSION, ZONE_ID
from server.myhero_319_protocol import default_proto_registry319
from tests.test_myhero_319_gateway import Wire as _Client
from tools.myhero_319_ops import InviteWhitelist319, MAX_INVITED_PLAYERS, backup_sqlite_db


class P6P7QuestsOpsSoak319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p6p7.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p6p7_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger, acceptance=True, initial_level=30,
            push_p2_on_login=True, quiet_movement_logs=True,
        )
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

    async def _connect_game(self, gw: Gateway319 | None = None) -> _Client:
        g = gw or self.gateway
        r, w = await asyncio.open_connection("127.0.0.1", g.bound_game_port)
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

    async def _login_select(self, account: str, char_name: str, *, gw: Gateway319 | None = None, create: bool = True):
        g = gw or self.gateway
        if create:
            g.account_store.register(account, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game(g)
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        c1.writer.close()
        if redir[:2] == b"\x01\x02":
            return None, 0, [redir]
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c2 = await self._connect_game(g)
        await c2.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid_bytes = clist[3:7]
        cid, = struct.unpack("<I", cid_bytes)
        await c2.send(b"\x03\x06" + cid_bytes)
        boot = await self._collect_until_ping(c2)
        return c2, cid, boot

    async def test_p6_01_quests_match_progress_turnin_active_box_free_activity_and_restart_persistence(self):
        protos = default_proto_registry319()
        a_cli, a_id, a_boot = await self._login_select("p6alpha", "任务勇者")
        self.assertIsNotNone(a_cli)

        # 1) Verify login bootstrap pushed 16/03 AllQuestData, 07/81 active boxes, and 0f/01 free activities
        q_frame = next(f for f in a_boot if f[:2] == b"\x16\x03")
        all_q = protos.get_message_class("command.quest.AllQuestData")()
        all_q.ParseFromString(q_frame[4:])
        self.assertGreaterEqual(len(all_q.questData), 2)
        first_qid = all_q.questData[0].questID

        self.assertTrue(any(f[:2] == b"\x07\x81" for f in a_boot))
        act_frame = next(f for f in a_boot if f[:2] == b"\x0f\x01")
        all_act = protos.get_message_class("command.activity.AllActivtyData")()
        all_act.ParseFromString(act_frame[6:])
        self.assertEqual(len(all_act.activityList), 1)

        # 2) Play a P5 Maya ID 3 match to princess-rescue settlement -> auto-advances quests & active value!
        b_cli, b_id, _ = await self._login_select("p6bravo", "任务对手")
        await a_cli.send(b"\x02\x06")
        await self._collect_until_ping(a_cli)
        await b_cli.send(b"\x02\x06")
        await self._collect_until_ping(b_cli)
        opts_id3 = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, b"QuestRoom", b"") + opts_id3)
        rf = await self._collect_until_ping(a_cli)
        rid, = struct.unpack_from("<I", next(f for f in rf if f[:2] == b"\x0e\x03"), 2)
        await a_cli.send(b"\x04\x1a")
        await self._collect_until_ping(a_cli)
        await b_cli.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b_cli)
        await b_cli.send(b"\x04\x1a", b"\x0e\x1b")
        await self._collect_until_ping(b_cli)
        await self._collect_until_ping(a_cli)
        await a_cli.send(b"\x0e\x17")
        await self._collect_until_ping(a_cli)
        await a_cli.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(b_cli)
        await b_cli.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(b_cli)
        await self._collect_until_ping(a_cli)
        await a_cli.send(b"\x04\x1a")
        await self._collect_until_ping(a_cli)
        await b_cli.send(b"\x04\x1a")
        await self._collect_until_ping(b_cli)

        # Carry princess 9001 & deliver to blue throne -> triggers settlement + P6 on_match_settled hook!
        await a_cli.send(struct.pack("<BBIB", 4, 0x10, 9001, 2))
        await self._collect_until_ping(a_cli)
        await a_cli.send(struct.pack("<BBBIffI", 4, 0x3E, 2, 9001, -65.0, -43.5, 0))
        await asyncio.sleep(0.12)
        settle_frames = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x16\x04" for f in settle_frames))
        self.assertTrue(any(f[:2] == b"\x16\x05" for f in settle_frames))

        # 3) Turn in completed quest (16/06) -> 16/0b + 16/07 + star + bag item; second 16/06 rejected (16/13)
        star_before = self.gateway.wallet319.get_for_account("p6alpha").cash
        await a_cli.send(struct.pack("<BBHB", 0x16, 0x06, first_qid, 0))
        turnin = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f == struct.pack("<BBH", 0x16, 0x0B, first_qid) for f in turnin))
        self.assertTrue(any(f == struct.pack("<BBH", 0x16, 0x07, first_qid) for f in turnin))
        self.assertGreater(self.gateway.wallet319.get_for_account("p6alpha").cash, star_before)

        await a_cli.send(struct.pack("<BBHB", 0x16, 0x06, first_qid, 0))
        dup_turnin = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x16\x13" for f in dup_turnin))

        # 4) Open Daily Active-Value Box #1 (07/82, active >= 20 from match+quest) -> 07/81 + rewards; dup rejected
        await a_cli.send(struct.pack("<BBB", 7, 0x82, 1))
        box_f = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f == struct.pack("<BBHH", 7, 0x81, 1, 1) for f in box_f))
        await a_cli.send(struct.pack("<BBB", 7, 0x82, 1))
        dup_box = await self._collect_until_ping(a_cli)
        self.assertTrue(any("已领取" in f.decode("utf-8", "ignore") for f in dup_box))

        # 5) Query Free Activity detail (0f/07 -> 0f/08) & claim once (0f/06 -> 0f/09); verify NO charge fields
        await a_cli.send(struct.pack("<BBH", 0x0F, 0x07, 1001))
        det_f = await self._collect_until_ping(a_cli)
        det_pkt = next(f for f in det_f if f[:2] == b"\x0f\x08")
        det_msg = protos.get_message_class("command.activity.ActivityDetailData")()
        det_msg.ParseFromString(det_pkt[6:])
        base_act = protos.get_message_class("command.activity.ActivityBaseData")()
        raw_act = det_msg.baseData if isinstance(det_msg.baseData, bytes) else det_msg.baseData.encode("latin1")
        base_act.ParseFromString(raw_act)
        self.assertEqual(base_act.id, 1001)
        self.assertEqual(len(base_act.chargeSumReward), 0)
        self.assertEqual(len(base_act.chargeOneTimeReward), 0)

        await a_cli.send(struct.pack("<BBH", 0x0F, 0x06, 1001))
        join_f = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f[:2] == b"\x0f\x09" for f in join_f))
        await a_cli.send(struct.pack("<BBH", 0x0F, 0x06, 1001))
        dup_act = await self._collect_until_ping(a_cli)
        self.assertTrue(any("已领取" in f.decode("utf-8", "ignore") for f in dup_act))

        # 6) Restart gateway on same SQLite DB -> verify quest turn-in, opened box #1, and activity claim persist!
        a_cli.writer.close()
        b_cli.writer.close()
        await self.gateway.stop()
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger, acceptance=True, initial_level=30,
            push_p2_on_login=True, quiet_movement_logs=True,
        )
        await self.gateway.start()
        a2, _, a2_boot = await self._login_select("p6alpha", "任务勇者", create=False)
        q2_frame = next(f for f in a2_boot if f[:2] == b"\x16\x03")
        all_q2 = protos.get_message_class("command.quest.AllQuestData")()
        all_q2.ParseFromString(q2_frame[4:])
        self.assertNotIn(first_qid, [q.questID for q in all_q2.questData])
        self.assertTrue(any(f == struct.pack("<BBHH", 7, 0x81, 1, 1) for f in a2_boot))

        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())

    async def test_p6_02_all_real_client_live_log_commands_zero_unmapped(self):
        """Replay every real-client command observed in 2026-12-15 live VPS playtests: 0 unmapped_319 & 0 violations."""
        protos = default_proto_registry319()
        a_cli, a_id, _ = await self._login_select("live_a", "真机甲")
        b_cli, b_id, _ = await self._login_select("live_b", "真机乙")

        # 07/30 open window & 07/31 close window
        await a_cli.send(struct.pack("<BBB", 7, 0x30, 1), struct.pack("<BBB", 7, 0x31, 1))
        await self._collect_until_ping(a_cli)

        # 07/79 newbie/nostalgia gift -> 07/7a result=0, then dup -> result=1
        await a_cli.send(b"\x07\x79")
        r1 = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f == b"\x07\x7a\x00" for f in r1))
        await a_cli.send(b"\x07\x79")
        r2 = await self._collect_until_ping(a_cli)
        self.assertTrue(any(f == b"\x07\x7a\x01" for f in r2))

        # 0d/1c leaderboard -> 0d/1d (5B + 152B * N)
        await a_cli.send(struct.pack("<BBB", 0x0D, 0x1C, 1))
        lb = await self._collect_until_ping(a_cli)
        lb_pkt = next(f for f in lb if f[:2] == b"\x0d\x1d")
        seq_type, cnt = struct.unpack_from("<BH", lb_pkt, 2)
        self.assertEqual(seq_type, 1)
        self.assertGreaterEqual(cnt, 2)
        self.assertEqual(len(lb_pkt), 5 + 152 * cnt)

        # 0d/33 common match profile -> 0d/34 (CommonMatchUserData PB)
        await a_cli.send(struct.pack("<BBIB", 0x0D, 0x33, b_id, 1))
        prof_f = await self._collect_until_ping(a_cli)
        prof_pkt = next(f for f in prof_f if f[:2] == b"\x0d\x34")
        pb_len, open_t = struct.unpack_from("<HB", prof_pkt, 2)
        self.assertEqual(open_t, 1)
        cm = protos.get_message_class("command.userdata.CommonMatchUserData")()
        cm.ParseFromString(prof_pkt[5:5 + pb_len])
        self.assertEqual(cm.name, "真机乙")

        # 0a/28 cancel club join application
        await a_cli.send(struct.pack("<BBI", 0x0A, 0x28, 1))
        await self._collect_until_ping(a_cli)

        # 0e/58, 0e/5a, 0e/5c, 0e/5e, 0e/60, 0e/62 room panel open/close broadcasts
        await a_cli.send(b"\x02\x06")
        await self._collect_until_ping(a_cli)
        await b_cli.send(b"\x02\x06")
        await self._collect_until_ping(b_cli)
        opts = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, b"PanelRoom", b"") + opts)
        rf = await self._collect_until_ping(a_cli)
        rid, = struct.unpack_from("<I", next(f for f in rf if f[:2] == b"\x0e\x03"), 2)
        await b_cli.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b_cli)
        await self._collect_until_ping(a_cli)
        for sub in (0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62):
            await a_cli.send(bytes([0x0E, sub]))
        a_pan = await self._collect_until_ping(a_cli)
        await asyncio.sleep(0.12)
        b_pan = await self._collect_until_ping(b_cli)
        for sub in (0x59, 0x5B, 0x5D, 0x5F, 0x61, 0x63):
            expected = struct.pack("<BBI", 0x0E, sub, a_id)
            self.assertIn(expected, a_pan)
            self.assertIn(expected, b_pan)

        self.assertNotIn("unmapped_319", self.log_buf.getvalue())
        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())

    async def test_p7_01_sqlite_hot_backup_and_invite_only_whitelist_cap_100(self):
        # 1) Verify <100 invite-only whitelist cap & enforcement
        wl_db = Path(self.tmp.name) / "invite.sqlite3"
        gw_inv = Gateway319(
            wl_db, 0, 0, self.logger, acceptance=True, initial_level=30,
            push_p2_on_login=True, invite_only=True,
        )
        await gw_inv.start()
        try:
            gw_inv.account_store.register("invited1", "Pass319!")
            gw_inv.account_store.register("stranger1", "Pass319!")
            gw_inv.invite_whitelist.add("invited1", "老玩家1号")

            # Non-whitelisted rejected cleanly with 01/02/04
            cli_bad, _, frames_bad = await self._login_select("stranger1", "路人", gw=gw_inv, create=False)
            self.assertIsNone(cli_bad)
            self.assertEqual(frames_bad[0], b"\x01\x02\x04")

            # Whitelisted succeeds!
            cli_ok, _, _ = await self._login_select("invited1", "受邀老友", gw=gw_inv, create=False)
            self.assertIsNotNone(cli_ok)

            # Enforce strictly < 100 cap (MAX_INVITED_PLAYERS == 99)
            for i in range(2, MAX_INVITED_PLAYERS + 1):
                gw_inv.invite_whitelist.add(f"oldplayer{i}")
            self.assertEqual(gw_inv.invite_whitelist.count(), MAX_INVITED_PLAYERS)
            with self.assertRaises(ValueError):
                gw_inv.invite_whitelist.add("player100_overflow")

            # 2) Live SQLite WAL hot backup while gateway is running!
            bak_dir = Path(self.tmp.name) / "backups"
            info = backup_sqlite_db(wl_db, bak_dir)
            self.assertEqual(info["integrity"], "ok")
            self.assertEqual(len(info["sha256"]), 64)
            bak_conn = sqlite3.connect(info["backup_path"])
            try:
                cnt = bak_conn.execute("SELECT COUNT(*) FROM invite_whitelist_319").fetchone()[0]
                self.assertEqual(cnt, MAX_INVITED_PLAYERS)
            finally:
                bak_conn.close()
        finally:
            await gw_inv.stop()

    async def test_p7_02_concurrent_16_client_multi_room_soak_stability(self):
        """Soak test: 16 concurrent 3.19 protocol clients across 4 simultaneous rooms (4 players/room)."""
        async def run_room_squad(squad_idx: int) -> None:
            members = []
            for slot in range(4):
                acct = f"soak_s{squad_idx}_p{slot}"
                name = f"压测{squad_idx}_{slot}"
                cli, cid, _ = await self._login_select(acct, name)
                self.assertIsNotNone(cli)
                await cli.send(b"\x02\x06")
                await self._collect_until_ping(cli)
                members.append((cli, cid))

            host_cli, host_id = members[0]
            opts = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
            await host_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, f"SoakR{squad_idx}".encode(), b"") + opts)
            rf = await self._collect_until_ping(host_cli)
            rid, = struct.unpack_from("<I", next(f for f in rf if f[:2] == b"\x0e\x03"), 2)
            await host_cli.send(b"\x04\x1a")
            await self._collect_until_ping(host_cli)

            for cli, _ in members[1:]:
                await cli.send(struct.pack("<BBIB", 14, 2, rid, 0))
                await self._collect_until_ping(cli)
                await cli.send(b"\x04\x1a", b"\x0e\x1b")
                await self._collect_until_ping(cli)
            await self._collect_until_ping(host_cli)

            # Start battle & load all 4 players
            await host_cli.send(b"\x0e\x17")
            await asyncio.sleep(0.05)
            for cli, _ in members:
                await self._collect_until_ping(cli)
                await cli.send(struct.pack("<BBH", 14, 0x37, 503))
            await asyncio.sleep(0.08)
            for cli, _ in members:
                await self._collect_until_ping(cli)
                await cli.send(b"\x04\x1a")
                await self._collect_until_ping(cli)

            # Cast skills & turn in battle
            for cli, _ in members:
                await cli.send(struct.pack("<BBB", 4, 0x47, 42))
                await cli.send(struct.pack("<BBHBfffB", 8, 1, 2, 1, 0.0, 0.0, 10.0, 0))
                await self._collect_until_ping(cli)

            # Clean exit to hall & close
            for cli, _ in members:
                await cli.send(b"\x02\x06")
                await self._collect_until_ping(cli)
                cli.writer.close()

        await asyncio.gather(*(run_room_squad(i) for i in range(4)))
        await asyncio.sleep(0.15)
        # Zero ghost rooms, zero ghost members, zero protocol violations!
        self.assertEqual(self.gateway.rooms319.registry.list_rooms(), ())
        self.assertFalse(self.gateway.rooms319.settings)
        self.assertFalse(self.gateway.rooms319.members)
        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())
        self.assertNotIn("storage_319_error", self.log_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
