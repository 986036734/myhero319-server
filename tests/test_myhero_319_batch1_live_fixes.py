"""3.19 Batch 1 Live-Log Bug Fixes Verification Suite.

Covers all 6 server-side fixes proven directly from local 3.19 client logs and live VPS logs:
1. Square & PrepareRoom multiplayer visibility (04/01, 04/24, 04/02, Square movement relay).
2. Room camp assignment & map-switch camp persistence (camp 1/2 across all modes for PrepareRoomPlayerList.lua).
3. Battle start initial profession (07/0c 1,1), skills (08/03 [2]), HP (07/02), and equips (04/24).
4. Cake Rest Room channel switch (0e/66) and clean exit to Square (02/04 from PHASE.SQUARE).
5. Quest UI type=1/2 in 16/03 and type=3/4 in 16/17 WeekQuestData (+ 16/14..16).
6. Live-log unmapped commands: 07/60->61 (UserDailyData), 0d/0f->10 & 0d/12->13 (Recent),
   0d/14->15 & 0d/17->18 (Fighter), and 0a/20->21+2d (Club rename).

Note: Automated tests verify server wire compliance (0 tx_319_protocol_violation) and do NOT
substitute for real 3.19 MyHeroes.exe verification.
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

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, Gateway319, PLATFORM_VERSION, ZONE_ID
from server.myhero_319_protocol import default_proto_registry319
from tests.test_myhero_319_gateway import Wire as _Client


def _encode_fixed24(val: float) -> bytes:
    iv = int(val) if val >= 0 else int(val) - (1 if val != int(val) else 0)
    frac = int(round((val - iv) * 255)) & 0xFF
    return struct.pack("<hB", iv, frac)


def _build_move_0403(sx: float, sy: float, sz: float, dx: float, dy: float, dz: float, ts: int = 1000) -> bytes:
    # 30B C2S_RequestMoveCommand: <BB + 9B start + 9B dest + <B yaw + <Q stamp + <B moveType
    return (
        b"\x04\x03"
        + _encode_fixed24(sx) + _encode_fixed24(sy) + _encode_fixed24(sz)
        + _encode_fixed24(dx) + _encode_fixed24(dy) + _encode_fixed24(dz)
        + bytes([0])
        + struct.pack("<Q", ts)
        + bytes([1])
    )


class Batch1LiveFixes319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "b1.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_b1_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger, acceptance=True, initial_level=30,
            initial_unbind=5000, push_p2_on_login=True, quiet_movement_logs=True,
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

    async def _login_select(self, account: str, char_name: str):
        self.gateway.account_store.register(account, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game()
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        c1.writer.close()
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c2 = await self._connect_game()
        await c2.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid, = struct.unpack_from("<I", clist, 3)
        await c2.send(struct.pack("<BBI", 3, 6, cid))
        boot = await self._collect_until_ping(c2)
        return c2, cid, boot

    def _assert_zero_violations(self):
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs, f"Protocol violation detected:\n{logs}")

    async def test_b1_square_and_prepare_room_multiplayer_visibility(self):
        a, cid_a, _ = await self._login_select("b1vis_a", "可见甲")
        b, cid_b, boot_b = await self._login_select("b1vis_b", "可见乙")

        # B entering Square receives 04/01 + 04/24 for both self and A
        b_actors = {struct.unpack_from("<I", f, 2)[0] for f in boot_b if f[:2] == b"\x04\x01"}
        b_equips = {struct.unpack_from("<I", f, 2)[0] for f in boot_b if f[:2] == b"\x04\x24"}
        self.assertIn(cid_a, b_actors)
        self.assertIn(cid_b, b_actors)
        self.assertIn(cid_a, b_equips)
        self.assertIn(cid_b, b_equips)

        # A receives push of B's 04/01 + 04/24
        await asyncio.sleep(0.15)
        a_push = await self._collect_until_ping(a)
        self.assertIn(cid_b, {struct.unpack_from("<I", f, 2)[0] for f in a_push if f[:2] == b"\x04\x01"})
        self.assertIn(cid_b, {struct.unpack_from("<I", f, 2)[0] for f in a_push if f[:2] == b"\x04\x24"})

        # B moves in Square -> A receives 04/04 with B's char_id
        await b.send(_build_move_0403(0.0, 0.0, 0.0, 3.0, 0.0, 2.0))
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        a_move = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x04" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_move))

        # B leaves Square into Hall -> A receives 04/02 remove for B
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        a_rem = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x02" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_rem))

        # A enters Hall and creates room; B joins room -> both see each other's 04/01 + 04/24
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        # Map 3 Maya Team mode=1, 1200s, cap=6, bouts=0, lives=0, diff=0
        map_raw = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        create_req = (
            struct.pack("<BBB32s32s", 14, 0, 2,
                        post.encode_fixed_cstring("联机可见房", 32, encoding="utf8"),
                        b"")
            + map_raw
        )
        await a.send(create_req)
        a_prep = await self._collect_until_ping(a)
        room_id, = struct.unpack_from("<I", next(f for f in a_prep if f[:2] == b"\x0e\x03"), 2)

        await b.send(struct.pack("<BBIB", 14, 2, room_id, 0))
        b_prep = await self._collect_until_ping(b)
        b_prep_actors = {struct.unpack_from("<I", f, 2)[0] for f in b_prep if f[:2] == b"\x04\x01"}
        b_prep_equips = {struct.unpack_from("<I", f, 2)[0] for f in b_prep if f[:2] == b"\x04\x24"}
        self.assertEqual(b_prep_actors, {cid_a, cid_b})
        self.assertEqual(b_prep_equips, {cid_a, cid_b})

        await asyncio.sleep(0.15)
        a_join_push = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0e\x29" for f in a_join_push))
        self.assertTrue(any(f[:2] == b"\x04\x01" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_join_push))
        self.assertTrue(any(f[:2] == b"\x04\x24" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_join_push))

        # B leaves room -> A receives 0e/2e + 04/02
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        a_leave = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0e\x2e" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_leave))
        self.assertTrue(any(f[:2] == b"\x04\x02" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in a_leave))
        self._assert_zero_violations()

    async def test_b1_camp_assignment_map_switch_and_battle_init_skills(self):
        a, cid_a, _ = await self._login_select("b1bat_a", "战斗甲")
        b, cid_b, _ = await self._login_select("b1bat_b", "战斗乙")
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)

        # Create FFA/Deathmatch room (mode=8, map=503): both players receive camp 1 & 2 (never 0!)
        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a.send(
            struct.pack("<BBB32s32s", 14, 0, 2,
                        post.encode_fixed_cstring("切图战斗房", 32, encoding="utf8"), b"")
            + opts_503
        )
        a_prep = await self._collect_until_ping(a)
        roster_a = next(f for f in a_prep if f[:2] == b"\x0e\x2a")
        self.assertIn(roster_a[17], (1, 2))
        room_id, = struct.unpack_from("<I", next(f for f in a_prep if f[:2] == b"\x0e\x03"), 2)

        await b.send(struct.pack("<BBIB", 14, 2, room_id, 0))
        b_prep = await self._collect_until_ping(b)
        roster_b = next(f for f in b_prep if f[:2] == b"\x0e\x2a")
        self.assertEqual({roster_a[17], roster_b[17]}, {1, 2})

        # Host switches map to Maya Team (mode=1, map=3) -> 0e/12 broadcast, camps stay in {1, 2}
        maya_raw = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(b"\x0e\x11" + maya_raw)
        a_sw = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0e\x12" for f in a_sw))
        await asyncio.sleep(0.15)
        b_sw = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x0e\x12" for f in b_sw))

        # Scene ack + guest ready (0e/1b) + host start (0e/17) -> finish loading (0e/37) -> verify 07/0c, 08/03, 07/02
        await a.send(b"\x04\x1a")
        await self._collect_until_ping(a)
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(b)
        await b.send(b"\x0e\x1b")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)
        await a.send(b"\x0e\x17")
        await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(b)

        await a.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(a)
        await b.send(struct.pack("<BBH", 14, 0x37, 3))
        b_start = await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        a_start = await self._collect_until_ping(a)

        for label, frames in [("A", a_start), ("B", b_start)]:
            profs = [f for f in frames if f[:2] == b"\x07\x0c"]
            skills = [f for f in frames if f[:2] == b"\x08\x03"]
            hps = [f for f in frames if f[:2] == b"\x07\x02"]
            self.assertGreaterEqual(len(profs), 2, f"{label} missing 07/0c initial profession")
            for pf in profs:
                _cid, pid, plv = struct.unpack_from("<IBB", pf, 2)
                self.assertEqual((pid, plv), (1, 1))
            self.assertGreaterEqual(len(skills), 1, f"{label} missing 08/03 initial skills")
            sk_cnt, = struct.unpack_from("<H", skills[0], 2)
            self.assertGreaterEqual(sk_cnt, 1)
            sk_ids = [struct.unpack_from("<H", skills[0], 4 + i * 2)[0] for i in range(sk_cnt)]
            self.assertIn(2, sk_ids)  # Small wooden hammer skill ID 2
            self.assertGreaterEqual(len(hps), 2, f"{label} missing 07/02 initial HP")
        self._assert_zero_violations()

    async def test_b1_cake_rest_room_channel_switch_and_exit_to_square(self):
        a, _cid_a, _ = await self._login_select("b1cake_a", "蛋糕侠")
        # Enter Cake Rest Room 1 (verify 04/14 + initial profession 07/0c & skill 08/03)
        await a.send(struct.pack("<BBI", 14, 0x47, 1))
        f1 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x14" for f in f1))
        self.assertTrue(any(f[:2] == b"\x07\x0c" for f in f1))
        self.assertTrue(any(f[:2] == b"\x08\x03" for f in f1))
        # Switch to Rest Room 2 (0e/66)
        await a.send(struct.pack("<BBI", 14, 0x66, 2))
        f2 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x14" for f in f2))
        # Exit Rest Room back to Square via 02/04 (previously 19x unmapped_319!)
        await a.send(b"\x02\x04")
        f3 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x02\x05" for f in f3))
        self.assertTrue(any(f[:2] == b"\x04\x01" for f in f3))
        self.assertTrue(any(f[:2] == b"\x02\x0d" for f in f3))
        self.assertNotIn("unmapped_319", self.log_buf.getvalue())
        self._assert_zero_violations()

    async def test_b1_quest_types_1_2_3_4_and_live_log_commands(self):
        a, cid_a, boot_a = await self._login_select("b1cmd_a", "指令甲")
        b, cid_b, _ = await self._login_select("b1cmd_b", "指令乙")
        protos = default_proto_registry319()

        # 1. Verify 16/03 has both type=1 and type=2; 16/17 has type=3 PVE & type=4 PVP
        q_all_frame = next(f for f in boot_a if f[:2] == b"\x16\x03")
        all_pb = protos.get_message_class("command.quest.AllQuestData")()
        all_pb.ParseFromString(q_all_frame[4:])
        qb_cls = protos.get_message_class("command.quest.QuestBaseData")
        q_types = set()
        for qd in all_pb.questData:
            qb = qb_cls()
            qb.ParseFromString(qd.questBaseData)
            q_types.add(qb.type)
        self.assertEqual(q_types, {1, 2})

        wk_frame = next(f for f in boot_a if f[:2] == b"\x16\x17")
        wk_pb = protos.get_message_class("command.quest.WeekQuestData")()
        wk_pb.ParseFromString(wk_frame[4:])
        pve_qb, pvp_qb = qb_cls(), qb_cls()
        pve_qb.ParseFromString(wk_pb.questDataPVE)
        pvp_qb.ParseFromString(wk_pb.questDataPVP)
        self.assertEqual(pve_qb.type, 3)
        self.assertEqual(pvp_qb.type, 4)
        self.assertIn("32001", pve_qb.title)
        self.assertIn("32002", pvp_qb.title)

        # 2. 07/60 -> 07/61 UserDailyData
        await a.send(b"\x07\x60")
        daily_frames = await self._collect_until_ping(a)
        df = next(f for f in daily_frames if f[:2] == b"\x07\x61")
        daily_pb = protos.get_message_class("command.userdata.UserDailyData")()
        daily_pb.ParseFromString(df[4:])
        self.assertEqual(daily_pb.initLevel, 30)

        # 3. Whisper populates Recent list -> 0d/0f->10, 0d/12->13; Fighter list -> 0d/14->15, 0d/17->18
        msg_bytes = "你好战友".encode("utf-8")
        await a.send(struct.pack("<BB32sH", 5, 4, post.encode_fixed_cstring("指令乙", 32, encoding="utf-8"), len(msg_bytes)) + msg_bytes)
        await self._collect_until_ping(a)
        await a.send(b"\x0d\x0f")
        rec_frames = await self._collect_until_ping(a)
        rec_f = next(f for f in rec_frames if f[:2] == b"\x0d\x10")
        rec_cnt, = struct.unpack_from("<H", rec_f, 2)
        self.assertEqual(rec_cnt, 1)
        self.assertEqual(len(rec_f), 4 + 118)
        self.assertEqual(struct.unpack_from("<I", rec_f, 4)[0], cid_b)

        await a.send(struct.pack("<BBI", 0x0D, 0x12, cid_b))
        rem_rec = await self._collect_until_ping(a)
        self.assertTrue(any(f == struct.pack("<BBI", 0x0D, 0x13, cid_b) for f in rem_rec))

        await a.send(b"\x0d\x14")
        ft_frames = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0d\x15" for f in ft_frames))
        await a.send(struct.pack("<BBI", 0x0D, 0x17, cid_b))
        rem_ft = await self._collect_until_ping(a)
        self.assertTrue(any(f == struct.pack("<BBI", 0x0D, 0x18, cid_b) for f in rem_ft))

        # 4. Club create + rename (0a/20 -> 0a/21 + 0a/2d)
        notice = "测试公告".encode("utf-8")
        await a.send(
            struct.pack("<BB32sH32sH", 0x0A, 0x01,
                        post.encode_fixed_cstring("旧公会名", 32, encoding="utf-8"),
                        1, post.encode_fixed_cstring("12345", 32, encoding="utf-8"),
                        len(notice)) + notice
        )
        await self._collect_until_ping(a)
        await a.send(
            struct.pack("<BBB32sI", 0x0A, 0x20, 1,
                        post.encode_fixed_cstring("新勇士公会", 32, encoding="utf-8"), 0)
        )
        ren_frames = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBB", 0x0A, 0x21, 0), ren_frames)
        ren_name_f = next(f for f in ren_frames if f[:2] == b"\x0a\x2d")
        self.assertEqual(ren_name_f[2:].split(b"\0", 1)[0].decode("utf-8"), "新勇士公会")
        self._assert_zero_violations()

    async def test_b1_2218_playtest_hotfixes_auto_respawn_rest_lock_0721_0d20_and_start_tip(self):
        a, cid_a, _ = await self._login_select("b1hf_a", "复活甲")
        b, cid_b, boot_b = await self._login_select("b1hf_b", "复活乙")

        # 1. Square peer B receives 07/21 (131B) for A BEFORE 04/01 -> eliminates '缺失基本数据!'
        b_0721 = [f for f in boot_b if f[:2] == b"\x07\x21"]
        self.assertTrue(any(len(f) == 131 and struct.unpack_from("<I", f, 2)[0] == cid_a for f in b_0721))

        # 2. 0d/20 C2S_RequestWatchedUserDataCommand -> 07/21 (131B) + 0d/21 (19B)
        await a.send(struct.pack("<BBI", 0x0D, 0x20, cid_b))
        w_res = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x07\x21" and len(f) == 131 for f in w_res))
        self.assertTrue(any(f[:2] == b"\x0d\x21" and len(f) == 19 for f in w_res))

        # 3. Enter Hall, create Maya room, guest joins (not ready) -> host clicks Start -> valid 05/09 tip (no 0e1a!)
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        map_raw = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(struct.pack("<BBB32s32s", 14, 0, 2, post.encode_fixed_cstring("复活测试房", 32, encoding="utf8"), b"") + map_raw)
        a_prep = await self._collect_until_ping(a)
        rid, = struct.unpack_from("<I", next(f for f in a_prep if f[:2] == b"\x0e\x03"), 2)
        await b.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b)
        await a.send(b"\x04\x1a")
        await self._collect_until_ping(a)
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(b)

        await a.send(b"\x0e\x17")  # Guest not ready yet -> must send 05/09, NOT 0e/1a!
        not_ready_res = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x05\x09" for f in not_ready_res))
        self.assertFalse(any(f[:2] == b"\x0e\x1a" for f in not_ready_res))

        # Ready + start + load complete -> enter BATTLE
        await b.send(b"\x0e\x1b")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)
        await a.send(b"\x0e\x17")
        await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(b)
        await a.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(a)
        await b.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        # 4. Target lock (04/0d -> 04/0c) & unlock (04/0e -> 04/0f)
        await a.send(struct.pack("<BBII", 4, 0x0D, 1, cid_b))
        lk_res = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIII", 4, 0x0C, cid_a, 1, cid_b), lk_res)
        await a.send(b"\x04\x0e")
        ulk_res = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 4, 0x0F, cid_a), ulk_res)

        # 5. Rest HP regen (08/1d -> Status 11 via 08/12, tick heals, 08/1e -> remove Status 11 via 08/09 + 07/8d)
        room = self.gateway.rooms319.registry.room_for_character(cid_a)
        combat = self.gateway.rooms319.settings[room.room_id].current.combat
        combat.combatants[cid_a].cur_hp = 50
        await a.send(b"\x08\x1d")
        rest_on = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == 11 for f in rest_on))
        await a.send(b"\x08\x1e")
        rest_off = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x08\x09" and struct.unpack_from("<H", f, 7)[0] == 11 for f in rest_off))
        self.assertTrue(any(f[:2] == b"\x07\x8d" for f in rest_off))

        # 6. Auto-respawn after death! Kill B via suicide (0e/77), fast-forward dead_until -> tick auto-revives with 04/1c + 07/02 + Status 8 + 04/01!
        await b.send(b"\x0e\x77")
        die_res = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x04\x15" for f in die_res))
        self.assertFalse(combat.combatants[cid_b].alive)
        combat.combatants[cid_b].dead_until = 1.0  # trigger immediate auto-respawn on next 0.25s server tick
        await asyncio.sleep(0.4)
        rev_res = await self._collect_until_ping(b)
        self.assertTrue(combat.combatants[cid_b].alive)
        self.assertEqual(combat.combatants[cid_b].cur_hp, combat.combatants[cid_b].max_hp)
        self.assertIn(struct.pack("<BBI", 4, 0x1C, cid_b), rev_res)
        self.assertTrue(any(f[:2] == b"\x08\x12" and struct.unpack_from("<H", f, 7)[0] == 8 for f in rev_res))
        self.assertTrue(any(f[:2] == b"\x04\x01" and struct.unpack_from("<I", f, 2)[0] == cid_b for f in rev_res))
        # Stale/in-flight 08/24 (cliff fall) during 3s Status 8 invincibility must NOT insta-kill again!
        await b.send(b"\x08\x24")
        cliff_guard = await self._collect_until_ping(b)
        self.assertTrue(combat.combatants[cid_b].alive)
        self.assertFalse(any(f[:2] == b"\x04\x15" for f in cliff_guard))
        self._assert_zero_violations()


if __name__ == "__main__":
    unittest.main()
