"""P3 Social, Chat, Friends/Blacklist + Presence Push, Clubs, Room Aux & Quick Match tests for 3.19.

Strictly 3.19 wire formats (`05/*`, `0d/*`, `0a/*`, `0e/64-65`, `0e/0e`, `02/15`, `17/*`) and `Club.proto`.
Automated self-written client verification (real MyHeroes.exe verification tracked separately).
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
from server.myhero_319_gateway import GATEWAY_VERSION, PLATFORM_VERSION, ZONE_ID, Gateway319
from server.myhero_319_protocol import default_proto_registry319
from tests.test_myhero_319_gateway import Wire as _Client


class P3SocialClubMatch319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p3.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p3_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger,
            acceptance=True, initial_level=30, initial_unbind=5000, push_p2_on_login=False,
        )
        await self.gateway.start()
        self.protos = default_proto_registry319()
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

    async def _login_square(self, account: str, char_name: str, *, create_if_missing: bool = True):
        if create_if_missing:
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
        if clist == b"\x03\x01\x00" and create_if_missing:
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid_bytes = clist[3:7]
        cid, = struct.unpack("<I", cid_bytes)
        await c2.send(b"\x03\x06" + cid_bytes)
        while (await c2.receive()) != b"\x02\x0d\x01":
            pass
        await c2.send(b"\x04\x1a")
        return c2, cid

    async def _collect_until_ping(self, cli: _Client) -> list[bytes]:
        await cli.send(b"\x00\x01")
        out = []
        while True:
            f = await cli.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    def _assert_no_protocol_violations(self):
        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())

    async def test_p3_01_chat_whisper_blacklist_and_friend_online_presence(self):
        a_cli, a_id = await self._login_square("p3_fr_a", "好友甲")
        b_cli, b_id = await self._login_square("p3_fr_b", "好友乙")
        c_cli, _ = await self._login_square("p3_fr_c", "旁观丙")

        # A adds B as friend (0d/02 -> 0d/03) -> B gets 0d/26 follower badge
        await a_cli.send(struct.pack("<BBI32s", 0x0D, 2, b_id, b""))
        a_add = await self._collect_until_ping(a_cli)
        self.assertEqual((a_add[0][:2], len(a_add[0])), (b"\x0d\x03", 117))
        self.assertEqual(await b_cli.receive(), struct.pack("<BBH", 0x0D, 0x26, 1))

        # B logs out -> A receives passive 0d/25 (b_id, isOnline=False)
        await b_cli.send(b"\x02\x08")
        b_cli.writer.close()
        self.assertEqual(await a_cli.receive(), struct.pack("<BBI?", 0x0D, 0x25, b_id, False))

        # B relogs -> A receives passive 0d/25 (b_id, isOnline=True)
        b_cli2, _ = await self._login_square("p3_fr_b", "好友乙", create_if_missing=False)
        self.assertEqual(await a_cli.receive(), struct.pack("<BBI?", 0x0D, 0x25, b_id, True))

        # Whisper A -> B (05/04 -> B gets 05/06, A gets 05/0b)
        msg = "你好朋友".encode("utf-8")
        await a_cli.send(struct.pack("<BB32sH", 5, 4, post.encode_fixed_cstring("好友乙", 32, encoding="utf-8"), len(msg)) + msg)
        a_echo = await self._collect_until_ping(a_cli)
        self.assertEqual(a_echo[0][:2], b"\x05\x0b")
        b_recv = await b_cli2.receive()
        self.assertEqual(b_recv[:2], b"\x05\x06")
        self.assertIn(msg, b_recv)

        # B blacklists A (0d/0b -> 0d/0c), then A's whisper is blocked
        await b_cli2.send(struct.pack("<BBI32s", 0x0D, 0x0B, a_id, b""))
        b_blk = await self._collect_until_ping(b_cli2)
        self.assertEqual((b_blk[0][:2], len(b_blk[0])), (b"\x0d\x0c", 116))

        await a_cli.send(struct.pack("<BB32sH", 5, 4, post.encode_fixed_cstring("好友乙", 32, encoding="utf-8"), len(msg)) + msg)
        a_blocked = await self._collect_until_ping(a_cli)
        self.assertEqual(a_blocked[0][:2], b"\x05\x09")
        self.assertEqual(await b_cli2.ask(b"\x00\x01"), b"\x00\x01")  # B received nothing

        # World chat (05/03 channel=1) reaches all 3 online players
        wmsg = "世界广播测试".encode("utf-8")
        await a_cli.send(struct.pack("<BBBH", 5, 3, 1, len(wmsg)) + wmsg)
        a_w = await self._collect_until_ping(a_cli)
        self.assertEqual(a_w[0][:2], b"\x05\x05")
        self.assertEqual((await b_cli2.receive())[:2], b"\x05\x05")
        self.assertEqual((await c_cli.receive())[:2], b"\x05\x05")
        self._assert_no_protocol_violations()

    async def test_p3_02_club_create_join_chat_notice_and_persistence(self):
        a_cli, a_id = await self._login_square("p3_cl_a", "会长甲")
        b_cli, b_id = await self._login_square("p3_cl_b", "成员乙")
        c_cli, _ = await self._login_square("p3_cl_c", "路人丙")

        # A creates club (0a/01 -> 0a/02(0) + 0a/0e SelfClubData)
        notice = "欢迎老玩家".encode("utf-8")
        create_club = (
            struct.pack("<BB32sH32sH", 0x0A, 1,
                        post.encode_fixed_cstring("疯狂老友会", 32, encoding="utf-8"), 3,
                        post.encode_fixed_cstring("QQ群12345", 32, encoding="utf-8"), len(notice))
            + notice
        )
        await a_cli.send(create_club)
        a_res = await self._collect_until_ping(a_cli)
        self.assertEqual([f[:2].hex() for f in a_res], ["0a02", "0a0e"])
        self.assertEqual(a_res[0][2], 0)

        # B lists clubs (0a/09 -> 0a/0a) and joins club 1 (0a/03 -> 0a/1f + 0a/0e)
        await b_cli.send(b"\x0a\x09")
        cl_list = await self._collect_until_ping(b_cli)
        self.assertEqual(cl_list[0][:2], b"\x0a\x0a")
        club_id, = struct.unpack_from("<I", cl_list[0], 6)
        self.assertGreater(club_id, 0)

        await b_cli.send(struct.pack("<BBI", 0x0A, 3, club_id))
        b_join = await self._collect_until_ping(b_cli)
        self.assertEqual([f[:2].hex() for f in b_join], ["0a1f", "0a0e"])
        self.assertEqual(b_join[0][2], 0)

        # Club chat (channel=2) reaches A & B, NOT C
        cmsg = "公会频道你好".encode("utf-8")
        await a_cli.send(struct.pack("<BBBH", 5, 3, 2, len(cmsg)) + cmsg)
        self.assertEqual((await self._collect_until_ping(a_cli))[0][:2], b"\x05\x05")
        self.assertEqual((await b_cli.receive())[:2], b"\x05\x05")
        self.assertEqual(await c_cli.ask(b"\x00\x01"), b"\x00\x01")

        # Promote B to vice (0a/08 -> 0a/13) and query member list (0a/0d -> 0a/0f)
        await a_cli.send(struct.pack("<BBIB", 0x0A, 8, b_id, 2))
        self.assertEqual((await self._collect_until_ping(a_cli))[0], struct.pack("<BBBI", 0x0A, 0x13, 2, b_id))
        self.assertEqual(await b_cli.receive(), struct.pack("<BBBI", 0x0A, 0x13, 2, b_id))

        await a_cli.send(b"\x0a\x0d")
        mlist = await self._collect_until_ping(a_cli)
        self.assertEqual(mlist[0][:2], b"\x0a\x0f")
        online_n, cur_n, max_n, cnt = struct.unpack_from("<IIII", mlist[0], 2)
        self.assertEqual((online_n, cur_n, cnt), (2, 2, 2))
        self._assert_no_protocol_violations()

    async def test_p3_03_room_owner_fast_select_and_quick_match_team(self):
        a_cli, a_id = await self._login_square("p3_mt_a", "匹配甲")
        b_cli, b_id = await self._login_square("p3_mt_b", "匹配乙")

        # Enter Hall & A creates room
        await a_cli.send(b"\x02\x06")
        await self._collect_until_ping(a_cli)
        await b_cli.send(b"\x02\x06")
        await self._collect_until_ping(b_cli)

        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "快选房".encode("utf-8"), b"") + opts_503)
        a_prep = await self._collect_until_ping(a_cli)
        rid, = struct.unpack_from("<I", a_prep[0], 2)
        await b_cli.receive()  # hall 0e/06 refresh

        # B queries room owner (0e/64 -> 0e/65, 120B), Hall user list (0d/23 -> 0d/1b), recommend (0d/27 -> 0d/28)
        await b_cli.send(struct.pack("<BBI", 0x0E, 0x64, rid))
        owner_res = await self._collect_until_ping(b_cli)
        self.assertEqual((owner_res[0][:2], len(owner_res[0])), (b"\x0e\x65", 120))
        self.assertEqual(struct.unpack_from("<I", owner_res[0], 6)[0], a_id)

        await b_cli.send(b"\x0d\x23")
        self.assertEqual((await self._collect_until_ping(b_cli))[0][:2], b"\x0d\x1b")
        await b_cli.send(b"\x0d\x27")
        self.assertEqual((await self._collect_until_ping(b_cli))[0][:2], b"\x0d\x28")

        # B fast-selects room (0e/0e) -> joins A's room automatically!
        await b_cli.send(b"\x0e\x0e")
        b_prep = await self._collect_until_ping(b_cli)
        self.assertEqual(b_prep[0][:2], b"\x0e\x03")
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")

        # Team quick-match flow: 02/15 -> 17/11, invite 17/10 -> 17/20, accept 17/12 -> 17/11 + 17/13, queue 17/0b -> auto room!
        await a_cli.send(b"\x02\x15")
        t_a = await self._collect_until_ping(a_cli)
        self.assertEqual(t_a[0][:2], b"\x17\x11")
        team_id, = struct.unpack_from("<I", t_a[0], 2)

        await a_cli.send(struct.pack("<BBHI", 0x17, 0x10, 1, b_id))
        inv = await b_cli.receive()
        self.assertEqual((inv[:2], len(inv)), (b"\x17\x20", 42))

        await b_cli.send(struct.pack("<BBII", 0x17, 0x12, team_id, a_id))
        b_team = await self._collect_until_ping(b_cli)
        self.assertEqual(b_team[0][:2], b"\x17\x11")
        a_team_add = await a_cli.receive()
        self.assertEqual((a_team_add[:2], len(a_team_add)), (b"\x17\x13", 123))

        await a_cli.send(b"\x17\x0b")
        a_q = await self._collect_until_ping(a_cli)
        self.assertIn("170d", [f[:2].hex() for f in a_q])
        self.assertIn("0e03", [f[:2].hex() for f in a_q])  # Auto-matched into a PrepareRoom!
        b_frames = []
        while True:
            f = await b_cli.receive()
            b_frames.append(f)
            if f == b"\x02\x0d\x01":
                break
        b_ops = [f[:2].hex() for f in b_frames]
        self.assertIn("170d", b_ops)
        self.assertIn("0e03", b_ops)
        self._assert_no_protocol_violations()


if __name__ == "__main__":
    unittest.main()
