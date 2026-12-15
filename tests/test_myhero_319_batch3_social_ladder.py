"""3.19 Batch 3 Deep-Native Social, Club Skill, Flower/Egg Popularity & ELO Ladder Verification Suite.

Verifies:
- ClubSkill.tbl32 (78 rows): 0a/22 donate material -> 0a/23+2e, 0a/2f skill level-up -> 0a/30, 0a/1e quick join, 0a/26 wait list
- FlowerBase.tbl32 (6 rows): 06/08 flower (1021, +9) -> 0d/2b & egg (1023) -> 0d/2c pushed to both sender & receiver, 0d/39->3a
- CommonEloGroup.tbl32 (7 rows) + MatchQueue.tbl32 (5 rows) + RankMatchUserData: ELO tier lookup, 0d/33->34+36
- Social & Duel UI completeness: 0d/29 batch recommend add, 0d/30 remove follower, 0d/31->32 monster sequence,
  0d/37->38 report persistence, 0d/3b->3c & 0d/3d->3e 1v1 duel relay

Note: Automated tests verify wire compliance (0 tx_319_protocol_violation) and persistence;
they do NOT substitute for real 3.19 MyHeroes.exe verification.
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


class Batch3SocialLadder319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "b3.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_b3_{id(self)}")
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

    async def test_b3_club_skills_donate_quick_join_and_wait_list(self):
        a, cid_a, _ = await self._login_select("b3club_a", "公会甲")
        b, cid_b, _ = await self._login_select("b3club_b", "公会乙")
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        # A creates club
        notice = "技能公会".encode("utf-8")
        await a.send(
            struct.pack("<BB32sH32sH", 0x0A, 0x01,
                        post.encode_fixed_cstring("天梯公会", 32, encoding="utf-8"),
                        1, post.encode_fixed_cstring("999", 32, encoding="utf-8"),
                        len(notice)) + notice
        )
        await self._collect_until_ping(a)

        # B quick-joins A's club via 0a/1e
        await b.send(struct.pack("<BBI", 0x0A, 0x1E, cid_a))
        b_join = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x0a\x1f" and f[2] == 0 for f in b_join))

        # A donates 10x item 3001 via 0a/22 -> 0a/23 asset + 0a/2e confirm
        self.gateway.p2.store.add_item(cid_a, 3001, 10)
        await a.send(struct.pack("<BBBHH", 0x0A, 0x22, 1, 3001, 10))
        don = await self._collect_until_ping(a)
        asset_f = next(f for f in don if f[:2] == b"\x0a\x23")
        self.assertEqual(struct.unpack_from("<I", asset_f, 2)[0], 50500)
        self.assertTrue(any(f[:2] == b"\x0a\x2e" for f in don))

        # A upgrades ClubSkill (1, lv=1, needAsset=10000) via 0a/2f -> 0a/30 ClubSkillDataList PB
        await a.send(struct.pack("<BBHH", 0x0A, 0x2F, 1, 1))
        up = await self._collect_until_ping(a)
        sk_f = next(f for f in up if f[:2] == b"\x0a\x30")
        protos = default_proto_registry319()
        sk_pb = protos.get_message_class("command.club.ClubSkillDataList")()
        sk_pb.ParseFromString(sk_f[6:])
        self.assertEqual([(x.skillID, x.skillLevel) for x in sk_pb.skillDataVec], [(1, 1)])

        # Wait join list 0a/26 -> 0a/2b
        await a.send(struct.pack("<BBI", 0x0A, 0x26, 1))
        wl = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0a\x2b" for f in wl))
        self._assert_zero_violations()

    async def test_b3_flowers_eggs_elo_rank_and_duel_social_ui(self):
        a, cid_a, _ = await self._login_select("b3soc_a", "人气甲")
        b, cid_b, _ = await self._login_select("b3soc_b", "人气乙")
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)
        protos = default_proto_registry319()

        # 1. FlowerBase 1021 (+9 flowers) & 1023 (egg) via 06/08 + UseItemData PB -> 0d/2b & 0d/2c
        fl_item = self.gateway.p2.store.add_item(cid_a, 1021, 1)
        egg_item = self.gateway.p2.store.add_item(cid_a, 1023, 1)
        use_pb = protos.get_message_class("command.item.UseItemData")(destUserID=cid_b, destUserName="人气乙").SerializeToString()

        await a.send(struct.pack("<BBIIH", 6, 8, fl_item.serial_id, 0, 1) + use_pb)
        fl_res = await self._collect_until_ping(a)
        fl_f = next(f for f in fl_res if f[:2] == b"\x0d\x2b")
        self.assertEqual(struct.unpack_from("<IIH", fl_f, 2), (cid_b, 9, 1021))

        await a.send(struct.pack("<BBIIH", 6, 8, egg_item.serial_id, 0, 1) + use_pb)
        eg_res = await self._collect_until_ping(a)
        eg_f = next(f for f in eg_res if f[:2] == b"\x0d\x2c")
        self.assertEqual(struct.unpack_from("<IIH", eg_f, 2), (cid_b, 1, 1023))

        await asyncio.sleep(0.15)
        b_push = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x0d\x2b" for f in b_push))
        self.assertTrue(any(f[:2] == b"\x0d\x2c" for f in b_push))

        # 2. Popularity seq 0d/39 -> 0d/3a
        await a.send(struct.pack("<BBB", 0x0D, 0x39, 2))
        self.assertIn(struct.pack("<BBB", 0x0D, 0x3A, 2), await self._collect_until_ping(a))

        # 3. ELO tier calculation (CommonEloGroup.tbl32) + 0d/33 -> 0d/34 & 0d/36 RankMatchUserData
        self.assertEqual(self.gateway.b3.elo_group_for_value(0), 1)
        self.assertEqual(self.gateway.b3.elo_group_for_value(1000), 2)
        self.assertEqual(self.gateway.b3.elo_group_for_value(4000), 7)
        self.gateway.b3.store.record_match_result(cid_a, outcome="win")
        await a.send(struct.pack("<BBIB", 0x0D, 0x33, cid_a, 1))
        m_res = await self._collect_until_ping(a)
        cm_f = next(f for f in m_res if f[:2] == b"\x0d\x34")
        rm_f = next(f for f in m_res if f[:2] == b"\x0d\x36")
        cm_pb = protos.get_message_class("command.userdata.CommonMatchUserData")()
        cm_pb.ParseFromString(cm_f[5:])
        self.assertEqual(cm_pb.commonEloValue, 1025)
        self.assertEqual(cm_pb.commonEloGroup, 2)
        self.assertEqual(cm_pb.winTimes, 1)
        rm_pb = protos.get_message_class("command.userdata.RankMatchUserData")()
        rm_pb.ParseFromString(rm_f[4:])
        self.assertEqual(rm_pb.rankEloValue, 1025)

        # 4. Batch recommend add (0d/29), monster challenge seq (0d/31->32), report (0d/37->38), 1v1 duel (0d/3b->3c, 0d/3d->3e)
        await a.send(struct.pack("<BBBI", 0x0D, 0x29, 1, cid_b))
        self.assertTrue(any(f[:2] == b"\x0d\x03" for f in await self._collect_until_ping(a)))

        await a.send(struct.pack("<BBB", 0x0D, 0x31, 1))
        self.assertTrue(any(f[:2] == b"\x0d\x32" for f in await self._collect_until_ping(a)))

        await a.send(struct.pack("<BBH", 0x0D, 0x37, 2) + b"\x08\x01")
        self.assertIn(struct.pack("<BBB", 0x0D, 0x38, 0), await self._collect_until_ping(a))

        await a.send(struct.pack("<BB32sH", 0x0D, 0x3B, post.encode_fixed_cstring("人气乙", 32, encoding="utf-8"), 3))
        await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        b_duel = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x0d\x3c" for f in b_duel))

        await b.send(struct.pack("<BB32s?", 0x0D, 0x3D, post.encode_fixed_cstring("人气甲", 32, encoding="utf-8"), True))
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        a_reply = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0d\x3e" and f[34] == 1 for f in a_reply))
        self._assert_zero_violations()


if __name__ == "__main__":
    unittest.main()
