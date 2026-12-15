"""3.19 Batch 2 Deep-Native Progression & Hall Subsystems Verification Suite.

Verifies all 10 newly wired 3.19 native .tbl32 tables and opcodes:
- GiftBag (102) + FuDai (48) real loot opening via 06/08 -> 07/1e BoxData
- PackageOpen (35) bag expansion via 06/22 -> 06/1f dynamic capacities
- ExchangeEquip (72) material crafting via 06/34
- Label (22) buy/select/sync via 07/10..14
- UserReward (30) milestone rewards via 07/51..52
- SignDayReward (4) cumulative 7/14/21/28d sign-in rewards via 07/9c
- BlueVipReward (14) free nostalgia daily/high/level gifts via 07/75..7c, 07/8b..8c
- PassiveSkillBinary talent plan persistence via 07/35, 07/37
- LotteryAllGridData 9-grid virtual-currency draw via 07/24..28 & HeroGiftBox 07/56, 07/58
- WarriorTarget (75) 07/7d evaluator & SquareNpcInfo (9) catalog metadata

Note: Automated tests verify wire compliance (0 tx_319_protocol_violation) and persistence;
they do NOT substitute for real 3.19 MyHeroes.exe verification.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, Gateway319, PLATFORM_VERSION, ZONE_ID
from server.myhero_319_protocol import default_proto_registry319
from tests.test_myhero_319_gateway import Wire as _Client


class Batch2Progression319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "b2.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_b2_{id(self)}")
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

    async def _login_select(self, account: str, char_name: str, *, create: bool = True):
        if create:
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

    async def test_b2_giftbag_fudai_package_open_and_exchange_equip(self):
        cli, cid, _ = await self._login_select("b2bag_a", "开箱侠")
        self.gateway.wallet319.apply_for_account("b2bag_a", {"cash": 5000}, operation_id="seed_b2_1", reason="seed stars")

        # 1. GiftBag 9401 ('2073-1-1-0;9611-1-1-0;') -> open via 06/08
        gb = self.gateway.p2.store.add_item(cid, 9401, 1)
        await cli.send(struct.pack("<BBIIH", 6, 8, gb.serial_id, 0, 1))
        res = await self._collect_until_ping(cli)
        added_ids = {struct.unpack_from("<H", f, 6)[0] for f in res if f[:2] == b"\x06\x01"}
        self.assertEqual(added_ids, {2073, 9611})
        self.assertTrue(any(f[:2] == b"\x07\x1e" for f in res))

        # 2. FuDai 9611 -> open via 06/08 -> drops loot + 07/1e
        fudai_item = next(it for it in self.gateway.p2.store.list_items(cid) if it.base_id == 9611)
        await cli.send(struct.pack("<BBIIH", 6, 8, fudai_item.serial_id, 0, 1))
        fd_res = await self._collect_until_ping(cli)
        self.assertTrue(any(f[:2] == b"\x06\x01" for f in fd_res))
        self.assertTrue(any(f[:2] == b"\x07\x1e" for f in fd_res))

        # 3. PackageOpen 06/22 stage 1 on main bag (pkg=1, cost 500 stars)
        await cli.send(struct.pack("<BBBB", 6, 0x22, 1, 1))
        po_res = await self._collect_until_ping(cli)
        cap_f = next(f for f in po_res if f[:2] == b"\x06\x1f")
        self.assertEqual(cap_f[2], 31)  # 25 base + 6 expanded

        # 4. ExchangeEquip 06/34: equip 10097 (1 day) needs 3001x60, 3051x6, 3101x2
        self.gateway.p2.store.add_item(cid, 3001, 60)
        self.gateway.p2.store.add_item(cid, 3051, 6)
        self.gateway.p2.store.add_item(cid, 3101, 2)
        await cli.send(struct.pack("<BBII", 6, 0x34, 10097, 1))
        ex_res = await self._collect_until_ping(cli)
        ex_added = {struct.unpack_from("<H", f, 6)[0] for f in ex_res if f[:2] == b"\x06\x01"}
        self.assertIn(10097, ex_added)
        self.assertFalse(any(it.base_id == 3001 for it in self.gateway.p2.store.list_items(cid)))
        self._assert_zero_violations()

    async def test_b2_labels_user_rewards_sign_day_and_blue_vip(self):
        cli, cid, boot = await self._login_select("b2rew_a", "称号侠")
        self.assertTrue(any(f[:2] == b"\x07\x13" for f in boot))
        self.assertTrue(any(f[:2] == b"\x07\x7c" for f in boot))
        self.gateway.wallet319.apply_for_account("b2rew_a", {"cash": 5000}, operation_id="seed_b2_2", reason="seed stars")

        # 1. Buy Label 1 (cost 1000 stars, needLevel 7) & switch back to 0 then 1
        await cli.send(struct.pack("<BBH", 7, 0x10, 1))
        lb_res = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBH", 7, 0x14, 1), lb_res)
        self.assertIn(struct.pack("<BBH", 7, 0x12, 1), lb_res)

        await cli.send(struct.pack("<BBH", 7, 0x11, 0))
        sel_res = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBH", 7, 0x12, 0), sel_res)

        # 2. UserReward type 1 (lv 1 -> 800 stars + item 2016)
        await cli.send(struct.pack("<BBB", 7, 0x51, 1))
        ur_res = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBB", 7, 0x52, 1), ur_res)
        self.assertTrue(any(f[:2] == b"\x06\x01" and struct.unpack_from("<H", f, 6)[0] == 2016 for f in ur_res))

        # 3. SignDayReward 7d -> seed 7 signed days in DB, then claim via 07/9c
        with self.gateway.p2.store._connect() as db, db:
            db.execute("UPDATE signin_state_319 SET signed_days_json=? WHERE char_id=?", (json.dumps([1, 2, 3, 4, 5, 6, 7]), cid))
        await cli.send(struct.pack("<BBI?", 7, 0x9C, 7, False))
        sd_res = await self._collect_until_ping(cli)
        self.assertTrue(any(f[:2] == b"\x06\x01" and struct.unpack_from("<H", f, 6)[0] == 9401 for f in sd_res))
        self.assertTrue(any(f[:2] == b"\x07\x62" for f in sd_res))

        # 4. BlueVipReward free nostalgia daily, high daily, level + idempotency
        await cli.send(b"\x07\x75")
        b_day1 = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBB", 7, 0x76, 0), b_day1)
        await cli.send(b"\x07\x75")
        b_day2 = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBB", 7, 0x76, 1), b_day2)

        await cli.send(b"\x07\x8c")
        b_hi = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBB", 7, 0x8B, 0), b_hi)

        await cli.send(b"\x07\x77")
        b_lv = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBBB", 7, 0x78, 0, 2), b_lv)
        self._assert_zero_violations()

    async def test_b2_passive_skills_lottery_hero_box_and_warrior_target(self):
        cli, cid, boot = await self._login_select("b2tal_a", "天赋侠")
        protos = default_proto_registry319()
        self.gateway.wallet319.apply_for_account("b2tal_a", {"cash": 2000}, operation_id="seed_b2_3", reason="seed stars")

        # Boot includes 07/35 PassiveSkillBinary, 07/24 & 07/28 Lottery, 07/56 HeroGiftBox
        self.assertTrue(any(f[:2] == b"\x07\x35" for f in boot))
        self.assertTrue(any(f[:2] == b"\x07\x24" for f in boot))
        self.assertTrue(any(f[:2] == b"\x07\x28" for f in boot))
        self.assertTrue(any(f[:2] == b"\x07\x56" for f in boot))

        # 1. Save PassiveSkill plan 0: (101, 3), (102, 2)
        await cli.send(struct.pack("<BBHHHBHB", 7, 0x37, 0, 2, 101, 3, 102, 2))
        ps_res = await self._collect_until_ping(cli)
        ps_f = next(f for f in ps_res if f[:2] == b"\x07\x35")
        ps_pb = protos.get_message_class("command.userdata.PassiveSkillBinary")()
        ps_pb.ParseFromString(ps_f[4:])
        self.assertEqual(ps_pb.levelAddTalentPointNum, 30)
        saved_pairs = [(d.skillID, d.talentPoint) for d in ps_pb.passiveSkillPlan[0].passiveSkillData]
        self.assertEqual(saved_pairs, [(101, 3), (102, 2)])

        # 2. Refresh Lottery (07/25) & Open Grid 0 (07/26)
        await cli.send(struct.pack("<BBH", 7, 0x25, 0))
        fr_res = await self._collect_until_ping(cli)
        self.assertIn(struct.pack("<BBH", 7, 0x24, 2), fr_res)  # 3 -> 2 free refreshes left
        self.assertTrue(any(f[:2] == b"\x07\x28" for f in fr_res))

        await cli.send(struct.pack("<BBB", 7, 0x26, 0))
        op_res = await self._collect_until_ping(cli)
        g_f = next(f for f in op_res if f[:2] == b"\x07\x27")
        g_pb = protos.get_message_class("command.userdata.LotteryGridData")()
        g_pb.ParseFromString(g_f[8:])
        self.assertEqual(g_pb.gridIndex, 0)

        # 3. Open HeroGiftBox (07/58) -> 07/1e + 07/56 (count 1 -> 0)
        await cli.send(b"\x07\x58")
        hb_res = await self._collect_until_ping(cli)
        self.assertTrue(any(f[:2] == b"\x07\x1e" for f in hb_res))
        self.assertIn(struct.pack("<BBI", 7, 0x56, 0), hb_res)

        # 4. WarriorTarget (75 rows) & SquareNpcInfo (9 rows)
        wt_frame = self.gateway.b2.evaluate_warrior_target(cid, 1, 180.0, True)
        self.assertIsNotNone(wt_frame)
        self.assertEqual(len(wt_frame), 16)
        self.assertEqual(wt_frame[:2], b"\x07\x7d")
        self.assertEqual(len(self.gateway.b2.square_npcs), 9)
        self._assert_zero_violations()


if __name__ == "__main__":
    unittest.main()
