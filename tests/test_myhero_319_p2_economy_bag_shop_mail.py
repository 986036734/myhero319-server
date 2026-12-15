"""P2 Economy, Inventory/Fashion Suites, Virtual-Currency Shop, VIP, Mail, Sign-In & Config tests for 3.19.

Strictly 3.19 wire formats, .proto messages, and tbl32 tables:
- ShopItem.tbl32, ItemBase.tbl32, EquipBase.tbl32, Suite.tbl32, LoginSignReward.tbl32 (ID 0 = 9401), VipLevel.tbl32
- Zero real-money charging (1a/01 permanently blocked)
- Automated self-written client verification (real MyHeroes.exe verification tracked separately).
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

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, PLATFORM_VERSION, ZONE_ID, Gateway319
from server.myhero_319_p2 import MONEY_BLUESTONE, MONEY_DIAMOND, PKG_EQUIP, PKG_MAIN
from server.myhero_319_protocol import default_proto_registry319
from tests.test_myhero_319_gateway import Wire as _Client


class P2EconomyBagShopMail319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p2.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p2_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger,
            acceptance=True, initial_level=30, initial_unbind=5000, push_p2_on_login=True,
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

    async def _login_square_with_p2(self, account: str, char_name: str, *, create_if_missing: bool = True):
        if create_if_missing:
            self.gateway.account_store.register(account, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        login_req = (
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        c1 = await self._connect_game()
        redir = await c1.ask(login_req)
        self.assertEqual(redir[:2], b"\x01\x03")
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c1.writer.close()

        c2 = await self._connect_game()
        auth_ok = await c2.ask(
            struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
        )
        self.assertEqual(auth_ok[:2], b"\x02\x03")
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00" and create_if_missing:
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        self.assertEqual(clist[:3], b"\x03\x01\x01")
        cid_bytes = clist[3:7]
        cid, = struct.unpack("<I", cid_bytes)
        await c2.send(b"\x03\x06" + cid_bytes)

        frames = []
        while True:
            f = await c2.receive()
            frames.append(f)
            if f == b"\x02\x0d\x01":
                break
        await c2.send(b"\x04\x1a")
        return c2, cid, frames

    def _build_buy_frame(self, lines: list[tuple[int, int, int, int, int, int, int]], *, gift_to: str = "", text: str = "") -> bytes:
        buy_cls = self.protos.get_message_class("command.item.BuyItemData")
        msg = buy_cls()
        if gift_to:
            msg.destUserName = gift_to
            msg.text = text
        for shop_type, p1, p2, pos, num, overdue, mtype in lines:
            it = msg.shopItemDataVec.add()
            it.shopType = shop_type
            it.firstPage = p1
            it.secondPage = p2
            it.pos = pos
            it.num = num
            it.overdueTimeInSec = overdue
            it.moneyType = mtype
        pb = msg.SerializeToString()
        if gift_to:
            return struct.pack("<BBH", 6, 0x2D, len(pb)) + pb
        return struct.pack("<BBBH", 6, 0x1B, 1, len(pb)) + pb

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

    async def test_p2_01_shop_buy_debit_bag_equip_suite_sell_and_relog_persistence(self):
        cli, cid, boot = await self._login_square_with_p2("p2_shop", "商城甲")
        opcodes = [f[:2].hex() for f in boot]
        for expected in ("0701", "1503", "061f", "0424", "0749", "0762", "020d"):
            self.assertIn(expected, opcodes)

        # 1. Valid virtual-currency diamond purchase: (1,1,1,1) -> item 2007, 2-200-0
        await cli.send(self._build_buy_frame([(1, 1, 1, 1, 1, 0, MONEY_DIAMOND)]))
        res = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in res], ["1503", "0601", "062f"])
        unbind, bind, cash = struct.unpack_from("<III", res[0], 2)
        self.assertEqual((unbind, bind, cash), (4800, 0, 0))
        serial_id, base_id, pkg_id, slot, attr_len = struct.unpack_from("<IHBBH", res[1], 2)
        self.assertEqual((base_id, pkg_id, slot), (2007, PKG_MAIN, 0))
        self.assertEqual(len(res[1]), 12 + attr_len)

        # 2. Insufficient BlueStone purchase -> 05/09 error, zero wallet debit, zero bag item added
        await cli.send(self._build_buy_frame([(1, 6, 3, 1, 1, 0, MONEY_BLUESTONE)]))
        err_res = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in err_res], ["0509"])
        self.assertEqual(self.gateway.wallet319.get_for_account("p2_shop").unbind, 4800)
        self.assertEqual(len(self.gateway.p2.store.list_items(cid)), 1)

        # 3. Invalid shop item ID -> 05/09 error, zero debit
        await cli.send(self._build_buy_frame([(99, 99, 99, 99, 1, 0, MONEY_DIAMOND)]))
        err2 = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in err2], ["0509"])

        # 4. Equip full 3.19 Suite ID 1 (10034;10033;10035;10036) -> verify suite buffs & 04/24 sync
        suite_items = []
        for idx, bid in enumerate((10034, 10033, 10035, 10036)):
            it = self.gateway.p2.store.add_item(cid, bid, 1)
            suite_items.append(it)
            await cli.send(struct.pack("<BBIBB", 6, 7, it.serial_id, PKG_EQUIP, idx))
            mv = await self._collect_until_ping(cli)
            self.assertEqual([f[:2].hex() for f in mv], ["0609", "0424"])
        suites = self.gateway.p2.active_suite_buffs(cid)
        self.assertTrue(any(s.suite_id == 1 and 3040 in s.buff_ids for s in suites))

        # 5. Sell item 2007 (06/21) -> 06/03 remove + 15/03 star credit (if sellPrice > 0)
        await cli.send(struct.pack("<BBIH", 6, 0x21, serial_id, 1))
        sell_res = await self._collect_until_ping(cli)
        self.assertEqual(sell_res[0], struct.pack("<BBI", 6, 3, serial_id))

        # 6. Relog persistence check
        await cli.send(b"\x02\x08")
        cli.writer.close()
        await asyncio.sleep(0.05)

        cli2, cid2, boot2 = await self._login_square_with_p2("p2_shop", "商城甲", create_if_missing=False)
        self.assertEqual(cid2, cid)
        by_op = {f[:2].hex(): f for f in boot2}
        self.assertIn("0602", by_op)
        self.assertIn("0424", by_op)
        self.assertEqual(struct.unpack_from("<I", by_op["1503"], 2)[0], 4800)
        # 4 equipped items in 04/24
        self.assertEqual(by_op["0424"][6], 4)
        self._assert_no_protocol_violations()

    async def test_p2_02_vip_four_dimensions_and_passive_expiry_074c(self):
        cli, cid, _ = await self._login_square_with_p2("p2_vip", "会员乙")

        # Open 30-day virtual VIP (300 diamonds; zero real money)
        await cli.send(struct.pack("<BBH", 7, 0x48, 30))
        res = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in res], ["1503", "0749", "074a", "074b", "061f"])
        self.assertEqual(struct.unpack_from("<I", res[0], 2)[0], 4700)
        vtype, vlv, vgrow, vend, is_vip = struct.unpack_from("<BHII?", res[1], 2)
        self.assertTrue(is_vip and vtype == 1 and vlv == 1 and vgrow == 300 and vend > int(time.time()))
        self.assertEqual(res[4][8], 25)  # vipPackageCapacity=25

        # Real-money 1a/01 permanently blocked
        await cli.send(b"\x1a\x01\x01\x00\x00\x00")
        self.assertEqual(await self._collect_until_ping(cli), [])
        self.assertIn("blocked_real_money_319", self.log_buf.getvalue())

        # Simulate VIP expiration -> relog triggers passive 07/4c S2C_NotifyVipOverdueCommand
        with self.gateway.p2.store._connect() as db, db:
            db.execute("UPDATE vip_state_319 SET end_time_sec=? WHERE char_id=?", (int(time.time()) - 60, cid))
        await cli.send(b"\x02\x08")
        cli.writer.close()
        await asyncio.sleep(0.05)

        _, _, boot2 = await self._login_square_with_p2("p2_vip", "会员乙", create_if_missing=False)
        opcodes2 = [f[:2].hex() for f in boot2]
        self.assertIn("074c", opcodes2)
        vip_frame = next(f for f in boot2 if f[:2] == b"\x07\x49")
        self.assertFalse(struct.unpack_from("<?", vip_frame, 13)[0])
        self._assert_no_protocol_violations()

    async def test_p2_03_mail_gift_attachment_anti_double_claim_and_passive_badge(self):
        a_cli, _, _ = await self._login_square_with_p2("p2_mail_a", "邮寄甲")
        b_cli, b_cid, _ = await self._login_square_with_p2("p2_mail_b", "收件乙")
        # Drain unsolicited Square visibility frames (04/01 + 04/24) pushed to A when B entered Square
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a_cli)

        # A gifts item 2007 (200 diamonds) to B via 06/2d
        await a_cli.send(self._build_buy_frame([(1, 1, 1, 1, 1, 0, MONEY_DIAMOND)], gift_to="收件乙", text="测试礼物"))
        a_res = await self._collect_until_ping(a_cli)
        self.assertEqual([f[:2].hex() for f in a_res], ["1503", "0509"])
        self.assertEqual(struct.unpack_from("<I", a_res[0], 2)[0], 4800)

        # B (online!) receives unsolicited 12/08 passive unread mail badge
        badge = await b_cli.receive()
        self.assertEqual(badge, struct.pack("<BBI", 0x12, 0x08, 1))

        # B pulls mail list (12/09 -> 12/06)
        await b_cli.send(b"\x12\x09")
        mlist_res = await self._collect_until_ping(b_cli)
        self.assertEqual(len(mlist_res), 1)
        self.assertEqual(mlist_res[0][:2], b"\x12\x06")
        ml_cls = self.protos.get_message_class("command.mail.MailTitleList")
        ml = ml_cls()
        ml.ParseFromString(mlist_res[0][4:])
        self.assertEqual(len(ml.mail), 1)
        self.assertTrue(ml.mail[0].haveAttachment)
        mail_id = ml.mail[0].mailID

        # B reads detail (12/02 -> 12/07) and claims attachment (12/03)
        await b_cli.send(struct.pack("<BBI", 0x12, 2, mail_id))
        det_res = await self._collect_until_ping(b_cli)
        self.assertEqual(det_res[0][:2], b"\x12\x07")

        await b_cli.send(struct.pack("<BBI", 0x12, 3, mail_id))
        claim_res = await self._collect_until_ping(b_cli)
        self.assertEqual([f[:2].hex() for f in claim_res], ["0601", "062f", "1207", "1206"])
        self.assertEqual(struct.unpack_from("<H", claim_res[0], 6)[0], 2007)

        # Second claim on same mail MUST fail with zero duplicate item
        await b_cli.send(struct.pack("<BBI", 0x12, 3, mail_id))
        dup_res = await self._collect_until_ping(b_cli)
        self.assertEqual([f[:2].hex() for f in dup_res], ["0509"])
        self.assertEqual(len(self.gateway.p2.store.list_items(b_cid)), 1)

        # Delete claimed mail (12/04) -> empty list
        await b_cli.send(struct.pack("<BBI", 0x12, 4, mail_id))
        del_res = await self._collect_until_ping(b_cli)
        ml2 = ml_cls()
        ml2.ParseFromString(del_res[0][4:])
        self.assertEqual(len(ml2.mail), 0)
        self._assert_no_protocol_violations()

    async def test_p2_04_daily_signin_319_item_9401_and_config_guide_persistence(self):
        cli, cid, _ = await self._login_square_with_p2("p2_sign", "签到丙")

        # Daily sign-in (07/64) MUST grant 3.19 LoginSignReward ID 0 item 9401 (never 2013's 9994)
        await cli.send(b"\x07\x64")
        res = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in res], ["0762", "0601", "062f"])
        self.assertEqual(res[0][3], 1)  # isTodaySign == True
        self.assertEqual(struct.unpack_from("<H", res[1], 6)[0], 9401)

        # Repeat sign-in same day rejected
        await cli.send(b"\x07\x64")
        dup = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in dup], ["0509"])

        # Persist SystemConfig (07/0a) and FuctionUsedFlag (07/73) across relog
        cfg_cls = self.protos.get_message_class("command.userdata.SystemConfig")
        cfg = self.protos.populate_sample(cfg_cls())
        cfg_pb = cfg.SerializeToString()
        await cli.send(struct.pack("<BBH", 7, 0x0A, len(cfg_pb)) + cfg_pb)
        await cli.send(struct.pack("<BBHH", 7, 0x73, 1, 42))
        await self._collect_until_ping(cli)

        await cli.send(b"\x02\x08")
        cli.writer.close()
        await asyncio.sleep(0.05)

        _, _, boot2 = await self._login_square_with_p2("p2_sign", "签到丙", create_if_missing=False)
        by_op = {f[:2].hex(): f for f in boot2}
        self.assertEqual(by_op["070a"][4:], cfg_pb)
        fu_cls = self.protos.get_message_class("command.userdata.FuctionUseData")
        fu = fu_cls()
        fu.ParseFromString(by_op["0774"][4:])
        self.assertEqual([(x.type, x.id) for x in fu.fuctionVec], [(1, 42)])
        self._assert_no_protocol_violations()


if __name__ == "__main__":
    unittest.main()
