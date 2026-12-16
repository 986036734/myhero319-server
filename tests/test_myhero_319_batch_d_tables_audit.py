"""Batch D regression tests: remaining 3.19 native .tbl32 wiring & 76-table coverage audit gate.

Verifies real runtime behavior over TCP with Gateway319 and 0 tx_319_protocol_violation:
1. FunctionLimit.tbl32 -> 07/9e level-gate (reject low-level with 05/09, allow qualified with 07/9f)
2. ShareBase.tbl32 + VersionBoardcast.tbl32 -> login 07/5a + 05/09 banner, 07/5c validation & relog persistence
3. VipOpen.tbl32 -> 07/48 authentic vipType (1/2/3) & 0.888 discountRate on virtual diamonds (zero real money)
4. FriendRecommend.tbl32 -> 0d/27 level-bracket prioritization in 0d/28
5. RoomRandomName.tbl32 -> 0e/00 empty name fallback & 0e/73 auto-room name
6. Full 76-table coverage audit: 0 unaddressed tables, 45 wired + 31 row-verified client-only, 3 real-money opcodes blocked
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

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_catalog import default_catalog319
from server.myhero_319_protocol import default_protocol319
from server.myhero_319_rooms import MAP
from tests.test_myhero_319_batch1_live_fixes import _Client
from tools.audit_319_native_coverage import _classify_table, _scan_server_sources

PLATFORM_VERSION = gw319.PLATFORM_VERSION
GATEWAY_VERSION = gw319.GATEWAY_VERSION


class TestMyHero319BatchDTablesAudit(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "batch_d.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_batch_d_{id(self)}")
        self.logger.handlers.clear()
        self.logger.propagate = False
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(logging.StreamHandler(self.log_buf))

        self.gateway = gw319.Gateway319(
            self.db,
            login_port=0,
            game_port=0,
            logger=self.logger,
            initial_level=30,
            initial_unbind=5000,
            push_p2_on_login=True,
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
        self.tmp.cleanup()

    def _assert_clean_logs(self) -> None:
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs, f"Protocol violation:\n{logs}")
        self.assertNotIn("unmapped_319", logs, f"Unmapped command:\n{logs}")

    async def _connect_game(self) -> _Client:
        r, w = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        cli = _Client(r, w)
        self.clients.append(cli)
        return cli

    async def _collect_until_ping(self, cli: _Client) -> list[bytes]:
        await cli.send(b"\x00\x01")
        out: list[bytes] = []
        while True:
            f = await cli.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def _login_square(
        self, acct: str, name: str, *, level: int | None = None, register: bool = True
    ) -> tuple[_Client, int, list[bytes]]:
        if register:
            self.gateway.account_store.register(acct, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game()
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, self.gateway.config.servers[0].index)
            + post.encode_fixed_cstring(acct, 48, encoding="ascii")
            + pwd_slot
        )
        c1.writer.close()
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")

        c2 = await self._connect_game()
        await c2.ask(
            struct.pack("<BBI", 2, 1, GATEWAY_VERSION)
            + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
        )
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid = struct.unpack_from("<I", clist, 3)[0]
        if level is not None:
            with self.gateway.p2.store._connect() as db, db:
                db.execute("UPDATE character_levels SET level=? WHERE char_id=?", (level, cid))
        await c2.send(struct.pack("<BBI", 3, 6, cid))
        boot = await self._collect_until_ping(c2)
        await c2.send(b"\x04\x1a")
        await self._collect_until_ping(c2)
        return c2, cid, boot

    async def test_d1_function_limit_share_base_and_version_broadcast(self) -> None:
        cli, _cid, boot = await self._login_square("d1_user", "测试甲")

        # VersionBoardcast.tbl32 emitted on login bootstrap as 05/09
        sys_msgs = [f[5:].decode("utf-8", "replace") for f in boot if f[:2] == b"\x05\x09"]
        self.assertTrue(any("《疯狂勇士》" in m for m in sys_msgs), f"missing VersionBoardcast in {sys_msgs}")

        # ShareBase 07/5a emitted on login bootstrap (initially empty)
        share_boot = [f for f in boot if f[:2] == b"\x07\x5a"]
        self.assertEqual(len(share_boot), 1)
        self.assertEqual(share_boot[0][2], 0)

        # FunctionLimit: Lv 30 unlocks 蛋糕房 (ID=16, LimitLevel=15) -> 07/9f
        await cli.send(struct.pack("<BBB", 7, 0x9E, 16))
        res_ok = await self._collect_until_ping(cli)
        self.assertEqual(res_ok, [struct.pack("<BBB", 7, 0x9F, 16)])

        # Lv 5 character -> FunctionLimit rejects ID=16 (LimitLevel=15) with 05/09
        cli_low, _cid2, _ = await self._login_square("d1_low", "萌新乙", level=5)
        await cli_low.send(struct.pack("<BBB", 7, 0x9E, 16))
        res_deny = await self._collect_until_ping(cli_low)
        self.assertEqual([f[:2].hex() for f in res_deny], ["0509"])
        msg_deny = res_deny[0][5:].decode("utf-8")
        self.assertIn("15", msg_deny)
        self.assertIn("蛋糕房", msg_deny)

        # Drain Square peer-join frames pushed to cli when cli_low entered Square
        await self._collect_until_ping(cli)

        # ShareBase: reject invalid share type 99
        await cli.send(struct.pack("<BBBH", 7, 0x5C, 99, 0))
        res_bad_share = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in res_bad_share], ["0509"])

        # ShareBase: valid share type 1 -> 07/5d + 15/03 (+100 star)
        await cli.send(struct.pack("<BBBH", 7, 0x5C, 1, 0))
        res_good_share = await self._collect_until_ping(cli)
        self.assertEqual([f[:2].hex() for f in res_good_share], ["075d", "1503"])
        self.assertEqual(res_good_share[0][2], 1)

        # Relog -> 07/5a includes persisted share type [1]
        await cli.send(b"\x02\x08")
        cli.writer.close()
        await asyncio.sleep(0.05)
        _, _, boot2 = await self._login_square("d1_user", "测试甲", register=False)
        share_boot2 = [f for f in boot2 if f[:2] == b"\x07\x5a"]
        self.assertEqual(len(share_boot2), 1)
        self.assertEqual(list(share_boot2[0][3:]), [1])
        self._assert_clean_logs()

    async def test_d2_vip_open_friend_recommend_and_room_random_name(self) -> None:
        # 1. VipOpen.tbl32: 180-day tier uses authentic vipType=3 & discountRate=0.888 (1598 diamonds)
        cli_a, cid_a, _ = await self._login_square("d2_vip180", "达人甲", level=15)
        await cli_a.send(struct.pack("<BBH", 7, 0x48, 180))
        vip_res = await self._collect_until_ping(cli_a)
        self.assertEqual([f[:2].hex() for f in vip_res], ["1503", "0749", "074a", "074b", "061f"])
        unbind_after = struct.unpack_from("<I", vip_res[0], 2)[0]
        self.assertEqual(unbind_after, 5000 - 1598)
        vtype, vlv, _vgrow, _vend, is_vip = struct.unpack_from("<BHII?", vip_res[1], 2)
        self.assertTrue(is_vip and vtype == 3 and vlv >= 1)

        # 2. FriendRecommend.tbl32: Lv 15 bracket is [10..20]; PeerIn (Lv 16) prioritized before PeerOut (Lv 30)
        cli_out, cid_out, _ = await self._login_square("d2_out", "高玩丙", level=30)
        _cli_in, cid_in, _ = await self._login_square("d2_in", "同级乙", level=16)
        await cli_a.send(b"\x0d\x27")
        rec_res = await self._collect_until_ping(cli_a)
        rec_pkt = next(f for f in rec_res if f[:2] == b"\x0d\x28")
        cnt = rec_pkt[2]
        self.assertGreaterEqual(cnt, 2)
        first_id = struct.unpack_from("<I", rec_pkt, 3)[0]
        second_id = struct.unpack_from("<I", rec_pkt, 3 + 114)[0]
        self.assertEqual((first_id, second_id), (cid_in, cid_out))

        # 3. RoomRandomName.tbl32: empty room name in 0e/00 & fast monster room 0e/73 pick native names
        cat = default_catalog319()
        valid_random_names = {r["strName"].strip() for r in cat.tables["RoomRandomName"]["rows"]}
        await cli_a.send(b"\x02\x06")  # Enter Hall
        await self._collect_until_ping(cli_a)
        m3 = self.gateway.rooms319.catalog.maps[3]
        secs3 = int(str(m3["timeLimitList"]).split(";")[0] or 0)
        cap3 = int(str(m3["userNumMaxLimitList"]).split(";")[0] or 6)
        bouts3 = int(str(m3["BoutTimesList"]).split(";")[0] or 0)
        lives3 = int(str(m3["TeamLifeList"]).split(";")[0] or 0)
        opts = MAP.pack(3, secs3, cap3, int(m3["ModeType"]), bouts3, lives3, int(m3["difficulty"]))
        await cli_a.send(struct.pack("<BBB32s32s", 14, 0, 2, b"", b"") + opts)
        await self._collect_until_ping(cli_a)
        room = self.gateway.rooms319.registry.room_for_character(cid_a)
        self.assertIsNotNone(room)
        self.assertIn(room.room_name, valid_random_names)

        # Lv 30 player enters Hall and tests 0e/73 fast monster room (mode 16 requires Lv >= 19)
        await cli_out.send(b"\x02\x06")
        await self._collect_until_ping(cli_out)
        await cli_out.send(struct.pack("<BBB", 14, 0x73, 16))
        await self._collect_until_ping(cli_out)
        room2 = self.gateway.rooms319.registry.room_for_character(cid_out)
        self.assertIsNotNone(room2)
        self.assertIn(room2.room_name, valid_random_names)
        self._assert_clean_logs()

    def test_d3_coverage_audit_zero_unaddressed_tables_and_blocked_monetization(self) -> None:
        cat = default_catalog319()
        src_map = _scan_server_sources()
        counts: dict[str, int] = {}
        unaddressed: list[str] = []
        for tname in sorted(cat.tables.keys()):
            st, _ = _classify_table(tname, src_map)
            counts[st] = counts.get(st, 0) + 1
            if st == "仍待后续细化":
                unaddressed.append(tname)
        self.assertEqual(len(cat.tables), 76)
        self.assertEqual(unaddressed, [], f"Unaddressed tables remain: {unaddressed}")
        self.assertGreaterEqual(counts.get("已原生接入", 0), 45)
        self.assertEqual(counts.get("已原生接入", 0) + counts.get("仅客户端纯表现", 0), 76)

        # Permanently blocked real-money commands
        proto = default_protocol319()
        for key in ((0x1A, 0x01), (0x1A, 0x02), (0x18, 0x25)):
            spec = proto.commands_by_key[key]
            insp = proto.inspect_frame(bytes(key) + b"\x00" * max(0, spec.base_size - 2))
            self.assertTrue(bool(insp.blocked_reason), f"Opcode {spec.opcode} must be permanently blocked")


if __name__ == "__main__":
    unittest.main()
