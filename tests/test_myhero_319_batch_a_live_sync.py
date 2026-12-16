"""Automated protocol & live-sync regression for Batch A (3.19 deep native pass).

Covers:
1. Square peer registration via 0e/48 S2C_AddRoomRestUserCommand (117B) BEFORE 04/01
   (fixes EngineCore SceneObjectDataManager 0x102759f0 "ID=X 缺失基本数据!").
2. Battle scene sync: 04/51->04/23, 04/50->04/22, 04/64 trigger NPC, 04/ab fly-obj collision, 08/1b->04/0f.
3. Inventory: 06/05 split, 06/06 union, 06/12 bind, 06/1c query, 06/2c->06/18 item data, 06/31->06/1d overdue.
4. Account/Char: 03/04 delete owned character (and 03/05 rejection for invalid id).
5. Progression/Relation/Room: 07/95, 07/97, 07/a2, 07/9e, 07/5c, 07/67, 0d/19, 0d/24, 0e/0f, 0e/1e, 0e/3f, 0e/6d, 0e/71, 0e/73.
6. Zero tx_319_protocol_violation and zero unmapped_319 across every call.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import struct
import tempfile
import unittest
from pathlib import Path

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from tests.test_myhero_319_batch1_live_fixes import _Client

PLATFORM_VERSION = gw319.PLATFORM_VERSION
GATEWAY_VERSION = gw319.GATEWAY_VERSION
ZONE_ID = 1001


class BatchALiveSync319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "batch_a_319.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_batch_a_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()
        self.logger.propagate = False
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

    async def asyncTearDown(self):
        for c in self.clients:
            try:
                c.writer.close()
            except Exception:
                pass
        await self.gateway.stop()
        self.tmp.cleanup()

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

    async def _login_select(self, acct: str, name: str):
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
        await c2.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00":
            await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(name, 32, encoding="utf8"))
            await c2.ask(b"\x03\x02\x01")
            clist = await c2.ask(b"\x03\x0a")
        cid = struct.unpack_from("<I", clist, 3)[0]
        await c2.send(struct.pack("<BBI", 3, 6, cid))
        boot = await self._collect_until_ping(c2)
        await c2.send(b"\x04\x1a")
        await self._collect_until_ping(c2)
        return c2, cid, boot

    def _assert_clean_logs(self):
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs, f"Protocol violation:\n{logs}")
        self.assertNotIn("unmapped_319", logs, f"Unmapped command:\n{logs}")

    async def test_a1_square_0e48_and_battle_scene_sync_opcodes(self):
        a, cid_a, _ = await self._login_select("ba_a", "同步甲")
        b, cid_b, boot_b = await self._login_select("ba_b", "同步乙")

        # B entering Square must receive 0e/48 (117B) for A BEFORE 04/01 for A!
        idx_0e48 = next(
            (i for i, f in enumerate(boot_b) if f[:2] == b"\x0e\x48" and len(f) == 117 and struct.unpack_from("<I", f, 2)[0] == cid_a),
            None,
        )
        idx_0401 = next(
            (i for i, f in enumerate(boot_b) if f[:2] == b"\x04\x01" and struct.unpack_from("<I", f, 2)[0] == cid_a),
            None,
        )
        self.assertIsNotNone(idx_0e48, "Square peer missing 0e/48 S2C_AddRoomRestUserCommand")
        self.assertIsNotNone(idx_0401)
        self.assertLess(idx_0e48, idx_0401, "0e/48 must precede 04/01 for SceneObjectDataManager!")

        # Create Maya battle room and start match
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)

        opts = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(struct.pack("<BBB32s32s", 14, 0, 2, "同步战局".encode("utf-8"), b"") + opts)
        cr = await self._collect_until_ping(a)
        rid = next(struct.unpack_from("<I", f, 2)[0] for f in cr if f[:2] == b"\x0e\x03")

        # Specific filtered room query (0e/0f -> 0e/06) & fast monster room broadcast (0e/71)
        await b.send(struct.pack("<BBBHBB", 14, 0x0F, 1, 3, 1, 12))
        filt = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x0e\x06" for f in filt))
        await b.send(struct.pack("<BBI", 14, 0x71, 2001))
        bcast = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x05\x09" for f in bcast))

        # Join room, test 0e/1e prepare ack, ready & start
        await b.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b)
        await a.send(b"\x0e\x1e")
        prep_ack = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 14, 0x1F, cid_a), prep_ack)

        await a.send(b"\x04\x1a")
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(a)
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
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        # 04/51 C2S_RequestSceneItemPosCommand (54B) -> 04/23
        await a.send(struct.pack("<BBIff40s", 4, 0x51, 9001, 12.5, -8.25, b"\x00" * 40))
        r51 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIff", 4, 0x23, 9001, 12.5, -8.25), r51)

        # 04/50 C2S_RequestNpcPosCommand (54B) -> 04/22
        await a.send(struct.pack("<BBIff40s", 4, 0x50, 5001, 3.0, 4.0, b"\x00" * 40))
        r50 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIff", 4, 0x22, 5001, 3.0, 4.0), r50)

        # 04/64 C2S_RequestObjTriggerNpcCommand (11B) & 04/ab C2S_EndFlyObjProxyCommand (23B) & 08/1b -> 04/0f
        await a.send(struct.pack("<BBIBI", 4, 0x64, cid_a, 1, 5001))
        await self._collect_until_ping(a)
        await a.send(struct.pack("<BBIfffBI", 4, 0xAB, 1, 0.0, 5.0, 0.0, 1, cid_b))
        await self._collect_until_ping(a)
        await a.send(b"\x08\x1b")
        r1b = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 4, 0x0F, cid_a), r1b)

        # 0e/3f cancel load -> returns cleanly to prepare room
        await a.send(b"\x0e\x3f")
        await self._collect_until_ping(a)
        self._assert_clean_logs()

    async def test_a2_inventory_progression_relation_rest_and_char_delete(self):
        a, cid_a, _ = await self._login_select("ba_inv", "背包侠")
        # Grant stackable item for split/union/bind/query/overdue (ensure num=10 in DB)
        it = self.gateway.p2.store.add_item(cid_a, 3001, 10)
        with self.gateway.p2.store._connect() as db, db:
            db.execute("UPDATE bag_items_319 SET num=10 WHERE serial_id=?", (it.serial_id,))
        # 06/05 split 4 into (pkg=1, slot=20)
        await a.send(struct.pack("<BBIHBB", 6, 5, it.serial_id, 4, 1, 20))
        sp = await self._collect_until_ping(a)
        new_add = next(f for f in sp if f[:2] == b"\x06\x01")
        new_serial = struct.unpack_from("<I", new_add, 2)[0]
        # 06/1c query item & 06/2c -> 06/18 item data
        await a.send(struct.pack("<BBI", 6, 0x1C, new_serial))
        self.assertTrue(any(f[:2] == b"\x06\x01" for f in await self._collect_until_ping(a)))
        await a.send(struct.pack("<BBII", 6, 0x2C, cid_a, new_serial))
        self.assertTrue(any(f[:2] == b"\x06\x18" for f in await self._collect_until_ping(a)))
        # 06/12 bind & 06/31 -> 06/1d overdue
        await a.send(struct.pack("<BBII", 6, 0x12, new_serial, 0))
        self.assertTrue(any(f[:2] == b"\x06\x01" for f in await self._collect_until_ping(a)))
        await a.send(struct.pack("<BBII", 6, 0x31, new_serial, 86400))
        self.assertTrue(any(f[:2] == b"\x06\x1D" for f in await self._collect_until_ping(a)))
        # 06/06 union back
        await a.send(struct.pack("<BBII", 6, 6, new_serial, it.serial_id))
        un = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 6, 3, new_serial), un)

        # Progression opcodes: 07/95, 07/97, 07/a2, 07/9e, 07/5c, 07/67
        await a.send(struct.pack("<BBH", 7, 0x95, 1))
        r95 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x07\x96" for f in r95))
        self.assertIn(struct.pack("<BBH", 7, 0xA0, 1), r95)

        await a.send(struct.pack("<BBHH", 7, 0x97, 101, 1))
        r97 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBHH", 7, 0x98, 101, 1), r97)

        await a.send(struct.pack("<BBH", 7, 0xA2, 1))
        self.assertTrue(any(f[:2] == b"\x07\xA3" for f in await self._collect_until_ping(a)))

        await a.send(struct.pack("<BBB", 7, 0x9E, 2))
        self.assertIn(b"\x07\x9f\x02", await self._collect_until_ping(a))

        await a.send(struct.pack("<BBBH", 7, 0x5C, 1, 0))
        self.assertTrue(any(f[:2] == b"\x07\x5D" for f in await self._collect_until_ping(a)))

        await a.send(struct.pack("<BBB", 7, 0x67, 1))
        self.assertTrue(any(f[:2] == b"\x07\x68" for f in await self._collect_until_ping(a)))

        # Relation 0d/19 -> 0d/1a & 0d/24 -> 07/21+0d/21
        await a.send(struct.pack("<BBHI", 0x0D, 0x19, 1, cid_a))
        r19 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0D\x1A" and len(f) == 5 + 36 for f in r19))

        await a.send(struct.pack("<BBI", 0x0D, 0x24, cid_a))
        r24 = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x07\x21" for f in r24))
        self.assertTrue(any(f[:2] == b"\x0D\x21" for f in r24))

        # Friend rest room 0e/6d & fast monster room 0e/73
        await a.send(struct.pack("<BBI", 14, 0x6D, 1))
        self.assertTrue(any(f[:2] == b"\x04\x14" for f in await self._collect_until_ping(a)))
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await a.send(struct.pack("<BBB", 14, 0x73, 16))
        self.assertTrue(any(f[:2] == b"\x0e\x03" for f in await self._collect_until_ping(a)))

        # Character delete (03/04) on a fresh account in CHAR_SELECT
        self.gateway.account_store.register("ba_del", "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        c1 = await self._connect_game()
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, self.gateway.config.servers[0].index)
            + post.encode_fixed_cstring("ba_del", 48, encoding="ascii")
            + pwd_slot
        )
        c1.writer.close()
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c2 = await self._connect_game()
        auth_resp = await c2.ask(
            struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
        )
        self.assertEqual(auth_resp[:2], b"\x02\x03")
        self.assertEqual(await c2.ask(b"\x03\x0a"), b"\x03\x01\x00")
        self.assertEqual(await c2.ask(b"\x03\x02\x01"), b"\x03\x03\x00")
        clist = await c2.ask(b"\x03\x0a")
        del_cid = struct.unpack_from("<I", clist, 3)[0]
        # Invalid id -> 03/05
        self.assertEqual(await c2.ask(struct.pack("<BBI", 3, 4, del_cid + 999)), b"\x03\x05\x01")
        # Valid id -> 03/01/00
        self.assertEqual(await c2.ask(struct.pack("<BBI", 3, 4, del_cid)), b"\x03\x01\x00")
        self._assert_clean_logs()


if __name__ == "__main__":
    unittest.main()
