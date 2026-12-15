"""3.19 Batch 4 Deep-Native Combat Mechanics, Arsenal, Scene Gizmos & Pet Control Verification Suite.

Verifies:
- ArsenalData (10 rows): login 07/6f+07/70, 07/3f -> 07/40 + 07/70 + 04/84, SQLite quota/star persistence
- ChatMotion (14) + EmoticonInfo (50): 04/ac -> 04/ad peer broadcast
- ItemBuffEffect (34) + StatusBase (340) + SkillBase (177) + SceneObj (316) catalog lookups & item buff persistence
- Battle scene gizmos: 04/25 small spring, 04/81 occupation spring -> 04/28; 04/26 big spring -> 04/45;
  04/5f telescopic bridge -> 04/8b; 04/42..43 help-carry -> 04/89; 04/6c drift -> 04/6d;
  04/7c/7f spectate -> 04/7d; 04/8a in-war buff box; 09/03 pet control -> 09/02 + 09/04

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
from tests.test_myhero_319_gateway import Wire as _Client


class Batch4Mechanics319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "b4.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_b4_{id(self)}")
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

    async def test_b4_arsenal_emotes_tables_and_scene_gizmos_pets(self):
        a, cid_a, boot_a = await self._login_select("b4mech_a", "机关甲")
        b, cid_b, _ = await self._login_select("b4mech_b", "机关乙")
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        # 1. Arsenal login bootstrap 07/6f + 07/70, then 07/3f challenge (prof=2, lv=1) -> 07/40 + 07/70 + 04/84
        self.assertTrue(any(f[:2] == b"\x07\x6f" for f in boot_a))
        self.assertTrue(any(f[:2] == b"\x07\x70" for f in boot_a))
        await a.send(struct.pack("<BBBB", 7, 0x3F, 2, 1))
        ar_res = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBBBBI", 7, 0x40, 2, 1, 3, 4), ar_res)
        self.assertIn(struct.pack("<BBBB", 7, 0x70, 4, 5), ar_res)
        self.assertIn(struct.pack("<BBBB?", 4, 0x84, 2, 1, True), ar_res)

        # 2. ChatMotion 04/ac (actionID=1) -> 04/ad broadcast to both A and B in Square
        await a.send(struct.pack("<BBH", 4, 0xAC, 1))
        em_a = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIH", 4, 0xAD, cid_a, 1), em_a)
        await asyncio.sleep(0.15)
        em_b = await self._collect_until_ping(b)
        self.assertIn(struct.pack("<BBIH", 4, 0xAD, cid_a, 1), em_b)

        # 3. Enter same PrepareRoom so room gizmos (springs/bridge/help-carry/drift/spectate/pet) sync cleanly
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        map_raw = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(struct.pack("<BBB32s32s", 14, 0, 2, post.encode_fixed_cstring("机关房", 32, encoding="utf8"), b"") + map_raw)
        a_prep = await self._collect_until_ping(a)
        rid, = struct.unpack_from("<I", next(f for f in a_prep if f[:2] == b"\x0e\x03"), 2)
        await b.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        # Springs (04/25, 04/81 -> 04/28; 04/26 -> 04/45)
        await a.send(struct.pack("<BBI", 4, 0x25, 11001))
        self.assertTrue(any(f[:2] == b"\x04\x28" for f in await self._collect_until_ping(a)))
        await a.send(struct.pack("<BBI", 4, 0x81, 11002))
        self.assertTrue(any(f[:2] == b"\x04\x28" for f in await self._collect_until_ping(a)))
        await a.send(struct.pack("<BBI", 4, 0x26, 11003))
        self.assertTrue(any(f[:2] == b"\x04\x45" for f in await self._collect_until_ping(a)))

        # Telescopic bridge (04/5f -> 04/8b)
        await a.send(struct.pack("<BBI", 4, 0x5F, 11004))
        self.assertTrue(any(f[:2] == b"\x04\x8b" for f in await self._collect_until_ping(a)))

        # Help-carry (04/42 -> 04/89 count=1; 04/43 -> 04/89 count=0)
        await b.send(struct.pack("<BBI", 4, 0x42, cid_a))
        self.assertIn(struct.pack("<BBH", 4, 0x89, 1), await self._collect_until_ping(b))
        await b.send(b"\x04\x43")
        self.assertIn(struct.pack("<BBH", 4, 0x89, 0), await self._collect_until_ping(b))

        # Drift (04/6c 29B -> 04/6d 33B broadcast to B)
        await a.send(b"\x04\x6c" + bytes(27))
        await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        b_drift = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x04\x6d" and len(f) == 33 and struct.unpack_from("<I", f, 2)[0] == cid_a for f in b_drift))

        # Spectate (04/7c & 04/7f -> 04/7d)
        await a.send(struct.pack("<BB?", 4, 0x7C, True))
        self.assertIn(struct.pack("<BBI", 4, 0x7D, cid_b), await self._collect_until_ping(a))
        await a.send(struct.pack("<BBB", 4, 0x7F, 2))
        self.assertIn(struct.pack("<BBI", 4, 0x7D, cid_b), await self._collect_until_ping(a))

        # Pet control (09/03 -> 09/02 + 09/04)
        await a.send(struct.pack("<BBB", 9, 3, 1))
        pet_res = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x09\x02" for f in pet_res))
        self.assertTrue(any(f[:2] == b"\x09\x04" for f in pet_res))

        # Native table counts & ItemBuffEffect persistence + 04/8a encoder
        self.assertEqual(len(self.gateway.b4.arsenal_by_key), 10)
        self.assertEqual(len(self.gateway.b4.chat_motions), 14)
        self.assertEqual(len(self.gateway.b4.emoticons), 50)
        self.assertEqual(len(self.gateway.b4.item_buffs), 34)
        self.assertEqual(len(self.gateway.b4.status_base), 340)
        self.assertEqual(len(self.gateway.b4.skill_base_rows), 177)
        self.assertEqual(len(self.gateway.b4.scene_objs), 316)
        self.gateway.b4.store.set_item_buff(cid_a, 1, 3600)
        self.assertEqual(len(self.gateway.b4.store.active_item_buffs(cid_a)), 1)
        self.assertEqual(len(self.gateway.b4.encode_open_in_war_box(11000, cid_a)), 10)
        self._assert_zero_violations()


if __name__ == "__main__":
    unittest.main()
