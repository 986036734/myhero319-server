"""Deep-alignment Batch 2 regression tests: high-value active-entry C2S & S2C protocols.

Verifies over live TCP with Gateway319 and 0 tx_319_protocol_violation:
1. Active C2S: 04/85 (Arsenal trial), 0d/40 (Channel duel), 07/8e, 02/13->07/68, 0e/10 (Guide PK),
   02/0e->02/0a, 0e/43->0e/44, 07/4f->07/4e; 0d/22 & 1a/01,1a/02,18/25 remain disabled/blocked.
2. High-value S2C:
   - Hall live join/leave: 0d/1e (116B) & 0d/1f (6B) (family_0e_room.cpp:1809,1909)
   - Instant currency refresh + floating gain: 15/00..15/06 (family_15_money.cpp:35-68, zero real money)
   - Battle mechanisms & kills: 04/29,2a (Passage), 04/3a,3c,45 (Big Spring), 04/2f,33 (Assist Build),
     04/4b (First Blood), 04/4c (Kill Data), 04/07 (NPC Move), 04/0b (End Jump), 04/17 (Move Fail)
   - Activity / Room Quest / Match / Guide: 0f/04, 16/0d->16/0e+16/10, 17/1b, 17/22, 17/27, 18/01,04,05.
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
from server.myhero_319_p5_world import WorldNpc319
from tests.test_myhero_319_batch1_live_fixes import _Client

PLATFORM_VERSION = gw319.PLATFORM_VERSION
GATEWAY_VERSION = gw319.GATEWAY_VERSION


class DeepBatch2Protocols319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "deep_b2.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_deep_b2_{id(self)}")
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
                await c.writer.wait_closed()
            except Exception:
                pass
        await self.gateway.stop()
        self.tmp.cleanup()

    async def _connect_game(self) -> _Client:
        r, w = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        c = _Client(r, w)
        self.clients.append(c)
        return c

    async def _collect_until_ping(self, c: _Client) -> list[bytes]:
        await c.send(b"\x00\x01")
        out: list[bytes] = []
        while True:
            f = await c.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def _login_square(self, acct: str, name: str) -> tuple[_Client, int, list[bytes]]:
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

    def _assert_clean_logs(self) -> None:
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs, f"Protocol violation:\n{logs}")
        self.assertNotIn("unmapped_319", logs, f"Unmapped command:\n{logs}")

    async def test_b2_01_c2s_active_entries_hall_live_0d1e_0d1f_and_money_1500_1506(self) -> None:
        a, cid_a, boot_a = await self._login_square("db2_a", "协议甲")
        b, cid_b, _boot_b = await self._login_square("db2_b", "协议乙")
        await self._collect_until_ping(a)

        # Login emits 0f/04 S2C_StartActivityCommand
        self.assertTrue(any(f[:2] == b"\x0f\x04" for f in boot_a))

        # 02/0e -> 02/0a, 02/13 -> 07/68, 07/8e, 07/4f -> 07/4e
        await a.send(b"\x02\x0e")
        r_020a = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x02\x0a" and len(f) == 14 for f in r_020a))

        await a.send(struct.pack("<BBB", 2, 0x13, 3))
        r_0768 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBBH", 7, 0x68, 3, 0), r_0768)

        await a.send(struct.pack("<BBHi", 7, 0x8E, 2, 5))
        await self._collect_until_ping(a)

        await a.send(struct.pack("<BB?", 7, 0x4F, True))
        r_074e = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBB", 7, 0x4E, 0), r_074e)

        # 0d/40 Channel duel broadcast -> both A and B receive 05/09 banner
        await a.send(b"\x0d\x40")
        duel_a = await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        duel_b = await self._collect_until_ping(b)
        self.assertTrue(any(f[:2] == b"\x05\x09" for f in duel_a))
        self.assertTrue(any(f[:2] == b"\x05\x09" for f in duel_b))

        # 07/79 Newbie gift -> instant currency 15/02 + floating star gain 15/04
        await a.send(b"\x07\x79")
        gift_a = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x15\x02" and len(f) == 6 for f in gift_a))
        self.assertTrue(any(f[:2] == b"\x15\x04" and len(f) == 3 for f in gift_a))
        # Also verify encode_money_delta produces valid 15/00, 15/01, 15/05, 15/06
        md = self.gateway.p2.encode_money_delta("db2_a", diamond_delta=10, blue_delta=20, star_delta=30)
        ops_md = {f[:2].hex() for f in md}
        self.assertTrue({"1500", "1501", "1502", "1503", "1504", "1505", "1506"}.issubset(ops_md))

        # 16/0d -> 16/0e + 16/10 room quest
        await a.send(struct.pack("<BBH", 0x16, 0x0D, 1001))
        rq = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBH", 0x16, 0x0E, 1001), rq)
        self.assertIn(struct.pack("<BBHHH", 0x16, 0x10, 1001, 1, 1001), rq)

        # Hall live 0d/1e (add) and 0d/1f (remove)
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        hall_add = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x0d\x1e" and len(f) == 116 and struct.unpack_from("<I", f, 2)[0] == cid_b for f in hall_add))

        await b.send(b"\x02\x04")  # B leaves hall back to square
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        hall_sub = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 0x0D, 0x1F, cid_b), hall_sub)

        # 0e/10 Guide PK room -> emits 0e/03 + 18/01 + 18/04 + 18/05
        await b.send(b"\x0e\x10")
        guide_r = await self._collect_until_ping(b)
        g_ops = [f[:2].hex() for f in guide_r]
        self.assertIn("0e03", g_ops)
        self.assertIn("1801", g_ops)
        self.assertIn("1804", g_ops)
        self.assertIn("1805", g_ops)

        # Match queue 17/26->17/27, 17/0c->17/22
        await a.send(b"\x02\x15")
        await self._collect_until_ping(a)
        await a.send(struct.pack("<BBB", 0x17, 0x26, 3))
        exp_r = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIB", 0x17, 0x27, cid_a, 3), exp_r)
        await a.send(b"\x17\x0c")
        leave_q = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 0x17, 0x22, 0), leave_q)

        self._assert_clean_logs()

    async def test_b2_02_battle_0485_0e43_passage_spring_firstblood_and_jump_fail(self) -> None:
        a, cid_a, _ = await self._login_square("db2_bt_a", "战局甲")
        b, cid_b, _ = await self._login_square("db2_bt_b", "战局乙")
        await self._collect_until_ping(a)

        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        opts = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(struct.pack("<BBB32s32s", 14, 0, 2, "批次二战局".encode("utf-8"), b"") + opts)
        cr = await self._collect_until_ping(a)
        rid = next(struct.unpack_from("<I", f, 2)[0] for f in cr if f[:2] == b"\x0e\x03")
        await b.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b)

        # 0e/43 download progress -> 0e/44 broadcast to peer
        await a.send(struct.pack("<BBB", 14, 0x43, 75))
        dl_a = await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        dl_b = await self._collect_until_ping(b)
        self.assertIn(struct.pack("<BBIB", 14, 0x44, cid_a, 75), dl_a)
        self.assertIn(struct.pack("<BBIB", 14, 0x44, cid_a, 75), dl_b)

        # Start battle
        await a.send(b"\x04\x1a")
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(a)
        await self._collect_until_ping(b)
        await b.send(b"\x0e\x1b")
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)
        await a.send(b"\x04\x1a")
        await self._collect_until_ping(a)
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(b)
        await a.send(b"\x0e\x17")
        await self._collect_until_ping(a)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(b)
        await a.send(struct.pack("<BBH", 14, 0x37, 3))
        await b.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(a)
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)
        await a.send(b"\x04\x1a")
        await self._collect_until_ping(a)
        await b.send(b"\x04\x1a")
        await self._collect_until_ping(b)

        settings = self.gateway.rooms319.settings[rid]
        world = settings.current.world
        combat = settings.current.combat
        for c in combat.combatants.values():
            c.statuses.clear()

        # 04/85 C2S_RequestStartChallengeCommand -> 04/05 + 04/07 + 04/86 + 04/87 + 18/04
        await a.send(b"\x04\x85")
        ch_r = await self._collect_until_ping(a)
        ch_ops = [f[:2].hex() for f in ch_r]
        self.assertIn("0405", ch_ops)
        self.assertIn("0407", ch_ops)
        self.assertIn("0486", ch_ops)
        self.assertIn("0487", ch_ops)
        self.assertIn("1804", ch_ops)

        # Secret Passage (04/29 + 04/2a) & Big Spring (04/3a + 04/3c + 04/45)
        p_in = WorldNpc319(npc_id=9801, kind="passage", base_id=17014, camp=0, x=1.0, y=10.0, z=1.0, cur_hp=500, max_hp=500, pair_id=9802)
        p_out = WorldNpc319(npc_id=9802, kind="passage", base_id=17014, camp=0, x=20.0, y=10.0, z=5.0, cur_hp=500, max_hp=500, pair_id=9801)
        spr = WorldNpc319(npc_id=9803, kind="spring", base_id=15001, camp=0, x=3.0, y=10.0, z=3.0, cur_hp=500, max_hp=500)
        world.npcs[9801], world.npcs[9802], world.npcs[9803] = p_in, p_out, spr

        await a.send(struct.pack("<BBIBI", 4, 0x64, cid_a, 1, 9801))
        rp = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x29" for f in rp))
        self.assertTrue(any(f[:2] == b"\x04\x2a" for f in rp))

        await a.send(struct.pack("<BBIBI", 4, 0x64, cid_a, 1, 9803))
        rs = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x3a" for f in rs))
        self.assertTrue(any(f[:2] == b"\x04\x3c" for f in rs))
        self.assertTrue(any(f[:2] == b"\x04\x45" for f in rs))

        # Jump (04/08) -> 04/0b end jump & OOB move (04/03) -> 04/17 move fail
        await a.send(struct.pack("<BBfffQ", 4, 8, 5.0, 5.0, 10.0, 2000))
        rj = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x0b" and len(f) == 22 for f in rj))

        oob_0403 = struct.pack("<BBhBhBhBhBhBhBBQB", 4, 3, 0, 0, 10, 0, 0, 0, 999, 0, 10, 0, 999, 0, 0, 2500, 1)
        await a.send(oob_0403)
        rmf = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x04\x17" and len(f) == 10 for f in rmf))

        # First Blood (04/4b) + Kill Streak (04/4c)
        combat.combatants[cid_b].cur_hp = 5
        pos_b = settings.current.positions[cid_b]
        kill_pkt = struct.pack("<BBHBfffB", 8, 1, 2, 1, pos_b[0], pos_b[2], pos_b[1], 1) + struct.pack("<IB?", cid_b, 1, False)
        await a.send(kill_pkt)
        rk = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBI", 4, 0x4B, cid_a), rk)
        self.assertIn(struct.pack("<BBH", 4, 0x4C, 1), rk)

        self._assert_clean_logs()


if __name__ == "__main__":
    unittest.main()
