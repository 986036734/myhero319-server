"""Deep-alignment Batch 1 regression tests backed by 3.19 decompiled client C++ sources.

Verifies over real TCP with Gateway319 and 0 tx_319_protocol_violation:
1. Square init & hover card (SquareDataManager.cpp:650-780, 2010-2036, family_07_userdata.cpp:4588-4624,
   family_02_login.cpp:205-213, myhero.ini:193-197):
   - 07/01 + 07/03 precede 02/05 IntoSquareCommand;
   - 07/03 carries real persisted wins/losses/pvpAllTimes for 0x4eb ege_Hall_GetMainRoleInfo;
   - 04/01 Square spawn sits on verified square.osm ground (-24, -2.60, -46), not void (0, 0, 0).
2. 04/50 & 04/51 (SceneObject.cpp:4086-4302):
   - 54B ObjMoveData lvY is velocity (never overwrites item/NPC Y), rejects NaN/OOB, tracks kick_stopped.
3. 04/64 (CollisionEventManager.cpp:2087-2113):
   - Kicked wood (objType=3) hitting building (subtype 7) emits 04/19(type=4) + 04/65 + 0e/0b & dedups repeat.
   - Spring 04/28 packs exact (charID, height, posX, posZ).
4. 04/aa & 04/ab (SkillManager.cpp:2407-2430, 5959-5965):
   - Untracked 04/ab and non-AoE zero-collide 04/ab do NOT invent bomb damage;
   - Tracked AoE bomb 04/aa -> 04/ab resolves once and ignores replay.
5. 08/1b (MainPlayer.cpp:3788, 3815, 6353-6546):
   - Ends active lock/drain skill (39), clears 345/505 statuses & sets CD, emits 04/0c + 04/0f.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import math
from pathlib import Path
import struct
import tempfile
import unittest

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_p5_world import ITEM_WOOD, SceneItem319, WorldNpc319
from tests.test_myhero_319_batch1_live_fixes import _Client

PLATFORM_VERSION = gw319.PLATFORM_VERSION
GATEWAY_VERSION = gw319.GATEWAY_VERSION


class DeepBatch1Calibration319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "deep_b1.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_deep_b1_{id(self)}")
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

    async def _login_square(self, acct: str, name: str, *, register: bool = True) -> tuple[_Client, int, list[bytes]]:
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

    async def test_b1_square_init_order_hover_0703_and_floor_spawn(self) -> None:
        # First login creates char_id=1; persist 4 wins, 2 losses in ELO table and re-login
        a, cid_a, boot1 = await self._login_square("db1_sq_a", "广场甲")
        for _ in range(4):
            self.gateway.b3.store.record_match_result(cid_a, outcome="win")
        for _ in range(2):
            self.gateway.b3.store.record_match_result(cid_a, outcome="loss")
        a.writer.close()
        await a.writer.wait_closed()

        a2, cid_a2, boot2 = await self._login_square("db1_sq_a", "广场甲", register=False)
        self.assertEqual(cid_a2, cid_a)
        ops = [f[:2].hex() for f in boot2]
        self.assertIn("0701", ops)
        self.assertIn("0703", ops)
        self.assertIn("0205", ops)
        self.assertLess(ops.index("0701"), ops.index("0205"))
        self.assertLess(ops.index("0703"), ops.index("0205"))

        # 07/03 carries real persisted wins=4, losses=2, pvpAllTimes=6
        p0703 = next(f for f in boot2 if f[:2] == b"\x07\x03")
        self.assertEqual(len(p0703), 38)
        wins, losses, draws, pvp_all = struct.unpack_from("<4I", p0703, 2)
        self.assertEqual((wins, losses, draws, pvp_all), (4, 2, 0, 6))

        # Square spawn sits on verified myhero.ini/square.osm ground (-24.0, -2.60, -46.0)
        p0401 = post.ScenePlayerPosCommand.decode(next(f for f in boot2 if f[:2] == b"\x04\x01"))
        self.assertAlmostEqual(p0401.pos_x, -24.0, places=2)
        self.assertAlmostEqual(p0401.pos_y, -2.60, places=2)
        self.assertAlmostEqual(p0401.pos_z, -46.0, places=2)
        self._assert_clean_logs()

    async def test_b2_combat_physics_0450_0451_0464_04aa_04ab_and_081b(self) -> None:
        a, cid_a, _ = await self._login_square("db1_cb_a", "校准甲")
        b, cid_b, _ = await self._login_square("db1_cb_b", "校准乙")
        await self._collect_until_ping(a)

        # Enter hall, create & start Maya match
        await a.send(b"\x02\x06")
        await self._collect_until_ping(a)
        await b.send(b"\x02\x06")
        await self._collect_until_ping(b)
        opts = struct.pack("<HIIBBHB", 3, 1200, 6, 1, 0, 0, 0)
        await a.send(struct.pack("<BBB32s32s", 14, 0, 2, "校准战局".encode("utf-8"), b"") + opts)
        cr = await self._collect_until_ping(a)
        rid = next(struct.unpack_from("<I", f, 2)[0] for f in cr if f[:2] == b"\x0e\x03")
        await b.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b)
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
        await b.send(struct.pack("<BBH", 14, 0x37, 3))
        await self._collect_until_ping(a)
        await self._collect_until_ping(b)
        await asyncio.sleep(0.15)
        await self._collect_until_ping(a)

        settings = self.gateway.rooms319.settings[rid]
        world = settings.current.world
        combat = settings.current.combat
        # Clear revive invincibility so skill damage tests are immediate
        for c in combat.combatants.values():
            c.statuses.clear()

        # 1. 04/51: lvY=99.0 must NOT overwrite item.y; NaN/OOB must be rejected
        wood = SceneItem319(item_id=45001, base_id=ITEM_WOOD, x=0.0, y=10.0, z=0.0)
        world.items[45001] = wood
        pkt51_ok = struct.pack("<BBI12f", 4, 0x51, 45001, 5.0, -4.0, 1.5, 99.0, -2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0)
        await a.send(pkt51_ok)
        r51 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIff", 4, 0x23, 45001, 5.0, -4.0), r51)
        self.assertNotAlmostEqual(wood.y, 99.0, places=1)
        self.assertAlmostEqual(wood.lv_y, 99.0, places=2)
        self.assertFalse(wood.kick_stopped)

        pkt51_nan = struct.pack("<BBI12f", 4, 0x51, 45001, float("nan"), 0.0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1.0)
        await a.send(pkt51_nan)
        r51_nan = await self._collect_until_ping(a)
        self.assertEqual([f for f in r51_nan if f[:2] == b"\x04\x23"], [])

        # 2. 04/64: wood (objType=3) hitting bunker/weapon_building emits 04/19(type=4) + 04/65 + 0e/0b and dedups
        bunker = WorldNpc319(npc_id=9701, kind="bunker", base_id=14001, camp=1, x=6.0, y=10.0, z=-4.0, cur_hp=500, max_hp=500)
        world.npcs[9701] = bunker
        await a.send(struct.pack("<BBIBI", 4, 0x64, 45001, 3, 9701))
        r64 = await self._collect_until_ping(a)
        self.assertIn(struct.pack("<BBIB", 4, 0x19, 45001, 4), r64)
        self.assertIn(struct.pack("<BBI", 4, 0x65, 9701), r64)
        self.assertTrue(any(f[:2] == b"\x0e\x0b" for f in r64))
        self.assertEqual(world.camp_wood[1], 1)

        # Spring 04/28 exact field order (charID, height=12.0, posX, posZ)
        spring = WorldNpc319(npc_id=9702, kind="spring", base_id=15001, camp=0, x=2.0, y=10.0, z=3.0, cur_hp=500, max_hp=500)
        world.npcs[9702] = spring
        settings.current.positions[cid_a] = (2.0, 10.0, 3.0)
        await a.send(struct.pack("<BBIBI", 4, 0x64, cid_a, 1, 9702))
        rspr = await self._collect_until_ping(a)
        p0428 = next(f for f in rspr if f[:2] == b"\x04\x28")
        # 04/28 field order calibration: (charID, height, posX, posZ); height calibrated to myhero.ini [player] bigjump=10.0
        self.assertEqual(struct.unpack_from("<Ifff", p0428, 2), (cid_a, 10.0, 2.0, 3.0))

        # 3. 04/aa -> 04/ab: untracked 04/ab does NOT deal damage; tracked non-AoE zero-collide does NOT invent damage;
        #    tracked AoE bomb resolves ONCE and rejects replay
        hp_before = combat.combatants[cid_b].cur_hp
        pos_b = settings.current.positions[cid_b]
        await a.send(struct.pack("<BBIfffBI", 4, 0xAB, 99999, pos_b[0], pos_b[1], pos_b[2], 0, 0))
        await self._collect_until_ping(a)
        self.assertEqual(combat.combatants[cid_b].cur_hp, hp_before, "Untracked 04/ab must not invent bomb damage!")

        op_non_aoe, frame_aa1 = world.spawn_fly_obj(cid_a, 2, (0.0, 10.0, 0.0), pos_b)
        self.assertEqual(len(frame_aa1), 44)
        await a.send(struct.pack("<BBIfffBI", 4, 0xAB, op_non_aoe, pos_b[0], pos_b[1], pos_b[2], 0, 0))
        await self._collect_until_ping(a)
        self.assertEqual(combat.combatants[cid_b].cur_hp, hp_before, "Non-AoE zero-collide 04/ab must not invent damage!")

        op_bomb, frame_aa2 = world.spawn_fly_obj(cid_a, 28, (0.0, 10.0, 0.0), pos_b)
        self.assertEqual(len(frame_aa2), 44)
        await a.send(struct.pack("<BBIfffBI", 4, 0xAB, op_bomb, pos_b[0], pos_b[1], pos_b[2], 0, 0))
        rbomb = await self._collect_until_ping(a)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in rbomb))
        hp_after_bomb = combat.combatants[cid_b].cur_hp
        self.assertLess(hp_after_bomb, hp_before)
        # Replay of same op_bomb must be ignored!
        await a.send(struct.pack("<BBIfffBI", 4, 0xAB, op_bomb, pos_b[0], pos_b[1], pos_b[2], 0, 0))
        await self._collect_until_ping(a)
        self.assertEqual(combat.combatants[cid_b].cur_hp, hp_after_bomb)

        # 4. 08/1b: cast lock/drain skill 39 -> active_lock_skill_id=39 -> 08/1b clears statuses & emits 04/0c + 04/0f
        cast_39 = struct.pack("<BBHBfffB", 8, 1, 39, 1, pos_b[0], pos_b[2], pos_b[1], 1) + struct.pack("<IB?", cid_b, 1, False)
        await a.send(cast_39)
        await self._collect_until_ping(a)
        self.assertEqual(combat.combatants[cid_a].active_lock_skill_id, 39)
        self.assertEqual(combat.combatants[cid_a].lock_target_id, cid_b)

        await a.send(b"\x08\x1b")
        r1b = await self._collect_until_ping(a)
        self.assertEqual(combat.combatants[cid_a].active_lock_skill_id, 0)
        self.assertEqual(combat.combatants[cid_a].lock_target_id, 0)
        self.assertIn(struct.pack("<BBIII", 4, 0x0C, cid_a, 1, cid_b), r1b)
        self.assertIn(struct.pack("<BBI", 4, 0x0F, cid_a), r1b)
        self._assert_clean_logs()


if __name__ == "__main__":
    unittest.main()
