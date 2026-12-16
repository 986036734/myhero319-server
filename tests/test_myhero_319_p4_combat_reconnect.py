"""P4 3.19 Battle Combat, Profession Skills/Buffs & Battle Disconnect/Reconnect (FLT-04) tests.

Strictly 3.19 wire formats (`08/*`, `07/02`, `04/15`, `04/4d`, `02/14`, `0e/39`, `0e/3a`, `0e/77`)
and 3.19 `SkillBase.tbl32` / `StatusBase.tbl32` / `ProfessionLevel.tbl32`.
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
import time
import unittest

from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, PLATFORM_VERSION, ZONE_ID, Gateway319
from server.myhero_319_p4_combat import STATUS_DRAIN_A, STATUS_DRAIN_B, STATUS_FARMER_STUN, STATUS_SHIELD_WALL_1
from tests.test_myhero_319_gateway import Wire as _Client


class P4CombatReconnect319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p4.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p4_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(
            self.db, 0, 0, self.logger, acceptance=True, initial_level=30, push_p2_on_login=True,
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

    async def _login_select(self, account: str, char_name: str, *, create_if_missing: bool = True):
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
        return c2, cid

    async def _collect_until_ping(self, cli: _Client) -> list[bytes]:
        await cli.send(b"\x00\x01")
        out = []
        while True:
            f = await cli.receive()
            if f == b"\x00\x01":
                return out
            out.append(f)

    async def _start_two_player_battle(self):
        a_cli, a_id = await self._login_select("p4_a", "战斗甲")
        while (await a_cli.receive()) != b"\x02\x0d\x01":
            pass
        await a_cli.send(b"\x04\x1a")

        b_cli, b_id = await self._login_select("p4_b", "战斗乙")
        while (await b_cli.receive()) != b"\x02\x0d\x01":
            pass
        await b_cli.send(b"\x04\x1a")

        # Enter Hall, create 503 room, join, ready, start, load complete
        await a_cli.send(b"\x02\x06")
        await self._collect_until_ping(a_cli)
        await b_cli.send(b"\x02\x06")
        await self._collect_until_ping(b_cli)

        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "战斗房".encode("utf-8"), b"") + opts_503)
        a_prep = await self._collect_until_ping(a_cli)
        rid, = struct.unpack_from("<I", a_prep[0], 2)
        await a_cli.send(b"\x04\x1a")
        await b_cli.receive()  # hall refresh

        await b_cli.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await self._collect_until_ping(b_cli)
        await b_cli.send(b"\x04\x1a")
        await asyncio.sleep(0.15)
        a_join = await self._collect_until_ping(a_cli)  # 0e/29 + 04/01 + 04/24 guest joined
        self.assertTrue(any(f[:2] == b"\x0e\x29" for f in a_join))

        await b_cli.send(b"\x0e\x1b")
        await self._collect_until_ping(b_cli)
        await asyncio.sleep(0.15)
        a_ready = await self._collect_until_ping(a_cli)  # 0e/1f ready
        self.assertTrue(any(f[:2] == b"\x0e\x1f" for f in a_ready))

        await a_cli.send(b"\x0e\x17")
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x33")
        self.assertEqual((await b_cli.receive())[:2], b"\x0e\x33")

        await a_cli.send(struct.pack("<BBH", 14, 0x37, 503))
        await b_cli.send(struct.pack("<BBH", 14, 0x37, 503))
        while (await a_cli.receive()) != b"\x02\x0d\x01":
            pass
        while (await b_cli.receive()) != b"\x02\x0d\x01":
            pass
        await a_cli.send(b"\x04\x1a")
        await b_cli.send(b"\x04\x1a")
        await self._collect_until_ping(a_cli)
        await self._collect_until_ping(b_cli)
        return a_cli, a_id, b_cli, b_id, rid

    def _assert_no_protocol_violations(self):
        self.assertNotIn("tx_319_protocol_violation", self.log_buf.getvalue())

    async def test_p4_01_shield_hammer_burn_drain_bomb_tree_and_prof_toggle(self):
        a_cli, a_id, b_cli, b_id, rid = await self._start_two_player_battle()
        combat = self.gateway.rooms319.settings[rid].current.combat
        # Seed deterministic RNG so Skill 2's 70% stun always procs in test
        combat.rng.seed(1)

        # 1. Warrior shield up (08/29 -> 08/2b + 08/12 status 378) reduces Skill 3 damage
        await b_cli.send(b"\x08\x29")
        b_sh = await self._collect_until_ping(b_cli)
        self.assertEqual([f[:2].hex() for f in b_sh], ["082b", "0812"])
        self.assertEqual(struct.unpack_from("<H", b_sh[1], 7)[0], STATUS_SHIELD_WALL_1)
        await a_cli.receive()
        await a_cli.receive()

        # 18B 08/01 + 6B defencer (B)
        atk_shielded = struct.pack("<BBHBfffB", 8, 1, 3, 1, 0.0, 0.0, 0.0, 1) + struct.pack("<IB?", b_id, 1, True)
        await a_cli.send(atk_shielded)
        res_sh = await self._collect_until_ping(a_cli)
        self.assertEqual(res_sh[0][:2], b"\x08\x02")
        blocked_flag, dmg_shielded = struct.unpack_from("<?I", res_sh[0], 25)
        self.assertTrue(blocked_flag)
        await self._collect_until_ping(b_cli)

        # Shield down (08/2a -> 08/2c + 08/09) -> unshielded hit deals strictly more damage
        await b_cli.send(b"\x08\x2a")
        await self._collect_until_ping(b_cli)
        await a_cli.receive()  # 08/2c
        await a_cli.receive()  # 08/09
        await a_cli.send(atk_shielded)
        res_un = await self._collect_until_ping(a_cli)
        down2 = next(f for f in res_un if f[:2] == b"\x08\x02")
        blocked2, dmg_unshielded = struct.unpack_from("<?I", down2, 25)
        self.assertFalse(blocked2)
        self.assertGreater(dmg_unshielded, dmg_shielded)
        await self._collect_until_ping(b_cli)

        # 2. Farmer hammer (Skill 2) -> status 346 stun
        atk_hammer = struct.pack("<BBHBfffB", 8, 1, 2, 1, 0.0, 0.0, 0.0, 1) + struct.pack("<IB?", b_id, 1, False)
        await a_cli.send(atk_hammer)
        res_hm = await self._collect_until_ping(a_cli)
        status_ids = [struct.unpack_from("<H", f, 7)[0] for f in res_hm if f[:2] == b"\x08\x12"]
        self.assertIn(STATUS_FARMER_STUN, status_ids)
        await self._collect_until_ping(b_cli)

        # 3. Fire staff (Skill 5) -> burn status 303 + DOT tick reduces HP
        atk_fire = struct.pack("<BBHBfffB", 8, 1, 5, 1, 0.0, 0.0, 0.0, 1) + struct.pack("<IB?", b_id, 1, False)
        await a_cli.send(atk_fire)
        res_fi = await self._collect_until_ping(a_cli)
        hp_after_hit = combat.combatants[b_id].cur_hp
        bc_dot, _ = combat.tick(now=time.monotonic() + 1.5)
        self.assertLess(combat.combatants[b_id].cur_hp, hp_after_hit)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in bc_dot))
        await self._collect_until_ping(b_cli)

        # 4. Dark Priest drain (Skill 23) -> paired 345 + 505 & attacker healed
        combat.combatants[a_id].cur_hp = 50
        atk_drain = struct.pack("<BBHBfffB", 8, 1, 23, 1, 0.0, 0.0, 0.0, 1) + struct.pack("<IB?", b_id, 1, False)
        await a_cli.send(atk_drain)
        res_dr = await self._collect_until_ping(a_cli)
        dr_statuses = [struct.unpack_from("<H", f, 7)[0] for f in res_dr if f[:2] == b"\x08\x12"]
        self.assertIn(STATUS_DRAIN_A, dr_statuses)
        self.assertIn(STATUS_DRAIN_B, dr_statuses)
        self.assertGreater(combat.combatants[a_id].cur_hp, 50)
        await self._collect_until_ping(b_cli)

        # 5. Bomb fly-effect (08/18 Skill 28) -> broadcasts 08/19 + AoE explosion 08/02!
        combat.combatants[b_id].cur_hp = 100
        bx, by, bz = self.gateway.rooms319.settings[rid].current.positions[b_id]
        fly_bomb = struct.pack("<BBHB?Bffffff", 8, 0x18, 28, 1, True, 1, 0.0, 10.0, 0.0, bx, by, bz)
        await a_cli.send(fly_bomb)
        res_bm = await self._collect_until_ping(a_cli)
        self.assertIn("0819", [f[:2].hex() for f in res_bm])
        self.assertIn("0802", [f[:2].hex() for f in res_bm])
        self.assertLess(combat.combatants[b_id].cur_hp, 100)
        await self._collect_until_ping(b_cli)

        # 6. Tree transform (08/26 / 08/27) & Profession switch (08/1c)
        await a_cli.send(b"\x08\x26")
        self.assertEqual((await self._collect_until_ping(a_cli))[0][:2], b"\x08\x12")
        await a_cli.send(b"\x08\x27")
        self.assertEqual((await self._collect_until_ping(a_cli))[0][:2], b"\x08\x09")
        combat.combatants[a_id].apply_profession(3, 1, keep_ratio=False)
        await a_cli.send(b"\x08\x1c")
        res_pr = await self._collect_until_ping(a_cli)
        self.assertEqual([f[:2].hex() for f in res_pr], ["0702", "0803"])
        self.assertEqual(combat.combatants[a_id].prof_level, 2)
        self._assert_no_protocol_violations()

    async def test_p4_02_battle_disconnect_reconnect_flt04_and_killme_relive(self):
        a_cli, a_id, b_cli, b_id, rid = await self._start_two_player_battle()
        combat = self.gateway.rooms319.settings[rid].current.combat
        combat.combatants[b_id].cur_hp = 63

        # 1. B unexpectedly drops TCP mid-battle -> A receives 0e/39 offline protect; seat & HP preserved!
        b_cli.writer.close()
        self.assertEqual(await a_cli.receive(), struct.pack("<BBI", 14, 0x39, b_id))
        self.assertIn(b_id, self.gateway.rooms319.settings[rid].current.offline_protected)

        # 2. B reconnects -> receives 02/14(True) + 0e/3a(b_id) + 0e/33(LoadRoom); A receives 0e/3a(b_id)
        b_re, b_id2 = await self._login_select("p4_b", "战斗乙", create_if_missing=False)
        self.assertEqual(b_id2, b_id)
        re_frames = [await b_re.receive() for _ in range(6)]
        self.assertEqual([f[:2].hex() for f in re_frames], ["0701", "0703", "1503", "0214", "0e3a", "0e33"])
        self.assertEqual(await a_cli.receive(), struct.pack("<BBI", 14, 0x3A, b_id))

        # B finishes loading (0e/37) -> returns directly to BATTLE with preserved HP=63!
        await b_re.send(struct.pack("<BBH", 14, 0x37, 503))
        snap = []
        while True:
            f = await b_re.receive()
            snap.append(f)
            if f == b"\x02\x0d\x01":
                break
        hp_frames = [f for f in snap if f[:2] == b"\x07\x02" and struct.unpack_from("<I", f, 2)[0] == b_id]
        self.assertEqual(len(hp_frames), 1)
        self.assertEqual(struct.unpack_from("<I", hp_frames[0], 10)[0], 63)

        # 3. Kill-me (0e/77) -> die + relive options -> early relive (08/05) rejected -> after countdown relive restores full HP
        await b_re.send(b"\x0e\x77")
        die_res = await self._collect_until_ping(b_re)
        self.assertIn("0415", [f[:2].hex() for f in die_res])
        self.assertIn("080c", [f[:2].hex() for f in die_res])
        self.assertFalse(combat.combatants[b_id].alive)

        # Early manual 08/05 before dead_until must NOT skip countdown!
        await b_re.send(struct.pack("<BBB", 8, 5, 1))
        early_res = await self._collect_until_ping(b_re)
        self.assertFalse(combat.combatants[b_id].alive)
        self.assertNotIn("0809", [f[:2].hex() for f in early_res])

        # Once countdown completes, manual 08/05 revives with full HP
        combat.combatants[b_id].dead_until = time.monotonic() - 0.1
        await b_re.send(struct.pack("<BBB", 8, 5, 1))
        rel_res = await self._collect_until_ping(b_re)
        self.assertIn("0809", [f[:2].hex() for f in rel_res])
        self.assertIn("0702", [f[:2].hex() for f in rel_res])
        self.assertTrue(combat.combatants[b_id].alive)
        self.assertEqual(combat.combatants[b_id].cur_hp, combat.combatants[b_id].max_hp)
        self._assert_no_protocol_violations()


if __name__ == "__main__":
    unittest.main()
