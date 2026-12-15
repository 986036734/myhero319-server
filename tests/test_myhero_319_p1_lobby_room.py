"""P1 Lobby/Square & Multi-Account Room verification suite for 3.19 primary line.

Scope (P1 ONLY — no battle entry, no shop, no VIP, no 2013 rule borrowing):
  Test Account -> Square/Hall -> Room List -> Create/Join/SetMap -> Rejections -> Exit/Disconnect/Reconnect -> Restart Persistence

Explicit evidence separation:
- Wire formats & opcodes follow 3.19 EngineCore.dll / myhero_319_protocol_spec.json (EV-0006, EV-0008, EV-0010..0012, EV-0035, EV-0037).
- Reconnect stale-session eviction, server-restart persistence, and non-host rejection details without official PCAP are explicitly
  labelled as reconstructed stability tests, NOT claimed as proven original server rules.
- Automated passes here are self-written test client passes, NOT real MyHeroes.exe verification.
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

from server import myhero_gateway as gw
from server import myhero_postauth_codec as post
from server.myhero_319_gateway import GATEWAY_VERSION, PLATFORM_VERSION, ZONE_ID, Gateway319
from tests.test_myhero_319_gateway import Wire as _Client


def _encode_fixed24(value: float) -> bytes:
    integer = int(value // 1)
    fraction = int(round((value - integer) * 255))
    if fraction == 255:
        integer += 1
        fraction = 0
    return struct.pack("<hB", integer, fraction)


def _move_30b(x1: float, y1: float, z1: float, x2: float, y2: float, z2: float, yaw: int = 64, ts_ms: int = 1000) -> bytes:
    """3.19 C2S 04/03 (30B) C2S_RequestMoveUserCommand (EV-0035)."""
    return (
        b"\x04\x03"
        + _encode_fixed24(x1) + _encode_fixed24(y1) + _encode_fixed24(z1)
        + _encode_fixed24(x2) + _encode_fixed24(y2) + _encode_fixed24(z2)
        + struct.pack("<BQB", yaw, ts_ms, 0)
    )


class P1LobbyRoom319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "p1.sqlite3"
        self.log_buf = io.StringIO()
        self.logger = logging.getLogger(f"test_p1_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = logging.StreamHandler(self.log_buf)
        self.logger.addHandler(self.handler)
        self.gateway = Gateway319(self.db, 0, 0, self.logger, acceptance=True)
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

    def _register(self, account: str, password: str = "Pass319!"):
        self.gateway.account_store.register(account, password)

    async def _login_to_square(self, account: str, char_name: str, *, password: str = "Pass319!",
                               native_31b: bool = True, create_if_missing: bool = True) -> tuple[_Client, bytes]:
        md5_hex = hashlib.md5(password.encode("ascii")).hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii") if native_31b else md5_hex.encode("ascii")
        login_req = (
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring(account, 48, encoding="ascii")
            + pwd_slot
        )
        c1 = await self._connect_game()
        redir = await c1.ask(login_req)
        self.assertEqual((redir[:2], len(redir)), (b"\x01\x03", 116))
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c1.writer.close()

        c2 = await self._connect_game()
        auth_req = struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii")
        auth_ok = await c2.ask(auth_req)
        self.assertEqual((auth_ok[:2], len(auth_ok)), (b"\x02\x03", 10))

        clist = await c2.ask(b"\x03\x0a")
        if clist == b"\x03\x01\x00" and create_if_missing:
            name_req = b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8")
            name_res = await c2.ask(name_req)
            self.assertEqual(name_res, post.SetRoleNameResponse(1, 1).encode())
            cre_res = await c2.ask(b"\x03\x02\x01")
            self.assertEqual(cre_res, post.CreateCharResponse(post.CreateCharStatus.OK).encode())
            clist = await c2.ask(b"\x03\x0a")

        self.assertEqual(clist[:3], b"\x03\x01\x01")
        char_id_bytes = clist[3:7]
        await c2.send(b"\x03\x06" + char_id_bytes)
        # Receive: 07/01 main_char, 07/03 stats, 15/03 wallet, 02/05 enter square, 04/01 actor, 02/0d(1) sync finish
        frames = [await c2.receive() for _ in range(6)]
        self.assertEqual([f[:2] for f in frames], [b"\x07\x01", b"\x07\x03", b"\x15\x03", b"\x02\x05", b"\x04\x01", b"\x02\x0d"])
        self.assertEqual(frames[5], b"\x02\x0d\x01")
        await c2.send(b"\x04\x1a")
        return c2, char_id_bytes

    async def _enter_hall(self, cli: _Client) -> bytes:
        await cli.send(b"\x02\x06")
        into_hall = await cli.receive()
        listing = await cli.receive()
        sync_end = await cli.receive()
        self.assertEqual(into_hall, b"\x02\x07\x01")
        self.assertEqual(listing[:2], b"\x0e\x06")
        self.assertEqual(sync_end, b"\x02\x0d\x00")
        return listing

    async def _read_prepare_snapshot(self, cli: _Client) -> tuple[bytes, bytes]:
        info, scene, roster, actor, end = [await cli.receive() for _ in range(5)]
        self.assertEqual((info[:2], len(info)), (b"\x0e\x03", 43))
        self.assertEqual((scene[:4], len(scene)), (b"\x04\x14\xc9\x00", 14))
        self.assertEqual(roster[:2], b"\x0e\x2a")
        self.assertEqual((actor[:2], end), (b"\x04\x01", b"\x02\x0d\x01"))
        await cli.send(b"\x04\x1a")
        return info[2:6], roster

    async def _assert_no_frame(self, cli: _Client, timeout: float = 0.2):
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(cli.receive(), timeout=timeout)

    def _assert_zero_tx_protocol_violations(self):
        logs = self.log_buf.getvalue()
        self.assertNotIn("tx_319_protocol_violation", logs)

    async def test_p1_01_failed_auth_and_unselected_char_never_marked_online(self):
        self._register("p1alpha")
        # 1. Wrong password on 01/01 -> rejected with 01/02(4), subsequent 02/06 ignored
        bad = await self._connect_game()
        wrong_pwd = ("0" * 31 + "\0").encode("ascii")
        res = await bad.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring("p1alpha", 48, encoding="ascii")
            + wrong_pwd
        )
        self.assertEqual(res, b"\x01\x02\x04")
        await bad.send(b"\x02\x06")
        await self._assert_no_frame(bad)
        self.assertEqual(self.gateway.rooms319.lobby, set())
        self.assertEqual(self.gateway.rooms319.members, {})

        # 2. Invalid ticket on 02/01 -> rejected with 02/02(1), not online
        bad_gw = await self._connect_game()
        res2 = await bad_gw.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring("bogus", 48, encoding="ascii"))
        self.assertEqual(res2, b"\x02\x02\x01")
        await bad_gw.send(b"\x02\x06")
        await self._assert_no_frame(bad_gw)
        self.assertEqual(self.gateway.rooms319.lobby, set())

        # 3. Authenticated via 02/01 but BEFORE 03/06 SelectCharacter -> 02/06 ignored, never in lobby
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        c_login = await self._connect_game()
        redir = await c_login.ask(
            struct.pack("<BBIHH", 1, 1, PLATFORM_VERSION, 0, ZONE_ID)
            + post.encode_fixed_cstring("p1alpha", 48, encoding="ascii")
            + (md5_hex[:31] + "\0").encode("ascii")
        )
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        c_gw = await self._connect_game()
        await c_gw.ask(struct.pack("<BBI", 2, 1, GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        await c_gw.send(b"\x02\x06")
        await self._assert_no_frame(c_gw)
        self.assertEqual(self.gateway.rooms319.lobby, set())
        self.assertEqual(self.gateway.rooms319.members, {})
        self._assert_zero_tx_protocol_violations()

    async def test_p1_02_dual_account_create_join_unsolicited_push_setmap_and_room2_isolation(self):
        for acc in ("p1host", "p1guest", "p1obs_rm2", "p1obs_hall"):
            self._register(acc)

        a_cli, a_id = await self._login_to_square("p1host", "房主甲")
        b_cli, b_id = await self._login_to_square("p1guest", "访客乙")
        c_cli, c_id = await self._login_to_square("p1obs_rm2", "旁观丙")
        d_cli, _ = await self._login_to_square("p1obs_hall", "大厅丁")

        await self._enter_hall(a_cli)
        await self._enter_hall(b_cli)
        await self._enter_hall(c_cli)
        await self._enter_hall(d_cli)

        # A creates Room 1 (map=503 huangjincheng, mode=8, cap=6, password=p1pw)
        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "一室测试".encode("utf8"), b"p1pw") + opts_503)
        rid1, _ = await self._read_prepare_snapshot(a_cli)

        # B, C, D in Hall automatically receive 0e/06 push without clicking/refreshing
        for viewer in (b_cli, c_cli, d_cli):
            lst = await viewer.receive()
            self.assertEqual(lst[:6], b"\x0e\x06\x02\x00\x01\x00")
            self.assertNotIn(b"p1pw", lst)

        # C creates independent Room 2 (map=507 bingxuejingjichang, mode=8, cap=6, no password)
        opts_507 = struct.pack("<HIIBBHB", 507, 600, 6, 8, 0, 50, 0)
        await c_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "二室对照".encode("utf8"), b"") + opts_507)
        rid2, _ = await self._read_prepare_snapshot(c_cli)
        self.assertNotEqual(rid1, rid2)
        # B and D in Hall receive 2-room listing push
        for viewer in (b_cli, d_cli):
            lst = await viewer.receive()
            self.assertEqual(lst[:6], b"\x0e\x06\x02\x00\x02\x00")

        # B joins Room 1 -> A (without clicking/refreshing!) receives unsolicited 0e/29 push
        await b_cli.send(b"\x0e\x02" + rid1 + b"\x04p1pw")
        _, b_roster = await self._read_prepare_snapshot(b_cli)
        self.assertEqual(b_roster[19], 2)  # 2 players in Room 1
        a_push = await a_cli.receive()
        self.assertEqual((a_push[:2], len(a_push)), (b"\x0e\x29", 120))
        self.assertEqual(a_push[2:6], b_id)

        # D in Hall receives updated 0e/06; C in Room 2 receives ZERO packets from Room 1!
        d_lst = await d_cli.receive()
        self.assertEqual(d_lst[:6], b"\x0e\x06\x02\x00\x02\x00")
        await self._assert_no_frame(c_cli)

        # Verify server membership state consistency
        rm1 = self.gateway.rooms319.registry.get_room(struct.unpack("<I", rid1)[0])
        self.assertEqual([p.char_id for p in rm1.players], [struct.unpack("<I", a_id)[0], struct.unpack("<I", b_id)[0]])
        self.assertEqual(rm1.host_char_id, struct.unpack("<I", a_id)[0])

        # FLT-01 P1 subset (04/03 30B prepare-room move) & FLT-02 P1 subset (04/47 3B turn)
        move_pkt = _move_30b(7.0, 16.8, 20.0, 8.5, 16.8, 20.5)
        b_echo = await b_cli.ask(move_pkt)
        self.assertEqual((b_echo[:2], len(b_echo), b_echo[2:6]), (b"\x04\x04", 33, b_id))
        a_move = await a_cli.receive()
        self.assertEqual(a_move, b_echo)
        await b_cli.send(b"\x04\x47\x2a")
        a_turn = await a_cli.receive()
        self.assertEqual(a_turn, b"\x04\x48" + b_id + b"\x2a")
        # Neither C (Room 2) nor D (Hall) receives Room 1 movement/turn
        await self._assert_no_frame(c_cli)
        await self._assert_no_frame(d_cli)

        # B readies (0e/1b -> 0e/1f), then Non-host B tries 0e/11 SetMap (MUST be rejected!)
        self.assertEqual(await b_cli.ask(b"\x0e\x1b"), b"\x0e\x1f" + b_id)
        self.assertEqual(await a_cli.receive(), b"\x0e\x1f" + b_id)
        await b_cli.send(b"\x0e\x11" + opts_507)
        await self._assert_no_frame(b_cli)
        await self._assert_no_frame(a_cli)
        self.assertEqual(self.gateway.rooms319.registry.get_room(rm1.room_id).map_id, 503)

        # FLT-02 L2913: Host A changes Room 1 map 503 -> 507 via 0e/11 -> 0e/12 + 0e/21 (clears B ready)
        await a_cli.send(b"\x0e\x11" + opts_507)
        self.assertEqual(await a_cli.receive(), b"\x0e\x12" + opts_507)
        self.assertEqual(await a_cli.receive(), b"\x0e\x21" + b_id)
        self.assertEqual(await b_cli.receive(), b"\x0e\x12" + opts_507)
        self.assertEqual(await b_cli.receive(), b"\x0e\x21" + b_id)
        self.assertEqual(self.gateway.rooms319.registry.get_room(rm1.room_id).map_id, 507)
        # Hall viewer D gets refreshed 0e/06; Room 2 observer C gets ZERO packets!
        d_lst2 = await d_cli.receive()
        self.assertEqual(d_lst2[:2], b"\x0e\x06")
        await self._assert_no_frame(c_cli)
        self._assert_zero_tx_protocol_violations()

    async def test_p1_03_join_rejections_leave_no_ghost_members_or_leaked_notices(self):
        for acc in ("p1rj_a", "p1rj_b", "p1rj_c", "p1rj_d"):
            self._register(acc)
        a_cli, a_id = await self._login_to_square("p1rj_a", "拒入甲")
        b_cli, b_id = await self._login_to_square("p1rj_b", "拒入乙")
        c_cli, c_id = await self._login_to_square("p1rj_c", "满员丙")
        d_cli, _ = await self._login_to_square("p1rj_d", "二房丁")

        # Upgrade A and C to level 13 so we can create a real 3.19 cap=2 room (map=1 miwusenlin, mode=1, cap=2)
        for acc in ("p1rj_a", "p1rj_b", "p1rj_c"):
            self.gateway.level_store.set_for_account(acc, 13, max_level=200)
        # Re-login A, B, C so cached character levels reflect 13
        a_cli.writer.close(); b_cli.writer.close(); c_cli.writer.close()
        a_cli, a_id = await self._login_to_square("p1rj_a", "拒入甲", create_if_missing=False)
        b_cli, b_id = await self._login_to_square("p1rj_b", "拒入乙", create_if_missing=False)
        c_cli, c_id = await self._login_to_square("p1rj_c", "满员丙", create_if_missing=False)

        await self._enter_hall(a_cli)
        await self._enter_hall(b_cli)
        await self._enter_hall(c_cli)
        await self._enter_hall(d_cli)

        opts_cap2 = struct.pack("<HIIBBHB", 1, 600, 2, 1, 0, 0, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "二人满房".encode("utf8"), b"sec") + opts_cap2)
        rid1, _ = await self._read_prepare_snapshot(a_cli)
        for v in (b_cli, c_cli, d_cli):
            await v.receive()  # consume 0e/06

        # D creates Room 2 as unrelated observer
        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await d_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "无关二房".encode("utf8"), b"") + opts_503)
        await self._read_prepare_snapshot(d_cli)
        for v in (b_cli, c_cli):
            await v.receive()

        # 1. Nonexistent room -> 0e/04 code 1
        fake_rid = struct.pack("<I", 99999)
        self.assertEqual(await b_cli.ask(b"\x0e\x02" + fake_rid + b"\x00"), b"\x0e\x04" + fake_rid + b"\x01")
        # 2. Empty password -> 0e/04 code 3
        self.assertEqual(await b_cli.ask(b"\x0e\x02" + rid1 + b"\x00"), b"\x0e\x04" + rid1 + b"\x03")
        # 3. Wrong password -> 0e/04 code 4
        self.assertEqual(await b_cli.ask(b"\x0e\x02" + rid1 + b"\x03bad"), b"\x0e\x04" + rid1 + b"\x04")

        # C legitimately fills slot 2/2 of Room 1
        await c_cli.send(b"\x0e\x02" + rid1 + b"\x03sec")
        await self._read_prepare_snapshot(c_cli)
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")
        await b_cli.receive()  # updated 0e/06

        # 4. Full room (2/2) with CORRECT password -> 0e/04 code 2
        self.assertEqual(await b_cli.ask(b"\x0e\x02" + rid1 + b"\x03sec"), b"\x0e\x04" + rid1 + b"\x02")

        # Verify ZERO ghost membership for B and ZERO leaked packets to A, C, or D
        b_cid = struct.unpack("<I", b_id)[0]
        self.assertNotIn(b_cid, self.gateway.rooms319.members)
        self.assertIsNone(self.gateway.rooms319.registry.room_for_character(b_cid))
        self.assertNotIn(b_cid, self.gateway.rooms319.settings[struct.unpack("<I", rid1)[0]].camps)
        await self._assert_no_frame(a_cli)
        await self._assert_no_frame(c_cli)
        await self._assert_no_frame(d_cli)
        self._assert_zero_tx_protocol_violations()

    async def test_p1_04_exit_disconnect_stale_reconnect_eviction_and_restart_persistence(self):
        for acc in ("p1st_a", "p1st_b", "p1st_c"):
            self._register(acc)
        a_cli, a_id = await self._login_to_square("p1st_a", "重连甲")
        b_cli, b_id = await self._login_to_square("p1st_b", "重连乙")
        c_cli, _ = await self._login_to_square("p1st_c", "大厅丙")

        await self._enter_hall(a_cli)
        await self._enter_hall(b_cli)
        await self._enter_hall(c_cli)

        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 6, 8, 0, 50, 0)
        await a_cli.send(struct.pack("<BBB32s32s", 14, 0, 2, "重连测试".encode("utf8"), b"") + opts_503)
        rid1, _ = await self._read_prepare_snapshot(a_cli)
        await b_cli.receive(); await c_cli.receive()

        # B joins Room 1
        await b_cli.send(b"\x0e\x02" + rid1 + b"\x00")
        await self._read_prepare_snapshot(b_cli)
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")
        await c_cli.receive()

        # 1. B exits cleanly to Hall (02/06) -> A gets 0e/2e(B), C gets updated 0e/06
        await self._enter_hall(b_cli)
        self.assertEqual(await a_cli.receive(), b"\x0e\x2e" + b_id)
        await c_cli.receive()
        self.assertNotIn(struct.unpack("<I", b_id)[0], self.gateway.rooms319.members)

        # 2. B rejoins, then A voluntarily leaves to Square (02/04) -> host migrates to B (0e/2e + 0e/2f)
        await b_cli.send(b"\x0e\x02" + rid1 + b"\x00")
        await self._read_prepare_snapshot(b_cli)
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")
        await c_cli.receive()

        await a_cli.send(b"\x02\x04")
        sq_frames = [await a_cli.receive() for _ in range(3)]
        self.assertEqual([f[:2] for f in sq_frames], [b"\x02\x05", b"\x04\x01", b"\x02\x0d"])
        self.assertEqual(await b_cli.receive(), b"\x0e\x2e" + a_id)
        self.assertEqual(await b_cli.receive(), b"\x0e\x2f" + b_id)
        await c_cli.receive()

        # 3. Reconstructed Stability Test: half-open reconnect eviction!
        # A rejoins Room 1 (hosted by B), then B opens Conn 2 BEFORE Conn 1 closes.
        await self._enter_hall(a_cli)
        await a_cli.send(b"\x0e\x02" + rid1 + b"\x00")
        await self._read_prepare_snapshot(a_cli)
        self.assertEqual((await b_cli.receive())[:2], b"\x0e\x29")
        await c_cli.receive()

        b_cli2, b_id2 = await self._login_to_square("p1st_b", "重连乙", create_if_missing=False)
        self.assertEqual(b_id2, b_id)
        # Stale Conn 1 of B must be evicted AND closed at TCP transport level -> A receives 0e/2e(B) + 0e/2f(A)
        self.assertEqual(await a_cli.receive(), b"\x0e\x2e" + b_id)
        self.assertEqual(await a_cli.receive(), b"\x0e\x2f" + a_id)
        await c_cli.receive()
        with self.assertRaises(asyncio.IncompleteReadError):
            await asyncio.wait_for(b_cli.reader.readexactly(4), timeout=2.0)
        # Verify no stale session remains for account p1st_b (only Conn 2 active)
        b_sessions = [s for s in self.gateway._sessions.values() if s.authenticated_account == "p1st_b"]
        self.assertEqual(len(b_sessions), 1)
        # Reconnected B (Conn 2) is NOT blocked by ghost membership and can enter Hall & rejoin Room 1!
        await self._enter_hall(b_cli2)
        await b_cli2.send(b"\x0e\x02" + rid1 + b"\x00")
        await self._read_prepare_snapshot(b_cli2)
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")

        # 4. Logout (02/08) + Full Gateway Restart Persistence (Reconstructed Stability Test)
        await a_cli.send(b"\x02\x08")
        await b_cli2.send(b"\x02\x08")
        await asyncio.sleep(0.1)
        await self.gateway.stop()

        self.gateway = Gateway319(self.db, 0, 0, self.logger, acceptance=True)
        await self.gateway.start()
        self.assertEqual(self.gateway.rooms319.registry.list_rooms(), ())
        self.assertEqual(self.gateway.rooms319.members, {})

        a_after, a_id_after = await self._login_to_square("p1st_a", "重连甲", create_if_missing=False)
        b_after, b_id_after = await self._login_to_square("p1st_b", "重连乙", create_if_missing=False)
        self.assertEqual((a_id_after, b_id_after), (a_id, b_id))
        lst_after = await self._enter_hall(a_after)
        self.assertEqual(lst_after, b"\x0e\x06\x02\x00\x00\x00")
        self._assert_zero_tx_protocol_violations()

    async def test_p1_05_set_camp_kick_and_setmap_rejection_log(self):
        """P1 closure: 0e/27 set camp -> 0e/28 broadcast, 0e/26 host kick -> 0e/2e + Hall return, bad 0e/11 logs reason."""
        self._register("p1camp_a")
        self._register("p1camp_b")
        a_cli, a_id = await self._login_to_square("p1camp_a", "阵营甲")
        b_cli, b_id = await self._login_to_square("p1camp_b", "阵营乙")
        await self._enter_hall(a_cli)
        await self._enter_hall(b_cli)

        # Create team-mode room (503, mode=8 -> camps 1 & 2 valid)
        raw503 = struct.pack("<HIIBBHB", 503, 1200, 12, 8, 0, 50, 0)
        create = (
            struct.pack("<BBB", 14, 0, 2)
            + post.encode_fixed_cstring("阵营房", 32, encoding="utf8")
            + post.encode_fixed_cstring("", 32, encoding="ascii")
            + raw503
        )
        await a_cli.send(create)
        rid, _ = await self._read_prepare_snapshot(a_cli)
        await b_cli.receive()  # hall 0e/06 refresh

        await b_cli.send(b"\x0e\x02" + rid + b"\x00")
        await self._read_prepare_snapshot(b_cli)
        self.assertEqual((await a_cli.receive())[:2], b"\x0e\x29")

        # Guest B starts on camp 2, switches to camp 1 (0e/27 01) -> both receive 0e/28 + b_id + 01
        await b_cli.send(b"\x0e\x1b")  # ready first to verify camp switch clears ready
        self.assertEqual(await b_cli.receive(), b"\x0e\x1f" + b_id)
        self.assertEqual(await a_cli.receive(), b"\x0e\x1f" + b_id)

        await b_cli.send(b"\x0e\x27\x01")
        self.assertEqual(await b_cli.receive(), b"\x0e\x28" + b_id + b"\x01")
        self.assertEqual(await b_cli.receive(), b"\x0e\x21" + b_id)
        self.assertEqual(await a_cli.receive(), b"\x0e\x28" + b_id + b"\x01")
        self.assertEqual(await a_cli.receive(), b"\x0e\x21" + b_id)

        # Guest B tries to kick Host A (0e/26) -> ignored (non-host)
        await b_cli.send(b"\x0e\x26" + a_id)
        self.assertEqual(await b_cli.ask(b"\x00\x01"), b"\x00\x01")

        # Invalid 0e/11 map change by Host A logs set_map_319_rejected instead of failing silently
        bad_raw = struct.pack("<HIIBBHB", 9999, 1200, 12, 8, 0, 50, 0)
        await a_cli.send(b"\x0e\x11" + bad_raw)
        self.assertEqual(await a_cli.ask(b"\x00\x01"), b"\x00\x01")
        self.assertIn("set_map_319_rejected", self.log_buf.getvalue())

        # Host A kicks Guest B (0e/26 + b_id) -> A gets 0e/2e(b_id), B returns to Hall (02/07 + 0e/06)
        await a_cli.send(b"\x0e\x26" + b_id)
        self.assertEqual(await a_cli.receive(), b"\x0e\x2e" + b_id)
        self.assertEqual(await b_cli.receive(), b"\x02\x07\x01")
        b_hall_list = await b_cli.receive()
        self.assertEqual(b_hall_list[:2], b"\x0e\x06")
        self.assertNotIn(struct.unpack("<I", b_id)[0], self.gateway.rooms319.members)
        self._assert_zero_tx_protocol_violations()


if __name__ == "__main__":
    unittest.main()
