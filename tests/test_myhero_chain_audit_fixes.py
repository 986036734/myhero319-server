"""Regression and live-TCP verification for Wave 2 server chain audit fixes."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_characters import CharacterStore
from server.myhero_factory_runtime import Stock
from server.myhero_gateway import encode_frame
from tests.test_myhero_gateway import make_gateway_auth_payload, make_login_payload
from server.myhero_levels import LevelStore
from server.myhero_magicbox_codec import (
    MagicBoxCodecError,
    decode_magicbox_open_grid_request,
    decode_magicbox_refresh_request,
    decode_magicbox_window_request,
    encode_magicbox_initialization,
)
from server.myhero_magicbox_service import LocalMagicBoxService
from server.myhero_postauth_codec import (
    CharListRequest,
    CharacterRecord,
    SelectCharRequest,
)
from server.myhero_prepare_room_config_codec import MapConfigPayload
from server.myhero_proto_codec import (
    LotteryAllGridDataProto,
    LotteryGridDataProto,
)
from server.myhero_room_codec import (
    decode_create_room_request,
    encode_cstring,
)


def _make_create_room(room_name: str, game_mode: int = 0) -> bytes:
    return bytes((0x0E, 0x00, game_mode)) + encode_cstring(room_name, 32) + bytes(32) + bytes(14)
from server.myhero_room_service import LocalRoomEntryProfile, LocalRoomEntryService
from server.myhero_shop_codec import decode_cart_purchase
from server.myhero_shop_service import build_local_shop_service
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wallets import WalletStore
from server.myhero_world_pickup_codec import CarryPickupRequestCommand

ROOT = Path(__file__).resolve().parents[1]
SHOP_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_shop_catalog.v2.json"
EQUIP_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_equipment_catalog.v1.json"
SIGNIN_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_signin_catalog.v1.json"
ROOM_SPAWNS = ROOT / "artifacts" / "runtime" / "myhero_prepare_spawn.speed9.pending.json"
BATTLE_COLLISION = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
BATTLE_WORLD = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
BATTLE_ENV = ROOT / "artifacts" / "runtime" / "myhero_map_environment_candidates_v1" / "miwusenlin.json"
SPECIAL_MODES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"

EXPECTED_EXTRA_MAP_IDS = (
    2, 3, 4, 5, 6, 7, 8,
    101, 102, 103,
    206,
    502, 503, 504, 505, 506, 507, 508, 509,
    801, 802,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf += chunk
    return buf


def _recv_frame(sock: socket.socket) -> bytes:
    hdr = struct.unpack("<I", _recv_exact(sock, 4))[0]
    return _recv_exact(sock, hdr & 0x00FFFFFF)


def _drain_frames(sock: socket.socket, timeout: float = 0.25) -> list[bytes]:
    out: list[bytes] = []
    old = sock.gettimeout()
    sock.settimeout(timeout)
    try:
        while True:
            out.append(_recv_frame(sock))
    except (socket.timeout, TimeoutError):
        pass
    finally:
        sock.settimeout(old)
    return out


def _pad_ascii(text: str, size: int) -> bytes:
    raw = text.encode("ascii")
    return raw + b"\x00" * (size - len(raw))


def _build_game_auth(account: str, password: str) -> bytes:
    md5_hex = hashlib.md5(password.encode("ascii")).hexdigest()
    return (
        bytes((0x01, 0x01))
        + struct.pack("<IHH", 0x77DE8089, 1, 1)
        + _pad_ascii(account, 48)
        + _pad_ascii(md5_hex, 32)
    )


def _build_gw_auth(token: str) -> bytes:
    return bytes((0x02, 0x01)) + struct.pack("<I", 0x77FC6D79) + _pad_ascii(token, 48)


class TestMyHeroChainAuditFixes(unittest.TestCase):
    def test_shop_direct_purchase_061b_op02_live_capture(self) -> None:
        live_payload = bytes.fromhex("061b02010001010501000000000002")
        cart = decode_cart_purchase(live_payload)
        self.assertEqual(cart.operation, 0x02)
        self.assertEqual(len(cart.lines), 1)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "shop.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            wallets = WalletStore(db)
            accounts.register("buyer", "pass1234")
            c = chars.create_for_account("buyer", sex=1, name="BuyerOne")
            wallets.apply_for_account("buyer", {"cash": 50000, "bind": 50000, "unbind": 50000},
                                      operation_id="seed:buyer", reason="seed")
            shop = build_local_shop_service(db, SHOP_CATALOG)
            res = shop.purchase("buyer", live_payload, operation_id="direct:1", expected_char_id=c.char_id)
            self.assertIsNotNone(res.receipt)
            self.assertTrue(res.receipt.applied)
            self.assertEqual(len(res.receipt.items), 1)
            self.assertTrue(any(p[0] == 0x06 for p in res.packets))
            self.assertTrue(any(p[:2] == b"\x15\x03" for p in res.packets))

    def test_magicbox_open_grid_idempotency_rollback_and_refresh(self) -> None:
        self.assertEqual(decode_magicbox_window_request(b"\x07\x31\x02"), "close")
        with self.assertRaises(MagicBoxCodecError):
            decode_magicbox_window_request(b"\x07\x31\x03")
        self.assertEqual(decode_magicbox_open_grid_request(b"\x07\x26\x04"), 4)
        self.assertEqual(decode_magicbox_refresh_request(b"\x07\x25\x17\x08"), 2071)

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "magicbox.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            wallets = WalletStore(db)
            accounts.register("alice", "pass1234")
            accounts.register("bob", "pass1234")
            ca = chars.create_for_account("alice", sex=1, name="AliceMB")
            cb = chars.create_for_account("bob", sex=1, name="BobMB")
            wallets.apply_for_account("alice", {"cash": 100}, operation_id="seed:a", reason="seed")

            # Seed deterministic RNG where first flip yields >0 stars.
            svc = LocalMagicBoxService(wallets, rng=random.Random(1))
            # Fresh window matches exact legacy initialization bytes.
            self.assertEqual(svc.open_window_init_frame(ca.char_id), bytes.fromhex("0728000600080110093000"))

            # Pre-commit delivery failure must NOT credit wallet or mutate board!
            def _boom(_raw: bytes) -> None:
                raise RuntimeError("delivery failure")

            with self.assertRaises(RuntimeError):
                svc.handle_open_grid("alice", ca.char_id, b"\x07\x26\x00", _boom)
            self.assertEqual(wallets.get_for_account("alice").cash, 100)
            self.assertEqual(svc.open_window_init_frame(ca.char_id), bytes.fromhex("0728000600080110093000"))

            # Cross-account ownership check must reject without mutating wallet.
            with self.assertRaises(ValueError):
                svc.handle_open_grid("alice", cb.char_id, b"\x07\x26\x00", encode_frame)
            self.assertEqual(wallets.get_for_account("alice").cash, 100)

            # Open all 9 grids on quality 1 board and verify protobuf layout & wallet total.
            total_won = 0
            for idx in range(9):
                frames = svc.handle_open_grid("alice", ca.char_id, bytes((0x07, 0x26, idx)), encode_frame)
                self.assertEqual(frames[0][:2], b"\x07\x27")
                next_cost, pb_len = struct.unpack_from("<IH", frames[0], 2)
                self.assertEqual(next_cost, 0)
                self.assertEqual(len(frames[0]), 8 + pb_len)
                grid_msg = LotteryGridDataProto.decode(frames[0][8:])
                self.assertEqual(grid_msg.grid_index, idx)
                star = grid_msg.star or 0
                if star > 0:
                    total_won += star
                    self.assertEqual(len(frames), 2)
                    self.assertEqual(frames[1][:2], b"\x15\x03")
                else:
                    self.assertEqual(len(frames), 1)
                    self.assertTrue(grid_msg.empty)

            self.assertGreater(total_won, 0)
            self.assertEqual(wallets.get_for_account("alice").cash, 100 + total_won)

            # Re-opening grid 0 is idempotent (no double credit, single 07/27 frame).
            dup = svc.handle_open_grid("alice", ca.char_id, b"\x07\x26\x00", encode_frame)
            self.assertEqual(len(dup), 1)
            self.assertEqual(dup[0][:2], b"\x07\x27")
            self.assertEqual(wallets.get_for_account("alice").cash, 100 + total_won)

            # Out-of-range grid index 9 rejected on quality-1 board.
            with self.assertRaises(MagicBoxCodecError):
                svc.handle_open_grid("alice", ca.char_id, b"\x07\x26\x09", encode_frame)

            # Re-opening window reflects all 9 opened grids.
            init_after = svc.open_window_init_frame(ca.char_id)
            self.assertEqual(init_after[:3], b"\x07\x28\x00")
            pb_len = struct.unpack_from("<H", init_after, 3)[0]
            all_msg = LotteryAllGridDataProto.decode(init_after[5:5 + pb_len])
            self.assertEqual(len(all_msg.opened_grid_data), 9)

            # Refresh with cost_item_id=2071 (quality 2 -> 16 grids).
            ref_frames = svc.handle_refresh("alice", ca.char_id, struct.pack("<BBH", 0x07, 0x25, 2071), encode_frame)
            self.assertEqual(len(ref_frames), 2)
            self.assertEqual(ref_frames[0][:3], b"\x07\x28\x01")
            self.assertEqual(ref_frames[1][:2], b"\x07\x24")
            pb_len = struct.unpack_from("<H", ref_frames[0], 3)[0]
            ref_msg = LotteryAllGridDataProto.decode(ref_frames[0][5:5 + pb_len])
            self.assertEqual(ref_msg.quality, 2)
            self.assertEqual(ref_msg.grid_num, 16)
            # Grid 15 now valid on 16-grid board!
            g15 = svc.handle_open_grid("alice", ca.char_id, bytes((0x07, 0x26, 15)), encode_frame)
            self.assertEqual(g15[0][:2], b"\x07\x27")

    def test_all_18_extra_battle_maps_config_and_battle_lifecycle(self) -> None:
        assets = SpecialModeAssets(SPECIAL_MODES)
        self.assertEqual(tuple(sorted(assets.extra_maps.keys())), EXPECTED_EXTRA_MAP_IDS)

        profile = LocalRoomEntryProfile(match_map_id=501, capacity=10, team_life=150, header_u8_0d=0, header_u32_08=10)
        room_svc = LocalRoomEntryService(
            profile=profile,
            spawn_file=ROOM_SPAWNS,
            special_modes=True,
            extra_map_specs=assets.extra_maps,
        )
        char = CharacterRecord(char_id=20001, char_name="MapTester", sex=1, level=15)
        create_req = decode_create_room_request(_make_create_room("TestRoom", game_mode=0))
        room_svc.enter(1, char, create_req)

        for mid in EXPECTED_EXTRA_MAP_IDS:
            spec = assets.extra_maps[mid]
            with self.subTest(map_id=mid, scene=spec["scene"]):
                cap = int(spec["capacities"][0])
                dur = int(spec["time_limits"][0])
                tlife = int(spec["team_lives"][0]) if spec["team_lives"] else 0
                cfg = MapConfigPayload(
                    mode_type=int(spec["mode_type"]),
                    map_id=mid,
                    max_players=cap,
                    team_life=tlife,
                    time_limit_or_bouts=dur,
                )
                frames = room_svc.set_config(1, char.char_id, cfg)
                self.assertTrue(any(f[:2] == b"\x0e\x12" for f in frames))

                ground = assets.ground_for_map(mid)
                self.assertIsNotNone(ground)
                world = BattleWorldLayout(mid, (), "LOCAL_SOLO_EXTRA_MAP", spec["collision_sha256"])
                battle = LocalBattleSession(
                    char,
                    map_id=mid,
                    ground=ground,
                    move_speed=profile.move_speed,
                    world_layout=world,
                    environment=None,
                    world_pickups=True,
                    harvest=True,
                    gameplay=True,
                    special_assets=assets,
                    **room_svc.battle_options(1),
                )
                start_f = battle.start_frames()
                self.assertEqual(start_f, [b"\x0e\x31"])
                loaded_f = battle.map_loaded(mid)
                self.assertTrue(any(f[:2] == b"\x04\x01" for f in loaded_f))
                self.assertTrue(any(f[:2] == b"\x02\x0d" for f in loaded_f))
                battle.scene_ready()
                # Poll simulation step without error.
                battle.poll()
                if spec["mode_type"] == 8:
                    self.assertIsNotNone(battle.team_lives)
                    self.assertEqual(battle.team_lives[1], tlife)
                battle.close()

    def test_factory_pickup_distance_extended(self) -> None:
        from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE

        ground = BattleGround.load(BATTLE_COLLISION, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        world = BattleWorldLayout.load(BATTLE_WORLD, BATTLE_COLLISION)
        char = CharacterRecord(char_id=30001, char_name="FactoryTester", sex=1, level=15)
        battle = LocalBattleSession(
            char,
            map_id=501,
            ground=ground,
            move_speed=10.0,
            world_layout=world,
            world_pickups=True,
            harvest=True,
            gameplay=True,
        )
        battle.start_frames()
        battle.map_loaded(501)
        battle.scene_ready()

        # Spawn a factory weapon (obj_id=200001) at 5.5m horizontal, 2.5m vertical from player.
        clock = [battle.now_ms()]
        battle.now_ms = lambda: clock[0]
        mx, my, mz = battle.main_position
        battle.ground_weapons[200001] = (12, (mx + 5.5, my + 2.5, mz), None)
        battle.factories.stock[100101] = Stock(obj_id=200001, npc_id=100101, item_id=12, camp=1)
        req = CarryPickupRequestCommand(obj_id=200001, obj_kind=3)
        frames = list(battle.pickup(req))
        clock[0] += 1100
        frames.extend(battle.poll())
        self.assertTrue(any(f[:2] == b"\x04\x24" for f in frames))

        # Now test out-of-range factory weapon (8.0m away) -> must still reject!
        battle.ground_weapons[200002] = (12, (mx + 8.0, my, mz), None)
        battle.factories.stock[100102] = Stock(obj_id=200002, npc_id=100102, item_id=12, camp=1)
        with self.assertRaises(ValueError):
            battle.pickup(CarryPickupRequestCommand(obj_id=200002, obj_kind=3))
        battle.close()

    def test_zero_single_entry_server_imports_across_all_server_modules(self) -> None:
        offenders: list[tuple[str, int, str]] = []
        for py in sorted((ROOT / "server").glob("myhero_*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8-sig"), filename=str(py))
            # Walk top-level statements: any `from server...` not inside a Try block is an offender.
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server."):
                    offenders.append((py.name, node.lineno, node.module))
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("server."):
                            offenders.append((py.name, node.lineno, alias.name))
        self.assertEqual(offenders, [], f"Bare single-entry server imports found: {offenders}")

    def test_direct_script_live_tcp_e2e_shop_magicbox_room_actions_and_extra_maps(self) -> None:
        login_port = _free_port()
        game_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live_e2e.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            levels = LevelStore(db)
            wallets = WalletStore(db)
            accounts.register("e2ehero", "pass1234")
            c = chars.create_for_account("e2ehero", sex=1, name="E2EHero")
            levels.set_for_account("e2ehero", 15, max_level=89)
            wallets.apply_for_account("e2ehero", {"cash": 50000, "bind": 50000, "unbind": 50000},
                                      operation_id="seed:e2e", reason="seed")

            cmd = [
                sys.executable, "-B", str(ROOT / "server" / "myhero_gateway.py"),
                "--host", "127.0.0.1",
                "--port", str(login_port),
                "--game-port", str(game_port),
                "--game-redirect-target", f"127.0.0.1:{game_port}",
                "--accept-gateway-auth",
                "--account-db", str(db),
                "--persistent-player-data",
                "--shop-catalog", str(SHOP_CATALOG),
                "--equipment-catalog", str(EQUIP_CATALOG),
                "--signin-catalog", str(SIGNIN_CATALOG),
                "--experimental-rooms",
                "--room-spawn-file", str(ROOM_SPAWNS),
                "--experimental-battles",
                "--battle-collision-file", str(BATTLE_COLLISION),
                "--battle-world-file", str(BATTLE_WORLD),
                "--battle-environment-file", str(BATTLE_ENV),
                "--experimental-world-pickups",
                "--experimental-harvest",
                "--experimental-gameplay",
                "--experimental-rewards",
                "--special-modes-file", str(SPECIAL_MODES),
            ]
            stderr_path = Path(td) / "stderr.log"
            with stderr_path.open("wb") as err_fp:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(ROOT),
                    stdout=subprocess.DEVNULL,
                    stderr=err_fp,
                )
                try:
                    # Wait for game port listening and echo ping.
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            raise AssertionError(stderr_path.read_text(encoding="utf-8", errors="replace"))
                        try:
                            with socket.create_connection(("127.0.0.1", game_port), timeout=0.5) as probe:
                                probe.sendall(encode_frame(b"\x00\x01ping"))
                                if _recv_frame(probe) == b"\x00\x01ping":
                                    break
                        except OSError:
                            time.sleep(0.1)
                    else:
                        raise AssertionError("gateway failed to start in time")

                    # Step 1: Game Auth -> redirect token.
                    with socket.create_connection(("127.0.0.1", game_port), timeout=3.0) as s1:
                        s1.sendall(encode_frame(make_login_payload("e2ehero", "pass1234", command=1)))
                        redir = _recv_frame(s1)
                        self.assertEqual(redir[:2], b"\x01\x03")
                        token = redir[20:68].split(b"\x00", 1)[0].decode("ascii")

                    # Step 2: Gateway Auth -> CharList -> SelectChar -> SceneSync.
                    with socket.create_connection(("127.0.0.1", game_port), timeout=3.0) as s2:
                        s2.sendall(encode_frame(make_gateway_auth_payload(token)))
                        gw_ack = _drain_frames(s2, 0.35)
                        self.assertTrue(any(f[:2] == b"\x02\x03" for f in gw_ack), f"gw_ack={[f[:2].hex() for f in gw_ack]}")
                        s2.sendall(encode_frame(CharListRequest().encode()))
                        cl_ack = _drain_frames(s2, 0.35)
                        self.assertTrue(cl_ack, "empty char list reply")
                        s2.sendall(encode_frame(SelectCharRequest(c.char_id).encode()))
                        sel_frames = _drain_frames(s2, 0.5)
                        self.assertTrue(any(f[:2] == b"\x07\x01" for f in sel_frames), f"sel={[f[:2].hex() for f in sel_frames]}")
                        self.assertTrue(any(f[:2] == b"\x07\x28" for f in sel_frames))
                        s2.sendall(encode_frame(b"\x04\x1a"))
                        _ = _drain_frames(s2, 0.25)

                        # Step 3: Shop Direct Purchase 06/1b op=0x02 live capture!
                        s2.sendall(encode_frame(bytes.fromhex("061b02010001010501000000000002")))
                        shop_f = _drain_frames(s2, 0.35)
                        self.assertTrue(any(f[0] == 0x06 for f in shop_f))
                        self.assertTrue(any(f[:2] == b"\x15\x03" for f in shop_f))

                        # Step 4: MagicBox open window -> flip grid 0 -> refresh free!
                        s2.sendall(encode_frame(b"\x07\x30\x00"))
                        mb_open = _drain_frames(s2, 0.3)
                        self.assertEqual(mb_open, [bytes.fromhex("0728000600080110093000")])
                        s2.sendall(encode_frame(b"\x07\x26\x00"))
                        mb_flip = _drain_frames(s2, 0.3)
                        self.assertTrue(any(f[:2] == b"\x07\x27" for f in mb_flip))
                        s2.sendall(encode_frame(struct.pack("<BBH", 0x07, 0x25, 0)))
                        mb_ref = _drain_frames(s2, 0.3)
                        self.assertEqual([f[:2] for f in mb_ref], [b"\x07\x28", b"\x07\x24"])

                        # Step 5: Enter Prepare Room -> Scene Sync -> Room Actions 0e/58..62!
                        s2.sendall(encode_frame(_make_create_room("ChainRoom", game_mode=0)))
                        room_f = _drain_frames(s2, 0.35)
                        self.assertTrue(any(f[:2] == b"\x0e\x03" for f in room_f))
                        s2.sendall(encode_frame(b"\x04\x1a"))
                        _ = _drain_frames(s2, 0.25)

                        for c2s_cmd in (0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62):
                            s2.sendall(encode_frame(bytes((0x0E, c2s_cmd))))
                            act_f = _drain_frames(s2, 0.2)
                            self.assertEqual(act_f, [struct.pack("<BBI", 0x0E, c2s_cmd + 1, c.char_id)])

                        # Step 6: Switch room map to Extra Map 2 (悬空飞艇) -> Start -> Load -> 04/47 heartbeat!
                        s2.sendall(encode_frame(MapConfigPayload(mode_type=1, map_id=2, max_players=10, team_life=0, time_limit_or_bouts=600).encode_c2s_0e11()))
                        cfg_f = _drain_frames(s2, 0.3)
                        self.assertTrue(any(f[:2] == b"\x0e\x12" for f in cfg_f))

                        s2.sendall(encode_frame(b"\x0e\x17"))
                        start_f = _drain_frames(s2, 0.35)
                        self.assertTrue(any(f[:2] == b"\x0e\x31" for f in start_f))

                        s2.sendall(encode_frame(struct.pack("<BBH", 0x0E, 0x37, 2)))
                        load_f = _drain_frames(s2, 0.4)
                        self.assertTrue(any(f[:2] == b"\x04\x01" for f in load_f))
                        self.assertTrue(any(f[:2] == b"\x02\x0d" for f in load_f))
                        s2.sendall(encode_frame(b"\x04\x1a"))
                        _ = _drain_frames(s2, 0.25)

                        # Send 04/47 facing heartbeat and verify quiet acceptance (ignoring periodic 0e/56 princess sync).
                        s2.sendall(encode_frame(bytes((0x04, 0x47, 0x20))))
                        self.assertEqual([f for f in _drain_frames(s2, 0.2) if f[:2] != b"\x0e\x56"], [])

                        # Send 07/31 02 battle-transition MagicBox close.
                        s2.sendall(encode_frame(b"\x07\x31\x02"))
                        self.assertEqual([f for f in _drain_frames(s2, 0.2) if f[:2] != b"\x0e\x56"], [])
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
            err_text = stderr_path.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("Traceback", err_text)
            self.assertNotIn("UNCLOSED C2S", err_text)
            self.assertNotIn("unknown_game_packet", err_text)


if __name__ == "__main__":
    unittest.main()
