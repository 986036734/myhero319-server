import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_characters import CharacterStore
from server.myhero_equipment_service import build_local_equipment_service
from server.myhero_gateway import encode_frame
from server.myhero_inventory import CartLine, InventoryStore, ShopOffer
from server.myhero_inventory_codec import PackageID, WireItem
from server.myhero_levels import LevelStore
from server.myhero_proto_codec import WatchedUserDataProto
from server.myhero_social_service import (
    RELATION_BATTLEMATE,
    RELATION_BLACKLIST,
    RELATION_FAN,
    RELATION_FRIEND,
    LocalSocialService,
    SocialPlayerRecord,
    _cumulative_exp,
    encode_ranking_list_s2c,
)
from server.myhero_social_vip_suite_codec import (
    RankingListRequest,
    RankingPlayerQueryRequest,
    SocialAddBlacklistRequest,
    SocialAddFriendRequest,
    SocialBattleMateListRequest,
    SocialBlacklistRequest,
    SocialFansListRequest,
    SocialListRequest,
    SocialNewFansCountResponse,
    SocialPageRequest,
    SocialRemoveBlacklistRequest,
    SocialRemoveFriendRequest,
    SocialTarget0d12Request,
    SocialTarget0d17Request,
)
from server.myhero_wallets import WalletStore

ROOT = Path(__file__).resolve().parents[1]
EQUIP_CATALOG_PATH = ROOT / "artifacts" / "runtime" / "myhero_equipment_catalog.v1.json"


def _seed_account(
    accounts: AccountStore,
    chars: CharacterStore,
    levels: LevelStore,
    wallets: WalletStore,
    account: str,
    name: str,
    sex: int = 1,
    level: int = 1,
    cash: int = 5000,
) -> int:
    accounts.register(account, "pass1234")
    c = chars.create_for_account(account, sex=sex, name=name)
    levels.set_for_account(account, level, max_level=89)
    if cash > 0:
        wallets.apply_for_account(account, {"cash": cash}, operation_id=f"seed:{account}", reason="seed")
    return c.char_id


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
    size = hdr & 0x00FFFFFF
    return _recv_exact(sock, size)


def _drain_frames(sock: socket.socket, timeout: float = 0.25) -> list[bytes]:
    out = []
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


class TestMyHeroSocialService(unittest.TestCase):
    def test_real_production_schema_rewards_ranking_and_no_premature_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "prod_schema.sqlite3"
            accounts = AccountStore(db_path)
            chars = CharacterStore(db_path)
            levels = LevelStore(db_path)
            wallets = WalletStore(db_path)
            rewards = BattleRewardStore(db_path)

            # Seed 55 characters; #55 is created last but has highest EXP and wins.
            cids = []
            for idx in range(1, 56):
                lvl = 1 if idx < 55 else 25
                cid = _seed_account(
                    accounts,
                    chars,
                    levels,
                    wallets,
                    f"user{idx:02d}",
                    f"Hero{idx:02d}",
                    sex=1 if idx % 2 else 2,
                    level=lvl,
                    cash=0,
                )
                cids.append((f"user{idx:02d}", cid))

            # Grant win, draw, and loss via real BattleRewardStore (request_json schema)
            top_acc, top_cid = cids[-1]
            mid_acc, mid_cid = cids[0]
            rewards.grant(top_acc, top_cid, "battle:m1", cash=50, exp=100, prepare_delivery=lambda b, p, a: ())
            rewards.grant(top_acc, top_cid, "battle:m2", cash=50, exp=100, prepare_delivery=lambda b, p, a: ())
            rewards.grant(top_acc, top_cid, "battle:m3", cash=25, exp=50, prepare_delivery=lambda b, p, a: ())  # draw
            rewards.grant(top_acc, top_cid, "battle:m4", cash=10, exp=25, prepare_delivery=lambda b, p, a: ())  # loss
            # Mid player has only draws and losses -> must have 0 wins!
            rewards.grant(mid_acc, mid_cid, "battle:m5", cash=25, exp=50, prepare_delivery=lambda b, p, a: ())
            rewards.grant(mid_acc, mid_cid, "battle:m6", cash=10, exp=25, prepare_delivery=lambda b, p, a: ())

            online_state = {top_cid: (True, True), mid_cid: (True, False)}
            svc = LocalSocialService(
                db_path,
                presence_provider=lambda cid: online_state.get(cid, (False, False)),
            )

            # Ranking type 1 (SequenceType_UserExp) — must NOT crash with no such column: exp
            # and must rank #55 first despite being past char_id 50!
            r1 = svc.handle(top_acc, top_cid, RankingListRequest(1).encode(), lambda _: None)
            self.assertEqual(len(r1), 1)
            fam, cmd, rtype, count = struct.unpack_from("<BBBH", r1[0], 0)
            self.assertEqual((fam, cmd, rtype, count), (0x0D, 0x1D, 1, 55))
            self.assertEqual(len(r1[0]), 5 + 55 * 84)
            # First entry is top_cid
            first_entry = r1[0][5 : 5 + 84]
            e_cid, e_flags, e_lvl, _v1, _v2, e_sex, _lbl = struct.unpack_from("<IBBBBBH", first_entry, 0)
            e_wins, e_losses, e_draws, e_total, e_runouts, e_exp, e_kills, e_deaths = struct.unpack_from(
                "<IIIIIIII", first_entry, 0x2C
            )
            self.assertEqual(e_cid, top_cid)
            self.assertEqual(e_flags, 3)  # online + in_battle
            self.assertEqual(e_lvl, 25)
            self.assertEqual((e_wins, e_losses, e_draws, e_total, e_runouts), (2, 1, 1, 4, 0))
            self.assertEqual(e_exp, _cumulative_exp(25, 275))
            self.assertEqual((e_kills, e_deaths), (0, 0))

            # Ranking type 2 (Wins): top_cid has 2 wins, mid_cid has 0 wins (draws/losses excluded!)
            r2 = svc.handle(mid_acc, mid_cid, RankingListRequest(2).encode(), lambda _: None)
            self.assertEqual(struct.unpack_from("<I", r2[0], 5)[0], top_cid)
            # Find mid_cid in ranking entries and confirm wins==0, losses==1, draws==1, online==1
            found_mid = None
            for i in range(55):
                chunk = r2[0][5 + i * 84 : 5 + (i + 1) * 84]
                if struct.unpack_from("<I", chunk, 0)[0] == mid_cid:
                    found_mid = chunk
                    break
            self.assertIsNotNone(found_mid)
            self.assertEqual(found_mid[4], 1)  # online, not in battle
            m_wins, m_losses, m_draws, m_total = struct.unpack_from("<IIII", found_mid, 0x2C)
            self.assertEqual((m_wins, m_losses, m_draws, m_total), (0, 1, 1, 2))
            # Check an offline character has flags == 0
            offline_cid = cids[2][1]
            for i in range(55):
                chunk = r2[0][5 + i * 84 : 5 + (i + 1) * 84]
                if struct.unpack_from("<I", chunk, 0)[0] == offline_cid:
                    self.assertEqual(chunk[4], 0)
                    break

    def test_native_c2s_mutations_ownership_and_precommit_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "social_ops.sqlite3"
            accounts = AccountStore(db_path)
            chars = CharacterStore(db_path)
            levels = LevelStore(db_path)
            wallets = WalletStore(db_path)
            BattleRewardStore(db_path)

            c1 = _seed_account(accounts, chars, levels, wallets, "alice", "AliceHero", sex=2, level=12)
            c2 = _seed_account(accounts, chars, levels, wallets, "bob", "BobHero", sex=1, level=18)
            c3 = _seed_account(accounts, chars, levels, wallets, "carol", "CarolHero", sex=2, level=5)

            svc = LocalSocialService(db_path, presence_provider=lambda cid: (cid == c1, False))

            # Ownership rejection
            with self.assertRaises(ValueError):
                svc.handle("alice", c2, SocialListRequest().encode(), lambda _: None)

            # C2S 0d/02 Add Friend by name -> S2C 0d/03 (67B)
            frames = svc.handle("alice", c1, SocialAddFriendRequest(0, "BobHero").encode(), lambda _: None)
            self.assertEqual(len(frames), 1)
            self.assertEqual(frames[0][:2], b"\x0d\x03")
            self.assertEqual(len(frames[0]), 2 + 65)
            self.assertEqual(struct.unpack_from("<I", frames[0], 2)[0], c2)
            self.assertEqual(frames[0][6], 0)  # bob is offline

            # Friend list (0d/00 -> 0d/01 + 0d/26)
            fl = svc.handle("alice", c1, SocialListRequest().encode(), lambda _: None)
            self.assertEqual(fl[0][:2], b"\x0d\x01")
            self.assertEqual(struct.unpack_from("<H", fl[0], 2)[0], 1)
            self.assertEqual(len(fl[0]), 4 + 65)

            # Bob now has Alice as fan (0d/0f -> 0d/10 + 0d/26)
            fans = svc.handle("bob", c2, SocialFansListRequest().encode(), lambda _: None)
            self.assertEqual(fans[0][:2], b"\x0d\x10")
            self.assertEqual(struct.unpack_from("<H", fans[0], 2)[0], 1)
            self.assertEqual(len(fans[0]), 4 + 68)
            self.assertEqual(SocialNewFansCountResponse.decode(fans[1]).new_fans_count, 1)

            # C2S 0d/0b Add Blacklist on existing friend -> emits 0d/05 (remove friend) + 0d/0c (add blacklist)
            bl_add = svc.handle("alice", c1, SocialAddBlacklistRequest(c2, "").encode(), lambda _: None)
            self.assertEqual(len(bl_add), 2)
            self.assertEqual(bl_add[0], struct.pack("<BBI", 0x0D, 0x05, c2))
            self.assertEqual(bl_add[1][:2], b"\x0d\x0c")
            self.assertEqual(len(bl_add[1]), 2 + 64)

            # Blacklisted target cannot be re-added as friend until unblocked
            self.assertEqual(
                svc.handle("alice", c1, SocialAddFriendRequest(c2, "").encode(), lambda _: None),
                [],
            )

            # Blacklist query (0d/09 -> 0d/0a)
            bl_list = svc.handle("alice", c1, SocialBlacklistRequest().encode(), lambda _: None)
            self.assertEqual(bl_list[0][:2], b"\x0d\x0a")
            self.assertEqual(struct.unpack_from("<H", bl_list[0], 2)[0], 1)
            self.assertEqual(len(bl_list[0]), 4 + 64)

            # Pre-commit rollback on delivery failure during 0d/0d Remove Blacklist
            def boom(_frame: bytes) -> None:
                raise ValueError("simulated encode failure")

            with self.assertRaises(ValueError):
                svc.handle("alice", c1, SocialRemoveBlacklistRequest(c2).encode(), boom)
            # Still blacklisted after rollback!
            bl_after_fail = svc.handle("alice", c1, SocialBlacklistRequest().encode(), lambda _: None)
            self.assertEqual(struct.unpack_from("<H", bl_after_fail[0], 2)[0], 1)

            # Real 0d/0d Remove Blacklist succeeds
            bl_rem = svc.handle("alice", c1, SocialRemoveBlacklistRequest(c2).encode(), lambda _: None)
            self.assertEqual(bl_rem, [struct.pack("<BBI", 0x0D, 0x0E, c2)])
            bl_empty = svc.handle("alice", c1, SocialBlacklistRequest().encode(), lambda _: None)
            self.assertEqual(struct.unpack_from("<H", bl_empty[0], 2)[0], 0)

            # Pre-commit rollback on delivery failure during 0d/02 Add Friend
            with self.assertRaises(ValueError):
                svc.handle("alice", c1, SocialAddFriendRequest(c3, "").encode(), boom)
            fl_still_empty = svc.handle("alice", c1, SocialListRequest().encode(), lambda _: None)
            self.assertEqual(struct.unpack_from("<H", fl_still_empty[0], 2)[0], 0)

            # Add Carol, then remove via 0d/04
            svc.handle("alice", c1, SocialAddFriendRequest(c3, "").encode(), lambda _: None)
            rf = svc.handle("alice", c1, SocialRemoveFriendRequest(c3).encode(), lambda _: None)
            self.assertEqual(rf, [struct.pack("<BBI", 0x0D, 0x05, c3)])

            # BattleMate list (0d/14 -> 0d/15 stride 68B) & remove (0d/17 -> 0d/18)
            svc.add_relation("alice", c1, c2, RELATION_BATTLEMATE)
            bm = svc.handle("alice", c1, SocialBattleMateListRequest().encode(), lambda _: None)
            self.assertEqual(bm[0][:2], b"\x0d\x15")
            self.assertEqual(struct.unpack_from("<H", bm[0], 2)[0], 1)
            self.assertEqual(len(bm[0]), 4 + 68)
            bm_rm = svc.handle("alice", c1, SocialTarget0d17Request(c2).encode(), lambda _: None)
            self.assertEqual(bm_rm, [struct.pack("<BBI", 0x0D, 0x18, c2)])

            # Fan remove (0d/12 -> 0d/13)
            svc.add_relation("alice", c1, c2, RELATION_FAN)
            fan_rm = svc.handle("alice", c1, SocialTarget0d12Request(c2).encode(), lambda _: None)
            self.assertEqual(fan_rm, [struct.pack("<BBI", 0x0D, 0x13, c2)])

            # Page request (0d/06 -> 0d/07 stride 65B + 0d/28 recommend stride 64B)
            pg = svc.handle("alice", c1, SocialPageRequest(1).encode(), lambda _: None)
            self.assertEqual(len(pg), 2)
            fam, cmd, cur_p, max_p, cnt = struct.unpack_from("<BBBBI", pg[0], 0)
            self.assertEqual((fam, cmd, cur_p, max_p, cnt), (0x0D, 0x07, 1, 1, 2))
            self.assertEqual(len(pg[0]), 8 + 2 * 65)
            self.assertEqual(pg[1][:2], b"\x0d\x28")
            self.assertEqual(pg[1][2], 2)
            self.assertEqual(len(pg[1]), 3 + 2 * 64)

    def test_inspect_player_returns_real_equipped_items_and_sex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "inspect.sqlite3"
            accounts = AccountStore(db_path)
            chars = CharacterStore(db_path)
            levels = LevelStore(db_path)
            wallets = WalletStore(db_path)
            inv = InventoryStore(db_path)
            equip_svc = build_local_equipment_service(db_path, report_path=EQUIP_CATALOG_PATH)
            catalog = equip_svc.catalog

            c1 = _seed_account(accounts, chars, levels, wallets, "viewer", "Viewer", sex=1, level=5)
            c2 = _seed_account(accounts, chars, levels, wallets, "target", "FashionHero", sex=2, level=30, cash=50000)

            # Pick two real equippable cosmetics from EquipmentCatalog (e.g., head pos=0 & body pos=1)
            by_pos: dict[int, int] = {}
            for iid in sorted(catalog.item_ids):
                spec = catalog.get(iid)
                if spec is not None and spec.equip_pos in (0, 1) and spec.equip_pos not in by_pos:
                    by_pos[spec.equip_pos] = spec.item_id
            self.assertEqual(set(by_pos.keys()), {0, 1})

            # Purchase into main bag and equip via real EquipmentService
            lines = tuple(
                CartLine(ShopOffer(offer_id=100 + pos, item_id=iid, currency="cash", unit_price=10), count=1)
                for pos, iid in sorted(by_pos.items())
            )
            receipt = inv.checkout("target", lines, operation_id="buy:cosmetics", capacity=15)
            for item in receipt.items:
                spec = catalog.get(item.item_id)
                equip_svc.equip("target", item.instance_id, target_slot=spec.equip_pos, char_level=30)

            svc = LocalSocialService(db_path)
            frames = svc.handle("viewer", c1, RankingPlayerQueryRequest(c2).encode(), lambda _: None)
            self.assertEqual(len(frames), 1)
            raw = frames[0]
            fam, cmd, sex, pb_len = struct.unpack_from("<BBBI", raw, 0)
            self.assertEqual((fam, cmd, sex), (0x0D, 0x21, 2))
            self.assertEqual(len(raw), 7 + pb_len)
            self.assertGreater(pb_len, 0)

            watched = WatchedUserDataProto.decode(raw[7:])
            self.assertIsNotNone(watched.equip_package_data)
            blobs = watched.equip_package_data.item_data
            self.assertEqual(len(blobs), 2)
            decoded = [WireItem.decode(b) for b in blobs]
            self.assertEqual(
                [(w.bag_type, w.slot, w.item_base_id) for w in decoded],
                [(PackageID.EQUIP, 0, by_pos[0]), (PackageID.EQUIP, 1, by_pos[1])],
            )

            # Nonexistent char_id returns pb_len=0 cleanly
            missing = svc.handle("viewer", c1, RankingPlayerQueryRequest(999999).encode(), lambda _: None)
            self.assertEqual(missing[0], struct.pack("<BBBI", 0x0D, 0x21, 0, 0))

    def test_gateway_live_tcp_social_presence_and_direct_script_cli(self) -> None:
        from server.myhero_postauth_codec import CharListRequest, SelectCharRequest
        from tests.test_myhero_gateway import make_gateway_auth_payload, make_login_payload
        from tests.test_myhero_gateway_cli import exchange, free_port

        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            db_path = folder / "live_social.sqlite3"
            accounts = AccountStore(db_path)
            chars = CharacterStore(db_path)
            levels = LevelStore(db_path)
            wallets = WalletStore(db_path)
            c1 = _seed_account(accounts, chars, levels, wallets, "player1", "PlayerOne", sex=1, level=10)
            c2 = _seed_account(accounts, chars, levels, wallets, "player2", "PlayerTwo", sex=2, level=20)

            login_port = free_port()
            game_port = free_port()
            while game_port == login_port:
                game_port = free_port()

            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            cmd = [
                sys.executable,
                "-B",
                str(ROOT / "server" / "myhero_gateway.py"),
                "--host",
                "127.0.0.1",
                "--port",
                str(login_port),
                "--game-port",
                str(game_port),
                "--game-redirect-target",
                f"127.0.0.1:{game_port}",
                "--account-db",
                str(db_path),
                "--accept-gateway-auth",
                "--postauth-landing",
                "square",
                "--strict-magic",
                "--strict-login-length",
                "--push-state-after-login",
                "--persistent-player-data",
                "--experimental-rooms",
                "--experimental-battles",
                "--room-spawn-file",
                str(ROOT / "artifacts" / "runtime" / "myhero_prepare_spawn.speed9.pending.json"),
                "--shop-catalog",
                str(ROOT / "artifacts" / "runtime" / "myhero_shop_catalog.v2.json"),
                "--battle-collision-file",
                str(ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"),
                "--battle-world-file",
                str(ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"),
                "--experimental-world-pickups",
                "--experimental-harvest",
                "--experimental-gameplay",
                "--experimental-rewards",
                "--equipment-catalog",
                str(EQUIP_CATALOG_PATH),
                "--signin-catalog",
                str(ROOT / "artifacts" / "runtime" / "myhero_signin_catalog.v1.json"),
                "--special-modes-file",
                str(ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"),
            ]
            with (folder / "stdout.log").open("wb") as out_f, (folder / "stderr.log").open("wb") as err_f:
                proc = subprocess.Popen(
                    cmd,
                    cwd=ROOT,
                    env=env,
                    stdout=out_f,
                    stderr=err_f,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                try:
                    import time

                    deadline = time.monotonic() + 8.0
                    while True:
                        if proc.poll() is not None:
                            self.fail((folder / "stderr.log").read_text(encoding="utf-8", errors="replace"))
                        try:
                            with socket.create_connection(("127.0.0.1", game_port), timeout=0.3) as probe:
                                probe.sendall(encode_frame(b"\x00\x01ping"))
                                if _recv_frame(probe) == b"\x00\x01ping":
                                    break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise AssertionError("gateway did not start")
                            time.sleep(0.05)

                    def login_and_select(acc: str, cid: int) -> socket.socket:
                        with socket.create_connection(("127.0.0.1", game_port), timeout=4.0) as ls:
                            (redir,) = exchange(ls, make_login_payload(acc, "pass1234", command=1))
                            self.assertEqual(redir[:2], b"\x01\x03")
                            ticket = redir[20:68].split(b"\x00", 1)[0].decode("ascii")
                        gs = socket.create_connection(("127.0.0.1", game_port), timeout=4.0)
                        self.assertEqual(exchange(gs, make_gateway_auth_payload(ticket))[0][:2], b"\x02\x03")
                        exchange(gs, CharListRequest().encode())
                        exchange(gs, SelectCharRequest(cid).encode())
                        exchange(gs, b"\x04\x1a")
                        return gs

                    gs1 = login_and_select("player1", c1)
                    try:
                        # player2 is offline -> 0d/02 add friend reports online=0
                        resp = exchange(gs1, SocialAddFriendRequest(c2, "").encode())
                        add_frames = [f for f in resp if f[:2] == b"\x0d\x03"]
                        self.assertEqual(len(add_frames), 1)
                        self.assertEqual(add_frames[0][6], 0)  # offline

                        # Now player2 logs in -> 0d/00 friend list reports player2 online=1!
                        gs2 = login_and_select("player2", c2)
                        try:
                            resp2 = exchange(gs1, SocialListRequest().encode())
                            fl_frames = [f for f in resp2 if f[:2] == b"\x0d\x01"]
                            self.assertEqual(len(fl_frames), 1)
                            self.assertEqual(struct.unpack_from("<H", fl_frames[0], 2)[0], 1)
                            self.assertEqual(fl_frames[0][4 + 4], 1)  # online=True!

                            # Ranking 0d/1c -> 0d/1d
                            rk_resp = [f for f in exchange(gs1, RankingListRequest(1).encode()) if f[:2] == b"\x0d\x1d"]
                            self.assertEqual(len(rk_resp), 1)
                            self.assertEqual(struct.unpack_from("<H", rk_resp[0], 3)[0], 2)

                            # Inspect 0d/20 -> 0d/21 returns player2 sex=2
                            ins_resp = [
                                f for f in exchange(gs1, RankingPlayerQueryRequest(c2).encode()) if f[:2] == b"\x0d\x21"
                            ]
                            self.assertEqual(len(ins_resp), 1)
                            self.assertEqual(ins_resp[0][2], 2)
                        finally:
                            gs2.close()
                    finally:
                        gs1.close()
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
