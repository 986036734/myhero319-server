"""Comprehensive tests for Multi-Player Co-Building (In-Game `/ed` + Visual Web Editor `/editor`).

Covers:
1. Per-player isolated mirror/undo/last_placed/autosave inside the SAME shared battle room.
2. Room-wide `[共建]` broadcast to teammates, Peace Mode (`/ed 和平`), Teammate Teleport (`/ed 找`),
   Shared Collab Draft (`/ed 提交` / `/ed 加载共享`), and Building Merge (`/ed 合并草稿`).
3. Real HTTP Visual Web Map Editor (`/editor` & `/api/editor/*`):
   - SQLite PBKDF2 authentication, unauth 401, CSRF 403, non-admin publish 403.
   - Multi-player real-time collab edits, per-user web undo isolation, concurrent 2-thread edits with zero lost updates.
   - Live push from Web Editor into an active in-game battle room (`/api/editor/sync_room`).
   - Admin publish + `sync_same_osm` updating sibling maps cleanly with backups.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_gateway import Gateway319
from server.myhero_319_map_editor import AdminMapEditor319, BUILDING_KINDS, MapLayoutStore319
from server.myhero_319_p4_combat import BattleCombat319
from server.myhero_319_p5_world import BattleWorld319
from server.myhero_319_rooms import MAP
from server.myhero_319_web_editor import WebMapEditorService319
from tests.test_myhero_319_batch1_live_fixes import _Client
from tools.myhero_319_vps import make_vps_http


class _HttpSession:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.cookie = ""
        self.csrf = ""
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method: str, path: str, body: dict | None = None, *, send_csrf: bool = True) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            if send_csrf and self.csrf:
                headers["X-Editor-CSRF"] = self.csrf
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=8) as r:
                sc = r.headers.get("Set-Cookie")
                if sc and "myhero_ed_sid=" in sc:
                    self.cookie = sc.split(";", 1)[0]
                raw = r.read()
                parsed = json.loads(raw.decode("utf-8")) if r.headers.get_content_type() == "application/json" else {"raw": raw.decode("utf-8", "replace")}
                if "csrf" in parsed:
                    self.csrf = parsed["csrf"]
                return r.status, parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = {"raw": raw.decode("utf-8", "replace")}
            return exc.code, parsed


class CollabAndWebEditor319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "collab.sqlite3"
        self.maps_dir = Path(self._tmp.name) / "maps_319"
        self.maps_dir.mkdir(parents=True, exist_ok=True)
        src_maps = Path(__file__).resolve().parents[1] / "data" / "maps_319"
        for name in ("huangjincheng_id3.json", "huangjincheng_id503.json", "miwusenlin_id1.json", "haizeilaixi_id2000.json"):
            (self.maps_dir / name).write_bytes((src_maps / name).read_bytes())

        self.logger = logging.getLogger(f"test_collab_{id(self)}")
        self.logger.handlers.clear()
        self.logger.propagate = False
        self.logger.addHandler(logging.NullHandler())

        self.gw = Gateway319(
            self.db_path, login_port=0, game_port=0, logger=self.logger,
            acceptance=True, initial_level=30, push_p2_on_login=True,
        )
        self.gw.rooms319.layout_store = MapLayoutStore319(self.maps_dir)
        self.gw.rooms319.map_editor = AdminMapEditor319(
            self.gw.rooms319.layout_store,
            admin_accounts={"986036734"},
            allow_all_registered=True,
            auto_save=False,
        )
        await self.gw.start()
        self.clients: list[_Client] = []

        self.web_editor = WebMapEditorService319(
            account_store=self.gw.account_store,
            rooms319=self.gw.rooms319,
        )
        self.httpd = make_vps_http(
            "127.0.0.1", 0, "127.0.0.1",
            self.gw.bound_login_port, self.gw.bound_game_port,
            self.gw.account_store,
            web_editor=self.web_editor,
        )
        self.http_port = self.httpd.server_address[1]
        self.http_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.http_thread.start()

    async def asyncTearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.http_thread.join(timeout=3)
        for c in self.clients:
            try:
                c.writer.close()
            except Exception:
                pass
        await self.gw.stop()
        self._tmp.cleanup()

    async def _login_game(self, acct: str, char_name: str) -> tuple[_Client, int]:
        self.gw.account_store.register(acct, "Pass319!")
        md5_hex = hashlib.md5(b"Pass319!").hexdigest()
        pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
        r1, w1 = await asyncio.open_connection("127.0.0.1", self.gw.bound_game_port)
        c1 = _Client(r1, w1); self.clients.append(c1)
        redir = await c1.ask(
            struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, self.gw.config.servers[0].index)
            + post.encode_fixed_cstring(acct, 48, encoding="ascii") + pwd_slot
        )
        ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
        r2, w2 = await asyncio.open_connection("127.0.0.1", self.gw.bound_game_port)
        c2 = _Client(r2, w2); self.clients.append(c2)
        await c2.ask(struct.pack("<BBI", 2, 1, gw319.GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
        await c2.ask(b"\x03\x0a")
        await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring(char_name, 32, encoding="utf8"))
        await c2.ask(b"\x03\x02\x01")
        clist = await c2.ask(b"\x03\x0a")
        cid = struct.unpack_from("<I", clist, 3)[0]
        await c2.send(struct.pack("<BBI", 3, 6, cid))
        await c2.send(b"\x00\x01")
        while await c2.receive() != b"\x00\x01":
            pass
        await c2.send(b"\x04\x1a")
        await c2.send(b"\x00\x01")
        while await c2.receive() != b"\x00\x01":
            pass
        return c2, cid

    async def test_1_ingame_multiplayer_same_room_isolation_collab_merge_peace_and_tp(self) -> None:
        ca, cid_a = await self._login_game("vet_a", "老建筑甲")
        cb, cid_b = await self._login_game("vet_b", "老建筑乙")
        m3 = self.gw.rooms319.catalog.maps[3]
        opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
        await ca.send(struct.pack("<BBB32s32s", 14, 0, 4, b"CoBuild", b"") + opts)
        await ca.send(b"\x00\x01")
        rid = 0
        while True:
            f = await ca.receive()
            if f == b"\x00\x01":
                break
            if f[:2] == b"\x0e\x03":
                rid = struct.unpack_from("<I", f, 2)[0]
        await cb.send(struct.pack("<BBIB", 14, 2, rid, 0))
        await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass
        await ca.send(b"\x04\x1a"); await ca.send(b"\x00\x01")
        while await ca.receive() != b"\x00\x01":
            pass
        await cb.send(b"\x04\x1a"); await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass
        await cb.send(b"\x0e\x1b"); await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass
        await ca.send(b"\x0e\x17")
        await ca.send(struct.pack("<BBH", 14, 0x37, 3))
        await cb.send(struct.pack("<BBH", 14, 0x37, 3))
        await ca.send(b"\x00\x01")
        while await ca.receive() != b"\x00\x01":
            pass
        await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass

        sess_a = self.gw.rooms319.members[cid_a]
        sess_b = self.gw.rooms319.members[cid_b]
        st = self.gw.rooms319.settings[rid]
        world = st.current.world
        st.current.positions[cid_a] = (-30.0, 10.0, 5.0)
        st.current.positions[cid_b] = (15.0, 10.0, -4.0)
        base_cnt = len(world.npcs)

        # 1. Per-player isolated mirror & undo inside the SAME room!
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 镜像 开")
        self.assertTrue(self.gw.rooms319.map_editor._mirror_enabled(world, "vet_a"))
        self.assertFalse(self.gw.rooms319.map_editor._mirror_enabled(world, "vet_b"))
        sess_b.pending_frames.clear()
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 放 战")
        self.assertEqual(len(world.npcs), base_cnt + 2)
        # Teammate B MUST receive a `[共建]` system notification!
        self.assertTrue(any("[共建]".encode("utf-8") in f for f in sess_b.pending_frames))

        # B places a single tower (B's mirror is OFF), then A runs `/ed 撤销` -> ONLY A's pair is undone, B's tower stays!
        self.gw.rooms319.handle_editor_chat(sess_b, "/ed 放 塔")
        self.assertEqual(len(world.npcs), base_cnt + 3)
        b_tower = max(world.npcs.values(), key=lambda n: n.npc_id)
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 撤销")
        self.assertEqual(len(world.npcs), base_cnt + 1)
        self.assertIn(b_tower.npc_id, world.npcs)

        # 2. Peace Mode (`/ed 和平`) disables PvP damage AND rejects invalid args!
        rep_badp = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 和平 on xxx")
        self.assertIn("参数", rep_badp)
        self.assertFalse(world.editor_peace_mode)
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 和平 开")
        self.assertTrue(world.editor_peace_mode)
        self.assertTrue(st.current.combat.peace_mode)
        bc_pvp, _ = st.current.combat.handle_skill_cast(cid_a, struct.pack("<BBHBfffB", 8, 1, 2, 1, 15.0, -4.0, 10.0, 0), st.current.positions)
        self.assertEqual(bc_pvp, [])

        # 3. Teammate Teleport (`/ed 找`) moves B next to A!
        rep_tp = self.gw.rooms319.handle_editor_chat(sess_b, "/ed 找")
        self.assertIn("已传送到队友", rep_tp)
        self.assertAlmostEqual(st.current.positions[cid_b][0], -28.0, places=1)

        # 4. Shared Collab Draft (`/ed 提交` -> `/ed 清建筑` -> `/ed 加载共享`) + `/ed 合并草稿`!
        rep_sub = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 提交")
        self.assertIn("r1", rep_sub)
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 清建筑")
        self.assertEqual(len(world.npcs), base_cnt)
        # B places a different building, then merges Shared Collab -> both exist without duplicates!
        self.gw.rooms319.handle_editor_chat(sess_b, "/ed 放 弓 蓝 -10 10")
        rep_mg = self.gw.rooms319.handle_editor_chat(sess_b, "/ed 合并草稿 共享")
        self.assertIn("合并新增 1 座建筑", rep_mg)
        self.assertEqual(len(world.npcs), base_cnt + 2)
        # Merging again skips the exact duplicate (<1m)!
        rep_mg2 = self.gw.rooms319.handle_editor_chat(sess_b, "/ed 合并草稿 共享")
        self.assertIn("合并新增 0 座建筑（自动跳过 1 座重复", rep_mg2)

    async def test_2_web_editor_http_auth_csrf_multiplayer_sync_and_publish(self) -> None:
        self.gw.account_store.register("vet_w1", "Pass319!")
        self.gw.account_store.register("vet_w2", "Pass319!")
        self.gw.account_store.register("986036734", "Admin319!")
        base = f"http://127.0.0.1:{self.http_port}"

        # 1. GET /editor serves HTML, unauthenticated API returns 401
        anon = _HttpSession(base)
        st_html, _ = anon.request("GET", "/editor")
        self.assertEqual(st_html, 200)
        st_unauth, _ = anon.request("GET", "/api/editor/maps")
        self.assertEqual(st_unauth, 401)
        st_badpw, _ = anon.request("POST", "/api/editor/login", {"account": "vet_w1", "password": "wrong"})
        self.assertEqual(st_badpw, 401)

        # 2. Authenticate two regular players + one admin
        s1 = _HttpSession(base)
        code, info1 = s1.request("POST", "/api/editor/login", {"account": "vet_w1", "password": "Pass319!"})
        self.assertEqual(code, 200)
        self.assertFalse(info1["can_publish"])

        s2 = _HttpSession(base)
        code, info2 = s2.request("POST", "/api/editor/login", {"account": "vet_w2", "password": "Pass319!"})
        self.assertEqual(code, 200)

        s_adm = _HttpSession(base)
        code, info_a = s_adm.request("POST", "/api/editor/login", {"account": "986036734", "password": "Admin319!"})
        self.assertEqual(code, 200)
        self.assertTrue(info_a["can_publish"])

        # 3. Missing CSRF rejected with 403
        st_nocsrf, _ = s1.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "warrior", "x": -20, "z": 5}, send_csrf=False)
        self.assertEqual(st_nocsrf, 403)

        # 4. Multi-player web co-building + per-user undo isolation
        st_p1, d1 = s1.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "warrior", "camp": "auto", "x": -25, "z": 6, "mirror": True})
        self.assertEqual(st_p1, 200)
        self.assertEqual(len(d1["added_ids"]), 2)

        st_p2, d2 = s2.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "bunker", "camp": 0, "x": 0, "z": 12, "mirror": True})
        self.assertEqual(st_p2, 200)
        self.assertEqual(len(d2["added_ids"]), 1)  # Center-line |x|<0.5 -> single center bunker!
        bunker_id = d2["added_ids"][0]

        # s1 undoes -> ONLY s1's 2 warriors removed; s2's bunker MUST remain!
        st_u1, du1 = s1.request("POST", "/api/editor/op", {"map_id": 3, "op": "undo"})
        self.assertEqual(st_u1, 200)
        rem_ids = {e["id"] for e in du1["entities"]}
        self.assertIn(bunker_id, rem_ids)
        for wid in d1["added_ids"]:
            self.assertNotIn(wid, rem_ids)

        # 5. Concurrent 2-thread placement stress -> ZERO lost updates!
        errs: list[Exception] = []
        def _place_batch(sess_obj: _HttpSession, x_start: float) -> None:
            try:
                for i in range(3):
                    sc, _ = sess_obj.request("POST", "/api/editor/op", {
                        "map_id": 3, "op": "place", "preset": "tower", "camp": 1, "x": x_start - i * 3.0, "z": 0.0, "mirror": False,
                    })
                    assert sc == 200, f"unexpected {sc}"
            except Exception as exc:
                errs.append(exc)

        t1 = threading.Thread(target=_place_batch, args=(s1, -10.0))
        t2 = threading.Thread(target=_place_batch, args=(s2, 10.0))
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(errs, [])
        _, st_after = s1.request("GET", "/api/editor/state?map_id=3")
        blds_after = [e for e in st_after["entities"] if e["kind"] in BUILDING_KINDS]
        self.assertEqual(len(blds_after), 7)  # 1 bunker + 6 concurrent towers

        # 6. Live push from Web Editor into an active in-game Map 3 battle room!
        c_live, cid_live = await self._login_game("vet_w3", "局内同步手")
        m3 = self.gw.rooms319.catalog.maps[3]
        opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
        await c_live.send(struct.pack("<BBB32s32s", 14, 0, 4, b"WebSync", b"") + opts)
        await c_live.send(b"\x00\x01")
        rid_live = 0
        while True:
            f = await c_live.receive()
            if f == b"\x00\x01":
                break
            if f[:2] == b"\x0e\x03":
                rid_live = struct.unpack_from("<I", f, 2)[0]
        await c_live.send(b"\x04\x1a"); await c_live.send(b"\x00\x01")
        while await c_live.receive() != b"\x00\x01":
            pass
        await c_live.send(b"\x0e\x17")
        await c_live.send(struct.pack("<BBH", 14, 0x37, 3))
        await c_live.send(b"\x00\x01")
        while await c_live.receive() != b"\x00\x01":
            pass
        s3 = _HttpSession(base)
        sc3, _ = s3.request("POST", "/api/editor/login", {"account": "vet_w3", "password": "Pass319!"})
        self.assertEqual(sc3, 200)
        # Web state reports live in-game player overlay!
        _, st_with_live = s3.request("GET", "/api/editor/state?map_id=3")
        self.assertTrue(any(lp["name"] == "局内同步手" for lp in st_with_live["live_players"]))
        # Sync pushes the 7 web-placed buildings straight into the running battle world!
        sc_sr, sr_res = s3.request("POST", "/api/editor/sync_room", {"map_id": 3})
        self.assertEqual(sc_sr, 200)
        self.assertEqual(sr_res["synced_rooms"], 1)
        live_world = self.gw.rooms319.settings[rid_live].current.world
        self.assertEqual(len([n for n in live_world.npcs.values() if n.kind in BUILDING_KINDS]), 7)

        # 7. Regular player CANNOT publish (403); Admin CAN publish + sync_same_osm!
        st_deny, _ = s1.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True})
        self.assertEqual(st_deny, 403)
        st_pub, pub_res = s_adm.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True})
        self.assertEqual(st_pub, 200)
        self.assertIn("huangjincheng_id503.json", pub_res["sync"]["updated"])
        d503 = json.loads((self.maps_dir / "huangjincheng_id503.json").read_text(encoding="utf-8"))
        self.assertEqual(len([e for e in d503["entities"] if e["kind"] in BUILDING_KINDS]), 7)
        self.assertEqual([e for e in d503["entities"] if e["kind"] == "princess"], [])


if __name__ == "__main__":
    unittest.main()
