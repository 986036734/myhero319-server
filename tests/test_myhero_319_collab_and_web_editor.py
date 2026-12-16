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

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        send_csrf: bool = True,
        csrf_override: str | None = None,
        extra_headers: dict[str, str] | None = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        data = raw_body
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        if data is not None:
            headers["Content-Type"] = "application/json"
            if csrf_override is not None:
                headers["X-Editor-CSRF"] = csrf_override
            elif send_csrf and self.csrf:
                headers["X-Editor-CSRF"] = self.csrf
        if extra_headers:
            headers.update(extra_headers)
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
        # Also verify real 3.19 NUL-terminated 05/03 chat bytes (e.g. "/ed 镜像 开\x00", "/ed 放 城堡左大门\x00")!
        raw_chat_nul = b"/ed \xe9\x95\x9c\xe5\x83\x8f \xe5\xbc\x80\x00"
        chat_pkt = struct.pack("<BBBH", 5, 3, 1, len(raw_chat_nul)) + raw_chat_nul
        resp_chat = self.gw.p3.handle(sess_a, chat_pkt)
        self.assertTrue(resp_chat and "镜像模式已开启".encode("utf-8") in resp_chat[0])
        self.assertTrue(self.gw.rooms319.map_editor._mirror_enabled(world, "vet_a"))
        self.assertFalse(self.gw.rooms319.map_editor._mirror_enabled(world, "vet_b"))
        # Verify active_room_for_account + full 220-item NpcBase palette & Chinese name placement
        rm_a = self.gw.rooms319.active_room_for_account("vet_a")
        self.assertIsNotNone(rm_a)
        self.assertEqual(rm_a["map_id"], 3)
        self.assertTrue(rm_a["in_battle"])
        rep_gate = self.gw.rooms319.handle_editor_chat(sess_b, "/ed 放 城堡左大门\x00")
        self.assertIn("17007", rep_gate)
        self.gw.rooms319.handle_editor_chat(sess_b, "/ed 撤销\x00")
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
        # Web state reports live in-game player overlay + my_room + full 220-item 3.19 NpcBase palette!
        _, st_with_live = s3.request("GET", "/api/editor/state?map_id=3")
        self.assertTrue(any(lp["name"] == "局内同步手" for lp in st_with_live["live_players"]))
        self.assertIsNotNone(st_with_live["my_room"])
        self.assertEqual(st_with_live["my_room"]["map_id"], 3)
        self.assertGreaterEqual(len(st_with_live["palette"]), 200)
        # Auto-sync on Web place (e.g. 18000 伸缩桥 via npc_18000) IMMEDIATELY spawns inside running battle world!
        sc_as, d_as = s3.request("POST", "/api/editor/op", {
            "map_id": 3, "op": "place", "preset": "npc_18000", "camp": 0, "x": 5.0, "z": 5.0, "mirror": False, "auto_sync": True,
        })
        self.assertEqual(sc_as, 200)
        self.assertEqual(d_as["synced_rooms"], 1)
        live_world = self.gw.rooms319.settings[rid_live].current.world
        self.assertTrue(any(n.base_id == 18000 for n in live_world.npcs.values()))
        # Undo with auto_sync=True removes it from the running battle room immediately too!
        sc_asu, d_asu = s3.request("POST", "/api/editor/op", {"map_id": 3, "op": "undo", "auto_sync": True})
        self.assertEqual(sc_asu, 200)
        self.assertEqual(d_asu["synced_rooms"], 1)
        self.assertFalse(any(n.base_id == 18000 for n in live_world.npcs.values()))
        # Explicit sync pushes the 7 web-placed buildings straight into the running battle world!
        sc_sr, sr_res = s3.request("POST", "/api/editor/sync_room", {"map_id": 3})
        self.assertEqual(sc_sr, 200)
        self.assertEqual(sr_res["synced_rooms"], 1)
        self.assertEqual(len([n for n in live_world.npcs.values() if n.kind in BUILDING_KINDS]), 7)

        # 7. Regular player CANNOT publish (403); Admin CANNOT publish with missing/stale rev (400/409); CAN with exact rev!
        latest_rev = d_asu["collab_revision"]
        st_deny, _ = s1.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True, "expected_collab_revision": latest_rev})
        self.assertEqual(st_deny, 403)
        st_norev, _ = s_adm.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True})
        self.assertEqual(st_norev, 400)
        st_stale, _ = s_adm.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True, "expected_collab_revision": latest_rev - 1})
        self.assertEqual(st_stale, 409)
        st_pub, pub_res = s_adm.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": True, "expected_collab_revision": latest_rev})
        self.assertEqual(st_pub, 200)
        self.assertIn("huangjincheng_id503.json", pub_res["sync"]["updated"])
        d503 = json.loads((self.maps_dir / "huangjincheng_id503.json").read_text(encoding="utf-8"))
        self.assertEqual(len([e for e in d503["entities"] if e["kind"] in BUILDING_KINDS]), 7)
        self.assertEqual([e for e in d503["entities"] if e["kind"] == "princess"], [])

    async def test_3_review_regression_guards_p1_and_p2(self) -> None:
        """Regression suite covering all 6 P1 and 5 code P2 findings from external review of b9338d1."""
        import http.client
        from server.myhero_319_p4_combat import STATUS_BURN_BASE

        self.gw.account_store.register("986036734", "Admin319!")
        self.gw.account_store.register("web_a", "Pass319!")
        self.gw.account_store.register("web_b", "Pass319!")
        self.gw.account_store.register("_collab", "Pass319!")
        base = f"http://127.0.0.1:{self.http_port}"

        sa = _HttpSession(base)
        sb = _HttpSession(base)
        sadm = _HttpSession(base)
        self.assertEqual(sa.request("POST", "/api/editor/login", {"account": "web_a", "password": "Pass319!"})[0], 200)
        self.assertEqual(sb.request("POST", "/api/editor/login", {"account": "web_b", "password": "Pass319!"})[0], 200)
        self.assertEqual(sadm.request("POST", "/api/editor/login", {"account": "986036734", "password": "Admin319!"})[0], 200)

        # P1-1: Web A places -> B deletes & places new building (monotonic ID, never reused) -> A undo returns 409 & B's entity survives!
        sc, d_a = sa.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "warrior", "camp": 1, "x": -18, "z": 3, "mirror": False})
        self.assertEqual(sc, 200)
        a_id = d_a["added_ids"][0]
        self.assertEqual(sb.request("POST", "/api/editor/op", {"map_id": 3, "op": "delete", "id": a_id})[0], 200)
        sc_b, d_b = sb.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "tower", "camp": 2, "x": 18, "z": 3, "mirror": False})
        self.assertEqual(sc_b, 200)
        b_id = d_b["added_ids"][0]
        self.assertNotEqual(b_id, a_id)
        sc_u, _ = sa.request("POST", "/api/editor/op", {"map_id": 3, "op": "undo"})
        self.assertEqual(sc_u, 409)
        _, st_chk = sb.request("GET", "/api/editor/state?map_id=3")
        self.assertTrue(any(e["id"] == b_id for e in st_chk["entities"]))

        # P1-1b: Web clear_buildings -> teammate places -> clear_buildings undo returns 409!
        self.assertEqual(sa.request("POST", "/api/editor/op", {"map_id": 3, "op": "clear_buildings"})[0], 200)
        sc_b2, d_b2 = sb.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "bunker", "camp": 1, "x": -12, "z": -5, "mirror": False})
        self.assertEqual(sc_b2, 200)
        b2_id = d_b2["added_ids"][0]
        sc_u2, _ = sa.request("POST", "/api/editor/op", {"map_id": 3, "op": "undo"})
        self.assertEqual(sc_u2, 409)
        _, st_chk2 = sb.request("GET", "/api/editor/state?map_id=3")
        self.assertTrue(any(e["id"] == b2_id for e in st_chk2["entities"]))
        web_rev_now = st_chk2["collab_revision"]
        self.assertGreaterEqual(web_rev_now, 2)

        # P1-4: Admin sees web_rev_now, player updates to web_rev_now + 1 -> Admin publish with old rev returns 409!
        self.assertEqual(sb.request("POST", "/api/editor/op", {"map_id": 3, "op": "place", "preset": "archer", "camp": 2, "x": 22, "z": -6, "mirror": False})[0], 200)
        sc_pub_old, _ = sadm.request("POST", "/api/editor/publish", {"map_id": 3, "sync_same_osm": False, "expected_collab_revision": web_rev_now})
        self.assertEqual(sc_pub_old, 409)

        # Enter an active Map 3 battle room with two non-admin players (gm_a & gm_b) to verify P1-2, P1-3, P1-5, P1-6, P2-1!
        ca, cid_a = await self._login_game("gm_a", "局内甲")
        cb, cid_b = await self._login_game("gm_b", "局内乙")
        m3 = self.gw.rooms319.catalog.maps[3]
        opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
        await ca.send(struct.pack("<BBB32s32s", 14, 0, 4, b"GuardRm", b"") + opts)
        await ca.send(b"\x00\x01")
        rid = 0
        while True:
            f = await ca.receive()
            if f == b"\x00\x01":
                break
            if f[:2] == b"\x0e\x03":
                rid = struct.unpack_from("<I", f, 2)[0]
        await cb.send(struct.pack("<BBIB", 14, 2, rid, 0)); await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass
        for c in (ca, cb):
            await c.send(b"\x04\x1a"); await c.send(b"\x00\x01")
            while await c.receive() != b"\x00\x01":
                pass
        await cb.send(b"\x0e\x1b"); await cb.send(b"\x00\x01")
        while await cb.receive() != b"\x00\x01":
            pass
        await ca.send(b"\x0e\x17")
        for c in (ca, cb):
            await c.send(struct.pack("<BBH", 14, 0x37, 3)); await c.send(b"\x00\x01")
            while await c.receive() != b"\x00\x01":
                pass

        sess_a = self.gw.rooms319.members[cid_a]
        sess_b = self.gw.rooms319.members[cid_b]
        st = self.gw.rooms319.settings[rid]
        world = st.current.world
        st.current.positions[cid_a] = (-20.0, 10.0, 2.0)
        st.current.positions[cid_b] = (20.0, 10.0, 2.0)

        # P1-5: Non-member Admin calling /api/editor/sync_room MUST return synced_rooms=0 and NOT mutate gm_a/gm_b's room!
        orig_npc_ids = set(world.npcs.keys())
        sc_sr_adm, sr_adm = sadm.request("POST", "/api/editor/sync_room", {"map_id": 3})
        self.assertEqual(sc_sr_adm, 200)
        self.assertEqual(sr_adm["synced_rooms"], 0)
        self.assertEqual(set(world.npcs.keys()), orig_npc_ids)

        # P1-2: In-game A `/ed clear` -> B `/ed 放 塔` -> A `/ed 撤销` rejected (`撤销冲突`), B's tower survives!
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 清空")
        self.gw.rooms319.handle_editor_chat(sess_b, "/ed 放 塔")
        b_tower_id = max(world.npcs.keys())
        rep_conflict = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 撤销")
        self.assertIn("撤销冲突", rep_conflict)
        self.assertIn(b_tower_id, world.npcs)

        # P1-3: Stale in-game room (collab_revision=0) calling `/ed 提交` MUST be rejected without overwriting newer Web collab!
        rep_stale_sub = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 提交")
        self.assertIn("共享提交被拒", rep_stale_sub)
        _, st_after_stale = sb.request("GET", "/api/editor/state?map_id=3")
        self.assertTrue(any(e["id"] == b2_id for e in st_after_stale["entities"]))

        # P1-3a (merge-after-delete): load rN -> Web deletes entity (rN+1) -> in-game `/ed 合并草稿 共享` MUST NOT advance collab_revision!
        rep_lc = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 加载共享")
        self.assertIn("已加载共享协作草稿", rep_lc)
        loaded_rev = world.collab_revision
        self.assertEqual(loaded_rev, st_after_stale["collab_revision"])
        self.assertEqual(sb.request("POST", "/api/editor/op", {"map_id": 3, "op": "delete", "id": b2_id})[0], 200)
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 合并草稿 共享")
        self.assertEqual(world.collab_revision, loaded_rev)
        rep_sub_after_merge = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 提交")
        self.assertIn("共享提交被拒", rep_sub_after_merge)
        _, st_still_del = sb.request("GET", "/api/editor/state?map_id=3")
        self.assertFalse(any(e["id"] == b2_id for e in st_still_del["entities"]))

        # P1-3b (loadcollab -> undo): undoing `/ed 加载共享` MUST revert `world.collab_revision` so stale `/ed 提交` is still rejected!
        world.collab_revision = 0
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 加载共享")
        self.assertEqual(world.collab_revision, st_still_del["collab_revision"])
        rep_undo_lc = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 撤销")
        self.assertIn("已撤销", rep_undo_lc)
        self.assertEqual(world.collab_revision, 0)
        rep_sub_after_undo = self.gw.rooms319.handle_editor_chat(sess_a, "/ed 提交")
        self.assertIn("共享提交被拒", rep_sub_after_undo)

        # P1-6: Account named `_collab` saving personal draft MUST NOT collide with shared collab file!
        store = self.gw.rooms319.layout_store
        p_personal = store.draft_path_for("_collab", 3, "huangjincheng.osm")
        p_shared = store.collab_path_for(3, "huangjincheng.osm")
        self.assertNotEqual(p_personal.resolve(), p_shared.resolve())
        store.save_draft("_collab", 3, "黄金城", "huangjincheng.osm", 1, [])
        shared_data = json.loads(p_shared.read_text(encoding="utf-8"))
        self.assertEqual(shared_data.get("scope"), "collab")

        # P1-6b: Legacy personal draft at `drafts/collab/miwusenlin_id1.json` (scope='draft') MUST NOT hijack collab view!
        legacy_personal_dir = store.drafts_directory / "collab"
        legacy_personal_dir.mkdir(parents=True, exist_ok=True)
        (legacy_personal_dir / "miwusenlin_id1.json").write_text(
            json.dumps({"schema_version": 2, "scope": "draft", "revision": 1, "author": "collab", "map_id": 1, "entities": []}),
            encoding="utf-8",
        )
        self.assertIsNone(store.load_collab(1, "miwusenlin.osm"))
        self.assertIsNone(store.collab_summary(1, "miwusenlin.osm"))
        leg_draft = store.load_draft("collab", 1, "miwusenlin.osm")
        self.assertIsNotNone(leg_draft)
        self.assertEqual(leg_draft.get("scope"), "draft")
        pub_m1 = json.loads((self.maps_dir / "miwusenlin_id1.json").read_text(encoding="utf-8"))
        _, st_m1 = sb.request("GET", "/api/editor/state?map_id=1")
        self.assertEqual(len(st_m1["entities"]), len(pub_m1["entities"]))

        # P1-6c: Dual legacy collab directories (`_collab` r2 vs `collab` r8) MUST migrate the NEWEST (r8) and archive r2!
        legacy_collab_dir = store.drafts_directory / "_collab"
        legacy_collab_dir.mkdir(parents=True, exist_ok=True)
        (legacy_collab_dir / "haizeilaixi_id2000.json").write_text(
            json.dumps({"schema_version": 2, "scope": "collab", "revision": 2, "updated_at": 1797415531, "author": "old_vet", "map_id": 2000, "entities": [{"id": 9500, "kind": "tower", "base_id": 12000, "camp": 1, "x": -30.0, "y": 10.0, "z": 0.0, "hp": 500}]}),
            encoding="utf-8",
        )
        legacy_collab2_dir = store.drafts_directory / "collab"
        legacy_collab2_dir.mkdir(parents=True, exist_ok=True)
        (legacy_collab2_dir / "haizeilaixi_id2000.json").write_text(
            json.dumps({"schema_version": 2, "scope": "collab", "revision": 8, "updated_at": 1797415532, "author": "new_vet", "map_id": 2000, "entities": [{"id": 9501, "kind": "tower", "base_id": 12000, "camp": 2, "x": 30.0, "y": 10.0, "z": 0.0, "hp": 500}]}),
            encoding="utf-8",
        )
        mig = store.load_collab(2000, "haizeilaixi.osm")
        self.assertIsNotNone(mig)
        self.assertEqual(mig["revision"], 8)
        self.assertAlmostEqual(mig["entities"][0]["x"], 30.0)
        self.assertTrue(store.collab_path_for(2000, "haizeilaixi.osm").is_file())
        self.assertTrue(any(p.name.startswith("haizeilaixi_id2000_legacy__collab_r2_") for p in (store.collab_path_for(2000, "haizeilaixi.osm").parent / ".backups").glob("*.bak")))

        # P1-6d (P2): Legacy personal draft for account literally named `users` MUST appear in `list_drafts()`!
        users_legacy_dir = store.drafts_directory / "users"
        users_legacy_dir.mkdir(parents=True, exist_ok=True)
        (users_legacy_dir / "miwusenlin_id1.json").write_text(
            json.dumps({"schema_version": 2, "scope": "draft", "revision": 1, "author": "users", "map_id": 1, "entities": []}),
            encoding="utf-8",
        )
        listed_m1 = store.list_drafts(1, "miwusenlin.osm")
        self.assertTrue(any(r["account"] == "users" for r in listed_m1))

        # P1-6e (P2): Malformed `updated_at: null` in collab metadata MUST NOT crash `collab_summary` or hide map from `list_maps()`!
        p2000 = store.collab_path_for(2000, "haizeilaixi.osm")
        d2000 = json.loads(p2000.read_text(encoding="utf-8"))
        d2000["updated_at"] = None
        p2000.write_text(json.dumps(d2000), encoding="utf-8")
        csum2000 = store.collab_summary(2000, "haizeilaixi.osm")
        self.assertIsNotNone(csum2000)
        self.assertIsInstance(csum2000["updated_at"], int)
        self.assertTrue(any(m["map_id"] == 2000 for m in self.web_editor.list_maps()))

        # P2-1: Peace Mode freezes active burn DoT!
        self.gw.rooms319.handle_editor_chat(sess_a, "/ed 和平 开")
        c_state = st.current.combat.combatants[cid_b]
        c_state.cur_hp = 100
        now_t = time.monotonic()
        c_state.statuses[STATUS_BURN_BASE] = (cid_a, now_t + 5.0, now_t - 0.5)
        st.current.combat.tick(now=now_t + 1.0)
        self.assertEqual(c_state.cur_hp, 100)

        # P2-2: Strict concurrent login rate limit under _auth_lock before PBKDF2!
        test_ip = "198.51.100.77"
        for _ in range(14):
            sc_f, _, _ = self.web_editor.login(test_ip, "web_a", "wrong_pw")
            self.assertEqual(sc_f, 401)
        entered = []
        enter_lock = threading.Lock()
        orig_verify = self.gw.account_store.verify_md5

        def _slow_verify(acc: str, md5_hex: str) -> bool:
            with enter_lock:
                entered.append(acc)
            time.sleep(0.08)
            return orig_verify(acc, md5_hex)

        self.gw.account_store.verify_md5 = _slow_verify
        try:
            barrier = threading.Barrier(2)
            statuses: list[int] = []

            def _worker() -> None:
                barrier.wait()
                code_w, _, _ = self.web_editor.login(test_ip, "web_a", "wrong_pw")
                statuses.append(code_w)

            t1 = threading.Thread(target=_worker)
            t2 = threading.Thread(target=_worker)
            t1.start(); t2.start(); t1.join(); t2.join()
            self.assertEqual(sorted(statuses), [401, 429])
            self.assertEqual(len(entered), 1)
        finally:
            self.gw.account_store.verify_md5 = orig_verify

        # P2-3: Non-ASCII CSRF -> 403, huge 10**400 cursor -> 400, surrogate password -> 400 (ZERO 500s!)
        self.assertFalse(WebMapEditorService319.verify_csrf({"csrf": "abc"}, "非ASCII令牌"))
        sc_cur_big, _ = sa.request("POST", "/api/editor/op", raw_body=b'{"map_id":3,"op":"cursor","x":1e400,"z":0}')
        self.assertEqual(sc_cur_big, 400)
        sc_cur_huge_int, _ = sa.request("POST", "/api/editor/op", raw_body=b'{"map_id":3,"op":"cursor","x":' + (b"1" + b"0" * 400) + b',"z":0}')
        self.assertEqual(sc_cur_huge_int, 400)
        sc_sur, _, _ = self.web_editor.login("198.51.100.88", "web_a", "\ud800")
        self.assertEqual(sc_sur, 400)

        # P2-4: GET /api/editor/me with forged Host header MUST return 403!
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=5)
        try:
            conn.request("GET", "/api/editor/me", headers={"Host": "evil.example:18319", "Cookie": sa.cookie})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
        finally:
            conn.close()

    def test_4_frontend_js_out_of_order_writes_and_mid_switch_publish_guard(self) -> None:
        """Execute real EDITOR_HTML <script> in Node to prove P1-4 & P2-5 async race fixes."""
        import re
        import shutil
        import subprocess
        from server.myhero_319_web_editor import EDITOR_HTML

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not available")
        m = re.search(r"<script>\s*(.*)\s*</script>", EDITOR_HTML, re.S)
        self.assertIsNotNone(m)
        script_body = m.group(1)
        harness = r"""
const assert = require("assert");
const els = {};
function makeEl(id) {
  return {
    id, value: "", textContent: "", checked: true, disabled: false,
    style: {},
    classList: { toggle() {} },
    parentElement: { getBoundingClientRect: () => ({ width: 800, height: 600 }) },
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 }),
    getContext: () => ({
      setTransform() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {},
      stroke() {}, setLineDash() {}, fillRect() {}, strokeRect() {}, arc() {}, fill() {},
      closePath() {}, fillText() {}, save() {}, restore() {},
    }),
    addEventListener() {},
    querySelectorAll: () => [],
    appendChild() {}, append() {},
  };
}
const getEl = id => (els[id] = els[id] || makeEl(id));
global.document = {
  getElementById: getEl,
  createElement: () => makeEl("dyn"),
  activeElement: null,
};
global.window = { devicePixelRatio: 1, addEventListener() {} };
global.confirm = () => true;
global.setInterval = () => 0;

function mkState(mapId, rev) {
  return {
    map_id: mapId, map_name: "M" + mapId, osm_file: "x.osm", mode_type: 1, mode_name: "夺旗",
    public_revision: 1, collab_revision: rev, last_author: "a",
    camp_anchors: {}, entities: [],
    geometry: { waters: [], shapes: [], starts: [], bounds: { min_x: -50, max_x: 50, min_z: -50, max_z: 50 } },
    presence: [], live_players: [], recent_log: [], my_undo_depth: 1,
    can_publish: true, palette: [], max_entities: 128,
  };
}
function deferred() {
  let res;
  const p = new Promise(r => { res = r; });
  return { p, resolve: v => res({ ok: true, status: 200, json: async () => v }) };
}

const opResolvers = [];
let map503Def = null;
const publishCalls = [];

global.fetch = (url, opts = {}) => {
  if (url === "/api/editor/me") {
    return Promise.resolve({ ok: true, status: 200, json: async () => ({ account: "986036734", csrf: "tok", can_publish: true }) });
  }
  if (url === "/api/editor/maps") {
    return Promise.resolve({ ok: true, status: 200, json: async () => ({ maps: [
      { map_id: 3, map_name: "黄金城", mode_name: "夺旗", collab_buildings: 0, online_editors: 1 },
      { map_id: 503, map_name: "黄金城团队", mode_name: "团队", collab_buildings: 0, online_editors: 1 },
    ] }) });
  }
  if (url === "/api/editor/state?map_id=3") {
    return Promise.resolve({ ok: true, status: 200, json: async () => mkState(3, 2) });
  }
  if (url === "/api/editor/state?map_id=503") {
    if (!map503Def) {
      map503Def = deferred();
      return map503Def.p;
    }
    return Promise.resolve({ ok: true, status: 200, json: async () => mkState(503, 7) });
  }
  if (url === "/api/editor/op") {
    const d = deferred();
    opResolvers.push(d);
    return d.p;
  }
  if (url === "/api/editor/publish") {
    publishCalls.push(JSON.parse(opts.body));
    return Promise.resolve({ ok: true, status: 200, json: async () => ({ ok: true, message: "ok" }) });
  }
  throw new Error("unexpected url: " + url);
};
""" + "\n" + script_body + r"""
(async () => {
  // Wait for boot -> Map 3 loaded at r2
  await new Promise(r => setTimeout(r, 30));
  assert.strictEqual(els.revBadge.textContent, "共享 r2 / 公共 r1");

  // Scenario 1 (P2-5): Two concurrent write ops on Map 3 -> r3 resolves BEFORE r2 -> UI MUST NOT roll back to r2!
  const p1 = els.undoBtn.onclick();
  const p2 = els.undoBtn.onclick();
  assert.strictEqual(opResolvers.length, 2);
  opResolvers[1].resolve(mkState(3, 3));
  await p2;
  assert.strictEqual(els.revBadge.textContent, "共享 r3 / 公共 r1");
  opResolvers[0].resolve(mkState(3, 2));
  await p1;
  assert.strictEqual(els.revBadge.textContent, "共享 r3 / 公共 r1");

  // Scenario 2 (P1-4): Switch Map 3 -> Map 503; while Map 503 load is pending, click Publish -> MUST send ZERO publish requests!
  const loadP = els.mapSel.onchange({ target: { value: "503" } });
  assert.strictEqual(els.pubBtn.disabled, true);
  await els.pubBtn.onclick();
  assert.strictEqual(publishCalls.length, 0);

  // Once Map 503 finishes loading at r7, Publish sends exact {map_id: 503, expected_collab_revision: 7}!
  map503Def.resolve(mkState(503, 7));
  await loadP;
  assert.strictEqual(els.pubBtn.disabled, false);
  await els.pubBtn.onclick();
  assert.strictEqual(publishCalls.length, 1);
  assert.strictEqual(publishCalls[0].map_id, 503);
  assert.strictEqual(publishCalls[0].expected_collab_revision, 7);
  console.log("JS_RACE_GUARDS_OK");
})().catch(e => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run([node_bin, "-"], input=harness, capture_output=True, text=True, encoding="utf-8", timeout=15)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("JS_RACE_GUARDS_OK", proc.stdout)

    async def test_5_minimap_rotation_minecraft_ops_and_save_progress(self) -> None:
        """Verify HD minimap API, 3D NPC rotation (04/a4 + /ed 旋 + Web), Minecraft ops, and save_progress."""
        c1, cid1 = await self._login_game("mc_builder", "红石建筑师")
        m3 = self.gw.rooms319.catalog.maps[3]
        opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
        await c1.send(struct.pack("<BBB32s32s", 14, 0, 4, b"MCMode", b"") + opts)
        await c1.send(b"\x00\x01")
        rid = 0
        while True:
            f = await c1.receive()
            if f == b"\x00\x01":
                break
            if f[:2] == b"\x0e\x03":
                rid = struct.unpack_from("<I", f, 2)[0]
        await c1.send(b"\x04\x1a"); await c1.send(b"\x00\x01")
        while await c1.receive() != b"\x00\x01":
            pass
        await c1.send(b"\x0e\x17")
        await c1.send(struct.pack("<BBH", 14, 0x37, 3))
        await c1.send(b"\x00\x01")
        while await c1.receive() != b"\x00\x01":
            pass

        sess1 = self.gw.rooms319.members[cid1]
        st = self.gw.rooms319.settings[rid]
        world = st.current.world
        st.current.positions[cid1] = (-20.0, 10.0, 8.0)
        st.current.yaw_bytes[cid1] = 64  # 90 degrees (+X facing)

        base = f"http://127.0.0.1:{self.http_port}"
        # 1. Unauthenticated minimap rejected (401); authenticated returns valid JPEG (200)
        anon = _HttpSession(base)
        st_mm_unauth, _ = anon.request("GET", "/api/editor/minimap?map_id=3")
        self.assertEqual(st_mm_unauth, 401)

        s = _HttpSession(base)
        self.assertEqual(s.request("POST", "/api/editor/login", {"account": "mc_builder", "password": "Pass319!"})[0], 200)
        req = urllib.request.Request(base + "/api/editor/minimap?map_id=3", headers={"Cookie": s.cookie})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            mm_bytes = resp.read()
            self.assertTrue(mm_bytes.startswith(b"\xff\xd8"), "expected valid JPEG header")

        # 2. State exposes real 3.19 minimap bounds + my_player 3D pose + live_players
        sc_st, st_data = s.request("GET", "/api/editor/state?map_id=3")
        self.assertEqual(sc_st, 200)
        self.assertIsNotNone(st_data["minimap"])
        self.assertEqual(st_data["minimap"]["min_x"], -292.0)
        self.assertEqual(st_data["minimap"]["min_z"], -120.0)
        self.assertIsNotNone(st_data["my_player"])
        self.assertAlmostEqual(st_data["my_player"]["yaw_deg"], 90.0, places=1)

        # 3. Minecraft place_at_player (3m forward along +X -> x=-17.0, z=8.0, yaw=90°) + auto_sync emits 04/a4!
        sess1.pending_frames.clear()
        sc_pl, d_pl = s.request("POST", "/api/editor/op", {
            "map_id": 3, "op": "place_at_player", "preset": "tower", "camp": 1,
            "yaw_deg": "follow", "forward_dist": 3.0, "mirror": False, "auto_sync": True,
        })
        self.assertEqual(sc_pl, 200)
        tid = d_pl["added_ids"][0]
        ent = next(e for e in d_pl["entities"] if e["id"] == tid)
        self.assertAlmostEqual(ent["x"], -17.0, places=1)
        self.assertAlmostEqual(ent["yaw_deg"], 90.0, places=1)
        # Live room world must have yaw_deg=90.0 and have queued 7-byte 04/a4 turn packet!
        self.assertAlmostEqual(world.npcs[tid].yaw_deg, 90.0, places=1)
        self.assertTrue(any(len(fr) == 7 and fr[:2] == b"\x04\xa4" for fr in sess1.pending_frames))

        # 4. Web rotate +45° -> 135°, then undo -> 90°!
        sc_rot, d_rot = s.request("POST", "/api/editor/op", {
            "map_id": 3, "op": "rotate", "id": tid, "delta": 45, "auto_sync": True,
        })
        self.assertEqual(sc_rot, 200)
        self.assertAlmostEqual(next(e for e in d_rot["entities"] if e["id"] == tid)["yaw_deg"], 135.0, places=1)
        self.assertAlmostEqual(world.npcs[tid].yaw_deg, 135.0, places=1)
        sc_ru, d_ru = s.request("POST", "/api/editor/op", {"map_id": 3, "op": "undo", "auto_sync": True})
        self.assertEqual(sc_ru, 200)
        self.assertAlmostEqual(next(e for e in d_ru["entities"] if e["id"] == tid)["yaw_deg"], 90.0, places=1)

        # 5. In-game `/ed 旋 +90` rotates nearest tower to 180° and emits 04/a4!
        sess1.pending_frames.clear()
        rep_rot = self.gw.rooms319.handle_editor_chat(sess1, "/ed 旋 +90\x00")
        self.assertIn("180°", rep_rot)
        self.assertAlmostEqual(world.npcs[tid].yaw_deg, 180.0, places=1)
        self.assertTrue(any(len(fr) == 7 and fr[:2] == b"\x04\xa4" for fr in sess1.pending_frames))

        # 6. Web teleport, peace, extend, and explicit save_progress (persisted across sessions!)
        sc_tp, d_tp = s.request("POST", "/api/editor/op", {"map_id": 3, "op": "teleport", "x": 12.5, "z": -6.5})
        self.assertEqual(sc_tp, 200)
        self.assertAlmostEqual(st.current.positions[cid1][0], 12.5, places=1)
        sc_pc, _ = s.request("POST", "/api/editor/op", {"map_id": 3, "op": "peace", "enabled": True})
        self.assertEqual(sc_pc, 200)
        self.assertTrue(world.editor_peace_mode)
        sc_ex, d_ex = s.request("POST", "/api/editor/op", {"map_id": 3, "op": "extend"})
        self.assertEqual(sc_ex, 200)
        self.assertIn("延长", d_ex["message"])
        sc_sp, d_sp = s.request("POST", "/api/editor/op", {"map_id": 3, "op": "save_progress"})
        self.assertEqual(sc_sp, 200)
        self.assertIn("永久保存", d_sp["message"])
        self.assertGreaterEqual(d_sp["collab_revision"], 1)


if __name__ == "__main__":
    unittest.main()
