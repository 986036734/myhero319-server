"""Regression tests for:
1. All 45 production maps in `data/maps_319/*.json` having auto-placed buildings cleanly cleared while preserving native anchors & mode entities.
2. Veteran-player Map Editor v2 workflow (`/ed 镜像`, short aliases, smart default camp, `.osm` Y snapping, `/ed 调`, `/ed 阵营`, `/ed 复制`, `/ed 清建筑`, `/ed 草稿列表`, `/ed 发布 同图`, `/ed 延时`).
3. All 4 post-launch edge cases flagged by GPT-6.3-Astra (high) on 6f29030:
   - Unified blueprint capacity (128 entities with 1 hidden boss blocks 129th place) + undo does not pop stack on failure.
   - Single-wave dual-boss kill `40114` -> delete corpse -> clear + undo preserves alive `40141`.
   - `npc_id == item_id == 0xFFFFFFFF` carry pickup with `CARRY_OBJ_ITEM (3)` enters item branch (not rejected as NPC).
   - `editor_clear_all()` pre-encodes removal frames before releasing carry state so injected failure leaves princess carrier intact.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
from pathlib import Path
import struct
import tempfile
import time
import unittest

from server import myhero_319_gateway as gw319
from server import myhero_postauth_codec as post
from server.myhero_319_gateway import Gateway319
from server.myhero_319_map_editor import (
    AdminMapEditor319,
    BUILDING_KINDS,
    MAX_EDITOR_NPCS,
    MapLayoutStore319,
)
from server.myhero_319_p4_combat import BattleCombat319
from server.myhero_319_p5_world import (
    BOSS_PVE_MONSTERS,
    BattleWorld319,
    CARRY_OBJ_ITEM,
    SceneItem319,
)
from server.myhero_319_rooms import MAP
from tests.test_myhero_319_batch1_live_fixes import _Client


class MapEditorV2AndClearedMapsTest(unittest.IsolatedAsyncioTestCase):
    def test_1_all_45_production_maps_cleared_of_auto_buildings(self) -> None:
        maps_dir = Path(__file__).resolve().parents[1] / "data" / "maps_319"
        files = sorted(maps_dir.glob("*.json"))
        self.assertEqual(len(files), 45)
        for f in files:
            data = json.loads(f.read_text(encoding="utf-8"))
            ents = data.get("entities", [])
            leftover = [e for e in ents if str(e.get("kind", "")) in BUILDING_KINDS]
            self.assertEqual(leftover, [], f"{f.name} still has buildings: {leftover}")
            if data.get("mode_type") in (15, 16):
                monsters = [e for e in ents if e.get("kind") == "monster"]
                self.assertGreaterEqual(len(monsters), 3, f"{f.name} lost expedition monsters")
            if data.get("mode_type") == 1:
                princesses = [e for e in ents if e.get("kind") == "princess"]
                self.assertEqual(len(princesses), 2, f"{f.name} lost Mode 1 princesses")

    def test_2_veteran_builder_v2_mirror_nudge_camp_copy_clearb_drafts_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            maps_dir = Path(tmp) / "maps_319"
            maps_dir.mkdir(parents=True, exist_ok=True)
            src_maps = Path(__file__).resolve().parents[1] / "data" / "maps_319"
            for name in ("huangjincheng_id3.json", "huangjincheng_id503.json", "miwusenlin_id1.json"):
                (maps_dir / name).write_bytes((src_maps / name).read_bytes())

            store = MapLayoutStore319(maps_dir)
            editor = AdminMapEditor319(store, admin_accounts={"986036734"}, allow_all_registered=True, auto_save=False)
            comb = BattleCombat319(3, "huangjincheng.osm", {101: 1}, {101: (-30.0, 10.0, 5.0)}, mode_type=1)
            world = BattleWorld319(3, "玛雅黄金城", "huangjincheng.osm", 1, comb, layout_store=store)
            init_non_bld = len(world.npcs)
            self.assertGreater(init_non_bld, 0)

            # 1. Single-char alias + smart default camp (x=-30 -> Blue 1, tree -> Neutral 0)
            rep1, f1 = editor.handle_command("veteran_a", 101, "/ed 放 战", world, (-30.0, 10.0, 5.0))
            self.assertIn("已放置", rep1)
            self.assertTrue(f1)
            war_npc = max(world.npcs.values(), key=lambda n: n.npc_id)
            self.assertEqual((war_npc.kind, war_npc.base_id, war_npc.camp), ("weapon_building", 11008, 1))

            # 2. Mirror mode ON -> single `/ed 放 塔` spawns Blue + Red pair, single `/ed 撤销` removes BOTH!
            rep_m, _ = editor.handle_command("veteran_a", 101, "/ed 镜像 开", world, (-20.0, 10.0, 8.0))
            self.assertIn("已开启", rep_m)
            before_m = len(world.npcs)
            rep_mp, f_mp = editor.handle_command("veteran_a", 101, "/ed 放 塔", world, (-20.0, 10.0, 8.0))
            self.assertIn("已镜像放置", rep_mp)
            self.assertEqual(len(world.npcs), before_m + 2)
            self.assertTrue(f_mp)
            towers = [n for n in world.npcs.values() if n.kind == "tower"]
            self.assertEqual(sorted(t.camp for t in towers), [1, 2])
            self.assertEqual(sorted(round(t.x, 1) for t in towers), [-20.0, 20.0])
            rep_u, _ = editor.handle_command("veteran_a", 101, "/ed 撤销", world, (-20.0, 10.0, 8.0))
            self.assertIn("delete_many", rep_u)
            self.assertEqual(len(world.npcs), before_m)

            # Turn mirror off for targeted edit tests
            editor.handle_command("veteran_a", 101, "/ed 镜像 关", world, (-30.0, 10.0, 5.0))

            # 3. Precision nudge `/ed 调 东 2.5` (defaults to nearest!) + undo
            orig_x = war_npc.x
            rep_n, f_n = editor.handle_command("veteran_a", 101, "/ed 调 东 2.5", world, (-30.0, 10.0, 5.0))
            self.assertIn("已微调", rep_n)
            self.assertTrue(f_n)
            self.assertAlmostEqual(war_npc.x, orig_x + 2.5, places=2)
            editor.handle_command("veteran_a", 101, "/ed 撤销", world, (-30.0, 10.0, 5.0))
            self.assertAlmostEqual(war_npc.x, orig_x, places=2)

            # 4. Quick camp flip `/ed 阵营 红` (defaults to nearest!) + undo
            rep_c, f_c = editor.handle_command("veteran_a", 101, "/ed 阵营 红", world, (-30.0, 10.0, 5.0))
            self.assertIn("阵营改为 2", rep_c)
            self.assertEqual(war_npc.camp, 2)
            self.assertEqual(world.editor_get_blueprint_spec(war_npc.npc_id)["camp"], 2)
            self.assertTrue(f_c)
            editor.handle_command("veteran_a", 101, "/ed 撤销", world, (-30.0, 10.0, 5.0))
            self.assertEqual(war_npc.camp, 1)

            # 5. Quick copy `/ed 复制` duplicates last building under player feet
            rep_cp, f_cp = editor.handle_command("veteran_a", 101, "/ed 复制", world, (-40.0, 10.0, 12.0))
            self.assertIn("已复制放置 1 个", rep_cp)
            self.assertTrue(f_cp)

            # 6. Clear buildings only `/ed 清建筑` removes ONLY buildings, leaves princess/portal/tree/ore intact!
            rep_cb, f_cb = editor.handle_command("veteran_a", 101, "/ed 清建筑", world, (0.0, 10.0, 0.0))
            self.assertIn("已清空本房 2 座建筑", rep_cb)
            self.assertEqual(len(world.npcs), init_non_bld)
            self.assertTrue(f_cb)
            editor.handle_command("veteran_a", 101, "/ed 撤销", world, (0.0, 10.0, 0.0))
            self.assertEqual(len(world.npcs), init_non_bld + 2)

            # 7. Collaborative draft list + admin preview + `/ed 发布 同图` syncing building layer to id503 (NOT miwusenlin!)
            editor.handle_command("veteran_a", 101, "/ed 保存", world, (0.0, 10.0, 0.0))
            editor.handle_command("veteran_b", 101, "/ed 放 堡 红 25 5", world, (25.0, 10.0, 5.0))
            editor.handle_command("veteran_b", 101, "/ed 保存", world, (0.0, 10.0, 0.0))
            rep_dl, _ = editor.handle_command("986036734", 101, "/ed 草稿列表", world, (0.0, 10.0, 0.0))
            self.assertIn("veteran_a(2建筑", rep_dl)
            self.assertIn("veteran_b(3建筑", rep_dl)
            rep_ld, _ = editor.handle_command("986036734", 101, "/ed 加载草稿 veteran_b", world, (0.0, 10.0, 0.0))
            self.assertIn("已加载账号 veteran_b", rep_ld)
            rep_pub, _ = editor.handle_command("986036734", 101, "/ed 发布 同图", world, (0.0, 10.0, 0.0))
            self.assertIn("huangjincheng_id503.json", rep_pub)
            d503 = json.loads((maps_dir / "huangjincheng_id503.json").read_text(encoding="utf-8"))
            b503 = [e for e in d503["entities"] if e["kind"] in BUILDING_KINDS]
            self.assertEqual(len(b503), 3)
            # Mode 8 (id503) MUST NOT receive Mode 1 princesses!
            self.assertEqual([e for e in d503["entities"] if e["kind"] == "princess"], [])
            # Unrelated osm_file (miwusenlin_id1.json) MUST remain untouched (0 buildings)!
            d1 = json.loads((maps_dir / "miwusenlin_id1.json").read_text(encoding="utf-8"))
            self.assertEqual([e for e in d1["entities"] if e["kind"] in BUILDING_KINDS], [])

    def test_3_four_post_launch_edge_cases_from_gpt63astra_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MapLayoutStore319(Path(tmp) / "maps")
            editor = AdminMapEditor319(store, admin_accounts={"986036734"}, allow_all_registered=True, auto_save=False)

            # Edge 1: 128-entity Expedition blueprint with 1 hidden Wave 3 boss -> placing 129th MUST be blocked,
            # AND if undo raises, stack MUST NOT pop!
            c1 = BattleCombat319(2000, "haizeilaixi.osm", {1: 1}, {1: (0.0, 10.0, 0.0)}, mode_type=15)
            w1 = BattleWorld319(2000, "exp", "haizeilaixi.osm", 15, c1, layout_store=None)
            specs_128 = [
                {"id": 1, "kind": "monster", "base_id": 40106, "camp": 2, "x": 1.0, "y": 10.0, "z": 1.0, "hp": 100},
                {"id": 2, "kind": "monster", "base_id": 40107, "camp": 2, "x": 2.0, "y": 10.0, "z": 1.0, "hp": 100},
                {"id": 3, "kind": "monster", "base_id": 40114, "camp": 2, "x": 3.0, "y": 10.0, "z": 1.0, "hp": 100},
            ] + [
                {"id": i, "kind": "tower", "base_id": 12000, "camp": 1, "x": float(i % 20), "y": 10.0, "z": 5.0, "hp": 800}
                for i in range(4, MAX_EDITOR_NPCS + 1)
            ]
            w1.editor_restore_snapshot(specs_128)
            self.assertEqual(len(w1.npcs), MAX_EDITOR_NPCS - 1)  # 1 boss hidden on Wave 1
            self.assertEqual(len(w1.editor_blueprint_specs()), MAX_EDITOR_NPCS)
            rep_cap, _ = editor.handle_command("986036734", 1, "/ed 放 塔 蓝 5 5", w1, (5.0, 10.0, 5.0))
            self.assertIn("超过上限", rep_cap)
            self.assertEqual(len(w1.editor_blueprint_specs()), MAX_EDITOR_NPCS)

            # Undo failure must preserve undo stack!
            editor._push_undo(w1, {"op": "restore_clear", "specs": [{"id": -1, "kind": "tower", "base_id": 12000, "x": 1.0, "z": 1.0}]})
            stack_before = len(editor._undo_stacks[id(w1)])
            rep_uf, _ = editor.handle_command("986036734", 1, "/ed 撤销", w1, (0.0, 10.0, 0.0))
            self.assertIn("撤销失败", rep_uf)
            self.assertEqual(len(editor._undo_stacks[id(w1)]), stack_before)

            # Edge 2: Single-wave dual-boss -> kill 40114 -> `/ed del` corpse -> `/ed clear` + `/ed undo` MUST keep 40141 alive!
            c2 = BattleCombat319(2000, "haizeilaixi.osm", {2: 1}, {2: (0.0, 10.0, 0.0)}, mode_type=15)
            w2 = BattleWorld319(2000, "exp", "haizeilaixi.osm", 15, c2, layout_store=None)
            w2.editor_restore_snapshot([
                {"id": 301, "kind": "monster", "base_id": 40114, "camp": 2, "x": 5.0, "y": 10.0, "z": 5.0, "hp": 100},
                {"id": 302, "kind": "monster", "base_id": 40141, "camp": 2, "x": 10.0, "y": 10.0, "z": 5.0, "hp": 100},
            ])
            self.assertEqual(w2.pve_total_waves, 1)
            w2.handle_npc_hit(2, 301, 99999)
            editor.handle_command("986036734", 2, "/ed del 301", w2, (5.0, 10.0, 5.0))
            editor.handle_command("986036734", 2, "/ed clear", w2, (0.0, 10.0, 0.0))
            editor.handle_command("986036734", 2, "/ed undo", w2, (0.0, 10.0, 0.0))
            alive_boss_bids = [n.base_id for n in w2.npcs.values() if n.kind == "monster" and n.cur_hp > 0]
            self.assertEqual(alive_boss_bids, [40141])
            _, won = w2.handle_npc_hit(2, 302, 99999)
            self.assertTrue(won)

            # Edge 3: npc_id == item_id == 0xFFFFFFFF -> CARRY_OBJ_ITEM (3) picks up weapon item (NOT rejected with 04/2e!)
            c3 = BattleCombat319(3, "huangjincheng.osm", {3: 1}, {3: (0.0, 10.0, 0.0)}, mode_type=1)
            w3 = BattleWorld319(3, "maya", "huangjincheng.osm", 1, c3, layout_store=None)
            w3.editor_restore_snapshot([
                {"id": 0xFFFFFFFF, "kind": "tower", "base_id": 12000, "camp": 1, "x": 5.0, "y": 10.0, "z": 5.0, "hp": 800},
            ])
            w3.items[0xFFFFFFFF] = SceneItem319(item_id=0xFFFFFFFF, base_id=11, x=0.0, y=10.0, z=0.0)
            bc_c, priv_c = w3.handle_carry_request(3, 0xFFFFFFFF, CARRY_OBJ_ITEM)
            self.assertTrue(bc_c)
            self.assertFalse(any(f[:2] == b"\x04\x2e" for f in priv_c))
            self.assertIn(3, w3.pending_pickups)

            # Edge 4: Carrying princess when encode_remove_npc raises in editor_clear_all() -> carry, speed & carrier_id ALL intact!
            c4 = BattleCombat319(3, "huangjincheng.osm", {4: 1}, {4: (0.0, 10.0, 0.0)}, mode_type=1)
            w4 = BattleWorld319(3, "maya", "huangjincheng.osm", 1, c4, layout_store=None)
            w4.editor_restore_snapshot([
                {"id": 501, "kind": "princess", "base_id": 13000, "camp": 1, "x": 0.0, "y": 10.0, "z": 0.0, "hp": 1000},
            ])
            w4.handle_carry_request(4, 501, 2)
            self.assertIn(4, w4.carrying)
            self.assertEqual(w4.npcs[501].carrier_id, 4)
            speed_before = c4.combatants[4].move_speed
            orig_enc = w4.encode_remove_npc
            try:
                w4.encode_remove_npc = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("injected_remove_err"))  # type: ignore[method-assign]
                with self.assertRaises(RuntimeError):
                    w4.editor_clear_all()
            finally:
                w4.encode_remove_npc = orig_enc  # type: ignore[method-assign]
            self.assertIn(4, w4.carrying)
            self.assertEqual(w4.npcs[501].carrier_id, 4)
            self.assertAlmostEqual(c4.combatants[4].move_speed, speed_before, places=3)

    async def test_4_solo_room_extend_timer_via_ed_chat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "ext.sqlite3"
            log = logging.getLogger(f"test_ed_ext_{id(self)}")
            log.handlers.clear()
            log.addHandler(logging.NullHandler())
            gw = Gateway319(db, login_port=0, game_port=0, logger=log, acceptance=True, initial_level=30, push_p2_on_login=True)
            gw.rooms319.map_editor.allow_all_registered = True
            await gw.start()
            clients: list[_Client] = []
            try:
                gw.account_store.register("vet_solo", "Pass319!")
                md5_hex = hashlib.md5(b"Pass319!").hexdigest()
                pwd_slot = (md5_hex[:31] + "\0").encode("ascii")
                r1, w1 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                c1 = _Client(r1, w1); clients.append(c1)
                redir = await c1.ask(
                    struct.pack("<BBIHH", 1, 1, gw319.PLATFORM_VERSION, 0, gw.config.servers[0].index)
                    + post.encode_fixed_cstring("vet_solo", 48, encoding="ascii") + pwd_slot
                )
                ticket = redir[68:].split(b"\0", 1)[0].decode("ascii")
                r2, w2 = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
                c2 = _Client(r2, w2); clients.append(c2)
                await c2.ask(struct.pack("<BBI", 2, 1, gw319.GATEWAY_VERSION) + post.encode_fixed_cstring(ticket, 48, encoding="ascii"))
                await c2.ask(b"\x03\x0a")
                await c2.ask(b"\x07\x22\x01" + bytes(4) + post.encode_fixed_cstring("老建筑师", 32, encoding="utf8"))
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
                # Solo player creates & starts room on Map 3 (send 04/1a in prepare room before 0e/17)
                m3 = gw.rooms319.catalog.maps[3]
                opts = MAP.pack(3, 1200, 6, 1, 0, 0, int(m3["difficulty"]))
                await c2.send(struct.pack("<BBB32s32s", 14, 0, 4, b"BuildSolo", b"") + opts)
                await c2.send(b"\x00\x01")
                rid = 0
                while True:
                    f = await c2.receive()
                    if f == b"\x00\x01":
                        break
                    if f[:2] == b"\x0e\x03":
                        rid = struct.unpack_from("<I", f, 2)[0]
                self.assertGreater(rid, 0)
                await c2.send(b"\x04\x1a")
                await c2.send(b"\x00\x01")
                while await c2.receive() != b"\x00\x01":
                    pass
                await c2.send(b"\x0e\x17")
                await c2.send(struct.pack("<BBH", 14, 0x37, 3))
                await c2.send(b"\x00\x01")
                while await c2.receive() != b"\x00\x01":
                    pass
                sess = gw.rooms319.members[cid]
                st = gw.rooms319.settings[rid]
                reply = gw.rooms319.handle_editor_chat(sess, "/ed 延时")
                self.assertIn("延长 60 分钟", reply)
                self.assertGreater(st.current.deadline - time.monotonic(), 3500.0)
            finally:
                for cli in clients:
                    try:
                        cli.writer.close()
                    except Exception:
                        pass
                await gw.stop()


if __name__ == "__main__":
    unittest.main()
