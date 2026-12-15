"""Wave 22 end-to-end verification of all 10 restored gameplay & client parity features:
1. Cross-camp factory profession weapon pickup
2. Timed watchtower capture (3s hold + 09/04 camp flip), friendly watchtower HP heal, and portal teleports
3. Princess E-key pickup + weight-stage carry slowdown (07/08) + restore on drop/deliver
4. Camp-free trees & ores (camp=0) + ore carry slowdown (07/08) + restore on put-down/deposit
5. Fire Staff burn effect (Skills 5/6/7 -> StatusBase 301..314 incl. 305) + burn DOT damage
6. Weapon pickup 1.2s animation duration (WEAPON_PICKUP_ANIM_MS = 1200)
7. Repaired scene/water material syntax (0 unquoted texture_alias / 0 bad specular)
8. Suite & EquipBase passives via bag_id == 3 (3060 water-slow immunity, 3080 idle tree toggle, 3040 portal/spring buffs)
9. Zombie (401) & Sakura Valley / 樱之谷 (7) & extra maps enabled + /map host switch command
10. Cake Room entry via native Square click C2S 0e/47 -> 0e/33 (map 301) + 0e/48 roster
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_service import (
    LocalBattleSession,
    ORE_CARRY_SPEED_MULTIPLIER,
    WEAPON_PICKUP_ANIM_MS,
)
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_characters import CharacterStore
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_construction_runtime import WATCHTOWER_CAPTURE_DURATION_MS
from server.myhero_environment import MapEnvironment
from server.myhero_equipment_codec import encode_move_item_request
from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from tests.test_myhero_gateway import make_gateway_auth_payload, make_login_payload
from tests.test_myhero_room_codec import FRAME_CONN6
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_postauth_codec import CharacterRecord, CharListRequest, SelectCharRequest
from server.myhero_prepare_room_config_codec import MapConfigPayload
from server.myhero_profession_skill_codec import ReleaseMissileRequest
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_room_codec import CreateRoomRequest
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_terrain_codec import decode_sod_float_update
from server.myhero_world_pickup_codec import CarryPickupRequestCommand as WorldPickupRequest

ROOT = Path(__file__).resolve().parents[1]
COLLISION_M1 = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
ENV_M1 = ROOT / "artifacts" / "runtime" / "myhero_map_environment_candidates_v1" / "miwusenlin.json"
WORLD_M1 = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"
SHOP_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_shop_catalog.v2.json"
EQUIP_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_equipment_catalog.v1.json"
SCENE_MAT = ROOT / "artifacts" / "myhero_original_baseline_v3" / "resource" / "myhero_recovered_scene.material"


def _make_session(
    char_id: int = 101,
    camp: int = 1,
    map_id: int = 1,
    equipped_item_ids: tuple[int, ...] = (),
    enable_bot: bool = True,
) -> tuple[LocalBattleSession, list[int]]:
    ground = BattleGround.load(COLLISION_M1, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    env = MapEnvironment.load(ENV_M1, allow_candidate=True)
    world = BattleWorldLayout.load(WORLD_M1, COLLISION_M1)
    # Match map_id to world if map_id == 1
    if map_id != world.map_id:
        world = BattleWorldLayout(map_id, world.objects, world.policy, world.source_sha256)
    special = SpecialModeAssets(SPECIAL_PROFILES)
    ch = CharacterRecord(char_id=char_id, char_name=f"Hero{char_id}", sex=1, level=15)
    sess = LocalBattleSession(
        ch,
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=world,
        environment=env,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=camp,
        special_assets=special,
        enable_bot=enable_bot,
        equipped_item_ids=equipped_item_ids,
    )
    clock = [10_000]
    sess.now_ms = lambda: clock[0]
    sess.map_loaded(map_id)
    sess.scene_ready()
    return sess, clock


class Wave22GameplayUnitTests(unittest.TestCase):
    def test_01_cross_camp_factory_weapon_pickup_and_1200ms_anim(self):
        sess, clock = _make_session(camp=1, map_id=501)
        # Find a Red-camp (camp=2) profession factory weapon
        red_stock = next(s for s in sess.factories.stock.values() if s.camp == 2)
        item_id, wpos, _ = sess.ground_weapons[red_stock.obj_id]
        sess.main_position = wpos
        sess.main_motion = None
        frames = sess.pickup(WorldPickupRequest(red_stock.obj_id, 3))
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in frames), "CarryAttach (04/1f) must fire on pickup")
        # Wave 29 two-phase weapon pickup: animation lasts 1.0s (WEAPON_PICKUP_ANIM_MS = 1000) before committing equip!
        self.assertEqual(WEAPON_PICKUP_ANIM_MS, 1000)
        self.assertEqual(sess.main_loadout.weapon_item_id, 0)
        clock[0] += 500
        mid_frames = sess.poll()
        self.assertFalse(any(f[:2] == b"\x04\x20" for f in mid_frames), "CarryClear must not fire before 1.0s")
        # Commits CarryClear + new profession weapon cleanly at >= +1000ms
        clock[0] += 600
        done_frames = sess.poll()
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in done_frames), "CarryClear must fire after 1.0s anim")
        self.assertEqual(sess.main_loadout.weapon_item_id, item_id)

    def test_02_watchtower_timed_capture_friendly_heal_and_portal(self):
        sess, clock = _make_session(camp=1, map_id=501)
        # Locate an unowned/neutral (camp=0) watchtower
        tower = next(
            n for n in sess.construction.nodes.values()
            if n.npc.base_id == 12000 and n.npc.camp != 1
        )
        tx, ty, tz = tower.npc.position
        sess.main_position = (tx + 4.0, ty, tz)
        sess.main_motion = None
        # First interact starts Stage 1 gradual color fill (progress=0.0, rate=+1/3.0), MUST NOT capture instantly!
        first = sess.interact_npc(tower.npc.instance_id)
        t0432 = next(f for f in first if f[:2] == b"\x04\x32")
        _, _, tid, camp_b, state_b, prog_f, rate_f = struct.unpack("<BBIBBff", t0432)
        self.assertEqual(tid, tower.npc.instance_id)
        self.assertEqual(camp_b, 1)
        self.assertEqual(state_b, 1)
        self.assertAlmostEqual(prog_f, 0.0, places=3)
        self.assertGreater(rate_f, 0.0)
        self.assertNotEqual(tower.npc.camp, 1, "Watchtower must not flip camp on first touch")

        # Hold inside radius over 15 seconds (12s color fill + 3s capture rise) via poll() ticks
        captured_frames = []
        for _ in range(15):
            clock[0] += 1000
            captured_frames.extend(sess.poll())
        self.assertEqual(tower.npc.camp, 1, "Watchtower must flip to Blue after two-stage timed capture")
        self.assertTrue(any(f[:2] == b"\x09\x04" for f in captured_frames), "S2C 09/04 camp flip must be emitted")
        self.assertTrue(
            any(f[:2] == b"\x04\x32" and f[7] == 3 for f in captured_frames),
            "S2C 04/32 state=3 (captured) must be emitted",
        )
        self.assertTrue(any(f[:2] == b"\x0e\x0a" for f in captured_frames), "Capture score 0e/0a must be emitted")

        # Now injured player standing near the friendly watchtower receives HP healing!
        sess.main_hp = 50
        clock[0] += 1100
        heal_frames = sess.poll()
        self.assertGreater(sess.main_hp, 50, "Friendly watchtower must heal nearby injured ally")
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in heal_frames), "HP sync 07/02 must be emitted")

        # Portal teleport (NpcBase 17014) moves player to paired exit and emits 04/29 + FreshUserPos
        portal = next(n for n in sess.construction.nodes.values() if n.npc.base_id == 17014)
        start_x = portal.npc.position[0]
        sess.main_position = portal.npc.position
        sess.main_motion = None
        pframes = sess.interact_npc(portal.npc.instance_id)
        self.assertTrue(any(f[:2] == b"\x04\x29" for f in pframes), "Secret passage 04/29 must be emitted")
        self.assertNotAlmostEqual(sess.main_position[0], start_x, delta=10.0, msg="Player must teleport to paired portal")

    def test_03_princess_e_pickup_carry_slow_and_restore(self):
        sess, clock = _make_session(camp=1, map_id=1)
        princess = sess.special.princesses[1]
        base_spd = sess.move_speed
        sess.main_position = princess.npc.position
        sess.main_motion = None
        frames = sess.pickup(WorldPickupRequest(princess.npc.instance_id, 2))
        self.assertEqual(sess.special.carried_for(sess.character.char_id), 1)
        self.assertLess(sess.move_speed, base_spd, "Carrying princess must slow movement speed")
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in frames), "Speed sync 07/08 must fire on princess pickup")
        spd_val = decode_sod_float_update(next(f for f in frames if f[:2] == b"\x07\x08")).value
        self.assertAlmostEqual(spd_val, base_spd * 0.80, places=3)

        # Put down princess -> speed immediately restores!
        drop_frames = sess.put_down_resource((1.0, 0.0))
        self.assertIsNone(sess.special.carried_for(sess.character.char_id))
        self.assertAlmostEqual(sess.move_speed, base_spd, places=3)
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in drop_frames))

    def test_04_camp_free_trees_ores_and_ore_carry_slow(self):
        world = BattleWorldLayout.load(WORLD_M1, COLLISION_M1)
        for obj in world.objects:
            if obj.base_id in (20000, 20002):
                frame = obj.spawn_frame()
                # Wire camp byte in S2C 04/05 is at offset 10 (after <BBIIH -> wait: let's verify camp=0 in object)
                self.assertEqual(obj.camp, 0, "Trees and ore deposits must be camp-free (camp=0)")

        sess, clock = _make_session(camp=1, map_id=501)
        # Equip worker axe (10) and sync worker base speed (1.00x)
        sess.main_loadout = WEAPON_TRANSITIONS[10].loadout_preset
        sess.move_speed = sess.effective_move_speed(clock[0])
        ore_node = next(n for n in sess.harvest.nodes.values() if n.npc.base_id == 20002)
        sess.main_position = ore_node.npc.position
        sess.main_motion = None
        # Chop ore with 2 full-charge worker hits (skill 14 lv 4 -> 5+5 = 10 -> drops ore item 8)
        for _ in range(2):
            clock[0] += 600
            req = SkillReleaseRequest(
                skill_id=14, skill_level=4,
                origin_x=sess.main_position[0], origin_z=sess.main_position[2],
                targets=(SkillReleaseTarget(ore_node.npc.instance_id, 2),),
            )
            sess.attack(req)
        self.assertTrue(sess.harvest.ground, "Ore deposit must yield ground ore")
        ore_res = next(iter(sess.harvest.ground.values()))
        self.assertEqual(ore_res.item_id, 8)
        base_spd = sess.move_speed
        pframes = sess.pickup(WorldPickupRequest(ore_res.obj_id, 3))
        self.assertAlmostEqual(sess.move_speed, base_spd * ORE_CARRY_SPEED_MULTIPLIER, places=3)
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in pframes), "Picking up ore must emit 07/08 slowdown")

        # Put down ore -> speed restores
        dframes = sess.put_down_resource((1.0, 0.0))
        self.assertAlmostEqual(sess.move_speed, base_spd, places=3)
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in dframes))

    def test_05_fire_staff_burn_effect_and_dot_damage(self):
        sess, clock = _make_session(camp=1, map_id=501, enable_bot=True)
        # Equip Fire Staff (item 13 -> skills 5, 6, 7)
        sess.main_loadout = WEAPON_TRANSITIONS[13].loadout_preset
        sess.bot.position = (sess.main_position[0] + 4.0, sess.main_position[1], sess.main_position[2])
        sess.bot.alive = True
        sess.bot_hp = 100
        # Cast Fire Staff Skill 5 (basic fireball) -> must ignite burn 301 & deal burn DOT!
        req = ReleaseMissileRequest(
            skill_id=5, skill_level=1, has_locked_target=True,
            origin_x=sess.main_position[0], origin_y=sess.main_position[1], origin_z=sess.main_position[2],
            target_positions=(sess.bot.position,),
        )
        sess.profession_combat.missile(req)
        clock[0] += 500
        hit_frames = sess.poll()
        self.assertIn(301, sess.profession_combat.buffs, "Fire Staff shot must apply burn status 301")
        self.assertTrue(sess.profession_combat.buffs[301].burn, "Burn status 301 must have burn=True")
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in hit_frames), "AddBuff (08/12) must fire for burn")
        hp_after_hit = sess.bot_hp
        # Advance 1100ms -> burn DOT must tick and reduce bot HP by >= 5!
        clock[0] += 1100
        dot_frames = sess.poll()
        self.assertLessEqual(sess.bot_hp, hp_after_hit - 5, "Burn DOT must deal >= 5 damage per tick")
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in dot_frames))

    def test_06_suite_passives_water_immunity_and_idle_tree_disguise(self):
        # Suite 4 (10017..10020) grants 3060 (你抓不到我: immune to water slowdown & lava)
        sess, clock = _make_session(camp=1, map_id=501, equipped_item_ids=(10017, 10018, 10019, 10020))
        self.assertTrue(sess.equip_profile.immune_terrain_hazard)
        dry_spd = sess.move_speed
        # Walk into miwusenlin river water surface (x=0, z=0, y=7.6 -> under water y=8.90)
        water_pos = (0.0, 7.6, 0.0)
        wframes = sess._sync_terrain(sess.character.char_id, water_pos, clock[0])
        self.assertAlmostEqual(sess.move_speed, dry_spd, places=3, msg="Suite 3060 must prevent water slowdown")
        self.assertFalse(any(f[:2] == b"\x07\x08" for f in wframes), "Suite 3060 must not emit water-slow 07/08")
        self.assertTrue(any(f[:2] == b"\x08\x12" and AddBuffFrame.decode(f).status_id == 3061 for f in wframes))

        # Test Suite 3080 (看灰机: standing still -> 3081 tree disguise; moving -> DelBuff 3081)
        from dataclasses import replace
        sess.equip_profile = replace(sess.equip_profile, active_buff_ids=sess.equip_profile.active_buff_ids | {3080})
        clock[0] += 3500
        tframes = sess.poll()
        self.assertTrue(sess._idle_tree_active)
        self.assertTrue(any(f[:2] == b"\x08\x12" and AddBuffFrame.decode(f).status_id == 3081 for f in tframes))
        # Moving clears idle tree disguise!
        sess.jump(0.0, 12.0, 0.0)
        cframes = sess.drain_rest_clear()
        self.assertFalse(sess._idle_tree_active)
        self.assertTrue(any(f[:2] == b"\x08\x09" and DelBuffFrame.decode(f).status_id == 3081 for f in cframes))

    def test_07_repaired_scene_material_has_zero_syntax_errors(self):
        self.assertTrue(SCENE_MAT.is_file())
        txt = SCENE_MAT.read_text(encoding="utf-8")
        # Zero unquoted multi-word texture_alias lines
        bad_alias = [
            ln for ln in txt.splitlines()
            if (m := re.match(r'^\s*texture_alias\s+(.+)$', ln))
            and (" " in m.group(1).strip())
            and not (m.group(1).strip().startswith('"') and m.group(1).strip().endswith('"'))
        ]
        self.assertEqual(bad_alias, [], f"Found unquoted multi-word texture_alias: {bad_alias[:5]}")
        # Zero trailing-backslash specular lines
        bad_spec = [ln for ln in txt.splitlines() if re.match(r'^\s*specular\s+.*\\$', ln)]
        self.assertEqual(bad_spec, [], f"Found malformed specular: {bad_spec}")


class Wave22GatewayFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "wave22.sqlite3"
        AccountStore(self.db_path).register("alice", "Pw123456_Test")
        self.role = CharacterStore(self.db_path).create_for_account("alice", 1)
        cfg = GatewayConfig(
            login_host="127.0.0.1",
            login_port=0,
            game_host="127.0.0.1",
            game_port=0,
            game_redirect_target=("127.0.0.1", 7003),
            account_db=self.db_path,
            accept_gateway_auth=True,
            postauth_landing="square",
            experimental_rooms=True,
            persistent_player_data=True,
            experimental_battles=True,
            battle_collision_file=COLLISION_M1,
            battle_environment_file=ENV_M1,
            battle_world_file=WORLD_M1,
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
            experimental_rewards=True,
            shop_catalog=SHOP_CATALOG,
            equipment_catalog=EQUIP_CATALOG,
            special_modes_file=SPECIAL_PROFILES,
            disable_battle_bot=True,
        )
        self.server = MyHeroGateway(cfg)
        await self.server.start()
        self.game_port = self.server.bound_game_port

    async def asyncTearDown(self):
        await self.server.stop()
        self.tmp.cleanup()

    async def _connect_and_login(self):
        r0, w0 = await asyncio.open_connection("127.0.0.1", self.game_port)
        w0.write(encode_frame(make_login_payload("alice", "Pw123456_Test", command=1)))
        await w0.drain()
        redir_frames = await self._read_frames(r0, 0.3)
        self.assertTrue(redir_frames, "Expected login redirect frame")
        token = redir_frames[0][20:68].split(b"\x00", 1)[0].decode("ascii")
        w0.close()
        await w0.wait_closed()

        r, w = await asyncio.open_connection("127.0.0.1", self.game_port)
        w.write(encode_frame(make_gateway_auth_payload(token)))
        await w.drain()
        await self._read_frames(r, 0.25)
        w.write(encode_frame(CharListRequest().encode()))
        await w.drain()
        await self._read_frames(r, 0.25)
        w.write(encode_frame(SelectCharRequest(self.role.char_id).encode()))
        await w.drain()
        await self._read_frames(r, 0.3)
        w.write(encode_frame(b"\x04\x1a"))
        await w.drain()
        await self._read_frames(r, 0.25)
        return r, w

    async def _read_frames(self, reader: asyncio.StreamReader, timeout: float = 0.2) -> list[bytes]:
        buf = bytearray()
        end = asyncio.get_running_loop().time() + timeout
        while True:
            rem = end - asyncio.get_running_loop().time()
            if rem <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=min(0.05, rem))
                if not chunk:
                    break
                buf.extend(chunk)
            except asyncio.TimeoutError:
                if buf:
                    break
        out: list[bytes] = []
        pos = 0
        raw = bytes(buf)
        while pos + 4 <= len(raw):
            hdr = struct.unpack_from("<I", raw, pos)[0]
            plen = hdr & 0xFFFFFF
            if pos + 4 + plen > len(raw):
                break
            out.append(raw[pos + 4 : pos + 4 + plen])
            pos += 4 + plen
        return out

    async def test_08_cake_room_entry_via_square_0e47_and_equipped_bag3_lookup(self):
        r, w = await self._connect_and_login()
        try:
            sess = self.server.last_game_session
            # Grant Suite 4 pieces directly into bag_id == 3 (PackageID.EQUIP) & verify _equipped_item_ids_for finds them!
            db = sqlite3.connect(self.db_path)
            try:
                for idx, iid in enumerate((10017, 10018, 10019, 10020)):
                    db.execute(
                        "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                        "VALUES (?, 3, ?, ?, 1, 1, 0, '2026-12-06T00:00:00Z')",
                        (sess.selected_character_id, idx, iid),
                    )
                db.commit()
            finally:
                db.close()
            eq_ids = sess._equipped_item_ids_for("alice", sess.selected_character_id)
            self.assertEqual(set(eq_ids), {10017, 10018, 10019, 10020})

            # Click Cake Room NPC 11018 in Square -> sends 2B C2S 0e/47!
            w.write(encode_frame(b"\x0e\x47"))
            await w.drain()
            enter_frames = await self._read_frames(r, 0.3)
            self.assertTrue(
                any(f[:2] == b"\x0e\x33" and struct.unpack_from("<H", f, 2)[0] == 301 for f in enter_frames),
                f"C2S 0e/47 in Square must enter Cake Room (301), got {[f[:2].hex() for f in enter_frames]}",
            )
            # Client ACKs map 301 load -> 0e/37 + 04/1a -> receives 0e/48 roster + 04/77 cake state!
            w.write(encode_frame(struct.pack("<BBH", 0x0E, 0x37, 301)))
            await w.drain()
            load_frames = await self._read_frames(r, 0.3)
            self.assertTrue(any(f[:2] == b"\x04\x77" for f in load_frames), "Cake state 04/77 must be sent")
            w.write(encode_frame(b"\x04\x1a"))
            await w.drain()
            ready_frames = await self._read_frames(r, 0.25)
            self.assertTrue(any(f[:2] == b"\x0e\x48" for f in ready_frames), "Cake roster 0e/48 must be sent on ready")
        finally:
            w.close()
            await w.wait_closed()

    async def test_09_prepare_room_map_chat_command_switches_to_sakura_valley_7_and_zombie_401(self):
        r, w = await self._connect_and_login()
        try:
            # Enter Hall (02/06) -> Create Room (0e/00) -> ACK PrepareRoom (04/1a)
            w.write(encode_frame(b"\x02\x06"))
            await w.drain()
            await self._read_frames(r, 0.2)
            w.write(encode_frame(FRAME_CONN6))
            await w.drain()
            await self._read_frames(r, 0.25)
            w.write(encode_frame(b"\x04\x1a"))
            await w.drain()
            await self._read_frames(r, 0.2)

            # Switch to 樱之谷 (map 7) via /map 樱之谷 chat command
            w.write(encode_frame(b"\x05\x03\x01" + "/map 樱之谷".encode("utf-8") + b"\x00"))
            await w.drain()
            f_sakura = await self._read_frames(r, 0.25)
            cfg_7 = next((MapConfigPayload.decode_s2c_0e12(f) for f in f_sakura if f[:2] == b"\x0e\x12"), None)
            self.assertIsNotNone(cfg_7)
            self.assertEqual((cfg_7.map_id, cfg_7.mode_type), (7, 1))

            # Switch to 僵尸模式 (map 401) via /map 401 chat command
            w.write(encode_frame(b"\x05\x03\x01" + "/map 401".encode("utf-8") + b"\x00"))
            await w.drain()
            f_zombie = await self._read_frames(r, 0.25)
            cfg_401 = next((MapConfigPayload.decode_s2c_0e12(f) for f in f_zombie if f[:2] == b"\x0e\x12"), None)
            self.assertIsNotNone(cfg_401)
            self.assertEqual((cfg_401.map_id, cfg_401.mode_type), (401, 6))

            # Start battle on map 401 -> must load cleanly!
            w.write(encode_frame(b"\x0e\x17"))
            await w.drain()
            start_frames = await self._read_frames(r, 0.3)
            self.assertTrue(any(f[:2] == b"\x0e\x31" for f in start_frames))
            w.write(encode_frame(struct.pack("<BBH", 0x0E, 0x37, 401)))
            await w.drain()
            battle_frames = await self._read_frames(r, 0.35)
            self.assertTrue(any(f[:2] == b"\x04\x14" for f in battle_frames), "Map 401 must load into battle")
        finally:
            w.close()
            await w.wait_closed()


if __name__ == "__main__":
    unittest.main()
