"""Wave 28 playtest bugfix regression tests (water black dots, Bomber throw,
watchtower door teleport, Villager wooden mallet, and ore texture/animation).
"""
from __future__ import annotations

import math
from pathlib import Path
import struct
import unittest

from server.myhero_battle_mechanisms_runtime import LITTLE_BOMB_BASE_IDS
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_vfx_codec import EFFECT_HIT_OR_DEATH, EFFECT_RESOURCE_SPAWN_A, EFFECT_RESOURCE_SPAWN_B
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_construction_runtime import WATCHTOWER_DOOR_HEAL_HP, watchtower_door_position, watchtower_top_position
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_loadout_codec import VILLAGER_L1_PRESET
from server.myhero_movement_codec import encode_yaw_u8_client
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_scene_npc_codec import decode_add_scene_npc
from server.myhero_world_resource_codec import (
    OBJECT_KIND_NPC,
    decode_carry_attach,
)

ROOT = Path(__file__).resolve().parents[1]
CLIENT_ROOT = ROOT / "artifacts" / "myhero_original_baseline_v3"
LAYOUT_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"


def _make_session(char_id: int = 1, camp: int = 1, *, now_ref: list[int] | None = None) -> LocalBattleSession:
    clock = now_ref if now_ref is not None else [100_000]
    ground = BattleGround.load(COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    layout = BattleWorldLayout.load(LAYOUT_PATH, COLLISION_PATH)
    sess = LocalBattleSession(
        CharacterRecord(char_id=char_id, char_name=f"P{char_id}", sex=1, level=15),
        map_id=501,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=camp,
        enable_bot=True,
    )
    sess.now_ms = lambda: clock[0]
    sess.map_loaded(501)
    sess.scene_ready()
    return sess


class Wave28PlaytestBugfixesTests(unittest.TestCase):
    def test_bug1_water_materials_have_zero_corrupted_black_dot_frames(self) -> None:
        mat_path = CLIENT_ROOT / "resource" / "myhero_recovered_scene.material"
        text = mat_path.read_text("utf-8")
        dirty_frames = {
            "sm_10.dds", "sm_15.dds", "sm_17.dds", "sm_18.dds", "sm_20.dds",
            "sm_23.dds", "sm_24.dds", "sm_30.dds", "sm_34.dds", "sm_37.dds",
            "sm_40.dds", "sm_41.dds", "sm_42.dds", "sm_44.dds",
        }
        for dirty in dirty_frames:
            self.assertNotIn(dirty, text, f"Corrupted black-corner water texture {dirty} still present")
        # Ensure clean mips=0 frames are present for smooth animation (Wave 29: 18 clean frames)
        self.assertIn("anim_texture sm_07.dds sm_09.dds", text)
        self.assertIn("sm_43.dds", text)

    def test_bug2_bomber_throws_native_little_bomb_parabolic_arc_and_detonates(self) -> None:
        clock = [200_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        # Equip Bomber (weapon 15 -> prof 2 lv 2 投弹手, skills 28/29)
        sess.main_loadout = WEAPON_TRANSITIONS[15].loadout_preset
        sess.main_position = (-40.0, 11.0, 0.0)
        # Turn in place via native C2S 04/47 to face +X (yaw = +pi/2)
        sess.set_facing_u8(encode_yaw_u8_client(math.pi / 2.0))
        fx, fz = sess.main_facing_xz()
        self.assertAlmostEqual(fx, 1.0, places=1)
        self.assertAlmostEqual(fz, 0.0, places=1)

        # Charge & release Skill 29 (炫目飞弹) at tier 4 with self-target (exact capture from live client)
        sess.profession_combat.start_charge(29)
        clock[0] += 1500
        req = SkillReleaseRequest(
            skill_id=29,
            skill_level=4,
            origin_x=-40.0,
            origin_z=0.0,
            targets=(SkillReleaseTarget(target_id=1, actor_kind=1),),
        )
        frames = sess.attack(req)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in frames), "Expected S2C 08/02 throw result")
        attach_frames = [f for f in frames if f[:2] == b"\x04\x1f"]
        throw_frames = [f for f in frames if f[:2] == b"\x04\x12"]
        self.assertEqual(len(attach_frames), 1, "Expected S2C 04/1f attaching LittleBomb NPC")
        self.assertEqual(len(throw_frames), 1, "Expected S2C 04/12 throwing LittleBomb NPC")

        attach = decode_carry_attach(attach_frames[0])
        self.assertEqual(attach.carrier_obj_id, 1)
        self.assertEqual(attach.carried_kind, OBJECT_KIND_NPC)
        self.assertEqual(attach.base_id, LITTLE_BOMB_BASE_IDS[4])  # 16012 (littlebomb04)
        self.assertEqual(attach.carry_variant, 1)

        # Decode S2C 04/12 (31B): Wave 29 fixes free throw target to (0, 0) so LittleBomb::OnThrow launches along dir
        self.assertEqual(len(throw_frames[0]), 31)
        _f, _c, cid, dx, dz, ox, oy, oz, tkind, tid = struct.unpack("<BBI5fBI", throw_frames[0])
        self.assertEqual(cid, 1)
        self.assertEqual(tkind, 0)
        self.assertEqual(tid, 0)
        self.assertGreater(dx, 0.8)
        self.assertIn(attach.carried_object_id, sess.mechanisms.bombs)

        # Client reports C2S 04/61 LittleBomb impact right on top of the bot -> explodes & damages bot!
        sess.bot.position = (-30.0, 11.0, 0.0)
        sess.bot_hp = 100
        report = struct.pack("<BBIffBI", 0x04, 0x61, attach.carried_object_id, -30.0, 0.0, 1, sess.bot_id)
        det_frames = sess.handle_little_bomb_report(report)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in det_frames))
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in det_frames))
        self.assertLess(sess.bot_hp, 100)
        self.assertNotIn(attach.carried_object_id, sess.mechanisms.bombs)

    def test_bug3_watchtower_door_04_1d_never_swallowed_by_midair_jump_off(self) -> None:
        clock = [300_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        # Pick a watchtower (12000) and mark it captured by Blue (camp 1)
        tower_node = next(n for n in sess.construction.nodes.values() if n.npc.base_id == 12000)
        tower_id = tower_node.npc.instance_id
        tower_node.npc = type(tower_node.npc)(
            instance_id=tower_node.npc.instance_id,
            base_id=tower_node.npc.base_id,
            camp=1,
            position=tower_node.npc.position,
            wire_values=tower_node.npc.wire_values,
            kind=tower_node.npc.kind,
            initial_hp=tower_node.npc.initial_hp,
        )
        tower_node.capture_state = 3
        door = watchtower_door_position(tower_node)
        top = watchtower_top_position(tower_node)
        self.assertIsNotNone(top)

        # 1. Jumping off the roof (mid-air Y = base_y + 2.0) must NOT trigger poll_watchtowers auto-teleport
        sess.main_position = (door[0], tower_node.npc.position[1] + 2.0, door[2])
        sess.main_hp = 60
        midair_frames = sess.construction.poll_watchtowers([sess], clock[0], gameplay=True, map_id=1)
        self.assertFalse(any(f[:2] == b"\x04\x21" for f in midair_frames))

        # 2. Landing on ground and entering door (C2S 04/1d) MUST immediately teleport up + heal +20 HP
        clock[0] += 300
        sess.main_position = (door[0], tower_node.npc.position[1], door[2])
        hp_before_door = sess.main_hp
        door_frames = sess.construction.capture_watchtower(
            tower_id, 1, sess.main_position, actor_camp=1, now_ms=clock[0], session=sess, trigger_cmd=0x1d
        )
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in door_frames), "Expected S2C 04/21 teleport on C2S 04/1d")
        self.assertEqual(sess.main_hp, min(sess.main_max_hp, hp_before_door + WATCHTOWER_DOOR_HEAL_HP))
        self.assertGreater(sess.main_position[1], tower_node.npc.position[1] + 5.0)

        # 3. Already on top of tower -> C2S 04/1d must NOT re-teleport
        clock[0] += 1500
        top_frames = sess.construction.capture_watchtower(
            tower_id, 1, sess.main_position, actor_camp=1, now_ms=clock[0], session=sess, trigger_cmd=0x1d
        )
        self.assertFalse(any(f[:2] == b"\x04\x21" for f in top_frames))

    def test_bug4_villager_uses_wooden_mallet_override_without_missing_skeleton(self) -> None:
        # Wave 29: Resource.data (mounted in General first) shadows loose ./resource/Equip/wuqi/shuzhi,
        # so the ineffective loose override was removed and VILLAGER_L1_PRESET reflects native Wepon_shuzhi_Z_01.jbo.
        jbo_path = CLIENT_ROOT / "resource" / "Equip" / "wuqi" / "shuzhi" / "Wepon_shuzhi_Z_01.jbo"
        self.assertFalse(jbo_path.exists())
        self.assertEqual(VILLAGER_L1_PRESET.weapon_jbo, "Wepon_shuzhi_Z_01.jbo")

    def test_bug5_ore_material_hp_spawn_and_authentic_hit_effects(self) -> None:
        # 1. Material fix: no scene_blend src_colour one_minus_src_alpha on cj_use_kuangdui*
        mat_text = (CLIENT_ROOT / "resource" / "myhero_recovered_scene.material").read_text("utf-8")
        for block_name in ("cj_use_kuangdui", "cj_use_kuangdui_temp", "cj_use_kuangdui_D"):
            marker = f"material {block_name}\n"
            idx = mat_text.find(marker)
            self.assertNotEqual(idx, -1, f"Missing material {block_name}")
            end = mat_text.find("\nmaterial ", idx + len(marker))
            block = mat_text[idx:end if end != -1 else len(mat_text)]
            self.assertNotIn("scene_blend src_colour one_minus_src_alpha", block)

        # 2. WorldNpc.spawn_frame() populates real hp & max_hp in S2C 04/05
        ore_npc = WorldNpc(
            instance_id=0x60000019,
            base_id=20002,
            camp=0,
            position=(-42.0, 11.0, 9.0),
            wire_values=(0, 0.0, 0, 0, 0),
            kind="mineral",
            initial_hp=100,
        )
        decoded = decode_add_scene_npc(ore_npc.spawn_frame())
        self.assertEqual(decoded.unknown_u32_1a, 100)
        self.assertEqual(decoded.unknown_u32_1e, 100)

        # 3. Ore chop Hit #1 (no duplicate 04/2a) and Hit #2 (stage swap uses authentic effect 1 & 11, not 12)
        clock = [400_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        sess.main_loadout = WEAPON_TRANSITIONS[10].loadout_preset  # Worker axe (skills 13, 14, 15)
        ore_node = next(n for n in sess.harvest.nodes.values() if n.npc.base_id == 20002)
        ore_id = ore_node.npc.instance_id
        ox, oy, oz = ore_node.npc.position
        sess.main_position = (ox + 1.5, oy, oz)

        hit1 = sess.attack(
            SkillReleaseRequest(
                skill_id=14,
                skill_level=4,
                origin_x=ox + 1.5,
                origin_z=oz,
                targets=(SkillReleaseTarget(target_id=ore_id, actor_kind=2),),
            )
        )
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in hit1))
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in hit1))
        # Wave 29: ore 08/02 omits defender_ids to avoid corrupted Bone-3 zero-quat Mineral::OnHit,
        # and emits S2C 04/2a Effect 1 (NPC_ziyuan_caikuang) on every hit directly.
        self.assertTrue(any(f[:2] == b"\x04\x2a" and struct.unpack_from("<H", f, 7)[0] == EFFECT_HIT_OR_DEATH for f in hit1))

        clock[0] += 800
        hit2 = sess.attack(
            SkillReleaseRequest(
                skill_id=14,
                skill_level=4,
                origin_x=ox + 1.5,
                origin_z=oz,
                targets=(SkillReleaseTarget(target_id=ore_id, actor_kind=2),),
            )
        )
        eff_ids = [struct.unpack_from("<H", f, 7)[0] for f in hit2 if f[:2] == b"\x04\x2a"]
        self.assertIn(EFFECT_HIT_OR_DEATH, eff_ids)
        self.assertIn(EFFECT_RESOURCE_SPAWN_A, eff_ids)
        self.assertNotIn(EFFECT_RESOURCE_SPAWN_B, eff_ids)


if __name__ == "__main__":
    unittest.main()
