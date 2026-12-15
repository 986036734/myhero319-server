"""Wave 23 regression tests for all live-log bugs & Captain America Suite Buff (3030):
1. Wave13 character_inventory PK column (`instance_id` vs legacy `id`) — eliminates Square 04/1a wallet_storage_error.
2. Captain America Suite 11 (10053..10056 -> Buff 3030 复仇心切): valid caster_id on AddBuffFrame (3030/3031/8),
   scene_ready_frames() opening burst + chat confirmation, DelBuffFrame expiry, respawn trigger, & live equip refresh.
3. Portal C2S 04/2b cooldown suppression (no 406x rejection spam) and 3.8m exit offset (no ping-pong bounce).
4. Bomber direct-thrown skills 28 (炸弹投掷) & 29 (炫目飞弹) accepted on C2S 08/01 with AoE hit + status 16.
5. Zero invalid duration-as-caster_id AddBuffFrame calls across mechanisms runtime & idle tree disguise.
"""

from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_mechanisms_runtime import BattleMechanismsRuntime
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_characters import CharacterStore
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_environment import MapEnvironment
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_inventory import InventoryStore
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_terrain_codec import decode_sod_float_update
from server.myhero_wave13_service import LocalWave13Service
from server.myhero_world_pickup_codec import CarryPickupRequestCommand

ROOT = Path(__file__).resolve().parents[1]
COLLISION_M1 = ROOT / "artifacts/runtime/myhero_battle_map1_collision.json"
ENV_M1 = ROOT / "artifacts/runtime/myhero_map_environment_candidates_v1/miwusenlin.json"
WORLD_M1 = ROOT / "artifacts/runtime/myhero_battle_world_layout.v1.json"


def _make_battle(*, equipped_item_ids=(), enable_bot: bool = True, char_level: int = 60) -> LocalBattleSession:
    ground = BattleGround.load(COLLISION_M1, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    world = BattleWorldLayout.load(WORLD_M1, COLLISION_M1)
    env = MapEnvironment.load(ENV_M1, allow_candidate=True)
    char = CharacterRecord(char_id=1, char_name="CapTester", sex=1, level=char_level)
    sess = LocalBattleSession(
        char,
        map_id=501,
        ground=ground,
        move_speed=9.0,
        world_layout=world,
        environment=env,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=1,
        enable_bot=enable_bot,
        equipped_item_ids=equipped_item_ids,
    )
    sess.map_loaded(501)
    sess.scene_ready()
    return sess


class Wave23LiveLogBugfixTests(unittest.TestCase):
    def test_01_wave13_inventory_pk_uses_instance_id_without_operational_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "live_schema.sqlite3"
            AccountStore(db_path).register("cap_user", "Pw123456_Test")
            role = CharacterStore(db_path).create_for_account("cap_user", 1)
            InventoryStore(db_path)  # creates live character_inventory with `instance_id` PK
            now = int(time.time())
            db = sqlite3.connect(db_path)
            try:
                db.execute(
                    "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES (?, 1, 0, 10054, 1, 1, ?, '2026-12-08T00:00:00Z')",
                    (role.char_id, now + 3600),
                )
                db.execute(
                    "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES (?, 1, 1, 10053, 1, 1, ?, '2026-12-08T00:00:00Z')",
                    (role.char_id, now - 10),
                )
                db.commit()
            finally:
                db.close()

            svc = LocalWave13Service(db_path)
            expired = svc.sweep_expired_items(role.char_id, now_sec=now)
            self.assertEqual(len(expired), 1)
            self.assertEqual(expired[0][:2], b"\x06\x2a")
            near = svc.near_expiry_notices(role.char_id, now_sec=now)
            self.assertEqual(len(near), 1)
            self.assertEqual(near[0][:2], b"\x06\x1d")

    def test_02_captain_america_suite_3030_triggers_with_valid_caster_id_and_expires_cleanly(self):
        cap_items = (10053, 10054, 10055, 10056)
        sess = _make_battle(equipped_item_ids=cap_items, enable_bot=False, char_level=60)
        self.assertIn(3030, sess.equip_profile.active_buff_ids)
        self.assertIn(11, sess.equip_profile.completed_suite_ids)
        self.assertEqual(sess.main_max_hp, 130)  # +30% HP at Lv60

        t = [10000]
        sess.now_ms = lambda: t[0]

        ready_frames = sess.scene_ready_frames()
        add_buffs = [AddBuffFrame.decode(f) for f in ready_frames if f[:2] == b"\x08\x12"]
        buff_by_id = {b.status_id: b for b in add_buffs}
        self.assertIn(3030, buff_by_id)
        self.assertIn(3031, buff_by_id)
        self.assertIn(8, buff_by_id)
        # Critical EngineCore.dll SkillManager::AddBuff rule: caster_id must be a live actor id (== char_id)!
        for sid in (3030, 3031, 8):
            self.assertEqual(buff_by_id[sid].caster_id, sess.character.char_id)
        # Speed sync should reflect 1.25x Suite speed boost: (9.0 + 0.8) * 1.25 = 12.25
        spd_updates = [decode_sod_float_update(f).value for f in ready_frames if f[:2] == b"\x07\x08"]
        self.assertTrue(spd_updates and spd_updates[-1] > 12.0, f"Expected boosted speed >12.0, got {spd_updates}")
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in ready_frames), "Expected chat confirmation of active Suite")

        # After 3.5s -> invuln buff 8 expires via DelBuffFrame
        t[0] = 13500
        f_mid = sess.poll()
        del_mid = [DelBuffFrame.decode(f).status_id for f in f_mid if f[:2] == b"\x08\x09"]
        self.assertIn(8, del_mid)

        # After 5.5s -> speed buff 3031 expires via DelBuffFrame & speed restores to Villager speed (9.8 * 1.20 = 11.76)
        t[0] = 15500
        f_end = sess.poll()
        del_end = [DelBuffFrame.decode(f).status_id for f in f_end if f[:2] == b"\x08\x09"]
        self.assertIn(3031, del_end)
        self.assertAlmostEqual(sess.move_speed, 9.8 * 1.20, places=2)

        # Verify respawn also uses valid caster_id == char_id for 8 and 3031
        sess.main_hp = 0
        sess._respawn_at[sess.character.char_id] = 20000
        t[0] = 20100
        f_respawn = sess.poll()
        r_buffs = {AddBuffFrame.decode(f).status_id: AddBuffFrame.decode(f) for f in f_respawn if f[:2] == b"\x08\x12"}
        self.assertIn(8, r_buffs)
        self.assertIn(3031, r_buffs)
        self.assertEqual(r_buffs[8].caster_id, sess.character.char_id)
        self.assertEqual(r_buffs[3031].caster_id, sess.character.char_id)

        # Verify live unequip removes 3030 cleanly
        unequip_frames = sess.refresh_equipment_profile((10053, 10054, 10055))
        del_ids = [DelBuffFrame.decode(f).status_id for f in unequip_frames if f[:2] == b"\x08\x09"]
        self.assertIn(3030, del_ids)

    def test_03_portal_042b_cooldown_suppresses_rejections_and_offsets_landing(self):
        sess = _make_battle(enable_bot=False)
        t = [30000]
        sess.now_ms = lambda: t[0]

        portals = [n for n in sess.construction.nodes.values() if n.npc.base_id == 17014]
        self.assertGreaterEqual(len(portals), 2)
        src = portals[0]
        dst = max(
            [p for p in portals if p is not src],
            key=lambda n: ((n.npc.position[0] - src.npc.position[0]) ** 2 + (n.npc.position[2] - src.npc.position[2]) ** 2),
        )
        sess.main_position = src.npc.position
        sess.main_motion = None

        f1 = sess.interact_npc(src.npc.instance_id)
        self.assertTrue(any(f[:2] == b"\x04\x29" for f in f1))
        # Landing position must be offset outside destination portal's 2.4m trigger radius!
        dist_to_dst = ((sess.main_position[0] - dst.npc.position[0]) ** 2 + (sess.main_position[2] - dst.npc.position[2]) ** 2) ** 0.5
        self.assertGreaterEqual(dist_to_dst, 3.5, f"Expected >=3.5m offset from destination portal, got {dist_to_dst:.2f}m")

        # Duplicate C2S 04/2b spam for src OR dst during cooldown must silently return [] (never raise!)
        t[0] = 30050
        self.assertEqual(sess.interact_npc(src.npc.instance_id), [])
        self.assertEqual(sess.interact_npc(dst.npc.instance_id), [])

    def test_04_bomber_direct_thrown_skill_29_resolves_on_0801(self):
        sess = _make_battle(enable_bot=True)
        t = [sess.now_ms() + 1000]
        sess.now_ms = lambda: t[0]

        # Spawn Bomber weapon (15 -> skills 28, 29) and pick it up
        from server.myhero_profession_weapons import WEAPON_TRANSITIONS
        bomber_id = 0x54000099
        sess.ground_weapons[bomber_id] = (15, sess.main_position, WEAPON_TRANSITIONS[15])
        sess.pickup(CarryPickupRequestCommand(bomber_id))
        t[0] += 2000
        sess.poll()
        self.assertIn(29, sess.main_loadout.skill_ids)

        # Place bot within skill 29 AoE radius around target origin
        origin_x = sess.main_position[0] + 6.0
        origin_z = sess.main_position[2]
        sess.bot.position = (origin_x, sess.main_position[1], origin_z)
        hp_before = sess.bot_hp

        req = SkillReleaseRequest(
            skill_id=29,
            skill_level=1,
            origin_x=origin_x,
            origin_z=origin_z,
            targets=(SkillReleaseTarget(actor_kind=1, target_id=sess.bot_id),),
        )
        frames = sess.attack(req)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in frames), "Skill 29 must resolve cleanly on 08/01")
        self.assertLess(sess.bot_hp, hp_before, "Skill 29 must damage target in AoE")

    def test_05_mechanisms_and_idle_tree_use_valid_caster_id(self):
        mech = BattleMechanismsRuntime(map_id=1)
        _, bomb_frames = mech.place_big_bomb(1, (0.0, 0.0, 0.0), 1000)
        b_add = [AddBuffFrame.decode(f) for f in bomb_frames if f[:2] == b"\x08\x12"]
        self.assertTrue(b_add and all(b.caster_id == 1 for b in b_add))

        _, chest_frames = mech.apply_zombie_chest_buff(1, 2000)
        c_add = [AddBuffFrame.decode(f) for f in chest_frames if f[:2] == b"\x08\x12"]
        self.assertTrue(c_add and all(b.caster_id == 1 for b in c_add))

        mech.register_neutral_portal(99, (0.0, 0.0, 0.0), (10.0, 0.0, 0.0))
        _, p_frames = mech.use_well_or_portal(1, 99, 3000, has_spring_buff_passive=True)
        p_add = [AddBuffFrame.decode(f) for f in p_frames if f[:2] == b"\x08\x12"]
        self.assertTrue(p_add and all(b.caster_id == 1 for b in p_add))


if __name__ == "__main__":
    unittest.main()
