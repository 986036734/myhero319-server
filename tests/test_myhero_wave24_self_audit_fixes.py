"""Wave 24 full client-vs-server self-audit fixes verification:
1. Dropped/factory weapon physics motion (C2S 04/51 -> S2C 04/5e) syncs ground_weapons position
   so rolled weapons stay pickable without WuQi::Tick snapback or out-of-range rejection.
2. Neutral camp_type=0 on ground & factory weapons (eliminates BuildMat attribute warning on Wepon_*.jbo).
3. Equip passives 3090 (嘲讽脸 on LockTarget 04/0d), 3100 (节约手指 enemy HP sync on ready),
   and 3110 (猜猜我在哪？ / Cover bush stealth AddBuff/DelBuff sync).
4. Zombie evolution stages 1..5 use authentic EquipBase weapon IDs 22..26.
"""

from __future__ import annotations

import types
import unittest
from pathlib import Path

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_environment import MapEnvironment
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_world_pickup_codec import AddNonCharacterCommand, CarryPickupRequestCommand
from server.myhero_world_resource_codec import GroundResourceMotion
from server.myhero_zombie_runtime import ZOMBIE_EVOLUTION_STAGES

ROOT = Path(__file__).resolve().parents[1]
COLLISION_M1 = ROOT / "artifacts/runtime/myhero_battle_map1_collision.json"
ENV_M1 = ROOT / "artifacts/runtime/myhero_map_environment_candidates_v1/miwusenlin.json"
WORLD_M1 = ROOT / "artifacts/runtime/myhero_battle_world_layout.v1.json"


def _make_session(
    char_id: int = 1,
    *,
    camp: int = 1,
    equipped_item_ids=(),
    enable_bot: bool = False,
    shared_world=None,
) -> LocalBattleSession:
    ground = BattleGround.load(COLLISION_M1, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    world = BattleWorldLayout.load(WORLD_M1, COLLISION_M1)
    env = MapEnvironment.load(ENV_M1, allow_candidate=True)
    ch = CharacterRecord(char_id=char_id, char_name=f"Audit{char_id}", sex=1, level=30)
    sess = LocalBattleSession(
        ch,
        map_id=501,
        ground=ground,
        move_speed=9.0,
        world_layout=world,
        environment=env,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=camp,
        enable_bot=enable_bot,
        shared_world=shared_world,
        equipped_item_ids=equipped_item_ids,
    )
    sess.map_loaded(501)
    sess.scene_ready()
    return sess


class Wave24SelfAuditFixTests(unittest.TestCase):
    def test_01_rolled_weapon_0451_updates_position_and_stays_pickable(self):
        sess = _make_session(enable_bot=False)
        obj_id, (item_id, orig_pos, spawn_frame) = next(iter(sess.ground_weapons.items()))
        # Ground & factory weapons must spawn with neutral camp_type=0 (no BuildMat warning on Wepon_*.jbo)
        self.assertEqual(AddNonCharacterCommand.decode(spawn_frame).camp_type, 0)

        # Simulate WuQi::Tick rolling the weapon 9.0m away along X
        rolled_x = orig_pos[0] + 9.0
        rolled_z = orig_pos[2]
        req = GroundResourceMotion(obj_id=obj_id, x=rolled_x, z=rolled_z, physics=(0.0,) * 10)
        reply = sess.resource_motion(req)
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0][:2], b"\x04\x5e")
        _, updated_pos, _ = sess.ground_weapons[obj_id]
        self.assertAlmostEqual(updated_pos[0], rolled_x, places=2)

        # Walk to the rolled position and pick up -> must succeed!
        sess.main_position = updated_pos
        sess.main_motion = None
        pick_frames = sess.pickup(CarryPickupRequestCommand(obj_id))
        self.assertTrue(any(f[:2] == b"\x04\x19" for f in pick_frames))

    def test_02_equip_passives_3090_taunt_3100_enemy_hp_and_3110_cover_stealth(self):
        # Alice wears 19503 (3100 节约手指); Bob wears 19501 (3090 嘲讽脸)
        alice = _make_session(1, camp=1, equipped_item_ids=(19503,))
        bob = _make_session(2, camp=2, equipped_item_ids=(19501,))
        sw = types.SimpleNamespace(
            sessions={1: alice, 2: bob},
            is_owner=lambda cid: cid == 1,
            build_live_world_frames=lambda sess: [],
        )
        alice.shared_world = sw
        bob.shared_world = sw
        bob.main_hp = 77

        # 3100 (节约手指): Alice's scene_ready_frames immediately pushes Bob's HP bar (07/02)
        ready_a = alice.scene_ready_frames()
        hp_frames = [f for f in ready_a if f[:2] == b"\x07\x02"]
        self.assertTrue(hp_frames, "Equip passive 3100 must push enemy HP sync frames on ready")

        # 3090 (嘲讽脸): When Alice locks Bob (04/0d), Alice receives AddBuffFrame(1, 3090, 2)
        lock_frames = alice.profession_combat.set_lock_target(1, 2)
        taunt = [AddBuffFrame.decode(f) for f in lock_frames if f[:2] == b"\x08\x12"]
        self.assertTrue(
            any(b.obj_id == 1 and b.status_id == 3090 and b.caster_id == 2 for b in taunt),
            f"Expected taunt 3090 on Alice from Bob, got {taunt}",
        )

        # 3110 (Cover bush stealth sync): entering/leaving a registered bush toggles AddBuff/DelBuff 3110
        t = [alice.now_ms() + 1000]
        alice.now_ms = lambda: t[0]
        bush_pos = (alice.main_position[0], alice.main_position[1], alice.main_position[2])
        alice.mechanisms.register_cover_bush(777, bush_pos, radius=3.0)
        f_in = alice.poll()
        self.assertTrue(
            any(f[:2] == b"\x08\x12" and AddBuffFrame.decode(f).status_id == 3110 for f in f_in),
            "Entering Cover bush must emit AddBuffFrame 3110",
        )
        alice.main_position = (bush_pos[0] + 10.0, bush_pos[1], bush_pos[2])
        t[0] += 500
        f_out = alice.poll()
        self.assertTrue(
            any(f[:2] == b"\x08\x09" and DelBuffFrame.decode(f).status_id == 3110 for f in f_out),
            "Leaving Cover bush must emit DelBuffFrame 3110",
        )

    def test_03_zombie_evolution_stages_use_authentic_equipbase_weapons_22_to_26(self):
        self.assertEqual([s["weapon_id"] for s in ZOMBIE_EVOLUTION_STAGES], [22, 23, 24, 25, 26])


if __name__ == "__main__":
    unittest.main()
