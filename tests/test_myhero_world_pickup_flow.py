"""Owned original-client ground pickups over real TCP and transient state."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from server.myhero_gateway import MyHeroGateway
from server.myhero_battle_codec import BattleMapLoadedAck
from server.myhero_world_pickup_codec import (
    AddNonCharacterCommand, CarryPickupRequestCommand,
)
from server.myhero_loadout_codec import (
    ProfessionSyncCommand, ActorEquipSyncCommand, SkillListSyncCommand, SkillRemoveCommand,
)
from server.myhero_combat_codec import SkillReleaseRequest
from tests import test_myhero_battle_flow as battle_fixture
from tests import test_myhero_room_flow as room_fixture

ROOT = Path(__file__).resolve().parents[1]


class WorldPickupFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown = room_fixture.RoomGatewayTests.asyncTearDown
    receive = room_fixture.RoomGatewayTests.receive
    send = room_fixture.RoomGatewayTests.send
    connect = room_fixture.RoomGatewayTests.connect
    assert_ignored = room_fixture.RoomGatewayTests.assert_ignored
    enter = battle_fixture.BattleFlowTests.enter

    async def asyncSetUp(self):
        await battle_fixture.BattleFlowTests.asyncSetUp(self)
        config = replace(self.gateway.config, experimental_world_pickups=True,
            battle_world_file=ROOT/'artifacts/runtime/myhero_battle_world_layout.v1.json')
        await self.gateway.stop()
        self.gateway = MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()

    async def load(self, client, ready=True):
        self.assertEqual(await self.send(client, b'\x0e\x17'), [b'\x0e\x31'])
        # Non-attackable objects (e.g. portals with initial_hp=None) emit AddNpc without NpcHpUpdate.
        objs = self.gateway.battle_world.objects
        expected = 13 + len(objs) + sum(1 for o in objs if o.initial_hp is not None)
        frames = await self.send(client, BattleMapLoadedAck(501).encode(), expected)
        weapons = [AddNonCharacterCommand.decode(p) for p in frames if p[:2] == b'\x04\x18']
        self.assertEqual({w.item_base_id for w in weapons}, {10, 11})
        self.assertTrue(all(w.unknown_flag_02 == 0 for w in weapons))
        battle = self.gateway.last_game_session.battle
        self.clock = [10000]
        battle.now_ms = lambda: self.clock[0]
        battle.bot.alive = False  # Isolate the real request/reply stream from AI ticks.
        if ready:
            await self.send(client, b'\x04\x1a', 0)
        return battle, {w.item_base_id: w.obj_id for w in weapons}

    async def test_repeated_pickups_switch_profession_without_spawn_or_old_skills(self):
        client = await self.enter()
        battle, ids = await self.load(client)
        position, hp = battle.main_position, battle.main_hp
        axe = await self.send(client, CarryPickupRequestCommand(ids[10]).encode(), 7)
        self.assertEqual([p[:2] for p in axe],
            [b'\x04\x19', b'\x04\x1f', b'\x07\x0c', b'\x04\x24',
             b'\x08\x04', b'\x08\x04', b'\x08\x03'])
        self.assertEqual(ProfessionSyncCommand.decode(axe[2]).profession_id, 2)
        self.assertEqual(ActorEquipSyncCommand.decode(axe[3]).items[0].item_base_id, 10)
        self.assertEqual({SkillRemoveCommand.decode(p).skill_id for p in axe[4:6]}, {3, 4})
        self.assertEqual([s.skill_id for s in SkillListSyncCommand.decode(axe[6]).skills], [13, 14, 15])
        self.assertEqual((battle.main_position, battle.main_hp), (position, hp))
        self.assertNotIn(ids[10], battle.ground_weapons)
        with self.assertRaises(ValueError):
            battle.attack(SkillReleaseRequest(3, 1, origin_x=-40, origin_z=0))
        sword = await self.send(client, CarryPickupRequestCommand(ids[11]).encode(), 8)
        self.assertEqual(ProfessionSyncCommand.decode(sword[2]).profession_id, 3)
        self.assertEqual({SkillRemoveCommand.decode(p).skill_id for p in sword[4:7]}, {13, 14, 15})
        self.assertEqual([s.skill_id for s in SkillListSyncCommand.decode(sword[7]).skills], [3, 4])
        self.assertFalse(any(p[:2] == b'\x04\x01' for p in axe + sword))
        self.assertEqual(battle.main_loadout.weapon_item_id, 11)
        self.assertEqual(self.characters.get_for_account('room_alice').char_id, self.alice.char_id)

    async def test_rejected_and_duplicate_requests_restore_gate_without_grant(self):
        client = await self.enter()
        battle, ids = await self.load(client)
        raw = CarryPickupRequestCommand(ids[10]).encode()
        old_position = battle.main_position
        battle.main_position = (-80., old_position[1], 0.)
        frames = await self.send(client, raw)
        self.assertEqual([p[:2] for p in frames], [b'\x04\x2e'])
        self.assertIn(ids[10], battle.ground_weapons)
        self.assertEqual(battle.main_loadout.profession_id, 3)
        battle.main_position = old_position
        await self.send(client, raw, 7)
        duplicate = await self.send(client, raw)
        self.assertEqual([p[:2] for p in duplicate], [b'\x04\x2e'])
        self.assertEqual(battle.main_loadout.profession_id, 2)
        self.assertEqual(len(battle._weapon_refresh_at), 1)
        await self.assert_ignored(client, CarryPickupRequestCommand(ids[11], 2).encode())
        await self.assert_ignored(client, b'\x04\x10x')

    async def test_ack_ownership_and_dead_actor_gates(self):
        client = await self.enter()
        battle, ids = await self.load(client, ready=False)
        raw = CarryPickupRequestCommand(ids[10]).encode()
        await self.assert_ignored(client, raw)
        self.assertIn(ids[10], battle.ground_weapons)
        await self.send(client, b'\x04\x1a', 0)
        battle.main_hp = 0
        await self.assert_ignored(client, raw)
        self.assertIn(ids[10], battle.ground_weapons)
        battle.main_hp = 100
        self.gateway.last_game_session.selected_character_id += 1
        await self.assert_ignored(client, raw)
        self.assertIn(ids[10], battle.ground_weapons)

    async def test_timed_refresh_and_disconnect_are_transient(self):
        client = await self.enter()
        battle, ids = await self.load(client)
        await self.send(client, CarryPickupRequestCommand(ids[10]).encode(), 7)
        deadline = battle._weapon_refresh_at[ids[10]][0]
        self.clock[0] = deadline
        ping = b'\x00\x01pickup refresh'
        frames = await self.send(client, ping, 4)
        self.assertEqual(frames[0], ping)
        self.assertIn(b'\x04\x20', [p[:2] for p in frames[1:]])
        add_frame = next(p for p in frames[1:] if p[:2] == b'\x04\x18')
        self.assertEqual(AddNonCharacterCommand.decode(add_frame).obj_id, ids[10])
        self.assertIn(b'\x04\x2a', [p[:2] for p in frames[1:]])
        self.assertIn(ids[10], battle.ground_weapons)
        self.assertEqual(battle.main_loadout.profession_id, 2)
        await self.gateway.stop()
        self.assertTrue(battle.closed)
        self.assertEqual(battle.ground_weapons, {})
        self.assertEqual(battle._weapon_refresh_at, {})


class AbsoluteScriptImportTests(unittest.TestCase):
    def test_oneclick_import_from_unrelated_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            code = (
                'import sys; sys.path.insert(0, '+repr(str(ROOT/'server'))+'); '
                'from myhero_battle_service import LocalBattleSession; '
                'from myhero_world_pickup_codec import make_visible_ground_weapon_spawn; '
                'print(len(make_visible_ground_weapon_spawn(123,10,-43.,0.)))'
            )
            done = subprocess.run([sys.executable, '-B', '-c', code], cwd=directory,
                                  capture_output=True, text=True, timeout=15)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), '19')


if __name__ == '__main__':
    unittest.main()
