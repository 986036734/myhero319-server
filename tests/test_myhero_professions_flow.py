"""TCP coverage of original factory weapon/skill records and authoritative impacts."""
from dataclasses import replace
import unittest
from server.myhero_world_pickup_codec import CarryPickupRequestCommand,AddNonCharacterCommand
from server.myhero_profession_skill_codec import StartChargeSkillRequest,ReleaseMissileRequest,get_skill_level
from server.myhero_loadout_codec import ProfessionSyncCommand,SkillListSyncCommand,ActorEquipSyncCommand
from server.myhero_combat_codec import SkillReleaseRequest,SkillReleaseTarget,CharacterHpSyncFrame
from server.myhero_profession_weapons import WEAPON_TRANSITIONS,NPC_WEAPON_ITEMS
from tests import test_myhero_gameplay_flow as fixture


class ProfessionFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp=fixture.GameplayFlowTests.asyncSetUp
    asyncTearDown=fixture.GameplayFlowTests.asyncTearDown
    receive=fixture.GameplayFlowTests.receive
    send=fixture.GameplayFlowTests.send
    connect=fixture.GameplayFlowTests.connect
    enter=fixture.GameplayFlowTests.enter
    collect=fixture.GameplayFlowTests.collect
    load=fixture.GameplayFlowTests.load
    position_at=fixture.GameplayFlowTests.position_at

    async def equip(self,client,battle,item_id):
        stock=next(v for v in battle.factories.stock.values() if v.item_id==item_id and v.camp==battle.camp)
        node=battle.construction.nodes[stock.npc_id]
        self.position_at(battle,node.npc)
        frames=list(await self.collect(client,CarryPickupRequestCommand(stock.obj_id).encode()))
        # Wave 29: two-phase weapon pickup waits for pickup animation (1000ms) before committing equip frames.
        self.clock[0]+=1100
        frames.extend(await self.collect(client,b'\x00\x01equip_tick'))
        equip=ActorEquipSyncCommand.decode(next(p for p in frames if p[:2]==b'\x04\x24'))
        equip_map = {v.equip_pos: v.item_base_id for v in equip.items}
        if item_id == 11:
            self.assertEqual(equip_map.get(130), 20)
        else:
            self.assertNotIn(130, equip_map)
        profession=ProfessionSyncCommand.decode(next(p for p in frames if p[:2]==b'\x07\x0c'))
        expected=WEAPON_TRANSITIONS[item_id]
        self.assertEqual((profession.profession_id,profession.profession_level),
                         (expected.profession_id,expected.profession_level))
        learned=SkillListSyncCommand.decode(next(p for p in frames if p[:2]==b'\x08\x03'))
        self.assertEqual({v.skill_id for v in learned.skills},set(expected.loadout_preset.skill_ids))
        return stock

    def near_bot(self,battle,distance=2):
        battle.main_position=battle.main_spawn
        battle.main_motion=None
        x,y,z=battle.main_position
        height=battle.ground.height_at(x+distance,z,y)
        self.assertIsNotNone(height)
        battle.bot.position=(x+distance,height,z)

    async def test_all_ten_original_weapons_have_correct_profession_and_factory_owner(self):
        client=await self.enter();battle=await self.load(client)
        saved=fixture.snapshot(self.gateway.config.account_db)
        self.assertEqual(set(WEAPON_TRANSITIONS),set(range(10,20)))
        for item_id in range(10,20):
            spec=WEAPON_TRANSITIONS[item_id]
            stock=next(v for v in battle.factories.stock.values() if v.item_id==item_id)
            battle.camp=stock.camp  # Test both source camps without forging wire actor identity.
            await self.equip(client,battle,item_id)
            self.assertNotIn(stock.obj_id,battle.ground_weapons)
            self.assertEqual(fixture.snapshot(self.gateway.config.account_db),saved)
        # Native Wave 22 rule: opposing-camp factory weapons can also be picked up cross-camp!
        enemy=next(v for v in battle.factories.stock.values() if v.camp!=battle.camp)
        self.position_at(battle,battle.construction.nodes[enemy.npc_id].npc)
        picked_enemy=await self.collect(client,CarryPickupRequestCommand(enemy.obj_id).encode())
        self.assertTrue(any(p[:2]==b'\x04\x19' for p in picked_enemy))
        self.assertTrue(any(p[:2]==b'\x04\x1f' for p in picked_enemy))
        self.assertNotIn(enemy.obj_id,battle.ground_weapons)

    async def test_factory_refresh_and_upgrade_retire_old_parent_weapon(self):
        client=await self.enter();battle=await self.load(client)
        stock=await self.equip(client,battle,10)
        self.clock[0]+=15001
        frames=await self.collect(client,b'\x00\x01factory tick')
        new=battle.factories.stock[stock.npc_id]
        self.assertNotEqual(new.obj_id,stock.obj_id)
        self.assertTrue(any(p[:2]==b'\x04\x31' for p in frames))
        node=battle.construction.nodes[stock.npc_id]
        battle.construction.wood=battle.construction.stone=1
        original=node.npc
        self.position_at(battle,original)
        for _ in range(3):
            self.clock[0]+=400
            await self.collect(client,SkillReleaseRequest(15,1,battle.main_position[0],battle.main_position[2],
                (SkillReleaseTarget(original.instance_id,2),)).encode())
        replacement=battle.factories.stock[node.npc.instance_id]
        self.assertEqual(replacement.item_id,15)
        self.assertNotIn(new.obj_id,battle.ground_weapons)
        self.assertNotIn(original.instance_id,battle.factories.stock)

    async def test_charged_missile_uses_real_level_and_delayed_authoritative_hit(self):
        client=await self.enter();battle=await self.load(client)
        await self.equip(client,battle,13)
        self.near_bot(battle,10)
        x,y,z=battle.main_position
        target=battle.bot.position
        forged=ReleaseMissileRequest(6,5,True,x,y+1,z,(target,))
        self.assertEqual(await self.collect(client,forged.encode()),[bytes.fromhex('0813060004')])
        self.assertEqual(battle.bot_hp,100)
        self.assertEqual((await self.collect(client,StartChargeSkillRequest(6).encode()))[0][:2],b'\x08\x17')
        self.clock[0]+=650
        forged_reply=[p for p in await self.collect(client,forged.encode()) if p[:2]!=b'\x04\x20']
        self.assertEqual(forged_reply,[bytes.fromhex('0813060006')])
        await self.collect(client,StartChargeSkillRequest(6).encode())
        self.clock[0]+=650
        valid=replace(forged,skill_level=3)
        frames=[p for p in await self.collect(client,valid.encode()) if p[:2]!=b'\x04\x20']
        self.assertEqual([p[:2] for p in frames],[b'\x08\x19'])
        self.assertEqual(frames[0][9],3)
        self.assertEqual(battle.bot_hp,100)
        self.clock[0]+=300
        landed=await self.collect(client,b'\x00\x01flight tick')
        self.assertTrue(any(p[:2]==b'\x08\x22' for p in landed))
        self.assertTrue(any(p[:2]==b'\x07\x02' for p in landed))
        # Wave 29: Fire Mage (5,1) has 1.25x attack multiplier -> 20 * 1.25 = 25 damage (100 -> 75).
        self.assertEqual(battle.bot_hp,75)
        self.assertIn(302,battle.profession_combat.buffs)
        self.assertNotIn(304,battle.profession_combat.buffs)

    async def test_native_cancel_and_q_swap_clear_pending_charge_without_extra_items(self):
        client=await self.enter();battle=await self.load(client)
        await self.equip(client,battle,10)
        await self.equip(client,battle,13)
        await self.collect(client,StartChargeSkillRequest(6).encode())
        self.assertIsNotNone(battle.profession_combat.charge)
        self.assertEqual(await self.collect(client,b'\x08\x1b'),[])
        self.assertIsNone(battle.profession_combat.charge)
        # Tier-1 weapons must NOT Q-swap to unrelated Tier-1 professions.
        self.assertEqual(await self.collect(client,b'\x08\x1c'),[])
        self.assertEqual(battle.main_loadout.weapon_item_id,13)
        # Equipping Tier-2 (18 Ice Staff) pairs strictly with its own Tier-1 (13 Fire Staff).
        await self.equip(client,battle,18)
        await self.collect(client,StartChargeSkillRequest(21).encode())
        self.assertIsNotNone(battle.profession_combat.charge)
        self.assertEqual(await self.collect(client,b'\x08\x1b'),[])
        self.assertIsNone(battle.profession_combat.charge)
        switched=await self.collect(client,b'\x08\x1c')
        self.assertEqual(battle.main_loadout.weapon_item_id,13)
        self.assertTrue(any(p[:2]==b'\x07\x0c' for p in switched))
        self.assertFalse(any(p[:2]==b'\x04\x01' for p in switched))
        await self.collect(client,b'\x08\x1c')
        self.assertEqual(battle.main_loadout.weapon_item_id,18)

    async def test_ring_heal_drain_and_freeze_apply_to_server_selected_targets(self):
        client=await self.enter();battle=await self.load(client)
        await self.equip(client,battle,14)
        battle.main_hp=40
        x,_,z=battle.main_position
        healed=await self.collect(client,SkillReleaseRequest(10,1,x,z,()).encode())
        self.assertEqual(battle.main_hp,50)
        hp=CharacterHpSyncFrame.decode(next(p for p in healed if p[:2]==b'\x07\x02'))
        self.assertEqual(hp.char_id,battle.character.char_id)
        self.clock[0]+=1200
        await self.equip(client,battle,19)
        self.near_bot(battle)
        x,_,z=battle.main_position
        drained=await self.collect(client,SkillReleaseRequest(39,1,x,z,(SkillReleaseTarget(battle.bot_id,1),)).encode())
        # Wave 29: Dark Priest (6,2) has 1.10x atk (10->11 dmg, bot 100->89) and 115 max_hp (50/110 -> 52 + 5 = 57).
        self.assertEqual((battle.bot_hp,battle.main_hp),(89,57))
        self.assertTrue(any(p[:2]==b'\x08\x12' for p in drained))
        self.clock[0]+=1200
        await self.equip(client,battle,18)
        self.near_bot(battle)
        x,_,z=battle.main_position
        await self.collect(client,StartChargeSkillRequest(22).encode())
        self.clock[0]+=2450
        frozen=await self.collect(client,SkillReleaseRequest(22,9,x,z,()).encode())
        self.assertTrue(any(p[:2]==b'\x08\x12' for p in frozen))
        self.assertIn(338,battle.profession_combat.buffs)
        self.assertTrue(battle.profession_combat.bot_controlled(self.clock[0]))


if __name__=='__main__':unittest.main()
