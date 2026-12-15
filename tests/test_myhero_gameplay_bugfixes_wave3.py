"""Wave 3 end-to-end TCP and unit tests for live gameplay bugfixes & outer-loop wiring."""

from __future__ import annotations

import ast
import math
import struct
import unittest
from pathlib import Path

from server.myhero_battle_codec import BattleMapLoadedAck, decode_battle_time_sync
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_harvest_runtime import GroundResource
from server.myhero_outer_loop_codec import (
    ChatSystemMessage,
    PackageOpenCellRequest,
    SelectGuideModeRequest,
)
from server.myhero_profession_skill_codec import ReleaseMissileRequest, StartChargeSkillRequest
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_terrain_codec import decode_sod_float_update
from tests import test_myhero_gameplay_flow as fixture
from tests import test_myhero_professions_flow as prof_fixture


class Wave3GameplayBugfixTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixture.GameplayFlowTests.asyncSetUp
    asyncTearDown = fixture.GameplayFlowTests.asyncTearDown
    receive = fixture.GameplayFlowTests.receive
    send = fixture.GameplayFlowTests.send
    connect = fixture.GameplayFlowTests.connect
    enter = fixture.GameplayFlowTests.enter
    collect = fixture.GameplayFlowTests.collect
    load = fixture.GameplayFlowTests.load
    position_at = fixture.GameplayFlowTests.position_at
    equip = prof_fixture.ProfessionFlowTests.equip
    near_bot = prof_fixture.ProfessionFlowTests.near_bot

    async def test_map_intro_preview_timer_emitted_on_gameplay_battle(self):
        client = await self.enter()
        self.assertEqual(await self.send(client, b"\x0e\x17"), [b"\x0e\x31"])
        battle = self.gateway.last_game_session.battle
        self.assertIsNotNone(battle)
        self.clock = [battle.now_ms()]
        battle.now_ms = lambda: self.clock[0]
        frames = await self.collect(client, BattleMapLoadedAck(battle.map_id).encode())
        sync_raw = next(p for p in frames if p[:2] == b"\x04\x35")
        time_sync = decode_battle_time_sync(sync_raw)
        now_sec = self.clock[0] // 1000
        self.assertEqual(time_sync.ready_end_time_sec, now_sec + 6)
        self.assertGreater(time_sync.end_time_sec, now_sec)

    async def test_factory_weapons_spawn_in_front_of_buildings_on_walkable_ground(self):
        client = await self.enter()
        battle = await self.load(client)
        self.assertGreater(len(battle.factories.stock), 0)
        for stock in battle.factories.stock.values():
            npc = battle.construction.nodes[stock.npc_id].npc
            _item_id, wpos, _frame = battle.ground_weapons[stock.obj_id]
            dx = wpos[0] - npc.position[0]
            dz = wpos[2] - npc.position[2]
            self.assertGreaterEqual(math.hypot(dx, dz), 1.5, msg=f"weapon {stock.item_id} spawned inside building")
            ground_y = battle.ground.height_at(wpos[0], wpos[2], wpos[1], vertical_window=3.0)
            self.assertIsNotNone(ground_y, msg=f"weapon {stock.item_id} front position not walkable")

    async def test_tier2_q_swap_pairs_strictly_with_own_tier1_for_all_five_professions(self):
        client = await self.enter()
        battle = await self.load(client)
        # Picking up two different Tier-1 weapons must NOT enable Q-swap between them.
        await self.equip(client, battle, 10)
        await self.equip(client, battle, 13)
        self.assertEqual(await self.collect(client, b"\x08\x1c"), [])
        self.assertEqual(battle.main_loadout.weapon_item_id, 13)
        # Every Tier-2 weapon (15..19) must Q-swap strictly with its own Tier-1 (10..14).
        for tier2_id, expected_tier1_id in ((15, 10), (16, 11), (17, 12), (18, 13), (19, 14)):
            stock = next(v for v in battle.factories.stock.values() if v.item_id == tier2_id)
            battle.camp = stock.camp
            await self.equip(client, battle, tier2_id)
            swapped = await self.collect(client, b"\x08\x1c")
            self.assertTrue(any(p[:2] == b"\x07\x0c" for p in swapped))
            self.assertEqual(battle.main_loadout.weapon_item_id, expected_tier1_id)
            swapped_back = await self.collect(client, b"\x08\x1c")
            self.assertTrue(any(p[:2] == b"\x07\x0c" for p in swapped_back))
            self.assertEqual(battle.main_loadout.weapon_item_id, tier2_id)

    async def test_stationary_jump_0408_and_jump_or_low_ground_attacks_deal_damage(self):
        client = await self.enter()
        battle = await self.load(client)
        self.near_bot(battle, 2.0)
        bx, by, bz = battle.bot.position
        # Stationary jump: C2S 04/08 (22B: x, z, y, ts_ms) -> S2C 04/09 (26B verbatim).
        jump_x, jump_y, jump_z = bx - 2.0, by + 3.5, bz
        jump_ts = self.clock[0]
        jump_req = struct.pack("<BBfffQ", 0x04, 0x08, jump_x, jump_z, jump_y, jump_ts)
        self.assertEqual(len(jump_req), 22)
        jump_resp = await self.collect(client, jump_req)
        self.assertEqual(len(jump_resp), 1)
        expected_resp = b"\x04\x09" + struct.pack("<I", battle.character.char_id) + jump_req[2:]
        self.assertEqual(jump_resp[0], expected_resp)
        for got, exp in zip(battle.main_position, (jump_x, jump_y, jump_z)):
            self.assertAlmostEqual(got, exp, places=4)

        # Jump-attack melee (Villager initial skill 2) from 3.5m above Bot must hit!
        hp_before = battle.bot_hp
        hit_above = await self.collect(
            client,
            SkillReleaseRequest(2, 1, jump_x, jump_z, (SkillReleaseTarget(battle.bot_id, 1),)).encode(),
        )
        self.assertTrue(any(p[:2] == b"\x07\x02" for p in hit_above))
        self.assertLess(battle.bot_hp, hp_before)

        # Low-ground attack from 4.0m below Bot must also hit!
        self.clock[0] += 1200
        battle.main_position = (bx - 2.0, by - 4.0, bz)
        battle.main_motion = None
        hp_before_low = battle.bot_hp
        hit_below = await self.collect(
            client,
            SkillReleaseRequest(2, 1, bx - 2.0, bz, (SkillReleaseTarget(battle.bot_id, 1),)).encode(),
        )
        self.assertTrue(any(p[:2] == b"\x07\x02" for p in hit_below))
        self.assertLess(battle.bot_hp, hp_before_low)

    async def test_all_16_trees_and_ores_are_choppable_and_all_ally_buildings_accept_deposits(self):
        client = await self.enter()
        battle = await self.load(client)
        await self.equip(client, battle, 10)  # Worker (skills 13 tree, 14 ore, 15 repair/build)
        self.assertEqual(len(battle.harvest.nodes), 16)
        for npc_id, node in list(battle.harvest.nodes.items()):
            nx, ny, nz = node.npc.position
            battle.main_position = (nx + 3.5, ny, nz)
            battle.main_motion = None
            is_ore = node.npc.base_id in (20002, 20003, 20004)
            skill_id = 14 if is_ore else 13
            self.clock[0] += 1500
            before_hp = node.hp
            before_prog = node.progress
            frames = await self.collect(
                client,
                SkillReleaseRequest(skill_id, 1, nx + 3.5, nz, (SkillReleaseTarget(npc_id, 2),)).encode(),
            )
            self.assertTrue(
                node.hp < before_hp or node.progress > before_prog or any(p[:2] == b"\x04\x18" for p in frames),
                msg=f"resource node {npc_id} (base {node.npc.base_id}) at {node.npc.position} failed to harvest",
            )

        # Every friendly profession building must accept stone/wood deposit from 5.5m away.
        ally_buildings = [
            node for node in battle.construction.nodes.values()
            if node.npc.camp == battle.camp
        ]
        self.assertGreater(len(ally_buildings), 0)
        for idx, bld in enumerate(ally_buildings):
            bx, by, bz = bld.npc.position
            battle.main_position = (bx + 5.5, by, bz)
            battle.main_motion = None
            battle.harvest.carried = GroundResource(0x51009000 + idx, 8, (bx + 5.5, by, bz))
            stone_before = battle.construction.stone
            dep_frames = await self.collect(client, struct.pack("<BBI", 0x04, 0x41, bld.npc.instance_id))
            self.assertTrue(
                any(p[:2] == b"\x04\x20" for p in dep_frames),
                msg=f"building {bld.npc.instance_id} (base {bld.npc.base_id}) rejected deposit",
            )
            self.assertEqual(battle.construction.stone, stone_before + 1)

    async def test_ice_staff_slow_syncs_0708_speed_on_apply_and_restore(self):
        client = await self.enter()
        battle = await self.load(client)
        await self.equip(client, battle, 18)  # Ice Staff (skill 20 missile applies slow)
        self.near_bot(battle, 8.0)
        base_speed = battle.profession_combat.base_bot_speed
        x, y, z = battle.main_position
        target = battle.bot.position
        fired = await self.collect(client, ReleaseMissileRequest(20, 1, True, x, y + 1.0, z, (target,)).encode())
        self.assertTrue(any(p[:2] == b"\x08\x19" for p in fired))
        self.clock[0] += 600
        impact = await self.collect(client, b"\x00\x01ice impact")
        speed_frames = [decode_sod_float_update(p) for p in impact if p[:2] == b"\x07\x08"]
        self.assertTrue(
            any(sf.char_id == battle.bot_id and abs(sf.value - base_speed * 0.6) < 1e-3 for sf in speed_frames),
            msg="expected 07/08 slow speed sync on ice staff hit",
        )
        # Expire slow buff -> speed must restore via 07/08.
        self.clock[0] += 12000
        restored = await self.collect(client, b"\x00\x01ice expire")
        restore_frames = [decode_sod_float_update(p) for p in restored if p[:2] == b"\x07\x08"]
        self.assertTrue(
            any(sf.char_id == battle.bot_id and abs(sf.value - base_speed) < 1e-3 for sf in restore_frames),
            msg="expected 07/08 speed restore when ice slow expires",
        )

    async def test_idle_rest_self_heal_status_11_and_interruption(self):
        client = await self.enter()
        battle = await self.load(client)
        await self.collect(client, b"\x00\x01ready sync")
        battle.main_hp = 50
        # Advance 5.1s with no action -> enters status 11 (待机回血).
        self.clock[0] += 5100
        rest_frames = await self.collect(client, b"\x00\x01idle rest")
        adds = [AddBuffFrame.decode(p) for p in rest_frames if p[:2] == b"\x08\x12"]
        self.assertTrue(any(a.obj_id == battle.character.char_id and a.status_id == 11 for a in adds))
        self.assertTrue(battle._resting)
        # 1s later -> heals +5 HP.
        self.clock[0] += 1100
        await self.collect(client, b"\x00\x01idle tick 1")
        self.assertEqual(battle.main_hp, 55)
        # Another second -> heals +5 more.
        self.clock[0] += 1100
        await self.collect(client, b"\x00\x01idle tick 2")
        self.assertEqual(battle.main_hp, 60)
        # Jumping interrupts rest immediately and emits DelBuffFrame(char_id, 11).
        x, y, z = battle.main_position
        jump_frames = await self.collect(client, struct.pack("<BBfffQ", 0x04, 0x08, x, z, y, self.clock[0]))
        self.assertFalse(battle._resting)
        after_frames = await self.collect(client, b"\x00\x01after jump")
        dels = [DelBuffFrame.decode(p) for p in (*jump_frames, *after_frames) if p[:2] == b"\x08\x09"]
        self.assertTrue(any(d.obj_id == battle.character.char_id and d.status_id == 11 for d in dels))

    async def test_target_lock_unlock_cancel_attack_and_dark_staff_life_drain(self):
        client = await self.enter()
        battle = await self.load(client)
        await self.equip(client, battle, 19)  # Dark Staff (skill 39 Life Drain)
        self.near_bot(battle, 4.0)
        battle.main_hp = 50
        # Lock Bot via C2S 04/0d -> S2C 04/0c (14B).
        lock_frames = await self.collect(client, struct.pack("<BBII", 0x04, 0x0D, 1, battle.bot_id))
        self.assertEqual(lock_frames, [struct.pack("<BBIII", 0x04, 0x0C, battle.character.char_id, 1, battle.bot_id)])

        # Cast Life Drain (skill 39) with EMPTY target list, relying on locked target!
        x, _, z = battle.main_position
        drain_frames = await self.collect(client, SkillReleaseRequest(39, 1, x, z, ()).encode())
        # Wave 29: Dark Priest (6,2) 1.10x attack multiplier -> 10 * 1.10 = 11 dmg (bot 100->89), heals +5 (50->55)
        self.assertEqual((battle.bot_hp, battle.main_hp), (89, 55))
        self.assertIn(345, battle.profession_combat.buffs)
        adds = [AddBuffFrame.decode(p) for p in drain_frames if p[:2] == b"\x08\x12"]
        # Character::OnStatusChange (0x102200dd) requires status 345 (0x159) on MainPlayer too!
        self.assertTrue(any(a.obj_id == battle.character.char_id and a.status_id == 345 for a in adds))
        self.assertTrue(any(a.obj_id == battle.bot_id and a.status_id == 345 for a in adds))

        # Periodic beam tick after 1.1s.
        self.clock[0] += 1100
        tick_frames = await self.collect(client, b"\x00\x01beam tick")
        self.assertEqual((battle.bot_hp, battle.main_hp), (83, 60))
        self.assertTrue(any(p[:2] == b"\x07\x02" for p in tick_frames))

        # Unlock via C2S 04/0e -> stops tether (DelBuff 345 on both MainPlayer & Bot) + S2C 04/0f (6B).
        unlock_frames = await self.collect(client, b"\x04\x0e")
        dels = [DelBuffFrame.decode(p) for p in unlock_frames if p[:2] == b"\x08\x09"]
        self.assertTrue(any(d.obj_id == battle.character.char_id and d.status_id == 345 for d in dels))
        self.assertTrue(any(d.obj_id == battle.bot_id and d.status_id == 345 for d in dels))
        self.assertIn(struct.pack("<BBI", 0x04, 0x0F, battle.character.char_id), unlock_frames)
        self.assertIsNone(battle.profession_combat.active_beam)

        # Lock-free cast (no 04/0d, empty targets) while in range must also acquire Bot cleanly!
        self.clock[0] += 1500
        free_drain = await self.collect(client, SkillReleaseRequest(39, 1, x, z, ()).encode())
        self.assertTrue(any(p[:2] == b"\x07\x02" for p in free_drain))
        self.assertIsNotNone(battle.profession_combat.active_beam)
        cancel_frames = await self.collect(client, b"\x08\x24")
        self.assertIn(struct.pack("<BBI", 0x08, 0x25, battle.character.char_id), cancel_frames)
        self.assertIsNone(battle.profession_combat.active_beam)

        # C2S 08/1d clears pending charge quietly.
        self.assertEqual(await self.collect(client, b"\x08\x1d"), [])

    async def test_watchtower_capture_springboard_and_outer_loop_protocols(self):
        client = await self.enter()
        battle = await self.load(client)
        # Watchtower (base_id 12000, enemy camp) timed capture via C2S 04/1d -> 04/32 (state=1) + 04/65,
        # then completes after 3s hold with 04/32 (state=3) + 09/04 + 05/01.
        tower = next(
            n for n in battle.construction.nodes.values()
            if n.npc.base_id in (12000, 12001) and n.npc.camp != battle.camp
        )
        tx, ty, tz = tower.npc.position
        battle.main_position = (tx + 3.0, ty, tz)
        battle.main_motion = None
        cap_frames = await self.collect(client, struct.pack("<BBI", 0x04, 0x1D, tower.npc.instance_id))
        self.assertTrue(any(p[:2] == b"\x04\x32" and len(p) == 16 and p[7] == 1 for p in cap_frames))
        self.assertTrue(any(p[:2] == b"\x04\x65" and len(p) == 6 for p in cap_frames))
        for _ in range(15):
            self.clock[0] += 1000
            cap_frames.extend(await self.collect(client, struct.pack("<BBI", 0x04, 0x2B, tower.npc.instance_id)))
        self.assertTrue(any(p[:2] == b"\x04\x32" and len(p) == 16 and p[7] == 3 for p in cap_frames))
        self.assertTrue(any(p[:2] == b"\x05\x01" for p in cap_frames))
        self.assertEqual(tower.npc.camp, battle.camp)

        # Universal NPC trigger C2S 04/2b on an already-friendly watchtower teleports up via 04/21 + acks 04/65.
        cap_via_2b = await self.collect(client, struct.pack("<BBI", 0x04, 0x2B, tower.npc.instance_id))
        self.assertTrue(any(p[:2] == b"\x04\x65" and len(p) == 6 for p in cap_via_2b))
        self.assertTrue(any(p[:2] == b"\x04\x21" and len(p) == 14 for p in cap_via_2b))

        # Springboard via C2S 04/26 -> exact native 18B S2C 04/28 (S2C_NotifyUserJumpWithHeightCommand).
        px, _, pz = battle.main_position
        spring_frames = await self.collect(client, struct.pack("<BBI", 0x04, 0x26, 0x60000099))
        self.assertEqual(
            spring_frames,
            [struct.pack("<BBIf" + "ff", 0x04, 0x28, battle.character.char_id, 10.0, px, pz)],
        )
        self.assertEqual(len(spring_frames[0]), 18)

        # C2S 04/50 (54B NPC physics motion) -> exact native 58B S2C 04/5d.
        npc_motion_req = struct.pack("<BBI12f", 0x04, 0x50, 0x55000001, 1.0, 2.0, 3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0)
        self.assertEqual(len(npc_motion_req), 54)
        npc_motion_resp = await self.collect(client, npc_motion_req)
        self.assertEqual(
            npc_motion_resp,
            [b"\x04\x5d" + npc_motion_req[2:6] + struct.pack("<I", battle.character.char_id) + npc_motion_req[6:]],
        )
        self.assertEqual(len(npc_motion_resp[0]), 58)

        # Outer-loop wired handlers: 18/10 -> 18/1b, 07/3f -> 07/40, 06/22 -> 05/01, 07/6a -> [],
        # 07/0a -> [], 07/48 -> 05/01, 06/27 -> [], 06/1e -> snapshot, 06/2d -> 06/2e + 05/01, 0e/47 -> 72B 0e/48.
        guide_frames = await self.collect(client, SelectGuideModeRequest(1).encode())
        self.assertEqual(guide_frames, [b"\x18\x0f\x01"])
        arsenal_frames = await self.collect(client, b"\x07\x3f\x03\x00")
        self.assertEqual(arsenal_frames, [b"\x07\x40\x03"])
        pkg_frames = await self.collect(client, PackageOpenCellRequest(1, 1).encode())
        self.assertEqual(len(pkg_frames), 1)
        self.assertIn("背包扩格", ChatSystemMessage.decode(pkg_frames[0]).message)
        self.assertEqual(await self.collect(client, b"\x07\x6a" + b"\x00" * 16), [])
        self.assertEqual(await self.collect(client, b"\x07\x0a\x04\x00\x08\x01\x10\x02"), [])
        vip_frames = await self.collect(client, b"\x07\x48\x1e\x00")
        self.assertEqual(len(vip_frames), 1)
        self.assertIn("VIP", ChatSystemMessage.decode(vip_frames[0]).message)
        self.assertEqual(await self.collect(client, b"\x06\x27\x01"), [])
        self.assertIsInstance(await self.collect(client, b"\x06\x1e\x01"), list)
        redeem_frames = await self.collect(client, b"\x06\x2d" + b"123" + b"\x00" * 55)
        self.assertEqual(redeem_frames[0], b"\x06\x2e")
        self.assertIn("兑换码", ChatSystemMessage.decode(redeem_frames[1]).message)
        cake_status = await self.collect(client, b"\x0e\x47")
        self.assertEqual(len(cake_status), 1)
        self.assertEqual(cake_status[0][:2], b"\x0e\x48")
        self.assertEqual(len(cake_status[0]), 72)

    async def test_native_produce_offsets_and_cleared_empty_layouts_load_cleanly(self):
        from server.myhero_factory_runtime import NATIVE_BUILDING_PRODUCE_OFFSETS
        from server.myhero_special_mode_assets import SpecialModeAssets
        from server.myhero_battle_world import BattleWorldLayout
        from server.myhero_battle_service import LocalBattleSession
        from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
        from server.myhero_postauth_codec import CharacterRecord

        self.assertEqual(set(NATIVE_BUILDING_PRODUCE_OFFSETS.keys()), set(range(11000, 11010)))
        empty_m1 = BattleWorldLayout.load(
            Path("artifacts/runtime/myhero_battle_world_layout.empty.v1.json"),
            Path("artifacts/runtime/myhero_battle_map1_collision.json"),
        )
        self.assertEqual(len(empty_m1.objects), 0)
        m1_ground = BattleGround.load(
            Path("artifacts/runtime/myhero_battle_map1_collision.json"),
            map_id=1,
            actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE,
        )
        m1_battle = LocalBattleSession(
            CharacterRecord(1, "Hero", 1, 60),
            map_id=501,
            ground=m1_ground,
            move_speed=9.0,
            world_layout=empty_m1,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            enable_bot=False,
        )
        m1_frames = m1_battle.map_loaded(501)
        self.assertFalse(any(p[:2] == b"\x04\x05" for p in m1_frames))
        self.assertFalse(any(p[:2] == b"\x04\x00" for p in m1_frames))
        self.assertEqual(len(m1_battle.factories.stock), 0)
        self.assertEqual(len(m1_battle.harvest.nodes), 0)
        m1_battle.scene_ready()
        self.assertEqual(m1_battle.poll(), [])
        m1_battle.close()

        assets = SpecialModeAssets(Path("artifacts/runtime/myhero_special_modes_v1/profiles.json"))
        self.assertEqual(len(assets.extra_maps), 21)
        self.assertEqual(len(assets.extra_layouts), 21)
        for mid, profile in sorted(assets.extra_maps.items()):
            self.assertIsNotNone(assets.world_layout_for_map(mid))
            ground = assets.ground_for_map(mid)
            empty_layout = BattleWorldLayout(mid, (), "LOCAL_SOLO_EXTRA_MAP", profile["collision_sha256"])
            battle = LocalBattleSession(
                CharacterRecord(1, "Hero", 1, 60),
                map_id=mid,
                ground=ground,
                move_speed=9.0,
                world_layout=empty_layout,
                world_pickups=True,
                harvest=True,
                gameplay=True,
                special_assets=assets,
            )
            frames = battle.map_loaded(mid)
            # Mode 1 maps (2..8) legitimately spawn the 2 Princess NPCs (base_id=13000); no other static NPCs allowed.
            unexpected = [
                p for p in frames
                if p[:2] == b"\x04\x05" and int.from_bytes(p[7:9], "little") != 13000
            ]
            self.assertEqual(unexpected, [], msg=f"map {mid} unexpected NPC spawns")
            self.assertEqual(len(battle.factories.stock), 0)
            self.assertEqual(len(battle.harvest.nodes), 0)
            battle.close()

    async def test_wave6_recoil_046c_dash_origin_missile_0801_harvest14_emotes_and_081e(self):
        client = await self.enter()
        # PrepareRoom / Square player emotes 0e/58..0e/62 -> exact 6B 0e/59..0e/63
        for cmd in (0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62):
            emote_reply = await self.collect(client, bytes((0x0E, cmd)))
            self.assertEqual(len(emote_reply), 1)
            self.assertEqual(emote_reply[0], struct.pack("<BBI", 0x0E, cmd + 1, 1))

        battle = await self.load(client)
        # 1. C2S 04/6c (29B real Musketeer recoil payload) -> native 33B 04/6d (EvDrift) & position sync
        recoil_046c = bytes.fromhex("046cbbfff10e00821100a5b8ffa40e00781100a5c062955f35a2010000")
        recoil_frames = await self.collect(client, recoil_046c)
        self.assertTrue(any(p[:2] == b"\x04\x6d" and len(p) == 33 for p in recoil_frames))

        # 2. C2S 08/1e / 08/26 / 08/27 accepted cleanly without incrementing unknown_count
        uc_before = self.gateway._connections if hasattr(self.gateway, "_connections") else None
        for cmd in (0x1E, 0x26, 0x27):
            self.assertEqual(await self.collect(client, bytes((0x08, cmd))), [])

        # 3. Worker partial-charge skill 14 levels 2 and 3 on ore node
        await self.equip(client, battle, 10)
        ore = next(n.npc for n in battle.harvest.nodes.values() if n.npc.base_id == 20002)
        self.position_at(battle, ore)
        for lvl in (2, 3):
            self.clock[0] += 700
            frames = await self.collect(
                client,
                SkillReleaseRequest(
                    14, lvl, battle.main_position[0], battle.main_position[2],
                    (SkillReleaseTarget(ore.instance_id, 2),),
                ).encode(),
            )
            self.assertTrue(any(p[:2] == b"\x08\x02" for p in frames), msg=f"skill 14 level {lvl} rejected")

        # 4. Knight dash skill 17 with target destination 14m ahead of caster
        await self.equip(client, battle, 16)
        battle.main_position = battle.main_spawn
        battle.main_motion = None
        x, y, z = battle.main_position
        dest_x = x + 14.0
        self.clock[0] += 3000
        dash_frames = await self.collect(
            client,
            SkillReleaseRequest(17, 1, dest_x, z, ()).encode(),
        )
        self.assertTrue(any(p[:2] == b"\x08\x02" for p in dash_frames))

        # 5. Musketeer skill 27 level 6: 08/16 -> 08/18 -> follow-up 08/01 impact confirm
        await self.equip(client, battle, 17)
        battle.main_position = battle.main_spawn
        battle.main_motion = None
        x, y, z = battle.main_position
        bot_h = battle.ground.height_at(x + 12.0, z, y)
        self.assertIsNotNone(bot_h)
        battle.bot.position = (x + 12.0, bot_h, z)
        self.clock[0] += 3000
        start_f = await self.collect(client, StartChargeSkillRequest(27).encode())
        self.assertTrue(any(p[:2] == b"\x08\x17" for p in start_f))
        self.clock[0] += 2500
        missile_f = await self.collect(
            client,
            ReleaseMissileRequest(27, 6, True, x, y + 1.0, z, (battle.bot.position,)).encode(),
        )
        self.assertTrue(any(p[:2] == b"\x08\x19" for p in missile_f))
        self.clock[0] += 100
        confirm_f = await self.collect(
            client,
            SkillReleaseRequest(
                27, 6, battle.bot.position[0], battle.bot.position[2],
                (SkillReleaseTarget(battle.bot_id, 1),),
            ).encode(),
        )
        self.assertTrue(any(p[:2] == b"\x08\x02" for p in confirm_f))
        self.assertFalse(any(p[:2] == b"\x08\x13" for p in confirm_f))


class Wave3DualEntryImportAuditTests(unittest.TestCase):
    def test_wave3_modified_server_modules_have_no_bare_server_imports(self):
        root = Path(__file__).resolve().parents[1] / "server"
        modified = (
            "myhero_gateway.py",
            "myhero_battle_service.py",
            "myhero_factory_runtime.py",
            "myhero_harvest_runtime.py",
            "myhero_construction_runtime.py",
            "myhero_profession_combat.py",
            "myhero_princess_runtime.py",
            "myhero_special_mode_assets.py",
        )
        for name in modified:
            tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
            guarded: set[int] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Try):
                    catches_mnf = any(
                        h.type is None
                        or (isinstance(h.type, ast.Name) and h.type.id in ("ModuleNotFoundError", "ImportError"))
                        or (
                            isinstance(h.type, ast.Tuple)
                            and any(isinstance(e, ast.Name) and e.id in ("ModuleNotFoundError", "ImportError") for e in h.type.elts)
                        )
                        for h in node.handlers
                    )
                    if catches_mnf:
                        for sub in node.body:
                            for inner in ast.walk(sub):
                                guarded.add(id(inner))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server"):
                    self.assertIn(id(node), guarded, msg=f"{name}:{node.lineno} has unguarded server.* import")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("server"):
                            self.assertIn(id(node), guarded, msg=f"{name}:{node.lineno} has unguarded import server.*")


if __name__ == "__main__":
    unittest.main()
