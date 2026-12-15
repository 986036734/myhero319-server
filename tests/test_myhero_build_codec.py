"""Unit tests for server/myhero_build_codec.py (G4 building/tower/resource wire codec)."""

from __future__ import annotations

import math
import struct
import unittest

from server.myhero_build_codec import (
    BUILD_STATE_REPAIR_ELIGIBLE,
    CMD_S2C_BUILDING_REQ_RESOURCE,
    CMD_S2C_BUILDING_REQ_RESOURCE_ALT,
    PROFESSION_BUILDING_UPGRADE_PAIRS,
    SKILL_REPAIR_BUILDING_ID,
    TOWER_NPC_IDS,
    UNBUILT_TO_BUILT_NPC_PAIRS,
    BuildCodecError,
    BuildingHpRepairModeCommand,
    BuildingProgressCommand,
    BuildingResourceRequirementCommand,
    NpcCampSyncCommand,
    NpcFloatAttrSyncCommand,
    NpcU16AttrSyncCommand,
    ResourceHitAllyBuildingAltRequest,
    ResourceHitAllyBuildingRequest,
    TeamBattleResourceInitCommand,
    TeamStoneSyncCommand,
    TeamWoodSyncCommand,
    compute_native_build_state,
    is_skill15_selectable_in_client,
)


class TestMyHeroBuildCodec(unittest.TestCase):
    def test_team_wood_and_stone_sync_exact_wire(self) -> None:
        wood_pkt = TeamWoodSyncCommand(wood=12).encode()
        self.assertEqual(len(wood_pkt), 6)
        self.assertEqual(wood_pkt, struct.pack("<BBI", 0x0E, 0x0C, 12))
        self.assertEqual(TeamWoodSyncCommand.decode(wood_pkt), TeamWoodSyncCommand(wood=12))

        stone_pkt = TeamStoneSyncCommand(stone=7).encode()
        self.assertEqual(len(stone_pkt), 6)
        self.assertEqual(stone_pkt, struct.pack("<BBI", 0x0E, 0x0D, 7))
        self.assertEqual(TeamStoneSyncCommand.decode(stone_pkt), TeamStoneSyncCommand(stone=7))

    def test_team_resource_init_0e0b_exact_wire(self) -> None:
        msg = TeamBattleResourceInitCommand(flag_or_camp=1, wood=5, stone=3, sodm_arg_b=0, sodm_arg_f=0)
        raw = msg.encode()
        self.assertEqual(len(raw), 19)
        self.assertEqual(raw[:3], bytes((0x0E, 0x0B, 1)))
        self.assertEqual(struct.unpack_from("<II", raw, 3), (5, 3))
        self.assertEqual(TeamBattleResourceInitCommand.decode(raw), msg)

    def test_building_req_progress_and_repair_mode_exact_wire(self) -> None:
        req33 = BuildingResourceRequirementCommand(npc_id=0x60000010, required_wood=3, required_stone=2)
        raw33 = req33.encode()
        self.assertEqual(len(raw33), 10)
        self.assertEqual(raw33, struct.pack("<BBIHH", 0x04, 0x33, 0x60000010, 3, 2))
        self.assertEqual(BuildingResourceRequirementCommand.decode(raw33), req33)

        req34 = BuildingResourceRequirementCommand(
            npc_id=0x60000010,
            required_wood=1,
            required_stone=4,
            command=CMD_S2C_BUILDING_REQ_RESOURCE_ALT,
        )
        raw34 = req34.encode()
        self.assertEqual(raw34[:2], bytes((0x04, 0x34)))
        self.assertEqual(BuildingResourceRequirementCommand.decode(raw34), req34)

        prog = BuildingProgressCommand(npc_id=0x60000010, current_progress=50, max_progress=100)
        raw_prog = prog.encode()
        self.assertEqual(len(raw_prog), 10)
        self.assertEqual(raw_prog, struct.pack("<BBIHH", 0x04, 0x2F, 0x60000010, 50, 100))
        self.assertEqual(BuildingProgressCommand.decode(raw_prog), prog)

        rep = BuildingHpRepairModeCommand(npc_id=0x60000010)
        raw_rep = rep.encode()
        self.assertEqual(len(raw_rep), 6)
        self.assertEqual(raw_rep, struct.pack("<BBI", 0x04, 0x40, 0x60000010))
        self.assertEqual(BuildingHpRepairModeCommand.decode(raw_rep), rep)

    def test_npc_camp_u16_and_float_attrs_exact_wire(self) -> None:
        camp_raw = NpcCampSyncCommand(npc_id=0x60000022, camp=1).encode()
        self.assertEqual(len(camp_raw), 7)
        self.assertEqual(camp_raw, struct.pack("<BBIB", 0x09, 0x04, 0x60000022, 1))
        self.assertEqual(NpcCampSyncCommand.decode(camp_raw), NpcCampSyncCommand(npc_id=0x60000022, camp=1))

        u16_raw = NpcU16AttrSyncCommand(npc_id=0x60000022, value=500).encode()
        self.assertEqual(len(u16_raw), 8)
        self.assertEqual(NpcU16AttrSyncCommand.decode(u16_raw), NpcU16AttrSyncCommand(npc_id=0x60000022, value=500))

        f32_raw = NpcFloatAttrSyncCommand(npc_id=0x60000022, value=1.5).encode()
        self.assertEqual(len(f32_raw), 10)
        decoded_f32 = NpcFloatAttrSyncCommand.decode(f32_raw)
        self.assertEqual(decoded_f32.npc_id, 0x60000022)
        self.assertAlmostEqual(decoded_f32.value, 1.5, places=6)

    def test_c2s_resource_hit_ally_building_0413_and_043e(self) -> None:
        req13 = ResourceHitAllyBuildingRequest(
            resource_kind=3,
            resource_obj_id=0x51000001,
            pos_x=-68.25,
            pos_z=-5.5,
            building_kind=2,
            building_npc_id=0x60000001,
        )
        raw13 = req13.encode()
        self.assertEqual(len(raw13), 20)
        # Verify exact consumer offsets from OnResHitAllyBuilding (0x100a119c..0x100a11ef)
        self.assertEqual(raw13[0], 0x04)
        self.assertEqual(raw13[1], 0x13)
        self.assertEqual(raw13[2], 3)
        self.assertEqual(struct.unpack_from("<I", raw13, 3)[0], 0x51000001)
        self.assertAlmostEqual(struct.unpack_from("<f", raw13, 7)[0], -68.25, places=5)
        self.assertAlmostEqual(struct.unpack_from("<f", raw13, 11)[0], -5.5, places=5)
        self.assertEqual(raw13[15], 2)
        self.assertEqual(struct.unpack_from("<I", raw13, 16)[0], 0x60000001)
        self.assertEqual(ResourceHitAllyBuildingRequest.decode(raw13), req13)

        req3e = ResourceHitAllyBuildingAltRequest(
            resource_kind=3,
            resource_obj_id=0x51000002,
            pos_x=-45.5,
            pos_z=-32.25,
            building_npc_id=0x60000002,
        )
        raw3e = req3e.encode()
        self.assertEqual(len(raw3e), 19)
        self.assertEqual(raw3e[:2], bytes((0x04, 0x3E)))
        self.assertEqual(struct.unpack_from("<I", raw3e, 15)[0], 0x60000002)
        self.assertEqual(ResourceHitAllyBuildingAltRequest.decode(raw3e), req3e)

    def test_native_build_state_and_skill15_gate(self) -> None:
        # Lv1 worker with insufficient resources -> state 1 -> Skill 15 NOT selectable
        st_need = compute_native_build_state(
            is_lv1_worker=True,
            team_wood=1,
            team_stone=0,
            required_wood=3,
            required_stone=2,
            max_progress=0,
            hp_repair_mode=False,
        )
        self.assertEqual(st_need, 1)
        self.assertFalse(is_skill15_selectable_in_client(st_need))

        # Lv1 worker with resources met -> state 2 -> Skill 15 SELECTABLE
        st_ready = compute_native_build_state(
            is_lv1_worker=True,
            team_wood=3,
            team_stone=2,
            required_wood=3,
            required_stone=2,
            max_progress=0,
            hp_repair_mode=False,
        )
        self.assertEqual(st_ready, 2)
        self.assertTrue(is_skill15_selectable_in_client(st_ready))

        # Active build progress (04/2f max_progress > 0) -> state 3 -> Skill 15 SELECTABLE
        st_prog = compute_native_build_state(
            is_lv1_worker=True,
            team_wood=0,
            team_stone=0,
            required_wood=3,
            required_stone=2,
            max_progress=100,
            hp_repair_mode=False,
        )
        self.assertEqual(st_prog, 3)
        self.assertTrue(is_skill15_selectable_in_client(st_prog))

        # HP repair mode (04/40) with damaged building -> state 3 -> Skill 15 SELECTABLE
        st_rep = compute_native_build_state(
            is_lv1_worker=True,
            team_wood=0,
            team_stone=0,
            required_wood=0,
            required_stone=0,
            max_progress=0,
            hp_repair_mode=True,
            current_hp=60,
            max_hp=100,
        )
        self.assertEqual(st_rep, 3)
        self.assertTrue(is_skill15_selectable_in_client(st_rep))

        # Non-worker cannot select Skill 15 (states 4/5)
        st_nonworker = compute_native_build_state(
            is_lv1_worker=False,
            team_wood=5,
            team_stone=5,
            required_wood=3,
            required_stone=2,
            max_progress=0,
            hp_repair_mode=False,
        )
        self.assertEqual(st_nonworker, 4)
        self.assertFalse(is_skill15_selectable_in_client(st_nonworker))

        self.assertEqual(SKILL_REPAIR_BUILDING_ID, 15)
        self.assertEqual(BUILD_STATE_REPAIR_ELIGIBLE, (2, 3))
        self.assertIn(12000, TOWER_NPC_IDS)
        self.assertEqual(PROFESSION_BUILDING_UPGRADE_PAIRS[11008], 11009)
        self.assertEqual(UNBUILT_TO_BUILT_NPC_PAIRS[17009], 17007)

    def test_rejects_malformed_lengths_and_invalid_values(self) -> None:
        with self.assertRaises(BuildCodecError):
            TeamWoodSyncCommand.decode(b"\x0e\x0c\x01")
        with self.assertRaises(BuildCodecError):
            BuildingProgressCommand.decode(b"\x04\x2f\x01\x02")
        with self.assertRaises(BuildCodecError):
            ResourceHitAllyBuildingRequest.decode(b"\x04\x13" + b"\x00" * 17)
        with self.assertRaises(BuildCodecError):
            NpcFloatAttrSyncCommand(npc_id=1, value=math.nan).encode()
        with self.assertRaises(BuildCodecError):
            BuildingResourceRequirementCommand(npc_id=1, required_wood=0, required_stone=0, command=0x35).encode()
        with self.assertRaises(BuildCodecError):
            TeamWoodSyncCommand(wood=-1).encode()
        with self.assertRaises(BuildCodecError):
            BuildingResourceRequirementCommand(npc_id=1, required_wood=70000, required_stone=0).encode()


if __name__ == "__main__":
    unittest.main()
