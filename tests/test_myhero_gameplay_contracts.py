"""Independent original-table and native-wire regression for review findings."""
import unittest
from server.myhero_profession_skill_codec import (
    SKILL_LEVEL_ROWS,SKILL_LEVEL_CATALOG,get_skill_level,StatusEntry,
    AddStatusSingleFrame,AddStatusListFrame,ReleaseMissileRequest,ProfessionSkillCodecError)
from server.myhero_build_codec import compute_native_build_state,is_skill15_selectable_in_client
from server.myhero_build_codec import NpcFloatAttrSyncCommand,BuildCodecError
from server.myhero_settlement_codec import BattleTimeAndRateCommand,SettlementCodecError


class ContractTests(unittest.TestCase):
    def test_every_original_skill_level_is_preserved_without_id_deduplication(self):
        from tools.recover_myhero_gather_protocol import _table,V3_DIR
        from tools.probe_myhero_scene_assets import PairedArchive
        archive=PairedArchive(V3_DIR/'Resource.data',V3_DIR/'Data.index.txt')
        try:_,table=_table(archive,'SkillBase.tbl32')
        finally:archive.close()
        self.assertEqual(len(table['rows']),112)
        self.assertEqual(len(SKILL_LEVEL_ROWS),112)
        self.assertEqual(len(SKILL_LEVEL_CATALOG),112)
        for original in table['rows']:
            key=(original['ID'],original['baseLevel'])
            self.assertEqual(SKILL_LEVEL_ROWS[key],original)
        self.assertEqual([get_skill_level(6,i).status_grants[0][0] for i in range(1,6)],
                         [301,301,302,303,304])
        self.assertEqual([get_skill_level(27,i).max_target_num for i in range(1,7)],[3,4,4,5,6,7])
        self.assertEqual([get_skill_level(29,i).attack_radius for i in range(1,7)],[12,14,16,18,20,22])
        with self.assertRaises(ProfessionSkillCodecError):get_skill_level(6,0)
        with self.assertRaises(ProfessionSkillCodecError):get_skill_level(6,6)

    def test_buff_native_source_object_bytes_are_not_milliseconds(self):
        entry=StatusEntry(status_id=329,caster_id=7,caster_kind=1)
        # Native consumer reads wire+9 u32 and +13 u8 for object lookup.
        raw=AddStatusSingleFrame(1,1,entry).encode()
        self.assertEqual(raw,bytes.fromhex('08120100000001490107000000010000'))
        listed=AddStatusListFrame(1,1,(entry,)).encode()
        self.assertEqual(listed,bytes.fromhex('081101000000010100490107000000010000'))
        self.assertEqual(StatusEntry.__module__,'server.myhero_respawn_codec')

    def test_zero_cost_native_gate_is_idle_even_with_sufficient_resources(self):
        # 102912fd/10291309/10291315/10291321 -> je 102914e1 with default 0.
        for worker in (True,False):
            for resources in (0,100):
                state=compute_native_build_state(is_lv1_worker=worker,team_wood=resources,
                    team_stone=resources,required_wood=0,required_stone=0,max_progress=0,hp_repair_mode=False)
                self.assertEqual(state,0)
                self.assertFalse(is_skill15_selectable_in_client(state))
        self.assertEqual(compute_native_build_state(is_lv1_worker=True,team_wood=1,team_stone=1,
            required_wood=1,required_stone=1,max_progress=0,hp_repair_mode=False,same_camp=False),0)

    def test_finite_values_outside_float32_range_raise_codec_errors(self):
        for value in (1e100,-1e100):
            for frame,error in ((NpcFloatAttrSyncCommand(1,value),BuildCodecError),
                 (BattleTimeAndRateCommand(value,1,1),SettlementCodecError),
                 (ReleaseMissileRequest(5,1,False,value,0,0),ProfessionSkillCodecError)):
                with self.assertRaises(error):frame.encode()


if __name__=='__main__':unittest.main()
