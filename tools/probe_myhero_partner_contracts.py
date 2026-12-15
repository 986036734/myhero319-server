"""Independent counterexamples to submitted checks; no production mutation."""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from tools.recover_myhero_prepare_room import PeImage
from tools.recover_myhero_gather_protocol import _table,V3_DIR
from tools.probe_myhero_scene_assets import PairedArchive
from server.myhero_build_codec import compute_native_build_state,NpcFloatAttrSyncCommand
from server.myhero_profession_skill_codec import (
    SKILL_CATALOG,StatusEntry,AddStatusSingleFrame,ReleaseMissileRequest)
from server.myhero_respawn_codec import AddBuffFrame
from server.myhero_settlement_codec import BattleTimeAndRateCommand
from server.myhero_battle_codec import (
    BattleStartLoadCommand,BattlePreloadNotifyCommand,BattleLoadProgressCommand)
from server.myhero_prepare_room_config_codec import (
    EnterFightLoadingResponse,StartLoadProgressResponse,UpdateLoadProgressResponse)
from tools.review_myhero_partner_deliveries import REVIEW,verify_manifest


def main():
    manifest=json.loads((REVIEW/'submitted_manifest.json').read_text(encoding='utf-8'))
    initial=verify_manifest(manifest)
    assert not any(initial.values()),initial
    pe=PeImage(V3_DIR/'EngineCore.dll')
    digest=hashlib.sha256(pe.data).hexdigest()
    assert digest=='38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    fragments=[]
    for start,size,label in ((0x102912d6,0x5a,'default-zero / zero-cost build gate'),
                             (0x101e7789,0x21,'single buff wire source fields'),
                             (0x100e7713,0x25,'buff source object lookup')):
        fragments.append(dict(label=label,start=hex(start),bytes_hex=pe.read(start,size).hex(),
                              instructions=[dict(va=hex(i.address),text=i.mnemonic+' '+i.op_str)
                                            for i in md.disasm(pe.read(start,size),start)]))
    build=[]
    for worker in (True,False):
        args=dict(is_lv1_worker=worker,team_wood=0,team_stone=0,required_wood=0,
                  required_stone=0,max_progress=0,hp_repair_mode=False)
        actual=compute_native_build_state(**args)
        build.append(dict(input=args,submitted_result=actual,native_branch_expected=0,
                          matches_native=actual==0))
    archive=PairedArchive(V3_DIR/'Resource.data',V3_DIR/'Data.index.txt')
    try:
        rec,table=_table(archive,'SkillBase.tbl32')
    finally:
        archive.close()
    groups={}
    for row in table['rows']:
        groups.setdefault(row['ID'],[]).append(row)
    samples=[]
    for sid in (6,21,27,29):
        spec=SKILL_CATALOG[sid]
        samples.append(dict(id=sid,submitted_peak=dict(charge_ms=spec.max_charge_time_ms,
                            radius=spec.attack_radius,targets=spec.max_target_num,status=list(spec.status_grants)),
                            original_levels=[{k:r[k] for k in ('baseLevel','maxChargeTimeInMsc',
                                               'attackRadius','maxTargetNum','statusList')} for r in groups[sid]]))
    old=AddBuffFrame(obj_id=1,status_id=329,caster_id=7,caster_kind=1).encode()
    new=AddStatusSingleFrame(1,1,StatusEntry(329,7,1,0)).encode()
    assert old==new
    duplicates=[dict(opcode='0e31',same_bytes=BattleStartLoadCommand().encode()==EnterFightLoadingResponse().encode()),
                dict(opcode='0e41',same_bytes=BattlePreloadNotifyCommand().encode()==StartLoadProgressResponse().encode()),
                dict(opcode='0e44',same_bytes=BattleLoadProgressCommand(1,25).encode()==UpdateLoadProgressResponse(1,25).encode())]
    float_errors=[]
    for obj in (NpcFloatAttrSyncCommand(1,1e100),BattleTimeAndRateCommand(1e100,1,1),
                ReleaseMissileRequest(5,1,False,1e100,0.,0.)):
        try:
            obj.encode()
            error=None
        except Exception as exc:
            error=dict(type=type(exc).__name__,is_codec_value_error=isinstance(exc,ValueError))
        float_errors.append(dict(codec=type(obj).__name__,input='finite 1e100',exception=error))
    final=verify_manifest(manifest)
    assert not any(final.values()),final
    report=dict(original_dll_sha256=digest,native_fragments=fragments,
                building_state_counterexamples=build,
                skill_catalog=dict(table_record=rec.record_id,table_rows=len(table['rows']),
                  unique_ids=len(groups),submitted_ids=len(SKILL_CATALOG),
                  selected_original_rows=sum(len(groups[s]) for s in SKILL_CATALOG),examples=samples),
                buff_field_alias=dict(encoded_hex=old.hex(),same_bytes=True,
                  wire_offset9='source/caster object id, NOT duration',wire_offset13='source/caster kind'),
                duplicate_prepare_encoders=duplicates,float_width_errors=float_errors,
                manifest_check=final,production_changed=bool(final['production_files_changed']),
                scope='Static bytes, original table levels and codec constructions; no native gameplay execution.')
    out=ROOT/'artifacts/reports/myhero_partner_review_20261201_1711/independent_contract_checks.json'
    out.write_text(json.dumps(report,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(build_counterexamples=build,skill_rows=len(table['rows']),
                         selected_original_rows=report['skill_catalog']['selected_original_rows'],
                         buff_alias_same_bytes=True,duplicates=duplicates,float_width_errors=float_errors)))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
