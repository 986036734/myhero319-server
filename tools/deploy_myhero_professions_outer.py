"""Reload reviewed profession/reward/outer-loop code only when the game is idle."""
from pathlib import Path
from contextlib import closing
from datetime import datetime
import argparse,hashlib,json,shutil,socket,sqlite3,struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools import myhero_service_manager as service
from tools.deploy_myhero_gameplay import observe,rows_summary


def verify_idle(config):
    observation=observe()
    assert not observation['clients'],'game client is running; keep current gateway'
    assert all(c['State'] in ('Listen','TimeWait') for c in observation['connections']),'active game connection'
    owners=service.listeners()
    ids={owners.get(p) for p in (7002,7003)}
    assert len(ids)==1 and None not in ids,'gateway listener owners disagree'
    pid=next(iter(ids))
    assert service.same_command(service.process_commands({pid}).get(pid),config['python'],config['gateway']), 'live gateway command mismatch'
    http_port=config['services'][1]['ports'][0]
    http_pid=owners.get(http_port)
    assert http_pid is not None and service.same_command(service.process_commands({http_pid}).get(http_pid),
        config['python'],config['http']),'HTTP command mismatch'
    return observation,pid,http_pid,http_port


def probe_game():
    payload=b'\x00\x01profession deployment health'
    with socket.create_connection(('127.0.0.1',7003),timeout=3) as sock:
        sock.sendall(struct.pack('<I',len(payload))+payload)
        def exact(n):
            data=b''
            while len(data)<n:
                piece=sock.recv(n-len(data))
                if not piece:raise ValueError('gateway health probe disconnected')
                data+=piece
            return data
        size=struct.unpack('<I',exact(4))[0]&0x00ffffff
        assert size<=1024 and exact(size)==payload,'gateway health probe differs'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--regression-log',type=Path,default=ROOT/'artifacts/reports/myhero_professions_outer_regression_20261201.log')
    parser.add_argument('--report',type=Path,default=ROOT/'artifacts/reports/myhero_professions_outer_deployment_20261201.json')
    parser.add_argument('--source-checkpoint',type=Path)
    parser.add_argument('--special-modes-file',type=Path)
    args=parser.parse_args()
    runtime=ROOT/'artifacts/runtime';config_path=runtime/'myhero_restart_commands.json'
    original=json.loads(config_path.read_text(encoding='utf-8-sig'))
    assert '--experimental-gameplay' in original['gateway_args']
    assert '--persistent-player-data' in original['gateway_args']
    special_file=args.special_modes_file.resolve() if args.special_modes_file else None
    special_assets=None
    if special_file is not None:
        from server.myhero_special_mode_assets import SpecialModeAssets
        assert special_file.is_relative_to((ROOT/'artifacts/runtime').resolve())
        special_assets=SpecialModeAssets(special_file)
        if '--special-modes-file' in original['gateway_args']:
            offset=original['gateway_args'].index('--special-modes-file')
            assert Path(original['gateway_args'][offset+1]).resolve()==special_file
    config=service.load_config(ROOT,config_path)
    before,old_pid,http_pid,http_port=verify_idle(config)
    if not args.apply:
        print(json.dumps(dict(idle=True,gateway_pid=old_pid,http_pid=http_pid,applied=False)))
        return
    log=args.regression_log.resolve()
    assert log.is_relative_to((ROOT/'artifacts/reports').resolve())
    report_path=args.report.resolve()
    assert report_path.is_relative_to((ROOT/'artifacts/reports').resolve())
    log_bytes=log.read_bytes()
    log_text=log_bytes.decode('utf-16' if log_bytes.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig').replace('\r\n','\n')
    assert '\nOK\n' in log_text and 'FAILED (' not in log_text,'required regression has not passed'
    prefix='myhero_special_modes_deploy_' if special_file else 'myhero_professions_deploy_'
    checkpoint=ROOT/'artifacts/checkpoints'/(prefix+datetime.now().strftime('%Y%m%d_%H%M%S'))
    checkpoint.mkdir()
    prior=(args.source_checkpoint if args.source_checkpoint else Path((ROOT/'artifacts/reports/myhero_professions_checkpoint.txt').read_text(encoding='utf-8').strip())).resolve()
    assert prior.is_relative_to((ROOT/'artifacts/checkpoints').resolve()) and (prior/'manifest.json').is_file()
    service.write_json(checkpoint/'rollback_source.json',dict(pre_edit_checkpoint=str(prior),
        instructions='Restore old source/config only with the client closed; never replace the current production DB.'))
    for name in ('myhero_restart_commands.json','myhero_gateway_state.json','myhero_oneclick.status.json'):
        source=runtime/name
        if source.exists():shutil.copy2(source,checkpoint/('pre_restart_'+name))
    shutil.copy2(ROOT/'MYHERO_CLIENT_AND_SERVER_HANDOFF.md',checkpoint/'pre_restart_handoff.md')
    with closing(sqlite3.connect(config['account'].as_uri()+'?mode=ro',uri=True)) as live,closing(sqlite3.connect(checkpoint/'pre_restart_accounts.sqlite3')) as backup:
        live.backup(backup)
    before_rows=rows_summary(config['account'])
    assert before_rows==rows_summary(checkpoint/'pre_restart_accounts.sqlite3')
    manifest={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ROOT/'server').glob('*.py'))}
    service.write_json(checkpoint/'deployed_source_manifest.json',manifest)
    final,check_pid,check_http,_=verify_idle(config)
    assert (check_pid,check_http)==(old_pid,http_pid),'live owners changed before reload'
    updated=dict(original,gateway_args=[*original['gateway_args']])
    if '--experimental-rewards' not in updated['gateway_args']:updated['gateway_args'].append('--experimental-rewards')
    if special_file is not None:
        if '--special-modes-file' not in updated['gateway_args']:
            updated['gateway_args'].extend(['--special-modes-file',str(special_file)])
        updated['notes']=[note for note in original.get('notes',[]) if not note.startswith('Gameplay:')]
        updated['notes'].append('Gameplay uses explicit local compatibility policies; special modes 1/301/401 need native visual acceptance. Mineral on-hit/stage visuals remain deferred.')
    service.write_json(config_path,updated)
    service.powershell('Stop-Process -Id '+str(old_pid)+' -ErrorAction Stop')
    service.ensure(ROOT,config_path,runtime)
    owners=service.listeners();pid=owners[7002]
    assert pid==owners[7003] and pid!=old_pid
    assert owners[http_port]==http_pid,'HTTP process unexpectedly changed'
    assert service.same_command(service.process_commands({pid}).get(pid),config['python'],updated['gateway_args'])
    probe_game()
    after_rows=rows_summary(config['account'])
    assert {k:after_rows[k] for k in before_rows}==before_rows,'existing saved data changed during reload'
    added=set(after_rows)-set(before_rows)
    assert added<= {'character_mail','character_exp','battle_reward_grants','character_social_links','sqlite_sequence'}|({'character_cake'} if special_file else set()),added
    assert all(after_rows[k]['count']==0 for k in added),'unexpected nonempty new table'
    assert {'character_mail','character_exp','battle_reward_grants','character_social_links'}<=set(after_rows)
    if special_file is not None:assert 'character_cake' in after_rows
    report=dict(deployed=True,old_pid=old_pid,pid=pid,http_pid_preserved=http_pid,
        before_observation=before,final_observation=final,checkpoint=str(checkpoint),
        rollback_source_checkpoint=str(prior),tables_before=before_rows,tables_after=after_rows,
        original_tables_unchanged=True,new_tables=sorted(added),source_sha256=manifest,
        gateway_args=updated['gateway_args'],health_echo=True,native_acceptance='pending',
        regression_log=str(log),production_db_sha256=hashlib.sha256(config['account'].read_bytes()).hexdigest())
    if special_file is not None:
        report['special_modes']=dict(profile=str(special_file),profile_sha256=hashlib.sha256(special_file.read_bytes()).hexdigest(),
            maps=special_assets.maps,local_policy=special_assets.policy,native_visual_acceptance='pending')
    service.write_json(report_path,report)
    state_path=runtime/'myhero_gateway_state.json'
    state=json.loads(state_path.read_text(encoding='utf-8-sig'))
    state.update(profession_factories_enabled=True,profession_combat_enabled=True,
        settlement_reward_grants_enabled=True,experimental_rewards=True,chat_enabled=True,mail_enabled=True,
        social_ranking_inspect_enabled=True,
        hall_room_list_enabled=True,local_first_match_quest_enabled=True,gameplay_native_acceptance='pending',
        local_policy=dict(factory_refresh_seconds=15,reward_min_seconds=30,win_cash_exp=[50,100],
            draw_cash_exp=[25,50],loss_cash_exp=[10,25],chest_cash_exp=[10,25],first_match_quest_cash=25,
            text_mail_postage=0,damage_heal_status_formulas='local compatibility values',
            social_ranking_win_classification='inferred from battle_reward_grants.request_json local reward schedule'),
        remaining=['shared multi-human rooms/battles','continuous lock/dash details','private/guild/paid chat',
            'mail attachments/postage','original quest definitions','VIP purchase/expiry/active perks',
            'other-map collision/spawns','mineral onhit/stage visibility'],
        professions_deployment_checkpoint=str(checkpoint),latest_gameplay_deployment_report=str(report_path))
    if special_file is not None:
        state.update(princess_rescue_enabled=True,zombie_rounds_enabled=True,cake_room_enabled=True,
            special_modes_file=str(special_file),special_modes_native_acceptance='pending',
            special_modes_local_policy=special_assets.policy,special_modes_deployment_checkpoint=str(checkpoint),
            current_review_priority='Native client acceptance: rescue NPC/E carry, zombie loading/infection, cake 0e66->0e33->0e37->baking. Mineral visuals remain deferred.')
    service.write_json(state_path,state)
    print(json.dumps(dict(deployed=True,pid=pid,http_pid_preserved=http_pid,old_tables_unchanged=True,
                         new_empty_tables=sorted(added),health_echo=True,checkpoint=str(checkpoint))))


if __name__=='__main__':main()
