"""Authorized idle-only gameplay reload; backs up SQLite and verifies live owners."""
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys
from contextlib import closing

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools import myhero_service_manager as service


def rows_summary(path):
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
        assert db.execute('PRAGMA quick_check').fetchone()[0]=='ok'
        tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        result={}
        for table in tables:
            rows=list(db.execute('SELECT * FROM "'+table.replace('"','""')+'"'))
            result[table]=dict(count=len(rows),sha256=hashlib.sha256(
                repr(sorted(rows,key=repr)).encode('utf-8')).hexdigest())
        return result


def observe():
    return service.powershell("$c=@(Get-NetTCPConnection -LocalPort 7002,7003 -ErrorAction SilentlyContinue | Select-Object LocalPort,RemotePort,@{Name='State';Expression={$_.State.ToString()}},OwningProcess); $g=@(Get-CimInstance Win32_Process -Filter \"Name='MyHeroes.exe' OR Name='MyHeroes.exe.bin'\" | Select-Object ProcessId,ExecutablePath); @{connections=$c;clients=$g} | ConvertTo-Json -Depth 5 -Compress")


def main():
    runtime=ROOT/'artifacts/runtime'
    config_path=runtime/'myhero_restart_commands.json'
    config_data=json.loads(config_path.read_text(encoding='utf-8-sig'))
    assert '--experimental-gameplay' not in config_data['gateway_args'],'already deployed; do not restart again'
    config=service.load_config(ROOT,config_path)
    before=observe()
    assert not before['clients'],'game client is still running'
    assert all(c['State'] in ('Listen','TimeWait') for c in before['connections']),'active connection'
    owners=service.listeners()
    gateway_pids={owners.get(p) for p in (7002,7003)}
    assert len(gateway_pids)==1 and None not in gateway_pids,'gateway listeners disagree'
    old_pid=next(iter(gateway_pids))
    info=service.process_commands({old_pid})[old_pid]
    assert service.same_command(info,config['python'],config['gateway']),'live gateway does not match saved arguments'
    # Check the HTTP owner before stopping anything; ensure() will preserve it.
    http_spec=config['services'][1]
    http_pid=owners[http_spec['ports'][0]]
    assert service.same_command(service.process_commands({http_pid})[http_pid],config['python'],config['http'])
    checkpoint=Path((ROOT/'artifacts/reports/myhero_current_connect_checkpoint.txt').read_text(encoding='utf-8').strip())
    assert checkpoint.is_relative_to(ROOT/'artifacts/checkpoints')
    for name in ('myhero_restart_commands.json','myhero_gateway_state.json','myhero_oneclick.status.json'):
        src=runtime/name
        if src.exists():shutil.copy2(src,checkpoint/('pre_restart_'+name))
    with closing(sqlite3.connect(config['account'].as_uri()+'?mode=ro',uri=True)) as db, closing(sqlite3.connect(checkpoint/'pre_restart_accounts.sqlite3')) as backup:
        db.backup(backup)
    before_rows=rows_summary(config['account'])
    assert before_rows==rows_summary(checkpoint/'pre_restart_accounts.sqlite3')
    # Last connection/process check immediately before the authorized reload.
    final=observe()
    assert not final['clients'] and all(c['State'] in ('Listen','TimeWait') for c in final['connections'])
    assert service.same_command(service.process_commands({old_pid}).get(old_pid),config['python'],config['gateway'])
    assert all(service.listeners().get(p)==old_pid for p in (7002,7003))
    updated=dict(config_data,gateway_args=[*config_data['gateway_args'],'--experimental-gameplay'])
    service.write_json(config_path,updated)
    service.powershell('Stop-Process -Id '+str(old_pid)+' -ErrorAction Stop')
    service.ensure(ROOT,config_path,runtime)
    after_owners=service.listeners()
    new_pid=after_owners[7002]
    assert new_pid==after_owners[7003] and new_pid!=old_pid
    assert after_owners[http_spec['ports'][0]]==http_pid,'HTTP service unexpectedly changed'
    assert service.same_command(service.process_commands({new_pid})[new_pid],config['python'],updated['gateway_args'])
    after_rows=rows_summary(config['account'])
    assert after_rows==before_rows,'database content changed during reload'
    state_path=runtime/'myhero_gateway_state.json'
    state=json.loads(state_path.read_text(encoding='utf-8'))
    state.update(experimental_gameplay=True,construction_enabled=True,construction_native_verified=False,
        construction_policy=dict(wood_per_upgrade=1,ore_per_upgrade=1,worker_hits=3,positions='existing_world_layout'),
        prepare_config_enabled=True,settlement_enabled=True,settlement_reward_grants_enabled=False,
        gameplay_checkpoint=str(checkpoint),skill_level_rows=112,
        current_review_priority='Integrated construction/room settings/timed settlement; await original-client acceptance; mineral visuals deferred.')
    service.write_json(state_path,state)
    report=dict(deployed=True,old_pid=old_pid,pid=new_pid,http_pid_preserved=http_pid,
        before_observation=before,final_observation=final,tables_before=before_rows,tables_after=after_rows,
        production_db_sha256=hashlib.sha256(config['account'].read_bytes()).hexdigest(),
        checkpoint=str(checkpoint),gateway_args=updated['gateway_args'],
        native_acceptance='pending',regression_tests=103,regression_log='artifacts/reports/myhero_gameplay_regression_20261201.log')
    service.write_json(ROOT/'artifacts/reports/myhero_gameplay_deployment_20261201.json',report)
    print(json.dumps(dict(deployed=True,pid=new_pid,http_pid_preserved=http_pid,tables_unchanged=True)))


if __name__=='__main__':main()
