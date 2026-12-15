"""Mount verified loose skill scripts without changing their bytes or the pack.

Default is read-only. Existing different files, a running target client, an
unmatched resource pair or a candidate mismatch reject the whole operation.
"""
from __future__ import annotations
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc
from tools.stage_myhero_effect_scripts import classify_script


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def client_running(client):
    script=("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        "@(Get-CimInstance Win32_Process -Filter \"Name='MyHeroes.exe' OR Name='MyHeroes.exe.bin'\" "
        "| Select-Object ProcessId,ExecutablePath) | ConvertTo-Json -Compress")
    result=subprocess.run([str(Path(os.environ['WINDIR'])/'System32/WindowsPowerShell/v1.0/powershell.exe'),
        '-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,
        encoding='utf-8',errors='replace',timeout=15,creationflags=subprocess.CREATE_NO_WINDOW,check=True)
    rows=json.loads(result.stdout.lstrip('\ufeff')) if result.stdout.strip() else []
    if isinstance(rows,dict):rows=[rows]
    for row in rows:
        path=row.get('ExecutablePath')
        if path is None or Path(path).resolve().parent==client:
            return True
    return False


def install(client,manifest_path,report_path,apply=False):
    client,manifest_path,report_path=map(lambda p:Path(p).resolve(),(client,manifest_path,report_path))
    if not client.is_relative_to(ROOT/'artifacts'):
        raise ValueError('client must be an isolated client under workspace artifacts')
    if report_path.exists():raise FileExistsError('report already exists')
    manifest=json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    for name,key in [('Resource.data','resource_data_sha256'),('Data.index.txt','data_index_sha256')]:
        if digest((client/name).read_bytes())!=manifest['archive'][key]:
            raise ValueError('resource pair differs from staged manifest: '+name)
    cfg=(client/'resources.cfg').read_text(encoding='gb18030',errors='replace')
    if 'FileSystem=./resource/Effect/skill' not in cfg:
        raise ValueError('skill directory is not mounted by resources.cfg')
    if apply and client_running(client):raise RuntimeError('target client is running; files were not changed')
    items=[]
    archive=PairedArchive(client/'Resource.data',client/'Data.index.txt')
    try:
        records={r.record_id:(r,e) for r,e in zip(archive.records,archive.entries)}
        seen=set()
        for entry in manifest['scripts']:
            rel=Path(entry['output_relpath'])
            if rel.suffix!='.skill' or entry['quarantined']:continue
            src=(manifest_path.parent/rel).resolve()
            if not src.is_relative_to(manifest_path.parent):raise ValueError('candidate path escapes manifest tree')
            if entry['name_basis']!='internal_name_dual_crc':raise ValueError('unverified script name')
            if rel.name in seen:raise ValueError('duplicate destination')
            seen.add(rel.name)
            rec,index=records[entry['record_id']]
            if dual_crc(rel.name)!=(rec.c0_key_hi,rec.c1_key_lo):raise ValueError('filename CRC mismatch')
            raw=src.read_bytes()
            sha=digest(raw)
            if (sha!=entry['source_sha256'] or sha!=entry['out_sha256']
                    or len(raw)!=entry['logical_length'] or archive.read_record(rec,index)!=raw):
                raise ValueError('script bytes differ from current paired archive: '+rel.name)
            grammar=classify_script(raw)
            if grammar['brace_balance']!=0 or not grammar['endswith_close_brace_after_ws']:
                raise ValueError('script needs syntax review: '+rel.name)
            dest=client/'resource/Effect/skill'/rel.name
            exists=dest.exists()
            if exists and (not dest.is_file() or digest(dest.read_bytes())!=sha):
                raise FileExistsError('different existing skill script: '+str(dest))
            items.append(dict(record_id=rec.record_id,source=str(src),destination=str(dest),
                sha256=sha,size=len(raw),already_identical=exists,raw=raw))
    finally:archive.close()
    if len(items)!=188:raise ValueError('expected exactly 188 reviewed skill scripts')
    written=[]
    try:
        if apply:
            for item in items:
                if item['already_identical']:continue
                dest=Path(item['destination']);dest.parent.mkdir(parents=True,exist_ok=True)
                with dest.open('xb') as stream:
                    written.append(dest)
                    stream.write(item['raw'])
            if any(digest(Path(i['destination']).read_bytes())!=i['sha256'] for i in items):
                raise ValueError('installed file verification failed')
        result=dict(schema_version=1,applied=apply,client=str(client),
            at=datetime.now().astimezone().isoformat(),scripts_verified=len(items),
            created=len(written),already_identical=sum(i['already_identical'] for i in items),
            byte_transform='none',archive_modified=False,resources_cfg_modified=False,
            native_registration_verified=False,native_gameplay_verified=False,
            rollback='Remove only destinations marked already_identical=false after checking their recorded hashes.',
            files=[{k:v for k,v in i.items() if k!='raw'} for i in items])
        report_path.parent.mkdir(parents=True,exist_ok=True)
        with report_path.open('x',encoding='utf-8') as stream:json.dump(result,stream,ensure_ascii=True,indent=2)
        return result
    except BaseException:
        for path in written:path.unlink()
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--client-dir',type=Path,default=ROOT/'artifacts/myhero_original_baseline_v3')
    p.add_argument('--manifest',type=Path,default=ROOT/'artifacts/myhero_battle_script_candidates_20261130_v2/manifest.json')
    p.add_argument('--report',type=Path,required=True)
    p.add_argument('--apply',action='store_true')
    a=p.parse_args();result=install(a.client_dir,a.manifest,a.report,a.apply)
    print(json.dumps({k:v for k,v in result.items() if k!='files'}))


if __name__=='__main__':main()
