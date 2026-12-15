"""Review new static deliveries in derived directories without touching production."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
REVIEW=ROOT/'artifacts/reports/myhero_static_supplement_review_20261201'


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    REVIEW.mkdir(exist_ok=True)
    submitted=[ROOT/'tools/recover_myhero_remaining_static_gaps.py',ROOT/'tools/extract_myhero_map_foundations.py',
        ROOT/'server/myhero_social_vip_suite_codec.py',ROOT/'server/myhero_proto_codec.py',
        ROOT/'tests/test_myhero_social_vip_suite_codec.py',ROOT/'tests/test_myhero_proto_codec.py',
        *sorted((ROOT/'artifacts/reports/recovered_protos').glob('*.proto'))]
    deployment=json.loads((ROOT/'artifacts/reports/myhero_gameplay_deployment_20261201.json').read_text(encoding='utf-8'))
    production={k:sha(ROOT/k) for k in deployment['integrated_sha256']}
    production['artifacts/runtime/myhero_accounts.sqlite3']=sha(ROOT/'artifacts/runtime/myhero_accounts.sqlite3')
    manifest={str(p.relative_to(ROOT)):sha(p) for p in submitted}
    for p in submitted:
        dest=REVIEW/'submitted'/p.relative_to(ROOT)
        dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
    (REVIEW/'manifest.json').write_text(json.dumps(dict(files=manifest,production=production),indent=2),encoding='utf-8')
    original_write=Path.write_text

    def redirected(p,text,*args,**kwargs):
        rel=p.resolve().relative_to(ROOT/'artifacts/reports')
        target=REVIEW/'replayed'/rel
        target.parent.mkdir(parents=True,exist_ok=True)
        return original_write(target,text,*args,**kwargs)

    tools=[]
    for name in ('recover_myhero_remaining_static_gaps.py','extract_myhero_map_foundations.py'):
        out=io.StringIO();saved=sys.argv
        try:
            sys.argv=[str(ROOT/'tools'/name)]
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(out),patch.object(Path,'write_text',redirected):
                try:runpy.run_path(sys.argv[0],run_name='__main__');code=0
                except SystemExit as e:code=e.code or 0
        finally:sys.argv=saved
        (REVIEW/(name+'.log')).write_text(out.getvalue(),encoding='utf-8')
        tools.append(dict(tool=name,code=code,output=out.getvalue()))
    p=subprocess.run([sys.executable,'-B','-m','unittest','tests.test_myhero_social_vip_suite_codec',
        'tests.test_myhero_proto_codec'],cwd=ROOT,capture_output=True,text=True,encoding='utf-8',errors='replace')
    (REVIEW/'tests.log').write_text(p.stdout+p.stderr,encoding='utf-8')
    result=dict(tools=tools,tests_exit=p.returncode,test_output=p.stdout+p.stderr,
        submitted_changed=[f for f,h in manifest.items() if sha(ROOT/f)!=h],
        production_changed=[f for f,h in production.items() if sha(ROOT/f)!=h])
    (REVIEW/'replay.json').write_text(json.dumps(result,ensure_ascii=True,indent=2),encoding='utf-8')
    print(json.dumps(result,ensure_ascii=True))
    return int(bool(any(t['code'] for t in tools) or p.returncode or result['submitted_changed'] or result['production_changed']))


if __name__=='__main__':raise SystemExit(main())
