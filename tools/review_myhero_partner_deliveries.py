"""Re-run submitted static verifiers without overwriting partner reports.

Outputs stay in the explicitly selected review directory. Production hashes
and submitted source hashes are compared before and after the review.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REVIEW = ROOT/'artifacts/reports/myhero_partner_review_20261201_1711'
TOOLS = (
    'audit_myhero_full_client_architecture.py',
    'recover_myhero_build_protocol.py',
    'recover_myhero_settlement_protocol.py',
    'recover_myhero_prepare_room_protocol.py',
    'recover_myhero_profession_skill_catalog.py',
    'recover_myhero_stage4_protocols.py',
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_manifest(manifest):
    changed = [p for p,sha in manifest['files'].items() if digest(ROOT/p) != sha]
    production = [p for p,sha in manifest['production_sha256'].items() if digest(ROOT/p) != sha]
    return dict(submitted_files_changed=changed, production_files_changed=production)


def main():
    manifest = json.loads((REVIEW/'submitted_manifest.json').read_text(encoding='utf-8'))
    initial = verify_manifest(manifest)
    if initial['submitted_files_changed'] or initial['production_files_changed']:
        raise RuntimeError('Baseline changed before replay: '+repr(initial))
    original_write = Path.write_text
    replay_dir = REVIEW/'replayed'
    replay_dir.mkdir(exist_ok=True)

    def report_write(path, text, *args, **kwargs):
        relative = path.resolve().relative_to(ROOT/'artifacts/reports')
        if len(relative.parts) != 1:
            raise RuntimeError('Unexpected verifier write: '+str(path))
        return original_write(replay_dir/path.name, text, *args, **kwargs)

    results = []
    for name in TOOLS:
        output = io.StringIO()
        saved_argv = sys.argv
        code = 0
        try:
            sys.argv = [str(ROOT/'tools'/name)]
            with redirect_stdout(output), redirect_stderr(output), patch.object(Path,'write_text',report_write):
                try:
                    runpy.run_path(sys.argv[0],run_name='__main__')
                except SystemExit as error:
                    code = error.code or 0
        except Exception as error:
            code = 1
            output.write(type(error).__name__+': '+str(error)+'\n')
        finally:
            sys.argv = saved_argv
        (REVIEW/(name+'.log')).write_text(output.getvalue(),encoding='utf-8')
        result = dict(tool=name, exit_code=code, output=output.getvalue())
        results.append(result)
        print(json.dumps(result,ensure_ascii=True),flush=True)

    modules = ['build_codec','settlement_codec','prepare_room_config_codec',
               'profession_skill_codec','room_list_codec','shop_notice_codec','stage4_codecs']
    run = subprocess.run([sys.executable,'-B','-m','unittest',
                          *['tests.test_myhero_'+m for m in modules]],cwd=ROOT,
                         capture_output=True,text=True,encoding='utf-8',errors='replace')
    (REVIEW/'submitted_tests.log').write_text(run.stdout+run.stderr,encoding='utf-8')
    final = verify_manifest(manifest)
    report = dict(verifier_replays=results,test_exit_code=run.returncode,
                  test_output=run.stdout+run.stderr,final_manifest_check=final,
                  limitation='Passing submitted checks is not independent proof of every claimed protocol or runtime feature.')
    (REVIEW/'replay_results.json').write_text(json.dumps(report,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(test_exit_code=run.returncode,test_summary=run.stderr[-600:],**final),ensure_ascii=True))
    return int(any(r['exit_code'] for r in results) or run.returncode != 0
               or bool(final['submitted_files_changed']) or bool(final['production_files_changed']))


if __name__ == '__main__':
    raise SystemExit(main())
