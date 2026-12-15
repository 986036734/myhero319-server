"""Start or reuse only the verified local 3.19 acceptance environment."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from tools.myhero_319_local import CLIENT, RUNTIME, LOGIN_PORT, GAME_PORT, HTTP_PORT, check


def inspect_service():
    # Only inspect processes listening on the three local ports, never unrelated command lines.
    query = r"""
    $ErrorActionPreference='Stop'
    $ports=Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 17319,17320,18319
    $result=foreach($entry in $ports) {
        $proc=Get-CimInstance Win32_Process -Filter ('ProcessId='+$entry.OwningProcess)
        [pscustomobject]@{port=$entry.LocalPort;address=$entry.LocalAddress;owner=$entry.OwningProcess;
            exe=$proc.ExecutablePath;correct=($proc.CommandLine -match ' -m tools\.myhero_319_local acceptance\s*$')}
    }
    [pscustomobject]@{ports=@($result);opened=[bool](Get-Process -Name MyHeroes -ErrorAction SilentlyContinue |
        Where-Object Path -eq $env:MYHERO319_EXE)} | ConvertTo-Json -Compress
    """
    output = subprocess.check_output(
        ['powershell.exe','-NoProfile','-NonInteractive','-Command',query],
        env=dict(os.environ, MYHERO319_EXE=str(CLIENT/'MyHeroes.exe')),
        creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(output)


def ensure_service():
    check(CLIENT)
    status = inspect_service()
    worker = None
    if not status['ports']:
        RUNTIME.mkdir(exist_ok=True)
        prefix = RUNTIME / datetime.now().strftime('local319_%Y%m%d_%H%M%S_%f')
        err = prefix.with_suffix('.err.log')
        with prefix.with_suffix('.out.log').open('xb') as stdout, err.open('xb') as stderr:
            worker = subprocess.Popen(
                [sys.executable,'-B','-u','-X','utf8','-m','tools.myhero_319_local','acceptance'],
                cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, creationflags=subprocess.CREATE_NO_WINDOW)
        limit = time.monotonic()+25
        while time.monotonic() < limit:
            if worker.poll() is not None:
                raise RuntimeError(f'3.19 server failed. See {err}')
            time.sleep(0.4)
            status = inspect_service()
            if len(status['ports']) >= 3:
                break
    ports = status['ports']
    owners = {p['owner'] for p in ports}
    if (len(ports)!=3 or {p['port'] for p in ports}!={LOGIN_PORT,GAME_PORT,HTTP_PORT}
            or len(owners)!=1 or (worker and worker.pid not in owners)
            or any(p['address']!='127.0.0.1' or not p['correct'] or not p['exe']
                   or Path(p['exe'])!=Path(sys.executable) for p in ports)):
        raise RuntimeError('Local 3.19 listeners missing or occupied by another process.')
    print('3.19 ready. Existing accounts: http://127.0.0.1:18319/enable319')
    return status['opened']


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-ServiceOnly', '--service-only', action='store_true')
    args = parser.parse_args()
    opened = ensure_service()
    if not args.service_only and not opened:
        subprocess.Popen([str(CLIENT/'MyHeroes.exe')], cwd=CLIENT, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
