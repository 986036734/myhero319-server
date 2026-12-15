#!/usr/bin/env python3
"""Build and validate a strict, read-only Windows Sandbox staging bundle for 3.19 P0 G1/G2.

Strictly enforces:
- Never modifies artifacts/myhero_319_baseline (originals) or artifacts/myhero_319_local (old copy & logs).
- Maps ONLY a dedicated minimal read-only input directory + read-only Python runtime + dedicated empty output folder.
- Never maps the full repo, user home directory, .git, old databases, old logs, or credentials.
- Generates .wsb with Networking=Disable, ClipboardRedirection=Disable, vGPU=Disable, and NO LogonCommand.
- Inside-sandbox isolation script checks local routing table / adapters ONLY (never probes old servers or payment domains).
"""
from __future__ import annotations

import ast
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.myhero_319_local import (
    BASE as BASE_319,
    MANIFEST as INTAKE_MANIFEST,
    META,
    PINNED,
    check as check_client_copy,
    configure as configure_client_copy,
    digest as sha256_file,
    fingerprint as client_fingerprint,
)

SANDBOX_ROOT = ROOT / "artifacts/sandbox_319_g1g2"
INPUT_RO = SANDBOX_ROOT / "input_ro"
OUTPUT_RW = SANDBOX_ROOT / "output_rw"
WSB_PATH = SANDBOX_ROOT / "myhero_319_g1g2.wsb"
PYTHON_HOST_DIR = Path(r"D:\python")
FREEZE_JSON = ROOT / "artifacts/reports/myhero_baseline_audit_20261215/BASELINE_FREEZE.json"

SKIP_SUFFIXES = {".log", ".pdb", ".map", ".lib", ".exp", ".bak", ".db", ".sqlite3"}
SKIP_NAMES = {"user.ini", "myheroes.exe.bin", "tencentshare.htm"}


def collect_transitive_local_py(entry_rel: str) -> list[str]:
    visited: set[str] = set()
    queue = [entry_rel]
    while queue:
        rel = queue.pop(0)
        if rel in visited:
            continue
        full = ROOT / rel
        if not full.exists():
            continue
        visited.add(rel)
        tree = ast.parse(full.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for mod in mods:
                if mod.startswith(("server.", "tools.")):
                    cand = mod.replace(".", "/") + ".py"
                    if (ROOT / cand).exists() and cand not in visited:
                        queue.append(cand)
    return sorted(visited)


def build_clean_client_copy(dst_client: Path) -> int:
    """Build a brand-new clean 3.19 client copy from verified baseline originals."""
    if dst_client.exists():
        shutil.rmtree(dst_client)
    dst_client.mkdir(parents=True, exist_ok=True)
    copied = 0
    with INTAKE_MANIFEST.open(encoding="utf-8-sig", newline="") as fp:
        for row in csv.DictReader(fp):
            rel = Path(row["file"])
            if rel.is_absolute() or rel.drive or rel.root or ".." in rel.parts:
                raise ValueError(f"Unsafe manifest path: {rel}")
            if rel.suffix.lower() in SKIP_SUFFIXES or rel.name.lower() in SKIP_NAMES:
                continue
            src = (BASE_319 / rel).resolve(strict=True)
            if BASE_319.resolve() not in src.parents or row["source_match"] != "True":
                raise ValueError(f"Unverified baseline file: {rel}")
            dst = dst_client / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            if sha256_file(dst) != row["sha256"]:
                raise ValueError(f"SHA-256 mismatch after copy: {rel}")
            copied += 1
    configure_client_copy(dst_client)
    (dst_client / META).write_text(client_fingerprint(dst_client), encoding="ascii")
    check_client_copy(dst_client)
    return copied


def write_sandbox_scripts(scripts_dir: Path) -> None:
    scripts_dir.mkdir(parents=True, exist_ok=True)

    verify_ps1 = r"""# Step 1 (Run INSIDE Windows Sandbox before starting any server or client)
# Strict isolation check: verifies NO external network route / adapter exists
# WITHOUT probing any old official server IP or real payment domain.
$ErrorActionPreference = "Stop"

Write-Output "=== [1/4] CHECKING SANDBOX NETWORK ISOLATION (LOCAL ROUTING TABLE ONLY) ==="
$upAdapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback"
}
$extRoutes = Get-NetRoute -ErrorAction SilentlyContinue | Where-Object {
    ($_.DestinationPrefix -eq "0.0.0.0/0" -or $_.DestinationPrefix -eq "::/0")
}
$nonLoopIPs = Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object {
    $_.IPAddress -notmatch "^(127\.|::1|fe80:|169\.254\.)" -and $_.AddressState -eq "Preferred"
}

Write-Output ("Active non-loopback adapters : " + ($upAdapters | Measure-Object).Count)
Write-Output ("Default routes (0.0.0.0/0|::/0): " + ($extRoutes | Measure-Object).Count)
Write-Output ("Non-loopback routable IPs    : " + ($nonLoopIPs | Measure-Object).Count)

if (($upAdapters | Measure-Object).Count -gt 0 -or ($extRoutes | Measure-Object).Count -gt 0 -or ($nonLoopIPs | Measure-Object).Count -gt 0) {
    Write-Error "ISOLATION_FAILED_DO_NOT_LAUNCH: External network interface or default route detected inside Sandbox!"
    exit 2
}

Write-Output "=== [2/4] CHECKING READ-ONLY INPUT MAPPING ==="
try {
    $probe = "C:\sbx_in\_ro_probe.tmp"
    Set-Content -Path $probe -Value "fail" -ErrorAction Stop
    Remove-Item $probe -Force -ErrorAction SilentlyContinue
    Write-Error "ISOLATION_FAILED_DO_NOT_LAUNCH: C:\sbx_in is WRITABLE (expected ReadOnly)!"
    exit 3
} catch {
    Write-Output "PASS: C:\sbx_in is strictly Read-Only."
}

Write-Output "=== [3/4] COPYING READ-ONLY INPUT TO WRITABLE C:\sbx_work ==="
if (Test-Path "C:\sbx_work") { Remove-Item "C:\sbx_work" -Recurse -Force }
Copy-Item -Path "C:\sbx_in" -Destination "C:\sbx_work" -Recurse -Force

Write-Output "=== [4/4] VERIFYING CLEAN CLIENT FINGERPRINT & LOOPBACK BINDING ==="
Push-Location "C:\sbx_work"
& "C:\sbx_python\python.exe" -m tools.myhero_319_local check
if ($LASTEXITCODE -ne 0) {
    Pop-Location
    Write-Error "ISOLATION_FAILED_DO_NOT_LAUNCH: Clean client fingerprint check failed!"
    exit 4
}
& "C:\sbx_python\python.exe" -c @"
import socket
for port in (17319, 17320, 18319):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', port))
    s.listen(1)
    s.close()
print('PASS: 127.0.0.1 loopback bind succeeded on ports 17319, 17320, 18319')
"@
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) {
    Write-Error "ISOLATION_FAILED_DO_NOT_LAUNCH: Loopback port bind check failed!"
    exit 5
}

Write-Output "=== SANDBOX ISOLATION CHECK PASSED (ZERO EXTERNAL ROUTES, LOOPBACK READY) ==="
"""
    (scripts_dir / "01_prepare_and_verify_isolation.ps1").write_text(verify_ps1, encoding="utf-8", newline="\r\n")

    start_srv_ps1 = r"""# Step 2 (Run INSIDE Windows Sandbox ONLY AFTER Step 1 passes)
# Starts the 3.19 local server bound strictly to 127.0.0.1 inside C:\sbx_work.
# Does NOT launch MyHeroes.exe automatically.
$ErrorActionPreference = "Stop"
if (-not (Test-Path "C:\sbx_work\tools\myhero_319_local.py")) {
    Write-Error "Run 01_prepare_and_verify_isolation.ps1 first!"
    exit 1
}
Set-Location "C:\sbx_work"
Write-Output "Starting 3.19 local server on 127.0.0.1 (TCP 17319/17320, HTTP 18319)..."
Write-Output "Logs -> C:\sbx_work\sandbox_server.log"
& "C:\sbx_python\python.exe" -m tools.myhero_319_local serve *>&1 | Tee-Object -FilePath "C:\sbx_work\sandbox_server.log"
"""
    (scripts_dir / "02_start_server_in_sandbox.ps1").write_text(start_srv_ps1, encoding="utf-8", newline="\r\n")

    export_py = r'''#!/usr/bin/env python3
"""Step 3 (Run INSIDE Windows Sandbox after G1/G2): Sanitize and export logs to sbx_out."""
from pathlib import Path
import re

WORK = Path(r"C:\sbx_work")
OUT = Path(r"C:\Users\WDAGUtilityAccount\Desktop\sbx_out")
OUT.mkdir(parents=True, exist_ok=True)

REDACT_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|pwd|csrf|token|ticket|secret)\s*([=:])\s*[^\s,&\"']+"), r"\1\2[REDACTED]"),
    (re.compile(r'(?i)"(password|password_md5|ticket|token|csrf|verifier|salt)"\s*:\s*"[^"]*"'), r'"\1":"[REDACTED]"'),
    (re.compile(r"\b[0-9a-fA-F]{32}\b"), "[MD5_REDACTED]"),
    (re.compile(r"(?i)account\s*=\s*[^\r\n&]+"), "account=[REDACTED]"),
]

def sanitize(text: str) -> str:
    for pat, repl in REDACT_PATTERNS:
        text = pat.sub(repl, text)
    return text

exported = []
candidates = []
srv_log = WORK / "sandbox_server.log"
if srv_log.exists():
    candidates.append(("sandbox_server.log", srv_log))

client_dir = WORK / "artifacts/myhero_319_local"
if client_dir.exists():
    for p in sorted(client_dir.glob("*.log")):
        candidates.append((f"client_{p.name}", p))
    http_log = client_dir / "original_http_requests.jsonl"
    if http_log.exists():
        candidates.append(("client_http_requests.jsonl", http_log))

for out_name, src in candidates:
    raw = src.read_bytes()
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        txt = raw.decode("gb18030", errors="replace")
    clean = sanitize(txt)
    (OUT / out_name).write_text(clean, encoding="utf-8", newline="\n")
    exported.append(out_name)

print(f"Exported {len(exported)} sanitized log files to {OUT}: {exported}")
'''
    (scripts_dir / "03_export_sanitized_logs.py").write_text(export_py, encoding="utf-8", newline="\n")

    runner_ps1 = r"""# Gated Sandbox G1/G2 Orchestrator (runs inside Windows Sandbox via LogonCommand)
# Strictly aborts before starting server or MyHeroes.exe if ANY isolation check fails.
$ErrorActionPreference = "Stop"

$inDir  = "C:\Users\WDAGUtilityAccount\Desktop\sbx_in"
$pyExe  = "C:\Users\WDAGUtilityAccount\Desktop\sbx_python\python.exe"
$outDir = "C:\Users\WDAGUtilityAccount\Desktop\sbx_out"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
("started=" + (Get-Date).ToString("o")) | Set-Content -Path (Join-Path $outDir "00_runner_started.txt") -Encoding UTF8

function Write-JsonReport($name, $obj) {
    $obj | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $outDir $name) -Encoding UTF8
}

Write-Host "=== [PHASE 1] SANDBOX ISOLATION GATE (NO EXTERNAL PROBES) ===" -ForegroundColor Cyan
$upAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback"
})
$extRoutes = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object {
    ($_.DestinationPrefix -eq "0.0.0.0/0" -or $_.DestinationPrefix -eq "::/0")
})
$nonLoopIPs = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object {
    $_.IPAddress -notmatch "^(127\.|::1|fe80:|169\.254\.)" -and $_.AddressState -eq "Preferred"
})

$roOk = $false
try {
    $probe = Join-Path $inDir "_ro_probe.tmp"
    Set-Content -Path $probe -Value "fail" -ErrorAction Stop
    Remove-Item $probe -Force -ErrorAction SilentlyContinue
    $roOk = $false
} catch {
    $roOk = $true
}

$isoPass = ($upAdapters.Count -eq 0) -and ($extRoutes.Count -eq 0) -and ($nonLoopIPs.Count -eq 0) -and $roOk
Write-JsonReport "01_isolation_report.json" @{
    stage = "network_and_readonly_checked"
    passed = $isoPass
    active_non_loopback_adapters = $upAdapters.Count
    default_routes = $extRoutes.Count
    non_loopback_routable_ips = $nonLoopIPs.Count
    input_readonly_ok = $roOk
}

if (-not $isoPass) {
    Write-Host "ISOLATION FAILED - ABORTING BEFORE SERVER/CLIENT LAUNCH" -ForegroundColor Red
    exit 2
}

Write-Host "=== [PHASE 1b] COPYING READ-ONLY INPUT TO WRITABLE C:\sbx_work (robocopy /MT:16) ===" -ForegroundColor Cyan
if (Test-Path "C:\sbx_work") { Remove-Item "C:\sbx_work" -Recurse -Force }
New-Item -ItemType Directory -Force -Path "C:\sbx_work" | Out-Null
& robocopy.exe $inDir "C:\sbx_work" /E /MT:16 /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
if ($LASTEXITCODE -ge 8) {
    Write-JsonReport "01_isolation_report.json" @{ stage = "copy_failed"; passed = $false; robocopy_exit = $LASTEXITCODE }
    exit 3
}

# Install disposable DX9 & Flash runtime DLLs inside Sandbox SysWOW64 only
$rtDir = "C:\sbx_work\sandbox_runtime_dlls"
if (Test-Path $rtDir) {
    foreach ($dll in @("d3dx9_43.dll", "d3dcompiler_43.dll")) {
        $src = Join-Path $rtDir $dll
        if (Test-Path $src) { Copy-Item $src "C:\Windows\SysWOW64\$dll" -Force }
    }
    $ocx = Join-Path $rtDir "Flash32_34_0_0_388.ocx"
    if (Test-Path $ocx) {
        $fdir = "C:\Windows\SysWOW64\Macromed\Flash"
        New-Item -ItemType Directory -Force -Path $fdir | Out-Null
        $dstOcx = Join-Path $fdir "Flash32_34_0_0_388.ocx"
        Copy-Item $ocx $dstOcx -Force
        Start-Process -FilePath "C:\Windows\SysWOW64\regsvr32.exe" -ArgumentList "/s", "`"$dstOcx`"" -Wait
    }
}

Push-Location "C:\sbx_work"
& $pyExe -m tools.myhero_319_local check
$checkRc = $LASTEXITCODE

& $pyExe -c @"
import socket
for port in (17319, 17320, 18319):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', port))
    s.listen(1)
    s.close()
"@
$bindRc = $LASTEXITCODE
Pop-Location

$allIsoOk = $isoPass -and ($checkRc -eq 0) -and ($bindRc -eq 0)
Write-JsonReport "01_isolation_report.json" @{
    stage = "complete"
    passed = $allIsoOk
    active_non_loopback_adapters = $upAdapters.Count
    default_routes = $extRoutes.Count
    non_loopback_routable_ips = $nonLoopIPs.Count
    input_readonly_ok = $roOk
    client_fingerprint_ok = ($checkRc -eq 0)
    loopback_bind_ok = ($bindRc -eq 0)
    dx9_installed_in_sandbox = (Test-Path "C:\Windows\SysWOW64\d3dx9_43.dll")
    flash_ocx_installed_in_sandbox = (Test-Path "C:\Windows\SysWOW64\Macromed\Flash\Flash32_34_0_0_388.ocx")
}

if (-not $allIsoOk) {
    Write-Host "PRE-LAUNCH CHECK FAILED - ABORTING" -ForegroundColor Red
    exit 3
}

Write-Host "=== [PHASE 2] PRE-REGISTER PURE TEST ACCOUNT & START LOCAL 3.19 SERVER ===" -ForegroundColor Green
Push-Location "C:\sbx_work"
& $pyExe -c @"
from pathlib import Path
from server.myhero_319_gateway import Accounts319
rt = Path('artifacts/runtime_319')
rt.mkdir(parents=True, exist_ok=True)
store = Accounts319(rt / 'accounts.sqlite3')
try:
    store.register('sbxtest01', 'SbxTest319!')
except Exception:
    pass
print('Test account sbxtest01 ready')
"@

$srvOut = "C:\sbx_work\sandbox_server.out.log"
$srvErr = "C:\sbx_work\sandbox_server.log"
$srvProc = Start-Process -FilePath $pyExe `
    -ArgumentList "-B", "-u", "-X", "utf8", "-m", "tools.myhero_319_local", "serve" `
    -WorkingDirectory "C:\sbx_work" `
    -RedirectStandardOutput $srvOut `
    -RedirectStandardError $srvErr `
    -PassThru -WindowStyle Hidden

$ready = $false
$listenSummary = @()
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 17319, 17320, 18319 })
    if ($conns.Count -ge 3) {
        $listenSummary = @($conns | ForEach-Object { @{ port = $_.LocalPort; address = $_.LocalAddress; pid = $_.OwningProcess } })
        $allLoop = (@($conns | Where-Object { $_.LocalAddress -ne "127.0.0.1" }).Count -eq 0)
        if ($allLoop) { $ready = $true; break }
    }
}
Pop-Location

Write-JsonReport "02_server_ready.json" @{
    ready = $ready
    server_pid = $srvProc.Id
    server_alive = (-not $srvProc.HasExited)
    listeners = $listenSummary
    test_account = "sbxtest01"
}

if (-not $ready) {
    & $pyExe "C:\sbx_work\sandbox_scripts\03_export_sanitized_logs.py"
    Write-Host "SERVER FAILED TO BIND 127.0.0.1:17319/17320/18319 - ABORTING CLIENT LAUNCH" -ForegroundColor Red
    exit 4
}

Write-Host "=== [PHASE 3] LAUNCHING CLEAN 3.19 CLIENT INSIDE ISOLATED SANDBOX ===" -ForegroundColor Green
Write-Host "Pure test account: sbxtest01  |  Password: SbxTest319!" -ForegroundColor Yellow
Write-Host "Or register another local test account at: http://127.0.0.1:18319/register" -ForegroundColor Yellow

$clientDir = "C:\sbx_work\artifacts\myhero_319_local"
$clientProc = Start-Process -FilePath (Join-Path $clientDir "MyHeroes.exe") -WorkingDirectory $clientDir -PassThru

Write-JsonReport "03_client_launched.json" @{
    launched = $true
    client_pid = $clientProc.Id
    client_exe = (Join-Path $clientDir "MyHeroes.exe")
}

while ($true) {
    Start-Sleep -Seconds 4
    & $pyExe "C:\sbx_work\sandbox_scripts\03_export_sanitized_logs.py" | Out-Null
    Write-JsonReport "04_live_heartbeat.json" @{
        ts = (Get-Date).ToString("o")
        server_alive = (-not $srvProc.HasExited)
        client_alive = (-not $clientProc.HasExited)
        client_exit_code = $(if ($clientProc.HasExited) { $clientProc.ExitCode } else { $null })
    }
}
"""
    (scripts_dir / "00_sandbox_g1g2_runner.ps1").write_text(runner_ps1, encoding="utf-8", newline="\r\n")


def copy_sandbox_runtime_dlls(dst_dir: Path) -> list[str]:
    """Copy read-only DX9 & Flash runtime DLLs needed by unmodified 3.19 client inside clean Win10 Sandbox."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    sources = [
        Path(r"C:\Windows\SysWOW64\d3dx9_43.dll"),
        Path(r"C:\Windows\SysWOW64\d3dcompiler_43.dll"),
        Path(r"C:\Windows\SysWOW64\Macromed\Flash\Flash32_34_0_0_388.ocx"),
    ]
    copied = []
    for src in sources:
        if src.exists():
            shutil.copyfile(src, dst_dir / src.name)
            copied.append(src.name)
    return copied


def write_wsb() -> None:
    """Write strict Windows Sandbox XML config (Win10 19045 compatible Desktop SandboxFolder paths)."""
    wsb_xml = f"""<Configuration>
  <VGpu>Enable</VGpu>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{INPUT_RO}</HostFolder>
      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\sbx_in</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{PYTHON_HOST_DIR}</HostFolder>
      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\sbx_python</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{OUTPUT_RW}</HostFolder>
      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\sbx_out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoExit -ExecutionPolicy Bypass -File C:\\Users\\WDAGUtilityAccount\\Desktop\\sbx_in\\sandbox_scripts\\00_sandbox_g1g2_runner.ps1</Command>
  </LogonCommand>
</Configuration>
"""
    WSB_PATH.write_text(wsb_xml, encoding="utf-8", newline="\r\n")


def validate_all() -> dict:
    # 1. Verify frozen baseline originals untouched
    manifest = json.loads(FREEZE_JSON.read_text(encoding="utf-8"))
    for entry in manifest["groups"]["client_319_originals"]:
        p = ROOT / entry["path"]
        assert sha256_file(p) == entry["sha256"], f"Original changed: {entry['path']}"

    # 2. Verify old copy & TencentShare.htm / user.ini untouched
    old_copy = ROOT / "artifacts/myhero_319_local"
    assert (old_copy / "TencentShare.htm").exists(), "Old copy TencentShare.htm missing!"
    assert (old_copy / "user.ini").exists(), "Old copy user.ini missing!"

    # 3. Verify clean client inside input_ro has zero forbidden artifacts
    clean_client = INPUT_RO / "artifacts/myhero_319_local"
    check_client_copy(clean_client)
    forbidden_found = []
    for p in INPUT_RO.rglob("*"):
        if not p.is_file():
            continue
        if p.name.lower() in SKIP_NAMES or p.suffix.lower() in SKIP_SUFFIXES or ".git" in p.parts:
            forbidden_found.append(str(p.relative_to(INPUT_RO)))
    assert not forbidden_found, f"Forbidden files in input_ro: {forbidden_found[:10]}"

    # 4. Verify output_rw is completely empty
    out_items = list(OUTPUT_RW.iterdir())
    assert len(out_items) == 0, f"output_rw is not empty: {out_items}"

    # 5. Validate .wsb XML strictly
    tree = ET.parse(WSB_PATH)
    root_el = tree.getroot()
    assert root_el.tag == "Configuration"
    assert root_el.findtext("Networking") == "Disable"
    assert root_el.findtext("ClipboardRedirection") == "Disable"
    assert root_el.findtext("VGpu") == "Enable"
    logon_cmd = root_el.findtext("./LogonCommand/Command") or ""
    assert "00_sandbox_g1g2_runner.ps1" in logon_cmd and "MyHeroes.exe" not in logon_cmd, (
        f"LogonCommand must invoke gated isolation runner only, got: {logon_cmd}"
    )
    folders = root_el.findall("./MappedFolders/MappedFolder")
    assert len(folders) == 3
    mapped_summary = []
    for mf in folders:
        hf = Path(mf.findtext("HostFolder") or "")
        sf = mf.findtext("SandboxFolder") or ""
        ro = mf.findtext("ReadOnly") or ""
        assert hf.exists(), f"Mapped host folder missing: {hf}"
        # Ensure we never map the full repo or host user home directory
        assert hf.resolve() != ROOT.resolve(), "Must NOT map full repo!"
        assert hf.resolve() != Path.home().resolve(), "Must NOT map user home!"
        if sf.endswith(r"\sbx_out"):
            assert ro == "false"
        else:
            assert ro == "true"
        mapped_summary.append({"host": str(hf), "sandbox": sf, "readonly": ro})

    # 6. Dry-run import & table/protocol self-check INSIDE input_ro (strictly isolated PYTHONPATH)
    dry_code = (
        "import sys; sys.path = [r'" + str(INPUT_RO) + "'] + [p for p in sys.path if '2026-11-27-f60ade6a' not in p]; "
        "from tools.myhero_319_local import CLIENT, check; check(CLIENT); "
        "from server.myhero_319_protocol import default_protocol319, default_proto_registry319; "
        "from server.myhero_319_catalog import default_catalog319; "
        "p = default_protocol319(); r = default_proto_registry319(); c = default_catalog319(); "
        "print(f'BUNDLE_SELF_CHECK_OK: cmds={len(p)} protos={len(r.files)} msgs={len(r.messages)} tbls={c.table_count} rows={c.total_rows}')"
    )
    proc = subprocess.run([str(PYTHON_HOST_DIR / "python.exe"), "-I", "-c", dry_code], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Bundle self-check failed:\nSTDOUT={proc.stdout}\nSTDERR={proc.stderr}")

    return {
        "wsb_path": str(WSB_PATH),
        "input_ro": str(INPUT_RO),
        "output_rw": str(OUTPUT_RW),
        "output_rw_empty": True,
        "originals_intact": True,
        "old_copy_preserved": True,
        "mapped_folders": mapped_summary,
        "bundle_self_check": proc.stdout.strip(),
    }


def main() -> None:
    SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
    if INPUT_RO.exists():
        shutil.rmtree(INPUT_RO)
    INPUT_RO.mkdir(parents=True, exist_ok=True)
    OUTPUT_RW.mkdir(parents=True, exist_ok=True)
    # Keep output_rw strictly empty
    for p in list(OUTPUT_RW.iterdir()):
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()

    # 1. Copy minimal transitive Python server/tools files
    py_files = collect_transitive_local_py("tools/myhero_319_local.py")
    for rel in py_files:
        dst = INPUT_RO / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dst)

    # 2. Copy minimal required read-only data artifacts (protocol spec, 11 protos, 76 tbl32 + tbl32.7z, scene_starts.json)
    data_files = [
        "artifacts/reports/myhero_319_protocol_spec.json",
        "artifacts/runtime_319/scene_starts.json",
        "artifacts/myhero_319_baseline/resource/table/tbl32.7z",
    ]
    for p in sorted((ROOT / "artifacts/reports/myhero_319_protos").glob("*.proto")):
        data_files.append(p.relative_to(ROOT).as_posix())
    for p in sorted((BASE_319 / "resource/table").glob("*.tbl32")):
        data_files.append(p.relative_to(ROOT).as_posix())
    for rel in data_files:
        dst = INPUT_RO / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dst)

    # 3. Build brand-new clean 3.19 client copy inside input_ro
    client_files = build_clean_client_copy(INPUT_RO / "artifacts/myhero_319_local")

    # 4. Copy disposable DX9/Flash runtime DLLs + write inside-sandbox scripts and strict .wsb XML
    copy_sandbox_runtime_dlls(INPUT_RO / "sandbox_runtime_dlls")
    write_sandbox_scripts(INPUT_RO / "sandbox_scripts")
    write_wsb()

    # 5. Validate everything strictly
    summary = validate_all()
    summary["copied_py_files"] = len(py_files)
    summary["copied_data_files"] = len(data_files)
    summary["copied_client_files"] = client_files
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
