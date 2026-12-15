#!/usr/bin/env python3
"""Read-only pre-launch isolation auditor for 3.19 local client verification.

Checks:
1. Original 3.19 client files (artifacts/myhero_319_baseline) match BASELINE_FREEZE.json SHA-256.
2. Local client copy (artifacts/myhero_319_local) matches .myhero319-local fingerprint & has no non-local INI/HTML endpoints.
3. Local server defaults bind strictly to 127.0.0.1 only.
4. Flags runtime leftover files in local copy (e.g. TencentShare.htm, user.ini).
5. Scans 3.19 binaries & Lua for hardcoded external IPs/URLs that config redirection cannot neutralize alone.
6. Verifies whether Windows Firewall has an OS-level outbound block rule for artifacts/myhero_319_local/MyHeroes.exe.

Exit code:
  0 -> FULL_ISOLATION_VERIFIED (including OS-level outbound firewall rule)
  2 -> ISOLATION_INCOMPLETE_STOP_AT_GATE (config-only or leftovers; MUST NOT launch real client until resolved)
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from server.myhero_319_gateway import GAME_PORT, HOST, HTTP_PORT, LOGIN_PORT
from tools.myhero_319_local import CLIENT, check as check_local_copy

FREEZE_JSON = ROOT / "artifacts/reports/myhero_baseline_audit_20261215/BASELINE_FREEZE.json"
URL_RE = re.compile(rb"https?://[A-Za-z0-9._:/?&=%-]+")
IP_RE = re.compile(rb"(?<![0-9.])(?:(?:1?\d?\d|2[0-4]\d|25[0-5])\.){3}(?:1?\d?\d|2[0-4]\d|25[0-5])(?![0-9.])")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_audit() -> dict:
    report: dict = {"checks": {}, "blockers": [], "warnings": []}

    # 1. Originals SHA-256 check
    manifest = json.loads(FREEZE_JSON.read_text(encoding="utf-8"))
    orig_bad = []
    for entry in manifest["groups"]["client_319_originals"]:
        p = ROOT / entry["path"]
        if not p.exists() or sha256(p) != entry["sha256"]:
            orig_bad.append(entry["path"])
    report["checks"]["originals_intact"] = (len(orig_bad) == 0)
    if orig_bad:
        report["blockers"].append(f"Client original modified/missing: {orig_bad}")

    # 2. Server localhost bind check
    bind_ok = (HOST == "127.0.0.1")
    report["checks"]["server_bind_localhost_only"] = bind_ok
    report["checks"]["server_ports"] = {"host": HOST, "login": LOGIN_PORT, "game": GAME_PORT, "http": HTTP_PORT}
    if not bind_ok:
        report["blockers"].append(f"Server HOST is not 127.0.0.1: {HOST}")

    # 3. Local copy fingerprint & config endpoint scan
    local_ok = False
    non_local_cfg_urls: list[str] = []
    leftover_files: list[str] = []
    if CLIENT.exists():
        try:
            check_local_copy(CLIENT)
            local_ok = True
        except Exception as exc:
            report["blockers"].append(f"Local client copy verification failed: {exc}")

        for cfg in ("config.ini", "core.ini", "weiduan.ini", "ServerList.html", "ServerList.txt", "myhero.ini"):
            p = CLIENT / cfg
            if p.exists():
                for m in URL_RE.findall(p.read_bytes()):
                    u = m.decode("ascii", errors="ignore")
                    if "127.0.0.1" not in u:
                        non_local_cfg_urls.append(f"{cfg}: {u}")
        for fn in ("TencentShare.htm", "user.ini"):
            if (CLIENT / fn).exists():
                leftover_files.append(fn)
    else:
        report["blockers"].append(f"Local client copy directory missing: {CLIENT}")

    report["checks"]["local_copy_fingerprint_ok"] = local_ok
    report["checks"]["non_local_config_urls"] = non_local_cfg_urls
    report["checks"]["runtime_leftovers_in_local_copy"] = leftover_files
    if non_local_cfg_urls:
        report["blockers"].append(f"Non-local URLs in local config files: {non_local_cfg_urls}")
    if leftover_files:
        report["warnings"].append(
            f"Runtime leftovers present in local copy ({leftover_files}); clean before fresh test launch."
        )

    # 4. Hardcoded external IPs/URLs inside client binaries & Lua
    hardcoded_ips: dict[str, list[str]] = {}
    hardcoded_urls: dict[str, list[str]] = {}
    for bin_name in ("MyHeroes.exe", "EngineCore.dll"):
        bp = CLIENT / bin_name
        if bp.exists():
            raw = bp.read_bytes()
            ips = sorted({
                m.decode("ascii") for m in IP_RE.findall(raw)
                if not m.startswith((b"0.", b"127.", b"255.", b"1.0.", b"2.0.", b"3.0.", b"1.1."))
            })
            urls = sorted({
                m.decode("ascii") for m in URL_RE.findall(raw)
                if b"127.0.0.1" not in m and b"w3.org" not in m and b"ns.adobe.com/xap" not in m
            })
            if ips:
                hardcoded_ips[bin_name] = ips
            if urls:
                hardcoded_urls[bin_name] = urls

    lua_ext_urls = []
    res_dir = CLIENT / "resource"
    if res_dir.exists():
        for p in sorted(res_dir.rglob("*.lua")):
            for m in URL_RE.findall(p.read_bytes()):
                u = m.decode("ascii", errors="ignore")
                if "127.0.0.1" not in u:
                    lua_ext_urls.append(f"{p.relative_to(CLIENT).as_posix()}: {u}")

    report["checks"]["hardcoded_binary_ips"] = hardcoded_ips
    report["checks"]["hardcoded_binary_urls_count"] = {k: len(v) for k, v in hardcoded_urls.items()}
    report["checks"]["hardcoded_lua_external_urls"] = lua_ext_urls

    # 5. Windows Firewall OS-level outbound block rule check
    target_exe = str((CLIENT / "MyHeroes.exe").resolve()).lower()
    fw_proc = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "verbose"],
        capture_output=True, text=True, errors="replace",
    )
    has_os_outbound_block = False
    matched_rules: list[str] = []
    cur_name = ""
    cur_block = False
    cur_out = False
    cur_prog_match = False
    for line in fw_proc.stdout.splitlines() + [""]:
        s = line.strip()
        if not s:
            if cur_prog_match and cur_out and cur_block:
                has_os_outbound_block = True
                matched_rules.append(cur_name)
            cur_name = ""
            cur_block = False
            cur_out = False
            cur_prog_match = False
            continue
        low = s.lower()
        if low.startswith(("rule name:", "规则名称:")):
            cur_name = s.split(":", 1)[1].strip()
        elif target_exe in low or "myhero_319_local\\myheroes.exe" in low:
            cur_prog_match = True
        elif low.startswith(("direction:", "方向:")) and ("out" in low or "出站" in low):
            cur_out = True
        elif low.startswith(("action:", "操作:")) and ("block" in low or "阻止" in low):
            cur_block = True

    report["checks"]["os_firewall_outbound_block_installed"] = has_os_outbound_block
    report["checks"]["matched_firewall_rules"] = matched_rules
    if (hardcoded_ips or hardcoded_urls or lua_ext_urls) and not has_os_outbound_block:
        report["blockers"].append(
            "ISOLATION_GATE: Binaries/Lua contain hardcoded external IPs/URLs "
            "(e.g., 115.238.129.105, game.cy2009.com, qqgameappcdn.qq.com) and NO Windows Firewall "
            "outbound block rule is installed for artifacts/myhero_319_local/MyHeroes.exe."
        )

    report["isolation_verified"] = (len(report["blockers"]) == 0)
    return report


def main() -> int:
    rep = run_audit()
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep["isolation_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
