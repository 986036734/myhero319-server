"""Build, PE-architecture, ABI, dry-run, and loopback-gateway tests for launcher_host.

NEVER executes MyHeroes.exe or loads EngineCore.dll.
NEVER connects outside 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import struct
import subprocess
import threading
import unittest
from pathlib import Path

from server.myhero_gateway import (
    GatewayConfig,
    MyHeroGateway,
    ServerEntry,
)

WORKSPACE = Path(__file__).resolve().parent.parent
LAUNCHER_HOST_DIR = WORKSPACE / "launcher_host"
BUILD_SCRIPT = LAUNCHER_HOST_DIR / "build.ps1"
RUN_SCRIPT = LAUNCHER_HOST_DIR / "run.ps1"
EXE_PATH = LAUNCHER_HOST_DIR / "bin" / "x86" / "MyHeroLauncherHost.exe"
LOCAL_CLIENT_DIR = WORKSPACE / "artifacts" / "myhero_local_client"
EXTRACTED_CLIENT_DIR = WORKSPACE / "artifacts" / "myhero_client_extracted" / "app"
OFFICIAL_SINA_CLIENT_DIR = WORKSPACE / "artifacts" / "myhero_official_sina_extracted" / "app"
INSTALLED_CLIENT_DIR = Path(r"D:\MyHeroes")
START_LOCAL_SCRIPT = WORKSPACE / "tools" / "start_myhero_local.ps1"


def inspect_pe_and_clr_header(path: Path) -> dict[str, int]:
    """Read PE COFF/Optional header and CLR CorFlags without loading the binary."""
    data = path.read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_offset : pe_offset + 4] == b"PE\x00\x00"
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    opt_offset = pe_offset + 24
    opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
    subsystem = struct.unpack_from("<H", data, opt_offset + 68)[0]

    # PE32 DataDirectory[14] = COM/CLR Runtime Header Descriptor (offset 96 + 14*8 = 208)
    clr_rva, clr_size = struct.unpack_from("<II", data, opt_offset + 96 + 14 * 8)

    cor_flags = 0
    if clr_rva != 0 and clr_size >= 0x48:
        sec_offset = opt_offset + opt_size
        clr_file_offset = None
        for i in range(num_sections):
            sh = sec_offset + i * 40
            vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, sh + 8)
            if va <= clr_rva < va + max(vsz, rsz):
                clr_file_offset = rptr + (clr_rva - va)
                break
        assert clr_file_offset is not None, "CLR directory RVA not inside any section"
        # IMAGE_COR20_HEADER.Flags is at offset +0x10
        cor_flags = struct.unpack_from("<I", data, clr_file_offset + 0x10)[0]

    return {
        "machine": machine,
        "opt_magic": opt_magic,
        "subsystem": subsystem,
        "clr_rva": clr_rva,
        "clr_size": clr_size,
        "cor_flags": cor_flags,
    }


class LauncherHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(BUILD_SCRIPT),
            ],
            cwd=str(WORKSPACE),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"build.ps1 failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        if not EXE_PATH.is_file():
            raise AssertionError(f"Expected built executable at {EXE_PATH}")

    def test_compiled_binary_is_strictly_x86_clr_32bit_required(self) -> None:
        info = inspect_pe_and_clr_header(EXE_PATH)
        self.assertEqual(info["machine"], 0x014C, "PE Machine must be IMAGE_FILE_MACHINE_I386 (x86)")
        self.assertEqual(info["opt_magic"], 0x010B, "OptionalHeader Magic must be PE32")
        self.assertEqual(info["subsystem"], 2, "Subsystem must be WINDOWS_GUI (WinForms)")
        self.assertNotEqual(info["clr_rva"], 0, "Binary must have a CLR header")
        # COMIMAGE_FLAGS_32BITREQUIRED = 0x0002
        self.assertNotEqual(
            info["cor_flags"] & 0x0002,
            0,
            f"CLR CorFlags must have 32BITREQUIRED set, got 0x{info['cor_flags']:08x}",
        )

    def test_dry_run_abi_thunks_message_flow_and_gc_pinning(self) -> None:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(RUN_SCRIPT),
                "-DryRun",
                "-Account",
                "hero01",
                "-Password",
                "secret123",
                "-ServerIndex",
                "1",
            ],
            cwd=str(WORKSPACE),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Dry-run failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

        report = json.loads(proc.stdout.strip())
        self.assertTrue(report["ok"])
        self.assertEqual(report["mode"], "dry-run")
        self.assertFalse(report["engine_pe_loaded"], "Dry-run must NEVER load EngineCore.dll")
        self.assertTrue(report["is_x86"])
        self.assertEqual(report["pointer_size"], 4)
        self.assertTrue(report["abi_layout_verified"])
        self.assertGreaterEqual(report["abi_check_count"], 30)
        self.assertEqual(report["thiscall_strategy"], "controlled_x86_wx_machine_code_thunks")
        self.assertIsInstance(report["dotnet_thiscall_delegate_supported"], bool)
        self.assertTrue(len(report["dotnet_thiscall_probe"]) > 0)
        self.assertTrue(report["thiscall_vtable_verified"])
        self.assertTrue(report["message_flow_verified"])
        self.assertTrue(report["wm_init_received"])
        self.assertTrue(report["wm_login_received"])
        self.assertGreaterEqual(report["frame_pump_calls"], 1)
        self.assertGreaterEqual(report["forwarded_message_calls"], 1)
        self.assertTrue(report["host_callbacks_verified"])
        self.assertEqual(report["pinned_delegate_count"], 9)
        self.assertEqual(report["download_config"], "[DOWNLOADFROM]")

        expected_md5 = hashlib.md5(b"secret123").hexdigest()
        self.assertEqual(report["observed_account"], "hero01")
        self.assertEqual(report["observed_md5_hex"], expected_md5)
        self.assertEqual(report["observed_server_ip"], "127.0.0.1")
        self.assertEqual(report["observed_port"], 7003)
        self.assertEqual(report["observed_server_index"], 1)

    def test_dry_run_live_loopback_tcp_handshake_with_myhero_gateway(self) -> None:
        ready = threading.Event()
        stop_event = threading.Event()
        bound_port_holder: list[int] = []
        gateway_holder: list[MyHeroGateway] = []

        def run_gateway_thread() -> None:
            async def _serve() -> None:
                logger = logging.getLogger("test_launcher_host_gateway")
                logger.setLevel(logging.CRITICAL)
                cfg = GatewayConfig(
                    login_host="127.0.0.1",
                    login_port=0,
                    game_port=None,
                    strict_magic=True,
                    strict_login_length=True,
                    push_server_state_on_login=True,
                    servers=(
                        ServerEntry(index=1, name="MyHero Local", ip="127.0.0.1", port=7003, state=0),
                    ),
                )
                gw = MyHeroGateway(cfg, logger=logger)
                await gw.start()
                bound_port_holder.append(gw.bound_login_port)
                gateway_holder.append(gw)
                ready.set()
                try:
                    while not stop_event.is_set():
                        await asyncio.sleep(0.05)
                finally:
                    await gw.stop()

            asyncio.run(_serve())

        t = threading.Thread(target=run_gateway_thread, daemon=True)
        t.start()
        self.assertTrue(ready.wait(timeout=5.0), "Local gateway failed to bind on 127.0.0.1")
        try:
            login_port = bound_port_holder[0]
            proc = subprocess.run(
                [
                    str(EXE_PATH),
                    "--dry-run",
                    "--client-dir",
                    str(LOCAL_CLIENT_DIR),
                    "--account",
                    "lanhero",
                    "--password",
                    "pw2013",
                    "--server-index",
                    "1",
                    "--test-login-tcp",
                    "--login-host",
                    "127.0.0.1",
                    "--login-port",
                    str(login_port),
                ],
                cwd=str(WORKSPACE),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Dry-run TCP test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            report = json.loads(proc.stdout.strip())
            self.assertTrue(report["ok"])
            self.assertFalse(report["engine_pe_loaded"])
            self.assertTrue(report["tcp_handshake_ran"])
            self.assertTrue(report["tcp_handshake_ok"])
            self.assertEqual(report["tcp_login_status"], 0)
            self.assertEqual(report["tcp_select_status"], 0)
            self.assertEqual(report["tcp_server_states_count"], 1)

            session = gateway_holder[0].last_login_session
            self.assertIsNotNone(session)
            assert session is not None
            self.assertEqual(session.account, "lanhero")
            self.assertEqual(session.password_md5, hashlib.md5(b"pw2013").hexdigest())
            self.assertIsNotNone(session.selected_server)
            assert session.selected_server is not None
            self.assertEqual(session.selected_server.index, 1)
        finally:
            stop_event.set()
            t.join(timeout=5.0)

    def test_security_rejects_external_host_extracted_dir_and_long_account(self) -> None:
        # 1. External IP must be rejected.
        proc_ext = subprocess.run(
            [str(EXE_PATH), "--dry-run", "--test-reject-host", "8.8.8.8"],
            cwd=str(WORKSPACE),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertNotEqual(proc_ext.returncode, 0)
        self.assertIn("blocked by local-only policy", (proc_ext.stdout or "") + (proc_ext.stderr or ""))

        # 2. Original extracted and installed directories must be rejected.
        for forbidden_dir in (EXTRACTED_CLIENT_DIR, OFFICIAL_SINA_CLIENT_DIR, INSTALLED_CLIENT_DIR):
            with self.subTest(forbidden_dir=str(forbidden_dir)):
                proc_orig = subprocess.run(
                    [str(EXE_PATH), "--dry-run", "--client-dir", str(forbidden_dir)],
                    cwd=str(WORKSPACE),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                self.assertNotEqual(proc_orig.returncode, 0)
                self.assertIn(
                    "Refusing to load original/installed/extracted client directory",
                    (proc_orig.stdout or "") + (proc_orig.stderr or ""),
                )

        # 3. Account > 15 bytes must be rejected to protect MSVC inline SSO std::string.
        proc_acct = subprocess.run(
            [
                str(EXE_PATH),
                "--dry-run",
                "--client-dir",
                str(LOCAL_CLIENT_DIR),
                "--account",
                "account_exceeds_15_bytes",
            ],
            cwd=str(WORKSPACE),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertNotEqual(proc_acct.returncode, 0)
        self.assertIn("inline SSO limit", (proc_acct.stdout or "") + (proc_acct.stderr or ""))

    def test_no_autostart_mechanisms_in_launcher_host_sources(self) -> None:
        forbidden_tokens = [
            "CurrentVersion\\Run",
            "schtasks",
            "Register-ScheduledTask",
            "New-Service",
            "CreateService",
        ]
        for path in LAUNCHER_HOST_DIR.rglob("*"):
            if path.is_file() and path.suffix.lower() in {".cs", ".ps1"}:
                content = path.read_text(encoding="utf-8")
                for token in forbidden_tokens:
                    self.assertNotIn(
                        token.lower(),
                        content.lower(),
                        f"Forbidden auto-start token {token!r} found in {path}",
                    )

    def test_start_script_accepts_only_an_explicit_isolated_client(self) -> None:
        content = START_LOCAL_SCRIPT.read_text(encoding="utf-8")
        self.assertIn('[string]$ClientDir = ""', content)
        self.assertIn('$clientDir -ieq "D:\\MyHeroes"', content)
        self.assertIn("myhero_official_sina_extracted", content)
        self.assertIn('Join-Path $clientDir "ServerList.txt"', content)


if __name__ == "__main__":
    unittest.main()
