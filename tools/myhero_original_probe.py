"""Prepare an unchanged-binary MyHero copy and log its local HTTP requests.

This is a diagnostic update endpoint, not an original update archive. Unknown
files receive 404. An explicit --data-index can publish a locally validated
index/resource pair; this is not a claim of original recovery or playability.
"""
from __future__ import annotations

import argparse
import configparser
import hashlib
import html
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import secrets
import shutil
import struct
import sys
from urllib.parse import parse_qs, urlsplit

WORKSPACE = Path(__file__).resolve().parent.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))
DEFAULT_CLIENT = WORKSPACE / "artifacts" / "myhero_original_baseline_v1"
SERVER_LIST = (
    "[ServerList]\r\ncount=1\r\nname1=MyHero Original Local\r\n"
    "index1=1\r\nip1=127.0.0.1\r\nport1=7003\r\nstate1=1\r\n\r\n"
    "[recommendserver]\r\nname=MyHero Original Local\r\n\r\n"
    "[loginserver]\r\nip=127.0.0.1\r\nport=7002\r\n"
).encode("ascii")


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def strip_launcher_signatures(client: Path) -> dict:
    """Remove EOF Authenticode certificates in a prepared copy, with exact backups."""
    client = client.resolve(strict=True)
    manifest = client / "original_baseline_manifest.json"
    if WORKSPACE / "artifacts" not in client.parents or not manifest.is_file():
        raise ValueError("Signature changes are limited to a prepared test copy")
    results = []
    for name in ("MyHeroes.exe", "MyHeroes.exe.bin"):
        path = client / name
        if not path.is_file():
            continue
        original = path.read_bytes()
        pe = struct.unpack_from("<I", original, 0x3c)[0]
        optional = pe + 24
        if original[:2] != b"MZ" or original[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", original, optional)[0] != 0x10b:
            raise ValueError(f"Expected an x86 PE32 launcher: {name}")
        security = optional + 96 + 4 * 8
        offset, size = struct.unpack_from("<II", original, security)
        if offset == size == 0:
            results.append({"file": name, "status": "already_unsigned"})
            continue
        table = optional + struct.unpack_from("<H", original, pe + 20)[0]
        sections = []
        for index in range(struct.unpack_from("<H", original, pe + 6)[0]):
            header = table + index * 40
            length, start = struct.unpack_from("<II", original, header + 16)
            sections.append((start, length))
        if not offset or not size or offset + size != len(original) or any(start + length > offset for start, length in sections):
            raise ValueError(f"Certificate is not a separate EOF overlay: {name}")
        result = bytearray(original[:offset])
        result[security:security + 8] = b"\0" * 8
        # Zero denotes an unspecified optional checksum for this user-mode EXE.
        result[optional + 64:optional + 68] = b"\0" * 4
        allowed = set(range(security, security + 8)) | set(range(optional + 64, optional + 68))
        if any(a != b and index not in allowed for index, (a, b) in enumerate(zip(original, result))):
            raise ValueError("Unexpected bytes changed outside signature header fields")
        if any(original[start:start + length] != result[start:start + length] for start, length in sections):
            raise ValueError("PE section bytes changed")
        backup = path.with_name(name + ".signed.bak")
        with backup.open("xb") as stream:
            stream.write(original)
        temporary = path.with_name(name + ".unsigned.tmp")
        with temporary.open("xb") as stream:
            stream.write(result)
        os.replace(temporary, path)
        results.append({"file": name, "status": "signature_removed",
                        "backup": str(backup), "certificate_bytes_removed": size,
                        "sha256_before": hashlib.sha256(original).hexdigest(),
                        "sha256_after": digest(path), "all_pe_sections_unchanged": True})
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "files": results}
    inventory = json.loads(manifest.read_text(encoding="utf-8"))
    inventory["signature_removal"] = report
    inventory["component_bytes_modified"] = bool(any(r["status"] == "signature_removed" for r in results)) or inventory.get("component_bytes_modified", False)
    for entry in results:
        inventory["copy_sha256"][entry["file"]] = digest(client / entry["file"])
    manifest.write_text(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (client / "signature_removal_manifest.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def configure_registration(client: Path, port: int) -> None:
    client = client.resolve(strict=True)
    if WORKSPACE / "artifacts" not in client.parents or not (client / "original_baseline_manifest.json").is_file():
        raise ValueError("Only a prepared original baseline copy may be configured")
    path = client / "config.ini"
    text = path.read_bytes().decode("gb18030")
    text, count = re.subn(r"(?m)^(register\s*=\s*)[^\r\n]*",
                         rf"\g<1>http://127.0.0.1:{port}/register", text)
    if count != 1:
        raise ValueError("Expected one registration URL in copied config.ini")
    text = re.sub(r"(?m)^(url\s*=\s*)http://127\.0\.0\.1:\d+/disabled/[^\r\n]*",
                  rf"\g<1>http://127.0.0.1:{port}/news", text)
    path.write_bytes(text.encode("gb18030"))


def prepare(source: Path, target: Path, port: int, launcher_source: Path | None = None) -> dict:
    source = source.resolve(strict=True)
    target = target.resolve()
    if source == target or source in target.parents or target in source.parents:
        raise ValueError("Source and target must be separate directories")
    if WORKSPACE / "artifacts" not in target.parents or target.exists():
        raise ValueError("Target must be a new directory inside workspace/artifacts")
    required = ("MyHeroes.exe", "EngineCore.dll", "Resource.data", "launch.swf")
    for name in required:
        if not (source / name).is_file():
            raise ValueError(f"Missing original client file: {name}")
    originals = {p.relative_to(source).as_posix(): digest(p)
                 for p in source.rglob("*") if p.is_file()}
    replacements = {}
    if launcher_source is not None:
        launcher_source = launcher_source.resolve(strict=True)
        for name in ("MyHeroes.exe", "launch.swf"):
            component = launcher_source / name
            if not component.is_file():
                raise ValueError(f"Missing alternate original launcher component: {component}")
            replacements[name] = {"source": str(component), "sha256": digest(component)}
        # The installed .bin file is the launcher's runtime executable backup.
        if "MyHeroes.exe.bin" in originals:
            replacements["MyHeroes.exe.bin"] = dict(replacements["MyHeroes.exe"])
    # copyfile copies the main data stream, without importing installer ADS.
    shutil.copytree(source, target, copy_function=shutil.copyfile)
    for name, component in replacements.items():
        shutil.copyfile(component["source"], target / name)
    changed = []
    for name in ("core.ini", "config.ini"):
        path = target / name
        before = path.read_bytes()
        text = before.decode("gb18030")
        if name == "core.ini":
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str
            parser.read_string(text)
            parser.set("downloadserver", "url", f"http://127.0.0.1:{port}/cp5/")
            parser.set("dump", "ip", "127.0.0.1")
            with path.open("w", encoding="gb18030", newline="") as stream:
                parser.write(stream)
        else:
            text = re.sub(r"https?://[^\s\r\n]+",
                          f"http://127.0.0.1:{port}/disabled/", text)
            path.write_bytes(text.encode("gb18030"))
        if digest(path) != originals[name]:
            changed.append(name)
    # Public shortcut destinations are configuration too; never run this link.
    shortcut = target / "GameWave.url"
    if shortcut.exists():
        shortcut.write_bytes(b"[InternetShortcut]\r\nURL=http://127.0.0.1/\r\n")
        changed.append("GameWave.url")
    (target / "ServerList.txt").write_bytes(SERVER_LIST)
    # MyHeroes.exe unconditionally extracts its embedded core.ini on startup.
    # It ignores the failed CREATE_ALWAYS when this copy's config is read-only.
    (target / "core.ini").chmod(0o444)
    copies = {name: digest(target / name) for name in originals}
    unexpected = [name for name, value in originals.items()
                  if copies[name] != value and name not in changed and name not in replacements]
    if unexpected:
        raise ValueError(f"Unexpected copy differences: {unexpected}")
    source_unchanged = all(digest(source / name) == value
                           for name, value in originals.items())
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": str(source), "client": str(target),
        "source_unchanged": source_unchanged,
        "changed_configs": changed,
        "original_sha256": originals,
        "copy_sha256": copies,
        "binary_resource_swf_changes": list(replacements),
        "original_launcher_component_sources": replacements,
        "component_bytes_modified": False,
        "update_endpoint": f"http://127.0.0.1:{port}/cp5/",
        "server_list": "synthetic local endpoint configuration",
        "data_index_present": (target / "Data.index.txt").exists(),
        "core_ini_read_only": True,
        "playable_claim": False,
    }
    (target / "original_baseline_manifest.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    configure_registration(target, port)
    # Keep the prepared copy's inventory consistent with its final configuration.
    report["copy_sha256"]["config.ini"] = digest(target / "config.ini")
    (target / "original_baseline_manifest.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    strip_launcher_signatures(target)
    return json.loads((target / "original_baseline_manifest.json").read_text(encoding="utf-8"))


def registration_document(csrf: str, message: str = "", account: str = "") -> bytes:
    return ("""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>疯狂勇士 · 本地账号注册</title><style>
body{margin:0;background:#17120f;color:#f5eadb;font:16px/1.6 system-ui,sans-serif}
main{max-width:430px;margin:7vh auto;padding:30px;background:#2b211b;border:1px solid #705132;border-radius:12px}
h1{font-size:25px;margin:0 0 5px;color:#ffd68b}p{color:#d5c4b0}label{display:block;margin:18px 0 4px}
input{box-sizing:border-box;width:100%;padding:11px;border:1px solid #96714e;border-radius:5px;font:inherit}
button{margin-top:24px;padding:11px;width:100%;border:0;border-radius:5px;background:#f3bb5a;color:#2b1c0b;font:600 17px system-ui;cursor:pointer}
.message{padding:10px;background:#3f3528;border-left:3px solid #ffd68b}small{color:#b6a18d}a{color:#ffd68b}
</style><main><h1>疯狂勇士 · 本地账号</h1><p>注册后，返回游戏登录窗口输入账号和密码。</p>"""
        + (f'<p class="message" role="status">{html.escape(message)}</p>' if message else "")
        + f"""<form method="post" action="/register">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<label for="account">账号</label><input id="account" name="account" value="{html.escape(account, quote=True)}" minlength="3" maxlength="15" pattern="[A-Za-z0-9_]{{3,15}}" autocomplete="username" required>
<small>3–15 位英文字母、数字或下划线，不区分大小写。</small>
<label for="password">密码</label><input id="password" name="password" type="password" minlength="6" maxlength="32" autocomplete="new-password" required>
<small>6–32 位英文字母、数字或英文符号，不含空格。</small>
<label for="confirm">确认密码</label><input id="confirm" name="confirm" type="password" minlength="6" maxlength="32" autocomplete="new-password" required>
<button type="submit">注册账号</button></form></main></html>""").encode("utf-8")


def make_http_server(client: Path, port: int, account_store=None, *,
                     data_index: Path | None = None) -> ThreadingHTTPServer:
    client = client.resolve(strict=True)
    update_assets = None
    if data_index is not None:
        from tools.myhero_update_assets import load_update_assets
        update_assets = load_update_assets(client, data_index)
    log_path = client / "original_http_requests.jsonl"
    csrf = secrets.token_urlsafe(24)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.respond()

        def do_HEAD(self):
            self.respond()

        def send_body(self, status, body, content_type="text/html; charset=utf-8", location=None):
            # Never log POST bodies, passwords, or registration form tokens.
            event = {"time": datetime.now(timezone.utc).isoformat(),
                     "method": self.command, "path": urlsplit(self.path).path,
                     "status": status, "bytes": len(body),
                     "user_agent": self.headers.get("User-Agent")}
            with log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(event, ensure_ascii=False) + "\n")
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            if location:
                self.send_header("Location", location)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_POST(self):
            from server.myhero_accounts import AccountExistsError
            req_path = urlsplit(self.path).path
            if req_path == "/upload.php":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                if length < 0 or length > 4 * 1024 * 1024:
                    self.send_body(413, b"Payload too large", "text/plain; charset=utf-8")
                    return
                self.connection.settimeout(5)
                try:
                    payload = self.rfile.read(length) if length > 0 else b""
                except TimeoutError:
                    self.send_body(408, b"Upload timeout", "text/plain; charset=utf-8")
                    return
                dump_dir = client.parent / "logs" / "crash_uploads"
                dump_dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
                (dump_dir / f"crash_{stamp}.bin").write_bytes(payload)
                self.send_body(200, b"OK\n", "text/plain; charset=utf-8")
                return
            if req_path != "/register" or account_store is None:
                self.send_body(404, b"Not found")
                return
            allowed = {f"http://127.0.0.1:{self.server.server_port}",
                       f"http://localhost:{self.server.server_port}"}
            origin = self.headers.get("Origin")
            if (origin is not None and origin not in allowed) or self.headers.get("Host") not in {u[7:] for u in allowed}:
                self.send_body(403, b"Invalid origin")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if not 0 < length <= 4096 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                self.send_body(400, b"Invalid form")
                return
            self.connection.settimeout(5)
            try:
                form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True, max_num_fields=8)
                if any(len(form.get(key, [])) != 1 for key in ("csrf", "account", "password", "confirm")):
                    raise ValueError("Invalid fields")
                token = form["csrf"][0]
                if not token.isascii() or not secrets.compare_digest(token, csrf):
                    self.send_body(403, b"Invalid form token")
                    return
                account, password = form["account"][0], form["password"][0]
                if password != form["confirm"][0]:
                    self.send_body(400, registration_document(csrf, "两次输入的密码不一致。", account))
                    return
                account_store.register(account, password)
            except AccountExistsError:
                self.send_body(409, registration_document(csrf, "该账号已注册，请直接登录或换一个账号。"))
            except (ValueError, UnicodeError, TimeoutError):
                self.send_body(400, registration_document(csrf, "账号或密码格式不符合要求，请按页面提示填写。"))
            else:
                self.send_body(303, b"", location="/register?created=1")

        def respond(self):
            path = urlsplit(self.path).path
            # No fall-through filesystem serving and no upstream proxy.
            if path in ("/cp5/ServerList.txt", "/ServerList.txt"):
                status, body = 200, (update_assets["server_list"] if update_assets else
                                     (client / "ServerList.txt").read_bytes())
            elif path == "/cp5/Data.index.txt" and update_assets is not None:
                status, body = 200, update_assets["index"]
            elif path == "/register" and account_store is not None:
                status = 200
                message = ("注册成功！请返回原客户端，输入刚注册的账号和密码登录。"
                           if parse_qs(urlsplit(self.path).query).get("created") == ["1"] else "")
                body = registration_document(csrf, message)
            elif path in ("/news", "/disabled/") and account_store is not None:
                status = 200
                body = '<!doctype html><meta charset="utf-8"><title>疯狂勇士本地测试服</title><p>本地账号注册已开放。</p><a href="/register" target="_blank">注册账号</a><p>注册后返回游戏窗口登录。</p>'.encode("utf-8")
            elif path.startswith("/disabled/"):
                status, body = 200, b"<!doctype html><title>Local diagnostic</title>"
            else:
                status, body = 404, b"Original file not recovered.\n"
            self.send_body(status, body, "application/octet-stream" if
                           path in ("/cp5/ServerList.txt", "/ServerList.txt", "/cp5/Data.index.txt") else "text/html; charset=utf-8")

        def log_message(self, format, *args):
            # The JSONL event above deliberately excludes query strings and bodies.
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(client: Path, port: int, account_db: Path | None = None, *,
          data_index: Path | None = None) -> None:
    from server.myhero_accounts import AccountStore
    account_store = AccountStore(account_db) if account_db else None
    with make_http_server(client, port, account_store, data_index=data_index) as server:
        print(json.dumps({"listening": f"127.0.0.1:{port}",
                          "client": str(client)}), flush=True)
        server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "configure", "strip-signatures", "serve"))
    parser.add_argument("--source", type=Path, default=Path("D:/MyHeroes"))
    parser.add_argument("--launcher-source", type=Path, default=None,
                        help="another supplied original launcher directory; copies exe/SWF without binary patches")
    parser.add_argument("--client-dir", type=Path, default=DEFAULT_CLIENT)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--account-db", type=Path, default=None)
    parser.add_argument("--data-index", type=Path, default=None,
                        help="explicit candidate index; validates all records against the client resource before serving")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be in 1024..65535")
    if args.action == "prepare":
        result = prepare(args.source, args.client_dir, args.port, args.launcher_source)
        print(json.dumps({key: value for key, value in result.items()
                          if not key.endswith("sha256")}, indent=2, ensure_ascii=False))
    elif args.action == "configure":
        configure_registration(args.client_dir, args.port)
        print("Configured copied client registration URL")
    elif args.action == "strip-signatures":
        print(json.dumps(strip_launcher_signatures(args.client_dir), indent=2, ensure_ascii=False))
    else:
        serve(args.client_dir, args.port, args.account_db, data_index=args.data_index)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
