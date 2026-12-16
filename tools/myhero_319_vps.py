#!/usr/bin/env python3
"""VPS/Linux entrypoint for the 3.19 MyHero server (Python 3.10+ compatible).

Runs Gateway319 (TCP Login + Game) and a lightweight HTTP ServerList + /register service.
"""
from __future__ import annotations

import argparse
import asyncio
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import secrets
import signal
import sys
import threading
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_319_gateway import (
    GAME_PORT,
    HTTP_PORT,
    LOGIN_PORT,
    ZONE_ID,
    ZONE_NAME,
    Gateway319,
)
from server.myhero_accounts import AccountExistsError
from server.myhero_319_web_editor import (
    EDITOR_HTML,
    SESSION_COOKIE_NAME,
    WebMapEditorService319,
)


def build_server_list_bytes(public_host: str, login_port: int, game_port: int) -> bytes:
    text = (
        "[Version]\r\n"
        "crc=A0490FE5\r\n"
        "size=112010001\r\n\r\n"
        "[Starter]\r\n"
        "crc=DE1D01D3\r\n"
        "size=32\r\n"
        "version=1,0,0,79\r\n\r\n"
        "[GamePlugin]\r\n"
        "crc=DF4CC1D4\r\n"
        "size=1396389\r\n"
        "mainversion=65\r\n"
        "subversion=0\r\n\r\n"
        "[SystemFile]\r\n"
        "crc=FA87454E\r\n"
        "size=2014255\r\n\r\n"
        "[ServerList]\r\n"
        "count=1\r\n"
        f"name1={ZONE_NAME}\r\n"
        f"index1={ZONE_ID}\r\n"
        "state1=2\r\n"
        f"ip1={public_host}\r\n"
        f"port1={game_port}\r\n\r\n"
        "[recommendserver]\r\n"
        f"name={ZONE_NAME}\r\n\r\n"
        "[loginserver]\r\n"
        f"ip={public_host}\r\n"
        f"port={login_port}\r\n"
    )
    return text.encode("gb18030")


def _register_html(csrf: str, message: str = "", account: str = "") -> bytes:
    msg_html = f'<p class="msg">{html.escape(message)}</p>' if message else ""
    body = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>疯狂勇士 3.19 测试服 · 账号注册</title>
<style>
body{{margin:0;background:#17120f;color:#f5eadb;font:16px/1.6 system-ui,sans-serif}}
main{{max-width:430px;margin:7vh auto;padding:28px;background:#2b211b;border:1px solid #705132;border-radius:12px}}
h1{{font-size:24px;margin:0 0 8px;color:#ffd68b}}label{{display:block;margin:14px 0 4px}}
input{{box-sizing:border-box;width:100%;padding:10px;border:1px solid #96714e;border-radius:5px;font:inherit}}
button{{margin-top:20px;padding:11px;width:100%;border:0;border-radius:5px;background:#f3bb5a;color:#2b1c0b;font:600 16px system-ui;cursor:pointer}}
.msg{{padding:10px;background:#3f3528;border-left:3px solid #ffd68b}}small{{color:#b6a18d}}
</style><main><h1>疯狂勇士 3.19 测试服</h1>
<p>仅用于联机测试，请勿使用真实常用密码。</p>{msg_html}
<form method="post" action="/register">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<label>账号</label><input name="account" value="{html.escape(account, quote=True)}" minlength="3" maxlength="15" pattern="[A-Za-z0-9_]{{3,15}}" required>
<small>3-15 位字母、数字或下划线</small>
<label>密码</label><input name="password" type="password" minlength="6" maxlength="32" required>
<small>6-32 位英文/数字/符号，不含空格</small>
<label>确认密码</label><input name="confirm" type="password" minlength="6" maxlength="32" required>
<button type="submit">注册测试账号</button></form>
<p style="margin-top:16px;text-align:center"><a href="/editor" style="color:#ffd68b">已有账号？进入多人可视化地图共建编辑器 →</a></p></main></html>"""
    return body.encode("utf-8")


def make_vps_http(bind_host: str, http_port: int, public_host: str,
                  login_port: int, game_port: int, account_store,
                  web_editor: WebMapEditorService319 | None = None) -> ThreadingHTTPServer:
    listing = build_server_list_bytes(public_host, login_port, game_port)
    csrf = secrets.token_urlsafe(24)
    allowed_hosts = {
        f"{public_host}:{http_port}",
        f"127.0.0.1:{http_port}",
        f"localhost:{http_port}",
    }
    allowed_origins = {None, *(f"http://{h}" for h in allowed_hosts)}
    editor_html_bytes = EDITOR_HTML.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def _send(
            self,
            status: int,
            body: bytes,
            ctype: str = "text/html; charset=utf-8",
            location: str | None = None,
            extra_headers: list[tuple[str, str]] | None = None,
        ):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if location:
                self.send_header("Location", location)
            for hk, hv in (extra_headers or ()):
                self.send_header(hk, hv)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, status: int, data: dict, extra_headers: list[tuple[str, str]] | None = None):
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send(status, raw, "application/json; charset=utf-8", extra_headers=extra_headers)

        def _read_json_body(self, max_bytes: int = 65536) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if not (0 < length <= max_bytes) or self.headers.get_content_type() != "application/json":
                return None
            self.connection.settimeout(5)
            try:
                raw = self.rfile.read(length)
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else None
            except (UnicodeError, json.JSONDecodeError, TimeoutError):
                return None

        def _valid_host(self) -> bool:
            host = self.headers.get("Host")
            if host in allowed_hosts:
                return True
            bound_port = self.server.server_address[1]
            dyn_hosts = {f"{public_host}:{bound_port}", f"127.0.0.1:{bound_port}", f"localhost:{bound_port}"}
            return host in dyn_hosts

        def _valid_origin(self) -> bool:
            if not self._valid_host():
                return False
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            if origin in allowed_origins:
                return True
            bound_port = self.server.server_address[1]
            dyn_hosts = {f"{public_host}:{bound_port}", f"127.0.0.1:{bound_port}", f"localhost:{bound_port}"}
            dyn_origins = {f"http://{h}" for h in dyn_hosts} | {f"https://{h}" for h in dyn_hosts}
            return origin in dyn_origins

        def _cookie_flags(self) -> str:
            proto = str(self.headers.get("X-Forwarded-Proto", "")).strip().lower()
            sec = "; Secure" if proto == "https" else ""
            return f"HttpOnly; SameSite=Lax; Path=/{sec}"

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            low = path.lower()
            if low in ("/cp5/serverlist.html", "/serverlist.html", "/cp5/serverlist.txt", "/serverlist.txt"):
                return self._send(200, listing, "application/octet-stream")
            if low in ("/register", "/"):
                msg = "注册成功！请返回 3.19 客户端输入刚注册的账号和密码登录。" if parse_qs(parsed.query).get("created") == ["1"] else ""
                return self._send(200, _register_html(csrf, msg))
            if low in ("/editor", "/editor/"):
                if web_editor is None:
                    return self._send(404, b"Editor disabled\n", "text/plain; charset=utf-8")
                return self._send(200, editor_html_bytes, "text/html; charset=utf-8")
            if low.startswith("/api/editor/"):
                if not self._valid_host():
                    return self._send_json(403, {"error": "Invalid host"})
                if web_editor is None:
                    return self._send_json(404, {"error": "Editor disabled"})
                sess = web_editor.get_session(self.headers.get("Cookie"))
                if sess is None:
                    return self._send_json(401, {"error": "请先登录"})
                if low == "/api/editor/me":
                    return self._send_json(200, {
                        "account": sess["account"],
                        "csrf": sess["csrf"],
                        "can_publish": sess["can_publish"],
                        "my_room": web_editor.my_room(sess["account"]),
                    })
                if low == "/api/editor/maps":
                    return self._send_json(200, {"maps": web_editor.list_maps()})
                if low == "/api/editor/state":
                    qs = parse_qs(parsed.query)
                    raw_mid = (qs.get("map_id") or [""])[0]
                    if not raw_mid.isdigit():
                        return self._send_json(400, {"error": "缺少有效 map_id"})
                    st_code, payload = web_editor.get_map_state(sess, int(raw_mid))
                    return self._send_json(st_code, payload)
                if low == "/api/editor/minimap":
                    qs = parse_qs(parsed.query)
                    raw_mid = (qs.get("map_id") or [""])[0]
                    if not raw_mid.isdigit():
                        return self._send(400, b"bad map_id\n", "text/plain; charset=utf-8")
                    raw_img, ctype = web_editor.get_minimap_image(int(raw_mid))
                    if raw_img is None:
                        return self._send(404, b"no minimap\n", "text/plain; charset=utf-8")
                    return self._send(200, raw_img, ctype, extra_headers=[("Cache-Control", "private, max-age=3600")])
                return self._send_json(404, {"error": "Not found"})
            if low in ("/news", "/disabled/"):
                body = (
                    '<!doctype html><meta charset="utf-8"><title>疯狂勇士 3.19 测试服</title>'
                    '<p>疯狂勇士 3.19 联机测试服运行中。</p>'
                    '<p><a href="/register" target="_blank">注册测试账号</a> | '
                    '<a href="/editor" target="_blank">多人可视化地图共建编辑器</a></p>'
                ).encode("utf-8")
                return self._send(200, body)
            if low.startswith("/disabled/"):
                return self._send(200, b"<!doctype html><title>Disabled</title>")
            if low == "/health":
                return self._send(200, b"ok\n", "text/plain; charset=utf-8")
            return self._send(404, b"Not found\n", "text/plain; charset=utf-8")

        def do_POST(self):
            low = urlsplit(self.path).path.lower()
            if not self._valid_origin():
                return self._send(403, b"Invalid origin\n", "text/plain; charset=utf-8")

            if low.startswith("/api/editor/"):
                if web_editor is None:
                    return self._send_json(404, {"error": "Editor disabled"})
                if low == "/api/editor/login":
                    body = self._read_json_body(4096)
                    if body is None:
                        return self._send_json(400, {"error": "无效的 JSON 登录请求"})
                    st_code, data, sid = web_editor.login(
                        self.address_string(),
                        body.get("account"),
                        body.get("password"),
                    )
                    extra = [(
                        "Set-Cookie",
                        f"{SESSION_COOKIE_NAME}={sid}; {self._cookie_flags()}; Max-Age=86400",
                    )] if sid else None
                    return self._send_json(st_code, data, extra_headers=extra)
                sess = web_editor.get_session(self.headers.get("Cookie"))
                if sess is None:
                    return self._send_json(401, {"error": "未登录或登录已过期"})
                if not web_editor.verify_csrf(sess, self.headers.get("X-Editor-CSRF")):
                    return self._send_json(403, {"error": "CSRF 校验失败"})
                if low == "/api/editor/logout":
                    web_editor.logout(sess["sid"])
                    return self._send_json(200, {"ok": True}, extra_headers=[
                        ("Set-Cookie", f"{SESSION_COOKIE_NAME}=; {self._cookie_flags()}; Max-Age=0")
                    ])
                body = self._read_json_body(65536)
                if body is None:
                    return self._send_json(400, {"error": "请求体必须为合法 JSON"})
                if low == "/api/editor/op":
                    st_code, data = web_editor.apply_op(sess, body)
                    return self._send_json(st_code, data)
                if low == "/api/editor/sync_room":
                    st_code, data = web_editor.sync_to_room(sess, body)
                    return self._send_json(st_code, data)
                if low == "/api/editor/publish":
                    st_code, data = web_editor.publish(sess, body)
                    return self._send_json(st_code, data)
                return self._send_json(404, {"error": "Not found"})

            if low != "/register":
                return self._send(404, b"Not found\n", "text/plain; charset=utf-8")
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    raise ValueError("bad form")
                self.connection.settimeout(5)
                form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True, max_num_fields=8)
                if any(len(form.get(k, [])) != 1 for k in ("csrf", "account", "password", "confirm")):
                    raise ValueError("missing fields")
                if not secrets.compare_digest(form["csrf"][0], csrf):
                    return self._send(403, b"Invalid form token\n", "text/plain; charset=utf-8")
                acc, pwd, cfm = form["account"][0], form["password"][0], form["confirm"][0]
                if pwd != cfm:
                    return self._send(400, _register_html(csrf, "两次输入的密码不一致。", acc))
                account_store.register(acc, pwd)
            except AccountExistsError:
                return self._send(409, _register_html(csrf, "该账号已注册，请直接登录或换一个账号。"))
            except (ValueError, UnicodeError, TimeoutError):
                return self._send(400, _register_html(csrf, "账号或密码格式不符合要求。"))
            return self._send(303, b"", location="/register?created=1")

        def log_message(self, fmt, *args):
            logging.getLogger("myhero_vps_http").info("%s %s", self.address_string(), fmt % args)

    return ThreadingHTTPServer((bind_host, http_port), Handler)


def resolve_publish_admins(
    requested: list[str] | None,
    seeded_accounts: set[str],
    registered_accounts: set[str],
) -> set[str]:
    """Resolve verified public-map publish admins for VPS startup.

    - Never retains hardcoded defaults when `--publish-admin` is omitted or overridden.
    - Explicitly excludes all seeded/shared test accounts (e.g. `p1testa`/`p1testb`/`p1testc`).
    - Requires each publish admin account to already exist in the SQLite `accounts` table
      before granting public publish rights (prevents unauthenticated pre-registration hijacking).
    """
    if not requested:
        return set()
    seeded_cf = {a.casefold() for a in seeded_accounts if a}
    reg_cf = {a.casefold() for a in registered_accounts if a}
    verified: set[str] = set()
    for acct in requested:
        cf = str(acct or "").strip().casefold()
        if not cf:
            continue
        if cf in seeded_cf:
            logging.warning("Refusing public publish right for shared/seeded test account: %s", acct)
            continue
        if cf not in reg_cf:
            logging.warning("Refusing public publish right for unregistered account (must register first): %s", acct)
            continue
        verified.add(cf)
    return verified


async def run_server(args) -> None:
    db_path = Path(args.db)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    gateway = Gateway319(
        db_path,
        login_port=args.login_port,
        game_port=args.game_port,
        acceptance=args.acceptance,
        bind_host=args.bind,
        public_host=args.public_host,
        initial_level=args.initial_level,
        initial_unbind=args.initial_diamonds,
        quiet_movement_logs=not args.verbose_movement_logs,
        push_p2_on_login=True,
        invite_only=args.invite_only,
    )
    seeded_accts: set[str] = set()
    for spec in args.seed_account:
        if ":" not in spec:
            continue
        acc, pwd = spec.split(":", 1)
        seeded_accts.add(acc)
        try:
            gateway.account_store.register(acc, pwd)
            logging.info("Seeded test account: %s", acc)
        except AccountExistsError:
            gateway.account_store.enable_native(acc, pwd)
            logging.info("Verified existing test account: %s", acc)

    # Authorize registered accounts for in-room `/ed` editing & personal drafts.
    # Public map publish (`/ed 发布`) requires explicit --publish-admin, excludes seeded/shared accounts,
    # and requires pre-existing registered identity in SQLite (defaults to disabled if none verified).
    gateway.rooms319.map_editor.allow_all_registered = True
    gateway.rooms319.map_editor.default_auto_save = False
    reg_accts: list[str] = []
    try:
        import sqlite3
        with sqlite3.connect(db_path) as _db:
            reg_accts = [r[0] for r in _db.execute("SELECT account FROM accounts").fetchall()]
        gateway.rooms319.map_editor.authorize_accounts(reg_accts)
    except Exception as exc:
        logging.warning("Could not enumerate registered accounts for map editor: %s", exc)
    gateway.rooms319.map_editor.publish_admins = resolve_publish_admins(
        args.publish_admin, seeded_accts, set(reg_accts)
    )
    gateway.rooms319.map_editor.allow_all_publish = bool(args.allow_all_publish)
    logging.info(
        "Map editor ready | draft_accounts=%d default_auto_save=False allow_all_publish=%s verified_publish_admins=%s",
        len(reg_accts), gateway.rooms319.map_editor.allow_all_publish, sorted(gateway.rooms319.map_editor.publish_admins),
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    web_editor = WebMapEditorService319(
        account_store=gateway.account_store,
        rooms319=gateway.rooms319,
    )
    httpd = make_vps_http(
        args.bind, args.http_port, args.public_host,
        args.login_port, args.game_port, gateway.account_store,
        web_editor=web_editor,
    )
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    await gateway.start()
    worker.start()
    logging.info(
        "MyHero 3.19 VPS ready | bind=%s public=%s | TCP login=%d game=%d | HTTP http://%s:%d/register | WebEditor http://%s:%d/editor",
        args.bind, args.public_host, args.login_port, args.game_port, args.public_host, args.http_port, args.public_host, args.http_port,
    )
    try:
        await stop_event.wait()
    finally:
        httpd.shutdown()
        httpd.server_close()
        worker.join(timeout=5)
        await gateway.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--public-host", required=True)
    parser.add_argument("--login-port", type=int, default=LOGIN_PORT)
    parser.add_argument("--game-port", type=int, default=GAME_PORT)
    parser.add_argument("--http-port", type=int, default=HTTP_PORT)
    parser.add_argument("--db", default="data/accounts.sqlite3")
    parser.add_argument("--acceptance", action="store_true", default=True)
    parser.add_argument("--initial-level", type=int, default=None)
    parser.add_argument("--initial-diamonds", type=int, default=0)
    parser.add_argument("--log-file", default="")
    parser.add_argument("--verbose-movement-logs", action="store_true", default=False)
    parser.add_argument("--invite-only", action="store_true", default=False)
    parser.add_argument("--seed-account", action="append", default=[])
    parser.add_argument("--publish-admin", action="append", default=None)
    parser.add_argument("--allow-all-publish", action="store_true", default=False)
    args = parser.parse_args()
    handlers: list[logging.Handler] = []
    if args.log_file:
        lp = Path(args.log_file)
        lp.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(lp, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"))
    else:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )
    asyncio.run(run_server(args))


if __name__ == "__main__":
    main()
