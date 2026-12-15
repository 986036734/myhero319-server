"""Prepare an isolated 3.19 runtime or serve local accounts and the first two scenes."""
from __future__ import annotations

import argparse
import asyncio
import configparser
import csv
import hashlib
import logging
from pathlib import Path
import re
import secrets
import shutil
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit

from server.myhero_319_gateway import (
    GAME_PORT, HOST, HTTP_PORT, LOGIN_PORT, ZONE_ID, ZONE_NAME, Gateway319,
)
from tools.myhero_original_probe import make_http_server

ARTIFACTS = Path(__file__).resolve().parents[1] / 'artifacts'
BASE = ARTIFACTS / 'myhero_319_baseline'
MANIFEST = ARTIFACTS / 'reports/myhero_319_intake_20261214/manifest.csv'
CLIENT = ARTIFACTS / 'myhero_319_local'
RUNTIME = ARTIFACTS / 'runtime_319'
ORIGIN = f'http://{HOST}:{HTTP_PORT}'
PINNED = {
    'MyHeroes.exe': '6150d1fa556aeff7dc1046fe8dbd8258241bbe2557b9e378a282fd44b8ee600e',
    'EngineCore.dll': '1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac',
    'launch.swf': 'ac39989fcab4a53be081928b3a95d8d5c0def3c6b1c1b3bb86242ac1622a58a5',
}
META = '.myhero319-local'
SETTINGS = ('config.ini', 'myhero.ini', 'core.ini', 'weiduan.ini', 'ServerList.html', 'ServerList.txt')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def configure(directory):
    def patch(filename, sections):
        file = directory / filename
        data = file.read_text('gb18030')
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
        parser.read_string(data[data.index('['):])
        for section, values in sections.items():
            for key, value in values.items():
                if not parser.has_option(section, key):
                    raise ValueError(f'{filename} missing [{section}] {key}')
                parser.set(section, key, str(value))
        with file.open('w', encoding='gb18030', newline='\r\n') as stream:
            parser.write(stream, space_around_delimiters=False)

    launch = dict.fromkeys(('forgot', 'huodong', 'gm', 'lanzhuan', 'charge', 'bbs'),
                           ORIGIN + '/disabled/')
    launch.update(url=ORIGIN+'/news', website=ORIGIN+'/news', register=ORIGIN+'/register',
                  ad_swf='')
    patch('weiduan.ini', {'launch': launch, 'other': dict(shortcut=0, keepcoreini=1, timereport=0)})
    patch('core.ini', {'dump': dict(ip=HOST, url='/disabled/'),
                       'downloadserver': dict(url=ORIGIN+'/cp5/', url2=ORIGIN+'/cp5/',
                                              chargeUrl=ORIGIN+'/disabled/')})
    patch('ServerList.html', {
        'ServerList': dict(count=1, name1=ZONE_NAME, index1=ZONE_ID, state1=2,
                           ip1=HOST, port1=GAME_PORT),
        'loginserver': dict(ip=HOST, port=LOGIN_PORT), 'recommendserver': dict(name=ZONE_NAME)})
    shutil.copyfile(directory / 'ServerList.html', directory / 'ServerList.txt')
    patch('config.ini', {'network': dict(zone=ZONE_ID, ip=HOST, port=GAME_PORT),
                         'player': dict(account='')})
    # This large game config contains duplicate keys. Preserve unrelated bytes.
    file = directory / 'myhero.ini'
    data, count = re.subn(rb'(?im)^account[ \t]*=[^\r\n]*', b'account=', file.read_bytes())
    if count != 1:
        raise ValueError('unexpected player settings')
    file.write_bytes(data)


def fingerprint(client):
    # The launcher sets this one flag on first run. Keep checking all other bytes.
    def setting_digest(name):
        data = (client / name).read_bytes()
        if name == 'weiduan.ini':
            data = re.sub(rb'(?m)^timereport=1(?=\r?$)', b'timereport=0', data)
        return hashlib.sha256(data).hexdigest()
    return ''.join(f'{name} {setting_digest(name)}\n' for name in SETTINGS)


def check(client):
    if (client / META).read_text('ascii') != fingerprint(client):
        raise ValueError('3.19 settings changed. Inspect the isolated runtime before serving.')
    for name, sha in PINNED.items():
        if digest(client / name) != sha:
            raise ValueError(f'3.19 binary changed: {name}')


def prepare():
    if CLIENT.exists():
        check(CLIENT)
        return CLIENT
    # Publish a complete verified directory only. Never merge with a player installation.
    with tempfile.TemporaryDirectory(dir=ARTIFACTS, prefix='stage319-') as tmp:
        stage = Path(tmp) / 'client'
        stage.mkdir()
        with MANIFEST.open(encoding='utf-8-sig', newline='') as stream:
            for row in csv.DictReader(stream):
                rel = Path(row['file'])
                if rel.is_absolute() or rel.drive or rel.root or '..' in rel.parts:
                    raise ValueError('unexpected manifest path')
                if rel.suffix.lower() in ('.log', '.pdb', '.map', '.lib', '.exp', '.bak', '.db') \
                        or rel.name.lower() in ('user.ini', 'myheroes.exe.bin', 'tencentshare.htm'):
                    continue
                src = (BASE / rel).resolve(strict=True)
                if BASE not in src.parents or row['source_match'] != 'True':
                    raise ValueError(f'unverified input: {rel}')
                dst = stage / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
                if digest(dst) != row['sha256']:
                    raise ValueError(f'copy mismatch: {rel}')
        configure(stage)
        (stage / META).write_text(fingerprint(stage), encoding='ascii')
        check(stage)
        stage.rename(CLIENT)
    return CLIENT


def local_http(client, port, store):
    listing = (client / 'ServerList.html').read_bytes()
    httpd = make_http_server(client, port, store)
    token = secrets.token_urlsafe(24)

    class Handler(httpd.RequestHandlerClass):
        def native_page(self, status=200, message=''):
            body = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>疯狂勇士 3.19 · 启用原账号</title><style>
body{{background:#17120f;color:#f5eadb;font:16px/1.6 system-ui}}
main{{max-width:410px;margin:8vh auto;padding:30px;background:#2b211b;border-radius:12px}}
input,button{{display:block;box-sizing:border-box;width:100%;padding:12px;margin:8px 0 20px;font:inherit}}
button{{background:#f3bb5a;border:0;border-radius:5px}}a,h2,strong{{color:#ffd68b}}
</style><main><h2>启用 3.19 原账号</h2>
<p>仅限此前在本机 3.19 验收服注册的账号。验证一次原密码，账号、密码和角色保持不变。</p>
<strong role="status">{message}</strong>
<form action="/enable319" method="post"><input type="hidden" name="csrf" value="{token}">
<label>账号<input name="account" autocomplete="username" required maxlength="15"></label>
<label>原密码<input type="password" name="password" autocomplete="current-password" required maxlength="32"></label>
<button>验证并启用</button></form><a href="/register">注册新账号</a></main></html>"""
            self.send_body(status, body.encode('utf8'))

        def send_body(self, status, body, content_type='text/html; charset=utf-8', location=None):
            if urlsplit(self.path).path in ('/register', '/news') and content_type.startswith('text/html'):
                link = '<p><a href="/enable319" target="_blank">已注册过 3.19 账号？验证原密码启用登录</a></p>'.encode()
                body = body.replace(b'</main>', link+b'</main>') if b'</main>' in body else body+link
            return super().send_body(status, body, content_type, location)

        def respond(self):
            if urlsplit(self.path).path == '/enable319':
                return self.native_page()
            if urlsplit(self.path).path.lower() in (
                    '/cp5/serverlist.html', '/serverlist.html',
                    '/cp5/serverlist.txt', '/serverlist.txt'):
                return self.send_body(200, listing, 'application/octet-stream')
            super().respond()

        def do_POST(self):
            if urlsplit(self.path).path == '/enable319':
                return self.enable_native()
            if urlsplit(self.path).path != '/register':
                return self.send_body(404, b'Not found')
            super().do_POST()

        def enable_native(self):
            hosts = {f'{host}:{self.server.server_port}' for host in (HOST, 'localhost')}
            if (self.headers.get('Host') not in hosts or
                    self.headers.get('Origin') not in {None, *('http://'+h for h in hosts)}):
                return self.send_body(403, b'Invalid origin')
            self.connection.settimeout(5)
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 4096 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                    raise ValueError
                form = parse_qs(self.rfile.read(length).decode('utf8'), keep_blank_values=True, max_num_fields=3)
                if any(len(form.get(k, [])) != 1 for k in ('csrf', 'account', 'password')):
                    raise ValueError
                if not secrets.compare_digest(form['csrf'][0].encode(), token.encode()):
                    return self.send_body(403, b'Invalid form token')
                valid = store.enable_native(form['account'][0], form['password'][0])
            except (ValueError, TimeoutError):
                valid = False
            if not valid:
                return self.native_page(400, '验证失败，请核对本机 3.19 的账号和原密码。')
            return self.send_body(200, '<!doctype html><meta charset="utf-8"><p>已启用，请返回 3.19 游戏窗口，用原账号和密码登录。</p>'.encode())

    httpd.RequestHandlerClass = Handler
    return httpd


async def serve(stop=None, *, acceptance=False):
    check(CLIENT)
    RUNTIME.mkdir(exist_ok=True)
    db_name = 'acceptance.sqlite3' if acceptance else 'accounts.sqlite3'
    gateway = Gateway319(RUNTIME / db_name, acceptance=acceptance)
    with local_http(CLIENT, HTTP_PORT, gateway.account_store) as httpd:
        await gateway.start()
        worker = threading.Thread(target=httpd.serve_forever, daemon=True)
        try:
            worker.start()
            print(f'3.19 local test | {ORIGIN}/register | TCP {LOGIN_PORT}, {GAME_PORT}', flush=True)
            await (stop or asyncio.Event()).wait()
        finally:
            if worker.is_alive():
                await asyncio.to_thread(httpd.shutdown)
                worker.join()
            await gateway.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'check', 'serve', 'acceptance'))
    action = parser.parse_args().action
    if action == 'prepare':
        print(prepare())
    elif action == 'check':
        check(CLIENT)
        print('Verified local 3.19 settings and core binaries')
    else:
        logging.basicConfig(level=logging.INFO)
        try:
            asyncio.run(serve(acceptance=action == 'acceptance'))
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
