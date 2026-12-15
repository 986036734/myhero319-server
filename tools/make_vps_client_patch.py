#!/usr/bin/env python3
"""Generate a clean 6-file 3.19 client config patch pointing to a remote VPS (never modifies originals)."""
from __future__ import annotations

import argparse
import configparser
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
BASE_319 = ROOT / "artifacts/myhero_319_baseline"
ZONE_ID = 130
ZONE_NAME = "疯狂勇士"


def build_patch(public_host: str, login_port: int, game_port: int, http_port: int, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    origin = f"http://{public_host}:{http_port}"

    for name in ("config.ini", "myhero.ini", "core.ini", "weiduan.ini", "ServerList.html"):
        shutil.copyfile(BASE_319 / name, out_dir / name)

    def patch(filename: str, sections: dict):
        file = out_dir / filename
        data = file.read_text("gb18030")
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
        parser.read_string(data[data.index("["):])
        for section, values in sections.items():
            for key, value in values.items():
                if not parser.has_option(section, key):
                    raise ValueError(f"{filename} missing [{section}] {key}")
                parser.set(section, key, str(value))
        with file.open("w", encoding="gb18030", newline="\r\n") as stream:
            parser.write(stream, space_around_delimiters=False)

    launch = dict.fromkeys(("forgot", "huodong", "gm", "lanzhuan", "charge", "bbs"), origin + "/disabled/")
    launch.update(url=origin + "/news", website=origin + "/news", register=origin + "/register", ad_swf="")
    patch("weiduan.ini", {"launch": launch, "other": dict(shortcut=0, keepcoreini=1, timereport=0)})
    patch("core.ini", {
        "dump": dict(ip=public_host, url="/disabled/"),
        "downloadserver": dict(url=origin + "/cp5/", url2=origin + "/cp5/", chargeUrl=origin + "/disabled/"),
    })
    patch("ServerList.html", {
        "ServerList": dict(count=1, name1=ZONE_NAME, index1=ZONE_ID, state1=2, ip1=public_host, port1=game_port),
        "loginserver": dict(ip=public_host, port=login_port),
        "recommendserver": dict(name=ZONE_NAME),
    })
    shutil.copyfile(out_dir / "ServerList.html", out_dir / "ServerList.txt")
    patch("config.ini", {"network": dict(zone=ZONE_ID, ip=public_host, port=game_port), "player": dict(account="")})

    mh = out_dir / "myhero.ini"
    data, count = re.subn(rb"(?im)^account[ \t]*=[^\r\n]*", b"account=", mh.read_bytes())
    if count != 1:
        raise ValueError("unexpected account key in myhero.ini")
    mh.write_bytes(data)

    readme = (
        f"疯狂勇士 3.19 联机测试服客户端配置补丁（服务器：{public_host}）\r\n"
        f"====================================================\r\n"
        f"1. 复制一份干净的 3.19 客户端目录（不要覆盖原件）。\r\n"
        f"2. 把本目录内的 6 个配置文件覆盖到该副本根目录：\r\n"
        f"   config.ini / core.ini / weiduan.ini / myhero.ini / ServerList.html / ServerList.txt\r\n"
        f"3. 双击 MyHeroes.exe 启动游戏。\r\n"
        f"4. 可直接使用预设测试账号登录，或打开 http://{public_host}:{http_port}/register 注册新测试账号：\r\n"
        f"   - 账号 A：p1testa  密码：Test319!\r\n"
        f"   - 账号 B：p1testb  密码：Test319!\r\n"
        f"   - 账号 C：p1testc  密码：Test319!\r\n"
    )
    (out_dir / "联机测试说明.txt").write_text(readme, encoding="utf-8", newline="\r\n")
    return out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-host", default="20.102.249.199")
    parser.add_argument("--login-port", type=int, default=17319)
    parser.add_argument("--game-port", type=int, default=17320)
    parser.add_argument("--http-port", type=int, default=18319)
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args()
    tag = args.public_host.replace(".", "_")
    out_dir = args.out_dir or (ROOT / f"artifacts/vps_client_patch_{tag}")
    res = build_patch(args.public_host, args.login_port, args.game_port, args.http_port, out_dir)
    print(f"Generated 6-file client config patch at: {res}")


if __name__ == "__main__":
    main()
