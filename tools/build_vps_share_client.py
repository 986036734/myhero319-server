#!/usr/bin/env python3
"""Build a clean, complete, manifest-verified 3.19 client folder + ZIP ready to send to friends.

- Reads strictly from artifacts/myhero_319_baseline (never modifies originals or myhero_319_local).
- Excludes old logs, debug symbols (.pdb/.map/.lib/.exp), user.ini, and TencentShare.htm.
- Applies the 6-file VPS configuration patch pointing to public_host:login/game/http ports.
- Outputs both an unpacked folder and a single .zip with a clean top-level folder inside.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path
import shutil
import zipfile

from tools.make_vps_client_patch import build_patch

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts"
BASE = ARTIFACTS / "myhero_319_baseline"
MANIFEST = ARTIFACTS / "reports/myhero_319_intake_20261214/manifest.csv"

EXCLUDED_SUFFIXES = {".log", ".pdb", ".map", ".lib", ".exp", ".bak", ".db"}
EXCLUDED_NAMES = {"user.ini", "myheroes.exe.bin", "tencentshare.htm"}
PINNED = {
    "MyHeroes.exe": "6150d1fa556aeff7dc1046fe8dbd8258241bbe2557b9e378a282fd44b8ee600e",
    "EngineCore.dll": "1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac",
    "launch.swf": "ac39989fcab4a53be081928b3a95d8d5c0def3c6b1c1b3bb86242ac1622a58a5",
}
PATCHED_FILES = ("config.ini", "core.ini", "weiduan.ini", "myhero.ini", "ServerList.html", "ServerList.txt")


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build_share_client(
    public_host: str,
    login_port: int,
    game_port: int,
    http_port: int,
) -> tuple[Path, Path, int]:
    tag = public_host.replace(".", "_")
    out_dir = ARTIFACTS / f"myhero_319_share_{tag}"
    zip_path = ARTIFACTS / f"MyHero_3.19_联机测试客户端_{public_host}.zip"
    zip_root = "MyHero_3.19_联机测试客户端"

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    copied = 0
    with MANIFEST.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            rel = Path(row["file"])
            if rel.is_absolute() or rel.drive or rel.root or ".." in rel.parts:
                raise ValueError(f"Unexpected manifest path: {rel}")
            if rel.suffix.lower() in EXCLUDED_SUFFIXES or rel.name.lower() in EXCLUDED_NAMES:
                continue
            src = (BASE / rel).resolve(strict=True)
            if BASE.resolve() not in src.parents or row["source_match"] != "True":
                raise ValueError(f"Unverified manifest entry: {rel}")
            dst = out_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            if sha256_file(dst) != row["sha256"]:
                raise ValueError(f"SHA-256 mismatch after copy: {rel}")
            copied += 1

    # Apply the 6-file VPS patch directly onto the new clean copy
    build_patch(public_host, login_port, game_port, http_port, out_dir)

    # Replace README with direct ready-to-play friend instructions
    readme = (
        f"疯狂勇士 3.19 联机测试客户端（香港服务器：{public_host}）\r\n"
        f"======================================================\r\n"
        f"【启动步骤】\r\n"
        f"1. 将整个压缩包完整解压到任意纯英文或中文路径（不要在压缩包内直接双击运行）。\r\n"
        f"2. 推荐双击目录里的【启动游戏.bat】运行（会自动清理上次残留的日志文件，保持目录清爽）；\r\n"
        f"   也可直接双击 MyHeroes.exe 启动（配置已全部预设完毕，无需手动修改）。\r\n"
        f"3. 如果本机开了加速器 / 梯子（TUN 或全局代理模式），请将 {public_host} 设为直连，避免延迟过高。\r\n"
        f"\r\n"
        f"【测试账号】（已预置 30 级起步，选一个和朋友错开使用）\r\n"
        f"- 账号 1：p1testa   密码：Test319!\r\n"
        f"- 账号 2：p1testb   密码：Test319!\r\n"
        f"- 账号 3：p1testc   密码：Test319!\r\n"
        f"\r\n"
        f"【自助注册新账号】\r\n"
        f"浏览器打开：http://{public_host}:{http_port}/register\r\n"
        f"\r\n"
        f"【服务器端口参考】\r\n"
        f"- 登录端口：{login_port} / 游戏端口：{game_port} / 注册与列表：{http_port}\r\n"
    )
    (out_dir / "联机测试说明.txt").write_text(readme, encoding="utf-8", newline="\r\n")

    # Auto-clean residual engine logs launcher script (strictly scoped to client directory & verified MyHeroes.exe)
    bat_content = (
        "@echo off\r\n"
        "cd /d \"%~dp0\" || exit /b 1\r\n"
        "if not exist \"%~dp0MyHeroes.exe\" exit /b 1\r\n"
        "del /q /f \"%~dp0exe_*.log\" \"%~dp0core_*.log\" \"%~dp0ui_*.log\" 2>nul\r\n"
        "start \"\" \"%~dp0MyHeroes.exe\"\r\n"
    )
    (out_dir / "启动游戏.bat").write_text(bat_content, encoding="gb18030", newline="")

    # Verify pinned binaries & patched configs
    for name, expected_sha in PINNED.items():
        actual_sha = sha256_file(out_dir / name)
        if actual_sha != expected_sha:
            raise ValueError(f"Pinned binary mismatch: {name} ({actual_sha} != {expected_sha})")

    for cfg_name in ("config.ini", "core.ini", "weiduan.ini", "ServerList.html", "ServerList.txt"):
        txt = (out_dir / cfg_name).read_text(encoding="gb18030", errors="replace")
        if public_host not in txt:
            raise ValueError(f"Missing public host {public_host} in {cfg_name}")
        if "127.0.0.1" in txt:
            raise ValueError(f"Unexpected 127.0.0.1 in {cfg_name}")

    # Pack into a single ready-to-send ZIP archive
    if zip_path.exists():
        zip_path.unlink()
    total_zip_files = 0
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in sorted(out_dir.rglob("*")):
            if file_path.is_file():
                arcname = f"{zip_root}/{file_path.relative_to(out_dir).as_posix()}"
                zf.write(file_path, arcname)
                total_zip_files += 1

    return out_dir, zip_path, total_zip_files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-host", default="156.233.228.234")
    parser.add_argument("--login-port", type=int, default=17319)
    parser.add_argument("--game-port", type=int, default=17320)
    parser.add_argument("--http-port", type=int, default=18319)
    args = parser.parse_args()

    out_dir, zip_path, count = build_share_client(
        args.public_host, args.login_port, args.game_port, args.http_port
    )
    zip_mb = zip_path.stat().st_size / (1024 * 1024)
    zip_sha = sha256_file(zip_path)
    print(f"SHARE_DIR: {out_dir}")
    print(f"SHARE_ZIP: {zip_path}")
    print(f"FILE_COUNT: {count}")
    print(f"ZIP_SIZE_MB: {zip_mb:.2f}")
    print(f"ZIP_SHA256: {zip_sha}")


if __name__ == "__main__":
    main()
