#!/usr/bin/env python3
"""Patch known MyHero runtime URLs to a closed localhost port in an isolated copy.

The original extracted client is not modified. Replacements are NUL-padded to the
original C-string size so PE layout and section offsets remain unchanged.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


LOCAL_SINK = b"http://127.0.0.1:9/"

PATCHES: dict[str, tuple[tuple[bytes, bytes], ...]] = {
    "MyHeroes.exe": (
        (b"http://res.ddt.cy2009.com/s9/ClientRes/cp5/", b"\r\n"),
        (b"http://get.adobe.com/cn/flashplayer/?fpchrome", b"\x00"),
    ),
    "EngineCore.dll": (
        (b"http://game.cy2009.com/ucenter/index/", b"\x00"),
        (b"http://game.cy2009.com/", b"\x00"),
        (b"http://www.fat33.com/", b"\x00"),
    ),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def patch_string(blob: bytearray, old: bytes, suffix: bytes) -> tuple[int, bytes]:
    needle = old + suffix
    offsets: list[int] = []
    start = 0
    while True:
        offset = blob.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    if len(offsets) != 1:
        raise RuntimeError(
            f"expected exactly one occurrence of {old!r} + {suffix!r}, got {len(offsets)}"
        )
    if len(LOCAL_SINK) > len(old):
        raise RuntimeError(f"replacement is longer than source string: {old!r}")
    replacement = LOCAL_SINK + b"\x00" * (len(old) - len(LOCAL_SINK))
    offset = offsets[0]
    blob[offset : offset + len(old)] = replacement
    return offset, replacement


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client_dir", type=Path)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="write patched binaries; without this flag only validate and report",
    )
    args = parser.parse_args()

    client_dir = args.client_dir.resolve(strict=True)
    if not client_dir.is_dir():
        parser.error(f"not a directory: {client_dir}")
    manifest_path = client_dir / "offline_url_patch_manifest.json"
    if args.apply and manifest_path.exists():
        parser.error(f"refusing to overwrite existing manifest: {manifest_path}")

    manifest: dict[str, object] = {
        "client_dir": str(client_dir),
        "replacement": LOCAL_SINK.decode("ascii"),
        "applied": bool(args.apply),
        "files": [],
    }
    file_reports: list[dict[str, object]] = []
    for filename, urls in PATCHES.items():
        path = client_dir / filename
        original = path.read_bytes()
        patched = bytearray(original)
        replacements: list[dict[str, object]] = []
        for url, suffix in urls:
            offset, replacement = patch_string(patched, url, suffix)
            replacements.append(
                {
                    "offset": offset,
                    "original": url.decode("ascii"),
                    "matched_suffix_hex": suffix.hex(),
                    "replacement_padded_hex": replacement.hex(),
                }
            )
        patched_bytes = bytes(patched)
        if len(patched_bytes) != len(original):
            raise RuntimeError(f"size changed unexpectedly for {path}")
        report = {
            "path": str(path),
            "size": len(original),
            "sha256_before": sha256(original),
            "sha256_after": sha256(patched_bytes),
            "replacements": replacements,
        }
        file_reports.append(report)
        if args.apply:
            path.write_bytes(patched_bytes)

    manifest["files"] = file_reports
    rendered = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.apply:
        manifest_path.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
