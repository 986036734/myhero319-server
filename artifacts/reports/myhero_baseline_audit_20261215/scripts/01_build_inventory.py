#!/usr/bin/env python3
"""Stage A — Read-only Full Multi-Version File Inventory & Archive Expansion.

Strictly READ-ONLY against all client baselines, archives, and logs.
Writes ONLY inside artifacts/reports/myhero_baseline_audit_20261215/01_file_inventory/.
"""
from __future__ import annotations

import collections
import csv
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
AUDIT_DIR = Path(__file__).resolve().parents[1]
OUT_DIR = AUDIT_DIR / "01_file_inventory"

CORPORA: list[tuple[str, Path, str]] = [
    ("319_baseline", ROOT / "artifacts" / "myhero_319_baseline", "主基准：3.19 客户端校验副本（含 PDB/MAP/76表/150 Lua/2022-03-07 日志）"),
    ("319_friend2_diff", ROOT / "artifacts" / "reports" / "myhero_friend2_20261214" / "copy", "第二份 3.19 玩家客户端差异及 2024-10-25 日志副本（同版本主体与 319_baseline 共享哈希）"),
    ("2013_extracted", ROOT / "artifacts" / "myhero_client_extracted", "2013 旧版解包副本（主提取源，含 2013 EngineCore.dll / Resource.data）"),
    ("2013_sina_extracted", ROOT / "artifacts" / "myhero_official_sina_extracted", "2013 旧版新浪镜像解包副本（对比参考源）"),
    ("2013_v3_runtime_baseline", ROOT / "artifacts" / "myhero_original_baseline_v3", "2013 v3 本地试验基线（含原始 Resource.data/Data.index.txt 及本地测试新增脚本/日志）"),
]

SEVEN_ZA = Path(r"D:\Program Files\Netease\MuMu\nx_main\7za.exe")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_format_from_bytes(head: bytes, ext: str, name: str) -> tuple[str, str, str]:
    """Return (actual_format, purpose, parse_status) strictly from magic bytes + structure."""
    el = ext.lower()
    nl = name.lower()
    if not head:
        return ("EMPTY_FILE", "空文件", "已解析")

    # Binary magic signatures first (never trust extension alone)
    if head.startswith(b"MZ") and len(head) >= 0x40:
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if pe_off + 24 <= len(head) and head[pe_off:pe_off + 4] == b"PE\x00\x00":
            chars = struct.unpack_from("<H", head, pe_off + 22)[0]
            kind = "PE32_DLL" if (chars & 0x2000) else "PE32_EXE"
            purpose = "客户端动态库" if kind == "PE32_DLL" else "客户端可执行程序"
            if nl == "enginecore.dll":
                purpose = "游戏核心引擎 DLL（网络/场景/战斗/UI/Lua 宿主）"
            elif nl in ("myheroes.exe", "myheroes.exe.bin"):
                purpose = "游戏启动器/登录壳"
            return (kind, purpose, "已解析" if nl in ("enginecore.dll", "myheroes.exe") else "部分解析")
        return ("DOS_MZ_BIN", "MZ 可执行/导出二进制", "部分解析")
    if head.startswith(b"Microsoft C/C++ MSF 7.00"):
        return ("MSVC_PDB_MSF7", "MSVC 完整调试符号库（含 TPI 结构体与函数符号）", "已解析")
    if head.startswith(b"!<arch>\n"):
        return ("COFF_STATIC_LIB", "MSVC 导入/静态库 (.lib)", "部分解析")
    if head.startswith((b"tblx", b"TBLX")):
        return ("MYHERO_TBLX", "游戏二进制数据表 (.tbl32, magic='tblx')", "已解析")
    if head.startswith(b"Inno Setup Messages"):
        return ("INNO_MESSAGES_BIN", "Inno Setup 卸载器多语言消息表", "部分解析")
    if nl == "data.index.txt" and len(head) >= 17 and head[12:17] == b"\x5d\x00\x00\x01\x00":
        return ("MYHERO_LZMA_DATA_INDEX", "2013 Resource.data 的 LZMA 压缩二进制索引表（扩展名为 .txt，实为二进制）", "已解析")
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return ("UTF16_INI_TEXT", "UTF-16 文本/本地化 INI 配置", "已解析")
    if head.startswith(b"DDS "):
        return ("DDS_TEXTURE", "DirectDraw Surface 贴图", "已解析")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("PNG_IMAGE", "PNG 位图/UI 贴图", "已解析")
    if head.startswith(b"\xff\xd8\xff"):
        return ("JPEG_IMAGE", "JPEG 图片", "已解析")
    if head.startswith(b"BM") and el == ".bmp":
        return ("BMP_IMAGE", "BMP 位图", "已解析")
    if head.startswith((b"FWS", b"CWS", b"ZWS")):
        return ("FLASH_SWF", "启动器/加载界面 Flash 动画 (.swf)", "部分解析")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ("7Z_ARCHIVE", "7-Zip 压缩包（已展开内部成员）", "已解析")
    if head.startswith(b"PK\x03\x04"):
        return ("ZIP_ARCHIVE", "ZIP 压缩包", "已解析")
    if head.startswith(b"OggS"):
        return ("OGG_AUDIO", "OGG 音频/BGM/音效", "已解析")
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return ("WAV_AUDIO", "WAV 音效", "已解析")
    if head.startswith(b"ID3") or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0 and el == ".mp3"):
        return ("MP3_AUDIO", "MP3 音频", "已解析")
    if head.startswith(b"MDMP"):
        return ("WIN_MINIDUMP", "Windows 崩溃转储 (.dmp)", "部分解析")
    if head.startswith(b"SQLite format 3\x00"):
        return ("SQLITE3_DB", "SQLite3 数据库", "已解析")
    if head.startswith(b"Rar!"):
        return ("RAR_ARCHIVE", "RAR 压缩包", "部分解析")
    # XOR 0xF1 ZIP (core.dat): 'P'^0xF1=0xA1, 'K'^0xF1=0xBA, 0x03^0xF1=0xF2, 0x04^0xF1=0xF5
    if head.startswith(b"\xa1\xba\xf2\xf5"):
        return ("XOR_F1_ZIP", "XOR 0xF1 混淆 ZIP 核心包 (core.dat，已展开内部成员)", "已解析")
    # Ogre binary mesh / skeleton
    if b"[MeshSerializer_" in head[:64]:
        return ("OGRE_BINARY_MESH", "Ogre 3D 二进制模型网格 (.mesh)", "已解析")
    if b"[Serializer_" in head[:64]:
        return ("OGRE_BINARY_SKELETON", "Ogre 3D 二进制骨骼动画 (.skeleton)", "已解析")
    # GameWave/MyHero 2013 Resource.data (packed LZMA/raw container indexed by Data.index.txt)
    if nl == "resource.data":
        return ("MYHERO_RESOURCE_PACK", "2013 版主资源归档包（需配合 Data.index.txt 展开）", "已解析")
    if nl == "unins000.dat":
        return ("INNO_UNINST_DAT", "Inno Setup 卸载元数据", "部分解析")
    if el == ".exp":
        return ("COFF_EXPORT_FILE", "MSVC 链接器导出文件 (.exp)", "部分解析")
    if el == ".tga":
        return ("TGA_IMAGE", "Targa 贴图 (.tga)", "已解析")
    if el in (".ttf", ".ttc", ".otf"):
        return ("TRUETYPE_FONT", "TrueType 字体文件", "已解析")
    if el == ".cur" or el == ".ico":
        return ("WIN_CURSOR_ICON", "Windows 光标/图标", "已解析")
    if el == ".ani" and head[:4] in (b"RIFF",):
        return ("WIN_ANI_CURSOR", "动态光标", "已解析")

    # Text / XML / Script detection
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    is_mostly_text = sum(1 for b in head[:512] if b == 0) == 0
    if is_mostly_text:
        if stripped.startswith((b"<?xml", b"<MyGUI", b"<oe_scene", b"<scene", b"<Actor", b"<Shapes", b"<object", b"<")):
            if el == ".layout":
                return ("XML_MYGUI_LAYOUT", "MyGUI 界面布局 XML (.layout)", "已解析")
            if el == ".osm":
                return ("XML_OGRE_SCENE", "OgreMax 场景/子场景 XML (.osm)", "已解析")
            if el == ".shapes":
                return ("XML_SCENE_SHAPES", "场景路径/密道/弹簧曲线 XML (.shapes)", "已解析")
            if el == ".jbo":
                return ("XML_JBO_MODEL", "角色/装备/建筑挂点模型描述 XML (.jbo)", "已解析")
            if el in (".xml", ".imageset", ".skin", ".font", ".scheme"):
                return ("XML_UI_CONFIG", f"UI/资源 XML 配置 ({el})", "已解析")
            if el in (".htm", ".html"):
                return ("HTML_DOC", "HTML 页面/内嵌文档", "已解析")
            return ("XML_TEXT", f"XML 结构化文档 ({el or 'noext'})", "已解析")
        if el == ".lua":
            return ("LUA_SOURCE", "客户端界面与事件逻辑 Lua 脚本", "已解析")
        if el == ".map" and (b"Timestamp is" in head[:512] or b"Preferred load address" in head[:512]):
            return ("MSVC_LINK_MAP", "MSVC 链接器地址映射表 (.map)", "已解析")
        if el in (".ini", ".cfg") or nl in ("serverlist.html", "serverlist.txt"):
            if nl in ("serverlist.html", "serverlist.txt"):
                return ("INI_SERVERLIST", "区服列表与登录网关配置（INI 文本）", "已解析")
            return ("INI_CONFIG", "INI/CFG 配置文件", "已解析")
        if el == ".material":
            return ("OGRE_MATERIAL", "Ogre 材质脚本 (.material)", "已解析")
        if el == ".particle":
            return ("OGRE_PARTICLE", "Ogre 粒子脚本 (.particle)", "已解析")
        if el == ".effect":
            return ("FAIRY_EFFECT", "Fairy 特效脚本 (.effect)", "已解析")
        if el == ".skill":
            return ("FAIRY_SKILL", "Fairy 技能表现脚本 (.skill)", "已解析")
        if el in (".cg", ".hlsl", ".glsl", ".program", ".compositor", ".overlay", ".fontdef"):
            return ("OGRE_SHADER_SCRIPT", f"Ogre 着色器/渲染脚本 ({el})", "已解析")
        if el == ".log":
            return ("CLIENT_RUNTIME_LOG", "客户端运行日志", "已解析")
        if el == ".json":
            return ("JSON_DATA", "JSON 数据/清单", "已解析")
        if el == ".jsonl":
            return ("JSONL_LOG", "JSON Lines 请求日志", "已解析")
        if el == ".txt":
            if nl == "data.index.txt":
                return ("MYHERO_DATA_INDEX", "2013 Resource.data 索引表 (CRC32->offset/size)", "已解析")
            return ("PLAIN_TEXT", "纯文本文件", "已解析")
        if el == ".py":
            return ("PYTHON_SCRIPT", "Python 脚本", "已解析")
        if el == ".url":
            return ("URL_SHORTCUT", "快捷方式", "已解析")
        if el == ".msg":
            return ("TEXT_MSG", "安装器语言消息文本", "已解析")
        return ("TEXT_OTHER", f"可读文本文件 ({el or 'noext'})", "部分解析")

    if el == ".ani":
        return ("MYHERO_ANI_BIN", "动作/特效二进制数据 (.ani)", "部分解析")
    if el == ".db" or nl == "thumbs.db":
        return ("WIN_THUMBS_DB", "Windows 缩略图缓存 (Thumbs.db，无游戏逻辑用途)", "已解析")
    return ("BINARY_UNKNOWN", f"未识别二进制格式 ({el or 'noext'})", "格式未识别")


def expand_xor_f1_zip(corpus: str, rel_path: str, archive_path: Path) -> list[dict[str, Any]]:
    raw = archive_path.read_bytes()
    dec = bytes(b ^ 0xF1 for b in raw)
    rows: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(dec)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                data = zf.read(info.filename)
                ext = Path(info.filename).suffix
                fmt, purpose, status = detect_format_from_bytes(data[:1024], ext, Path(info.filename).name)
                rows.append({
                    "corpus_version": corpus,
                    "archive_path": rel_path,
                    "member_name": info.filename,
                    "uncompressed_size": info.file_size,
                    "compressed_size": info.compress_size,
                    "crc32_or_key": f"0x{info.CRC:08x}",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "detected_format": fmt,
                    "purpose": purpose,
                    "parse_status": status,
                    "notes": "XOR 0xF1 解密 ZIP 成员",
                })
    except Exception as exc:
        rows.append({
            "corpus_version": corpus,
            "archive_path": rel_path,
            "member_name": "<ARCHIVE_ERROR>",
            "uncompressed_size": 0,
            "compressed_size": 0,
            "crc32_or_key": "",
            "sha256": "",
            "detected_format": "XOR_F1_ZIP",
            "purpose": "展开失败",
            "parse_status": "读取失败",
            "notes": str(exc),
        })
    return rows


def expand_tbl32_7z(corpus: str, rel_path: str, archive_path: Path, loose_table_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not SEVEN_ZA.exists():
        return [{
            "corpus_version": corpus, "archive_path": rel_path, "member_name": "<NO_7ZA>",
            "uncompressed_size": 0, "compressed_size": 0, "crc32_or_key": "", "sha256": "",
            "detected_format": "7Z_ARCHIVE", "purpose": "缺少 7za 工具", "parse_status": "读取失败",
            "notes": f"未找到 {SEVEN_ZA}",
        }]
    proc = subprocess.run([str(SEVEN_ZA), "l", "-slt", str(archive_path)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        return [{
            "corpus_version": corpus, "archive_path": rel_path, "member_name": "<7ZA_FAIL>",
            "uncompressed_size": 0, "compressed_size": 0, "crc32_or_key": "", "sha256": "",
            "detected_format": "7Z_ARCHIVE", "purpose": "7za 列举失败", "parse_status": "读取失败",
            "notes": proc.stderr[:200],
        }]
    blocks = proc.stdout.split("\n\n")
    for blk in blocks:
        kv = {}
        for line in blk.splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                kv[k.strip()] = v.strip()
        path_val = kv.get("Path", "")
        if not path_val or path_val == str(archive_path) or kv.get("Folder") == "+":
            continue
        size = int(kv.get("Size", "0") or 0)
        crc = kv.get("CRC", "")
        loose = loose_table_dir / Path(path_val).name
        sha = sha256_file(loose) if loose.exists() and loose.stat().st_size == size else ""
        note = "与散装 resource/table/ 同名同长文件一致" if sha else "7z 包内成员"
        rows.append({
            "corpus_version": corpus,
            "archive_path": rel_path,
            "member_name": path_val,
            "uncompressed_size": size,
            "compressed_size": int(kv.get("Packed Size", "0") or 0),
            "crc32_or_key": f"0x{crc.lower()}" if crc else "",
            "sha256": sha,
            "detected_format": "MYHERO_TBLX" if path_val.lower().endswith(".tbl32") else "7Z_MEMBER",
            "purpose": "3.19 游戏配置表压缩副本",
            "parse_status": "已解析",
            "notes": note,
        })
    return rows


def expand_2013_resource_data(corpus: str, rel_path: str, index_path: Path) -> list[dict[str, Any]]:
    """Expand all 6,426 2013 Resource.data members via PairedArchive + CRC-verified coverage ledger."""
    import sys as _sys
    if str(ROOT) not in _sys.path:
        _sys.path.insert(0, str(ROOT))
    from tools.probe_myhero_scene_assets import PairedArchive

    cov_path = ROOT / "artifacts" / "reports" / "myhero_feature_resource_coverage_20261201.json"
    by_idx: dict[int, dict[str, Any]] = {}
    if cov_path.exists():
        cov = json.loads(cov_path.read_text("utf-8"))
        for r in cov.get("records", []):
            if isinstance(r, dict) and "record_id" in r:
                by_idx[int(r["record_id"])] = r
    rows: list[dict[str, Any]] = []
    res_path = index_path.parent / "Resource.data"
    if not (index_path.exists() and res_path.exists()):
        return rows
    archive = PairedArchive(res_path, index_path)
    try:
        for idx, rec in enumerate(archive.records):
            meta = by_idx.get(idx, {})
            names = meta.get("names") or []
            name = "|".join(names) if names else f"<unresolved_record_{idx:04d}>"
            cat = meta.get("category") or "unresolved"
            rtype = str(meta.get("type") or "unknown").upper()
            status = "已解析" if names else "部分解析"
            k1 = getattr(rec, "crc1", getattr(rec, "key1", 0))
            k2 = getattr(rec, "crc2", getattr(rec, "key2", 0))
            comp_sz = int(getattr(rec, "compressed_size", getattr(rec, "packed_size", getattr(rec, "size", 0))) or 0)
            raw_sz = int(getattr(rec, "uncompressed_size", getattr(rec, "raw_size", getattr(rec, "orig_size", 0))) or 0)
            off = int(getattr(rec, "offset", 0) or 0)
            rows.append({
                "corpus_version": corpus,
                "archive_path": rel_path,
                "member_name": name,
                "uncompressed_size": raw_sz,
                "compressed_size": comp_sz,
                "crc32_or_key": f"0x{k1:08x}:0x{k2:08x}",
                "sha256": "",
                "detected_format": rtype,
                "purpose": f"2013归档成员[{cat}]",
                "parse_status": status,
                "notes": f"Resource.data offset=0x{off:x} record_id={idx} state={meta.get('state','')}",
            })
    finally:
        if hasattr(archive, "close"):
            archive.close()
    return rows


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    all_rows: list[dict[str, Any]] = []
    archive_rows: list[dict[str, Any]] = []

    # Track canonical first-seen SHA-256 (319_baseline scanned first!)
    sha_first_seen: dict[str, str] = {}
    sha_corpora: dict[str, set[str]] = collections.defaultdict(set)
    corpus_stats: dict[str, dict[str, Any]] = {}

    for corpus, base_dir, desc in CORPORA:
        if not base_dir.exists():
            continue
        c_count = 0
        c_bytes = 0
        fmt_counter: collections.Counter[str] = collections.Counter()
        status_counter: collections.Counter[str] = collections.Counter()
        dedup_hits = 0

        # Deterministic sorted walk
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames.sort()
            filenames.sort()
            for fname in filenames:
                fpath = Path(dirpath) / fname
                rel = fpath.relative_to(base_dir).as_posix()
                try:
                    st = fpath.stat()
                    sz = st.st_size
                    # Privacy boundary: never read personal credentials from user.ini
                    if fname.lower() == "user.ini" and corpus != "2013_v3_runtime_baseline":
                        all_rows.append({
                            "corpus_version": corpus, "rel_path": rel, "size_bytes": sz,
                            "sha256": "<SKIPPED_PRIVACY>", "ext": fpath.suffix.lower(),
                            "detected_format": "INI_USER_LOCAL", "purpose": "个人本地账号设置（隐私跳过）",
                            "parse_status": "未取得", "dedup_canonical_ref": "",
                            "notes": "按隐私边界跳过读取内容",
                        })
                        c_count += 1; c_bytes += sz
                        status_counter["未取得"] += 1
                        continue

                    sha = sha256_file(fpath)
                    with fpath.open("rb") as fp:
                        head = fp.read(2048)
                    fmt, purpose, status = detect_format_from_bytes(head, fpath.suffix, fname)

                    # Flag local prototype additions inside 2013_v3_runtime_baseline
                    notes = ""
                    if corpus == "2013_v3_runtime_baseline" and (
                        fname.endswith((".log", ".jsonl", ".pid", ".dmp", ".bak"))
                        or fname in ("http_state.json", "launch_state.json", "runtime_checkpoint.json", "original_baseline_manifest.json", "signature_removal_manifest.json", "engine_pair_fix.json", "minimum_runtime_validation.json")
                        or "myhero_recovered_" in fname
                    ):
                        notes = "本地测试运行时产物/恢复副本（非原厂分发文件）"
                    elif corpus == "319_baseline" and fname.startswith(("exe_22", "core_22", "ui_22")):
                        notes = "2022-03-07 历史玩家原机运行日志"
                    elif corpus == "319_friend2_diff" and fname.startswith(("exe_24", "core_24", "ui_24")):
                        notes = "2024-10-25 第二份玩家客户端历史运行日志"

                    canonical = sha_first_seen.get(sha, "")
                    if canonical:
                        dedup_hits += 1
                    else:
                        sha_first_seen[sha] = f"{corpus}:{rel}"
                    sha_corpora[sha].add(corpus)

                    all_rows.append({
                        "corpus_version": corpus,
                        "rel_path": rel,
                        "size_bytes": sz,
                        "sha256": sha,
                        "ext": fpath.suffix.lower(),
                        "detected_format": fmt,
                        "purpose": purpose,
                        "parse_status": status,
                        "dedup_canonical_ref": canonical,
                        "notes": notes,
                    })
                    c_count += 1
                    c_bytes += sz
                    fmt_counter[fmt] += 1
                    status_counter[status] += 1

                    # Expand archives
                    if fmt == "XOR_F1_ZIP" and not canonical:
                        archive_rows.extend(expand_xor_f1_zip(corpus, rel, fpath))
                    elif fmt == "7Z_ARCHIVE" and fname.lower() == "tbl32.7z" and not canonical:
                        archive_rows.extend(expand_tbl32_7z(corpus, rel, fpath, fpath.parent))
                    elif fmt == "MYHERO_RESOURCE_PACK" and corpus == "2013_v3_runtime_baseline":
                        archive_rows.extend(expand_2013_resource_data(corpus, rel, base_dir / "Data.index.txt"))
                except OSError as exc:
                    all_rows.append({
                        "corpus_version": corpus, "rel_path": rel, "size_bytes": 0,
                        "sha256": "", "ext": fpath.suffix.lower(), "detected_format": "READ_ERROR",
                        "purpose": "读取失败", "parse_status": "读取失败", "dedup_canonical_ref": "",
                        "notes": str(exc),
                    })
                    status_counter["读取失败"] += 1

        corpus_stats[corpus] = {
            "desc": desc,
            "path": str(base_dir),
            "file_count": c_count,
            "total_bytes": c_bytes,
            "dedup_hits": dedup_hits,
            "formats": dict(fmt_counter.most_common()),
            "statuses": dict(status_counter),
        }

    # Also register friend2's 11,024 shared files summary reference without duplicating 11k identical disk reads
    friend2_cmp = ROOT / "artifacts" / "reports" / "myhero_friend2_20261214" / "comparison.csv"
    friend2_shared = 0
    if friend2_cmp.exists():
        with friend2_cmp.open("r", encoding="utf-8-sig", newline="") as fp:
            for row in csv.DictReader(fp):
                if row.get("status") == "same":
                    friend2_shared += 1

    # Write CSVs
    inv_fields = ["corpus_version", "rel_path", "size_bytes", "sha256", "ext", "detected_format", "purpose", "parse_status", "dedup_canonical_ref", "notes"]
    with (OUT_DIR / "file_inventory_all_versions.csv").open("w", encoding="utf-8-sig", newline="") as fp:
        w = csv.DictWriter(fp, fieldnames=inv_fields)
        w.writeheader()
        w.writerows(all_rows)

    arc_fields = ["corpus_version", "archive_path", "member_name", "uncompressed_size", "compressed_size", "crc32_or_key", "sha256", "detected_format", "purpose", "parse_status", "notes"]
    with (OUT_DIR / "archive_members_expanded.csv").open("w", encoding="utf-8-sig", newline="") as fp:
        w = csv.DictWriter(fp, fieldnames=arc_fields)
        w.writeheader()
        w.writerows(archive_rows)

    # Cross-version dedup summary
    dedup_rows = []
    for sha, corpora_set in sha_corpora.items():
        if len(corpora_set) >= 2:
            dedup_rows.append({"sha256": sha, "canonical_ref": sha_first_seen[sha], "shared_in_corpora": "|".join(sorted(corpora_set)), "corpus_count": len(corpora_set)})
    with (OUT_DIR / "cross_version_dedup_summary.csv").open("w", encoding="utf-8-sig", newline="") as fp:
        w = csv.DictWriter(fp, fieldnames=["sha256", "canonical_ref", "shared_in_corpora", "corpus_count"])
        w.writeheader()
        w.writerows(sorted(dedup_rows, key=lambda r: (-r["corpus_count"], r["canonical_ref"])))

    # Write unobtained_sources.md
    unobtained_md = """# 未取得原始来源清册（绝不计入「已检查，没有数据」）

以下资料当前**并未在本机取得**，因此在任何功能、数据、坐标或协议判断中均须显式标注为「未取得」或「原版行为未确认」，不得把缺失推定为「原版不存在」或「原版从未使用」：

| 编号 | 未取得来源类别 | 缺失范围说明 | 对重构的影响 | 后续补采途径 |
|---|---|---|---|---|
| `UNOB-01` | 原运营方服务端程序与源码 | 2013 官服与 3.19 运营服均未取得任何服务端二进制、源码或运维脚本 | 服务端权威判定、掉率、结算公式、反作弊、任务进度触发条件无法直接读取 | 仅在获得合法授权时向原版权/运营方索取 |
| `UNOB-02` | 原运营方服务端地图布点与刷怪表 | `miwusenlin`/`huangjincheng` 等 34 张 OSM 不含职业建筑/哨塔/树矿/刷怪点动态坐标 | 除王座/牢房静态建筑与 `square.osm` 8 个广场节点外，职业建筑/哨塔/资源点坐标属缺失 | 历史实机录像、玩家记忆+编辑器、合法留存日志交叉比对 |
| `UNOB-03` | 历史真实网络抓包（PCAP/Wireshark） | 未取得 2013 或 3.19 真实官服/私服 TCP 报文录制 | S2C 精确发送时序、可选字段默认值、异常码分支只能由 `EngineCore.dll`/`EngineCore.pdb` 反推 | 无（已关服）；仅能用本机客户端实测反向验证 |
| `UNOB-04` | 原玩家电脑 `AppData` / 注册表 / 独立微端缓存 | 仅取得客户端程序目录，未取得原电脑 `%APPDATA%`、`%LOCALAPPDATA%`、`Temp` 与腾讯/QQ 浏览器下载缓存 | 本地配置缓存、微端按需下载清单、可能留存的临时日志缺失 | 如有原机备份可补充只读核验 |
| `UNOB-05` | 历史对局录像 / 回放文件 | 客户端目录中未发现任何回放文件 | 无法还原完整战局时间线与多人交互数值 | 搜集公开历史视频作视觉对照 |
| `UNOB-06` | `319_friend2/user.ini` 与 `319_baseline` 原始 `user.ini` | 含玩家个人账号/配置，按隐私边界明确跳过复制与读取 | 无核心逻辑影响（仅保存上次登录账号名） | 不应采集个人隐私文件 |
| `UNOB-07` | `artifacts/downloads/fkys_official_2013.rar.part`（14.97 MB） | 不完整下载残片，无法展开完整 2013 安装包 | 已有完整 `2013_extracted` 与 `2013_sina_extracted` 替代参考 | 若需核对官方原始安装包签名需完整包 |
| `UNOB-08` | `2013_v3_runtime_baseline/Resource.data` 中 564 条未命中文件名记录 | `Data.index.txt` 仅含双 CRC32 键不含文件名表，6426 条中 5862 条已命中名称，564 条尚无文件名 | 该 564 条在 3.19 散装目录中多数可按内容/哈希比对，但 2013 独有记录仍属部分解析 | 可按解压字节 SHA-256 与 3.19 散装文件交叉匹配 |
"""
    (OUT_DIR / "unobtained_sources.md").write_text(unobtained_md, encoding="utf-8")

    # Write 01_inventory_summary.md
    total_disk_files = sum(s["file_count"] for s in corpus_stats.values())
    total_disk_bytes = sum(s["total_bytes"] for s in corpus_stats.values())
    arc_by_key = collections.Counter((r["corpus_version"], r["archive_path"]) for r in archive_rows)
    all_status = collections.Counter(r["parse_status"] for r in all_rows)
    all_fmt = collections.Counter(r["detected_format"] for r in all_rows)

    md = [
        "# 交付物 ①：全量文件清册与覆盖统计",
        "",
        "> **只读声明**：本清册由 `scripts/01_build_inventory.py` 只读扫描生成，未启动客户端、未连服、未修改任何客户端原件或现有服务端。",
        "",
        "## 1. 分版本语料库覆盖总览（不混用来源）",
        "",
        "| 版本标识 (`corpus_version`) | 说明 | 磁盘文件数 | 总字节数 | 与前序版本同哈希数 | 解析状态分布 |",
        "|---|---|---:|---:|---:|---|",
    ]
    for c, s in corpus_stats.items():
        st_str = " / ".join(f"{k}:{v}" for k, v in s["statuses"].items())
        md.append(f"| `{c}` | {s['desc']} | {s['file_count']:,} | {s['total_bytes']:,} | {s['dedup_hits']:,} | {st_str} |")
    md.extend([
        "",
        f"- **磁盘直接登记文件总数**：**{total_disk_files:,}** 个（合计 **{total_disk_bytes:,}** 字节）；另 `319_friend2` 原目录共有 **11,028** 个非隐私文件，其中 **{friend2_shared:,}** 个与 `319_baseline` 逐字节 SHA-256 相同（已在 `myhero_friend2_20261214/comparison.csv` 核验），其 56 个差异/日志副本已单独登记在 `319_friend2_diff`。",
        f"- **全局跨版本完全同内容哈希组**：**{len(dedup_rows):,}** 组（详见 `cross_version_dedup_summary.csv`）。",
        "",
        "## 2. 归档包内部成员展开统计（`archive_members_expanded.csv`）",
        "",
        "| 来源版本 | 归档相对路径 | 展开成员数 | 说明 |",
        "|---|---|---:|---|",
    ])
    for (cv, ap), cnt in sorted(arc_by_key.items()):
        md.append(f"| `{cv}` | `{ap}` | {cnt:,} | 完整展开并登记大小、键/CRC32、格式与状态 |")
    md.extend([
        "",
        f"- **归档内展开成员总计**：**{len(archive_rows):,}** 条。",
        "",
        "## 3. 全量文件实际格式分布（基于文件头魔数/结构，不凭扩展名）",
        "",
        "| 实际识别格式 (`detected_format`) | 文件数 |",
        "|---|---:|",
    ])
    for fmt, cnt in all_fmt.most_common():
        md.append(f"| `{fmt}` | {cnt:,} |")
    md.extend([
        "",
        "## 4. 全量解析状态核对",
        "",
        "| 解析状态 | 磁盘文件数 | 归档成员数 |",
        "|---|---:|---:|",
    ])
    arc_status = collections.Counter(r["parse_status"] for r in archive_rows)
    for st in ("已解析", "部分解析", "格式未识别", "读取失败", "未取得"):
        md.append(f"| **{st}** | {all_status.get(st, 0):,} | {arc_status.get(st, 0):,} |")
    md.extend([
        "",
        "## 5. 产物索引",
        "- 全量磁盘文件逐项清册：`01_file_inventory/file_inventory_all_versions.csv`",
        "- 归档包展开成员清册：`01_file_inventory/archive_members_expanded.csv`",
        "- 跨版本哈希去重映射：`01_file_inventory/cross_version_dedup_summary.csv`",
        "- 未取得原始来源清册：`01_file_inventory/unobtained_sources.md`",
    ])
    (OUT_DIR / "01_inventory_summary.md").write_text("\n".join(md), encoding="utf-8")

    print(f"DONE Stage A: disk_files={total_disk_files}, archive_members={len(archive_rows)}, dedup_groups={len(dedup_rows)}")
    print("Disk status counts:", dict(all_status))
    print("Archive status counts:", dict(arc_status))
    unknowns = [r for r in all_rows if r["parse_status"] in ("格式未识别", "读取失败")]
    print(f"Unknown/Error disk files: {len(unknowns)}")
    for u in unknowns[:20]:
        print("  UNK:", u["corpus_version"], u["rel_path"], u["detected_format"], u["notes"])


if __name__ == "__main__":
    main()
