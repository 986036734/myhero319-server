"""Recover the MyHero shop notice frame (family ``0x06`` cmd ``0x2f``), read-only.

Re-derives, from the legacy client binary and the local v3 archive only:

* the exact five-byte frame the ``0x2f`` handler consumes (offsets ``+2``, ``+3``,
  ``+4`` and nothing else),
* that the callee ``0x1003d720`` raises internal event ``0x46a`` with no payload
  and then resolves the u16 through the data-table literal ``"tableItemBase"``,
* that the u8 is a three-way display selector, not a business code,
* which ``SystemMessageStringInfo.tbl32`` rows the shop would need and whether
  they can be sent (they cannot: no closed frame carries a message id).

Nothing is executed: the DLL is read and disassembled, the archive is read by
name, no PE or Lua runs, no socket is opened. The only write is the JSON report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_shop_notice_codec import (  # noqa: E402
    ANCHOR_CALLEE_RAISE_HEX,
    ANCHOR_HANDLER_HEX,
    ANCHOR_TABLE_NAME,
    ANCHOR_TABLE_NAME_VA,
    COMMAND,
    FAMILY,
    FRAME_LENGTH,
    HANDLED_CHANNELS,
    SHOP_REFUSALS,
    VERIFIED_MESSAGES,
)
from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage, disassemble  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts/myhero_client_extracted/app/EngineCore.dll"
DEFAULT_ARCHIVE = REPO_ROOT / "artifacts/myhero_experimental_repack_6426_v3"
DEFAULT_REPORT = REPO_ROOT / "artifacts/reports/deepseek_shop_notice_20261128.json"

EXPECTED_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
HANDLER_VA = 0x10083017
CALLEE_VA = 0x1003D720
RAISE_EVENT = 0x46A
MESSAGE_TABLE = "SystemMessageStringInfo.tbl32"

SHOP_KEYWORDS = ("金钱", "星星", "钻石", "不足", "包裹", "背包", "购物车", "购买", "商城", "商品")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hex(value: int) -> str:
    return f"0x{value:08x}"


def verify_handler(pe: PeImage, raw: bytes) -> dict[str, Any]:
    start = pe.offset(HANDLER_VA)
    span = raw[start : start + len(ANCHOR_HANDLER_HEX) // 2]
    callee_start = pe.offset(CALLEE_VA)
    callee_span = raw[callee_start : callee_start + 0xA0]
    raise_at = callee_start + callee_span.find(bytes.fromhex(ANCHOR_CALLEE_RAISE_HEX))
    instructions = [str(insn) for insn in disassemble(pe, HANDLER_VA, 0x14)]
    callee_head = [str(insn) for insn in disassemble(pe, CALLEE_VA, 0x68)]
    return {
        "handler_va": _hex(HANDLER_VA),
        "handler_bytes": span.hex(),
        "handler_anchor_matches": span.hex() == ANCHOR_HANDLER_HEX,
        "consumed_offsets": [2, 3, 4],
        "frame_length": FRAME_LENGTH,
        "tail_jump": "0x1008352e (shared ignore tail)",
        "handler_instructions": instructions,
        "callee_va": _hex(CALLEE_VA),
        "callee_raise_bytes": bytes.fromhex(ANCHOR_CALLEE_RAISE_HEX).hex(),
        "callee_raise_va": _hex(raise_at),
        "callee_raise_found": ANCHOR_CALLEE_RAISE_HEX in callee_span.hex(),
        "raised_event": _hex(RAISE_EVENT),
        "raised_event_has_payload": False,
        "callee_instructions_head": callee_head,
        "callee_reads_arg1_byte_at": "(esp+0x64) -> sub eax,1 / sub eax,2 switch",
        "callee_reads_arg2_word_at": "(esp+0x68) -> pushed as the table lookup id",
        "handled_channels": list(HANDLED_CHANNELS),
        "frames_sent_as_message_channel": False,
    }


def verify_table_literal(pe: PeImage) -> dict[str, Any]:
    raw_name = pe.cstring(ANCHOR_TABLE_NAME_VA)
    name = raw_name.decode("ascii", "replace") if isinstance(raw_name, bytes) else str(raw_name)
    window = pe.read(ANCHOR_TABLE_NAME_VA, 32)
    return {
        "literal_va": _hex(ANCHOR_TABLE_NAME_VA),
        "literal": name,
        "literal_length": len(name),
        "expected": ANCHOR_TABLE_NAME,
        "matches": name == ANCHOR_TABLE_NAME,
        "neighbours": window.split(b"\x00")[0].decode("ascii", "replace") if window else None,
        "meaning": "the u16 on 06 2f indexes this table, not SystemMessageStringInfo",
    }


def load_message_table(archive_dir: Path) -> dict[str, Any]:
    archive = PairedArchive(archive_dir / "Resource.data", archive_dir / "Data.index.txt")
    try:
        hit = archive.read_by_name(MESSAGE_TABLE)
    finally:
        archive.close()
    if hit is None:
        raise SystemExit(f"{MESSAGE_TABLE} missing from the v3 archive")
    record, _entry, blob = hit
    table = parse_tblx_rows(blob)
    rows = table["rows"]
    matches = []
    for row in rows:
        text = str(row.get("SystemMessageText", ""))
        if any(keyword in text for keyword in SHOP_KEYWORDS):
            placeholders = sorted(set(re.findall(r"<p\d+>", text, re.IGNORECASE)))
            matches.append(
                {
                    "id": row.get("ID"),
                    "text": text,
                    "show_position": str(row.get("ShowPosition", "")),
                    "message_band_id": row.get("MessageBandID"),
                    "placeholders": placeholders,
                    "printf_placeholders": bool("%" in text),
                    "safe_without_arguments": not placeholders and "%" not in text,
                }
            )
    return {
        "resource": MESSAGE_TABLE,
        "record_id": record.record_id,
        "byte_length": len(blob),
        "root_attributes": table["root_attributes"],
        "row_size": table["row_size"],
        "fields": table["fields"],
        "row_count": len(rows),
        "id_range": [min(r["ID"] for r in rows), max(r["ID"] for r in rows)],
        "parametrized_row_count": sum(
            1 for r in rows if re.search(r"<p\d+>|%", str(r.get("SystemMessageText", "")), re.IGNORECASE)
        ),
        "shop_related_rows": matches,
        "table_is_reachable_from_06_2f": False,
    }


def refusal_verdicts() -> list[dict[str, Any]]:
    verdicts = []
    for kind, refusal in SHOP_REFUSALS.items():
        verdicts.append(
            {
                "class": kind,
                "label": refusal["label"],
                "sendable_frame": None,
                "message_id": refusal["message_id"],
                "verified_text": refusal["verified_text"],
                "candidate_id": refusal.get("candidate_id"),
                "reason": refusal["reason"],
                "verdict": "unknown_no_closed_channel",
            }
        )
    verdicts.append(
        {
            "class": "success",
            "label": "购买成功",
            "sendable_frame": None,
            "message_id": None,
            "verified_text": VERIFIED_MESSAGES[187].text,
            "reason": (
                "187 exists only as table text; 06 1b/06 1c are the ignore tail, and "
                "this codec never emits a success frame"
            ),
            "verdict": "must_not_send",
        }
    )
    return verdicts


def build_report(dll_path: Path = DEFAULT_DLL, archive_dir: Path = DEFAULT_ARCHIVE) -> dict[str, Any]:
    actual_sha = sha256_of(dll_path)
    raw = dll_path.read_bytes()
    pe = PeImage(dll_path)
    handler = verify_handler(pe, raw)
    literal = verify_table_literal(pe)
    table = load_message_table(archive_dir)
    verdicts = refusal_verdicts()
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "family 0x06 cmd 0x2f notice frame + SystemMessageStringInfo reachability",
        "tool": "tools/recover_myhero_shop_notice.py",
        "codec": "server/myhero_shop_notice_codec.py",
        "dll": {
            "path": str(dll_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": actual_sha,
            "sha256_ok": actual_sha == EXPECTED_SHA256,
            "image_base": _hex(pe.image_base),
        },
        "frame": {
            "family": f"0x{FAMILY:02x}",
            "command": f"0x{COMMAND:02x}",
            "length": FRAME_LENGTH,
            "fields": [
                {"offset": 0, "width": 1, "name": "family", "value": f"0x{FAMILY:02x}"},
                {"offset": 1, "width": 1, "name": "command", "value": f"0x{COMMAND:02x}"},
                {"offset": 2, "width": 1, "name": "channel", "note": "three-way display selector, not a business code"},
                {"offset": 3, "width": 2, "name": "item_base_id", "note": f"u16 LE row id in {ANCHOR_TABLE_NAME}"},
            ],
            "example": {
                "hex": "062f014627",
                "channel": 1,
                "item_base_id": 10054,
                "meaning": "show item-base 10054 on channel 1; says nothing about a purchase",
            },
        },
        "handler": handler,
        "table_literal": literal,
        "message_table": table,
        "refusal_verdicts": verdicts,
        "field_semantics": {
            "u8_channel": (
                "arg1 of 0x1003d720; 1 and 3 have explicit branches, every other value "
                "falls into the default tail at 0x1003d841"
            ),
            "u16": (
                "arg2 of 0x1003d720; looked up with the literal 'tableItemBase' through "
                "the data-table service vtable+0x8, so it is a tableItemBase row id"
            ),
            "event_0x46a": (
                "raised first, via the bus singleton [0x10985cd4] vtable+0x1c, with no "
                "pushed payload; it cannot carry a message id to a consumer"
            ),
            "show_position": (
                "SystemMessageStringInfo.ShowPosition ('2;3', '4', ...) is the message "
                "table's display-channel set and is unrelated to the 06 2f channel byte"
            ),
        },
        "verification": {
            "dll_sha256_ok": actual_sha == EXPECTED_SHA256,
            "handler_anchor_ok": handler["handler_anchor_matches"],
            "raise_anchor_ok": handler["callee_raise_found"],
            "table_literal_ok": literal["matches"],
            "message_rows": table["row_count"],
            "all_verified_messages_param_free": all(
                not m.is_parametrized for m in VERIFIED_MESSAGES.values()
            ),
            "no_refusal_has_message_id": all(v["message_id"] is None for v in verdicts),
            "success_is_marked_must_not_send": any(v["verdict"] == "must_not_send" for v in verdicts),
        },
        "gaps": [
            {
                "id": "message_channel_unclosed",
                "detail": (
                    "SystemMessageStringInfo is the real message table (354 rows, "
                    "ShowPosition channels), but no S2C frame found so far feeds an id "
                    "into it; 06 2f feeds tableItemBase instead"
                ),
                "impact": "余额不足 / 背包已满 / 商品不可用 cannot be displayed yet",
            },
            {
                "id": "event_0x46a_consumer",
                "detail": (
                    "the raise at 0x1003d77d pushes no arguments; any listener must read "
                    "a shared global, so it cannot be used as a per-message carrier"
                ),
                "impact": "no payload channel through 0x46a",
            },
            {
                "id": "channel_0_2_4plus_unknown",
                "detail": "0x1003d720 handles only 1 and 3 explicitly; other values hit 0x1003d841",
                "impact": "only channels 1 and 3 are encoded",
            },
        ],
        "next_static_steps": [
            "locate the S2C command that loads 'SystemMessageStringInfo' by name and carries a message id",
            "decode the money family 0x15 refresh as the only closed purchase feedback",
            "keep 06 1b/06 1c unused: both are the ignore tail",
        ],
        "notes": {
            "not_modified": "no existing file, database, or client asset was touched",
            "no_success_path": "this module never reports a purchase as successful",
            "byte_anchors_only": "no PE or Lua was executed; the DLL was read and disassembled",
        },
    }


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--stdout", action="store_true", help="print instead of writing")
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = build_report(args.dll, args.archive)
    payload = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    if args.stdout:
        print(payload)
        return 0
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(payload + "\n", encoding="utf-8")
    print(f"wrote {args.report}")
    checks = report["verification"]
    failed = [key for key, value in checks.items() if value is False]
    if failed:
        print(f"verification failures: {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
