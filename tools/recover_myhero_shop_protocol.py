"""Statically recover the MyHero shop cart-purchase protocol (family ``0x06`` cmd ``0x1b``).

Scope: the narrowest slice needed to close one shop purchase for the original
client -- the C2S cart-purchase frame, the authoritative price table entry, and
proof of which server frames the client actually reacts to. No PE or Lua is
executed: the DLL is only read, disassembled, and byte-matched, and ``Shop.lua``
/ ``Shop.layout`` are only decompressed from the local v3 archive.

Verified chain (all byte anchors re-checked on every run):

1. ``NetWorkService`` family table ``0x100d2c9c[0x06]`` -> ``0x100d2ba6``
   (``push 0x0c76``), i.e. family ``0x06`` is internal event ``0x0c76``.
2. ``MainLogicService`` event switch: ``0x0c76`` -> ``0x100236cb`` ->
   ``GameProcedure->vtable + 0x30`` (bytes ``8b 40 30`` at ``0x100236d6``).
3. All eight ``GameProcedure`` / ``GamePro_*`` vtables share ``+0x30 = 0x10082fc0``.
4. ``0x10082fc0`` switches on ``wire[1]`` through the byte index table
   ``0x100835a4`` and the jump table ``0x10083548``; ``0x1b`` and ``0x1c`` both
   land on the default case ``0x1008352e``, so the client cannot show any
   success/failure feedback for a ``06 1b`` / ``06 1c`` reply.
5. ``ShopItem.tbl32`` / ``ShopTab.tbl32`` resolve ``(firstPageID, secondPageID,
   pos)`` to ``itemBaseID`` and the ``currency-price-duration`` price options.

Usage::

    python tools/recover_myhero_shop_protocol.py
    python tools/recover_myhero_shop_protocol.py --report path/to/out.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_shop_codec import (  # noqa: E402
    CMD_CART_PURCHASE,
    CART_LINE_SIZE,
    HEADER_SIZE,
    SHOP_FAMILY,
    CartLine,
    Currency,
    ShopCodecError,
    ShopItemTable,
    decode_cart_purchase,
    encode_cart_purchase,
    is_client_handled_s2c,
    quote_cart_purchase,
)
from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage, disassemble  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts/myhero_client_extracted/app/EngineCore.dll"
DEFAULT_ARCHIVE = REPO_ROOT / "artifacts/myhero_experimental_repack_6426_v3"
DEFAULT_REPORT = REPO_ROOT / "artifacts/reports/deepseek_shop_protocol_20261128.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

#: NetWorkService family dispatch table, entry 0x06.
FAMILY_TABLE = 0x100D2C9C
FAMILY_06_STUB = 0x100D2BA6
EVENT_SHOP = 0x0C76

#: MainLogicService: index table + jump table for events 0x0c6d..0x0c87.
MAINLOGIC_INDEX = 0x10025A24
MAINLOGIC_JUMPS = 0x100259DC
MAINLOGIC_EVENT_BASE = 0x0C6D
MAINLOGIC_EVENT_COUNT = 0x1B
EVENT_0C76_CASE = 0x100236CB
VTABLE_SLOT_PUSH = 0x100236D6  # `mov eax, [eax + 0x30]`

#: Family 0x06 S2C switch inside GameProcedure::vtable+0x30.
FAMILY06_HANDLER = 0x10082FC0
FAMILY06_INDEX_TABLE = 0x100835A4
FAMILY06_JUMP_TABLE = 0x10083548
FAMILY06_DEFAULT = 0x1008352E
FAMILY06_CMD_LO = 0x01
FAMILY06_CMD_HI = 0x32

GAMEPRO_VTABLES: tuple[tuple[str, int], ...] = (
    (".?AVGameProcedure@@", 0x108608E4),
    (".?AVGamePro_CharCreate@@", 0x1085DE2C),
    (".?AVGamePro_CharSelect@@", 0x10861DC4),
    (".?AVGamePro_Login@@", 0x108621FC),
    (".?AVGamePro_Hall@@", 0x108624F4),
    (".?AVGamePro_Square@@", 0x108614B4),
    (".?AVGamePro_PrepareRoom@@", 0x10861994),
    (".?AVGamePro_Main@@", 0x10861CCC),
)

#: Package event registrations: (event id, name string VA, expected name,
#: address of the `push <id>` that precedes the name push).
PACKAGE_EVENTS: tuple[tuple[int, int, str], ...] = (
    (0x528, 0x10865B3C, "ege_Package_Clear"),
    (0x529, 0x10865B50, "ege_Package_Create"),
    (0x52A, 0x10865B64, "ege_Package_AddOneItem"),
    (0x52B, 0x10865B7C, "ege_Package_UpdateOneItem"),
    (0x52C, 0x10865B98, "ege_Package_DelOneItem"),
)

#: `RegisterGlobalInt(name, value)` for eMoneyType_*; each anchor is the
#: `push imm8 value`, immediately followed by `push imm32 name`.
MONEY_ENUM_ANCHORS: tuple[tuple[int, int, str], ...] = (
    (0x100FCAF3, 1, "eMoneyType_BlueStone"),
    (0x100FCB3B, 2, "eMoneyType_Diamond"),
    (0x100FCB83, 3, "eMoneyType_Star"),
)

#: Real C2S frames from artifacts/runtime/myhero_gateway.player_data_20261128_213820366.stderr.log.
REAL_CAPTURES: tuple[dict[str, Any], ...] = (
    {
        "hex": "061b010000",
        "where": "artifacts/runtime/myhero_gateway.movement_20261128_211112815.stderr.log",
        "note": "operation 0x01 with an empty cart",
    },
    {
        "hex": "061b0101000201030100803a090002",
        "where": "artifacts/runtime/myhero_gateway.player_data_20261128_213820366.stderr.log:52/55",
        "note": "same 15B frame sent twice 2.4s apart",
    },
    {
        "hex": (
            "061b0104000001010100803a0900020002010100803a09000200"
            "04010100803a0900020003010100803a090002"
        ),
        "where": "artifacts/runtime/myhero_gateway.player_data_20261128_213820366.stderr.log:58",
        "note": "four cart lines in cart-slot order 1,2,4,3",
    },
)

LOG_PATH = REPO_ROOT / "artifacts/runtime/myhero_gateway.player_data_20261128_213820366.stderr.log"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hex(value: int) -> str:
    return f"0x{value:08x}"


def verify_dispatch_chain(pe: PeImage) -> dict[str, Any]:
    """Check family 0x06 -> 0x0c76 -> vtable+0x30 -> 0x10082fc0 byte by byte."""
    stub = pe.dword(FAMILY_TABLE + SHOP_FAMILY * 4)
    stub_bytes = pe.read(FAMILY_06_STUB, 0x18)
    push_opcode = stub_bytes[0x12]
    push_event = struct.unpack_from("<I", stub_bytes, 0x13)[0]

    index = pe.read(MAINLOGIC_INDEX, MAINLOGIC_EVENT_COUNT)
    jump_case = None
    for offset, slot in enumerate(index):
        event = MAINLOGIC_EVENT_BASE + offset
        if event == EVENT_SHOP:
            jump_case = pe.dword(MAINLOGIC_JUMPS + slot * 4)
    if jump_case is None:  # pragma: no cover - table always covers the range
        raise SystemExit("event 0x0c76 is outside the MainLogicService index table")

    slot_operand = pe.read(VTABLE_SLOT_PUSH, 3)
    slot_offsets = {
        name: pe.dword(vtable + 0x30) for name, vtable in GAMEPRO_VTABLES
    }
    vtable_tail = pe.read(0x100236D6, 6)

    return {
        "family_table_va": _hex(FAMILY_TABLE),
        "family_06_stub": _hex(stub),
        "family_06_stub_matches_push": stub == FAMILY_06_STUB,
        "push_opcode_is_0x68": push_opcode == 0x68,
        "push_event_immediate": f"0x{push_event:04x}",
        "push_event_is_0x0c76": push_event == EVENT_SHOP,
        "mainlogic_event_case": _hex(jump_case),
        "mainlogic_event_case_is_0x100236cb": jump_case == EVENT_0C76_CASE,
        "vtable_slot_bytes": slot_operand.hex(),
        "vtable_slot_is_plus_0x30": slot_operand == b"\x8b\x40\x30",
        "vtable_push_bytes": vtable_tail.hex(),
        "gamepro_vtable_slot_0x30": {name: _hex(va) for name, va in slot_offsets.items()},
        "all_vtables_share_0x10082fc0": set(slot_offsets.values()) == {FAMILY06_HANDLER},
    }


def family06_switch(pe: PeImage) -> dict[str, Any]:
    """Resolve every family 0x06 S2C command through the real jump tables."""
    index = pe.read(FAMILY06_INDEX_TABLE, FAMILY06_CMD_HI - FAMILY06_CMD_LO + 1)
    cases: dict[int, int] = {}
    for cmd in range(FAMILY06_CMD_LO, FAMILY06_CMD_HI + 1):
        slot = index[cmd - FAMILY06_CMD_LO]
        cases[cmd] = pe.dword(FAMILY06_JUMP_TABLE + slot * 4)
    handled = {cmd: va for cmd, va in cases.items() if va != FAMILY06_DEFAULT}
    return {
        "handler": _hex(FAMILY06_HANDLER),
        "switch_on": "wire[1] (`movzx eax, byte ptr [ebx+1]; dec eax; cmp eax, 0x31`)",
        "index_table": _hex(FAMILY06_INDEX_TABLE),
        "jump_table": _hex(FAMILY06_JUMP_TABLE),
        "default_case": _hex(FAMILY06_DEFAULT),
        "command_count": len(cases),
        "handled_commands": {f"0x{cmd:02x}": _hex(va) for cmd, va in sorted(handled.items())},
        "unhandled_commands": [
            f"0x{cmd:02x}" for cmd, va in sorted(cases.items()) if va == FAMILY06_DEFAULT
        ],
        "cmd_0x1b_target": _hex(cases[0x1B]),
        "cmd_0x1c_target": _hex(cases[0x1C]),
        "cmd_0x1b_is_ignored": cases[0x1B] == FAMILY06_DEFAULT,
        "cmd_0x1c_is_ignored": cases[0x1C] == FAMILY06_DEFAULT,
    }


def verify_package_events(pe: PeImage) -> dict[str, Any]:
    """Confirm the 0x528..0x52c backpack event ids and their name strings."""
    events = []
    for event_id, name_va, expected in PACKAGE_EVENTS:
        name = pe.cstring(name_va).decode("ascii", "replace")
        events.append(
            {
                "event": f"0x{event_id:03x}",
                "name": name,
                "name_va": _hex(name_va),
                "name_matches": name == expected,
            }
        )
    raisers: dict[str, list[str]] = {}
    text, text_len = pe.span(".text")
    blob = pe.data[pe.offset(text) : pe.offset(text) + text_len]
    for event_id, _name_va, expected in PACKAGE_EVENTS:
        needle = b"\x68" + struct.pack("<I", event_id)
        hits: list[str] = []
        start = 0
        while True:
            found = blob.find(needle, start)
            if found < 0:
                break
            hits.append(_hex(text + found + 1))
            start = found + 1
        raisers[expected] = hits
    return {
        "events": events,
        "all_names_match": all(item["name_matches"] for item in events),
        "push_sites": raisers,
        "note": (
            "ege_Package_Clear (0x528) is raised from 0x10039ff0, the family-6 "
            "cmd 0x23 handler target; the purchase path itself raises none of these, "
            "which is why a bought item shows no backpack feedback yet"
        ),
    }


def verify_currency_enum(pe: PeImage) -> dict[str, Any]:
    rows = []
    for push_va, expected_value, name in MONEY_ENUM_ANCHORS:
        header = pe.read(push_va, 3)
        value = header[1]
        string_va = pe.dword(push_va + 3)
        decoded = pe.cstring(string_va).decode("ascii", "replace")
        rows.append(
            {
                "name": name,
                "push_va": _hex(push_va),
                "push_is_imm8": header[0] == 0x6A,
                "value": value,
                "value_matches": value == expected_value,
                "string_push_is_imm32": header[2] == 0x68,
                "string_va": _hex(string_va),
                "decoded_name": decoded,
                "decoded_matches": decoded == name,
            }
        )
    return {
        "registrations": rows,
        "all_verified": all(
            row["push_is_imm8"]
            and row["value_matches"]
            and row["string_push_is_imm32"]
            and row["decoded_matches"]
            for row in rows
        ),
        "mapping": {
            "1": "bind (蓝宝石 / eMoneyType_BlueStone, ege_Money_Refresh_Bind, 0x554)",
            "2": "unbind (钻石 / eMoneyType_Diamond, ege_Money_Refresh_Unbind, 0x553)",
            "3": "cash (游戏币/星币 / eMoneyType_Star, ege_Money_Refresh_Cash, 0x555)",
        },
        "caveat": (
            "only 1/2/3 exist and every ShopItem.tbl32 price uses currency 2 (unbind), "
            "so a shop purchase debits diamonds; the Star<->cash naming is matched to "
            "Shop.lua's Shop_GetMoneyIcon table {1=youxidaibi, 2=youxidaibi, 3=youxibi} "
            "and to ege_Money_Refresh_Cash, never observed on the wire"
        ),
    }


def load_tables(archive_dir: Path) -> tuple[dict[str, Any], ShopItemTable]:
    archive = PairedArchive(archive_dir / "Resource.data", archive_dir / "Data.index.txt")
    try:
        shop_hit = archive.read_by_name("ShopItem.tbl32")
        tab_hit = archive.read_by_name("ShopTab.tbl32")
        shop_rid = archive.read_by_name("Shop.lua")
        layout_rid = archive.read_by_name("Shop.layout")
    finally:
        archive.close()
    if shop_hit is None:
        raise SystemExit("ShopItem.tbl32 missing from the v3 archive")
    shop_record, _entry, shop_bytes = shop_hit
    shop = parse_tblx_rows(shop_bytes)
    table = ShopItemTable.from_tblx_rows(shop["rows"])
    tabblob: dict[str, Any] = {}
    if tab_hit is not None:
        tab_record, _tab_entry, tab_bytes = tab_hit
        tab = parse_tblx_rows(tab_bytes)
        tabblob = {
            "resource": "ShopTab.tbl32",
            "record_id": tab_record.record_id,
            "root_attributes": tab["root_attributes"],
            "row_size": tab["row_size"],
            "fields": tab["fields"],
            "rows": tab["rows"],
        }
    payload = {
        "archive": str(archive_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "ShopItem": {
            "resource": "ShopItem.tbl32",
            "record_id": shop_record.record_id,
            "root_attributes": shop["root_attributes"],
            "row_size": shop["row_size"],
            "fields": shop["fields"],
            "row_count": len(shop["rows"]),
            "price_field_format": "currency-type-price-duration-seconds, ';' separated",
        },
        "ShopTab": tabblob,
        "script_resources": {
            "Shop.lua": None if shop_rid is None else shop_rid[0].record_id,
            "Shop.layout": None if layout_rid is None else layout_rid[0].record_id,
        },
    }
    return payload, table


def decode_captures(table: ShopItemTable) -> list[dict[str, Any]]:
    decoded = []
    for capture in REAL_CAPTURES:
        raw = bytes.fromhex(capture["hex"])
        entry: dict[str, Any] = {
            "hex": capture["hex"],
            "length": len(raw),
            "where": capture["where"],
            "note": capture["note"],
        }
        try:
            purchase = decode_cart_purchase(raw)
        except ShopCodecError as exc:
            entry["decode_error"] = str(exc)
            decoded.append(entry)
            continue
        entry["reencoded_matches"] = encode_cart_purchase(purchase.lines) == raw
        entry["line_count_matches_length"] = (
            len(raw) == HEADER_SIZE + CART_LINE_SIZE * len(purchase.lines)
        )
        entry["decoded"] = purchase.to_dict()
        quoted = []
        for line in purchase.lines:
            try:
                quote = quote_cart_purchase(
                    type(purchase)(operation=purchase.operation, lines=(line,)), table
                )
            except ShopCodecError as exc:
                quoted.append({"line": line.to_dict(), "quote_error": str(exc)})
                continue
            quoted.append(quote.lines[0].to_dict())
        entry["quoted_from_table"] = quoted
        entry["all_lines_resolve"] = all("item_id" in item for item in quoted)
        decoded.append(entry)
    return decoded


def inventory_mapping(currency_verified: bool) -> dict[str, Any]:
    """Wire field -> server inventory coordinate mapping, with what is missing."""
    return {
        "wire_to_inventory": [
            {
                "wire": "(first_page_id, second_page_id, pos)",
                "meaning": "ShopItem.tbl32 primary key (shop id 1 is the outfit shop)",
                "inventory": "offer_id for InventoryStore.checkout",
            },
            {
                "wire": "count",
                "meaning": "quantity, 1 in every capture",
                "inventory": "CartLine.count",
            },
            {
                "wire": "duration_seconds",
                "meaning": "selected price option duration (604800 = 7d)",
                "inventory": "ShopOffer.duration_seconds after table validation",
            },
            {
                "wire": "currency",
                "meaning": "eMoneyType_* id; 2 = Diamond/unbind",
                "inventory": "wallet debit: cash / bind / unbind",
            },
            {
                "wire": "(absent)",
                "meaning": "no price and no item id are sent",
                "inventory": "ShopOffer.unit_price and item_id come from ShopItem.tbl32 only",
            },
            {
                "wire": "(absent)",
                "meaning": "no bag id, no slot index, no instance id",
                "inventory": (
                    "InventoryStore assigns instance_id/bag_id=1/slot; nothing on the "
                    "wire can pin them, so the S2C grant frame must carry them (gap)"
                ),
            },
        ],
        "currency_verified": currency_verified,
        "grant_quantity": "1 per cart line for stackable rows; ShopItem.needBind=1 for every row",
    }


def build_report(dll_path: Path = DEFAULT_DLL, archive_dir: Path = DEFAULT_ARCHIVE) -> dict[str, Any]:
    if not dll_path.is_file():
        raise SystemExit(f"missing {dll_path}")
    digest = sha256_of(dll_path)
    if digest != EXPECTED_DLL_SHA256:
        raise SystemExit(f"unexpected EngineCore.dll SHA256 {digest}")
    pe = PeImage(dll_path)

    dispatch = verify_dispatch_chain(pe)
    switch = family06_switch(pe)
    events = verify_package_events(pe)
    currency = verify_currency_enum(pe)
    tables, table = load_tables(archive_dir)
    captures = decode_captures(table)
    mapping = inventory_mapping(currency["all_verified"])

    purchase_commands = switch["handled_commands"]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_shop_protocol.py",
        "codec": "server/myhero_shop_codec.py",
        "dll": {
            "path": str(dll_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": digest,
            "size": dll_path.stat().st_size,
            "image_base": _hex(pe.image_base),
        },
        "dispatch": dispatch,
        "family_06_s2c_switch": switch,
        "package_events": events,
        "currency_enum": currency,
        "shop_tables": tables,
        "captures": captures,
        "inventory_mapping": mapping,
        "closed": {
            "c2s": [
                {
                    "family": "0x06",
                    "command": f"0x{CMD_CART_PURCHASE:02x}",
                    "name": "cart purchase request",
                    "length": "5 + 10 * count",
                    "fields": [
                        "u8 family",
                        "u8 command",
                        "u8 operation (0x01)",
                        "u16 le line_count",
                        "line[10]: u8 first_page_id, u8 second_page_id, u8 pos, "
                        "u16 le count, u32 le duration_seconds, u8 currency",
                    ],
                }
            ],
            "s2c": [
                {
                    "family": "0x15",
                    "commands": ["0x00", "0x01", "0x02", "0x03"],
                    "name": "wallet balance refresh",
                    "note": "already implemented in server/myhero_money_codec.py",
                }
            ],
            "tables": ["ShopItem.tbl32", "ShopTab.tbl32"],
        },
        "gaps": [
            {
                "id": "no_shop_s2c_exists",
                "detail": (
                    "family 0x06 cmd 0x1b and 0x1c both resolve to the default case "
                    f"{switch['default_case']} of {switch['handler']}: the client raises "
                    "no event and shows no UI, so a 061c reply is silent. There is no "
                    "purchase success/failure S2C to implement."
                ),
                "impact": "root must not reply 061c; feedback has to come from money + package frames",
            },
            {
                "id": "package_grant_layout_unclosed",
                "detail": (
                    "the item entry layout of the family-6 S2C commands that raise "
                    "ege_Package_Clear/Create/AddOneItem/UpdateOneItem/DelOneItem "
                    "(0x528..0x52c) is not yet decoded; only the handlers that raise "
                    "them are located"
                ),
                "impact": (
                    "a purchase can debit money and refresh the wallet, but the bought "
                    "item cannot yet be shown in the backpack"
                ),
            },
            {
                "id": "instance_and_slot_not_on_wire",
                "detail": "no bag id, slot index, or instance id exists in any captured shop frame",
                "impact": "instance id must be minted server-side and echoed by the grant frame (blocked by the gap above)",
            },
            {
                "id": "cmd_0x1e_unclosed",
                "detail": "only 3-byte samples (061e01, 061e06) of family 6 cmd 0x1e exist; cart add/remove is unknown",
                "impact": "cart mutations before the purchase cannot be validated yet",
            },
            {
                "id": "failure_notice_unverified",
                "detail": (
                    "family 6 cmd 0x2f reaches 0x1003d720, which raises event 0x46a with a "
                    "u16 message id; that is the only client-accepted frame that can carry "
                    "a 'purchase failed' toast, but its u8/u16 field order and the message "
                    "table ids are not yet proven"
                ),
                "impact": "no verified way to tell the player why a purchase was refused",
            },
        ],
        "next_static_steps": [
            {
                "target": purchase_commands,
                "why": "candidate package-sync handlers; find which one writes an item entry",
            },
            {
                "target": _hex(0x10039FF0),
                "why": "raises ege_Package_Clear (0x528) then switches on a 6-way item type",
            },
            {
                "target": "0x10082fc0 case 0x2f -> 0x1003d720 -> event 0x46a",
                "why": (
                    "the only client-accepted family-6 S2C that reads a u16 message id "
                    "(push u16 [ebx+3], push u8 [ebx+2]); the probable purchase-failure "
                    "toast, field order and message table still unverified"
                ),
            },
        ],
        "server_contract": {
            "decode": "server.myhero_shop_codec.decode_cart_purchase(raw) -> CartPurchase",
            "authoritative_quote": (
                "ShopItemTable.from_tblx_rows(...) then quote_cart_purchase(...); item id, "
                "unit price and duration come from ShopItem.tbl32, never from the client"
            ),
            "reject": [
                "family != 0x06 or command != 0x1b or operation != 0x01",
                "length != 5 + 10 * declared line count",
                "count == 0 on any line",
                "offer key absent from shop 1 of ShopItem.tbl32",
                "currency/duration pair absent from that row's price options",
                "the same offer key twice in one cart",
            ],
            "do_not": [
                "do not reply 06 1b or 06 1c as a purchase acknowledgement (both ignored)",
                "do not bill from any client-supplied price; none is on the wire",
                "do not grant an item without also refreshing the backpack (gap)",
            ],
            "example": {
                "frame": REAL_CAPTURES[2]["hex"],
                "resolves_to": [
                    {
                        "offer": item["offer_key"],
                        "item_id": item["item_id"],
                        "unit_price": item["unit_price"],
                    }
                    for item in captures[2]["quoted_from_table"]
                    if "item_id" in item
                ],
                "wallet_debit": {
                    "currency": captures[2]["quoted_from_table"][0].get("currency_name"),
                    "total": sum(
                        item.get("total_price", 0)
                        for item in captures[2]["quoted_from_table"]
                    ),
                    "duration_seconds": captures[2]["quoted_from_table"][0].get(
                        "duration_seconds"
                    ),
                    "count_per_line": 1,
                },
            },
        },
    }
    report["verification"] = {
        "dll_sha256_ok": True,
        "dispatch_chain_ok": bool(
            dispatch["family_06_stub_matches_push"]
            and dispatch["push_event_is_0x0c76"]
            and dispatch["mainlogic_event_case_is_0x100236cb"]
            and dispatch["vtable_slot_is_plus_0x30"]
            and dispatch["all_vtables_share_0x10082fc0"]
        ),
        "cmd_0x1b_ignored_by_client": switch["cmd_0x1b_is_ignored"],
        "cmd_0x1c_ignored_by_client": switch["cmd_0x1c_is_ignored"],
        "package_event_names_ok": events["all_names_match"],
        "currency_enum_ok": currency["all_verified"],
        "shopitem_rows": len(table),
        "captures_reencode_ok": all(item.get("reencoded_matches") for item in captures),
        "captures_resolve_to_table": all(item.get("all_lines_resolve") for item in captures),
    }
    report["expected_absent"] = {
        "client_s2c_handler_for_0x1b": is_client_handled_s2c(0x1B),
        "client_s2c_handler_for_0x1c": is_client_handled_s2c(0x1C),
    }
    return report


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = build_report(args.dll, args.archive)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    checks = report["verification"]
    print(f"report -> {args.report}")
    print(
        "verify: dispatch={dispatch} 0x1b_ignored={b} 0x1c_ignored={c} "
        "events={e} currency={cur} rows={rows} captures={cap}".format(
            dispatch=checks["dispatch_chain_ok"],
            b=checks["cmd_0x1b_ignored_by_client"],
            c=checks["cmd_0x1c_ignored_by_client"],
            e=checks["package_event_names_ok"],
            cur=checks["currency_enum_ok"],
            rows=checks["shopitem_rows"],
            cap=checks["captures_reencode_ok"] and checks["captures_resolve_to_table"],
        )
    )
    ok = all(value for value in checks.values() if isinstance(value, bool)) and not any(
        value for value in report["expected_absent"].values()
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
