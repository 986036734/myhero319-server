"""MyHero shop notice frame codec (family ``0x06`` command ``0x2f``).

Pure-data module: stdlib only, no file, socket, or database access. Every wire
offset and width below is byte-anchored in the legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-checked by ``tools/recover_myhero_shop_notice``.

Verified handler (``0x10082fc0`` family-6 switch, case ``0x2f`` -> ``0x10083017``)
--------------------------------------------------------------------------------
::

    10083017  e8 d4 50 fb ff        call   0x100380f0        ; payload object
    1008301c  0f b7 4b 03           movzx  ecx, word ptr [ebx+3]   ; u16 LE
    10083020  0f b6 53 02           movzx  edx, byte ptr [ebx+2]   ; u8
    10083024  51                    push   ecx
    10083025  52                    push   edx
    10083026  e8 f5 a6 fb ff        call   0x1003d720
    1008302b  e9 fe 04 00 00        jmp    0x1008352e        ; default/ignore tail

Only bytes ``+2``, ``+3`` and ``+4`` of the frame are consumed and the handler
returns straight into the shared "ignored" tail, so the frame is exactly five
bytes: no length prefix, no trailing payload, no other field.

What the two fields mean (callee ``0x1003d720``)
-----------------------------------------------
::

    1003d76e  call 0x103344a0       ; singleton at [0x10985cd4]
    1003d775  mov  edx, [edx+1c]    ; bus vtable slot +0x1c
    1003d77d  68 6a 04 00 00        push 0x46a          ; raise internal event 0x46a
    1003d782  8b c8                 mov  ecx, eax
    1003d784  ff d2                 call edx            ; no payload is pushed
    1003d786  0f b7 44 24 68        movzx eax, word ptr [esp+68]   ; arg2 = u16
    1003d78b  50                    push eax
    1003d795  6a 0d                 push 0xd            ; literal length 13
    1003d7a1  68 d8 d4 85 10        push 0x1085d4d8     ; "tableItemBase"
    1003d7a9  e8 02 8d fc ff        call 0x100064b0     ; std::string name
    1003d7b2  8b 11                 mov  edx, [ecx]
    1003d7b4  8b 42 08              mov  eax, [edx+8]   ; table service vtable +8
    1003d7b7  ff d0                 call eax            ; find("tableItemBase", u16)
    1003d7bc  3b c3                 cmp  eax, ebx       ; row == null -> skip UI
    1003d7f5  0f b6 44 24 64        movzx eax, byte ptr [esp+64]   ; arg1 = u8
    1003d7fa  83 e8 01              sub  eax, 1         ; u8 == 1 -> 0x1003d81f
    1003d7ff  83 e8 02              sub  eax, 2         ; u8 == 3 -> 0x1003d804
    1003d802  75 3d                 jne  0x1003d841     ; any other value: default

So:

* ``[+2]`` u8 is **not** a business code and **not** an item/currency type: it
  is a three-way display selector (literal ``1`` and ``3`` branches, everything
  else falls into one default branch). ``0``, ``2`` and ``>=4`` are unclosed.
* ``[+3..+4]`` u16 LE is a **``tableItemBase`` row id**, resolved through the
  data-table service by the literal name ``"tableItemBase"`` (13 chars, VA
  ``0x1085d4d8``). It is *not* a ``SystemMessageStringInfo.ID``: the only table
  name built on this path is ``tableItemBase``.

Consequence for failure feedback
--------------------------------
``SystemMessageStringInfo.tbl32`` (v3 archive record id ``3964``, 354 rows,
fields ``ID``/``SystemMessageText``/``ShowPosition``/``MessageBandID``) is the
real message table, and ``ShowPosition`` values such as ``"2;3"`` or ``"4"``
behave like display channels -- but **no closed S2C frame feeds a message id
into it**. Sending a message id through ``06 2f`` would look up an item-base
row with that number (usually a null row, i.e. silence; otherwise the wrong
item), which is why ``encode_system_message_notice`` refuses instead of
guessing. ``ShowPosition`` is a display-channel set, never a business code, and
this module never reports a purchase as successful.

Nothing here debits a wallet, grants an item, or acknowledges a purchase; that
stays with ``server.myhero_shop_codec`` / ``server.myhero_money_codec``.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Final

FAMILY: Final = 0x06
COMMAND: Final = 0x2F
FRAME_LENGTH: Final = 5

#: Byte anchors of the verified handler, used by the recovery tool and the tests.
ANCHOR_HANDLER_HEX: Final = "e8d450fbff0fb74b030fb653025152e8f5a6fbffe9fe040000"
ANCHOR_CALLEE_RAISE_HEX: Final = "686a0400008bc8ffd2"
ANCHOR_TABLE_NAME_VA: Final = 0x1085D4D8
ANCHOR_TABLE_NAME: Final = "tableItemBase"

#: ``[+2]`` values that have an explicit branch in ``0x1003d720``.
HANDLED_CHANNELS: Final = (1, 3)

#: ``tableItemBase`` ids are u16; ``0`` is the null row and never displays.
MIN_ITEM_BASE_ID: Final = 1
MAX_ITEM_BASE_ID: Final = 0xFFFF


class ShopNoticeCodecError(ValueError):
    """Base error for this codec."""


class ShopNoticeUnavailable(ShopNoticeCodecError):
    """The requested notice has no closed wire representation."""


@dataclass(frozen=True)
class ShopNoticeFrame:
    """A five-byte ``06 2f`` item-base notice.

    ``channel`` is the display selector read from ``[+2]``; ``item_base_id`` is
    the ``tableItemBase`` row id read from ``[+3..+4]``. This frame shows an
    item-base entry, it does not carry free text and it is not a purchase ack.
    """

    channel: int
    item_base_id: int

    def to_bytes(self) -> bytes:
        return encode_shop_notice(self.channel, self.item_base_id)


def _check_channel(channel: int) -> int:
    if not isinstance(channel, int) or isinstance(channel, bool):
        raise ShopNoticeCodecError(f"channel must be int, got {type(channel).__name__}")
    if channel not in HANDLED_CHANNELS:
        raise ShopNoticeUnavailable(
            f"channel {channel} has no branch in 0x1003d720; only "
            f"{list(HANDLED_CHANNELS)} are closed (others fall into the default tail)"
        )
    return channel


def _check_item_base_id(item_base_id: int) -> int:
    if not isinstance(item_base_id, int) or isinstance(item_base_id, bool):
        raise ShopNoticeCodecError(
            f"item_base_id must be int, got {type(item_base_id).__name__}"
        )
    if not MIN_ITEM_BASE_ID <= item_base_id <= MAX_ITEM_BASE_ID:
        raise ShopNoticeCodecError(
            f"item_base_id {item_base_id} outside {MIN_ITEM_BASE_ID}..{MAX_ITEM_BASE_ID}"
        )
    return item_base_id


def encode_shop_notice(channel: int, item_base_id: int) -> bytes:
    """Encode ``06 2f <u8 channel> <u16 le item_base_id>`` (exactly five bytes)."""

    channel = _check_channel(channel)
    item_base_id = _check_item_base_id(item_base_id)
    return struct.pack("<BBBH", FAMILY, COMMAND, channel, item_base_id)


def decode_shop_notice(raw: bytes) -> ShopNoticeFrame:
    """Decode and strictly validate a ``06 2f`` frame."""

    if not isinstance(raw, (bytes, bytearray)):
        raise ShopNoticeCodecError(f"raw must be bytes, got {type(raw).__name__}")
    raw = bytes(raw)
    if len(raw) != FRAME_LENGTH:
        raise ShopNoticeCodecError(
            f"frame is {len(raw)} bytes, expected exactly {FRAME_LENGTH}"
        )
    family, command, channel, item_base_id = struct.unpack("<BBBH", raw)
    if family != FAMILY:
        raise ShopNoticeCodecError(f"family 0x{family:02x}, expected 0x{FAMILY:02x}")
    if command != COMMAND:
        raise ShopNoticeCodecError(f"command 0x{command:02x}, expected 0x{COMMAND:02x}")
    _check_channel(channel)
    return ShopNoticeFrame(channel=channel, item_base_id=_check_item_base_id(item_base_id))


# ---------------------------------------------------------------------------
# Verified SystemMessageStringInfo rows (read-only data, v3 archive).
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MessageString:
    """One ``SystemMessageStringInfo.tbl32`` row, as read from the v3 archive."""

    message_id: int
    text: str
    show_position: str
    band_id: int

    @property
    def placeholders(self) -> tuple[str, ...]:
        return tuple(sorted(set(re.findall(r"<p\d+>", self.text, re.IGNORECASE))))

    @property
    def is_parametrized(self) -> bool:
        return bool(self.placeholders) or "%" in self.text


#: Rows relevant to shop refusals, copied verbatim from the table. None of them
#: has a closed wire path; they are recorded so a future codec can be checked
#: against the real text instead of an invented one.
VERIFIED_MESSAGES: Final[dict[int, MessageString]] = {
    30: MessageString(30, "金钱不足，无法发送邮件", "2;3", 9998),
    54: MessageString(54, "您的包裹空间不足，请及时清理。", "2;3", 9998),
    75: MessageString(75, "星星不足，无法开启包裹", "2;3", 9998),
    187: MessageString(187, "购买道具成功！", "2", 9998),
    198: MessageString(198, "  购物车已满!", "2", 9998),
}

#: The three refusal classes the shop needs, mapped to the verified text (if any)
#: and to why it cannot be sent today.
SHOP_REFUSALS: Final[dict[str, dict[str, object]]] = {
    "balance": {
        "label": "余额不足",
        "message_id": None,
        "verified_text": None,
        "reason": (
            "no generic shop balance string exists; 30 is mail-scoped "
            "('金钱不足，无法发送邮件') and 75 is mystery-box-scoped "
            "('星星不足，无法开启包裹'), so sending either would misreport the cause"
        ),
    },
    "bag_full": {
        "label": "背包已满",
        "message_id": None,
        "verified_text": VERIFIED_MESSAGES[54].text,
        "candidate_id": 54,
        "reason": (
            "the text exists and needs no parameters (54 '您的包裹空间不足，请及时清理。', "
            "ShowPosition '2;3'), but no closed S2C frame carries a message id into "
            "SystemMessageStringInfo; 06 2f resolves its u16 against tableItemBase"
        ),
    },
    "unavailable": {
        "label": "商品/购买暂不可用",
        "message_id": None,
        "verified_text": None,
        "reason": "no matching row exists in SystemMessageStringInfo.tbl32 (354 rows scanned)",
    },
}


def encode_system_message_notice(message: MessageString | int) -> bytes:
    """Refuse to encode a ``SystemMessageStringInfo`` id.

    Kept as an explicit failure so no caller can mistake ``06 2f`` for a message
    channel: the u16 on that frame is a ``tableItemBase`` row id.
    """

    message_id = message if isinstance(message, int) else message.message_id
    raise ShopNoticeUnavailable(
        f"message id {message_id} has no closed wire path: 06 2f resolves its u16 "
        f"against '{ANCHOR_TABLE_NAME}', not SystemMessageStringInfo"
    )


def assert_sendable_text(text: str) -> None:
    """Reject text with format parameters or placeholders.

    A parameterized string sent without its arguments makes the client read
    argument slots that were never written, so this guard is intentionally
    strict about ``<pN>`` and printf-style placeholders.
    """

    if re.search(r"<p\d+>", text, re.IGNORECASE) or "%" in text:
        raise ShopNoticeCodecError(f"text requires format arguments: {text!r}")


__all__ = [
    "ANCHOR_CALLEE_RAISE_HEX",
    "ANCHOR_HANDLER_HEX",
    "ANCHOR_TABLE_NAME",
    "ANCHOR_TABLE_NAME_VA",
    "COMMAND",
    "FAMILY",
    "FRAME_LENGTH",
    "HANDLED_CHANNELS",
    "MAX_ITEM_BASE_ID",
    "MIN_ITEM_BASE_ID",
    "MessageString",
    "SHOP_REFUSALS",
    "ShopNoticeCodecError",
    "ShopNoticeFrame",
    "ShopNoticeUnavailable",
    "VERIFIED_MESSAGES",
    "assert_sendable_text",
    "decode_shop_notice",
    "encode_shop_notice",
    "encode_system_message_notice",
]
