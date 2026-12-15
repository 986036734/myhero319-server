"""Pure-stdlib codec for MyHero (2013) outer-loop protocols:
- Family 0x05: Chat / System Broadcast (C2S 05/03, S2C 05/01, S2C 05/05)
- Family 0x06: Bag / PackageOpen / MagicBox C2S (06/05, 06/08, 06/21, 06/22, 06/31)
- Family 0x12: Mail S2C notifications (12/0a, 12/0b, 12/0c)
- Family 0x16: Quest C2S/S2C (C2S 16/06, 16/0c; S2C 16/03 protobuf wrapper)
- Family 0x18: Newbie Guide C2S/S2C (C2S 18/10; S2C 18/16, 18/17, 18/1a, 18/1b)

Every wire offset, width, length, and event ID below is statically verified
against legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_stage4_protocols.py``.
Fields without proven game-level semantics keep neutral names and round-trip
byte-exact.

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

FAMILY_CHAT: Final[int] = 0x05
FAMILY_ITEM_BAG: Final[int] = 0x06
FAMILY_MAIL: Final[int] = 0x12
FAMILY_QUEST: Final[int] = 0x16
FAMILY_GUIDE: Final[int] = 0x18

# Family 0x05 (Chat)
S2C_CHAT_SYSTEM: Final[int] = 0x01             # 6 + N B:  0x1005390a
C2S_CHAT_SEND: Final[int] = 0x03               # 5 + N B:  0x10054626
C2S_CHAT_PRIVATE: Final[int] = 0x04            # 36 + N B: 0x10054a9d
S2C_CHAT_CHANNEL_MSG: Final[int] = 0x05        # 42 + N B: 0x100537ee
S2C_CHAT_PRIVATE_RECV: Final[int] = 0x06       # 41 + N B: 0x1005357f
S2C_CHAT_PRIVATE_SENT: Final[int] = 0x0B       # 41 + N B: 0x100536c9
CHAT_SENDER_NAME_SIZE: Final[int] = 32

# Family 0x06 (Bag / PackageOpen / MagicBox)
C2S_BAG_OP_0605: Final[int] = 0x05             # 10B: 0x10038e77
C2S_BAG_OP_0608: Final[int] = 0x08             # 13B: 0x10039005
C2S_BAG_OP_0621: Final[int] = 0x21             #  8B: 0x10038eea
C2S_PACKAGE_OPEN_CELL: Final[int] = 0x22       #  4B: 0x1003ba85
C2S_MAGICBOX_OP_0631: Final[int] = 0x31        # 10B: 0x100602d7

# Family 0x12 (Mail)
S2C_MAIL_EVENT_1148: Final[int] = 0x0A         # 2B: 0x100837b4 -> event 0x1148
S2C_MAIL_STATE_OFF: Final[int] = 0x0B          # 2B: 0x100837d3 -> event 0x119c(0)
S2C_MAIL_STATE_ON: Final[int] = 0x0C           # 2B: 0x100837dc -> event 0x119c(1)

# Family 0x16 (Quest)
S2C_QUEST_LIST_PB: Final[int] = 0x03           # 4 + N B: 0x10092dda (u16 pb_len + pb)
C2S_QUEST_ACTION: Final[int] = 0x06            # 5B: 0x10085622 (u16 quest_id, u8 flag)
C2S_QUEST_LIST_REQ: Final[int] = 0x0C          # 2B: 0x100917cf

# Family 0x18 (Newbie Guide)
C2S_GUIDE_SELECT_MODE: Final[int] = 0x10       # 3B: 0x10024120 (u8 mode in {1, 2})
S2C_GUIDE_NOTICE_16: Final[int] = 0x16         # 6B: 0x100b8d4a -> ege_UI_ShowGuideNotice (0x10b1)
S2C_GUIDE_NOTICE_17: Final[int] = 0x17         # 6B: 0x100b8d8f -> ege_UI_ShowGuideNotice (0x10b1)
S2C_GUIDE_CENTER_NOTICE: Final[int] = 0x1A     # 6B: 0x100b8e26 -> ege_UI_ShowGuideCenterNotice (0x10b3)
S2C_GUIDE_FLAG: Final[int] = 0x1B              # 3B: 0x100b8e46 (u8 flag)

EVENT_SHOW_GUIDE_NOTICE: Final[int] = 0x10B1
EVENT_SHOW_GUIDE_CENTER_NOTICE: Final[int] = 0x10B3


class OuterLoopCodecError(ValueError):
    """Raised on malformed frame length, opcode, encoding, or out-of-range field."""


def _check_u8(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFF):
        raise OuterLoopCodecError(f"{name} must be u8 int, got {val!r}")
    return val


def _check_u16(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFF):
        raise OuterLoopCodecError(f"{name} must be u16 int, got {val!r}")
    return val


def _check_u32(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFFFFFF):
        raise OuterLoopCodecError(f"{name} must be u32 int, got {val!r}")
    return val


def _check_hdr(raw: bytes, fam: int, cmd: int, exact_len: int | None = None, min_len: int = 2) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise OuterLoopCodecError(f"frame must be bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if exact_len is not None and len(data) != exact_len:
        raise OuterLoopCodecError(f"{fam:02x}/{cmd:02x} requires exact {exact_len}B, got {len(data)}B")
    if len(data) < min_len:
        raise OuterLoopCodecError(f"{fam:02x}/{cmd:02x} requires >= {min_len}B, got {len(data)}B")
    if data[0] != fam or data[1] != cmd:
        raise OuterLoopCodecError(f"expected {fam:02x}/{cmd:02x}, got {data[0]:02x}/{data[1]:02x}")
    return data


def _encode_fixed_utf8(text: str, size: int) -> bytes:
    if not isinstance(text, str) or "\x00" in text:
        raise OuterLoopCodecError("fixed UTF-8 text must be str without NUL")
    raw = text.encode("utf-8")
    if len(raw) >= size:
        raise OuterLoopCodecError(f"UTF-8 text ({len(raw)}B) exceeds {size - 1}B + NUL capacity")
    return raw + b"\x00" * (size - len(raw))


def _decode_fixed_utf8(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    chunk = raw if nul < 0 else raw[:nul]
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OuterLoopCodecError(f"invalid UTF-8 field: {exc}") from exc


# ---------------------------------------------------------------------------
# Family 0x05: Chat
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ChatSendRequest:
    """C2S ``05/03`` (``5 + msg_len`` B): ``[05, 03, u8 channel, u16_le msg_len, bytes utf8_nul]`` (``0x10054626``)."""

    channel: int
    message: str

    def encode(self) -> bytes:
        if not isinstance(self.message, str) or "\x00" in self.message:
            raise OuterLoopCodecError("message must be str without embedded NUL")
        msg_bytes = self.message.encode("utf-8") + b"\x00"
        return struct.pack(
            "<BBBH",
            FAMILY_CHAT,
            C2S_CHAT_SEND,
            _check_u8("channel", self.channel),
            _check_u16("msg_len", len(msg_bytes)),
        ) + msg_bytes

    @classmethod
    def decode(cls, raw: bytes) -> "ChatSendRequest":
        data = _check_hdr(raw, FAMILY_CHAT, C2S_CHAT_SEND, min_len=5)
        _, _, ch, msg_len = struct.unpack_from("<BBBH", data, 0)
        if len(data) != 5 + msg_len:
            raise OuterLoopCodecError(f"05/03 msg_len={msg_len} requires {5 + msg_len}B, got {len(data)}B")
        payload = data[5:]
        nul = payload.find(b"\x00")
        chunk = payload if nul < 0 else payload[:nul]
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OuterLoopCodecError(f"05/03 message is not valid UTF-8: {exc}") from exc
        return cls(channel=ch, message=text)


@dataclass(frozen=True)
class ChatSystemMessage:
    """S2C ``05/01`` (``6 + msg_len`` B): ``[05, 01, u8 pad_02, u8 flag_03, u16_le msg_len, bytes utf8]`` (``0x1005390a``)."""

    message: str
    flag_03: int = 0
    pad_02: int = 0

    def encode(self) -> bytes:
        if not isinstance(self.message, str):
            raise OuterLoopCodecError("message must be str")
        msg_bytes = self.message.encode("utf-8")
        return struct.pack(
            "<BBBBH",
            FAMILY_CHAT,
            S2C_CHAT_SYSTEM,
            _check_u8("pad_02", self.pad_02),
            _check_u8("flag_03", self.flag_03),
            _check_u16("msg_len", len(msg_bytes)),
        ) + msg_bytes

    @classmethod
    def decode(cls, raw: bytes) -> "ChatSystemMessage":
        data = _check_hdr(raw, FAMILY_CHAT, S2C_CHAT_SYSTEM, min_len=6)
        _, _, pad02, flag03, msg_len = struct.unpack_from("<BBBBH", data, 0)
        if len(data) != 6 + msg_len:
            raise OuterLoopCodecError(f"05/01 msg_len={msg_len} requires {6 + msg_len}B, got {len(data)}B")
        try:
            text = data[6:].rstrip(b"\x00").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OuterLoopCodecError(f"05/01 message is not valid UTF-8: {exc}") from exc
        return cls(message=text, flag_03=flag03, pad_02=pad02)


@dataclass(frozen=True)
class ChatChannelBroadcast:
    """S2C ``05/05`` (``42 + msg_len`` B): channel chat broadcast (``0x100537ee``).

    Offsets proven at ``0x100537ee..0x10053b10``:
    - ``[2]``      u8     ``channel``
    - ``[3..6]``   u32 LE ``sender_id``
    - ``[7..38]``  char[32] UTF-8 ``sender_name``
    - ``[39]``     u8     ``flags_u8`` (bit0 & bit1 read at ``0x100538b2..0x100538d3``)
    - ``[40..41]`` u16 LE ``msg_len``
    - ``[42..]``   bytes  UTF-8 message (decoded via ``0x1002e420``)
    """

    channel: int
    sender_id: int
    sender_name: str
    message: str
    flags_u8: int = 0

    def encode(self) -> bytes:
        if not isinstance(self.message, str):
            raise OuterLoopCodecError("message must be str")
        msg_bytes = self.message.encode("utf-8")
        return (
            struct.pack(
                "<BBBI",
                FAMILY_CHAT,
                S2C_CHAT_CHANNEL_MSG,
                _check_u8("channel", self.channel),
                _check_u32("sender_id", self.sender_id),
            )
            + _encode_fixed_utf8(self.sender_name, CHAT_SENDER_NAME_SIZE)
            + struct.pack("<BH", _check_u8("flags_u8", self.flags_u8), _check_u16("msg_len", len(msg_bytes)))
            + msg_bytes
        )

    @classmethod
    def decode(cls, raw: bytes) -> "ChatChannelBroadcast":
        data = _check_hdr(raw, FAMILY_CHAT, S2C_CHAT_CHANNEL_MSG, min_len=42)
        _, _, ch, sid = struct.unpack_from("<BBBI", data, 0)
        name = _decode_fixed_utf8(data[7:39])
        flags, msg_len = struct.unpack_from("<BH", data, 39)
        if len(data) != 42 + msg_len:
            raise OuterLoopCodecError(f"05/05 msg_len={msg_len} requires {42 + msg_len}B, got {len(data)}B")
        try:
            text = data[42:].rstrip(b"\x00").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OuterLoopCodecError(f"05/05 message is not valid UTF-8: {exc}") from exc
        return cls(channel=ch, sender_id=sid, sender_name=name, message=text, flags_u8=flags)


@dataclass(frozen=True)
class ChatPrivateSendRequest:
    """C2S ``05/04`` (``36 + msg_len`` B): private chat (``0x10054a9d..0x10054b4f``).

    Layout: ``[05, 04, char[32] target_name, u16_le msg_len, bytes utf8_nul]``.
    """

    target_name: str
    message: str

    def encode(self) -> bytes:
        if not isinstance(self.message, str) or "\x00" in self.message:
            raise OuterLoopCodecError("message must be str without embedded NUL")
        msg_bytes = self.message.encode("utf-8") + b"\x00"
        return (
            bytes((FAMILY_CHAT, C2S_CHAT_PRIVATE))
            + _encode_fixed_utf8(self.target_name, CHAT_SENDER_NAME_SIZE)
            + struct.pack("<H", _check_u16("msg_len", len(msg_bytes)))
            + msg_bytes
        )

    @classmethod
    def decode(cls, raw: bytes) -> "ChatPrivateSendRequest":
        data = _check_hdr(raw, FAMILY_CHAT, C2S_CHAT_PRIVATE, min_len=36)
        target_name = _decode_fixed_utf8(data[2:34])
        msg_len = struct.unpack_from("<H", data, 34)[0]
        if len(data) != 36 + msg_len:
            raise OuterLoopCodecError(f"05/04 msg_len={msg_len} requires {36 + msg_len}B, got {len(data)}B")
        payload = data[36:]
        nul = payload.find(b"\x00")
        chunk = payload if nul < 0 else payload[:nul]
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OuterLoopCodecError(f"05/04 message is not valid UTF-8: {exc}") from exc
        return cls(target_name=target_name, message=text)


@dataclass(frozen=True)
class ChatPrivateMessage:
    """S2C ``05/06`` (received) or ``05/0b`` (sent echo), ``41 + msg_len`` B.

    Proven at ``0x1005357f`` (``05/06``, dir=2) and ``0x100536c9`` (``05/0b``, dir=1):
    - ``[2..5]``   u32 LE   ``peer_id``
    - ``[6..37]``  char[32] UTF-8 ``peer_name``
    - ``[38]``     u8       ``flags_u8``
    - ``[39..40]`` u16 LE   ``msg_len``
    - ``[41..]``   bytes    UTF-8 message
    """

    command: int
    peer_id: int
    peer_name: str
    message: str
    flags_u8: int = 0

    def encode(self) -> bytes:
        if self.command not in (S2C_CHAT_PRIVATE_RECV, S2C_CHAT_PRIVATE_SENT):
            raise OuterLoopCodecError(f"private chat S2C command must be 0x06 or 0x0b, got 0x{self.command:02x}")
        if not isinstance(self.message, str):
            raise OuterLoopCodecError("message must be str")
        msg_bytes = self.message.encode("utf-8")
        return (
            struct.pack("<BBI", FAMILY_CHAT, self.command, _check_u32("peer_id", self.peer_id))
            + _encode_fixed_utf8(self.peer_name, CHAT_SENDER_NAME_SIZE)
            + struct.pack("<BH", _check_u8("flags_u8", self.flags_u8), _check_u16("msg_len", len(msg_bytes)))
            + msg_bytes
        )

    @classmethod
    def decode(cls, raw: bytes) -> "ChatPrivateMessage":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) < 41 or raw[0] != FAMILY_CHAT:
            raise OuterLoopCodecError("private chat S2C requires >= 41B family 0x05")
        cmd = raw[1]
        if cmd not in (S2C_CHAT_PRIVATE_RECV, S2C_CHAT_PRIVATE_SENT):
            raise OuterLoopCodecError(f"expected 05/06 or 05/0b, got 05/{cmd:02x}")
        data = bytes(raw)
        peer_id = struct.unpack_from("<I", data, 2)[0]
        peer_name = _decode_fixed_utf8(data[6:38])
        flags, msg_len = struct.unpack_from("<BH", data, 38)
        if len(data) != 41 + msg_len:
            raise OuterLoopCodecError(f"05/{cmd:02x} msg_len={msg_len} requires {41 + msg_len}B, got {len(data)}B")
        try:
            text = data[41:].rstrip(b"\x00").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OuterLoopCodecError(f"05/{cmd:02x} message is not valid UTF-8: {exc}") from exc
        return cls(command=cmd, peer_id=peer_id, peer_name=peer_name, message=text, flags_u8=flags)


# ---------------------------------------------------------------------------
# Family 0x06: Bag / PackageOpen / MagicBox C2S
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BagOp0605Request:
    """C2S ``06/05`` (10B): ``[06, 05, u32_le u32_02, u32_le u32_06]`` (``0x10038e77``, ``u16`` at +8 overwritten inside 10B frame)."""

    u32_02: int
    u16_06: int
    u16_08: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIHH",
            FAMILY_ITEM_BAG,
            C2S_BAG_OP_0605,
            _check_u32("u32_02", self.u32_02),
            _check_u16("u16_06", self.u16_06),
            _check_u16("u16_08", self.u16_08),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "BagOp0605Request":
        data = _check_hdr(raw, FAMILY_ITEM_BAG, C2S_BAG_OP_0605, exact_len=10)
        _, _, a, b, c = struct.unpack("<BBIHH", data)
        return cls(u32_02=a, u16_06=b, u16_08=c)


@dataclass(frozen=True)
class BagOp0608Request:
    """C2S ``06/08`` (13B): ``[06, 08, u32_le u32_02, u32_le u32_06, u16_le u16_0a, u8 u8_0c]`` (``0x10039005``)."""

    u32_02: int
    u32_06: int
    u16_0a: int
    u8_0c: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIHB",
            FAMILY_ITEM_BAG,
            C2S_BAG_OP_0608,
            _check_u32("u32_02", self.u32_02),
            _check_u32("u32_06", self.u32_06),
            _check_u16("u16_0a", self.u16_0a),
            _check_u8("u8_0c", self.u8_0c),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "BagOp0608Request":
        data = _check_hdr(raw, FAMILY_ITEM_BAG, C2S_BAG_OP_0608, exact_len=13)
        _, _, a, b, c, d = struct.unpack("<BBIIHB", data)
        return cls(u32_02=a, u32_06=b, u16_0a=c, u8_0c=d)


@dataclass(frozen=True)
class BagOp0621Request:
    """C2S ``06/21`` (8B): ``[06, 21, u32_le u32_02, u16_le u16_06]`` (``0x10038eea``)."""

    u32_02: int
    u16_06: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIH",
            FAMILY_ITEM_BAG,
            C2S_BAG_OP_0621,
            _check_u32("u32_02", self.u32_02),
            _check_u16("u16_06", self.u16_06),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "BagOp0621Request":
        data = _check_hdr(raw, FAMILY_ITEM_BAG, C2S_BAG_OP_0621, exact_len=8)
        _, _, a, b = struct.unpack("<BBIH", data)
        return cls(u32_02=a, u16_06=b)


@dataclass(frozen=True)
class PackageOpenCellRequest:
    """C2S ``06/22`` (4B): ``[06, 22, u8 bag_type, u8 target_cell]`` (``0x1003ba85``)."""

    bag_type: int
    target_cell: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBB",
            FAMILY_ITEM_BAG,
            C2S_PACKAGE_OPEN_CELL,
            _check_u8("bag_type", self.bag_type),
            _check_u8("target_cell", self.target_cell),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "PackageOpenCellRequest":
        data = _check_hdr(raw, FAMILY_ITEM_BAG, C2S_PACKAGE_OPEN_CELL, exact_len=4)
        return cls(bag_type=data[2], target_cell=data[3])


@dataclass(frozen=True)
class MagicBoxAction0631Request:
    """C2S ``06/31`` (10B): ``[06, 31, u32_le u32_02, u32_le u32_06]`` (``0x100602d7``)."""

    u32_02: int
    u32_06: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBII",
            FAMILY_ITEM_BAG,
            C2S_MAGICBOX_OP_0631,
            _check_u32("u32_02", self.u32_02),
            _check_u32("u32_06", self.u32_06),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "MagicBoxAction0631Request":
        data = _check_hdr(raw, FAMILY_ITEM_BAG, C2S_MAGICBOX_OP_0631, exact_len=10)
        _, _, a, b = struct.unpack("<BBII", data)
        return cls(u32_02=a, u32_06=b)


# ---------------------------------------------------------------------------
# Family 0x12 (Mail), Family 0x16 (Quest), Family 0x18 (Newbie Guide)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class MailNotifyFrame:
    """S2C ``12/0a`` (event 0x1148), ``12/0b`` (event 0x119c arg 0), or ``12/0c`` (event 0x119c arg 1), 2B."""

    command: int

    def encode(self) -> bytes:
        if self.command not in (S2C_MAIL_EVENT_1148, S2C_MAIL_STATE_OFF, S2C_MAIL_STATE_ON):
            raise OuterLoopCodecError(f"MailNotifyFrame command must be 0x0a/0x0b/0x0c, got 0x{self.command:02x}")
        return bytes((FAMILY_MAIL, self.command))

    @classmethod
    def decode(cls, raw: bytes) -> "MailNotifyFrame":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 2 or raw[0] != FAMILY_MAIL:
            raise OuterLoopCodecError("MailNotifyFrame requires 2B family 0x12")
        if raw[1] not in (S2C_MAIL_EVENT_1148, S2C_MAIL_STATE_OFF, S2C_MAIL_STATE_ON):
            raise OuterLoopCodecError(f"unsupported MailNotifyFrame cmd 0x{raw[1]:02x}")
        return cls(command=raw[1])


@dataclass(frozen=True)
class QuestActionRequest:
    """C2S ``16/06`` (5B): ``[16, 06, u16_le quest_id, u8 action_flag]`` (``0x10085622``)."""

    quest_id: int
    action_flag: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBHB",
            FAMILY_QUEST,
            C2S_QUEST_ACTION,
            _check_u16("quest_id", self.quest_id),
            _check_u8("action_flag", self.action_flag),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "QuestActionRequest":
        data = _check_hdr(raw, FAMILY_QUEST, C2S_QUEST_ACTION, exact_len=5)
        _, _, qid, flag = struct.unpack("<BBHB", data)
        return cls(quest_id=qid, action_flag=flag)


@dataclass(frozen=True)
class QuestListRequest:
    """C2S ``16/0c`` (2B): ``[16, 0c]`` (``0x100917cf``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_QUEST, C2S_QUEST_LIST_REQ))

    @classmethod
    def decode(cls, raw: bytes) -> "QuestListRequest":
        _check_hdr(raw, FAMILY_QUEST, C2S_QUEST_LIST_REQ, exact_len=2)
        return cls()


@dataclass(frozen=True)
class QuestListProtobufResponse:
    """S2C ``16/03`` (``4 + pb_len`` B): ``[16, 03, u16_le pb_len, bytes pb]`` (``0x10092dda``)."""

    protobuf_payload: bytes

    def encode(self) -> bytes:
        if not isinstance(self.protobuf_payload, (bytes, bytearray)):
            raise OuterLoopCodecError("protobuf_payload must be bytes")
        pb = bytes(self.protobuf_payload)
        return struct.pack("<BBH", FAMILY_QUEST, S2C_QUEST_LIST_PB, _check_u16("pb_len", len(pb))) + pb

    @classmethod
    def decode(cls, raw: bytes) -> "QuestListProtobufResponse":
        data = _check_hdr(raw, FAMILY_QUEST, S2C_QUEST_LIST_PB, min_len=4)
        pb_len = struct.unpack_from("<H", data, 2)[0]
        if len(data) != 4 + pb_len:
            raise OuterLoopCodecError(f"16/03 pb_len={pb_len} requires {4 + pb_len}B, got {len(data)}B")
        return cls(protobuf_payload=data[4:])


@dataclass(frozen=True)
class SelectGuideModeRequest:
    """C2S ``18/10`` (3B): ``[18, 10, u8 mode]`` (``0x10024120``, client permits only mode 1 or 2)."""

    mode: int

    def encode(self) -> bytes:
        if type(self.mode) is not int or self.mode not in (1, 2):
            raise OuterLoopCodecError(f"guide mode must be 1 or 2 (proven at 0x1002412a), got {self.mode!r}")
        return bytes((FAMILY_GUIDE, C2S_GUIDE_SELECT_MODE, self.mode))

    @classmethod
    def decode(cls, raw: bytes) -> "SelectGuideModeRequest":
        data = _check_hdr(raw, FAMILY_GUIDE, C2S_GUIDE_SELECT_MODE, exact_len=3)
        if data[2] not in (1, 2):
            raise OuterLoopCodecError(f"guide mode must be 1 or 2, got {data[2]}")
        return cls(mode=data[2])


@dataclass(frozen=True)
class GuideNoticeFrame:
    """S2C ``18/16``, ``18/17`` (``ege_UI_ShowGuideNotice 0x10b1``), or ``18/1a`` (``ege_UI_ShowGuideCenterNotice 0x10b3``), 6B."""

    command: int
    notice_id: int

    def encode(self) -> bytes:
        if self.command not in (S2C_GUIDE_NOTICE_16, S2C_GUIDE_NOTICE_17, S2C_GUIDE_CENTER_NOTICE):
            raise OuterLoopCodecError(f"GuideNoticeFrame cmd must be 0x16/0x17/0x1a, got 0x{self.command:02x}")
        return struct.pack("<BBI", FAMILY_GUIDE, self.command, _check_u32("notice_id", self.notice_id))

    @classmethod
    def decode(cls, raw: bytes) -> "GuideNoticeFrame":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 6 or raw[0] != FAMILY_GUIDE:
            raise OuterLoopCodecError("GuideNoticeFrame requires 6B family 0x18")
        if raw[1] not in (S2C_GUIDE_NOTICE_16, S2C_GUIDE_NOTICE_17, S2C_GUIDE_CENTER_NOTICE):
            raise OuterLoopCodecError(f"unsupported GuideNoticeFrame cmd 0x{raw[1]:02x}")
        return cls(command=raw[1], notice_id=struct.unpack_from("<I", raw, 2)[0])


@dataclass(frozen=True)
class GuideFlagFrame:
    """S2C ``18/1b`` (3B): ``[18, 1b, u8 flag]`` (``0x100b8e46``)."""

    flag: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", FAMILY_GUIDE, S2C_GUIDE_FLAG, _check_u8("flag", self.flag))

    @classmethod
    def decode(cls, raw: bytes) -> "GuideFlagFrame":
        data = _check_hdr(raw, FAMILY_GUIDE, S2C_GUIDE_FLAG, exact_len=3)
        return cls(flag=data[2])


__all__ = [
    "FAMILY_CHAT",
    "FAMILY_ITEM_BAG",
    "FAMILY_MAIL",
    "FAMILY_QUEST",
    "FAMILY_GUIDE",
    "S2C_CHAT_SYSTEM",
    "C2S_CHAT_SEND",
    "C2S_CHAT_PRIVATE",
    "S2C_CHAT_CHANNEL_MSG",
    "S2C_CHAT_PRIVATE_RECV",
    "S2C_CHAT_PRIVATE_SENT",
    "CHAT_SENDER_NAME_SIZE",
    "C2S_BAG_OP_0605",
    "C2S_BAG_OP_0608",
    "C2S_BAG_OP_0621",
    "C2S_PACKAGE_OPEN_CELL",
    "C2S_MAGICBOX_OP_0631",
    "S2C_MAIL_EVENT_1148",
    "S2C_MAIL_STATE_OFF",
    "S2C_MAIL_STATE_ON",
    "S2C_QUEST_LIST_PB",
    "C2S_QUEST_ACTION",
    "C2S_QUEST_LIST_REQ",
    "C2S_GUIDE_SELECT_MODE",
    "S2C_GUIDE_NOTICE_16",
    "S2C_GUIDE_NOTICE_17",
    "S2C_GUIDE_CENTER_NOTICE",
    "S2C_GUIDE_FLAG",
    "EVENT_SHOW_GUIDE_NOTICE",
    "EVENT_SHOW_GUIDE_CENTER_NOTICE",
    "OuterLoopCodecError",
    "ChatSendRequest",
    "ChatSystemMessage",
    "ChatChannelBroadcast",
    "ChatPrivateSendRequest",
    "ChatPrivateMessage",
    "BagOp0605Request",
    "BagOp0608Request",
    "BagOp0621Request",
    "PackageOpenCellRequest",
    "MagicBoxAction0631Request",
    "MailNotifyFrame",
    "QuestActionRequest",
    "QuestListRequest",
    "QuestListProtobufResponse",
    "SelectGuideModeRequest",
    "GuideNoticeFrame",
    "GuideFlagFrame",
]
