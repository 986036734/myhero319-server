"""S2C 0x0e/0x2a send-room-prepare-data codec: 19 byte header + 70 byte entries.

Scope is strictly bounded by static proof from the shipped EngineCore.dll and
PrepareRoomPlayerList.lua. Every field given a semantic name or read-only
property below is backed by an instruction anchor in the binary; every unread
byte (header[0x0c], entry[0x35..0x38], slack in entry[0x09..0x2c], and upper
bits 3..7 of entry[0x41]) is preserved verbatim so decode -> encode is byte
exact.

Two independent consumers prove the full 70 byte player entry and header[0x10]:

1. SceneObjectDataManager::vtable+0x18 (0x101e0fd0) + sibling 0x101e1220:
   populates stCharacterData (+0x08/+0x0c id, +0x28 level, +0x30 sex, +0x34
   name, +0x50 camp, +0x82 name_colour, +0x83 flags, +0xbc vip_level, +0xc0
   vip_type) and zeroes +0x80/+0x81/+0x88 on every snapshot.

2. GamePro_PrepareRoom roster emitter 0x100b39f0 -> UI event 0x4d9
   (ege_PrepareRoom_AddUser) EventParm marshaller 0x10117780..0x101178aa
   (UTF-16LE format string 0x1086d898) -> PrepareRoomPlayerList.lua
   (resource key bf687254/775f4544):
   reads ALL remaining entry bytes that SceneObjectDataManager ignores:
   - entry[0x05..0x06] u16 LE -> m_nLevel (UI icon ``img_level_<m_nLevel>``;
     no upper bound is guessed in this codec or UI layer).
   - entry[0x07..0x08] u16 LE -> m_nLabelID (nameplate ID; 0 falls back to
     ``img_mingpai02``; corrects earlier "unread" note).
   - entry[0x09..0x2c] 36 bytes -> NUL-terminated m_strUserName (max 35 usable
     bytes + NUL before entry[0x2d]; corrects earlier 56-byte upper bound).
   - entry[0x2d..0x30] u32 LE -> m_winTime (wins; also win-rate numerator).
   - entry[0x31..0x34] u32 LE -> m_loseTime (losses; win+lose denominator).
   - entry[0x35..0x38] u32 LE -> reserved/unread in both 0x4d9 and 0x101e0fd0.
   - entry[0x39..0x3c] u32 LE -> m_runoutPercentage numerator.
   - entry[0x3d..0x40] u32 LE -> m_runoutPercentage denominator (0 yields 0.0,
     clamped <= 1.0).
   - entry[0x41] u8 bitfield -> bit0 m_HideName (also checked at 0x101e01b4 ->
     ``Program_Num_15``), bit1 m_AvoidKick, bit2 m_ReverseKick.
   - entry[0x42] u8 -> m_NameColour index (tableItemBuffEffect type 5 via
     0x1011ea40; 0 -> ``""`` -> white ``ffffff``).
   - entry[0x43] u8 -> m_VipLevel (stCharacterData+0xbc dword).
   - entry[0x44] u8 -> m_VipType (stCharacterData+0xc0 dword).
   - entry[0x45] u8 -> m_nCampType (stCharacterData+0x50, SceneObject::SetCamp
     / GetCamp): 0 = eCampType_None, 1 = eCampType_Blue, 2 = eCampType_Red.
     PrepareRoomPlayerList.lua only inserts players with camp 1 or 2 into
     BluePlayerList / RedPlayerList and skips camp 0.

3. Header[0x10] -> UserDataManager::vtable+0x0c (0x10264da0) writes
   UserDataManager+0xf8 (main player camp byte, the same slot updated by
   S2C 0x0e/0x28 ChangeCamp at 0x100b0b63..0x100b0b6d).

4. Header[0x11] -> ``room_locked``: compared against zero at 0x100b19f6 and the
   setne result is posted as event 0x4ea (``ege_PrepareRoom_SetRoomLock``).

Enum zero policy (do NOT treat 0 as generically safe):
- ``sex`` = 0 is illegal: model selector 0x10073db0 only accepts 1 (male) and
  2 (female) and logs ``SexType:%d ContainerType:%d`` otherwise.
- ``camp`` / ``main_camp`` = 0 (``eCampType_None``) is a defined enum value,
  NOT valid for an active PrepareRoom roster player: PrepareRoomPlayerList.lua
  skips camp 0, leaving Blue/Red counts at 0/N.
- Strict encoding therefore rejects ``sex`` outside (1, 2) unless
  ``allow_invalid_sex=True``, and rejects active-player ``camp`` (entry[0x45])
  or non-empty-room ``main_camp`` (header[0x10]) outside (1, 2) (or empty-room
  ``main_camp`` outside (0, 1, 2)) unless ``allow_invalid_camp=True``. Bare
  ``decode_prepare_room`` preserves any u8 faithfully, and ``to_kwargs()`` sets
  the mirror flags automatically when needed.

Charset policy:
- Name reader 0x1001f7f0 scans byte-wise for NUL and assigns ``char*`` without
  any MultiByteToWideChar or UTF-8 validation. This codec keeps ``name_raw`` as
  raw bytes and never applies GBK or UTF-8 implicitly; callers select an
  explicit encoding via ``from_text(..., encoding=...)`` and ``name_text(...)``.

Backward compatibility:
- Neutral dataclass fields (``field_05``, ``field_41``..``field_45``,
  ``unknown_07``, ``field_10``) remain intact for existing callers such as
  ``server/myhero_room_service.py``. Semantic names are exposed as read-only
  properties and explicit factory/encoder aliases that reject conflicting values
  instead of silently overwriting.

Provenance (EngineCore.dll SHA256
38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00, image base
0x10000000; identical file in artifacts/myhero_original_baseline_v3):
  handler 0x100b18e0..0x100b1a15 (no client length check)
  SceneObjectDataManager::vtable+0x18 0x101e0fd0 (and sibling 0x101e1220)
  roster emitter 0x100b39f0 -> UI 0x4d9 marshaller 0x10117780..0x101178aa
  UserDataManager::vtable+0x0c 0x10264da0 -> +0xf8
  PrepareRoomPlayerList.lua resource key bf687254/775f4544
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterable, Sequence

PREPARE_ROOM_FAMILY = 0x0E
PREPARE_ROOM_COMMAND = 0x2A

#: wire[0x00..0x12]; the player array starts at 0x13 (proven by `lea edi,[ebx+0x13]`).
HEADER_LENGTH = 0x13
#: one player slot; proven by `add edi,0x46` and the 0xea0ea0eb / sar 6 division.
PLAYER_ENTRY_LENGTH = 0x46

PLAYER_COUNT_OFFSET = 0x12
PLAYER_ARRAY_OFFSET = HEADER_LENGTH

# header field offsets and widths
H_MAP_ID = 0x02  # u16 -> GameMain+0x38 (previous value kept at +0x270), event 0x4dd
H_FIELD_04 = 0x04  # u32 -> GameMain+0x0c
H_FIELD_08 = 0x08  # u32 -> GameMain+0x10
H_FIELD_0C = 0x0C  # u8, never read by this handler
H_FIELD_0D = 0x0D  # u8  -> GameMain+0x14
H_TEAM_LIFE = 0x0E  # u16 -> GameMain+0x18, logged as "team life"
H_FIELD_10 = 0x10  # u8  -> UserDataManager (0x109cabb0) vtable+0x0c -> +0xf8 (main camp)
H_MAIN_CAMP = H_FIELD_10
H_ROOM_LOCKED = 0x11  # u8 -> boolean of event 0x4ea ege_PrepareRoom_SetRoomLock

# player entry field offsets and widths
E_PLAYER_ID = 0x00  # u32 LE -> m_nCharID, SceneObjectDataManager lookup key
E_SEX = 0x04  # u8 -> m_nSex / object+0x30 (1 male, 2 female, 0 illegal)
E_FIELD_05 = 0x05  # u16 LE -> m_nLevel / object+0x28
E_LEVEL = E_FIELD_05
E_UNKNOWN_07 = 0x07  # u16 LE -> m_nLabelID (0x1011787d; nameplate ID)
E_LABEL_ID = E_UNKNOWN_07
E_NAME = 0x09  # char[36], NUL terminated m_strUserName (0x09..0x2c)
E_WIN_TIME = 0x2D  # u32 LE -> m_winTime (0x10117799, 0x1011786b)
E_LOSE_TIME = 0x31  # u32 LE -> m_loseTime (0x101177a0, 0x1011785f)
E_RESERVED_35 = 0x35  # u32 LE -> unread in 0x4d9 marshaller and 0x101e0fd0
E_RUNOUT_NUMERATOR = 0x39  # u32 LE -> m_runoutPercentage numerator (0x101177df)
E_RUNOUT_DENOMINATOR = 0x3D  # u32 LE -> m_runoutPercentage denominator (0x101177d4)
E_FIELD_41 = 0x41  # u8 -> item-buff flags / object+0x83 (bit0..2 proven)
E_FLAGS = E_FIELD_41
E_FIELD_42 = 0x42  # u8 -> m_NameColour index / object+0x82
E_NAME_COLOUR = E_FIELD_42
E_FIELD_43 = 0x43  # u8 -> m_VipLevel / object+0xbc
E_VIP_LEVEL = E_FIELD_43
E_FIELD_44 = 0x44  # u8 -> m_VipType / object+0xc0
E_VIP_TYPE = E_FIELD_44
E_FIELD_45 = 0x45  # u8 -> m_nCampType / object+0x50 (object+0x85 in sibling reader)
E_CAMP = E_FIELD_45

#: The 0x4d9 UI marshaller reads m_winTime at entry[0x2d], so the NUL-terminated
#: name field owns 0x2d - 0x09 = 36 bytes including the terminating NUL (35 usable
#: bytes). Earlier SceneObjectDataManager-only notes stopped at 0x41 (56 bytes).
NAME_CAPACITY = E_WIN_TIME - E_NAME
MAX_NAME_BYTES = NAME_CAPACITY - 1

UNKNOWN_07_SIZE = E_NAME - E_UNKNOWN_07

#: u32 wire fields are unsigned; nothing proves a narrower range.
MAX_PLAYER_ID = 0xFFFFFFFF

#: Proven SexType values (0x100fddcb/0x100fde13, 0x10073db0 model selection). Kept
#: local so this codec has no import dependency; a test pins them to
#: server.myhero_postauth_codec.SexType.
SEX_MALE = 1
SEX_FEMALE = 2
PROVEN_SEX_VALUES = (SEX_MALE, SEX_FEMALE)

#: Proven eCampType Lua enum values (0x100fcfb9/0x100fd000/0x100fd048).
#: eCampType_None (0) is a defined enum value, NOT valid in the PrepareRoom
#: roster: PrepareRoomPlayerList.lua only populates Blue (1) and Red (2).
CAMP_NONE = 0
CAMP_BLUE = 1
CAMP_RED = 2
ACTIVE_CAMP_VALUES = (CAMP_BLUE, CAMP_RED)
PROVEN_CAMP_VALUES = (CAMP_NONE, CAMP_BLUE, CAMP_RED)

#: Proven bit masks for entry[0x41] (0x10117839..0x10117857, 0x101e01b4).
#: Upper bits 3..7 have no proven consumer and are preserved verbatim.
FLAG_HIDE_NAME = 0x01
FLAG_AVOID_KICK = 0x02
FLAG_REVERSE_KICK = 0x04
PROVEN_FLAGS_MASK = FLAG_HIDE_NAME | FLAG_AVOID_KICK | FLAG_REVERSE_KICK


class PrepareRoomCodecError(ValueError):
    """Raised when a frame cannot be encoded or decoded without guessing."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _check_u8(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PrepareRoomCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise PrepareRoomCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PrepareRoomCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise PrepareRoomCodecError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PrepareRoomCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= MAX_PLAYER_ID:
        raise PrepareRoomCodecError(f"{name} out of u32 range: {value}")
    return value


def _resolve_u8_alias(
    neutral_name: str,
    neutral_value: int | None,
    alias_name: str,
    alias_value: int | None,
    *,
    default: int = 0,
) -> int:
    if neutral_value is not None:
        _check_u8(neutral_name, neutral_value)
    if alias_value is not None:
        _check_u8(alias_name, alias_value)
    if neutral_value is not None and alias_value is not None:
        if neutral_value != alias_value:
            raise PrepareRoomCodecError(
                f"conflicting values for {neutral_name} ({neutral_value}) "
                f"and {alias_name} ({alias_value})"
            )
        return neutral_value
    if alias_value is not None:
        return alias_value
    if neutral_value is not None:
        return neutral_value
    return default


def _resolve_u16_alias(
    neutral_name: str,
    neutral_value: int | None,
    alias_name: str,
    alias_value: int | None,
    *,
    default: int = 0,
) -> int:
    if neutral_value is not None:
        _check_u16(neutral_name, neutral_value)
    if alias_value is not None:
        _check_u16(alias_name, alias_value)
    if neutral_value is not None and alias_value is not None:
        if neutral_value != alias_value:
            raise PrepareRoomCodecError(
                f"conflicting values for {neutral_name} ({neutral_value}) "
                f"and {alias_name} ({alias_value})"
            )
        return neutral_value
    if alias_value is not None:
        return alias_value
    if neutral_value is not None:
        return neutral_value
    return default


def _resolve_label_alias(unknown_07: bytes | None, label_id: int | None) -> bytes:
    raw_bytes: bytes | None = None
    if unknown_07 is not None:
        if not isinstance(unknown_07, (bytes, bytearray)):
            raise PrepareRoomCodecError(
                f"unknown_07 must be bytes, got {type(unknown_07).__name__}"
            )
        raw_bytes = bytes(unknown_07)
        if len(raw_bytes) != UNKNOWN_07_SIZE:
            raise PrepareRoomCodecError(
                f"unknown_07 must be exactly {UNKNOWN_07_SIZE} bytes, got {len(raw_bytes)}"
            )
    packed_label: bytes | None = None
    if label_id is not None:
        _check_u16("label_id", label_id)
        packed_label = struct.pack("<H", label_id)
    if raw_bytes is not None and packed_label is not None:
        if raw_bytes != packed_label:
            raise PrepareRoomCodecError(
                f"conflicting values for unknown_07 ({raw_bytes.hex()}) "
                f"and label_id ({label_id} -> {packed_label.hex()})"
            )
        return raw_bytes
    if packed_label is not None:
        return packed_label
    if raw_bytes is not None:
        return raw_bytes
    return b"\x00\x00"


def _resolve_flags_alias(
    field_41: int | None,
    flags: int | None,
    hide_name: bool | None,
    avoid_kick: bool | None,
    reverse_kick: bool | None,
) -> int:
    has_explicit_byte = field_41 is not None or flags is not None
    base = _resolve_u8_alias("field_41", field_41, "flags", flags, default=0)
    bit_specs = (
        ("hide_name", hide_name, FLAG_HIDE_NAME),
        ("avoid_kick", avoid_kick, FLAG_AVOID_KICK),
        ("reverse_kick", reverse_kick, FLAG_REVERSE_KICK),
    )
    for bit_name, bit_val, mask in bit_specs:
        if bit_val is None:
            continue
        if not isinstance(bit_val, bool):
            raise PrepareRoomCodecError(
                f"{bit_name} must be a bool, got {type(bit_val).__name__}"
            )
        if has_explicit_byte:
            if bool(base & mask) != bit_val:
                raise PrepareRoomCodecError(
                    f"conflicting values for field_41/flags (0x{base:02x}) "
                    f"and {bit_name}={bit_val}"
                )
        elif bit_val:
            base |= mask
    return base


@dataclass(frozen=True)
class PreparePlayer:
    """One 70 byte player slot in S2C 0x0e/0x2a.

    ``name_raw`` is the byte string that ends at the first NUL within the
    36-byte name region ``entry[0x09..0x2c]``. The client copies those bytes
    with a byte-wise ``strlen`` (0x1001f7f0), so no charset is applied here;
    call :meth:`name_text` with an explicit encoding (e.g. ``"gbk"``) when text
    is needed.

    ``name_padding`` keeps only the unused remainder of the 36-byte
    ``0x09..0x2c`` name region so a decoded frame re-encodes byte for byte
    without swallowing the 20-byte statistics region ``0x2d..0x40``.

    Neutral fields (``field_05``, ``field_41``..``field_45``, ``unknown_07``)
    are preserved for compatibility; read the semantic properties (``level``,
    ``label_id``, ``flags``, ``hide_name``, ``avoid_kick``, ``reverse_kick``,
    ``name_colour``, ``vip_level``, ``vip_type``, ``camp``) or use
    :meth:`from_raw` / :meth:`from_text` with semantic keyword aliases.

    ``sex`` defaults to 1 (male) because 0 is illegal in model selection
    0x10073db0. ``field_45`` (``camp``) keeps its neutral default 0
    (``CAMP_NONE``) on raw construction so no team is invented silently, while
    :meth:`to_bytes` rejects values outside ``(1, 2)`` unless
    ``allow_invalid_camp=True`` is passed for raw mirroring.
    """

    player_id: int
    name_raw: bytes
    sex: int = SEX_MALE
    field_05: int = 0
    field_41: int = 0
    field_42: int = 0
    field_43: int = 0
    field_44: int = 0
    field_45: int = CAMP_NONE
    unknown_07: bytes = b"\x00\x00"
    name_padding: bytes = b""
    win_time: int = 0
    lose_time: int = 0
    reserved_35: int = 0
    runout_numerator: int = 0
    runout_denominator: int = 0

    def __post_init__(self) -> None:
        _check_u32("player_id", self.player_id)
        _check_u8("sex", self.sex)
        _check_u16("field_05", self.field_05)
        _check_u8("field_41", self.field_41)
        _check_u8("field_42", self.field_42)
        _check_u8("field_43", self.field_43)
        _check_u8("field_44", self.field_44)
        _check_u8("field_45", self.field_45)
        _check_u32("win_time", self.win_time)
        _check_u32("lose_time", self.lose_time)
        _check_u32("reserved_35", self.reserved_35)
        _check_u32("runout_numerator", self.runout_numerator)
        _check_u32("runout_denominator", self.runout_denominator)
        if not isinstance(self.name_raw, (bytes, bytearray)):
            raise PrepareRoomCodecError("name_raw must be bytes; use from_text() for str")
        if not isinstance(self.name_padding, (bytes, bytearray)):
            raise PrepareRoomCodecError("name_padding must be bytes")
        if not isinstance(self.unknown_07, (bytes, bytearray)):
            raise PrepareRoomCodecError("unknown_07 must be bytes")
        if len(self.unknown_07) != UNKNOWN_07_SIZE:
            raise PrepareRoomCodecError(
                f"unknown_07 must be exactly {UNKNOWN_07_SIZE} bytes, got {len(self.unknown_07)}"
            )
        if b"\x00" in self.name_raw:
            raise PrepareRoomCodecError("name_raw must not contain a NUL byte")
        if len(self.name_raw) > MAX_NAME_BYTES:
            raise PrepareRoomCodecError(
                f"name_raw needs {len(self.name_raw)} bytes, the 0x09..0x2c slot holds "
                f"at most {MAX_NAME_BYTES} plus the terminating NUL"
            )
        if len(self.name_raw) + 1 + len(self.name_padding) > NAME_CAPACITY:
            raise PrepareRoomCodecError(
                f"name_raw ({len(self.name_raw)}), the NUL and name_padding "
                f"({len(self.name_padding)}) must fit in {NAME_CAPACITY} bytes (0x09..0x2c)"
            )

    @property
    def name_region_length(self) -> int:
        return len(self.name_raw) + 1 + len(self.name_padding)

    @property
    def level(self) -> int:
        """u16 LE at entry[0x05..0x06]: ``m_nLevel`` (no guessed UI upper bound)."""
        return self.field_05

    @property
    def label_id(self) -> int:
        """u16 LE at entry[0x07..0x08]: ``m_nLabelID`` (nameplate ID; 0 -> fallback)."""
        return struct.unpack_from("<H", self.unknown_07, 0)[0]

    @property
    def flags(self) -> int:
        """u8 bitfield at entry[0x41]: bit0 HideName, bit1 AvoidKick, bit2 ReverseKick."""
        return self.field_41

    @property
    def hide_name(self) -> bool:
        """Bit 0 of entry[0x41]: ``m_HideName`` (0x10117854, 0x101e01bb)."""
        return bool(self.field_41 & FLAG_HIDE_NAME)

    @property
    def avoid_kick(self) -> bool:
        """Bit 1 of entry[0x41]: ``m_AvoidKick`` (0x1011784e)."""
        return bool(self.field_41 & FLAG_AVOID_KICK)

    @property
    def reverse_kick(self) -> bool:
        """Bit 2 of entry[0x41]: ``m_ReverseKick`` (0x10117845)."""
        return bool(self.field_41 & FLAG_REVERSE_KICK)

    @property
    def name_colour(self) -> int:
        """u8 at entry[0x42]: ``m_NameColour`` table index (0 -> default white)."""
        return self.field_42

    @property
    def vip_level(self) -> int:
        """u8 at entry[0x43]: ``m_VipLevel``."""
        return self.field_43

    @property
    def vip_type(self) -> int:
        """u8 at entry[0x44]: ``m_VipType``."""
        return self.field_44

    @property
    def camp(self) -> int:
        """u8 at entry[0x45]: ``m_nCampType`` (0=None, 1=Blue, 2=Red)."""
        return self.field_45

    def name_text(self, encoding: str) -> str:
        """Decode ``name_raw`` with the charset the caller explicitly chooses.

        The binary proves that the bytes are copied without any conversion, so
        no implicit default encoding is offered here.
        """
        return self.name_raw.decode(encoding)

    @classmethod
    def from_raw(
        cls,
        player_id: int,
        name_raw: bytes,
        *,
        sex: int = SEX_MALE,
        field_05: int | None = None,
        level: int | None = None,
        field_41: int | None = None,
        flags: int | None = None,
        hide_name: bool | None = None,
        avoid_kick: bool | None = None,
        reverse_kick: bool | None = None,
        field_42: int | None = None,
        name_colour: int | None = None,
        field_43: int | None = None,
        vip_level: int | None = None,
        field_44: int | None = None,
        vip_type: int | None = None,
        field_45: int | None = None,
        camp: int | None = None,
        unknown_07: bytes | None = None,
        label_id: int | None = None,
        name_padding: bytes = b"",
        win_time: int = 0,
        lose_time: int = 0,
        reserved_35: int = 0,
        runout_numerator: int = 0,
        runout_denominator: int = 0,
    ) -> "PreparePlayer":
        """Build a :class:`PreparePlayer` from raw name bytes and neutral or semantic aliases.

        Supplying both a neutral field and its semantic alias with different
        values raises :class:`PrepareRoomCodecError` instead of silently
        overwriting either argument.
        """
        resolved_05 = _resolve_u16_alias("field_05", field_05, "level", level, default=0)
        resolved_07 = _resolve_label_alias(unknown_07, label_id)
        resolved_41 = _resolve_flags_alias(
            field_41, flags, hide_name, avoid_kick, reverse_kick
        )
        resolved_42 = _resolve_u8_alias(
            "field_42", field_42, "name_colour", name_colour, default=0
        )
        resolved_43 = _resolve_u8_alias(
            "field_43", field_43, "vip_level", vip_level, default=0
        )
        resolved_44 = _resolve_u8_alias(
            "field_44", field_44, "vip_type", vip_type, default=0
        )
        resolved_45 = _resolve_u8_alias(
            "field_45", field_45, "camp", camp, default=CAMP_NONE
        )
        return cls(
            player_id=player_id,
            name_raw=bytes(name_raw) if isinstance(name_raw, bytearray) else name_raw,
            sex=sex,
            field_05=resolved_05,
            field_41=resolved_41,
            field_42=resolved_42,
            field_43=resolved_43,
            field_44=resolved_44,
            field_45=resolved_45,
            unknown_07=resolved_07,
            name_padding=(
                bytes(name_padding) if isinstance(name_padding, bytearray) else name_padding
            ),
            win_time=win_time,
            lose_time=lose_time,
            reserved_35=reserved_35,
            runout_numerator=runout_numerator,
            runout_denominator=runout_denominator,
        )

    @classmethod
    def from_text(
        cls,
        player_id: int,
        name: str,
        *,
        encoding: str,
        sex: int = SEX_MALE,
        field_05: int | None = None,
        level: int | None = None,
        field_41: int | None = None,
        flags: int | None = None,
        hide_name: bool | None = None,
        avoid_kick: bool | None = None,
        reverse_kick: bool | None = None,
        field_42: int | None = None,
        name_colour: int | None = None,
        field_43: int | None = None,
        vip_level: int | None = None,
        field_44: int | None = None,
        vip_type: int | None = None,
        field_45: int | None = None,
        camp: int | None = None,
        unknown_07: bytes | None = None,
        label_id: int | None = None,
        name_padding: bytes = b"",
        win_time: int = 0,
        lose_time: int = 0,
        reserved_35: int = 0,
        runout_numerator: int = 0,
        runout_denominator: int = 0,
    ) -> "PreparePlayer":
        encoded = name.encode(encoding)
        if b"\x00" in encoded:
            raise PrepareRoomCodecError(f"name encodes to a NUL byte in {encoding}")
        return cls.from_raw(
            player_id=player_id,
            name_raw=encoded,
            sex=sex,
            field_05=field_05,
            level=level,
            field_41=field_41,
            flags=flags,
            hide_name=hide_name,
            avoid_kick=avoid_kick,
            reverse_kick=reverse_kick,
            field_42=field_42,
            name_colour=name_colour,
            field_43=field_43,
            vip_level=vip_level,
            field_44=field_44,
            vip_type=vip_type,
            field_45=field_45,
            camp=camp,
            unknown_07=unknown_07,
            label_id=label_id,
            name_padding=name_padding,
            win_time=win_time,
            lose_time=lose_time,
            reserved_35=reserved_35,
            runout_numerator=runout_numerator,
            runout_denominator=runout_denominator,
        )

    def to_bytes(
        self,
        *,
        allow_invalid_sex: bool = False,
        allow_invalid_camp: bool = False,
    ) -> bytes:
        if not allow_invalid_sex and self.sex not in PROVEN_SEX_VALUES:
            raise PrepareRoomCodecError(
                f"sex must be 1 or 2, got {self.sex}: the client's model selector "
                "0x10073db0 only accepts SexType_Male/SexType_Female and logs "
                "'SexType:%d ContainerType:%d' for anything else"
            )
        if not allow_invalid_camp and self.field_45 not in ACTIVE_CAMP_VALUES:
            raise PrepareRoomCodecError(
                f"camp (field_45) must be 1 (Blue) or 2 (Red) for an active "
                f"PrepareRoom player, got {self.field_45}: PrepareRoomPlayerList.lua "
                "skips eCampType_None (0) and any other value; pass "
                "allow_invalid_camp=True only when mirroring raw wire bytes"
            )
        entry = bytearray(PLAYER_ENTRY_LENGTH)
        struct.pack_into("<I", entry, E_PLAYER_ID, self.player_id)
        entry[E_SEX] = self.sex
        struct.pack_into("<H", entry, E_FIELD_05, self.field_05)
        entry[E_UNKNOWN_07 : E_UNKNOWN_07 + UNKNOWN_07_SIZE] = self.unknown_07
        entry[E_NAME : E_NAME + len(self.name_raw)] = self.name_raw
        entry[E_NAME + len(self.name_raw)] = 0x00
        if self.name_padding:
            start = E_NAME + len(self.name_raw) + 1
            entry[start : start + len(self.name_padding)] = self.name_padding
        struct.pack_into("<I", entry, E_WIN_TIME, self.win_time)
        struct.pack_into("<I", entry, E_LOSE_TIME, self.lose_time)
        struct.pack_into("<I", entry, E_RESERVED_35, self.reserved_35)
        struct.pack_into("<I", entry, E_RUNOUT_NUMERATOR, self.runout_numerator)
        struct.pack_into("<I", entry, E_RUNOUT_DENOMINATOR, self.runout_denominator)
        entry[E_FIELD_41] = self.field_41
        entry[E_FIELD_42] = self.field_42
        entry[E_FIELD_43] = self.field_43
        entry[E_FIELD_44] = self.field_44
        entry[E_FIELD_45] = self.field_45
        return bytes(entry)

    def to_dict(self) -> dict:
        return {
            "player_id": self.player_id,
            "name_raw_hex": self.name_raw.hex(),
            "name_padding_hex": self.name_padding.hex(),
            "sex": self.sex,
            "field_05": self.field_05,
            "level": self.level,
            "unknown_07_hex": self.unknown_07.hex(),
            "label_id": self.label_id,
            "win_time": self.win_time,
            "lose_time": self.lose_time,
            "reserved_35": self.reserved_35,
            "runout_numerator": self.runout_numerator,
            "runout_denominator": self.runout_denominator,
            "field_41": self.field_41,
            "flags": self.flags,
            "hide_name": self.hide_name,
            "avoid_kick": self.avoid_kick,
            "reverse_kick": self.reverse_kick,
            "field_42": self.field_42,
            "name_colour": self.name_colour,
            "field_43": self.field_43,
            "vip_level": self.vip_level,
            "field_44": self.field_44,
            "vip_type": self.vip_type,
            "field_45": self.field_45,
            "camp": self.camp,
        }


@dataclass(frozen=True)
class PrepareRoom:
    """S2C 0x0e/0x2a, a full snapshot of the room's player list.

    ``field_10`` (exposed semantically as :attr:`main_camp`) is passed to
    ``UserDataManager::vtable+0x0c`` (0x10264da0), which writes the main
    player's camp byte at ``UserDataManager+0xf8``.

    ``room_locked`` is the raw wire byte: the handler compares it with zero and
    posts the boolean to ``ege_PrepareRoom_SetRoomLock``, so 0 means open and any
    non-zero value means locked. The byte is kept unnormalised so decode/encode is
    byte exact; read :attr:`is_room_locked` for the client's interpretation.
    """

    map_id: int
    players: tuple[PreparePlayer, ...]
    field_04: int = 0
    field_08: int = 0
    field_0c: int = 0
    field_0d: int = 0
    team_life: int = 0
    field_10: int = CAMP_NONE
    room_locked: int = 0
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u16("map_id", self.map_id)
        _check_u32("field_04", self.field_04)
        _check_u32("field_08", self.field_08)
        _check_u8("field_0c", self.field_0c)
        _check_u8("field_0d", self.field_0d)
        _check_u16("team_life", self.team_life)
        _check_u8("field_10", self.field_10)
        _check_u8("room_locked", self.room_locked)
        if not isinstance(self.players, tuple):
            raise PrepareRoomCodecError("players must be a tuple of PreparePlayer")

    @property
    def player_count(self) -> int:
        return len(self.players)

    @property
    def expected_length(self) -> int:
        return HEADER_LENGTH + self.player_count * PLAYER_ENTRY_LENGTH

    @property
    def main_camp(self) -> int:
        """u8 at header[0x10]: main player camp written to UserDataManager+0xf8."""
        return self.field_10

    @property
    def is_room_locked(self) -> bool:
        """What the client derives from ``room_locked``: ``cmp ..,0; setne``."""
        return self.room_locked != 0

    @property
    def has_unproven_sex(self) -> bool:
        return any(player.sex not in PROVEN_SEX_VALUES for player in self.players)

    @property
    def has_invalid_camp(self) -> bool:
        if self.players:
            if self.field_10 not in ACTIVE_CAMP_VALUES:
                return True
            return any(player.field_45 not in ACTIVE_CAMP_VALUES for player in self.players)
        return self.field_10 not in PROVEN_CAMP_VALUES

    def to_kwargs(self) -> dict:
        return {
            "map_id": self.map_id,
            "players": list(self.players),
            "field_04": self.field_04,
            "field_08": self.field_08,
            "field_0c": self.field_0c,
            "field_0d": self.field_0d,
            "team_life": self.team_life,
            "field_10": self.field_10,
            "room_locked": self.room_locked,
            # Mirroring a received frame must not be blocked by a value the peer
            # sent us; callers building fresh active-player frames keep strict defaults.
            "allow_invalid_sex": self.has_unproven_sex,
            "allow_invalid_camp": self.has_invalid_camp,
        }

    def to_dict(self) -> dict:
        return {
            "family": PREPARE_ROOM_FAMILY,
            "command": PREPARE_ROOM_COMMAND,
            "length": len(self.raw) or self.expected_length,
            "player_count": self.player_count,
            "map_id": self.map_id,
            "field_04": self.field_04,
            "field_08": self.field_08,
            "field_0c": self.field_0c,
            "field_0d": self.field_0d,
            "team_life": self.team_life,
            "field_10": self.field_10,
            "main_camp": self.main_camp,
            "room_locked": self.room_locked,
            "is_room_locked": self.is_room_locked,
            "players": [player.to_dict() for player in self.players],
        }


def encode_prepare_room(
    *,
    map_id: int,
    players: Sequence[PreparePlayer] | Iterable[PreparePlayer],
    field_04: int = 0,
    field_08: int = 0,
    field_0c: int = 0,
    field_0d: int = 0,
    team_life: int = 0,
    field_10: int | None = None,
    main_camp: int | None = None,
    room_locked: int = 0,
    allow_invalid_sex: bool = False,
    allow_invalid_camp: bool = False,
) -> bytes:
    """Build an exact S2C 0x0e/0x2a frame: 19 bytes + 70 bytes per player.

    ``player_count`` is written from ``len(players)``, so a frame can never declare
    a count that disagrees with its body. The client performs no length check at
    all, so this function is the only place where a truncated or oversized frame is
    rejected.

    ``main_camp`` is an explicit semantic alias for ``field_10`` (header[0x10]);
    passing both with conflicting values raises :class:`PrepareRoomCodecError`.

    Range checks for active players (disable only when mirroring raw frames):
    - ``sex`` must be 1 (male) or 2 (female) unless ``allow_invalid_sex=True``.
    - Each player's ``camp`` (entry[0x45]) must be 1 (Blue) or 2 (Red), and
      ``main_camp`` (header[0x10]) must be 1 or 2 when ``players`` is non-empty
      (or 0, 1, 2 when ``players`` is empty), unless ``allow_invalid_camp=True``.
    """
    player_list = list(players)
    if len(player_list) > 0xFF:
        raise PrepareRoomCodecError(
            f"player_count is a u8, {len(player_list)} players do not fit on the wire"
        )
    resolved_main_camp = _resolve_u8_alias(
        "field_10", field_10, "main_camp", main_camp, default=CAMP_NONE
    )
    if not allow_invalid_camp:
        if player_list:
            if resolved_main_camp not in ACTIVE_CAMP_VALUES:
                raise PrepareRoomCodecError(
                    f"main_camp (header[0x10]/field_10) must be 1 (Blue) or 2 (Red) "
                    f"when encoding active players, got {resolved_main_camp}: "
                    "UserDataManager+0xf8 stores the main player's camp; pass "
                    "allow_invalid_camp=True only when mirroring raw wire bytes"
                )
        elif resolved_main_camp not in PROVEN_CAMP_VALUES:
            raise PrepareRoomCodecError(
                f"main_camp (header[0x10]/field_10) must be 0 (None), 1 (Blue), or "
                f"2 (Red) for an empty room, got {resolved_main_camp}; pass "
                "allow_invalid_camp=True only when mirroring raw wire bytes"
            )
    header = bytearray(HEADER_LENGTH)
    header[0] = PREPARE_ROOM_FAMILY
    header[1] = PREPARE_ROOM_COMMAND
    struct.pack_into("<H", header, H_MAP_ID, _check_u16("map_id", map_id))
    struct.pack_into("<I", header, H_FIELD_04, _check_u32("field_04", field_04))
    struct.pack_into("<I", header, H_FIELD_08, _check_u32("field_08", field_08))
    header[H_FIELD_0C] = _check_u8("field_0c", field_0c)
    header[H_FIELD_0D] = _check_u8("field_0d", field_0d)
    struct.pack_into("<H", header, H_TEAM_LIFE, _check_u16("team_life", team_life))
    header[H_FIELD_10] = resolved_main_camp
    header[H_ROOM_LOCKED] = _check_u8("room_locked", room_locked)
    header[PLAYER_COUNT_OFFSET] = len(player_list)
    body = bytearray()
    for index, player in enumerate(player_list):
        if not isinstance(player, PreparePlayer):
            raise PrepareRoomCodecError(
                f"players[{index}] must be a PreparePlayer, got {type(player).__name__}"
            )
        body += player.to_bytes(
            allow_invalid_sex=allow_invalid_sex,
            allow_invalid_camp=allow_invalid_camp,
        )
    return bytes(header) + bytes(body)


def decode_prepare_room(frame: bytes) -> PrepareRoom:
    """Decode an exact S2C 0x0e/0x2a frame.

    The length has to match ``19 + 70 * player_count`` exactly. The client reads the
    count from wire[0x12] and then walks that many 70 byte slots without any bounds
    check, so a frame whose declared count disagrees with its body is rejected here
    instead of being accepted as "close enough".

    Abnormal ``sex`` or ``camp`` / ``main_camp`` byte values (such as 0 or >2)
    are preserved faithfully so raw wire frames can be inspected and mirrored.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise PrepareRoomCodecError("frame must be bytes")
    if len(frame) < HEADER_LENGTH:
        raise PrepareRoomCodecError(
            f"prepare-room frame needs at least {HEADER_LENGTH} bytes, got {len(frame)}"
        )
    if frame[0] != PREPARE_ROOM_FAMILY:
        raise PrepareRoomCodecError(f"family must be 0x0e, got 0x{frame[0]:02x}")
    if frame[1] != PREPARE_ROOM_COMMAND:
        raise PrepareRoomCodecError(f"command must be 0x2a, got 0x{frame[1]:02x}")
    count = frame[PLAYER_COUNT_OFFSET]
    expected = HEADER_LENGTH + count * PLAYER_ENTRY_LENGTH
    if len(frame) != expected:
        raise PrepareRoomCodecError(
            f"declared player_count {count} means {expected} bytes, frame has {len(frame)}"
        )
    players = []
    for index in range(count):
        base = PLAYER_ARRAY_OFFSET + index * PLAYER_ENTRY_LENGTH
        entry = frame[base : base + PLAYER_ENTRY_LENGTH]
        name_region = entry[E_NAME:E_WIN_TIME]
        terminator = name_region.find(b"\x00")
        if terminator < 0:
            raise PrepareRoomCodecError(
                f"player {index} name region 0x09..0x2c has no NUL terminator; the "
                "client would read into entry+0x2d statistics"
            )
        players.append(
            PreparePlayer(
                player_id=_u32(entry, E_PLAYER_ID),
                name_raw=bytes(name_region[:terminator]),
                sex=entry[E_SEX],
                field_05=_u16(entry, E_FIELD_05),
                field_41=entry[E_FIELD_41],
                field_42=entry[E_FIELD_42],
                field_43=entry[E_FIELD_43],
                field_44=entry[E_FIELD_44],
                field_45=entry[E_FIELD_45],
                unknown_07=bytes(entry[E_UNKNOWN_07 : E_UNKNOWN_07 + UNKNOWN_07_SIZE]),
                name_padding=bytes(name_region[terminator + 1 :]),
                win_time=_u32(entry, E_WIN_TIME),
                lose_time=_u32(entry, E_LOSE_TIME),
                reserved_35=_u32(entry, E_RESERVED_35),
                runout_numerator=_u32(entry, E_RUNOUT_NUMERATOR),
                runout_denominator=_u32(entry, E_RUNOUT_DENOMINATOR),
            )
        )
    return PrepareRoom(
        map_id=_u16(frame, H_MAP_ID),
        players=tuple(players),
        field_04=_u32(frame, H_FIELD_04),
        field_08=_u32(frame, H_FIELD_08),
        field_0c=frame[H_FIELD_0C],
        field_0d=frame[H_FIELD_0D],
        team_life=_u16(frame, H_TEAM_LIFE),
        field_10=frame[H_FIELD_10],
        room_locked=frame[H_ROOM_LOCKED],
        raw=bytes(frame),
    )
