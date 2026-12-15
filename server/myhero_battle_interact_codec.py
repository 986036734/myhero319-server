"""Pure-stdlib codec for MyHero (2013) battlefield physical NPC triggers (Family 0x04)
and post-match FightReward chest item/exp/stars protobuf grant (S2C 07/1e BoxData).

Every wire opcode, length, field offset, and protobuf tag below is statically
anchored in legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified by
``tools/recover_myhero_stage4_protocols.py``.

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

FAMILY_SCENE: Final[int] = 0x04
FAMILY_USER_DATA: Final[int] = 0x07

# Proven C2S 0x04 physical battlefield interaction opcodes
C2S_SCENE_TOUCH_PICKUP: Final[int] = 0x1D            # 6B:  0x100a154d
C2S_SPRINGBOARD_COMPRESS: Final[int] = 0x26          # 6B:  0x1009ffc1 ("请求挤压弹簧垫")
C2S_NPC_TRIGGER: Final[int] = 0x2B                   # 6B:  0x100a0258 / 0x100a1a11 ("触发Npc:%d,距离%.2f")
C2S_BUILDING_CONTACT: Final[int] = 0x41              # 6B:  0x100a00fe / 0x100a01d8
C2S_OTHER_OBJECT_HIT_NPC_TRIGGER: Final[int] = 0x64  # 11B: 0x100a1b9d ("OnOtherObjectHitNpcTrigger")
C2S_BATTLE_EXIT_TRIGGER: Final[int] = 0x74           # 2B:  0x100b8902

# Proven S2C responses
S2C_NPC_TRIGGER_VISUAL: Final[int] = 0x65            # 6B:  0x100b69a5 (GamePro_Main::fam04)
S2C_FIGHT_REWARD_BOX_DATA: Final[int] = 0x1E         # 4+N: 0x100b5cf9 (GamePro_Main::fam07 -> BoxData pb -> 0x11c4)

EVENT_UPDATE_BOX_ITEM: Final[int] = 0x11C4


class BattleInteractCodecError(ValueError):
    """Raised on malformed frame length, opcode, protobuf tag, or range error."""


def _check_u8(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFF):
        raise BattleInteractCodecError(f"{name} must be u8 int, got {val!r}")
    return val


def _check_u16(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFF):
        raise BattleInteractCodecError(f"{name} must be u16 int, got {val!r}")
    return val


def _check_u32(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFFFFFF):
        raise BattleInteractCodecError(f"{name} must be u32 int, got {val!r}")
    return val


def _check_hdr(raw: bytes, fam: int, cmd: int, exact_len: int | None = None, min_len: int = 2) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise BattleInteractCodecError(f"frame must be bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if exact_len is not None and len(data) != exact_len:
        raise BattleInteractCodecError(f"{fam:02x}/{cmd:02x} requires exact {exact_len}B, got {len(data)}B")
    if len(data) < min_len:
        raise BattleInteractCodecError(f"{fam:02x}/{cmd:02x} requires >= {min_len}B, got {len(data)}B")
    if data[0] != fam or data[1] != cmd:
        raise BattleInteractCodecError(f"expected {fam:02x}/{cmd:02x}, got {data[0]:02x}/{data[1]:02x}")
    return data


# ---------------------------------------------------------------------------
# Minimal pure-stdlib Protobuf helpers for command::userdata::BoxData
# ---------------------------------------------------------------------------
def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise BattleInteractCodecError(f"negative varint not supported: {value}")
    out = bytearray()
    v = value
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise BattleInteractCodecError("protobuf varint overflow")
    raise BattleInteractCodecError("truncated protobuf varint")


# ---------------------------------------------------------------------------
# Family 0x04 C2S / S2C Battlefield Physical Interaction Frames
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SceneNpcTriggerRequest:
    """C2S ``04/2b`` (6B): ``[04, 2b, u32_le npc_id]`` (``0x100a0258``, ``0x100a1a11``).

    Universal proximity/contact NPC trigger used for Hat-Station profession
    buildings, post-match FightReward 3D treasure chests, portals, and triggers.
    """

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SCENE, C2S_NPC_TRIGGER, _check_u32("npc_id", self.npc_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SceneNpcTriggerRequest":
        data = _check_hdr(raw, FAMILY_SCENE, C2S_NPC_TRIGGER, exact_len=6)
        return cls(npc_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SpringBoardCompressRequest:
    """C2S ``04/26`` (6B): ``[04, 26, u32_le npc_id]`` (``0x1009ffc1``, "请求挤压弹簧垫")."""

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SCENE, C2S_SPRINGBOARD_COMPRESS, _check_u32("npc_id", self.npc_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SpringBoardCompressRequest":
        data = _check_hdr(raw, FAMILY_SCENE, C2S_SPRINGBOARD_COMPRESS, exact_len=6)
        return cls(npc_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class BuildingContactRequest:
    """C2S ``04/41`` (6B): ``[04, 41, u32_le npc_id]`` (``0x100a00fe``, ``0x100a01d8``)."""

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SCENE, C2S_BUILDING_CONTACT, _check_u32("npc_id", self.npc_id))

    @classmethod
    def decode(cls, raw: bytes) -> "BuildingContactRequest":
        data = _check_hdr(raw, FAMILY_SCENE, C2S_BUILDING_CONTACT, exact_len=6)
        return cls(npc_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SceneTouchPickupRequest:
    """C2S ``04/1d`` (6B): ``[04, 1d, u32_le npc_id]`` (``0x100a154d``)."""

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SCENE, C2S_SCENE_TOUCH_PICKUP, _check_u32("npc_id", self.npc_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SceneTouchPickupRequest":
        data = _check_hdr(raw, FAMILY_SCENE, C2S_SCENE_TOUCH_PICKUP, exact_len=6)
        return cls(npc_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class OtherObjectHitNpcTriggerRequest:
    """C2S ``04/64`` (11B): ``[04, 64, u32_le obj_id, u8 obj_kind, u32_le trigger_npc_id]`` (``0x100a1b9d``)."""

    obj_id: int
    obj_kind: int
    trigger_npc_id: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIBI",
            FAMILY_SCENE,
            C2S_OTHER_OBJECT_HIT_NPC_TRIGGER,
            _check_u32("obj_id", self.obj_id),
            _check_u8("obj_kind", self.obj_kind),
            _check_u32("trigger_npc_id", self.trigger_npc_id),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "OtherObjectHitNpcTriggerRequest":
        data = _check_hdr(raw, FAMILY_SCENE, C2S_OTHER_OBJECT_HIT_NPC_TRIGGER, exact_len=11)
        _, _, oid, okind, tid = struct.unpack("<BBIBI", data)
        return cls(obj_id=oid, obj_kind=okind, trigger_npc_id=tid)


@dataclass(frozen=True)
class NpcTriggerVisualResponse:
    """S2C ``04/65`` (6B): ``[04, 65, u32_le npc_id]`` (``0x100b69a5``)."""

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SCENE, S2C_NPC_TRIGGER_VISUAL, _check_u32("npc_id", self.npc_id))

    @classmethod
    def decode(cls, raw: bytes) -> "NpcTriggerVisualResponse":
        data = _check_hdr(raw, FAMILY_SCENE, S2C_NPC_TRIGGER_VISUAL, exact_len=6)
        return cls(npc_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class StopBuildCakeRequest:
    """C2S ``04/74`` (2B): stop cake building, NOT quit/return to PrepareRoom.

    GameProduceMain.RequestStopBuidCake @ 0x100b88f0 checks CakeMgr+2;
    the actual QuitBattle callback emits events 0x4aa/0x4a9 (02/06 or 02/04).
    """

    def encode(self) -> bytes:
        return bytes((FAMILY_SCENE, C2S_BATTLE_EXIT_TRIGGER))

    @classmethod
    def decode(cls, raw: bytes) -> "StopBuildCakeRequest":
        _check_hdr(raw, FAMILY_SCENE, C2S_BATTLE_EXIT_TRIGGER, exact_len=2)
        return cls()


# Historical public name retained for byte compatibility only.
BattleExitTriggerRequest=StopBuildCakeRequest

# ---------------------------------------------------------------------------
# S2C 07/1e: command::userdata::BoxData (FightReward ege_UI_UpdateBoxItem 0x11c4)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FightRewardBoxDataResponse:
    """S2C ``07/1e`` (``4 + pb_len`` B): ``command::userdata::BoxData`` (``0x100b5cf9``).

    Protobuf schema proven in ``BoxData::MergePartialFromCodedStream`` (``0x1034ad50``):
    - field 1 (wire 0, tag ``0x08``): optional uint32 ``stars`` (``Program_Num_Stars``)
    - field 2 (wire 0, tag ``0x10``): optional uint32 ``exp`` (``Program_Num_Exp``)
    - field 3 (wire 2, tag ``0x1a``): optional bytes ``item_raw`` (client reads
      ``u16_le item_base_id`` at ``item_raw[4..5]`` for ``tableItemBase`` lookup at ``0x100b5f07``)
    - field 4 (wire 0, tag ``0x20``): optional uint32 ``level`` (embedded FileDescriptorProto)
    """

    stars: int | None = None
    exp: int | None = None
    item_raw: bytes | None = None
    level: int | None = None

    @classmethod
    def for_item_base_id(
        cls,
        item_base_id: int,
        *,
        prefix_u32: int = 0,
        trailing: bytes = b"",
        stars: int | None = None,
        exp: int | None = None,
        level: int | None = None,
    ) -> "FightRewardBoxDataResponse":
        raw_item = struct.pack("<IH", _check_u32("prefix_u32", prefix_u32), _check_u16("item_base_id", item_base_id)) + bytes(trailing)
        return cls(stars=stars, exp=exp, item_raw=raw_item, level=level)

    @property
    def item_base_id(self) -> int | None:
        if self.item_raw is None or len(self.item_raw) < 6:
            return None
        return struct.unpack_from("<H", self.item_raw, 4)[0]

    def encode_protobuf(self) -> bytes:
        pb = bytearray()
        if self.stars is not None:
            pb.append(0x08)
            pb.extend(_encode_varint(_check_u32("stars", self.stars)))
        if self.exp is not None:
            pb.append(0x10)
            pb.extend(_encode_varint(_check_u32("exp", self.exp)))
        if self.item_raw is not None:
            if not isinstance(self.item_raw, (bytes, bytearray)):
                raise BattleInteractCodecError("item_raw must be bytes")
            raw = bytes(self.item_raw)
            pb.append(0x1A)
            pb.extend(_encode_varint(len(raw)))
            pb.extend(raw)
        if self.level is not None:
            pb.append(0x20)
            pb.extend(_encode_varint(_check_u32("level", self.level)))
        return bytes(pb)

    def encode(self) -> bytes:
        pb = self.encode_protobuf()
        return struct.pack("<BBH", FAMILY_USER_DATA, S2C_FIGHT_REWARD_BOX_DATA, _check_u16("pb_len", len(pb))) + pb

    @classmethod
    def decode(cls, raw: bytes) -> "FightRewardBoxDataResponse":
        data = _check_hdr(raw, FAMILY_USER_DATA, S2C_FIGHT_REWARD_BOX_DATA, min_len=4)
        pb_len = struct.unpack_from("<H", data, 2)[0]
        if len(data) != 4 + pb_len:
            raise BattleInteractCodecError(f"07/1e pb_len={pb_len} requires {4 + pb_len}B, got {len(data)}B")
        pb = data[4:]
        pos = 0
        stars = exp = level = None
        item_raw = None
        while pos < len(pb):
            tag, pos = _decode_varint(pb, pos)
            field_no = tag >> 3
            wire_type = tag & 0x7
            if field_no == 1 and wire_type == 0:
                stars, pos = _decode_varint(pb, pos)
            elif field_no == 2 and wire_type == 0:
                exp, pos = _decode_varint(pb, pos)
            elif field_no == 3 and wire_type == 2:
                slen, pos = _decode_varint(pb, pos)
                if pos + slen > len(pb):
                    raise BattleInteractCodecError("truncated BoxData field 3 bytes")
                item_raw = pb[pos : pos + slen]
                pos += slen
            elif field_no == 4 and wire_type == 0:
                level, pos = _decode_varint(pb, pos)
            else:
                raise BattleInteractCodecError(f"unexpected BoxData protobuf field={field_no} wire_type={wire_type}")
        return cls(stars=stars, exp=exp, item_raw=item_raw, level=level)


__all__ = [
    "FAMILY_SCENE",
    "FAMILY_USER_DATA",
    "C2S_SCENE_TOUCH_PICKUP",
    "C2S_SPRINGBOARD_COMPRESS",
    "C2S_NPC_TRIGGER",
    "C2S_BUILDING_CONTACT",
    "C2S_OTHER_OBJECT_HIT_NPC_TRIGGER",
    "C2S_BATTLE_EXIT_TRIGGER",
    "S2C_NPC_TRIGGER_VISUAL",
    "S2C_FIGHT_REWARD_BOX_DATA",
    "EVENT_UPDATE_BOX_ITEM",
    "BattleInteractCodecError",
    "SceneNpcTriggerRequest",
    "SpringBoardCompressRequest",
    "BuildingContactRequest",
    "SceneTouchPickupRequest",
    "OtherObjectHitNpcTriggerRequest",
    "NpcTriggerVisualResponse",
    "BattleExitTriggerRequest",
    "StopBuildCakeRequest",
    "FightRewardBoxDataResponse",
]
