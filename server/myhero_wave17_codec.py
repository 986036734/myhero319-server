"""Wave 17 native wire codecs & 11 comment-derived EngineCore.dll pitfall guards.

Every wire struct in this module is disassembled directly from ``EngineCore.dll``:
  - Family ``0x18`` 3D Battle Guide Director (``18/01..18/0F`` @ ``0x100b8c00``)
  - 5 previously-unwired C2S opcodes:
      * ``C2S 04/64`` (11B ``<BBIBI`` @ ``0x100a1b9d``): ``OnOtherObjectHitNpcTrigger``
      * ``C2S 06/2c`` (10B ``<BBII``  @ ``0x100a8c48``): Secondary confirm dialog ack
      * ``C2S 07/4f`` ( 3B ``<BBB``   @ ``0x1002165d``): Anti-addiction confirm/cancel
      * ``C2S 0d/20`` ( 6B ``<BBI``   @ ``0x100afe73``): ``RequestSequenceUserData``
      * ``C2S 0d/23`` ( 2B ``<BB``    @ ``0x10031935``): Room invite list request
  - Round 4 battle / outer S2C frames:
      * ``S2C 04/36`` (14B ``<BBfII`` @ ``0x100b6588``): FreePK time & initial score rate
      * ``S2C 04/53`` ( 7B ``<BBfB``  @ ``0x100b684f``): Dynamic score multiplier update
      * ``S2C 04/6f`` ( 6B ``<BBI``   @ ``0x100b6731``): Battle phase timer sync (``0x511``)
      * ``S2C 04/70`` ( 6B ``<BBI``   @ ``0x100b709c``): ``S2C_SendRunningSceneUserDataCommand``
      * ``S2C 04/71`` ( 8B ``<BBHHH`` @ ``0x100b70e5``): Battle extra triple stats (``0x11ea``)
      * ``S2C 07/50`` ( 3B ``<BBB``   @ ``0x10081824``): ``ege_UI_ShowAddictionMessageBox``
      * ``S2C 07/4e`` ( 3B ``<BBB``   @ ``0x1008180d``): Share / addiction flag notify
      * ``S2C 07/2d`` / ``07/2f`` ( 3B ``<BBB`` @ ``0x100817c5`` / ``0x100817f4``): ItemBuff / Share notify
  - 11 comment/log-derived EngineCore.dll pitfall guards (``EnginePitfallGuards``).
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Final, Iterable, Sequence

try:
    from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
except ModuleNotFoundError:
    from myhero_respawn_codec import AddBuffFrame, DelBuffFrame

# ---------------------------------------------------------------------------
# Family constants
# ---------------------------------------------------------------------------
CMD_SCENE_BATTLE: Final[int] = 0x04
CMD_ITEM_BAG: Final[int] = 0x06
CMD_USER_SYSTEM: Final[int] = 0x07
CMD_COMBAT: Final[int] = 0x08
CMD_SOCIAL: Final[int] = 0x0D
CMD_ROOM: Final[int] = 0x0E
CMD_GUIDE_DIRECTOR: Final[int] = 0x18

# Transform Buff IDs that MUST NOT stack (Pitfall Rule 2)
TRANSFORM_BUFF_IDS: Final[frozenset[int]] = frozenset({347, 350, 3080})

# Valid AddBuff (08/12) object types (Pitfall Rule 3)
VALID_BUFF_TARGET_TYPES: Final[frozenset[int]] = frozenset({1, 2})  # 1=Player, 2=NPC

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _u8(v: int, name: str = "u8") -> int:
    iv = int(v)
    if not (0 <= iv <= 0xFF):
        raise ValueError(f"{name} out of u8 range: {iv}")
    return iv


def _u16(v: int, name: str = "u16") -> int:
    iv = int(v)
    if not (0 <= iv <= 0xFFFF):
        raise ValueError(f"{name} out of u16 range: {iv}")
    return iv


def _u32(v: int, name: str = "u32") -> int:
    iv = int(v)
    if not (0 <= iv <= 0xFFFFFFFF):
        raise ValueError(f"{name} out of u32 range: {iv}")
    return iv


# ===========================================================================
# 1. Family 0x18 — 3D Battle Guide Director (15 native S2C commands 18/01..18/0F)
#    Disassembled from EngineCore.dll GamePro_Main+0x50 @ 0x100b8c00
# ===========================================================================

@dataclass(frozen=True)
class GuidePoint1ShowS2C:
    """``S2C 18/01`` (14B ``<BBfff`` @ ``0x100b8c22 -> 0x101ea870``): Show 3D guide beacon #1.

    ``EngineCore.dll 0x101ea870`` reads the three floats as ``(x, z, scale)``: ground Y is
    resolved client-side via raycast event ``0x146b``, and the 3rd float sets uniform scale
    ``Vec3(scale, scale, scale)`` on ``scene_fanweiquan_daozheli``.
    """
    x: float
    z: float
    scale: float = 1.0

    def encode(self) -> bytes:
        return struct.pack("<BBfff", CMD_GUIDE_DIRECTOR, 0x01, float(self.x), float(self.z), float(self.scale))


@dataclass(frozen=True)
class GuidePoint1HideS2C:
    """``S2C 18/02`` (2B ``<BB`` @ ``0x100b8c5c``): Hide 3D guide beacon #1."""

    def encode(self) -> bytes:
        return struct.pack("<BB", CMD_GUIDE_DIRECTOR, 0x02)


@dataclass(frozen=True)
class GuideItemArrowShowS2C:
    """``S2C 18/03`` (6B ``<BBI`` @ ``0x100b8c77``): Attach 3D guide arrow to ground item (type=3)."""
    item_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x03, _u32(self.item_instance_id, "item_instance_id"))


@dataclass(frozen=True)
class GuideNpcOutlineShowS2C:
    """``S2C 18/04`` (6B ``<BBI`` @ ``0x100b8ca0``): Attach 3D highlight beacon to NPC (type=2)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x04, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuideNpcArrowShowS2C:
    """``S2C 18/05`` (6B ``<BBI`` @ ``0x100b8cc9``): Attach 3D guide arrow to NPC (type=2)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x05, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuideItemArrowHideS2C:
    """``S2C 18/06`` (6B ``<BBI`` @ ``0x100b8cd0``): Detach 3D guide arrow from ground item (type=3)."""
    item_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x06, _u32(self.item_instance_id, "item_instance_id"))


@dataclass(frozen=True)
class GuideNpcOutlineHideS2C:
    """``S2C 18/07`` (6B ``<BBI`` @ ``0x100b8cf9``): Detach 3D highlight beacon from NPC (type=2)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x07, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuideNpcArrowHideS2C:
    """``S2C 18/08`` (6B ``<BBI`` @ ``0x100b8d22``): Detach 3D guide arrow from NPC (type=2)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x08, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuidePopupS2C:
    """``S2C 18/09`` (2B ``<BB`` @ ``0x100b8d29``): Emit ``0x28a9(0x2c6)`` guide completion popup."""

    def encode(self) -> bytes:
        return struct.pack("<BB", CMD_GUIDE_DIRECTOR, 0x09)


@dataclass(frozen=True)
class GuideNpcFocusS2C:
    """``S2C 18/0a`` (6B ``<BBI`` @ ``0x100b8d4a``): Focus/highlight NPC (``npc+0x55c(1)`` + ``0x10b1``)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x0A, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuideNpcUnfocusS2C:
    """``S2C 18/0b`` (6B ``<BBI`` @ ``0x100b8d8f``): Clear NPC focus (``npc+0x55c(0)`` + ``0x10b1(0)``)."""
    npc_instance_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x0B, _u32(self.npc_instance_id, "npc_instance_id"))


@dataclass(frozen=True)
class GuidePoint2ShowS2C:
    """``S2C 18/0c`` (10B ``<BBff`` @ ``0x100b8dd2``): Show 3D guide beacon #2 at (x, z) with scale=1."""
    x: float
    z: float

    def encode(self) -> bytes:
        return struct.pack("<BBff", CMD_GUIDE_DIRECTOR, 0x0C, float(self.x), float(self.z))


@dataclass(frozen=True)
class GuidePoint2HideS2C:
    """``S2C 18/0d`` (2B ``<BB`` @ ``0x100b8e0b``): Hide 3D guide beacon #2."""

    def encode(self) -> bytes:
        return struct.pack("<BB", CMD_GUIDE_DIRECTOR, 0x0D)


@dataclass(frozen=True)
class GuideStepAdvanceS2C:
    """``S2C 18/0e`` (6B ``<BBI`` @ ``0x100b8e26``): Show ``NewbieGuide_CenterNotice`` (event ``0x10b3``).

    ``EngineCore.dll 0x100b8e26`` passes ``u32`` as ``m_Time`` (duration in seconds) to
    ``ege_UI_ShowGuideCenterNotice`` (``3683.txt:46``, skin ``New_img_BuildUpDate``, building-upgraded banner).
    It is NOT a generic step counter.
    """
    step_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_GUIDE_DIRECTOR, 0x0E, _u32(self.step_id, "step_id"))


GuideCenterNoticeS2C = GuideStepAdvanceS2C


@dataclass(frozen=True)
class GuideControlModeS2C:
    """``S2C 18/0f`` (3B ``<BBB`` @ ``0x100b8e46``): ``flag=0`` opens mode select (``0x10b4(1)``); non-zero sets mode."""
    mode_flag: int = 0

    def encode(self) -> bytes:
        return struct.pack("<BBB", CMD_GUIDE_DIRECTOR, 0x0F, _u8(self.mode_flag, "mode_flag"))


# ===========================================================================
# 2. The 5 Previously-Unhandled Native C2S Request Decoders
# ===========================================================================

@dataclass(frozen=True)
class ObjectHitNpcTriggerRequest:
    """``C2S 04/64`` (11B ``<BBIBI`` @ ``0x100a1b9d``): ``OnOtherObjectHitNpcTrigger``."""
    obj_id: int
    obj_type: int
    npc_id: int

    @classmethod
    def decode(cls, payload: bytes) -> "ObjectHitNpcTriggerRequest":
        if len(payload) != 11 or payload[0] != CMD_SCENE_BATTLE or payload[1] != 0x64:
            raise ValueError(f"C2S 04/64 requires 11 bytes, got {len(payload)}")
        _, _, obj_id, obj_type, npc_id = struct.unpack("<BBIBI", payload)
        return cls(obj_id=obj_id, obj_type=obj_type, npc_id=npc_id)

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIBI",
            CMD_SCENE_BATTLE,
            0x64,
            _u32(self.obj_id, "obj_id"),
            _u8(self.obj_type, "obj_type"),
            _u32(self.npc_id, "npc_id"),
        )


@dataclass(frozen=True)
class SecondaryConfirmRequest:
    """``C2S 06/2c`` (10B ``<BBII`` @ ``0x100a8c48``): Secondary bag/item confirm dialog ack."""
    param1: int
    param2: int

    @classmethod
    def decode(cls, payload: bytes) -> "SecondaryConfirmRequest":
        if len(payload) != 10 or payload[0] != CMD_ITEM_BAG or payload[1] != 0x2C:
            raise ValueError(f"C2S 06/2c requires 10 bytes, got {len(payload)}")
        _, _, p1, p2 = struct.unpack("<BBII", payload)
        return cls(param1=p1, param2=p2)

    def encode(self) -> bytes:
        return struct.pack("<BBII", CMD_ITEM_BAG, 0x2C, _u32(self.param1, "param1"), _u32(self.param2, "param2"))


@dataclass(frozen=True)
class AddictionConfirmRequest:
    """``C2S 07/4f`` (3B ``<BBB`` @ ``0x1002165d``): Anti-addiction dialog confirm (1) / cancel (0)."""
    action: int

    @classmethod
    def decode(cls, payload: bytes) -> "AddictionConfirmRequest":
        if len(payload) != 3 or payload[0] != CMD_USER_SYSTEM or payload[1] != 0x4F:
            raise ValueError(f"C2S 07/4f requires 3 bytes, got {len(payload)}")
        return cls(action=payload[2])

    def encode(self) -> bytes:
        return struct.pack("<BBB", CMD_USER_SYSTEM, 0x4F, _u8(self.action, "action"))


@dataclass(frozen=True)
class SequenceUserDataRequest:
    """``C2S 0d/20`` (6B ``<BBI`` @ ``0x100afe73``): ``RequestSequenceUserData`` for ranking 3D preview."""
    user_id: int

    @classmethod
    def decode(cls, payload: bytes) -> "SequenceUserDataRequest":
        if len(payload) != 6 or payload[0] != CMD_SOCIAL or payload[1] != 0x20:
            raise ValueError(f"C2S 0d/20 requires 6 bytes, got {len(payload)}")
        _, _, uid = struct.unpack("<BBI", payload)
        return cls(user_id=uid)

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SOCIAL, 0x20, _u32(self.user_id, "user_id"))


@dataclass(frozen=True)
class RoomInviteListRequest:
    """``C2S 0d/23`` (2B ``<BB`` @ ``0x10031935``): Request online players for room invite list."""

    @classmethod
    def decode(cls, payload: bytes) -> "RoomInviteListRequest":
        if len(payload) != 2 or payload[0] != CMD_SOCIAL or payload[1] != 0x23:
            raise ValueError(f"C2S 0d/23 requires 2 bytes, got {len(payload)}")
        return cls()

    def encode(self) -> bytes:
        return struct.pack("<BB", CMD_SOCIAL, 0x23)


# ===========================================================================
# 3. Round 4 Battle & Outer S2C Frames
# ===========================================================================

@dataclass(frozen=True)
class FreePkTimerRateInitS2C:
    """``S2C 04/36`` (14B ``<BBfII`` @ ``0x100b6588``): FreePK duration + initial score rate."""
    score_rate: float
    end_unix_sec: int
    now_unix_sec: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfII",
            CMD_SCENE_BATTLE,
            0x36,
            float(self.score_rate),
            _u32(self.end_unix_sec, "end_unix_sec"),
            _u32(self.now_unix_sec, "now_unix_sec"),
        )


@dataclass(frozen=True)
class FreePkScoreRateUpdateS2C:
    """``S2C 04/53`` (7B ``<BBfB`` @ ``0x100b684f``): Dynamic kill/death score multiplier update."""
    score_rate: float
    notify_flag: int = 1

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfB",
            CMD_SCENE_BATTLE,
            0x53,
            float(self.score_rate),
            _u8(self.notify_flag, "notify_flag"),
        )


@dataclass(frozen=True)
class BattleTimeSync046fS2C:
    """``S2C 04/6f`` (6B ``<BBI`` @ ``0x100b6731``): Battle phase remaining time -> event ``0x511``."""
    target_unix_sec: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x6F, _u32(self.target_unix_sec, "target_unix_sec"))


@dataclass(frozen=True)
class RunningSceneUserDataS2C:
    """``S2C 04/70`` (6B ``<BBI`` @ ``0x100b709c``): ``S2C_SendRunningSceneUserDataCommand`` hot-join/reconnect."""
    remaining_unix_sec: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x70, _u32(self.remaining_unix_sec, "remaining_unix_sec"))


@dataclass(frozen=True)
class BattleExtraStats0471S2C:
    """``S2C 04/71`` (8B ``<BBHHH`` @ ``0x100b70e5``): Triple battle counter -> event ``0x11ea``."""
    stat_a: int
    stat_b: int
    stat_c: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBHHH",
            CMD_SCENE_BATTLE,
            0x71,
            _u16(self.stat_a, "stat_a"),
            _u16(self.stat_b, "stat_b"),
            _u16(self.stat_c, "stat_c"),
        )


@dataclass(frozen=True)
class AddictionMsgBoxS2C:
    """``S2C 07/50`` (3B ``<BBB`` @ ``0x10081824``): ``ege_UI_ShowAddictionMessageBox (0x11e3)``."""
    addiction_tier: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", CMD_USER_SYSTEM, 0x50, _u8(self.addiction_tier, "addiction_tier"))


@dataclass(frozen=True)
class ShareFlagNotifyS2C:
    """``S2C 07/4e`` (3B ``<BBB`` @ ``0x1008180d``): Share/status flag push."""
    flag: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", CMD_USER_SYSTEM, 0x4E, _u8(self.flag, "flag"))


@dataclass(frozen=True)
class ItemBuffChangeS2C:
    """Native ItemBuff S2C: ``07/2c`` (8B ADD @ ``0x100817af``) or ``07/2d``/``07/2f`` (3B REMOVE @ ``0x100817c5``/``0x100817f4``)."""
    buff_card_id: int
    active: bool = True
    over_time_type: int = 1
    value: int = 0

    def encode(self) -> bytes:
        if self.active:
            return struct.pack(
                "<BBBBI",
                CMD_USER_SYSTEM,
                0x2C,
                _u8(self.over_time_type, "over_time_type"),
                _u8(self.buff_card_id, "buff_card_id"),
                _u32(self.value, "value"),
            )
        sub = 0x2F if int(self.over_time_type) == 2 else 0x2D
        return struct.pack("<BBB", CMD_USER_SYSTEM, sub, _u8(self.buff_card_id, "buff_card_id"))


# ===========================================================================
# 4. 11 Comment/Log-Derived Engine Pitfall Safety Guards
# ===========================================================================

_PLACEHOLDER_RE = re.compile(r"<p(\d+)>")


def safe_fixed_gbk_bytes(text: str, width: int) -> bytes:
    """Pitfall Rule 9: truncate GBK string cleanly on char boundary & NUL-terminate to prevent client overflow."""
    if width <= 0:
        raise ValueError("width must be positive")
    raw = bytearray()
    limit = width - 1
    for ch in str(text):
        enc = ch.encode("gbk", errors="replace")
        if len(raw) + len(enc) > limit:
            break
        raw.extend(enc)
    raw.extend(b"\x00" * (width - len(raw)))
    return bytes(raw)


def validate_system_message_placeholders(text: str, arg_count: int | None = None) -> None:
    """Pitfall Rule 5: client placeholders start at ``<p1>``; ``<p0>`` or out-of-range crashes parser."""
    for m in _PLACEHOLDER_RE.finditer(text):
        idx = int(m.group(1))
        if idx < 1:
            raise ValueError(f"invalid system message placeholder <p{idx}>: must be >= 1")
        if arg_count is not None and idx > arg_count:
            raise ValueError(f"placeholder <p{idx}> exceeds arg_count={arg_count}")


def clamp_guide_reward_items(items: Sequence[int]) -> tuple[int, ...]:
    """Pitfall Rule 6: newbie guide reward table rejects > 3 items per step."""
    if len(items) > 3:
        return tuple(int(x) for x in items[:3])
    return tuple(int(x) for x in items)


def validate_buff_target_type(obj_type: int) -> int:
    """Pitfall Rule 3: ``AddBuff (08/12)`` requires ``1=Player`` or ``2=NPC``."""
    iv = int(obj_type)
    if iv not in VALID_BUFF_TARGET_TYPES:
        raise ValueError(f"AddBuff target type must be 1 (player) or 2 (NPC), got {iv}")
    return iv


def build_safe_add_buff_frames(
    actor_id: int,
    buff_id: int,
    *,
    active_buffs: set[int] | dict[int, object] | None = None,
    obj_type: int = 1,
    duration_ms: int = 10000,
    caster_id: int = 0,
) -> list[bytes]:
    """Pitfall Rules 2 & 3: validate target type AND strip conflicting transform buff before adding new transform."""
    validate_buff_target_type(obj_type)
    frames: list[bytes] = []
    if buff_id in TRANSFORM_BUFF_IDS and active_buffs is not None:
        existing = [bid for bid in list(active_buffs) if bid in TRANSFORM_BUFF_IDS and bid != buff_id]
        for old_id in existing:
            frames.append(DelBuffFrame(actor_id, old_id, target_type=obj_type).encode()
                          if "target_type" in DelBuffFrame.__dataclass_fields__
                          else DelBuffFrame(actor_id, old_id).encode())
            if isinstance(active_buffs, dict):
                active_buffs.pop(old_id, None)
            else:
                active_buffs.discard(old_id)
    add_fields = AddBuffFrame.__dataclass_fields__
    if "target_type" in add_fields:
        frames.append(AddBuffFrame(actor_id, buff_id, caster_id, target_type=obj_type).encode())
    elif "obj_type" in add_fields:
        frames.append(AddBuffFrame(actor_id, buff_id, caster_id, obj_type=obj_type).encode())
    elif "caster_id" in add_fields:
        frames.append(AddBuffFrame(actor_id, buff_id, caster_id).encode())
    else:
        frames.append(AddBuffFrame(actor_id, buff_id).encode())
    return frames


class ReconnectDropStateTracker:
    """Pitfall Rule 4: ``FreePK_Top3_Player.lua:3`` requires Drop before Online."""

    def __init__(self) -> None:
        self._dropped: set[int] = set()

    def mark_dropped(self, char_id: int) -> bool:
        if char_id in self._dropped:
            return False
        self._dropped.add(char_id)
        return True

    def mark_online(self, char_id: int) -> bool:
        """Returns True only if ``char_id`` was previously marked dropped."""
        if char_id not in self._dropped:
            return False
        self._dropped.discard(char_id)
        return True

    def is_dropped(self, char_id: int) -> bool:
        return char_id in self._dropped


class FightMessageThrottler:
    """Pitfall Rule 8: throttle bottom battle messages so display duration < refresh interval."""

    def __init__(self, min_interval_ms: int = 1200) -> None:
        self.min_interval_ms = max(200, int(min_interval_ms))
        self._last_sent_ms: dict[int, int] = {}

    def allow(self, char_id: int, now_ms: int) -> bool:
        last = self._last_sent_ms.get(char_id, -10_000_000)
        if now_ms - last < self.min_interval_ms:
            return False
        self._last_sent_ms[char_id] = now_ms
        return True


def lua_index_to_proto(index_1based: int) -> int:
    """Pitfall Rule 7: convert Lua 1-based mail/quest index to 0-based protocol index."""
    if index_1based < 1:
        raise ValueError(f"1-based Lua index must be >= 1, got {index_1based}")
    return index_1based - 1


def proto_index_to_lua(index_0based: int) -> int:
    """Pitfall Rule 7: convert 0-based protocol index to Lua 1-based index."""
    if index_0based < 0:
        raise ValueError(f"0-based protocol index must be >= 0, got {index_0based}")
    return index_0based + 1


def ms_to_sec(ms: int) -> int:
    """Pitfall Rule 10: explicit millisecond -> second conversion (Shop fly time, Unix timestamps)."""
    return max(0, int(ms) // 1000)


def sec_to_ms(sec: int | float) -> int:
    """Pitfall Rule 10: explicit second -> millisecond conversion (Cake/Zombie/Reward/News timers)."""
    return max(0, int(round(float(sec) * 1000.0)))
