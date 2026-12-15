"""Pure-stdlib codec & table-verified catalog for MyHero (2013) Family 0x08
charge/missile/status/error/effect-list wire packets and all 6x2+ profession tiers.

Complements existing combat/loadout modules and reuses respawn status entries:
- ``server/myhero_combat_codec.py``  (C2S 08/01, S2C 08/02, 08/17, 08/19, 07/02, 04/15/1c/21/4d)
- ``server/myhero_loadout_codec.py`` (S2C 07/0c, 04/24, 08/03, 08/04)

Every wire offset, width, length, error string, and table entry is statically
verified against legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and v3 ``Resource.data`` tables
(``ProfessionLevel.tbl32``, ``SkillBase.tbl32``, ``SkillTarget.tbl32``,
``StatusBase.tbl32``, ``EquipBase.tbl32``, ``ItemBase.tbl32``) by
``tools/recover_myhero_profession_skill_catalog.py``.

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, Mapping, Sequence, Tuple

FAMILY_COMBAT: Final[int] = 0x08

# ---------------------------------------------------------------------------
# Proven Family 0x08 opcodes NOT modeled in myhero_combat_codec / myhero_loadout_codec
# ---------------------------------------------------------------------------
C2S_START_CHARGE_SKILL: Final[int] = 0x16  # 4B: C2S_MainPlayerStartCharge (0x100db330) -> pairs w/ S2C 08/17
C2S_RELEASE_MISSILE: Final[int] = 0x18     # 19+12*N B: C2S_MainPlayerReleaseMissile (0x100dae90) -> pairs w/ S2C 08/19

S2C_REMOVE_STATUS: Final[int] = 0x09       # 10B: SODM+0x98 -> DelOneBuff (0x101e7880)
S2C_ADD_STATUS_LIST: Final[int] = 0x11     # 9+9*N B: SODM+0x90 -> AddOneBuff loop (0x101e77e0)
S2C_ADD_STATUS_SINGLE: Final[int] = 0x12   # 16B: SODM+0x94 -> AddOneBuff single (0x101e7780)
S2C_SKILL_USE_ERROR: Final[int] = 0x13     # 5B: GamePro_Main::fam08 skill error (0x100b756c)
S2C_SKILL_EFFECT_RESULT: Final[int] = 0x22 # 11+20*N B: SkillManager+0x4c (0x100da300)

ACTOR_KIND_CHARACTER: Final[int] = 1
ACTOR_KIND_NPC: Final[int] = 2

STATUS_ENTRY_LENGTH: Final[int] = 9
MISSILE_C2S_HEADER_LENGTH: Final[int] = 19
MISSILE_TARGET_POS_LENGTH: Final[int] = 12
SKILL_EFFECT_HEADER_LENGTH: Final[int] = 11
SKILL_EFFECT_ENTRY_LENGTH: Final[int] = 20


class ProfessionSkillCodecError(ValueError):
    """Raised on malformed frame length, opcode, or invalid field value."""


def _check_int(name: str, val: int, lo: int, hi: int) -> int:
    if type(val) is not int and not isinstance(val, IntEnum):
        raise ProfessionSkillCodecError(f"{name} must be int, got {type(val).__name__}")
    ival = int(val)
    if not (lo <= ival <= hi):
        raise ProfessionSkillCodecError(f"{name}={ival} out of range [{lo}, {hi}]")
    return ival


def _check_u8(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFF)


def _check_u16(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFFFF)


def _check_u32(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFFFFFFFF)


def _check_f32(name: str, val: float) -> float:
    if type(val) not in (int, float) or not math.isfinite(val):
        raise ProfessionSkillCodecError(f"{name} must be finite float, got {val!r}")
    if abs(val) > 3.4028234663852886e38:
        raise ProfessionSkillCodecError(f"{name} exceeds float32 range")
    return float(val)


def _check_header(raw: bytes, cmd: int, exact_len: int | None = None, min_len: int = 2) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise ProfessionSkillCodecError(f"frame must be bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if exact_len is not None and len(data) != exact_len:
        raise ProfessionSkillCodecError(f"08/{cmd:02x} requires exact {exact_len}B, got {len(data)}B")
    if len(data) < min_len:
        raise ProfessionSkillCodecError(f"08/{cmd:02x} requires >= {min_len}B, got {len(data)}B")
    if data[0] != FAMILY_COMBAT or data[1] != cmd:
        raise ProfessionSkillCodecError(f"expected header 08/{cmd:02x}, got {data[0]:02x}/{data[1]:02x}")
    return data


# ---------------------------------------------------------------------------
# C2S 08/16 (StartCharge) & C2S 08/18 (ReleaseMissile)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class StartChargeSkillRequest:
    """C2S ``08/16`` (4B): ``[08, 16, u16_le skill_id]`` (``0x100db330``).

    Logs ``C2S_MainPlayerStartCharge id : %d ! time[%u]`` at ``0x100db38b``.
    Pairs with ``S2C 08/17`` (``StartXuliSkillFrame`` in ``myhero_combat_codec``).
    """

    skill_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBH", FAMILY_COMBAT, C2S_START_CHARGE_SKILL, _check_u16("skill_id", self.skill_id))

    @classmethod
    def decode(cls, raw: bytes) -> "StartChargeSkillRequest":
        data = _check_header(raw, C2S_START_CHARGE_SKILL, exact_len=4)
        return cls(skill_id=struct.unpack_from("<H", data, 2)[0])


@dataclass(frozen=True)
class ReleaseMissileRequest:
    """C2S ``08/18`` (``19 + 12*N`` B): ``C2S_MainPlayerReleaseMissile`` (``0x100dae90``).

    Layout proven at ``0x100daec3..0x100db125``:
    - ``[0..1]``   ``08 18``
    - ``[2..3]``   u16 LE ``skill_id``
    - ``[4]``      u8     ``skill_level``
    - ``[5]``      u8     ``has_locked_target`` (0 or 1; set to 1 if any target id != 0/-1)
    - ``[6]``      u8     ``count``
    - ``[7..18]``  f32x3  ``origin_x, origin_y, origin_z`` (from ``Character::vtable+0x2dc``)
    - ``[19+12i]`` f32x3  ``target_positions[i]`` = ``(x, y, z)``
    Total length ``19 + 12 * count`` proven by ``lea ecx, [eax*4 + 0x13]`` (with ``eax = 3*count``) at ``0x100db11a``.
    Pairs with ``S2C 08/19`` (``StartMissileFrame`` in ``myhero_combat_codec``).
    """

    skill_id: int
    skill_level: int
    has_locked_target: bool
    origin_x: float
    origin_y: float
    origin_z: float
    target_positions: Tuple[Tuple[float, float, float], ...] = ()

    def encode(self) -> bytes:
        sid = _check_u16("skill_id", self.skill_id)
        slv = _check_u8("skill_level", self.skill_level)
        if type(self.has_locked_target) is not bool:
            raise ProfessionSkillCodecError("has_locked_target must be bool")
        count = _check_u8("target_count", len(self.target_positions))
        out = bytearray(
            struct.pack(
                "<BBHBBBfff",
                FAMILY_COMBAT,
                C2S_RELEASE_MISSILE,
                sid,
                slv,
                1 if self.has_locked_target else 0,
                count,
                _check_f32("origin_x", self.origin_x),
                _check_f32("origin_y", self.origin_y),
                _check_f32("origin_z", self.origin_z),
            )
        )
        for i, pos in enumerate(self.target_positions):
            if len(pos) != 3:
                raise ProfessionSkillCodecError(f"target_positions[{i}] must be 3-tuple")
            out.extend(
                struct.pack(
                    "<fff",
                    _check_f32(f"tx[{i}]", pos[0]),
                    _check_f32(f"ty[{i}]", pos[1]),
                    _check_f32(f"tz[{i}]", pos[2]),
                )
            )
        return bytes(out)

    @classmethod
    def decode(cls, raw: bytes) -> "ReleaseMissileRequest":
        data = _check_header(raw, C2S_RELEASE_MISSILE, min_len=MISSILE_C2S_HEADER_LENGTH)
        _, _, sid, slv, locked, count, ox, oy, oz = struct.unpack_from("<BBHBBBfff", data, 0)
        expected = MISSILE_C2S_HEADER_LENGTH + count * MISSILE_TARGET_POS_LENGTH
        if len(data) != expected:
            raise ProfessionSkillCodecError(f"08/18 count={count} requires {expected}B, got {len(data)}B")
        positions = []
        off = MISSILE_C2S_HEADER_LENGTH
        for _ in range(count):
            positions.append(struct.unpack_from("<fff", data, off))
            off += MISSILE_TARGET_POS_LENGTH
        return cls(
            skill_id=sid,
            skill_level=slv,
            has_locked_target=(locked != 0),
            origin_x=ox,
            origin_y=oy,
            origin_z=oz,
            target_positions=tuple(positions),
        )


# ---------------------------------------------------------------------------
# S2C 08/09 (RemoveStatus), S2C 08/11 (AddStatusList), S2C 08/12 (AddStatusSingle)
# ---------------------------------------------------------------------------
# These are object-source fields, not duration. Reuse the already deployed
# native buff entry so list/single/death effects cannot disagree on the wire.
try:
    from server.myhero_respawn_codec import BuffEntry as StatusEntry, AddBuffFrame, AddBuffListFrame, DelBuffFrame
except ModuleNotFoundError:
    from myhero_respawn_codec import BuffEntry as StatusEntry, AddBuffFrame, AddBuffListFrame, DelBuffFrame


@dataclass(frozen=True)
class RemoveStatusFrame:
    """S2C ``08/09`` (10B): ``SODM+0x98`` -> ``DelOneBuff`` (``0x101e7880``)."""

    actor_id: int
    actor_kind: int
    status_id: int
    u8_at_09: int = 0

    def encode(self) -> bytes:
        return DelBuffFrame(obj_id=self.actor_id,status_id=self.status_id,
            obj_kind=self.actor_kind,skip_end_effect_flag=self.u8_at_09).encode()

    @classmethod
    def decode(cls, raw: bytes) -> "RemoveStatusFrame":
        data = _check_header(raw, S2C_REMOVE_STATUS, exact_len=10)
        _, _, aid, akind, sid, u8_9 = struct.unpack("<BBIBHB", data)
        return cls(actor_id=aid, actor_kind=akind, status_id=sid, u8_at_09=u8_9)


@dataclass(frozen=True)
class AddStatusListFrame:
    """S2C ``08/11`` (``9 + 9*N`` B): ``SODM+0x90`` status list (``0x101e77e0``)."""

    actor_id: int
    actor_kind: int
    entries: Tuple[StatusEntry, ...] = ()

    def encode(self) -> bytes:
        return AddBuffListFrame(obj_id=self.actor_id,obj_kind=self.actor_kind,
                                entries=tuple(self.entries)).encode()

    @classmethod
    def decode(cls, raw: bytes) -> "AddStatusListFrame":
        data = _check_header(raw, S2C_ADD_STATUS_LIST, min_len=9)
        _, _, aid, akind, count = struct.unpack_from("<BBIBH", data, 0)
        expected = 9 + count * STATUS_ENTRY_LENGTH
        if len(data) != expected:
            raise ProfessionSkillCodecError(f"08/11 count={count} requires {expected}B, got {len(data)}B")
        entries = tuple(
            StatusEntry.decode(data[9 + i * STATUS_ENTRY_LENGTH : 9 + (i + 1) * STATUS_ENTRY_LENGTH])
            for i in range(count)
        )
        return cls(actor_id=aid, actor_kind=akind, entries=entries)


@dataclass(frozen=True)
class AddStatusSingleFrame:
    """S2C ``08/12`` (16B): ``SODM+0x94`` single status add/update (``0x101e7780``)."""

    actor_id: int
    actor_kind: int
    entry: StatusEntry

    def encode(self) -> bytes:
        return AddBuffFrame(obj_id=self.actor_id,obj_kind=self.actor_kind,
            status_id=self.entry.status_id,caster_id=self.entry.caster_id,
            caster_kind=self.entry.caster_kind,u16_at_0e=self.entry.u16_at_07).encode()

    @classmethod
    def decode(cls, raw: bytes) -> "AddStatusSingleFrame":
        data = _check_header(raw, S2C_ADD_STATUS_SINGLE, exact_len=16)
        _, _, aid, akind = struct.unpack_from("<BBIB", data, 0)
        return cls(actor_id=aid, actor_kind=akind, entry=StatusEntry.decode(data[7:16]))


# ---------------------------------------------------------------------------
# S2C 08/13 (SkillUseError) & S2C 08/22 (SkillEffectResult, 11 + 20*N B)
# ---------------------------------------------------------------------------
class SkillUseErrorCode(IntEnum):
    """Proven ``S2C 08/13`` error codes (jump table ``0x100b7814``, UTF-16LE messages)."""

    SKILL_NOT_FOUND = 1          # 0x10861ba8: 找不到这个技能
    CANNOT_USE_CHARGE = 2        # 0x10861bb8: 无法使用蓄力技能
    INVALID_ATTACK_DISTANCE = 3  # 0x10861bcc: 攻击距离错误
    NOT_IN_CHARGE_STATE = 4      # 0x10861bdc: 发起蓄力技能却不在蓄力状态
    INVALID_CHARGE_LEVEL = 5     # 0x10861bf8: 发起的蓄力等级不对
    INVALID_CHARGE_TIME = 6      # 0x10861c0c: 发起蓄力的时间不对
    CASTER_DEAD_OR_HIDDEN = 7    # 0x10861c20: 使用技能的玩家死亡或者被隐藏
    LOCK_SKILL_NO_TARGET = 8     # 0x10861c40: 发起锁定攻击没有锁定目标
    MISSING_REQUIRED_STATUS = 9  # 0x10861c5c: 没有前提状态无法使用技能
    CARRYING_ITEM = 10           # 0x10861c78: 正在搬运物品不能使用技能
    IN_COOLDOWN = 11             # 0x10861c94: 技能冷却中
    CHARACTER_DEAD = 12          # 0x10861ca0: 角色死亡
    SKILL_LOCKED = 13            # 0x10861cac: 技能锁定中


SKILL_USE_ERROR_MESSAGES: Final[Mapping[int, str]] = {
    1: "找不到这个技能",
    2: "无法使用蓄力技能",
    3: "攻击距离错误",
    4: "发起蓄力技能却不在蓄力状态",
    5: "发起的蓄力等级不对",
    6: "发起蓄力的时间不对",
    7: "使用技能的玩家死亡或者被隐藏",
    8: "发起锁定攻击没有锁定目标",
    9: "没有前提状态无法使用技能",
    10: "正在搬运物品不能使用技能",
    11: "技能冷却中",
    12: "角色死亡",
    13: "技能锁定中",
}


@dataclass(frozen=True)
class SkillUseErrorFrame:
    """S2C ``08/13`` (5B): ``[08, 13, u16_le skill_id, u8 error_code]`` (``0x100b756c``)."""

    skill_id: int
    error_code: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBHB",
            FAMILY_COMBAT,
            S2C_SKILL_USE_ERROR,
            _check_u16("skill_id", self.skill_id),
            _check_u8("error_code", self.error_code),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "SkillUseErrorFrame":
        data = _check_header(raw, S2C_SKILL_USE_ERROR, exact_len=5)
        _, _, sid, code = struct.unpack("<BBHB", data)
        return cls(skill_id=sid, error_code=code)


@dataclass(frozen=True)
class SkillEffectTargetEntry:
    """20-byte target entry in ``S2C 08/22`` (``0x100da300``).

    Read fields in ``0x100da394..0x100da3e9``:
    - ``+0..+3``  u32 LE ``target_id``
    - ``+4``      u8     ``target_kind``
    - ``+5..+8``  4B     ``unread_bytes_05`` (preserved neutrally)
    - ``+9..+10`` u16 LE ``outcome_u16`` (``2`` skips target hit reaction at ``0x100da3a2``)
    - ``+11..+19`` 9B    ``unread_bytes_0b`` (preserved neutrally)
    """

    target_id: int
    target_kind: int
    outcome_u16: int = 0
    unread_bytes_05: bytes = b"\x00" * 4
    unread_bytes_0b: bytes = b"\x00" * 9

    def encode(self) -> bytes:
        if len(self.unread_bytes_05) != 4 or len(self.unread_bytes_0b) != 9:
            raise ProfessionSkillCodecError("unread_bytes_05 must be 4B and unread_bytes_0b must be 9B")
        return (
            struct.pack("<IB", _check_u32("target_id", self.target_id), _check_u8("target_kind", self.target_kind))
            + bytes(self.unread_bytes_05)
            + struct.pack("<H", _check_u16("outcome_u16", self.outcome_u16))
            + bytes(self.unread_bytes_0b)
        )

    @classmethod
    def decode(cls, raw: bytes) -> "SkillEffectTargetEntry":
        if len(raw) != SKILL_EFFECT_ENTRY_LENGTH:
            raise ProfessionSkillCodecError(f"SkillEffectTargetEntry requires 20B, got {len(raw)}B")
        tid, tkind = struct.unpack_from("<IB", raw, 0)
        outcome = struct.unpack_from("<H", raw, 9)[0]
        return cls(
            target_id=tid,
            target_kind=tkind,
            outcome_u16=outcome,
            unread_bytes_05=bytes(raw[5:9]),
            unread_bytes_0b=bytes(raw[11:20]),
        )


@dataclass(frozen=True)
class SkillEffectResultFrame:
    """S2C ``08/22`` (``11 + 20*N`` B): ``SkillManager+0x4c`` (``0x100da300``)."""

    caster_id: int
    caster_kind: int
    skill_id: int
    skill_level: int
    targets: Tuple[SkillEffectTargetEntry, ...] = ()

    def encode(self) -> bytes:
        out = bytearray(
            struct.pack(
                "<BBIBHBB",
                FAMILY_COMBAT,
                S2C_SKILL_EFFECT_RESULT,
                _check_u32("caster_id", self.caster_id),
                _check_u8("caster_kind", self.caster_kind),
                _check_u16("skill_id", self.skill_id),
                _check_u8("skill_level", self.skill_level),
                _check_u8("target_count", len(self.targets)),
            )
        )
        for t in self.targets:
            out.extend(t.encode())
        return bytes(out)

    @classmethod
    def decode(cls, raw: bytes) -> "SkillEffectResultFrame":
        data = _check_header(raw, S2C_SKILL_EFFECT_RESULT, min_len=SKILL_EFFECT_HEADER_LENGTH)
        _, _, cid, ckind, sid, slv, count = struct.unpack_from("<BBIBHBB", data, 0)
        expected = SKILL_EFFECT_HEADER_LENGTH + count * SKILL_EFFECT_ENTRY_LENGTH
        if len(data) != expected:
            raise ProfessionSkillCodecError(f"08/22 count={count} requires {expected}B, got {len(data)}B")
        targets = tuple(
            SkillEffectTargetEntry.decode(
                data[SKILL_EFFECT_HEADER_LENGTH + i * SKILL_EFFECT_ENTRY_LENGTH : SKILL_EFFECT_HEADER_LENGTH + (i + 1) * SKILL_EFFECT_ENTRY_LENGTH]
            )
            for i in range(count)
        )
        return cls(caster_id=cid, caster_kind=ckind, skill_id=sid, skill_level=slv, targets=targets)


# ---------------------------------------------------------------------------
# Table-verified 6x2 + Special Profession / Skill / Target / Status Catalog
# (Cross-checked 100% against Resource.data by recover_myhero_profession_skill_catalog.py)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ProfessionTierSpec:
    profession_id: int
    profession_level: int
    name: str
    skill_common_no_lock: int
    skill_lock_user: int
    skill_repair_building: int
    skill_charge_no_lock: int
    skill_charge_lock_building: int
    special_skill_id: int
    pendant_jbo: str
    right_weapon_item_id: int  # equip_pos=129 (0 for Villager fallback)
    left_shield_item_id: int   # equip_pos=130 (20 for Warrior L1, else 0)

    @property
    def unique_skill_ids(self) -> Tuple[int, ...]:
        seen: list[int] = []
        for sid in (
            self.skill_common_no_lock,
            self.skill_lock_user,
            self.skill_repair_building,
            self.skill_charge_no_lock,
            self.skill_charge_lock_building,
            self.special_skill_id,
        ):
            if sid > 0 and sid not in seen:
                seen.append(sid)
        return tuple(seen)

    @property
    def equip_slots(self) -> Tuple[Tuple[int, int], ...]:
        slots: list[Tuple[int, int]] = []
        if self.right_weapon_item_id > 0:
            slots.append((129, self.right_weapon_item_id))
        if self.left_shield_item_id > 0:
            slots.append((130, self.left_shield_item_id))
        return tuple(slots)


@dataclass(frozen=True)
class SkillSpec:
    skill_id: int
    owner_label: str
    skill_name: str
    use_type: int              # 0=normal/instant/charge, 1=continuous lock beam (Priest 38 / Dark Priest 39)
    cold_time_ms: int
    max_charge_time_ms: int    # >0 indicates charge/xuli skill
    hurt_type: int             # 1=damage, 4=heal (Priest 10), 0=status/build/utility
    attack_type: int           # 1=melee, 2=ranged/missile, 3=aoe_ring, 0=lock_beam/special
    attack_radius: float
    attack_range: int
    throw_distance: int
    target_rule_id: int
    max_target_num: int
    status_grants: Tuple[Tuple[int, int], ...]  # ((status_id, rate_per_10000), ...)
    fly_effect: str


@dataclass(frozen=True)
class SkillTargetRule:
    base_id: int
    target_pos: Tuple[int, ...]
    target_types: Tuple[int, ...]
    target_relations: Tuple[int, ...]  # 1=ally, 2=enemy, 0=any/self, 3=neutral


@dataclass(frozen=True)
class StatusSpec:
    status_id: int
    name: str
    duration_sec: int
    effect_type: int
    loop_effect: str


PROFESSION_CATALOG: Final[Mapping[Tuple[int, int], ProfessionTierSpec]] = {
    (1, 1): ProfessionTierSpec(1, 1, "村民", 2, 2, 0, 2, 2, 0, "Jbo_farmer_01.jbo", 0, 0),
    (2, 1): ProfessionTierSpec(2, 1, "工人", 13, 13, 15, 14, 14, 0, "Jbo_worker_01.jbo", 10, 0),
    (2, 2): ProfessionTierSpec(2, 2, "投弹手", 28, 28, 0, 29, 29, 0, "Jbo_work0_01.jbo", 15, 0),
    (3, 1): ProfessionTierSpec(3, 1, "战士", 3, 3, 0, 4, 4, 0, "", 11, 20),
    (3, 2): ProfessionTierSpec(3, 2, "骑士", 16, 16, 0, 17, 17, 0, "Jbo_guard0_01.jbo", 16, 0),
    (4, 1): ProfessionTierSpec(4, 1, "弓箭手", 11, 11, 0, 12, 12, 0, "Jbo_shoot_01.jbo", 12, 0),
    (4, 2): ProfessionTierSpec(4, 2, "火枪手", 26, 26, 0, 27, 27, 0, "Jbo_shoot0_01.jbo", 17, 0),
    (5, 1): ProfessionTierSpec(5, 1, "火法", 5, 5, 0, 7, 6, 0, "Jbo_mage_01.jbo", 13, 0),
    (5, 2): ProfessionTierSpec(5, 2, "冰法", 20, 20, 0, 22, 21, 0, "Jbo_mage0_01.jbo", 18, 0),
    (6, 1): ProfessionTierSpec(6, 1, "牧师", 8, 38, 0, 10, 10, 0, "Jbo_pastor_01.jbo", 14, 0),
    (6, 2): ProfessionTierSpec(6, 2, "祭祀", 23, 39, 0, 25, 25, 0, "Jbo_pastor0_01.jbo", 19, 0),
    (51, 1): ProfessionTierSpec(51, 1, "僵尸1级", 36, 36, 0, 36, 36, 0, "", 22, 0),
    (51, 2): ProfessionTierSpec(51, 2, "僵尸2级", 36, 36, 0, 36, 36, 0, "", 23, 0),
    (51, 3): ProfessionTierSpec(51, 3, "僵尸3级", 36, 36, 0, 36, 36, 36, "", 24, 0),
    (51, 4): ProfessionTierSpec(51, 4, "僵尸4级", 36, 36, 0, 36, 36, 36, "", 25, 0),
    (51, 5): ProfessionTierSpec(51, 5, "僵尸5级", 36, 36, 0, 36, 36, 36, "", 26, 0),
    (101, 1): ProfessionTierSpec(101, 1, "变身药水", 33, 33, 0, 33, 33, 0, "", 21, 0),
}

# Compatibility/capability summary only: peak rows. Cast resolution must use
# get_skill_level(), which retains every original (ID, baseLevel) row below.
SKILL_CATALOG: Final[Mapping[int, SkillSpec]] = {
    2: SkillSpec(2, "村民", "昏厥攻击", 0, 800, 0, 1, 1, 4.0, 60, 0, 2, 1, ((346, 7000),), "null"),
    3: SkillSpec(3, "战士", "战士普通攻击", 0, 377, 0, 1, 1, 4.0, 60, 0, 2, 1, (), "null"),
    4: SkillSpec(4, "战士", "回旋斩", 0, 800, 1, 1, 1, 4.0, 360, 0, 2, 3, (), "null"),
    5: SkillSpec(5, "火法", "火球", 0, 600, 0, 1, 2, 1.0, 360, 30, 2, 1, (), "dayuansushi_huoqiu_fly"),
    6: SkillSpec(6, "火法", "蓄力火球", 0, 600, 1201, 1, 2, 2.0, 360, 30, 2, 1, ((304, 10000),), "dayuansushi_xulihuoqiu_fly"),
    7: SkillSpec(7, "火法", "爆炎之环", 0, 1000, 2401, 1, 3, 8.0, 360, 0, 4, 5, ((314, 10000),), "null"),
    8: SkillSpec(8, "牧师", "牧师敲击", 0, 600, 0, 1, 1, 3.0, 60, 0, 2, 1, (), "null"),
    10: SkillSpec(10, "牧师", "治愈之环", 0, 1000, 3001, 4, 3, 8.0, 360, 0, 5, 5, (), "null"),
    11: SkillSpec(11, "弓箭手", "弓箭射击", 0, 400, 0, 1, 2, 1.0, 360, 30, 2, 1, (), "lieshazhe_gongjiansheji_fly"),
    12: SkillSpec(12, "弓箭手", "旋风矢", 0, 540, 901, 1, 2, 1.0, 360, 30, 2, 1, (), "lieshazhe_xuanfengshi_fly"),
    13: SkillSpec(13, "工人", "斧劈", 0, 540, 0, 1, 1, 3.0, 60, 0, 1, 1, (), "null"),
    14: SkillSpec(14, "工人", "猛砍", 0, 540, 901, 1, 1, 3.0, 60, 0, 1, 1, (), "null"),
    15: SkillSpec(15, "工人", "筑城之术", 0, 350, 0, 0, 1, 3.0, 60, 0, 10, 1, (), "null"),
    16: SkillSpec(16, "骑士", "枪连击", 0, 378, 0, 1, 1, 5.0, 60, 0, 2, 1, (), "null"),
    17: SkillSpec(17, "骑士", "突刺冲击", 0, 430, 1, 0, 1, 37.0, 180, 18, 12, 0, ((14, 10000),), "null"),
    20: SkillSpec(20, "冰法", "霜弹", 0, 600, 0, 1, 2, 1.0, 360, 30, 2, 1, ((1503, 10000),), "yuansushengzhe_shuangdan_fly"),
    21: SkillSpec(21, "冰法", "蓄力霜弹", 0, 600, 1201, 1, 2, 2.0, 360, 30, 2, 1, ((343, 10000),), "yuansushengzhe_xulishuangdan_fly"),
    22: SkillSpec(22, "冰法", "霜冻之环", 0, 1000, 2401, 1, 3, 8.0, 360, 0, 4, 4, ((338, 10000),), "null"),
    23: SkillSpec(23, "祭祀", "祭祀敲击", 0, 600, 0, 1, 1, 3.0, 60, 0, 2, 1, (), "null"),
    25: SkillSpec(25, "祭祀", "黑雾之环", 0, 1000, 3601, 0, 3, 9.0, 360, 0, 11, 7, ((329, 10000),), "null"),
    26: SkillSpec(26, "火枪手", "箭矢连击", 0, 1000, 0, 1, 2, 1.5, 8, 30, 2, 3, (), "shensheshou_jianshelianji_fly"),
    27: SkillSpec(27, "火枪手", "箭雨", 0, 1000, 1501, 1, 2, 1.5, 33, 30, 2, 7, (), "shensheshou_jianyu_fly"),
    28: SkillSpec(28, "投弹手", "炸弹投掷", 0, 1080, 0, 0, 2, 12.0, 360, 30, 15, 3, ((16, 10000),), "null"),
    29: SkillSpec(29, "投弹手(状态)", "炫目飞弹", 0, 1080, 1501, 0, 2, 22.0, 360, 30, 15, 3, ((16, 10000),), "null"),
    33: SkillSpec(33, "小鸡", "小鸡普通攻击", 0, 400, 0, 1, 0, 2.0, 60, 0, 2, 1, ((346, 10000),), "null"),
    36: SkillSpec(36, "僵尸", "僵尸普通攻击", 0, 727, 0, 1, 1, 4.0, 60, 0, 16, 1, (), "null"),
    38: SkillSpec(38, "牧师", "治愈", 1, 600, 0, 0, 0, 20.0, 0, 0, 3, 1, ((348, 10000),), "null"),
    39: SkillSpec(39, "祭祀", "生命吸收", 1, 600, 0, 0, 0, 20.0, 360, 0, 7, 1, ((349, 10000),), "null"),
}

SKILL_TARGET_CATALOG: Final[Mapping[int, SkillTargetRule]] = {
    1: SkillTargetRule(1, (1, 2), (0, 1, 2, 4, 5, 6, 7), (2,)),
    2: SkillTargetRule(2, (1, 2), (0, 1, 2, 4, 6, 7), (2,)),
    3: SkillTargetRule(3, (2,), (0,), (1,)),
    4: SkillTargetRule(4, (3, 4), (0, 6, 7), (2,)),
    5: SkillTargetRule(5, (3, 4), (0,), (1,)),
    7: SkillTargetRule(7, (2,), (0,), (2,)),
    9: SkillTargetRule(9, (3, 4), (0, 1, 2, 4, 5, 6, 7), (0,)),
    10: SkillTargetRule(10, (2,), (1, 2, 3), (1,)),
    11: SkillTargetRule(11, (3, 4), (0,), (2,)),
    12: SkillTargetRule(12, (0,), (), ()),
    13: SkillTargetRule(13, (1, 2, 3, 4), (0, 1, 2, 4, 5, 6, 7), (2, 3)),
    14: SkillTargetRule(14, (3, 4), (0,), (0,)),
    15: SkillTargetRule(15, (1, 2, 3), (0, 1, 2, 4, 5, 6, 7), (0,)),
    16: SkillTargetRule(16, (1, 2), (0, 1, 2), (2,)),
    17: SkillTargetRule(17, (1, 2), (0,), (2,)),
}

KEY_STATUS_CATALOG: Final[Mapping[int, StatusSpec]] = {
    2: StatusSpec(2, "死亡状态ID写死，程序用", 0, 2, "null"),
    3: StatusSpec(3, "水状态，程序专用", 0, 2, "buff_rushui"),
    4: StatusSpec(4, "无法攻击", 0, 2, "null"),
    14: StatusSpec(14, "程序专用，二级战士蓄力冲锋加速状态", 3, 0, "null"),
    16: StatusSpec(16, "小炸弹技能", 1, 0, "null"),
    304: StatusSpec(304, "灼烧1", 4, 2, "buff_zhuoshao"),
    314: StatusSpec(314, "灼烧2", 4, 2, "buff_zhuoshao"),
    329: StatusSpec(329, "眩晕", 6, 2, "buff_xuanyun"),
    338: StatusSpec(338, "冰冻", 4, 2, "buff_bingdong4"),
    343: StatusSpec(343, "迟缓", 4, 2, "buff_bingdong1"),
    346: StatusSpec(346, "农民眩晕", 3, 2, "buff_xuanyun"),
    348: StatusSpec(348, "加载治疗", 0, 0, "null"),
    349: StatusSpec(349, "加载吸血", 0, 0, "null"),
    1503: StatusSpec(1503, "普通攻击迟缓", 2, 2, "buff_bingdong1"),
}


try:
    from server.myhero_skill_levels import SKILL_LEVEL_ROWS
except ModuleNotFoundError:
    from myhero_skill_levels import SKILL_LEVEL_ROWS

SKILL_LEVEL_CATALOG: Final[Mapping[Tuple[int,int],SkillSpec]] = {
    key: SkillSpec(r['ID'],r['name'],r['SkillName'],r['useType'],r['coldTimeInMsc'],
        r['maxChargeTimeInMsc'],r['hurtType'],r['attackType'],r['attackRadius'],
        r['attackRange'],r['throwDistance'],r['target'],r['maxTargetNum'],
        tuple((int(pair.split('-')[0]),int(pair.split('-')[1]))
              for pair in r['statusList'].split(';') if pair and pair!='null'),r['Flyeffect'])
    for key,r in SKILL_LEVEL_ROWS.items()
}


def get_skill_level(skill_id: int, base_level: int) -> SkillSpec:
    try:
        return SKILL_LEVEL_CATALOG[(skill_id,base_level)]
    except KeyError:
        raise ProfessionSkillCodecError(f'unknown skill level ({skill_id}, {base_level})') from None


def get_profession_tier(profession_id: int, profession_level: int) -> ProfessionTierSpec:
    key = (profession_id, profession_level)
    if key not in PROFESSION_CATALOG:
        raise ProfessionSkillCodecError(f"unknown profession tier ({profession_id}, L{profession_level})")
    return PROFESSION_CATALOG[key]


def is_charge_skill(skill_id: int) -> bool:
    s = SKILL_CATALOG.get(skill_id)
    return s is not None and s.max_charge_time_ms > 0


def is_missile_skill(skill_id: int) -> bool:
    s = SKILL_CATALOG.get(skill_id)
    return s is not None and s.attack_type == 2


def is_ally_heal_skill(skill_id: int) -> bool:
    """True for Priest Heal (38: status 348 + target_rule 3 ally) and Healing Ring (10: hurt_type=4 + target_rule 5 ally)."""
    s = SKILL_CATALOG.get(skill_id)
    if s is None:
        return False
    rule = SKILL_TARGET_CATALOG.get(s.target_rule_id)
    if rule is None or 1 not in rule.target_relations:
        return False
    return s.hurt_type == 4 or any(st_id == 348 for st_id, _ in s.status_grants)


def is_building_repair_skill(skill_id: int) -> bool:
    s = SKILL_CATALOG.get(skill_id)
    return s is not None and s.target_rule_id == 10


__all__ = [
    "FAMILY_COMBAT",
    "C2S_START_CHARGE_SKILL",
    "C2S_RELEASE_MISSILE",
    "S2C_REMOVE_STATUS",
    "S2C_ADD_STATUS_LIST",
    "S2C_ADD_STATUS_SINGLE",
    "S2C_SKILL_USE_ERROR",
    "S2C_SKILL_EFFECT_RESULT",
    "ACTOR_KIND_CHARACTER",
    "ACTOR_KIND_NPC",
    "STATUS_ENTRY_LENGTH",
    "MISSILE_C2S_HEADER_LENGTH",
    "MISSILE_TARGET_POS_LENGTH",
    "SKILL_EFFECT_HEADER_LENGTH",
    "SKILL_EFFECT_ENTRY_LENGTH",
    "ProfessionSkillCodecError",
    "StartChargeSkillRequest",
    "ReleaseMissileRequest",
    "StatusEntry",
    "RemoveStatusFrame",
    "AddStatusListFrame",
    "AddStatusSingleFrame",
    "SkillUseErrorCode",
    "SKILL_USE_ERROR_MESSAGES",
    "SkillUseErrorFrame",
    "SkillEffectTargetEntry",
    "SkillEffectResultFrame",
    "ProfessionTierSpec",
    "SkillSpec",
    "SkillTargetRule",
    "StatusSpec",
    "PROFESSION_CATALOG",
    "SKILL_CATALOG",
    "SKILL_LEVEL_CATALOG",
    "SKILL_LEVEL_ROWS",
    "get_skill_level",
    "SKILL_TARGET_CATALOG",
    "KEY_STATUS_CATALOG",
    "get_profession_tier",
    "is_charge_skill",
    "is_missile_skill",
    "is_ally_heal_skill",
    "is_building_repair_skill",
]
