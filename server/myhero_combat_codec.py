"""Combat attack / hit / HP / death wire codec for MyHero (莽荒勇士).

Pure-data module (stdlib only, zero file/network I/O). Every offset, width,
length, and dispatch fact below is statically verified against the shipped
``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_combat_protocol.py`` and
recorded in ``artifacts/reports/gemini_combat_protocol_20261130.json``.

Closed combat loop across three native network families
-------------------------------------------------------
The network family dispatcher (``0x100d2a00``) maps family bytes to events that
``MainLogicService::OnEvent`` (``0x100232ec``) forwards to ``GamePro`` vtable
slots. In ``GamePro_Main`` (vtable ``0x10861ccc``):

1. **Family ``0x08``** -> event ``0xC75`` (``0x100d2b9c``) ->
   ``MainLogicService`` (``0x100236bd``) -> ``GamePro_Main::+0x2C``
   (``0x100b7300``):
   * ``C2S 0x08/0x01`` (``14 + 5*N`` bytes, built by ``0x100da700``): client
     skill/attack release request (``skill_id``, ``skill_level``, caster 2D
     ``origin_x``/``origin_z``, ``target_count`` + ``(u32 target_id, u8 kind)``
     entries).
   * ``S2C 0x08/0x02`` (``20 + 11*N`` bytes): routed by ``0x100b7358`` to BOTH
     ``SkillManager+0x50`` (``0x100d9b70``, logs ``S2C_SkillAttackResult``,
     animates remote attacker via ``0x100da145`` -> ``0x100dfaa0``/``0x100dfde0``,
     and loops defenders at ``0x100da1e5`` -> ``0x100e4e70`` ->
     ``Character::+0x128`` ``0x10225a10`` hit reaction) AND ``0x10048230``
     (``0x100b73ac`` -> ``0x100487ed`` knockback/hit-stun on ``MainPlayer``).
   * Exhaustive scan of all ``imul *, 0xb`` and ``add *, 0xb`` instructions in
     ``EngineCore.dll`` confirms ``S2C 0x08/0x02`` has **no client consumer**
     for ``header[0x12]`` or per-entry ``entry[5..8]``, and NEVER modifies HP.
   * ``S2C 0x08/0x17`` (10 bytes, ``SkillManager+0x54`` ``0x100da460``):
     ``S2C_StartXuliSkill``.
   * ``S2C 0x08/0x19`` (``24 + 12*N`` bytes, ``SkillManager+0x58``
     ``0x100da520``): ``S2C_StartMissile``.

2. **Family ``0x07``** -> event ``0xC73`` (``0x100d2b2c``) ->
   ``MainLogicService`` (``0x10023659``) -> ``GamePro_Main::+0x18``
   (``0x100b5bf0``):
   * ``S2C 0x07/0x02`` (14 bytes, ``0x100b5c55`` -> ``SODM+0x64``
     ``0x101e6250``): **Character HP / MaxHP Sync**. Writes ``sod+0x9c``
     (``CurrentHP``) and ``sod+0xa0`` (``MaxHP``), then immediately calls
     ``Character::SetMaxHp`` (``vtable+0x74``) and ``Character::SetHp``
     (``vtable+0x68``). On remote Characters this updates the overhead HP bar
     (``0x10224180``); on ``MainPlayer`` this also fires ``0x508``
     (``ege_Main_MainRoleMaxHp`` at ``0x1029ca11``), ``0x507``
     (``ege_Main_MainRoleHp`` at ``0x1029c9a1``), and low-HP flash ``0x1108``
     (``0x1029f37d``) — **without respawning or cancelling movement**.

3. **Family ``0x04``** -> event ``0xC74`` (``0x100d2b48``) ->
   ``MainLogicService`` (``0x10023672``) -> ``GamePro_Main::+0x1C``
   (``0x100b6110``) chaining to ``GameMain::fam04`` (``0x10082140``):
   * ``S2C 0x04/0x15`` (8 bytes, ``0x100b62af``): **Character Death**. Calls
     ``Character::Die`` (``vtable+0x2ec``: ``0x102227d0``; ``MainPlayer::Die``
     ``0x1029c780`` -> statechart event ``5`` dead, disables collision, fires
     ``0x2075``), opens ``ege_UI_SwitchReliveWindow`` (``0x1124``) with
     ``u16 relive_time_sec`` for ``MainPlayer``, sets ``sod+0x84 = 1`` via
     ``SODM+0xd0`` (``0x101e8860``), and clears movement via ``0x100823f2`` ->
     ``0x10048230`` (``0x100492c3``).
   * ``S2C 0x04/0x4d`` (15 bytes, ``0x100b698f`` -> ``SODM+0xe4``
     ``0x101e8920``): **Kill Notify**. Sets ``victim->+0x47c = kill_skill_id``
     via ``vtable+0x504`` (``0x10219080``, consumed by ``Character::Die`` at
     ``0x102227dd`` to play ``SkillBase.KillEffect``), fires kill feed
     ``0x11ba`` and camp score ``0x114d``. Note: when ``killer_id != victim_id``
     and ``u8_at_0a in (1, 2, 12, 13)``, ``0x101e8b55`` requires the killer to
     have a valid ``(sod+0x80, sod+0x81)`` row in ``tableProfessionLevel``;
     otherwise it logs a warning and returns early.
   * ``S2C 0x04/0x1c`` (6 bytes, ``0x100b68fa`` -> ``SODM+0xd4``
     ``0x101e88b0``): ``S2C_NotifyUserReliveCommand``, clears ``sod+0x84 = 0``.
   * ``S2C 0x04/0x21`` (14 bytes, ``0x100822a6`` -> ``0x1004912d``):
     ``S2C_NotifyFreshUserPosCommand``, repositions character on relive.

Proven family-8 command map (``GamePro_Main::+0x2C`` ``0x100b7300``)::

    cmd 0x02  -> SkillManager+0x50 = 0x100d9b70 + 0x10048230  S2C_SkillAttackResult  (**this**)
    cmd 0x03  -> SkillManager+0x40 = 0x100db4d0               per-actor u16/u8 list
    cmd 0x04  -> SkillManager+0x44 = 0x100db590               per-actor u16 lookup
    cmd 0x09  -> SODM+0x98         = 0x101e7880               actor state triple
    cmd 0x11  -> SODM+0x90         = 0x101e77e0               status/buff list (9B entries)
    cmd 0x12  -> SODM+0x94         = 0x101e7780               status/buff single
    cmd 0x13  -> 0x100b756c                                   item/effect
    cmd 0x17  -> SkillManager+0x54 = 0x100da460               S2C_StartXuliSkill     (**this**)
    cmd 0x19  -> SkillManager+0x58 = 0x100da520               S2C_StartMissile       (**this**)
    cmd 0x22  -> SkillManager+0x4c = 0x100da300               skill effect list (20B entries)
    cmd 0x25  -> SODM lookup + actor+0x3a0

Deliberately left unnamed (no fake semantics)
---------------------------------------------
* ``S2C 0x08/0x02`` ``u8_at_12`` (header ``[0x12]``) and per-entry ``u32_at_05``
  (entry ``[5..8]``): verified to have zero client readers across
  ``EngineCore.dll``; preserved byte-exact.
* ``S2C 0x08/0x19`` ``u8_at_0a`` (header ``[0x0a]``): forwarded as a byte
  argument; exact game semantics unrecovered, preserved byte-exact.
* ``S2C 0x04/0x4d`` ``u8_at_0a`` (header ``[0x0a]``): switches formatting branch
  at ``0x101e8ac7`` (``1,2,12,13`` -> killer profession lookup; ``9`` -> fixed
  string ``0x1085ca40``; other values return early); exact enum name unrecovered,
  preserved byte-exact.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import ClassVar, Sequence, Tuple

SCENE_FAMILY = 0x04
CHARACTER_ATTR_FAMILY = 0x07
COMBAT_FAMILY = 0x08

#: client -> server: "I released skill X at these targets" (J / R press).
CMD_C2S_SKILL_RELEASE = 0x01
#: server -> client: skill resolution, attacker + defender list (animation/hit/knockback).
CMD_S2C_SKILL_ATTACK_RESULT = 0x02
#: server -> client: channel/cast (xuli) started on an actor.
CMD_S2C_START_XULI_SKILL = 0x17
#: server -> client: missile salvo with per-shot target positions.
CMD_S2C_START_MISSILE = 0x19

#: server -> client (family 0x07): update Character MaxHP & CurrentHP in place.
CMD_S2C_CHARACTER_HP_SYNC = 0x02

#: server -> client (family 0x04): trigger Character::Die / MainPlayer::Die + sod+0x84=1.
CMD_S2C_CHARACTER_DIE = 0x15
#: server -> client (family 0x04): S2C_NotifyUserReliveCommand (clears sod+0x84=0).
CMD_S2C_USER_RELIVE_FLAG = 0x1C
#: server -> client (family 0x04): S2C_NotifyFreshUserPosCommand (relive reposition).
CMD_S2C_FRESH_USER_POS = 0x21
#: server -> client (family 0x04): kill feed + victim kill_skill_id (+0x47c).
CMD_S2C_KILL_NOTIFY = 0x4D

#: ``Character``/``MainPlayer`` actor kind, proven by ``push 1`` at ``0x100b73f6``,
#: ``0x101e6259``, ``0x100b62be``, and ``SceneObject::SetHp`` (``0x1028dd84``).
ACTOR_KIND_CHARACTER = 1
#: ``Npc`` actor kind, proven by ``SceneObject::SetHp`` (``0x1028dd8a``) and
#: ``SODM+0x5c`` (``0x101e6b49``).
ACTOR_KIND_NPC = 2

#: Warrior (ProfessionLevel id=3, level=1) basic melee attack in SkillBase.tbl32
#: (ReleaseEffect=shouweizhe_dadaolianji_01, coldTimeInMsc=377, attackRadius=4.0,
#: attackRange=60, maxTargetNum=1).
DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID = 3
DEFAULT_SKILL_LEVEL = 1

#: attack-result entry flags are read at ``entry+9`` (u16) and tested with
#: ``test cl,0xa`` (skip) then ``test cl,4`` (apply) at ``0x100da20f``/``0x100da214``.
OUTCOME_SKIP_MASK = 0x000A
OUTCOME_FORCE_APPLY_MASK = 0x0004

#: ``S2C 0x08/0x02``: header bytes before the entry array.
ATTACK_RESULT_HEADER_LENGTH = 0x14
ATTACK_RESULT_ENTRY_LENGTH = 0x0B
#: ``C2S 0x08/0x01``: header bytes before the entry array.
SKILL_RELEASE_HEADER_LENGTH = 0x0E
SKILL_RELEASE_ENTRY_LENGTH = 0x05
#: ``S2C 0x08/0x17``: highest byte read is ``[9]``.
START_XULI_LENGTH = 0x0A
#: ``S2C 0x08/0x19``: header up to and including the origin vec3.
START_MISSILE_HEADER_LENGTH = 0x18
START_MISSILE_POSITION_LENGTH = 0x0C
#: ``S2C 0x07/0x02``: exact length (char_id + max_hp + current_hp).
CHARACTER_HP_SYNC_LENGTH = 0x0E
#: ``S2C 0x04/0x15``: exact length (char_id + relive_time_sec).
CHARACTER_DIE_LENGTH = 0x08
#: ``S2C 0x04/0x1c``: exact length (char_id).
USER_RELIVE_FLAG_LENGTH = 0x06
#: ``S2C 0x04/0x21``: exact length (char_id + pos_x + pos_z).
FRESH_USER_POS_LENGTH = 0x0E
#: ``S2C 0x04/0x4d``: exact length (killer_id + victim_id + u8_at_0a + kill_skill_id).
KILL_NOTIFY_LENGTH = 0x0F

#: Every value the client must already know before combat frames take effect.
COMBAT_PREREQUISITES: Tuple[str, ...] = (
    "both attacker and defender exist in SceneObjectDataManager under their char ids "
    "(shared spawn chain: 0e/2a or 0e/29 roster entry, then 04/01)",
    "initial S2C 04/01 for each actor carried MoveSpeed > 0, MaxHP > 0, and a ground "
    "position inside the map collision mesh",
    "observer client is in GamePro_Main (mode type 1..9), where families 04/07/08 "
    "route to 0x100b6110 / 0x100b5bf0 / 0x100b7300",
    "for the local player to emit C2S 08/01 on J/R press, the player must have a "
    "profession/skill list initialized (handled by the separate class/weapon init task); "
    "server-driven bot attacks (S2C 08/02 + 07/02 + 04/15) work immediately without it",
    "S2C 04/4d with killer_id != victim_id and u8_at_0a in (1, 2, 12, 13) requires "
    "the killer to have a valid ProfessionLevel (sod+0x80/0x81) or it returns early; "
    "S2C 04/15 death itself does NOT require profession initialization",
)

#: Shortest proven send order for a complete melee attack -> hit -> HP -> death loop.
COMBAT_SEND_ORDER: Tuple[str, ...] = (
    "1. (Optional bot approach) S2C 0x04/0x04 (33B) to move bot within melee reach",
    "2. (Player attack input) Client sends C2S 0x08/0x01 (14 + 5N B) with skill_id "
    "(e.g. 3), skill_level (1), caster x/z, and target (id, kind=1) list",
    "3. (Attack + hit presentation) Server sends S2C 0x08/0x02 (20 + 11N B) with "
    "attacker_id, skill_id, skill_level, origin x/z, and defender entries with "
    "outcome_flags=0 (triggers remote attacker swing + defender hit reaction + knockback)",
    "4. (Authoritative HP update — NO 04/01 resend) Server sends S2C 0x07/0x02 (14B) "
    "with defender char_id, max_hp (>0), and new current_hp (updates sod+0x9c/0xa0, "
    "3D overhead HP bar, and MainPlayer HUD 0x507/0x508 without cancelling motion)",
    "5. (When new current_hp == 0, optional kill feed) Server sends S2C 0x04/0x4d "
    "(15B) BEFORE 04/15 so victim+0x47c receives kill_skill_id and kill feed 0x11ba fires",
    "6. (When new current_hp == 0, mandatory death) Server sends S2C 0x04/0x15 (8B) "
    "with victim char_id and relive_time_sec (calls Character::Die / MainPlayer::Die, "
    "sets sod+0x84=1, opens ReliveWindow 0x1124 for MainPlayer, clears movement)",
)


class CombatCodecError(ValueError):
    """Raised when a combat frame or field violates a proven wire constraint."""


def _as_bytes(value, label: str = "payload") -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise CombatCodecError(f"{label} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CombatCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise CombatCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CombatCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise CombatCodecError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CombatCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise CombatCodecError(f"{name} out of u32 range: {value}")
    return value


def _check_f32(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CombatCodecError(f"{name} must be a number, got {type(value).__name__}")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise CombatCodecError(f"{name} must be finite, got {number!r}")
    return struct.unpack("<f", struct.pack("<f", number))[0]


def _check_count(name: str, values: Sequence[object], limit: int) -> int:
    count = len(values)
    if count > limit:
        raise CombatCodecError(f"{name} holds {count} entries, wire count byte caps at {limit}")
    return count


def _check_family_header(
    payload: bytes, family: int, command: int, minimum: int, label: str
) -> None:
    if len(payload) < 2:
        raise CombatCodecError(f"{label} must be at least 2 bytes, got {len(payload)}")
    if payload[0] != family or payload[1] != command:
        raise CombatCodecError(
            f"{label} header {payload[0]:02x}/{payload[1]:02x} is not "
            f"{family:02x}/{command:02x}"
        )
    if len(payload) < minimum:
        raise CombatCodecError(
            f"{label} needs at least {minimum} bytes, got {len(payload)}"
        )


def _check_header(payload: bytes, command: int, minimum: int, label: str) -> None:
    _check_family_header(payload, COMBAT_FAMILY, command, minimum, label)


def is_attack_outcome_applied(flags: int) -> bool:
    """Mirror of the attack-result defender filter at ``0x100da20f``/``0x100da214``.

    The client skips an entry when ``flags & 0x000A`` is non-zero, applies it when
    ``flags & 0x0004`` is non-zero, and otherwise applies it only when
    ``flags == 0``.
    """
    _check_u16("outcome_flags", flags)
    if flags & OUTCOME_SKIP_MASK:
        return False
    if flags & OUTCOME_FORCE_APPLY_MASK:
        return True
    return flags == 0


# ---------------------------------------------------------------------------
# S2C 08/02 - skill attack result (swing + hit presentation + knockback)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttackResultEntry:
    """One 11-byte defender entry of ``S2C 0x08/0x02``.

    ``[0..3]`` u32 target id and ``[4]`` u8 actor kind are proven by the defender
    loop at ``0x100da203`` (``imul eax,eax,0xb`` / ``lea eax,[eax+edi+0x14]``) and
    by the ``(id, kind)`` resolution at ``0x100da225``, as well as the knockback
    consumer at ``0x10048823``/``0x10048826``. ``[9..10]`` u16 outcome flags are
    proven by ``0x100da206 movzx ecx,word[eax+edi+0x1d]``.

    ``[5..8]`` (``u32_at_05``) has been statically audited across the entire
    ``EngineCore.dll`` (all ``imul *, 0xb`` and ``add *, 0xb`` sites) and has
    **zero client readers**. It is preserved verbatim with no fake semantics;
    HP is updated by ``S2C 0x07/0x02`` (:class:`CharacterHpSyncFrame`).
    """

    target_id: int
    actor_kind: int = ACTOR_KIND_CHARACTER
    u32_at_05: int = 0
    outcome_flags: int = 0

    LENGTH: ClassVar[int] = ATTACK_RESULT_ENTRY_LENGTH

    def encode(self) -> bytes:
        _check_u32("target_id", self.target_id)
        _check_u8("actor_kind", self.actor_kind)
        _check_u32("u32_at_05", self.u32_at_05)
        _check_u16("outcome_flags", self.outcome_flags)
        return struct.pack(
            "<IBIH", self.target_id, self.actor_kind, self.u32_at_05, self.outcome_flags
        )

    @classmethod
    def decode(cls, payload: bytes, offset: int = 0) -> "AttackResultEntry":
        raw = _as_bytes(payload)
        if len(raw) < offset + cls.LENGTH:
            raise CombatCodecError(
                f"entry at {offset} needs {cls.LENGTH} bytes, got {len(raw) - offset}"
            )
        target_id, actor_kind, u32_at_05, flags = struct.unpack_from("<IBIH", raw, offset)
        return cls(
            target_id=target_id,
            actor_kind=actor_kind,
            u32_at_05=u32_at_05,
            outcome_flags=flags,
        )


@dataclass(frozen=True)
class SkillAttackResultFrame:
    """``S2C 0x08/0x02``: skill resolution for one attacker.

    Header (``0x14`` bytes) -> fields read by ``0x100d9b70`` and ``0x10048230``::

        [0]      u8    family            = 0x08
        [1]      u8    command           = 0x02
        [2..5]   u32   attacker_id       0x100d9bbc (also the log's attackerid)
        [6]      u8    attacker_kind     0x100d9bfd (pushed as the lookup's kind)
        [7..8]   u16   skill_id          0x100d9bb2 (log's skillid)
        [9]      u8    skill_level       0x100d9bab (log's skilllevel)
        [0xa..d] f32   origin_x          0x100d9d62
        [0xe..11]f32   origin_z          0x100d9d55
        [0x12]   u8    u8_at_12          no client reader located, preserved
        [0x13]   u8    target_count      0x100da1f9 / 0x10048817

    Followed by ``target_count`` 11-byte :class:`AttackResultEntry` records, so the
    canonical length is ``0x14 + 11 * target_count``.
    """

    attacker_id: int
    skill_id: int
    skill_level: int = DEFAULT_SKILL_LEVEL
    origin_x: float = 0.0
    origin_z: float = 0.0
    attacker_kind: int = ACTOR_KIND_CHARACTER
    u8_at_12: int = 0
    targets: Tuple[AttackResultEntry, ...] = field(default_factory=tuple)

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_SKILL_ATTACK_RESULT
    HEADER_LENGTH: ClassVar[int] = ATTACK_RESULT_HEADER_LENGTH

    @staticmethod
    def length_for(target_count: int) -> int:
        _check_u8("target_count", target_count)
        return ATTACK_RESULT_HEADER_LENGTH + ATTACK_RESULT_ENTRY_LENGTH * target_count

    @property
    def length(self) -> int:
        return self.length_for(len(self.targets))

    def encode(self) -> bytes:
        _check_u32("attacker_id", self.attacker_id)
        _check_u8("attacker_kind", self.attacker_kind)
        _check_u16("skill_id", self.skill_id)
        _check_u8("skill_level", self.skill_level)
        _check_u8("u8_at_12", self.u8_at_12)
        count = _check_count("targets", self.targets, 0xFF)
        header = bytearray(self.HEADER_LENGTH)
        struct.pack_into(
            "<BBI",
            header,
            0,
            self.FAMILY,
            self.COMMAND,
            self.attacker_id,
        )
        header[6] = self.attacker_kind
        struct.pack_into("<H", header, 7, self.skill_id)
        header[9] = self.skill_level
        struct.pack_into("<f", header, 0x0A, _check_f32("origin_x", self.origin_x))
        struct.pack_into("<f", header, 0x0E, _check_f32("origin_z", self.origin_z))
        header[0x12] = self.u8_at_12
        header[0x13] = count
        return bytes(header) + b"".join(entry.encode() for entry in self.targets)

    @classmethod
    def decode(cls, payload: bytes) -> "SkillAttackResultFrame":
        raw = _as_bytes(payload)
        _check_header(
            raw, cls.COMMAND, cls.HEADER_LENGTH, "S2C 08/02 SkillAttackResult"
        )
        attacker_id = struct.unpack_from("<I", raw, 2)[0]
        attacker_kind = raw[6]
        skill_id = struct.unpack_from("<H", raw, 7)[0]
        skill_level = raw[9]
        origin_x = struct.unpack_from("<f", raw, 0x0A)[0]
        origin_z = struct.unpack_from("<f", raw, 0x0E)[0]
        u8_at_12 = raw[0x12]
        count = raw[0x13]
        expected = cls.length_for(count)
        if len(raw) != expected:
            raise CombatCodecError(
                f"S2C 08/02 carries {count} entries, so it must be exactly "
                f"{expected} bytes, got {len(raw)}"
            )
        targets = tuple(
            AttackResultEntry.decode(raw, cls.HEADER_LENGTH + i * ATTACK_RESULT_ENTRY_LENGTH)
            for i in range(count)
        )
        return cls(
            attacker_id=attacker_id,
            skill_id=skill_id,
            skill_level=skill_level,
            origin_x=origin_x,
            origin_z=origin_z,
            attacker_kind=attacker_kind,
            u8_at_12=u8_at_12,
            targets=targets,
        )

    def hit_targets(self) -> Tuple[int, ...]:
        """Ids the client will actually apply this result to."""
        return tuple(
            entry.target_id
            for entry in self.targets
            if is_attack_outcome_applied(entry.outcome_flags)
        )


# ---------------------------------------------------------------------------
# C2S 08/01 - the client's own J/R skill release
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SkillReleaseTarget:
    """One 5-byte target of ``C2S 0x08/0x01``: u32 id then u8 kind.

    Proven by the writer loop at ``0x100dabac`` (``mov ecx,[eax+4]`` then
    ``mov dl,byte[eax+8]``, stored at ``[ebx-4]`` and ``[ebx]`` with ``add ebx,5``).
    """

    target_id: int
    actor_kind: int = ACTOR_KIND_CHARACTER

    LENGTH: ClassVar[int] = SKILL_RELEASE_ENTRY_LENGTH

    def encode(self) -> bytes:
        _check_u32("target_id", self.target_id)
        _check_u8("actor_kind", self.actor_kind)
        return struct.pack("<IB", self.target_id, self.actor_kind)

    @classmethod
    def decode(cls, payload: bytes, offset: int = 0) -> "SkillReleaseTarget":
        raw = _as_bytes(payload)
        if len(raw) < offset + cls.LENGTH:
            raise CombatCodecError(
                f"target at {offset} needs {cls.LENGTH} bytes, got {len(raw) - offset}"
            )
        target_id, actor_kind = struct.unpack_from("<IB", raw, offset)
        return cls(target_id=target_id, actor_kind=actor_kind)


@dataclass(frozen=True)
class SkillReleaseRequest:
    """``C2S 0x08/0x01``: what the client sends when the player attacks (J/R).

    Header (``0x0e`` bytes) -> fields written by ``0x100da700``::

        [0]      u8    family       = 0x08   0x100da875 mov byte [esp+0x50],8
        [1]      u8    command      = 0x01   0x100da87a mov byte [esp+0x51],1
        [2..3]   u16   skill_id             0x100da87f mov word [esp+0x52],si
        [4]      u8    skill_level          0x100da86b/0x100da884
        [5..8]   f32   origin_x              0x100daa5f fst dword [esp+0x55]
        [9..0xc] f32   origin_z              0x100daa65 fst dword [esp+0x59]
        [0xd]    u8    target_count         0x100dab6d mov byte [esp+0x5d],cl
        entries                             0x100dab83 lea ebx,[esp+0x62]

    Proof for ``[4] == skill_level``: ``0x100da705`` allocates ``0x2848`` bytes;
    after four register pushes (``+0x10``), ``arg3`` (``skill_level``) sits at
    ``[esp+0x2864]`` (loaded at ``0x100da7d1``, and at ``0x100da746`` as
    ``[esp+0x2868]`` after one push for the ``C2S_MainPlayerReleaseImmediatelyDamage``
    log call). At ``0x100da85a..0x100da866`` three cdecl arguments (``0x0c`` bytes)
    are pushed for ``memset`` and popped at ``0x100da872`` *after* ``0x100da86b``
    reads ``byte [esp+0x2870]`` (``0x2870 - 0x0c == 0x2864 == arg3 == skill_level``).

    ``[5..8]``/``[9..0xc]`` receive the caster's x and z from a vec3 getter; y is
    dropped, so the frame is strictly 2D. Length is
    ``0x0e + 5 * target_count`` (``0x100dad43 lea ecx,[eax+eax*4+0xe]``).
    """

    skill_id: int
    skill_level: int = DEFAULT_SKILL_LEVEL
    origin_x: float = 0.0
    origin_z: float = 0.0
    targets: Tuple[SkillReleaseTarget, ...] = field(default_factory=tuple)

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_C2S_SKILL_RELEASE
    HEADER_LENGTH: ClassVar[int] = SKILL_RELEASE_HEADER_LENGTH

    @property
    def u8_at_04(self) -> int:
        """Backward-compatible alias for ``skill_level`` (byte ``[4]``)."""
        return self.skill_level

    @staticmethod
    def length_for(target_count: int) -> int:
        _check_u8("target_count", target_count)
        return SKILL_RELEASE_HEADER_LENGTH + SKILL_RELEASE_ENTRY_LENGTH * target_count

    @property
    def length(self) -> int:
        return self.length_for(len(self.targets))

    def encode(self) -> bytes:
        _check_u16("skill_id", self.skill_id)
        _check_u8("skill_level", self.skill_level)
        count = _check_count("targets", self.targets, 0xFF)
        header = bytearray(self.HEADER_LENGTH)
        header[0] = self.FAMILY
        header[1] = self.COMMAND
        struct.pack_into("<H", header, 2, self.skill_id)
        header[4] = self.skill_level
        struct.pack_into("<f", header, 5, _check_f32("origin_x", self.origin_x))
        struct.pack_into("<f", header, 9, _check_f32("origin_z", self.origin_z))
        header[0x0D] = count
        return bytes(header) + b"".join(entry.encode() for entry in self.targets)

    @classmethod
    def decode(cls, payload: bytes) -> "SkillReleaseRequest":
        raw = _as_bytes(payload)
        _check_header(raw, cls.COMMAND, cls.HEADER_LENGTH, "C2S 08/01 SkillRelease")
        skill_id = struct.unpack_from("<H", raw, 2)[0]
        skill_level = raw[4]
        origin_x = struct.unpack_from("<f", raw, 5)[0]
        origin_z = struct.unpack_from("<f", raw, 9)[0]
        count = raw[0x0D]
        expected = cls.length_for(count)
        if len(raw) != expected:
            raise CombatCodecError(
                f"C2S 08/01 carries {count} targets, so it must be exactly "
                f"{expected} bytes, got {len(raw)}"
            )
        targets = tuple(
            SkillReleaseTarget.decode(raw, cls.HEADER_LENGTH + i * SKILL_RELEASE_ENTRY_LENGTH)
            for i in range(count)
        )
        return cls(
            skill_id=skill_id,
            skill_level=skill_level,
            origin_x=origin_x,
            origin_z=origin_z,
            targets=targets,
        )

    def target_ids(self) -> Tuple[int, ...]:
        return tuple(entry.target_id for entry in self.targets)


# ---------------------------------------------------------------------------
# S2C 08/17 / 08/19 - channel start and missile salvo
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StartXuliSkillFrame:
    """``S2C 0x08/0x17``: channel (xuli) started on an actor.

    ``0x100da460`` logs ``S2C_StartXuliSkill attackerID=%u, skillid=%d`` from
    ``[2..5]`` and ``[7..8]``, then calls ``0x100dcf00(id, kind=[6], skillid=[7..8],
    level=[9])``. The highest byte read is ``[9]``, so the frame is 10 bytes.
    """

    attacker_id: int
    skill_id: int
    skill_level: int = DEFAULT_SKILL_LEVEL
    attacker_kind: int = ACTOR_KIND_CHARACTER

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_START_XULI_SKILL
    EXACT_LENGTH: ClassVar[int] = START_XULI_LENGTH

    def encode(self) -> bytes:
        _check_u32("attacker_id", self.attacker_id)
        _check_u16("skill_id", self.skill_id)
        _check_u8("skill_level", self.skill_level)
        _check_u8("attacker_kind", self.attacker_kind)
        out = bytearray(self.EXACT_LENGTH)
        out[0] = self.FAMILY
        out[1] = self.COMMAND
        struct.pack_into("<I", out, 2, self.attacker_id)
        out[6] = self.attacker_kind
        struct.pack_into("<H", out, 7, self.skill_id)
        out[9] = self.skill_level
        return bytes(out)

    @classmethod
    def decode(cls, payload: bytes) -> "StartXuliSkillFrame":
        raw = _as_bytes(payload)
        _check_header(raw, cls.COMMAND, cls.EXACT_LENGTH, "S2C 08/17 StartXuliSkill")
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 08/17 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        return cls(
            attacker_id=struct.unpack_from("<I", raw, 2)[0],
            skill_id=struct.unpack_from("<H", raw, 7)[0],
            skill_level=raw[9],
            attacker_kind=raw[6],
        )


@dataclass(frozen=True)
class StartMissileFrame:
    """``S2C 0x08/0x19``: missile salvo with one origin and N target positions.

    ``0x100da520`` logs ``S2C_StartMissile attackerID=%u, skillid=%u, num=%d`` from
    ``[2..5]``, ``[7..8]`` and ``[0xb]``; reads ``[0xa]`` as a byte argument; then
    reads the origin vec3 at ``[0xc..0x17]`` and ``num`` twelve-byte target vec3
    records from ``[0x18]`` (``0x100da62a lea eax,[eax+eax*2]`` / ``lea eax,[edi+eax*4]``).
    """

    attacker_id: int
    skill_id: int
    target_positions: Tuple[Tuple[float, float, float], ...] = field(default_factory=tuple)
    origin: Tuple[float, float, float] = (0.0, 0.0, 0.0)
    skill_level: int = DEFAULT_SKILL_LEVEL
    u8_at_0a: int = 0
    attacker_kind: int = ACTOR_KIND_CHARACTER

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_START_MISSILE
    HEADER_LENGTH: ClassVar[int] = START_MISSILE_HEADER_LENGTH
    POSITION_LENGTH: ClassVar[int] = START_MISSILE_POSITION_LENGTH

    @staticmethod
    def length_for(shot_count: int) -> int:
        _check_u8("shot_count", shot_count)
        return START_MISSILE_HEADER_LENGTH + START_MISSILE_POSITION_LENGTH * shot_count

    @property
    def length(self) -> int:
        return self.length_for(len(self.target_positions))

    def encode(self) -> bytes:
        _check_u32("attacker_id", self.attacker_id)
        _check_u16("skill_id", self.skill_id)
        _check_u8("skill_level", self.skill_level)
        _check_u8("u8_at_0a", self.u8_at_0a)
        _check_u8("attacker_kind", self.attacker_kind)
        if len(self.origin) != 3:
            raise CombatCodecError(f"origin must hold 3 floats, got {len(self.origin)}")
        count = _check_count("target_positions", self.target_positions, 0xFF)
        out = bytearray(self.length)
        out[0] = self.FAMILY
        out[1] = self.COMMAND
        struct.pack_into("<I", out, 2, self.attacker_id)
        out[6] = self.attacker_kind
        struct.pack_into("<H", out, 7, self.skill_id)
        out[9] = self.skill_level
        out[0x0A] = self.u8_at_0a
        out[0x0B] = count
        for index, value in enumerate(self.origin):
            struct.pack_into("<f", out, 0x0C + index * 4, _check_f32(f"origin[{index}]", value))
        for shot, position in enumerate(self.target_positions):
            if len(position) != 3:
                raise CombatCodecError(f"target_positions[{shot}] must hold 3 floats")
            base = START_MISSILE_HEADER_LENGTH + shot * START_MISSILE_POSITION_LENGTH
            for index, value in enumerate(position):
                struct.pack_into(
                    "<f", out, base + index * 4, _check_f32(f"target_positions[{shot}][{index}]", value)
                )
        return bytes(out)

    @classmethod
    def decode(cls, payload: bytes) -> "StartMissileFrame":
        raw = _as_bytes(payload)
        _check_header(raw, cls.COMMAND, cls.HEADER_LENGTH, "S2C 08/19 StartMissile")
        count = raw[0x0B]
        expected = cls.length_for(count)
        if len(raw) != expected:
            raise CombatCodecError(
                f"S2C 08/19 carries {count} shots, so it must be exactly "
                f"{expected} bytes, got {len(raw)}"
            )
        origin = tuple(struct.unpack_from("<f", raw, 0x0C + i * 4)[0] for i in range(3))
        positions = tuple(
            tuple(
                struct.unpack_from(
                    "<f", raw, cls.HEADER_LENGTH + shot * cls.POSITION_LENGTH + i * 4
                )[0]
                for i in range(3)
            )
            for shot in range(count)
        )
        return cls(
            attacker_id=struct.unpack_from("<I", raw, 2)[0],
            skill_id=struct.unpack_from("<H", raw, 7)[0],
            target_positions=positions,
            origin=origin,  # type: ignore[arg-type]
            skill_level=raw[9],
            u8_at_0a=raw[0x0A],
            attacker_kind=raw[6],
        )


# ---------------------------------------------------------------------------
# S2C 07/02 - Character HP & MaxHP live sync (no respawn / no motion cancel)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CharacterHpSyncFrame:
    """``S2C 0x07/0x02`` (14 bytes): live Character MaxHP and CurrentHP update.

    Dispatched via family ``0x07`` -> event ``0xC73`` (``0x100d2b2c``) ->
    ``MainLogicService`` (``0x10023659``) -> ``GamePro_Main::+0x18``
    (``0x100b5bf0``, case ``cmd=0x02`` at ``0x100b5c55``) -> ``SODM+0x64``
    (``0x101e6250``)::

        [0]      u8   family     = 0x07
        [1]      u8   command    = 0x02
        [2..5]   u32  char_id    0x101e625e (looked up with kind=1 at 0x101e6259)
        [6..9]   u32  max_hp     0x101e6299 -> sod+0xa0 & Character::SetMaxHp (+0x74)
        [0xa..d] u32  current_hp 0x101e628a -> sod+0x9c & Character::SetHp (+0x68)

    ``max_hp`` MUST be > 0 because ``Character::SetHp`` (``0x10224240``) and
    ``MainPlayer::+0x178`` (``0x1029f330``) compute ``GetHp() / GetMaxHp()``
    with an unguarded ``fdivr``.
    """

    char_id: int
    max_hp: int
    current_hp: int

    FAMILY: ClassVar[int] = CHARACTER_ATTR_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_CHARACTER_HP_SYNC
    EXACT_LENGTH: ClassVar[int] = CHARACTER_HP_SYNC_LENGTH

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        _check_u32("max_hp", self.max_hp)
        _check_u32("current_hp", self.current_hp)
        if self.max_hp == 0:
            raise CombatCodecError("max_hp must be > 0; HP bar divides by it unguarded")
        return struct.pack(
            "<BBIII",
            self.FAMILY,
            self.COMMAND,
            self.char_id,
            self.max_hp,
            self.current_hp,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "CharacterHpSyncFrame":
        raw = _as_bytes(payload)
        _check_family_header(
            raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 07/02 CharacterHpSync"
        )
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 07/02 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        char_id, max_hp, current_hp = struct.unpack_from("<III", raw, 2)
        if max_hp == 0:
            raise CombatCodecError("max_hp must be > 0; HP bar divides by it unguarded")
        return cls(char_id=char_id, max_hp=max_hp, current_hp=current_hp)


# ---------------------------------------------------------------------------
# S2C 04/15, 04/4d, 04/1c, 04/21 - Death, Kill Notify, and Relive helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CharacterDieFrame:
    """``S2C 0x04/0x15`` (8 bytes): Character death trigger.

    Dispatched via ``GamePro_Main::fam04`` (``0x100b62af``)::

        [0]    u8   family          = 0x04
        [1]    u8   command         = 0x15
        [2..5] u32  char_id         0x100b62b5 (looked up with kind=1 at 0x100b62be)
        [6..7] u16  relive_time_sec 0x100b62d8 (MainPlayer only: opens 0x1124 timer)

    Calls ``Character::Die`` (``vtable+0x2ec`` ``0x102227d0``; ``MainPlayer::Die``
    ``0x1029c780``), marks ``sod+0x84 = 1`` via ``SODM+0xd0`` (``0x101e8860``),
    and chains to ``GameMain::fam04`` (``0x100823f2`` -> ``0x10048230`` at
    ``0x100492c3``) to clear active movement.
    """

    char_id: int
    relive_time_sec: int = 0

    FAMILY: ClassVar[int] = SCENE_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_CHARACTER_DIE
    EXACT_LENGTH: ClassVar[int] = CHARACTER_DIE_LENGTH

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        _check_u16("relive_time_sec", self.relive_time_sec)
        return struct.pack(
            "<BBIH",
            self.FAMILY,
            self.COMMAND,
            self.char_id,
            self.relive_time_sec,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "CharacterDieFrame":
        raw = _as_bytes(payload)
        _check_family_header(
            raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 04/15 CharacterDie"
        )
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 04/15 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        char_id, relive_time_sec = struct.unpack_from("<IH", raw, 2)
        return cls(char_id=char_id, relive_time_sec=relive_time_sec)


@dataclass(frozen=True)
class KillNotifyFrame:
    """``S2C 0x04/0x4d`` (15 bytes): kill feed, camp score, and death-skill VFX.

    Dispatched via ``GamePro_Main::fam04`` (``0x100b698f``) -> ``SODM+0xe4``
    (``0x101e8920``)::

        [0]      u8   family        = 0x04
        [1]      u8   command       = 0x4d
        [2..5]   u32  killer_id     0x101e8967
        [6..9]   u32  victim_id     0x101e896a
        [0xa]    u8   u8_at_0a      0x101e8ac7 (1,2,12,13=killer prof lookup; 9=fixed str)
        [0xb..e] u32  kill_skill_id 0x101e8e7f -> victim->vtable+0x504 (+0x47c)

    Send BEFORE ``S2C 0x04/0x15`` so ``victim+0x47c`` is populated when
    ``Character::Die`` (``0x102227dd``) calls ``0x1022aac0`` to play
    ``SkillBase.KillEffect``. Note: when ``killer_id != victim_id`` and
    ``u8_at_0a in (1, 2, 12, 13)``, ``0x101e8b55`` looks up the killer's
    ``(sod+0x80, sod+0x81)`` in ``tableProfessionLevel`` and returns early if
    missing.
    """

    killer_id: int
    victim_id: int
    u8_at_0a: int = 1
    kill_skill_id: int = 0

    FAMILY: ClassVar[int] = SCENE_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_KILL_NOTIFY
    EXACT_LENGTH: ClassVar[int] = KILL_NOTIFY_LENGTH

    def encode(self) -> bytes:
        _check_u32("killer_id", self.killer_id)
        _check_u32("victim_id", self.victim_id)
        _check_u8("u8_at_0a", self.u8_at_0a)
        _check_u32("kill_skill_id", self.kill_skill_id)
        return struct.pack(
            "<BBIIBI",
            self.FAMILY,
            self.COMMAND,
            self.killer_id,
            self.victim_id,
            self.u8_at_0a,
            self.kill_skill_id,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "KillNotifyFrame":
        raw = _as_bytes(payload)
        _check_family_header(
            raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 04/4d KillNotify"
        )
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 04/4d must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        killer_id, victim_id, u8_at_0a, kill_skill_id = struct.unpack_from("<IIBI", raw, 2)
        return cls(
            killer_id=killer_id,
            victim_id=victim_id,
            u8_at_0a=u8_at_0a,
            kill_skill_id=kill_skill_id,
        )


@dataclass(frozen=True)
class UserReliveFlagFrame:
    """``S2C 0x04/0x1c`` (6 bytes): ``S2C_NotifyUserReliveCommand``.

    Dispatched via ``GamePro_Main::fam04`` (``0x100b68fa``) -> ``SODM+0xd4``
    (``0x101e88b0``): clears ``sod+0x84 = 0`` for ``char_id`` (``[2..5]``) and
    logs ``[Relive]S2C_NotifyUserReliveCommand charID[%u]``.
    """

    char_id: int

    FAMILY: ClassVar[int] = SCENE_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_USER_RELIVE_FLAG
    EXACT_LENGTH: ClassVar[int] = USER_RELIVE_FLAG_LENGTH

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, self.char_id)

    @classmethod
    def decode(cls, payload: bytes) -> "UserReliveFlagFrame":
        raw = _as_bytes(payload)
        _check_family_header(
            raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 04/1c UserReliveFlag"
        )
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 04/1c must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        char_id = struct.unpack_from("<I", raw, 2)[0]
        return cls(char_id=char_id)


@dataclass(frozen=True)
class FreshUserPosFrame:
    """``S2C 0x04/0x21`` (14 bytes): ``S2C_NotifyFreshUserPosCommand``.

    Dispatched via ``GameMain::fam04`` (``0x100822a6``) -> ``0x10048230``
    (``0x1004912d``): logs ``[Relive]S2C_NotifyFreshUserPosCommand`` and snaps
    ``char_id`` (``[2..5]``) to ``(pos_x=[6..9], pos_z=[0xa..0xd])``.
    """

    char_id: int
    pos_x: float
    pos_z: float

    FAMILY: ClassVar[int] = SCENE_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_FRESH_USER_POS
    EXACT_LENGTH: ClassVar[int] = FRESH_USER_POS_LENGTH

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        return struct.pack(
            "<BBIff",
            self.FAMILY,
            self.COMMAND,
            self.char_id,
            _check_f32("pos_x", self.pos_x),
            _check_f32("pos_z", self.pos_z),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "FreshUserPosFrame":
        raw = _as_bytes(payload)
        _check_family_header(
            raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 04/21 FreshUserPos"
        )
        if len(raw) != cls.EXACT_LENGTH:
            raise CombatCodecError(
                f"S2C 04/21 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        char_id, pos_x, pos_z = struct.unpack_from("<Iff", raw, 2)
        return cls(char_id=char_id, pos_x=pos_x, pos_z=pos_z)


# ---------------------------------------------------------------------------
# Cross-family helpers
# ---------------------------------------------------------------------------


def spawn_hp_fields(current_hp: int, max_hp: int) -> dict:
    """HP fields for initial ``S2C 0x04/0x01`` spawn ONLY — NOT in-combat updates.

    ``S2C 0x04/0x01`` sets initial ``sod+0x9c`` (CurrentHP) and ``sod+0xa0``
    (MaxHP) but wipes movement/combat state. For live in-combat HP changes,
    ALWAYS use :class:`CharacterHpSyncFrame` (``S2C 0x07/0x02``) instead.
    """
    _check_u32("current_hp", current_hp)
    _check_u32("max_hp", max_hp)
    if max_hp == 0:
        raise CombatCodecError("max_hp must be > 0; the HP bar divides by it unguarded")
    return {"u32_at_1f": current_hp, "u32_at_23": max_hp}


def build_attack_result(
    attacker_id: int,
    skill_id: int,
    defender_ids: Sequence[int],
    *,
    skill_level: int = DEFAULT_SKILL_LEVEL,
    origin: Tuple[float, float] = (0.0, 0.0),
    attacker_kind: int = ACTOR_KIND_CHARACTER,
    defender_kind: int = ACTOR_KIND_CHARACTER,
) -> SkillAttackResultFrame:
    """Convenience builder for the minimum "attacker hits these ids" frame.

    Entries are emitted with ``outcome_flags = 0``, which the client applies
    (``0x100da219 cmp cx,si``; ``si`` is zero there).
    """
    frame = SkillAttackResultFrame(
        attacker_id=attacker_id,
        skill_id=skill_id,
        skill_level=skill_level,
        origin_x=origin[0],
        origin_z=origin[1],
        attacker_kind=attacker_kind,
        targets=tuple(
            AttackResultEntry(target_id=target, actor_kind=defender_kind)
            for target in defender_ids
        ),
    )
    frame.encode()
    return frame


def build_melee_hit_sequence(
    attacker_id: int,
    defender_id: int,
    *,
    new_hp: int,
    max_hp: int,
    skill_id: int = DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
    skill_level: int = DEFAULT_SKILL_LEVEL,
    origin: Tuple[float, float] = (0.0, 0.0),
    relive_time_sec: int = 5,
    include_kill_notify: bool = False,
    kill_notify_u8_at_0a: int = 1,
) -> Tuple[bytes, ...]:
    """Build the ordered native S2C frame sequence for one melee hit (and death).

    Returns raw frame payloads in exact send order:
      1. ``S2C 0x08/0x02`` (``SkillAttackResultFrame``): swing + hit reaction.
      2. ``S2C 0x07/0x02`` (``CharacterHpSyncFrame``): live HP/MaxHP update
         (overhead bar + ``MainPlayer`` HUD ``0x507``/``0x508``, no motion wipe).
      3. When ``new_hp == 0``:
         * optional ``S2C 0x04/0x4d`` (``KillNotifyFrame``, if ``include_kill_notify``)
           sent BEFORE ``04/15`` so ``victim+0x47c`` carries ``skill_id``;
         * mandatory ``S2C 0x04/0x15`` (``CharacterDieFrame``) triggering
           ``Character::Die`` / ``MainPlayer::Die``, ``sod+0x84 = 1``, and
           ``ege_UI_SwitchReliveWindow`` for ``MainPlayer``.
    """
    if isinstance(new_hp, bool) or not isinstance(new_hp, int):
        raise CombatCodecError(f"new_hp must be an int, got {type(new_hp).__name__}")
    if isinstance(max_hp, bool) or not isinstance(max_hp, int):
        raise CombatCodecError(f"max_hp must be an int, got {type(max_hp).__name__}")
    if new_hp > max_hp:
        raise CombatCodecError(f"new_hp ({new_hp}) cannot exceed max_hp ({max_hp})")

    attack_frame = build_attack_result(
        attacker_id=attacker_id,
        skill_id=skill_id,
        defender_ids=(defender_id,),
        skill_level=skill_level,
        origin=origin,
    ).encode()
    hp_frame = CharacterHpSyncFrame(
        char_id=defender_id,
        max_hp=max_hp,
        current_hp=new_hp,
    ).encode()

    frames = [attack_frame, hp_frame]
    if new_hp == 0:
        if include_kill_notify:
            frames.append(
                KillNotifyFrame(
                    killer_id=attacker_id,
                    victim_id=defender_id,
                    u8_at_0a=kill_notify_u8_at_0a,
                    kill_skill_id=skill_id,
                ).encode()
            )
        frames.append(
            CharacterDieFrame(
                char_id=defender_id,
                relive_time_sec=relive_time_sec,
            ).encode()
        )
    return tuple(frames)
