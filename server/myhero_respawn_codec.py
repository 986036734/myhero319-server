"""Respawn / relive status-buff and sequence wire codec for MyHero (莽荒勇士).

Pure-data module (stdlib only, zero file/network I/O). Every offset, width,
length, and dispatch fact below is statically verified against the shipped
``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_respawn_protocol.py`` and
recorded in ``artifacts/reports/gemini_respawn_protocol_20261130.json``.

Why ``S2C 04/1c`` + ``S2C 04/21`` + ``S2C 07/02`` alone NEVER revives a Character
---------------------------------------------------------------------------------
* ``S2C 0x04/0x15`` (``CharacterDieFrame``, 8B) transitions the live actor into
  ``State_Base_Die`` (``state_id == 5``, vtable ``0x1088bf20``), disables
  physics collision (``0x1074cec0(0x400)`` + ``0x1074ce80(6)``), hides
  weapon/shield (``vtable+0x37c``), opens ``ege_UI_SwitchReliveWindow``
  (``0x1124``) for ``MainPlayer``, and sets ``sod+0x84 = 1``.
* ``S2C 0x04/0x1c`` (``UserReliveFlagFrame``, 6B) ONLY clears ``sod+0x84 = 0``
  (``0x101e88e7``); it never invokes ``Character::Relive`` or changes the
  statechart, so ``GetBaseState()`` (``vtable+0x220``) remains ``5``
  (``State_Base_Die``), which blocks ``MainPlayer`` movement/attack inputs at
  ``0x10296e3f`` (``cmp eax, 5``) and leaves the Relive UI open and collision
  disabled.
* Exhaustive scan of ``EngineCore.dll`` proves there is only **ONE** call site
  to ``vtable+0x2f0`` (``Character::Relive`` ``0x10222a60`` /
  ``MainPlayer::Relive`` ``0x1029c850``) in the entire binary:
  ``Character::OnStatusChange`` (``vtable+0x384``, ``0x1021ff70``) at
  ``0x10220004``, inside **``case status_id == 2``** (``0x1021ff93``) when
  ``is_add == 0`` (removal, ``0x1021fff4..0x1021fffa``).
* Correction vs. earlier combat notes: ``status_id`` ``0x158`` / ``0x159`` are
  **NOT** death/relive buffs — ``0x1021ffa4..0x1021ffb8`` branches them to
  ``0x102200dd`` (``StatusID_LineVampire``, events ``0x13``/``0x14``). The true
  dead/relive buff is **``status_id = 2``** (``STATUS_ID_DEAD``), also checked
  by ``0x10219520`` (``cmp eax, 2`` at ``0x10219572``) during ``Character::Init``
  (``0x1021aa2b``).

Mandatory Death-Buff Prerequisite (Why ``S2C 08/12`` or ``08/11`` MUST precede ``08/09``)
-----------------------------------------------------------------------------------------
* ``S2C 0x04/0x15`` does **NOT** insert ``status_id = 2`` into ``sod+0x110``
  (the ``stCharacterData`` buff list).
* ``S2C 0x08/0x09`` (``DelBuffFrame``, 10B) routes through ``GamePro_Main::fam08``
  (``0x100b7556``) -> ``SODM+0x98`` (``0x101e7880``) -> ``SODM::DelOneBuff``
  (``0x101e7b10``). ``DelOneBuff`` searches ``sod+0x110`` for ``status_id``; if
  absent, ``[ebp-0x1d] == 0`` at ``0x101e7d24..0x101e7d2e`` returns ``false``
  early **without calling ``SkillManager::DelBuff`` (``+0x60``)**, so event
  ``0x2c70`` never fires and ``vtable+0x2f0`` (``Relive``) is NEVER reached.
* Therefore the server **MUST** add ``status_id = 2`` via ``S2C 0x08/0x12``
  (16B) or ``S2C 0x08/0x11`` (``9 + 9*N`` B) at death (before ``S2C 0x08/0x09``)
  so ``status_id = 2`` exists in ``sod+0x110`` when respawn removes it.

No C2S Relive Request (Server-Timer Driven)
-------------------------------------------
* ``ReliveWindow`` (``0x1007bdb0``) only ticks the countdown UI progress bar
  (``0x10ff``) locally and sends zero network packets on expiry.
* Audit of all 53 direct ``push 0xc68`` sites and all 91 callers of
  ``0x1001f5b0`` confirms there is **NO C2S relive request packet** in
  ``EngineCore.dll``. The server owns the respawn timer (matching
  ``relive_time_sec`` sent in ``S2C 0x04/0x15``) and pushes the S2C respawn
  sequence directly.

Post-Relive Attack Readiness (No ``S2C 08/03`` Resend Needed)
-------------------------------------------------------------
* ``MainPlayer::Die`` (``0x1029c817``) calls ``SkillManager+0x34``
  (``0x100d9a50``), which only cancels/clears active in-flight skills in
  ``SkillManager+0x24`` (``m_vMainPlayerUsingSkill``).
* Learned skills in ``SkillManager+0x0c`` (populated by ``S2C 0x08/0x03``) and
  profession in ``sod+0x80``/``+0x81`` (populated by ``S2C 0x07/0x0c``) survive
  death and relive intact. Once ``EvReLive`` transitions ``State_Base_Die``
  (``5``) -> ``State_Base_Stand`` (``1``), subsequent J/R presses re-populate
  ``SkillManager+0x24`` via ``UserSelectSkill`` -> ``MainPlayerReadytoUseSkill``
  -> ``SkillManager+0x10`` automatically.

Deliberately left unnamed (no fake semantics)
---------------------------------------------
* ``S2C 0x08/0x12`` ``wire[0x0e..0x0f]`` (``u16_at_0e``) and ``S2C 0x08/0x11``
  per-entry ``entry[7..8]`` (``u16_at_07``): copied into ``stBuff+0x0a`` and
  forwarded to ``SkillManager`` buff entry ``+0x06`` (``0x100e792f``). Exact
  unit/meaning is unrecovered without ``BuffBase.tbl32``; default ``0``,
  preserved byte-exact.
* ``S2C 0x08/0x09`` ``wire[9]`` (``skip_end_effect_flag``): verified to control
  ``cmp dword ptr [esp+0x74], 0`` at ``0x100e8a36`` (skips ``tableBuffBase``
  end-effect when non-zero); exact enum name unrecovered, default ``0``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import ClassVar, Sequence, Tuple

try:
    from server.myhero_combat_codec import (
        ACTOR_KIND_CHARACTER, ACTOR_KIND_NPC, CHARACTER_ATTR_FAMILY,
        CMD_S2C_CHARACTER_DIE, CMD_S2C_CHARACTER_HP_SYNC,
        CMD_S2C_FRESH_USER_POS, CMD_S2C_USER_RELIVE_FLAG,
        COMBAT_FAMILY, SCENE_FAMILY, CharacterDieFrame,
        CharacterHpSyncFrame, FreshUserPosFrame, UserReliveFlagFrame,
    )
except ModuleNotFoundError:
    # The deployed entry point is `python server/myhero_gateway.py`, which
    # exposes server/ itself on sys.path rather than the project-root package.
    from myhero_combat_codec import (
        ACTOR_KIND_CHARACTER, ACTOR_KIND_NPC, CHARACTER_ATTR_FAMILY,
        CMD_S2C_CHARACTER_DIE, CMD_S2C_CHARACTER_HP_SYNC,
        CMD_S2C_FRESH_USER_POS, CMD_S2C_USER_RELIVE_FLAG,
        COMBAT_FAMILY, SCENE_FAMILY, CharacterDieFrame,
        CharacterHpSyncFrame, FreshUserPosFrame, UserReliveFlagFrame,
    )

#: server -> client (family 0x08): remove one status/buff (10B, SODM+0x98 -> 0x101e7b10).
CMD_S2C_DEL_BUFF = 0x09
#: server -> client (family 0x08): add list of status/buffs (9 + 9*N B, SODM+0x90 -> 0x101e77e0).
CMD_S2C_ADD_BUFF_LIST = 0x11
#: server -> client (family 0x08): add one status/buff (16B, SODM+0x94 -> 0x101e7780).
CMD_S2C_ADD_BUFF = 0x12

#: Dead / Relive status id proven by Character::OnStatusChange (0x1021ff93 cmp [ebp-0x18], 2)
#: and Character::Init dead-buff check (0x10219572 cmp eax, 2).
STATUS_ID_DEAD = 2

#: Default skip_end_effect_flag for S2C 0x08/0x09 (0 = normal buff removal).
DEFAULT_DEL_BUFF_SKIP_END_EFFECT = 0

#: S2C 0x08/0x12 exact wire length (header + obj_id + obj_kind + status_id + caster_id + caster_kind + u16_at_0e).
ADD_BUFF_LENGTH = 0x10
#: S2C 0x08/0x11 header bytes before the 9-byte entry array.
ADD_BUFF_LIST_HEADER_LENGTH = 0x09
#: S2C 0x08/0x11 per-entry stride proven by `imul eax, eax, 9` at 0x101e780a.
ADD_BUFF_LIST_ENTRY_LENGTH = 0x09
#: S2C 0x08/0x09 exact wire length (header + obj_id + obj_kind + status_id + skip_end_effect_flag).
DEL_BUFF_LENGTH = 0x0A

#: Every prerequisite the client must satisfy before respawn closes cleanly.
RESPAWN_PREREQUISITES: Tuple[str, ...] = (
    "target Character (MainPlayer or remote) already exists in SceneObjectDataManager "
    "under its char_id (spawned via 0e/2a or 0e/29 + 04/01) inside GamePro_Main",
    "at death (with S2C 04/15), the server MUST also add status_id=2 (STATUS_ID_DEAD) "
    "via S2C 08/12 (16B) or S2C 08/11 (9+9*N B) so sod+0x110 contains status_id=2; "
    "otherwise SODM::DelOneBuff (0x101e7b10) returns false early at 0x101e7d2a..0x101e7d2e "
    "and NEVER invokes SkillManager::DelBuff -> 0x2c70 -> vtable+0x2f0 (Relive)",
    "for MainPlayer to attack after respawn, profession (S2C 07/0c -> sod+0x80/+0x81) "
    "and learned skills (S2C 08/03 -> SkillManager+0x0c) must have been initialized at "
    "battle entry; both survive Die/Relive and do NOT need to be resent on respawn",
    "no C2S relive request packet exists in EngineCore.dll; the server drives respawn "
    "on its own timer (matching relive_time_sec sent in S2C 04/15)",
)

#: Proven S2C send order for death (with mandatory dead buff) -> respawn/relive.
DEATH_TO_RESPAWN_ORDER: Tuple[str, ...] = (
    "DEATH 1. S2C 0x07/0x02 (14B, CharacterHpSyncFrame): current_hp=0, max_hp>0",
    "DEATH 2. (Optional) S2C 0x04/0x4d (15B, KillNotifyFrame) BEFORE 04/15 for kill_skill_id & kill feed",
    "DEATH 3. S2C 0x04/0x15 (8B, CharacterDieFrame): calls Character::Die / MainPlayer::Die "
    "(State_Base_Die state_id=5, hides weapon/shield, disables collision, opens ReliveWindow 0x1124 for MainPlayer, sets sod+0x84=1)",
    "DEATH 4. S2C 0x08/0x12 (16B, AddBuffFrame, status_id=2): MANDATORY prerequisite — inserts "
    "status_id=2 into sod+0x110 so subsequent S2C 08/09 succeeds instead of early-returning at 0x101e7d2c",
    "RESPAWN 1. (After server respawn timer elapses; NO C2S request) S2C 0x07/0x02 (14B, CharacterHpSyncFrame): "
    "restores max_hp>0 and current_hp=max_hp (updates sod+0x9c/0xa0, overhead HP bar, MainPlayer HUD 0x508/0x507)",
    "RESPAWN 2. S2C 0x04/0x1c (6B, UserReliveFlagFrame): clears sod+0x84=0 (also covers culled remote Characters)",
    "RESPAWN 3. S2C 0x04/0x21 (14B, FreshUserPosFrame): clears residual motion and snaps live actor to spawn (pos_x, ground_y, pos_z) "
    "BEFORE Relive so MainPlayer::Relive's 0x49b camera snap and 0x148(0x0b) VFX occur at the respawn point",
    "RESPAWN 4. S2C 0x08/0x09 (10B, DelBuffFrame, status_id=2, skip_end_effect_flag=0): erases status_id=2 from sod+0x110 -> "
    "SkillManager::DelBuff -> event 0x2c70 (is_add=0) -> vtable+0x384 case 2 -> SODM+0x128 (sod+0x84=0) + vtable+0x2f0 "
    "(MainPlayer::Relive 0x1029c850 / Character::Relive 0x10222a60: EvReLive 0x0d -> State_Base_Stand state_id=1, "
    "re-shows weapons, 200ms hide timer 0x15 -> tick re-show, restores physics [proxy+6], closes ReliveWindow via 0x50b->0x1124(0), "
    "resets MainPlayerCtlManager, snaps camera 0x49b)",
)

#: Explicitly documented unknowns, edge cases, and non-claims.
UNKNOWN_AND_UNCLOSED: Tuple[str, ...] = (
    "S2C 08/12 wire[0x0e..0x0f] (u16_at_0e) and S2C 08/11 entry[7..8] (u16_at_07): copied to "
    "stBuff+0x0a and SkillManager buff entry +0x06 (0x100e792f); exact unit/meaning unrecovered "
    "because BuffBase.tbl32 is absent from myhero_battle_catalog.v1.json (default 0, preserved verbatim).",
    "S2C 08/09 wire[9] (skip_end_effect_flag): verified to gate tableBuffBase end-effect at "
    "0x100e8a36 (non-zero skips end-effect); exact enum name unrecovered (default 0 = normal removal).",
    "Physics collision word [proxy+4]: Character::Die sets [proxy+4]=0x400 (0x1074cec0) and "
    "[proxy+6]=6 (0x1074ce80); Character::Relive calls 0x1074ce30 which restores [proxy+6] from "
    "[+0x172]/[+0x176] without a matching call for [proxy+4] (native client behavior; observe live "
    "physics/hit-raycast behavior in runtime testing).",
    "Remote Character culled outside 44m radius: S2C 04/21 (0x1004915a) skips when FindObject(char_id) "
    "is NULL and does not write sod position; culled remote actors get sod+0x84=0 (04/1c) and "
    "status_id=2 removed from sod+0x110 (08/09), and receive updated position via subsequent 04/04 or 04/01.",
    "Pure static analysis only — NOT yet verified in a live client session or visually confirmed; "
    "gateway/battle_service integration and live testing remain required.",
)


class RespawnCodecError(ValueError):
    """Raised when a respawn/status frame or field violates a proven wire constraint."""


def _as_bytes(value: object, label: str = "payload") -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise RespawnCodecError(f"{label} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RespawnCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise RespawnCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RespawnCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise RespawnCodecError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RespawnCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise RespawnCodecError(f"{name} out of u32 range: {value}")
    return value


def _check_actor_kind(name: str, value: int) -> int:
    _check_u8(name, value)
    if value not in (ACTOR_KIND_CHARACTER, ACTOR_KIND_NPC):
        raise RespawnCodecError(
            f"{name} must be ACTOR_KIND_CHARACTER (1) or ACTOR_KIND_NPC (2), got {value}"
        )
    return value


def _check_header(payload: bytes, family: int, command: int, minimum: int, label: str) -> None:
    if len(payload) < 2:
        raise RespawnCodecError(f"{label} must be at least 2 bytes, got {len(payload)}")
    if payload[0] != family or payload[1] != command:
        raise RespawnCodecError(
            f"{label} header {payload[0]:02x}/{payload[1]:02x} is not "
            f"{family:02x}/{command:02x}"
        )
    if len(payload) < minimum:
        raise RespawnCodecError(
            f"{label} needs at least {minimum} bytes, got {len(payload)}"
        )


# ---------------------------------------------------------------------------
# S2C 08/12 - Single Buff/Status Add (16 bytes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AddBuffFrame:
    """``S2C 0x08/0x12`` (16 bytes): add one status/buff to an actor.

    Dispatched via ``GamePro_Main::fam08`` (``0x100b752a``) -> ``SODM+0x94``
    (``0x101e7780``) -> ``SODM::AddOneBuff`` (``0x101e78c0``, ``flag=1``)::

        [0]      u8   family       = 0x08
        [1]      u8   command      = 0x12
        [2..5]   u32  obj_id       0x101e77c2
        [6]      u8   obj_kind     0x101e77ba (1=Character, 2=Npc)
        [7..8]   u16  status_id    0x101e77a9 (2=STATUS_ID_DEAD)
        [9..0xc] u32  caster_id    0x101e7795
        [0xd]    u8   caster_kind  0x101e778c (1=Character, 2=Npc)
        [0xe..f] u16  u16_at_0e    0x101e779e (copied to stBuff+0x0a; meaning unrecovered)

    Inserts a 12-byte ``stBuff`` record into ``sod+0x110`` and calls
    ``SkillManager::AddBuff`` (``+0x5c``, ``0x100e7600``), which fires event
    ``0x2c70`` with ``is_add = 1`` -> ``actor->vtable+0x384``.

    Note: ``SkillManager::AddBuff`` looks up ``(caster_id, caster_kind)`` at
    ``0x100e7717..0x100e7732`` after firing ``0x2c70``; passing a valid live
    Character id (e.g. ``attacker_id`` or ``obj_id`` itself with
    ``caster_kind = 1``) avoids early return in the visual buff map.
    """

    obj_id: int
    status_id: int
    caster_id: int
    obj_kind: int = ACTOR_KIND_CHARACTER
    caster_kind: int = ACTOR_KIND_CHARACTER
    u16_at_0e: int = 0

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_ADD_BUFF
    EXACT_LENGTH: ClassVar[int] = ADD_BUFF_LENGTH

    def encode(self) -> bytes:
        _check_u32("obj_id", self.obj_id)
        _check_actor_kind("obj_kind", self.obj_kind)
        _check_u16("status_id", self.status_id)
        _check_u32("caster_id", self.caster_id)
        _check_actor_kind("caster_kind", self.caster_kind)
        _check_u16("u16_at_0e", self.u16_at_0e)
        return struct.pack(
            "<BBIBHIBH",
            self.FAMILY,
            self.COMMAND,
            self.obj_id,
            self.obj_kind,
            self.status_id,
            self.caster_id,
            self.caster_kind,
            self.u16_at_0e,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "AddBuffFrame":
        raw = _as_bytes(payload)
        _check_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 08/12 AddBuff")
        if len(raw) != cls.EXACT_LENGTH:
            raise RespawnCodecError(
                f"S2C 08/12 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        obj_id, obj_kind, status_id, caster_id, caster_kind, u16_at_0e = struct.unpack_from(
            "<IBHIBH", raw, 2
        )
        _check_actor_kind("obj_kind", obj_kind)
        _check_actor_kind("caster_kind", caster_kind)
        return cls(
            obj_id=obj_id,
            status_id=status_id,
            caster_id=caster_id,
            obj_kind=obj_kind,
            caster_kind=caster_kind,
            u16_at_0e=u16_at_0e,
        )


# ---------------------------------------------------------------------------
# S2C 08/11 - Buff/Status List Add (9 + 9 * count bytes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BuffEntry:
    """One 9-byte status/buff entry inside ``S2C 0x08/0x11``.

    Unpacked by ``SODM+0x90`` (``0x101e77e0``) with stride 9 (``0x101e780a``)::

        [0..1] u16  status_id    0x101e7842 (wire + 0x09 + 9*i) -> stBuff+0x00
        [2..5] u32  caster_id    0x101e7820 (wire + 0x0b + 9*i) -> stBuff+0x04
        [6]    u8   caster_kind  0x101e7810 (wire + 0x0f + 9*i) -> stBuff+0x08
        [7..8] u16  u16_at_07    0x101e7830 (wire + 0x10 + 9*i) -> stBuff+0x0a
    """

    status_id: int
    caster_id: int
    caster_kind: int = ACTOR_KIND_CHARACTER
    u16_at_07: int = 0

    LENGTH: ClassVar[int] = ADD_BUFF_LIST_ENTRY_LENGTH

    def encode(self) -> bytes:
        _check_u16("status_id", self.status_id)
        _check_u32("caster_id", self.caster_id)
        _check_actor_kind("caster_kind", self.caster_kind)
        _check_u16("u16_at_07", self.u16_at_07)
        return struct.pack(
            "<HIBH", self.status_id, self.caster_id, self.caster_kind, self.u16_at_07
        )

    @classmethod
    def decode(cls, payload: bytes, offset: int = 0) -> "BuffEntry":
        raw = _as_bytes(payload)
        if len(raw) < offset + cls.LENGTH:
            raise RespawnCodecError(
                f"buff entry at {offset} needs {cls.LENGTH} bytes, got {len(raw) - offset}"
            )
        status_id, caster_id, caster_kind, u16_at_07 = struct.unpack_from(
            "<HIBH", raw, offset
        )
        _check_actor_kind("caster_kind", caster_kind)
        return cls(
            status_id=status_id,
            caster_id=caster_id,
            caster_kind=caster_kind,
            u16_at_07=u16_at_07,
        )


@dataclass(frozen=True)
class AddBuffListFrame:
    """``S2C 0x08/0x11`` (``9 + 9*N`` bytes): add a list of status/buffs to an actor.

    Dispatched via ``GamePro_Main::fam08`` (``0x100b7540``) -> ``SODM+0x90``
    (``0x101e77e0``), calling ``SODM::AddOneBuff`` (``0x101e78c0``) per entry::

        [0]    u8    family    = 0x08
        [1]    u8    command   = 0x11
        [2..5] u32   obj_id    0x101e785c
        [6]    u8    obj_kind  0x101e7854 (1=Character, 2=Npc)
        [7..8] u16   count     0x101e77fe
        [9+]   9B[N] entries   :class:`BuffEntry`
    """

    obj_id: int
    entries: Tuple[BuffEntry, ...] = field(default_factory=tuple)
    obj_kind: int = ACTOR_KIND_CHARACTER

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_ADD_BUFF_LIST
    HEADER_LENGTH: ClassVar[int] = ADD_BUFF_LIST_HEADER_LENGTH
    ENTRY_LENGTH: ClassVar[int] = ADD_BUFF_LIST_ENTRY_LENGTH

    @staticmethod
    def length_for(count: int) -> int:
        _check_u16("count", count)
        return ADD_BUFF_LIST_HEADER_LENGTH + ADD_BUFF_LIST_ENTRY_LENGTH * count

    @property
    def length(self) -> int:
        return self.length_for(len(self.entries))

    def encode(self) -> bytes:
        _check_u32("obj_id", self.obj_id)
        _check_actor_kind("obj_kind", self.obj_kind)
        count = len(self.entries)
        if count > 0xFFFF:
            raise RespawnCodecError(f"entries count {count} exceeds u16 wire limit 65535")
        header = struct.pack(
            "<BBIBH", self.FAMILY, self.COMMAND, self.obj_id, self.obj_kind, count
        )
        return header + b"".join(entry.encode() for entry in self.entries)

    @classmethod
    def decode(cls, payload: bytes) -> "AddBuffListFrame":
        raw = _as_bytes(payload)
        _check_header(
            raw, cls.FAMILY, cls.COMMAND, cls.HEADER_LENGTH, "S2C 08/11 AddBuffList"
        )
        obj_id, obj_kind, count = struct.unpack_from("<IBH", raw, 2)
        _check_actor_kind("obj_kind", obj_kind)
        expected = cls.length_for(count)
        if len(raw) != expected:
            raise RespawnCodecError(
                f"S2C 08/11 carries {count} entries, so it must be exactly "
                f"{expected} bytes, got {len(raw)}"
            )
        entries = tuple(
            BuffEntry.decode(raw, cls.HEADER_LENGTH + idx * cls.ENTRY_LENGTH)
            for idx in range(count)
        )
        return cls(obj_id=obj_id, entries=entries, obj_kind=obj_kind)


# ---------------------------------------------------------------------------
# S2C 08/09 - Single Buff/Status Delete (10 bytes; status_id=2 triggers Relive!)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DelBuffFrame:
    """``S2C 0x08/0x09`` (10 bytes): remove one status/buff from an actor.

    Dispatched via ``GamePro_Main::fam08`` (``0x100b7556``) -> ``SODM+0x98``
    (``0x101e7880``) -> ``SODM::DelOneBuff`` (``0x101e7b10``)::

        [0]    u8   family                = 0x08
        [1]    u8   command               = 0x09
        [2..5] u32  obj_id                0x101e78a2
        [6]    u8   obj_kind              0x101e789a (1=Character, 2=Npc)
        [7..8] u16  status_id             0x101e7892 (2=STATUS_ID_DEAD -> triggers Relive!)
        [9]    u8   skip_end_effect_flag  0x101e788a (0=normal; non-zero skips end-effect @ 0x100e8a36)

    When ``status_id == 2`` AND ``status_id == 2`` is currently present in
    ``sod+0x110`` (added previously via ``S2C 0x08/0x12`` or ``0x08/0x11``):
      ``SODM::DelOneBuff`` erases it -> ``SkillManager::DelBuff`` (``+0x60``,
      ``0x100e80a0``) -> fires event ``0x2c70`` with ``is_add = 0`` ->
      ``SceneObjectService`` (``0x101da180``) -> ``actor->vtable+0x384`` ->
      ``Character::OnStatusChange`` ``case 2`` (``0x1021ff93``) ->
      ``SODM+0x128`` (sets ``sod+0x84 = 0``) AND calls ``actor->vtable+0x2f0``
      (``0x10220004`` = ``MainPlayer::Relive`` / ``Character::Relive``).
    """

    obj_id: int
    status_id: int
    obj_kind: int = ACTOR_KIND_CHARACTER
    skip_end_effect_flag: int = DEFAULT_DEL_BUFF_SKIP_END_EFFECT

    FAMILY: ClassVar[int] = COMBAT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_DEL_BUFF
    EXACT_LENGTH: ClassVar[int] = DEL_BUFF_LENGTH

    def encode(self) -> bytes:
        _check_u32("obj_id", self.obj_id)
        _check_actor_kind("obj_kind", self.obj_kind)
        _check_u16("status_id", self.status_id)
        _check_u8("skip_end_effect_flag", self.skip_end_effect_flag)
        return struct.pack(
            "<BBIBHB",
            self.FAMILY,
            self.COMMAND,
            self.obj_id,
            self.obj_kind,
            self.status_id,
            self.skip_end_effect_flag,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "DelBuffFrame":
        raw = _as_bytes(payload)
        _check_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, "S2C 08/09 DelBuff")
        if len(raw) != cls.EXACT_LENGTH:
            raise RespawnCodecError(
                f"S2C 08/09 must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        obj_id, obj_kind, status_id, skip_end_effect_flag = struct.unpack_from(
            "<IBHB", raw, 2
        )
        _check_actor_kind("obj_kind", obj_kind)
        return cls(
            obj_id=obj_id,
            status_id=status_id,
            obj_kind=obj_kind,
            skip_end_effect_flag=skip_end_effect_flag,
        )


# ---------------------------------------------------------------------------
# High-level death-buff & respawn sequence builders
# ---------------------------------------------------------------------------


def build_dead_status_add(
    char_id: int,
    *,
    caster_id: int | None = None,
    u16_at_0e: int = 0,
) -> AddBuffFrame:
    """Build the mandatory ``S2C 0x08/0x12`` frame adding ``STATUS_ID_DEAD (2)``.

    Defaults ``caster_id`` to ``char_id`` (with ``caster_kind = 1``) when not
    supplied so ``SkillManager::AddBuff``'s caster lookup (``0x100e7717``) sees
    a valid actor.
    """
    resolved_caster = char_id if caster_id is None else caster_id
    frame = AddBuffFrame(
        obj_id=char_id,
        status_id=STATUS_ID_DEAD,
        caster_id=resolved_caster,
        obj_kind=ACTOR_KIND_CHARACTER,
        caster_kind=ACTOR_KIND_CHARACTER,
        u16_at_0e=u16_at_0e,
    )
    frame.encode()
    return frame


def build_dead_status_remove(
    char_id: int,
    *,
    skip_end_effect_flag: int = DEFAULT_DEL_BUFF_SKIP_END_EFFECT,
) -> DelBuffFrame:
    """Build the ``S2C 0x08/0x09`` frame removing ``STATUS_ID_DEAD (2)`` (Relive trigger)."""
    frame = DelBuffFrame(
        obj_id=char_id,
        status_id=STATUS_ID_DEAD,
        obj_kind=ACTOR_KIND_CHARACTER,
        skip_end_effect_flag=skip_end_effect_flag,
    )
    frame.encode()
    return frame


def build_death_with_dead_status_sequence(
    char_id: int,
    *,
    relive_time_sec: int = 5,
    caster_id: int | None = None,
    max_hp: int | None = None,
) -> Tuple[bytes, ...]:
    """Build the death S2C sequence including the mandatory ``STATUS_ID_DEAD (2)`` buff.

    Order:
      1. (Optional, if ``max_hp`` is given) ``S2C 0x07/0x02`` (14B) with ``current_hp=0``.
      2. ``S2C 0x04/0x15`` (8B) ``CharacterDieFrame`` -> ``Die`` + ``ReliveWindow(0x1124)``.
      3. ``S2C 0x08/0x12`` (16B) ``AddBuffFrame(status_id=2)`` -> populates ``sod+0x110``
         so the later ``S2C 0x08/0x09`` triggers ``vtable+0x2f0`` (``Relive``).
    """
    frames = []
    if max_hp is not None:
        frames.append(
            CharacterHpSyncFrame(char_id=char_id, max_hp=max_hp, current_hp=0).encode()
        )
    frames.append(
        CharacterDieFrame(char_id=char_id, relive_time_sec=relive_time_sec).encode()
    )
    frames.append(build_dead_status_add(char_id, caster_id=caster_id).encode())
    return tuple(frames)


def build_respawn_sequence(
    char_id: int,
    *,
    max_hp: int,
    pos_x: float,
    pos_z: float,
    current_hp: int | None = None,
    include_relive_flag: bool = True,
    skip_end_effect_flag: int = DEFAULT_DEL_BUFF_SKIP_END_EFFECT,
) -> Tuple[bytes, ...]:
    """Build the complete native S2C respawn sequence for ``MainPlayer`` or remote ``Character``.

    Prerequisite: ``STATUS_ID_DEAD (2)`` MUST already be in ``sod+0x110`` (added
    at death via :func:`build_dead_status_add` / ``S2C 0x08/0x12`` or ``08/11``).

    Exact ordered payloads:
      1. ``S2C 0x07/0x02`` (14B, ``CharacterHpSyncFrame``): restores ``max_hp`` (>0)
         and ``current_hp`` (defaults to ``max_hp``, must be ``1 <= current_hp <= max_hp``).
      2. (Default on) ``S2C 0x04/0x1c`` (6B, ``UserReliveFlagFrame``): clears
         ``sod+0x84 = 0`` (safe even if remote actor is culled outside 44m).
      3. ``S2C 0x04/0x21`` (14B, ``FreshUserPosFrame``): clears residual motion and
         snaps live actor to ``(pos_x, ground_y, pos_z)`` BEFORE ``Relive`` so
         ``MainPlayer::Relive``'s ``0x49b`` camera snap and ``0x148(0x0b)`` VFX
         execute at the respawn coordinates (while hidden for ``relivehidetime``).
      4. ``S2C 0x08/0x09`` (10B, ``DelBuffFrame(status_id=2)``): removes
         ``STATUS_ID_DEAD`` from ``sod+0x110`` and triggers ``vtable+0x2f0``
         (``MainPlayer::Relive`` / ``Character::Relive`` -> ``EvReLive`` ->
         ``State_Base_Stand``, collision restore, weapon re-show, and auto-close
         of ``ReliveWindow`` via ``0x50b`` -> ``0x1124(0)``).
    """
    _check_u32("max_hp", max_hp)
    if max_hp == 0:
        raise RespawnCodecError("max_hp must be > 0 for respawn")
    resolved_hp = max_hp if current_hp is None else current_hp
    _check_u32("current_hp", resolved_hp)
    if resolved_hp == 0:
        raise RespawnCodecError("respawn current_hp must be > 0")
    if resolved_hp > max_hp:
        raise RespawnCodecError(
            f"respawn current_hp ({resolved_hp}) cannot exceed max_hp ({max_hp})"
        )

    frames = [
        CharacterHpSyncFrame(
            char_id=char_id,
            max_hp=max_hp,
            current_hp=resolved_hp,
        ).encode(),
    ]
    if include_relive_flag:
        frames.append(UserReliveFlagFrame(char_id=char_id).encode())
    frames.append(
        FreshUserPosFrame(char_id=char_id, pos_x=pos_x, pos_z=pos_z).encode()
    )
    frames.append(
        build_dead_status_remove(
            char_id, skip_end_effect_flag=skip_end_effect_flag
        ).encode()
    )
    return tuple(frames)


__all__ = (
    "ACTOR_KIND_CHARACTER",
    "ACTOR_KIND_NPC",
    "ADD_BUFF_LENGTH",
    "ADD_BUFF_LIST_ENTRY_LENGTH",
    "ADD_BUFF_LIST_HEADER_LENGTH",
    "CHARACTER_ATTR_FAMILY",
    "CMD_S2C_ADD_BUFF",
    "CMD_S2C_ADD_BUFF_LIST",
    "CMD_S2C_CHARACTER_DIE",
    "CMD_S2C_CHARACTER_HP_SYNC",
    "CMD_S2C_DEL_BUFF",
    "CMD_S2C_FRESH_USER_POS",
    "CMD_S2C_USER_RELIVE_FLAG",
    "COMBAT_FAMILY",
    "DEATH_TO_RESPAWN_ORDER",
    "DEFAULT_DEL_BUFF_SKIP_END_EFFECT",
    "DEL_BUFF_LENGTH",
    "RESPAWN_PREREQUISITES",
    "SCENE_FAMILY",
    "STATUS_ID_DEAD",
    "UNKNOWN_AND_UNCLOSED",
    "AddBuffFrame",
    "AddBuffListFrame",
    "BuffEntry",
    "DelBuffFrame",
    "RespawnCodecError",
    "build_dead_status_add",
    "build_dead_status_remove",
    "build_death_with_dead_status_sequence",
    "build_respawn_sequence",
)
