"""Pure-stdlib battle animation, VFX, recoil drift, kill-feed & chest-effect codecs.

Every wire structure and byte offset in this module is statically proven against
the shipped legacy ``EngineCore.dll`` (SHA256
``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``):

1. **S2C ``04/6d``** (33B, ``0x10049c12..0x10049dc9``):
   Skill recoil / knockback drift reply to ``C2S 04/6c`` (29B). Shares the exact
   33B compact fixed24 layout of ``S2C 04/04``, triggers ``EvDrift (0x15)`` on
   ``Character::vtable+0x39c``, applies ``NonMoveTime`` lock, and multiplies
   drift speed by ``3.0`` (``qword [0x1089acb0]``).
2. **S2C ``04/2a``** (9B, ``0x100b6212..0x100b6271``):
   ``<BBBIH(0x04, 0x2a, obj_kind, obj_id, effect_id)`` -> invokes
   ``obj->vtable+0x148(effect_id)`` (``EffectLoctor.tbl32``).
3. **S2C ``04/4b``** (6B, ``0x100b6910..0x100b6948``):
   ``<BBI(0x04, 0x4b, killer_char_id)`` -> ``ege_UI_FirstBlood`` (``0x11b9``).
4. **S2C ``04/4c``** (4B, ``0x100b694d..0x100b6970``):
   ``<BBH(0x04, 0x4c, streak_count)`` -> UI event ``0x11bd`` (kill-streak banner).
5. **S2C ``04/4d``** (11B, ``0x100b698f -> SODM+0xe4 0x101e8920..0x101e8d95``):
   ``<BBIIB(0x04, 0x4d, killer_char_id, victim_char_id, extra_flag)`` ->
   ``ege_UI_PlayerKill`` (``0x11ba``) kill-feed banner.
6. **S2C ``04/4e``** (2B, ``0x100b6975..0x100b698a``):
   ``b"\\x04\\x4e"`` -> ``ege_UI_Vengeance`` (``0x11bb``) revenge banner/audio.
7. **S2C ``04/66``** (10B, ``0x100b6ee3..0x100b6f3e``):
   ``<BBII(0x04, 0x66, char_id, npc_id)`` -> plays ``32|UI_chijinbi_chenggong.effect``.
8. **S2C ``07/1e``** (``4 + len(pb)`` B, ``0x100b5cf9..0x100b6030``):
   ``<BBH(0x07, 0x1e, pb_len)`` + protobuf ``command.userdata.BoxData``
   (1=``uint32 star``, 2=``uint32 exp``, 3=``bytes itemData``, 4=``uint32 level``).
   Triggers ``24|NPC_dabaoxiang_kai.effect|CarryBind`` on ``MainPlayer`` and
   fires ``ege_UI_UpdateBoxItem`` (``0x11c4``).
"""
from __future__ import annotations

import struct
from typing import Final

FAMILY_SCENE: Final[int] = 0x04
FAMILY_CHAR: Final[int] = 0x07
FAMILY_ROOM: Final[int] = 0x0E

CMD_S2C_OBJECT_EFFECT: Final[int] = 0x2A
CMD_S2C_NPC_STAGE_ACTION: Final[int] = 0x30
CMD_S2C_NPC_BUILD_PROGRESS: Final[int] = 0x39
CMD_S2C_NPC_STAGE_INCREMENT: Final[int] = 0x3A
CMD_S2C_FIRST_BLOOD: Final[int] = 0x4B
CMD_S2C_KILL_STREAK: Final[int] = 0x4C
CMD_S2C_PLAYER_KILL: Final[int] = 0x4D
CMD_S2C_VENGEANCE: Final[int] = 0x4E
CMD_S2C_ZOMBIE_ROLE_BANNER: Final[int] = 0x55
CMD_S2C_ZOMBIE_RESULT_UI: Final[int] = 0x56
CMD_S2C_NPC_HIGHLIGHT_ON: Final[int] = 0x62
CMD_S2C_NPC_HIGHLIGHT_OFF: Final[int] = 0x63
CMD_S2C_COIN_PICKUP_EFFECT: Final[int] = 0x66
CMD_S2C_DRIFT_MOVEMENT: Final[int] = 0x6D
CMD_S2C_BOX_REWARD_EFFECT: Final[int] = 0x1E
CMD_S2C_CAKE_CREAM_COUNT: Final[int] = 0x42
CMD_S2C_SYSMSG_0757: Final[int] = 0x57

CMD_S2C_BATTLE_PLAYER_LEAVE: Final[int] = 0x3A
CMD_S2C_BATTLE_PLAYER_STATS: Final[int] = 0x3B
CMD_C2S_CANCEL_FIGHT_LOADING: Final[int] = 0x3F
CMD_S2C_FIGHT_LOADING_OK_COUNT: Final[int] = 0x40
C2S_TO_S2C_PLAYER_ACTION: Final[dict[int, int]] = {
    0x58: 0x59,  # action 0
    0x5A: 0x5B,  # action 1
    0x5C: 0x5D,  # action 2
    0x5E: 0x5F,  # stop action
    0x60: 0x61,  # stop action
    0x62: 0x63,  # stop action
}

# Verified EffectLoctor.tbl32 effect IDs.
EFFECT_HIT_OR_DEATH: Final[int] = 1
EFFECT_TOWER_CAPTURE: Final[int] = 2
EFFECT_RED_TOWER_DONE: Final[int] = 3
EFFECT_BLUE_TOWER_DONE: Final[int] = 5
EFFECT_BUILD_UPGRADE_DONE: Final[int] = 6
EFFECT_BUILDING_RECEIVE: Final[int] = 8
EFFECT_RESOURCE_SPAWN_A: Final[int] = 11
EFFECT_RESOURCE_SPAWN_B: Final[int] = 12
EFFECT_COOP_CARRY_DOING: Final[int] = 13
EFFECT_COOP_CARRY_MISS: Final[int] = 14
EFFECT_CHANGE_PROFESSION: Final[int] = 18
EFFECT_TUNNEL_WATER: Final[int] = 22
EFFECT_TUNNEL_LAND: Final[int] = 23
EFFECT_CHEST_OPEN: Final[int] = 24
EFFECT_PRINCESS_CRY: Final[int] = 28
EFFECT_BUILDING_PLUS_ONE: Final[int] = 29
EFFECT_PICKUP_FAILED: Final[int] = 31
EFFECT_COIN_PICKUP: Final[int] = 32
EFFECT_DISCONNECT: Final[int] = 33


def _encode_varint(value: int) -> bytes:
    val = int(value)
    if val < 0:
        raise ValueError(f"varint must be non-negative, got {val}")
    out = bytearray()
    while True:
        chunk = val & 0x7F
        val >>= 7
        if val:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def encode_drift_movement_response(movement_0404_frame: bytes) -> bytes:
    """Convert an exact 33B ``S2C 04/04`` frame into native 33B ``S2C 04/6d`` (EvDrift)."""
    if not isinstance(movement_0404_frame, (bytes, bytearray)) or len(movement_0404_frame) != 33:
        raise ValueError("04/6d drift movement requires an exact 33-byte 04/04 base frame")
    if movement_0404_frame[0] != FAMILY_SCENE or movement_0404_frame[1] != 0x04:
        raise ValueError("base movement frame must start with 04/04")
    return bytes((FAMILY_SCENE, CMD_S2C_DRIFT_MOVEMENT)) + bytes(movement_0404_frame[2:])


def encode_object_effect(obj_kind: int, obj_id: int, effect_id: int) -> bytes:
    """Encode native 9B ``S2C 04/2a`` (``obj->vtable+0x148(effect_id)``)."""
    return struct.pack(
        "<BBBIH",
        FAMILY_SCENE,
        CMD_S2C_OBJECT_EFFECT,
        int(obj_kind) & 0xFF,
        int(obj_id) & 0xFFFFFFFF,
        int(effect_id) & 0xFFFF,
    )


def encode_first_blood(killer_char_id: int) -> bytes:
    """Encode native 6B ``S2C 04/4b`` (``ege_UI_FirstBlood``)."""
    return struct.pack("<BBI", FAMILY_SCENE, CMD_S2C_FIRST_BLOOD, int(killer_char_id) & 0xFFFFFFFF)


def encode_kill_streak(streak_count: int) -> bytes:
    """Encode native 4B ``S2C 04/4c`` (kill-streak banner/audio, ``streak_count >= 1``)."""
    count = int(streak_count)
    if not (1 <= count <= 0xFFFF):
        raise ValueError(f"streak_count out of u16 range: {count}")
    return struct.pack("<BBH", FAMILY_SCENE, CMD_S2C_KILL_STREAK, count)


def encode_player_kill(killer_char_id: int, victim_char_id: int, extra_flag: int = 0) -> bytes:
    """Encode native 11B ``S2C 04/4d`` (``ege_UI_PlayerKill`` kill-feed banner)."""
    return struct.pack(
        "<BBIIB",
        FAMILY_SCENE,
        CMD_S2C_PLAYER_KILL,
        int(killer_char_id) & 0xFFFFFFFF,
        int(victim_char_id) & 0xFFFFFFFF,
        int(extra_flag) & 0xFF,
    )


def encode_vengeance() -> bytes:
    """Encode native 2B ``S2C 04/4e`` (``ege_UI_Vengeance``)."""
    return bytes((FAMILY_SCENE, CMD_S2C_VENGEANCE))


def encode_coin_pickup_effect(char_id: int, npc_id: int) -> bytes:
    """Encode native 10B ``S2C 04/66`` (plays ``32|UI_chijinbi_chenggong.effect``)."""
    return struct.pack(
        "<BBII",
        FAMILY_SCENE,
        CMD_S2C_COIN_PICKUP_EFFECT,
        int(char_id) & 0xFFFFFFFF,
        int(npc_id) & 0xFFFFFFFF,
    )


def encode_box_reward_effect(
    *,
    star: int = 0,
    exp: int = 0,
    item_data: bytes = b"",
    level: int = 0,
) -> bytes:
    """Encode native ``S2C 07/1e`` (``<BBH`` + protobuf ``BoxData``) for battle chest open VFX+UI."""
    pb = bytearray()
    if star > 0:
        pb.append(0x08)
        pb.extend(_encode_varint(star))
    if exp > 0:
        pb.append(0x10)
        pb.extend(_encode_varint(exp))
    if item_data:
        raw = bytes(item_data)
        pb.append(0x1A)
        pb.extend(_encode_varint(len(raw)))
        pb.extend(raw)
    if level > 0:
        pb.append(0x20)
        pb.extend(_encode_varint(level))
    if len(pb) > 0xFFFF:
        raise ValueError("BoxData protobuf payload exceeds u16 length")
    return struct.pack("<BBH", FAMILY_CHAR, CMD_S2C_BOX_REWARD_EFFECT, len(pb)) + bytes(pb)


def encode_fight_loading_ok_count(loaded_count: int) -> bytes:
    """Encode native 4B ``S2C 0e/40`` (``ege_UI_SetFightLoadingWindLoadOKCount``)."""
    return struct.pack("<BBH", FAMILY_ROOM, CMD_S2C_FIGHT_LOADING_OK_COUNT, max(0, int(loaded_count)) & 0xFFFF)


def encode_battle_player_leave(char_id: int) -> bytes:
    """Encode native 6B ``S2C 0e/3a`` (``ege_UI_OthRoleDropID`` / ``0x520``)."""
    return struct.pack("<BBI", FAMILY_ROOM, CMD_S2C_BATTLE_PLAYER_LEAVE, int(char_id) & 0xFFFFFFFF)


def encode_battle_player_stats(
    char_id: int,
    *,
    kills: int = 0,
    deaths: int = 0,
    assists: int = 0,
    harvest_or_heal: int = 0,
    score: int = 0,
    rank_or_streak: int = 0,
    flag_1e: int = 0,
    stat_1f: int = 0,
    stat_23: int = 0,
    stat_27: int = 0,
    flag_2b: int = 0,
    stat_2c: int = 0,
    short_30: int = 0,
    short_32: int = 0,
) -> bytes:
    """Encode native 52B ``S2C 0e/3b`` (``0x10032dc0`` + ``SODM+0xd8``)."""
    return struct.pack(
        "<BBIIIIIIIBIIIBIHH",
        FAMILY_ROOM,
        CMD_S2C_BATTLE_PLAYER_STATS,
        int(char_id) & 0xFFFFFFFF,
        max(0, int(kills)) & 0xFFFFFFFF,
        max(0, int(deaths)) & 0xFFFFFFFF,
        max(0, int(assists)) & 0xFFFFFFFF,
        max(0, int(harvest_or_heal)) & 0xFFFFFFFF,
        max(0, int(score)) & 0xFFFFFFFF,
        max(0, int(rank_or_streak)) & 0xFFFFFFFF,
        int(flag_1e) & 0xFF,
        max(0, int(stat_1f)) & 0xFFFFFFFF,
        max(0, int(stat_23)) & 0xFFFFFFFF,
        max(0, int(stat_27)) & 0xFFFFFFFF,
        int(flag_2b) & 0xFF,
        max(0, int(stat_2c)) & 0xFFFFFFFF,
        max(0, int(short_30)) & 0xFFFF,
        max(0, int(short_32)) & 0xFFFF,
    )


def encode_player_action_broadcast(c2s_cmd: int, char_id: int) -> bytes:
    """Encode native 6B ``S2C 0e/59..63`` for ``C2S 0e/58..62`` (``SendPlayerAction``)."""
    s2c_cmd = C2S_TO_S2C_PLAYER_ACTION.get(int(c2s_cmd))
    if s2c_cmd is None:
        raise ValueError(f"Unsupported player action C2S cmd: 0x{int(c2s_cmd):02x}")
    return struct.pack("<BBI", FAMILY_ROOM, s2c_cmd, int(char_id) & 0xFFFFFFFF)


def encode_zombie_role_banner(char_id: int, role_flag: int) -> bytes:
    """Encode native 7B ``S2C 04/55`` (``0x1007c1a0`` -> ``0x1110``)."""
    return struct.pack(
        "<BBIB",
        FAMILY_SCENE,
        CMD_S2C_ZOMBIE_ROLE_BANNER,
        int(char_id) & 0xFFFFFFFF,
        int(role_flag) & 0xFF,
    )


def encode_zombie_result_ui(winner_side: int, human_wins: int, zombie_wins: int) -> bytes:
    """Encode native 7B ``S2C 04/56`` (``0x1007c0a0`` -> ``0x110f``)."""
    return struct.pack(
        "<BBBHH",
        FAMILY_SCENE,
        CMD_S2C_ZOMBIE_RESULT_UI,
        int(winner_side) & 0xFF,
        max(0, int(human_wins)) & 0xFFFF,
        max(0, int(zombie_wins)) & 0xFFFF,
    )


def encode_npc_stage_action(npc_id: int) -> bytes:
    """Encode native 6B ``S2C 04/30`` (``npc->vtable+0x138``)."""
    return struct.pack("<BBI", FAMILY_SCENE, CMD_S2C_NPC_STAGE_ACTION, int(npc_id) & 0xFFFFFFFF)


def encode_npc_build_progress(npc_id: int, progress: int) -> bytes:
    """Encode native 8B ``S2C 04/39`` (``SODM+0xb0``)."""
    return struct.pack(
        "<BBIH",
        FAMILY_SCENE,
        CMD_S2C_NPC_BUILD_PROGRESS,
        int(npc_id) & 0xFFFFFFFF,
        max(0, int(progress)) & 0xFFFF,
    )


def encode_npc_stage_increment(npc_id: int) -> bytes:
    """Encode native 6B ``S2C 04/3a`` (``SODM+0xb4``)."""
    return struct.pack("<BBI", FAMILY_SCENE, CMD_S2C_NPC_STAGE_INCREMENT, int(npc_id) & 0xFFFFFFFF)


def encode_npc_highlight(npc_id: int, enabled: bool = True) -> bytes:
    """Encode native 6B ``S2C 04/62`` (ON) or ``S2C 04/63`` (OFF)."""
    cmd = CMD_S2C_NPC_HIGHLIGHT_ON if enabled else CMD_S2C_NPC_HIGHLIGHT_OFF
    return struct.pack("<BBI", FAMILY_SCENE, cmd, int(npc_id) & 0xFFFFFFFF)


def encode_cake_cream_count(cream_num: int) -> bytes:
    """Encode native 6B ``S2C 07/42`` (``CakeMgr->SetCreamNum``)."""
    return struct.pack("<BBI", FAMILY_CHAR, CMD_S2C_CAKE_CREAM_COUNT, max(0, int(cream_num)) & 0xFFFFFFFF)


def encode_sysmsg_notice_0757() -> bytes:
    """Encode native 2B ``S2C 07/57`` (``SystemMessage(0xd9)``)."""
    return bytes((FAMILY_CHAR, CMD_S2C_SYSMSG_0757))


__all__ = [
    "FAMILY_SCENE",
    "FAMILY_CHAR",
    "FAMILY_ROOM",
    "CMD_S2C_OBJECT_EFFECT",
    "CMD_S2C_NPC_STAGE_ACTION",
    "CMD_S2C_NPC_BUILD_PROGRESS",
    "CMD_S2C_NPC_STAGE_INCREMENT",
    "CMD_S2C_FIRST_BLOOD",
    "CMD_S2C_KILL_STREAK",
    "CMD_S2C_PLAYER_KILL",
    "CMD_S2C_VENGEANCE",
    "CMD_S2C_ZOMBIE_ROLE_BANNER",
    "CMD_S2C_ZOMBIE_RESULT_UI",
    "CMD_S2C_NPC_HIGHLIGHT_ON",
    "CMD_S2C_NPC_HIGHLIGHT_OFF",
    "CMD_S2C_COIN_PICKUP_EFFECT",
    "CMD_S2C_DRIFT_MOVEMENT",
    "CMD_S2C_BOX_REWARD_EFFECT",
    "CMD_S2C_CAKE_CREAM_COUNT",
    "CMD_S2C_SYSMSG_0757",
    "CMD_S2C_BATTLE_PLAYER_LEAVE",
    "CMD_S2C_BATTLE_PLAYER_STATS",
    "CMD_C2S_CANCEL_FIGHT_LOADING",
    "CMD_S2C_FIGHT_LOADING_OK_COUNT",
    "C2S_TO_S2C_PLAYER_ACTION",
    "EFFECT_HIT_OR_DEATH",
    "EFFECT_TOWER_CAPTURE",
    "EFFECT_RED_TOWER_DONE",
    "EFFECT_BLUE_TOWER_DONE",
    "EFFECT_BUILD_UPGRADE_DONE",
    "EFFECT_BUILDING_RECEIVE",
    "EFFECT_RESOURCE_SPAWN_A",
    "EFFECT_RESOURCE_SPAWN_B",
    "EFFECT_COOP_CARRY_DOING",
    "EFFECT_COOP_CARRY_MISS",
    "EFFECT_CHANGE_PROFESSION",
    "EFFECT_TUNNEL_WATER",
    "EFFECT_TUNNEL_LAND",
    "EFFECT_CHEST_OPEN",
    "EFFECT_PRINCESS_CRY",
    "EFFECT_BUILDING_PLUS_ONE",
    "EFFECT_PICKUP_FAILED",
    "EFFECT_COIN_PICKUP",
    "EFFECT_DISCONNECT",
    "encode_drift_movement_response",
    "encode_object_effect",
    "encode_first_blood",
    "encode_kill_streak",
    "encode_player_kill",
    "encode_vengeance",
    "encode_coin_pickup_effect",
    "encode_box_reward_effect",
    "encode_fight_loading_ok_count",
    "encode_battle_player_leave",
    "encode_battle_player_stats",
    "encode_player_action_broadcast",
    "encode_zombie_role_banner",
    "encode_zombie_result_ui",
    "encode_npc_stage_action",
    "encode_npc_build_progress",
    "encode_npc_stage_increment",
    "encode_npc_highlight",
    "encode_cake_cream_count",
    "encode_sysmsg_notice_0757",
]
