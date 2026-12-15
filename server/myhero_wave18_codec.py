"""Binary-verified Wave 18 protocol codecs for MyHero (2013).

Restores all remaining client-side C2S/S2C protocol packets excavated in
Rounds 6, 7, and 8 directly from ``EngineCore.dll`` disassembly and the
embedded ``.proto`` descriptors.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

# ---------------------------------------------------------------------------
# Family 0x02 — Logout / Relogin Clean Ack
# ---------------------------------------------------------------------------
C2S_LOGOUT_RETURN_LOGIN = (0x02, 0x08)  # 0x100232b0 (2B)
C2S_LOGOUT_SWITCH_LINE = (0x02, 0x0E)   # 0x1002335f / 0x10023512 (2B)

# ---------------------------------------------------------------------------
# Family 0x04 — Battle HUD, Timers, Gold Rush, LittleBomb Physics Report
# ---------------------------------------------------------------------------
C2S_LITTLE_BOMB_REPORT = (0x04, 0x61)   # 0x102905d0..0x10290724 (19B)
S2C_GAME_TIME_SYNC_36 = (0x04, 0x36)    # 0x100b6588
S2C_MAIN_ROLE_SCORE_RATE = (0x04, 0x53) # 0x100b684f
S2C_GOLD_RUSH_REFRESH = (0x04, 0x67)    # 0x100b6f43
S2C_GAME_TIME_SYNC_68 = (0x04, 0x68)    # 0x100b67a0
S2C_RUNOFF_COOLDOWN = (0x04, 0x70)      # 0x100b709c
S2C_BATTLE_ADDITION_PCT = (0x04, 0x71)  # 0x100b70e5

# ---------------------------------------------------------------------------
# Family 0x05 - legacy names retained for offline decoders only
# ---------------------------------------------------------------------------
C2S_GM_COMMAND = (0x05, 0x02)           # 0x10053e7b, native log at 0x10053f34
C2S_PRIVATE_WHISPER = C2S_GM_COMMAND    # legacy name, never dispatch as private chat
S2C_PRIVATE_WHISPER = (0x05, 0x05)      # 0x100537ee
S2C_SPEAKER_SMALL = (0x05, 0x06)        # 0x1005357f (channel 0x65)
S2C_SYSTEM_MARQUEE = (0x05, 0x09)       # 0x1005399e
S2C_SPEAKER_COLOR = (0x05, 0x0B)        # 0x100536c9 (channel 0x65)

# ---------------------------------------------------------------------------
# Family 0x06 — Item Sell (06/21 @ 0x10038eb0) & Bag Sync Notices
# Note: C2S 06/07 (0x10038f30) is MoveItemRequest (myhero_equipment_codec.py);
#       C2S 06/22 (0x1003ba50) is SendOpenPackage (myhero_vip_bag_service.py).
# ---------------------------------------------------------------------------
C2S_SELL_ITEM = (0x06, 0x21)            # 0x10038eb0 (8B: CursorFunc_ItemSell)
S2C_BAG_RESET = (0x06, 0x18)
S2C_BAG_SYNC_1F = (0x06, 0x1F)
S2C_BAG_SYNC_20 = (0x06, 0x20)

# ---------------------------------------------------------------------------
# Family 0x07 — CompeteBox, ItemBuffManager, SNS Share, GiftBox, VIP, Popups
# ---------------------------------------------------------------------------
S2C_SCORE_EXP_DELTA = (0x07, 0x0E)      # 0x100814f6
S2C_RECOMMEND_FRIEND_POPUP = (0x07, 0x0F)  # 0x100813fb
S2C_BOX_DATA_PB = (0x07, 0x1E)          # 0x100b5cf9
S2C_BOX_UPDATE_1F = (0x07, 0x1F)        # 0x100b5cb7
S2C_BOX_UPDATE_20 = (0x07, 0x20)        # 0x100b5ccd
S2C_BOX_UPDATE_46 = (0x07, 0x46)        # 0x100b5ce3
S2C_ITEM_BUFF_INIT = (0x07, 0x2A)       # 0x1008174f (batch add)
S2C_ITEM_BUFF_BATCH = (0x07, 0x2B)      # 0x1008177f (batch update)
S2C_ITEM_BUFF_ADD = (0x07, 0x2C)        # 0x100817af (single add 6B)
S2C_ITEM_BUFF_REMOVE = (0x07, 0x2D)     # 0x100817c5 (vtable+0x30(id, 1))
S2C_ITEM_BUFF_UPDATE = (0x07, 0x2E)     # 0x100817de (single update 6B)
S2C_ITEM_BUFF_REMOVE_2 = (0x07, 0x2F)   # 0x100817f4 (vtable+0x30(id, 2))
S2C_VIP_EXTRA_4A = (0x07, 0x4A)         # 0x10081c60 (>=8B, word[esi+6])
S2C_VIP_EXPIRY_4B = (0x07, 0x4B)        # 0x10081c8e
S2C_VIP_REMINDER_4C = (0x07, 0x4C)      # 0x10081ca4 (byte[esi+2] = days_left)
S2C_BATTLE_RESULT_ADDITION = (0x07, 0x55)  # 0x100b603b (12B <BBBIBI)
S2C_GIFTBOX_STATE = (0x07, 0x57)        # 0x1008123b (2B -> 0x10092ae0)
S2C_SHARE_INIT_FLAGS = (0x07, 0x5A)     # 0x100bd4f0 (<BBB + N*u8)
S2C_SHARE_REWARD_POPUP = (0x07, 0x5B)   # 0x100bd310 (<BBBHH + text, [2]=node_id)
C2S_SHARE_SUBMIT = (0x07, 0x5C)         # 0x100bd2cf (5B <BBBH)
S2C_SHARE_UPDATE_FLAG = (0x07, 0x5D)    # 0x10081985 (3B <BBB, [2]=node_id)
S2C_GIFTBOX_OPEN_RESULT = (0x07, 0x5E)  # 0x10081215 (3B <BBB -> 0x1003d880)
S2C_ROOM_CHANNELS = (0x07, 0x54)        # 0x100812c8 -> 0x100328f0 (<BBB + N*u8 enabled channels)
S2C_MAGICBOX_JACKPOT = (0x07, 0x5F)     # 0x10072550 (46B <BBI36sI)
S2C_MAGICBOX_STATE = S2C_MAGICBOX_JACKPOT

# ---------------------------------------------------------------------------
# Family 0x08 — Battle Skill State Sync
# ---------------------------------------------------------------------------
S2C_BATTLE_SKILL_STATE = (0x08, 0x13)   # 0x100b756c

# ---------------------------------------------------------------------------
# Family 0x0e — PrepareRoom Permissions, TempBag Popup, CompeteBox, ASWindow
# ---------------------------------------------------------------------------
S2C_ROOM_CAREER_PERMISSION = (0x0E, 0x22)  # 0x100b0922
S2C_ROOM_ITEM_PERMISSION = (0x0E, 0x24)    # 0x100b095a
S2C_SQUARE_FAST_JOIN_2C = (0x0E, 0x2C)     # 0x1008299a
S2C_SQUARE_FAST_MAP_33 = (0x0E, 0x33)      # 0x10082a97
S2C_GRAB_CHEST_PREPARE = (0x0E, 0x3C)      # 0x100b83d7
S2C_START_COMPETE_BOX = (0x0E, 0x3D)       # 0x100b8429
S2C_SWITCH_AS_WINDOW = (0x0E, 0x3E)        # 0x100b83a6
S2C_ROOM_SET_TIME = (0x0E, 0x50)           # 0x100b0974
S2C_OPEN_TEMP_BACKPACK = (0x0E, 0x55)      # 0x100b1143

# ---------------------------------------------------------------------------
# Family 0x15 — Currency Change / Insufficient Native UI Notices
# ---------------------------------------------------------------------------
S2C_MONEY_NOTICE_UNBIND = (0x15, 0x04)  # 0x1003d9e0
S2C_MONEY_NOTICE_BIND = (0x15, 0x05)
S2C_MONEY_NOTICE_CASH = (0x15, 0x06)

# ---------------------------------------------------------------------------
# Family 0x16 — Quest Completion Callback & Daily Refresh
# ---------------------------------------------------------------------------
S2C_QUEST_COMPLETE_ACK = (0x16, 0x0B)   # 0x10092fa2
C2S_QUEST_REFRESH_DAILY = (0x16, 0x0C)  # 0x10091790


def _pack_fixed_str(text: str, size: int = 32, encoding: str = "gbk") -> bytes:
    raw = text.encode(encoding, errors="replace")[: max(0, size - 1)]
    return raw + b"\x00" * (size - len(raw))


def _unpack_cstr(raw: bytes, encoding: str = "gbk") -> str:
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    for enc in ("utf-8", encoding):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode(encoding, errors="replace")


# =========================== Dataclasses (C2S) ==============================

@dataclass(frozen=True, slots=True)
class PrivateWhisperRequest:
    """Legacy field names for the GM request. target_name holds the command verb."""
    channel: int
    target_name: str
    message: str


@dataclass(frozen=True, slots=True)
class SellItemRequest:
    """Decoded C2S 06/21 (0x10038eb0, 8B: CursorFunc_ItemSell)."""
    instance_id: int
    count: int


@dataclass(frozen=True, slots=True)
class ShareSubmitRequest:
    """Decoded C2S 07/5c (0x100bd2cf, 5B)."""
    plat_type: int
    share_node_id: int


@dataclass(frozen=True, slots=True)
class LittleBombReportRequest:
    """Decoded C2S 04/61 (0x102905d0..0x10290724, 19B)."""
    bomb_id: int
    x: float
    z: float
    hit_flag: int
    target_id: int


@dataclass(frozen=True, slots=True)
class ItemBuffWireEntry:
    """Native 6-byte record consumed by ItemBuffManager (0x1008174f..0x100817ab)."""
    over_time_type: int  # 1=timed(sec), 2=match_count, 3=vip
    buff_id: int
    value: int

    def pack(self) -> bytes:
        return struct.pack("<BBI", self.over_time_type & 0xFF, self.buff_id & 0xFF, int(self.value) & 0xFFFFFFFF)


# ============================ C2S Decoders ==================================

def decode_private_whisper_request(payload: bytes) -> PrivateWhisperRequest:
    """Offline GM record decoder for C2S 05/02: ``05 02 <ch:u8> <target:32B> <len:u16> <msg:len>``."""
    if len(payload) < 0x25 or payload[:2] != b"\x05\x02":
        raise ValueError("invalid C2S 05/02 private whisper frame")
    channel = payload[2]
    target_name = _unpack_cstr(payload[3:35])
    msg_len = struct.unpack_from("<H", payload, 35)[0]
    raw_msg = payload[37 : 37 + msg_len] if msg_len else payload[37:]
    message = _unpack_cstr(raw_msg)
    return PrivateWhisperRequest(channel=channel, target_name=target_name.strip(), message=message.strip())


def decode_sell_item_request(payload: bytes) -> SellItemRequest:
    """Decode C2S 06/21 (0x10038eb0, 8B ``<BBIH``: CursorFunc_ItemSell)."""
    if len(payload) != 8 or payload[:2] != b"\x06\x21":
        raise ValueError("invalid C2S 06/21 sell item frame")
    _, _, instance_id, count = struct.unpack("<BBIH", payload)
    if instance_id <= 0 or count <= 0:
        raise ValueError("sell item instance_id and count must be positive")
    return SellItemRequest(instance_id=instance_id, count=count)


def decode_share_submit_request(payload: bytes) -> ShareSubmitRequest:
    """Decode C2S 07/5c (5B ``<BBBH``)."""
    if len(payload) != 5 or payload[:2] != b"\x07\x5c":
        raise ValueError("invalid C2S 07/5c SNS share frame")
    _, _, plat_type, node_id = struct.unpack("<BBBH", payload)
    return ShareSubmitRequest(plat_type=plat_type, share_node_id=node_id)


def decode_little_bomb_report(payload: bytes) -> LittleBombReportRequest:
    """Decode C2S 04/61 (19B ``<BBIffBI``)."""
    if len(payload) != 19 or payload[:2] != b"\x04\x61":
        raise ValueError("invalid C2S 04/61 LittleBomb report frame")
    _, _, bomb_id, x, z, hit_flag, target_id = struct.unpack("<BBIffBI", payload)
    return LittleBombReportRequest(bomb_id=bomb_id, x=x, z=z, hit_flag=hit_flag, target_id=target_id)


# ============================ S2C Encoders ==================================

def encode_private_whisper_s2c(
    sender_id: int,
    sender_name: str,
    message: str,
    *,
    channel: int = 101,
    extra_flag: int = 0,
) -> bytes:
    """Legacy 05/05 channel frame. Use ChatPrivateMessage for actual private delivery."""
    msg_bytes = message.encode("utf-8", errors="replace")[:511] + b"\x00"
    return (
        struct.pack("<BBBI", 0x05, 0x05, channel & 0xFF, sender_id & 0xFFFFFFFF)
        + _pack_fixed_str(sender_name, 32, encoding="utf-8")
        + struct.pack("<BH", extra_flag & 0xFF, len(msg_bytes))
        + msg_bytes
    )


def encode_speaker_channel_s2c(
    sender_id: int,
    sender_name: str,
    message: str,
    *,
    color_speaker: bool = False,
    extra_flag: int = 0,
) -> bytes:
    """Legacy helper for 05/06 and 05/0b. Both display on private channel 101.

    Use ChatChannelBroadcast for horns on channels 1 and 6.
    """
    subcmd = 0x0B if color_speaker else 0x06
    msg_bytes = message.encode("utf-8", errors="replace")[:511] + b"\x00"
    return (
        struct.pack("<BBI", 0x05, subcmd, sender_id & 0xFFFFFFFF)
        + _pack_fixed_str(sender_name, 32, encoding="utf-8")
        + struct.pack("<BH", extra_flag & 0xFF, len(msg_bytes))
        + msg_bytes
    )


def encode_system_marquee_s2c(message: str, *, msg_type: int = 1) -> bytes:
    """Encode S2C 05/09 (0x1005399e -> 0x10059540): 4B ``<BBH`` + NUL-terminated string.

    ``EngineCore.dll 0x1005399e`` passes ``edi + 4`` directly to ``0x10059540``, which splits
    the string at ``edi + 4`` on ``'|'``, ``atoi``s field 0 as ``SystemMessageStringInfo.ID``,
    and substitutes ``<p1>..<pN>`` with fields ``1..N`` (ShowPosition 10 -> ``NewbieGuide.lua``).
    """
    msg_bytes = message.encode("gbk", errors="replace")[:511] + b"\x00"
    return struct.pack("<BBH", 0x05, 0x09, msg_type & 0xFFFF) + msg_bytes


def encode_system_message_id_s2c(msg_id: int, *params: object, msg_type: int = 1) -> bytes:
    """Encode native ``S2C 05/09`` ``SystemMessageStringInfo`` record ID + ``'|'``-joined params."""
    parts = [str(int(msg_id))]
    for p in params:
        parts.append(str(p).replace("|", " "))
    return encode_system_marquee_s2c("|".join(parts), msg_type=msg_type)


def encode_item_buff_init_s2c(entries: Sequence[ItemBuffWireEntry], *, batch_update: bool = False) -> bytes:
    """Encode S2C 07/2a (init) or 07/2b (batch update): ``<BBH + N*6B``."""
    subcmd = 0x2B if batch_update else 0x2A
    body = b"".join(e.pack() for e in entries)
    return struct.pack("<BBH", 0x07, subcmd, len(entries) & 0xFFFF) + body


def encode_item_buff_add_s2c(entry: ItemBuffWireEntry) -> bytes:
    """Encode S2C 07/2c (0x100817af, 8B): add single 6B ItemBuff record."""
    return b"\x07\x2c" + entry.pack()


def encode_item_buff_update_s2c(entry: ItemBuffWireEntry) -> bytes:
    """Encode S2C 07/2e (0x100817de, 8B): update single 6B ItemBuff record."""
    return b"\x07\x2e" + entry.pack()


def encode_item_buff_remove_s2c(buff_id: int, *, mode: int = 1) -> bytes:
    """Encode S2C 07/2d (mode=1 @ 0x100817c5) or 07/2f (mode=2 @ 0x100817f4): 3B ``<BBB``."""
    subcmd = 0x2F if mode == 2 else 0x2D
    return struct.pack("<BBB", 0x07, subcmd, buff_id & 0xFF)


def encode_share_init_flags_s2c(completed_nodes: Iterable[int]) -> bytes:
    """Encode S2C 07/5a (0x100bd4f0): ``<BBB + N*u8`` already-shared nodes."""
    nodes = [int(n) & 0xFF for n in completed_nodes][:255]
    return struct.pack("<BBB", 0x07, 0x5A, len(nodes)) + bytes(nodes)


def encode_share_reward_popup_s2c(plat_type: int, share_node_id: int, text: str = "") -> bytes:
    """Encode S2C 07/5b (0x100bd310): ``<BBBHH + text`` (``[2]=share_node_id``, ``[3:5]=plat_type``)."""
    raw = text.encode("utf-8", errors="replace")[:255] + b"\x00"
    return struct.pack("<BBBHH", 0x07, 0x5B, share_node_id & 0xFF, plat_type & 0xFFFF, len(raw)) + raw


def encode_share_update_flag_s2c(plat_type: int, share_node_id: int) -> bytes:
    """Encode S2C 07/5d (0x10081985, 3B ``<BBB``): ``[2]=share_node_id`` marks single node done."""
    _ = plat_type  # Binary handler 0x1008198a reads only byte[esi+2] = share_node_id.
    return struct.pack("<BBB", 0x07, 0x5D, share_node_id & 0xFF)


def encode_giftbox_open_result_s2c(flag: int = 1, item_id: int = 0, count: int = 1) -> bytes:
    """Encode S2C 07/5e (0x10081215 -> 0x1003d880, 3B ``<BBB``): ``flag=1`` open, ``flag=3`` error."""
    _ = (item_id, count)
    return struct.pack("<BBB", 0x07, 0x5E, flag & 0xFF)


def encode_giftbox_state_s2c(state_flags: int = 0, subcmd: int = 0x57) -> bytes:
    """Encode S2C 07/57 (0x1008123b, 2B ``<BB``) or 07/5f (0x10072550, 46B ``<BBI36sI``)."""
    if (subcmd & 0xFF) == 0x5F:
        return encode_magicbox_jackpot_s2c(state_flags, "", 0)
    return struct.pack("<BB", 0x07, 0x57)


def encode_magicbox_jackpot_s2c(item_id: int, winner_name: str, reward_id: int = 0) -> bytes:
    """Encode S2C 07/5f (0x10072550, 46B ``<BBI36sI``): MagicBox jackpot broadcast."""
    return (
        struct.pack("<BBI", 0x07, 0x5F, item_id & 0xFFFFFFFF)
        + _pack_fixed_str(winner_name, 36, encoding="gbk")
        + struct.pack("<I", reward_id & 0xFFFFFFFF)
    )


def encode_battle_result_addition_s2c(
    bonus_type: int,
    exp_bonus: int,
    star_bonus: int,
    extra_flag: int = 0,
) -> bytes:
    """Legacy 12B layout only. 0x100b603b calls help lookup, not a verified bonus popup."""
    return struct.pack(
        "<BBBIBI",
        0x07,
        0x55,
        bonus_type & 0xFF,
        exp_bonus & 0xFFFFFFFF,
        extra_flag & 0xFF,
        star_bonus & 0xFFFFFFFF,
    )


def encode_box_data_pb_s2c(pb_bytes: bytes) -> bytes:
    """Encode S2C 07/1e (0x100b5cf9): ``<BBH`` + serialized ``BoxData`` Protobuf."""
    return struct.pack("<BBH", 0x07, 0x1E, len(pb_bytes) & 0xFFFF) + pb_bytes


def encode_compete_box_item_s2c(subcmd: int, actor_id: int, box_index: int, item_id: int = 0, count: int = 1) -> bytes:
    """Encode S2C 07/1f, 07/20, or 07/46 CompeteBox reward item update."""
    return struct.pack(
        "<BBIBIH",
        0x07,
        subcmd & 0xFF,
        actor_id & 0xFFFFFFFF,
        box_index & 0xFF,
        item_id & 0xFFFFFFFF,
        count & 0xFFFF,
    )


def encode_grab_chest_prepare_s2c(deadline_sec: int) -> bytes:
    """Encode S2C 0e/3c (0x100b83d7, 6B): ``ege_UI_GrabTreasureChestStart``."""
    return struct.pack("<BBI", 0x0E, 0x3C, deadline_sec & 0xFFFFFFFF)


def encode_start_compete_box_s2c(deadline_sec: int, box_limit: int = 1, box_type: int = 0) -> bytes:
    """Encode S2C 0e/3d (0x100b8429, 8B): ``ege_UI_StartCompeteBox`` + limits."""
    return struct.pack("<BBIBB", 0x0E, 0x3D, deadline_sec & 0xFFFFFFFF, box_limit & 0xFF, box_type & 0xFF)


def encode_switch_as_window_s2c(countdown_sec: int = 10) -> bytes:
    """Encode S2C 0e/3e (0x100b83a6, 6B): open ``NamePlates_settle`` full scoreboard."""
    return struct.pack("<BBI", 0x0E, 0x3E, countdown_sec & 0xFFFFFFFF)


def encode_room_career_permission_s2c(career_mask: int) -> bytes:
    """Encode S2C 0e/22 (0x100b0922): PrepareRoom career permission bitmask."""
    return struct.pack("<BBI", 0x0E, 0x22, career_mask & 0xFFFFFFFF)


def encode_room_item_permission_s2c(allow_items: bool) -> bytes:
    """Encode S2C 0e/24 (0x100b095a): PrepareRoom item permission flag."""
    return struct.pack("<BBB", 0x0E, 0x24, 1 if allow_items else 0)


def encode_room_set_time_s2c(minutes_or_index: int) -> bytes:
    """Encode S2C 0e/50 (0x100b0974): PrepareRoom match duration update."""
    return struct.pack("<BBB", 0x0E, 0x50, minutes_or_index & 0xFF)


def encode_open_temp_backpack_s2c() -> bytes:
    """Encode S2C 0e/55 (0x100b1143, 2B): auto-popup Temporary Backpack."""
    return b"\x0e\x55"


def encode_square_fast_map_s2c(map_id: int, room_id: int = 0) -> bytes:
    """Encode S2C 0e/33 (0x10082a97): Square fast-join / reconnect to map."""
    return struct.pack("<BBHH", 0x0E, 0x33, map_id & 0xFFFF, room_id & 0xFFFF)


def encode_gold_rush_refresh_s2c(actor_id: int, exp: int, money: int, score: int) -> bytes:
    """Encode S2C 04/67 (0x100b6f43, 18B): Gold Rush / Treasure Grab HUD refresh."""
    return struct.pack(
        "<BBIIII",
        0x04,
        0x67,
        actor_id & 0xFFFFFFFF,
        exp & 0xFFFFFFFF,
        money & 0xFFFFFFFF,
        score & 0xFFFFFFFF,
    )


def encode_main_role_score_rate_s2c(score_rate: float, flag: int = 1) -> bytes:
    """Encode S2C 04/53 (0x100b684f, 7B): ``ege_Main_MainRole_ScorRate``."""
    return struct.pack("<BBfB", 0x04, 0x53, float(score_rate), flag & 0xFF)


def encode_runoff_cooldown_s2c(cooldown_ts: int) -> bytes:
    """Encode S2C 04/70 (0x100b709c, 6B): ``ege_UI_OnRunOffCooldownShow``."""
    return struct.pack("<BBI", 0x04, 0x70, cooldown_ts & 0xFFFFFFFF)


def encode_battle_addition_pct_s2c(exp_pct: int, star_pct: int, score_pct: int = 0) -> bytes:
    """Encode S2C 04/71 (0x100b70e5, 8B): ``ege_UI_NotifyAdditionValue``."""
    return struct.pack("<BBHHH", 0x04, 0x71, exp_pct & 0xFFFF, star_pct & 0xFFFF, score_pct & 0xFFFF)


def encode_game_time_sync_s2c(
    server_ts: int,
    ready_end_ts: int,
    game_end_ts: int,
    *,
    subcmd: int = 0x68,
    score_rate: float = 1.0,
) -> bytes:
    """Encode S2C 04/36 (0x100b6588, 14B ``<BBfII``) or 04/68 (0x100b67a0, 10B ``<BBII``).

    Disassembly proof:
    - ``04/68`` (``0x100b67a0``): ``[ebx+2]=game_end_ts`` (``+0x78``), ``[ebx+6]=ready_end_ts`` (``+0x7c``),
      ``+0xd4 = (game_end_ts - now) - (ready_end_ts - now)``.
    - ``04/36`` (``0x100b6588``): ``[ebx+2]=f32 score_rate``, ``[ebx+6]=game_end_ts``, ``[ebx+0xa]=ready_end_ts``.
    """
    if (subcmd & 0xFF) == 0x68:
        return struct.pack(
            "<BBII",
            0x04,
            0x68,
            game_end_ts & 0xFFFFFFFF,
            ready_end_ts & 0xFFFFFFFF,
        )
    if (subcmd & 0xFF) == 0x36:
        return struct.pack(
            "<BBfII",
            0x04,
            0x36,
            float(score_rate),
            game_end_ts & 0xFFFFFFFF,
            ready_end_ts & 0xFFFFFFFF,
        )
    return struct.pack(
        "<BBIII",
        0x04,
        subcmd & 0xFF,
        server_ts & 0xFFFFFFFF,
        game_end_ts & 0xFFFFFFFF,
        ready_end_ts & 0xFFFFFFFF,
    )


def encode_battle_skill_state_s2c(skill_id: int, level: int = 1, state: int = 1) -> bytes:
    """Encode S2C 08/13 (0x100b756c): in-battle skill unlock/level sync."""
    return struct.pack("<BBHBB", 0x08, 0x13, skill_id & 0xFFFF, level & 0xFF, state & 0xFF)


def encode_vip_extra_4a_s2c(vip_level: int, grow_or_expire: int = 0, extra_u16: int = 0) -> bytes:
    """Encode S2C 07/4a (0x10081c60, 8B ``<BBIH``): ``[2:6]=u32``, ``[6:8]=word ptr [esi+6]``."""
    packed_u32 = grow_or_expire if grow_or_expire else (vip_level & 0xFFFFFFFF)
    return struct.pack("<BBIH", 0x07, 0x4A, packed_u32 & 0xFFFFFFFF, extra_u16 & 0xFFFF)


def encode_vip_expiry_notice_s2c(days_left: int, vip_level: int = 1, *, expired: bool = False) -> bytes:
    """Encode S2C 07/4b (expired @ 0x10081c8e) or 07/4c (expiring @ 0x10081ca4, ``byte[esi+2]=days_left``)."""
    subcmd = 0x4B if expired else 0x4C
    clamped_days = max(0, min(255, int(days_left)))
    return struct.pack("<BBBH", 0x07, subcmd, clamped_days, vip_level & 0xFFFF)


def encode_room_channels_s2c(channels: Iterable[int] = (2, 3)) -> bytes:
    """Encode S2C 07/54 (0x100812c8 -> 0x100328f0, ``<BBB + N*u8``): enabled Hall room channels.

    Populates ``RoomManager+0x1f4`` (e.g. ``2=NEWER``, ``3=PRIMER``), sets active channel
    ``RoomManager+0x20c`` to ``channels[0]``, and fires ``ege_UI_NotifyRoomChannelEnable`` (0x1104)
    and ``ege_UI_NotifyRoomChannel`` (0x1103).
    """
    chs = [int(c) & 0xFF for c in channels][:255]
    return struct.pack("<BBB", 0x07, 0x54, len(chs)) + bytes(chs)


def encode_level_up_s2c(new_level: int) -> bytes:
    """Encode S2C 07/0f (0x100813fb..0x10081465, 6B ``<BBI``): authoritative level update / level-up.

    EngineCore compares ``dword[esi+2]`` against current ``word[char+0x22]``; on increase it
    invokes ``charData->OnLevelUp``, closes ``RecommendFriend`` (``0x2cdd``) and updates
    ``RecommendFriendButton`` visibility for levels 3..5 (``0x1009e5c0``).
    """
    return struct.pack("<BBI", 0x07, 0x0F, max(0, int(new_level)) & 0xFFFFFFFF)


def encode_recommend_friend_popup_s2c(show: bool = True, *, level: int | None = None) -> bytes:
    """Compatibility wrapper for S2C 07/0f (6B ``<BBI`` level sync @ 0x100813fb)."""
    resolved_level = int(level) if level is not None else (3 if show else 1)
    return encode_level_up_s2c(resolved_level)


def encode_score_exp_sync_s2c(total_score: int, total_exp: int) -> bytes:
    """Encode S2C 07/0e (0x100814f6..0x10081533, 10B ``<BBII``): authoritative total score & total exp.

    EngineCore updates character data via ``vtable[+0x2c]`` and computes the HUD toast delta
    client-side via ``dword[esi+6] - cached_exp[edi+0x4c]`` (event ``0x2d22``).
    """
    return struct.pack("<BBII", 0x07, 0x0E, max(0, int(total_score)) & 0xFFFFFFFF, max(0, int(total_exp)) & 0xFFFFFFFF)


def encode_score_exp_delta_s2c(delta_score: int, delta_exp: int = 0) -> bytes:
    """Compatibility alias for S2C 07/0e (10B ``<BBII``; client expects authoritative totals)."""
    return encode_score_exp_sync_s2c(delta_score, delta_exp)


def encode_money_notice_s2c(money_type: int, amount: int, *, insufficient: bool = False) -> bytes:
    """Encode S2C 15/04 (unbind), 15/05 (bind), or 15/06 (cash) native UI notice."""
    subcmd = {1: 0x04, 2: 0x05, 3: 0x06}.get(money_type, 0x06)
    return struct.pack("<BBIB", 0x15, subcmd, amount & 0xFFFFFFFF, 1 if insufficient else 0)


def encode_quest_complete_ack_s2c(quest_id: int) -> bytes:
    """Encode S2C 16/0b (0x10092fa2, 4B ``<BBH``): ``ege_UI_CompeteTask`` + badge dec."""
    return struct.pack("<BBH", 0x16, 0x0B, quest_id & 0xFFFF)


def encode_bag_sync_notice_s2c(bag_id: int, subcmd: int = 0x18) -> bytes:
    """Encode S2C 06/18, 06/1f, or 06/20 bag reset/batch sync."""
    return struct.pack("<BBB", 0x06, subcmd & 0xFF, bag_id & 0xFF)
