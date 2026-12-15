"""Owned persistent Social (Friend / Blacklist / Fans / BattleMate / Page),
Ranking, and Inspect-Player (WatchedUserData) service for MyHero (2013) Family ``0x0D``.

Static binary verification (``EngineCore.dll`` SHA256
``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``):
- C2S ``0d/00`` (2B @ ``0x10023992``): Friend list request -> S2C ``0d/01`` (``<BBH`` + ``N * 65B``)
- C2S ``0d/02`` (38B @ ``0x1009c7a9``): Add friend (``u32 target_id, char[32] name``) -> S2C ``0d/03`` (``<BB`` + ``65B``)
- C2S ``0d/04`` (6B @ ``0x1009c884``): Remove friend (``u32 target_id``) -> S2C ``0d/05`` (``<BBI``)
- C2S ``0d/06`` (6B @ ``0x10023931``): Found/Page request (``u32 page_index``) -> S2C ``0d/07`` (``<BBBBI`` + ``N * 65B``)
- C2S ``0d/09`` (2B @ ``0x100239e0``): Blacklist request -> S2C ``0d/0a`` (``<BBH`` + ``N * 64B``)
- C2S ``0d/0b`` (38B @ ``0x1009c716``): Add blacklist (``u32 target_id, char[32] name``) -> S2C ``0d/0c`` (``<BB`` + ``64B``)
- C2S ``0d/0d`` (6B @ ``0x1009c89b``): Remove blacklist (``u32 target_id``) -> S2C ``0d/0e`` (``<BBI``)
- C2S ``0d/0f`` (2B @ ``0x10023a1e``): Fans list request -> S2C ``0d/10`` (``<BBH`` + ``N * 68B``) + ``0d/26``
- C2S ``0d/12`` (6B @ ``0x1009c8c4``): Remove fan (``u32 target_id``) -> S2C ``0d/13`` (``<BBI``)
- C2S ``0d/14`` (2B @ ``0x10023a4b``): BattleMate/Temp list request -> S2C ``0d/15`` (``<BBH`` + ``N * 68B``)
- C2S ``0d/17`` (6B @ ``0x1009c8e4``): Remove BattleMate (``u32 target_id``) -> S2C ``0d/18`` (``<BBI``)
- C2S ``0d/1c`` (3B @ ``0x100aff05``): Ranking list (``u8 rank_type`` 1..3) -> S2C ``0d/1d`` (``<BBBH`` + ``N * 84B``)
- C2S ``0d/20`` (6B @ ``0x100afe73``): Inspect player (``u32 char_id``) -> S2C ``0d/21`` (``<BBBI`` sex, pb_len + ``WatchedUserDataProto``)
- S2C ``0d/26`` (4B @ ``0x1008388b``): New fans count (``<BBH``)
- S2C ``0d/28`` (``0x1009a4e5``): Recommend friends (``<BBB`` + ``N * 64B``)

Explicit local-policy boundaries:
- Battle win/draw/loss tallies read the real ``BattleRewardStore`` schema
  (``battle_reward_grants.request_json``) using the documented local reward
  schedule (win=50 cash/100 exp, draw=25/50, loss=10/25, or explicit ``outcome``
  field when present); draws and losses are never counted as wins.
- Cumulative ``total_exp`` for Ranking type 1 (``SequenceType_UserExp``) sums
  ``LEVEL_ROWS`` thresholds below ``character_levels.level`` plus
  ``character_exp.exp``.
- ``online`` and ``in_battle`` flags come exclusively from an injected live
  session presence provider (defaulting to ``(False, False)`` offline).
- ``describe_vip_perk`` is a static catalog lookup only; it does NOT implement
  VIP purchase, expiry, ownership, or active runtime perk grants.
"""

from __future__ import annotations

import json
import math
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

try:
    from server.myhero_wallets import WalletStore
    from server.myhero_inventory_codec import ItemAttribute, PackageID, WireItem
    from server.myhero_progress_catalog import LEVEL_ROWS
    from server.myhero_proto_codec import EquipPackageDataProto, WatchedUserDataProto
    from server.myhero_social_vip_suite_codec import (
        FAMILY_SOCIAL,
        C2S_RANKING_LIST_REQ,
        C2S_RANKING_PLAYER_QUERY,
        C2S_SOCIAL_ADD_BLACKLIST,
        C2S_SOCIAL_ADD_FRIEND,
        C2S_SOCIAL_BATTLEMATE_LIST_REQ,
        C2S_SOCIAL_BLACKLIST_REQ,
        C2S_SOCIAL_FANS_LIST_REQ,
        C2S_SOCIAL_LIST_REQ,
        C2S_SOCIAL_PAGE_REQ,
        C2S_SOCIAL_REMOVE_BATTLEMATE,
        C2S_SOCIAL_REMOVE_BLACKLIST,
        C2S_SOCIAL_REMOVE_FAN,
        C2S_SOCIAL_REMOVE_FRIEND,
        RankingListRequest,
        RankingPlayerQueryRequest,
        SocialAddBlacklistRequest,
        SocialAddFriendRequest,
        SocialBattleMateListRequest,
        SocialBlacklistRequest,
        SocialFansListRequest,
        SocialListRequest,
        SocialNewFansCountResponse,
        SocialPageRequest,
        SocialRemoveBlacklistRequest,
        SocialRemoveFriendRequest,
        SocialTarget0d12Request,
        SocialTarget0d17Request,
    )
    from server.myhero_progression_economy_catalog import VIP_LEVEL_CATALOG, get_vip_entry
    from server.myhero_item_equip_message_catalog import get_system_message
except ModuleNotFoundError:
    from myhero_wallets import WalletStore  # type: ignore[no-redef]
    from myhero_inventory_codec import ItemAttribute, PackageID, WireItem  # type: ignore[no-redef]
    from myhero_progress_catalog import LEVEL_ROWS  # type: ignore[no-redef]
    from myhero_proto_codec import EquipPackageDataProto, WatchedUserDataProto  # type: ignore[no-redef]
    from myhero_social_vip_suite_codec import (  # type: ignore[no-redef]
        FAMILY_SOCIAL,
        C2S_RANKING_LIST_REQ,
        C2S_RANKING_PLAYER_QUERY,
        C2S_SOCIAL_ADD_BLACKLIST,
        C2S_SOCIAL_ADD_FRIEND,
        C2S_SOCIAL_BATTLEMATE_LIST_REQ,
        C2S_SOCIAL_BLACKLIST_REQ,
        C2S_SOCIAL_FANS_LIST_REQ,
        C2S_SOCIAL_LIST_REQ,
        C2S_SOCIAL_PAGE_REQ,
        C2S_SOCIAL_REMOVE_BATTLEMATE,
        C2S_SOCIAL_REMOVE_BLACKLIST,
        C2S_SOCIAL_REMOVE_FAN,
        C2S_SOCIAL_REMOVE_FRIEND,
        RankingListRequest,
        RankingPlayerQueryRequest,
        SocialAddBlacklistRequest,
        SocialAddFriendRequest,
        SocialBattleMateListRequest,
        SocialBlacklistRequest,
        SocialFansListRequest,
        SocialListRequest,
        SocialNewFansCountResponse,
        SocialPageRequest,
        SocialRemoveBlacklistRequest,
        SocialRemoveFriendRequest,
        SocialTarget0d12Request,
        SocialTarget0d17Request,
    )
    from myhero_progression_economy_catalog import VIP_LEVEL_CATALOG, get_vip_entry  # type: ignore[no-redef]
    from myhero_item_equip_message_catalog import get_system_message  # type: ignore[no-redef]

RELATION_FRIEND = 1
RELATION_BLACKLIST = 2
RELATION_FAN = 3
RELATION_BATTLEMATE = 5

PAGE_SIZE = 10
MAX_LIST_ENTRIES = 200
MAX_RANKING_ENTRIES = 100
MAX_RECOMMEND_ENTRIES = 50

# Exact 21-row catalog from tableFriendRecommend (FriendRecommend.json, 0x1009d3a7):
# level 10..30 -> (exp_bonus, star_bonus) = (level * 10, level * 10).
FRIEND_RECOMMEND_REWARDS: dict[int, tuple[int, int]] = {
    lvl: (lvl * 10, lvl * 10) for lvl in range(10, 31)
}


def recommend_friend_bonus_for_level(level: int) -> tuple[int, int]:
    """Return ``(exp_bonus, star_bonus)`` from ``tableFriendRecommend`` (``FriendRecommend.json``)."""
    lvl = max(1, int(level))
    if lvl in FRIEND_RECOMMEND_REWARDS:
        return FRIEND_RECOMMEND_REWARDS[lvl]
    scaled = min(300, max(10, lvl * 10))
    return (scaled, scaled)


def _pack_fixed_utf8(text: str, size: int = 32) -> bytes:
    raw = (text or "").encode("utf-8")[: size - 1]
    return raw + b"\x00" * (size - len(raw))


def _cumulative_exp(level: int, current_exp: int) -> int:
    """Compute cumulative total EXP from original CharacterLevel thresholds + remainder EXP."""
    lvl = max(1, int(level))
    total = max(0, int(current_exp))
    for k in range(1, lvl):
        row = LEVEL_ROWS.get(k)
        if row is not None:
            total += int(row["expNeeded"])
    return min(total, 0xFFFFFFFF)


def _classify_battle_grant(request_json: str) -> tuple[str, int]:
    """Classify one ``battle_reward_grants.request_json`` payload (explicit local policy).

    Returns ``(outcome, exp)`` where ``outcome`` is ``'win'``, ``'draw'``,
    ``'loss'``, or ``'other'``. Never counts draws or losses as wins.
    """
    try:
        data = json.loads(request_json)
    except (TypeError, ValueError):
        return ("other", 0)
    if not isinstance(data, dict):
        return ("other", 0)
    exp_val = int(data.get("exp", 0) or 0)
    outcome = data.get("outcome")
    if outcome == "loss" and data.get("loss_protected") is True:
        return ("protected", max(0, exp_val))
    if outcome in ("win", "draw", "loss"):
        return (str(outcome), max(0, exp_val))
    cash_val = int(data.get("cash", 0) or 0)
    # Match local _collect_battle_reward policy: win=(50,100), draw=(25,50), loss=(10,25)
    if cash_val >= 50 and exp_val >= 100:
        return ("win", max(0, exp_val))
    if cash_val == 25 and exp_val == 50:
        return ("draw", max(0, exp_val))
    if cash_val == 10 and exp_val == 25:
        return ("loss", max(0, exp_val))
    return ("other", max(0, exp_val))


@dataclass(frozen=True)
class SocialPlayerRecord:
    char_id: int
    name: str
    online: bool = False
    in_battle: bool = False
    vip_level: int = 0
    vip_type: int = 0
    level: int = 1
    sex: int = 0
    label: int = 0
    name_color: int = 0
    wins: int = 0
    losses: int = 0
    draws: int = 0
    runouts: int = 0
    kills: int = 0
    deaths: int = 0
    total_exp: int = 0
    score: int = 0

    def encode_64b(self) -> bytes:
        """64-byte base social entry (``0x40``: Blacklist ``0d/0a``/``0d/0c`` & Recommend ``0d/28``)."""
        flags = (1 if self.online else 0) | (2 if self.in_battle else 0)
        return struct.pack(
            "<IBBBBBH32sBIIIII",
            self.char_id & 0xFFFFFFFF,
            flags,
            self.vip_level & 0xFF,
            self.vip_type & 0xFF,
            self.level & 0xFF,
            self.sex & 0xFF,
            self.label & 0xFFFF,
            _pack_fixed_utf8(self.name, 32),
            self.name_color & 0xFF,
            self.wins & 0xFFFFFFFF,
            self.losses & 0xFFFFFFFF,
            self.kills & 0xFFFFFFFF,
            self.deaths & 0xFFFFFFFF,
            self.total_exp & 0xFFFFFFFF,
        )

    def encode_friend_65b(self, extra_flag: int = 0) -> bytes:
        """65-byte friend / page entry (``0x41``: ``0d/01``, ``0d/03``, ``0d/07``)."""
        return self.encode_64b() + struct.pack("<B", extra_flag & 0xFF)

    def encode_fan_68b(self, fan_extra: int = 0) -> bytes:
        """68-byte fan / battlemate entry (``0x44``: ``0d/10``, ``0d/11``, ``0d/15``, ``0d/16``)."""
        return self.encode_64b() + struct.pack("<I", fan_extra & 0xFFFFFFFF)

    def encode_ranking_84b(self) -> bytes:
        """84-byte ranking entry (``0x54``: S2C ``0d/1d`` @ ``0x100af79d``..``0x100afa79``).

        Native offsets verified in ``EngineCore.dll`` (``edi = entry + 0x0b``):
        - ``+0x00`` (``edi-0x0b``) u32 ``char_id``
        - ``+0x04`` (``edi-0x07``) u8  ``flags``
        - ``+0x05`` (``edi-0x06``) u8  ``level``
        - ``+0x06`` (``edi-0x05``) u8  ``vip_level``
        - ``+0x07`` (``edi-0x04``) u8  ``vip_type``
        - ``+0x08`` (``edi-0x03``) u8  ``sex``
        - ``+0x09`` (``edi-0x02``) u16 ``label``
        - ``+0x0b`` (``edi+0x00``) 32s ``name`` (UTF-8)
        - ``+0x2b`` (``edi+0x20``) u8  ``name_color``
        - ``+0x2c`` (``edi+0x21``) u32 ``wins`` (winPct & rank_type=2)
        - ``+0x30`` (``edi+0x25``) u32 ``losses`` (winPct & rank_type=2)
        - ``+0x34`` (``edi+0x29``) u32 ``draws``
        - ``+0x38`` (``edi+0x2d``) u32 ``total_games`` (runoutPct denominator)
        - ``+0x3c`` (``edi+0x31``) u32 ``runouts`` (runoutPct numerator)
        - ``+0x40`` (``edi+0x35``) u32 ``total_exp`` (rank_type=1 SequenceType_UserExp)
        - ``+0x44`` (``edi+0x39``) u32 ``kills`` (rank_type=3 SequenceType_UserKillNum)
        - ``+0x48`` (``edi+0x3d``) u32 ``deaths`` (rank_type=3 SequenceType_UserKillNum)
        - ``+0x4c..+0x53``         8B  reserved
        """
        total_games = self.wins + self.losses + self.draws
        exp_val = self.total_exp if self.total_exp else self.score
        return struct.pack(
            "<IBBBBBH32sBIIIIIIIIII",
            self.char_id & 0xFFFFFFFF,
            (1 if self.online else 0) | (2 if self.in_battle else 0),
            self.level & 0xFF,
            self.vip_level & 0xFF,
            self.vip_type & 0xFF,
            self.sex & 0xFF,
            self.label & 0xFFFF,
            _pack_fixed_utf8(self.name, 32),
            self.name_color & 0xFF,
            self.wins & 0xFFFFFFFF,
            self.losses & 0xFFFFFFFF,
            self.draws & 0xFFFFFFFF,
            total_games & 0xFFFFFFFF,
            self.runouts & 0xFFFFFFFF,
            exp_val & 0xFFFFFFFF,
            self.kills & 0xFFFFFFFF,
            self.deaths & 0xFFFFFFFF,
            0,
            0,
        )


def encode_friend_list_s2c(entries: Iterable[SocialPlayerRecord]) -> bytes:
    items = list(entries)[:MAX_LIST_ENTRIES]
    return struct.pack("<BBH", FAMILY_SOCIAL, 0x01, len(items)) + b"".join(e.encode_friend_65b() for e in items)


def encode_add_friend_s2c(entry: SocialPlayerRecord) -> bytes:
    return struct.pack("<BB", FAMILY_SOCIAL, 0x03) + entry.encode_friend_65b()


def encode_remove_friend_s2c(target_char_id: int) -> bytes:
    return struct.pack("<BBI", FAMILY_SOCIAL, 0x05, target_char_id & 0xFFFFFFFF)


def encode_page_list_s2c(cur_page: int, max_page: int, entries: Iterable[SocialPlayerRecord]) -> bytes:
    """S2C ``0d/07`` (``0x1009a8dd``): ``<BBBBI`` + ``count * 65B`` (stride ``0x41``)."""
    items = list(entries)[:MAX_LIST_ENTRIES]
    return struct.pack(
        "<BBBBI",
        FAMILY_SOCIAL,
        0x07,
        cur_page & 0xFF,
        max_page & 0xFF,
        len(items),
    ) + b"".join(e.encode_friend_65b() for e in items)


def encode_blacklist_s2c(entries: Iterable[SocialPlayerRecord]) -> bytes:
    items = list(entries)[:MAX_LIST_ENTRIES]
    return struct.pack("<BBH", FAMILY_SOCIAL, 0x0A, len(items)) + b"".join(e.encode_64b() for e in items)


def encode_add_blacklist_s2c(entry: SocialPlayerRecord) -> bytes:
    """S2C ``0d/0c`` (``0x1009a757``): ``<BB`` + ``64B``."""
    return struct.pack("<BB", FAMILY_SOCIAL, 0x0C) + entry.encode_64b()


def encode_remove_blacklist_s2c(target_char_id: int) -> bytes:
    """S2C ``0d/0e`` (``0x1009a7ac``): ``<BBI``."""
    return struct.pack("<BBI", FAMILY_SOCIAL, 0x0E, target_char_id & 0xFFFFFFFF)


def encode_fans_list_s2c(entries: Iterable[SocialPlayerRecord]) -> bytes:
    items = list(entries)[:MAX_LIST_ENTRIES]
    return struct.pack("<BBH", FAMILY_SOCIAL, 0x10, len(items)) + b"".join(e.encode_fan_68b() for e in items)


def encode_remove_fan_s2c(target_char_id: int) -> bytes:
    """S2C ``0d/13`` (``0x1009a8bc``): ``<BBI``."""
    return struct.pack("<BBI", FAMILY_SOCIAL, 0x13, target_char_id & 0xFFFFFFFF)


def encode_battlemate_list_s2c(entries: Iterable[SocialPlayerRecord]) -> bytes:
    """S2C ``0d/15`` (``0x1009a9a5``): ``<BBH`` + ``count * 68B`` (stride ``0x44``)."""
    items = list(entries)[:MAX_LIST_ENTRIES]
    return struct.pack("<BBH", FAMILY_SOCIAL, 0x15, len(items)) + b"".join(e.encode_fan_68b() for e in items)


def encode_remove_battlemate_s2c(target_char_id: int) -> bytes:
    """S2C ``0d/18`` (``0x1009aa8c``): ``<BBI``."""
    return struct.pack("<BBI", FAMILY_SOCIAL, 0x18, target_char_id & 0xFFFFFFFF)


def encode_recommend_list_s2c(entries: Iterable[SocialPlayerRecord]) -> bytes:
    items = list(entries)[:MAX_RECOMMEND_ENTRIES]
    return struct.pack("<BBB", FAMILY_SOCIAL, 0x28, len(items)) + b"".join(e.encode_64b() for e in items)


def encode_ranking_list_s2c(rank_type: int, entries: Iterable[SocialPlayerRecord]) -> bytes:
    if not (1 <= rank_type <= 3):
        raise ValueError(f"rank_type must be 1..3, got {rank_type!r}")
    items = list(entries)[:MAX_RANKING_ENTRIES]
    return struct.pack("<BBBH", FAMILY_SOCIAL, 0x1D, rank_type, len(items)) + b"".join(
        e.encode_ranking_84b() for e in items
    )


def encode_inspect_player_s2c(
    sex: int,
    equip_blobs: tuple[bytes, ...] = (),
    *,
    found: bool = True,
) -> bytes:
    """S2C ``0d/21`` (``0x100afb30``): ``<BBBI`` (``sex, pb_len``) + ``WatchedUserDataProto``.

    ``0x100afb7c`` passes ``wire[2]`` to ``PaperdollMgr::SetSex(0x10073db0)``.
    When ``found=False``, ``pb_len`` is ``0`` so ``0x100afb93`` skips protobuf
    parsing cleanly without touching paperdoll items.
    """
    if not found:
        return struct.pack("<BBBI", FAMILY_SOCIAL, 0x21, sex & 0xFF, 0)
    pb = WatchedUserDataProto(equip_package_data=EquipPackageDataProto(equip_blobs)).encode()
    return struct.pack("<BBBI", FAMILY_SOCIAL, 0x21, sex & 0xFF, len(pb)) + pb


class LocalSocialService:
    """SQLite-backed Family ``0x0D`` social, ranking, and inspect-player handler."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        presence_provider: Callable[[int], tuple[bool, bool]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.wallets = WalletStore(db_path)
        self.path = self.wallets.path
        self._presence_provider = presence_provider or (lambda _cid: (False, False))
        self._clock = clock or time.time
        with self.wallets._connection() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_social_links (
                    owner_char_id INTEGER NOT NULL REFERENCES characters(char_id),
                    target_char_id INTEGER NOT NULL REFERENCES characters(char_id),
                    relation_type INTEGER NOT NULL CHECK(relation_type IN (1, 2, 3, 5)),
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_char_id, target_char_id, relation_type)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_recommend_rewards (
                    char_id INTEGER NOT NULL REFERENCES characters(char_id),
                    claimed_level INTEGER NOT NULL,
                    exp_awarded INTEGER NOT NULL,
                    star_awarded INTEGER NOT NULL,
                    claimed_at INTEGER NOT NULL,
                    PRIMARY KEY (char_id, claimed_level)
                )"""
            )

    def _presence(self, char_id: int) -> tuple[bool, bool]:
        online, in_battle = self._presence_provider(int(char_id))
        return (bool(online), bool(in_battle) if online else False)

    def private_chat_blocked(self, sender_id: int, recipient_id: int) -> bool:
        """Either side of a blacklist relationship prevents a whisper."""
        with self.wallets._connection() as db:
            return db.execute(
                "SELECT 1 FROM character_social_links WHERE relation_type=? AND "
                "((owner_char_id=? AND target_char_id=?) OR "
                "(owner_char_id=? AND target_char_id=?)) LIMIT 1",
                (RELATION_BLACKLIST, sender_id, recipient_id, recipient_id, sender_id),
            ).fetchone() is not None

    def is_friend(self, owner_char_id: int, target_char_id: int) -> bool:
        """Return True iff ``target_char_id`` is in ``owner_char_id``'s friend list."""
        with self.wallets._connection() as db:
            row = db.execute(
                "SELECT 1 FROM character_social_links "
                "WHERE owner_char_id=? AND target_char_id=? AND relation_type=1 LIMIT 1",
                (int(owner_char_id), int(target_char_id)),
            ).fetchone()
            return row is not None

    def _load_character_records(
        self,
        db,
        char_ids: list[int] | None = None,
    ) -> list[SocialPlayerRecord]:
        """Load character stats across actual production SQLite schemas.

        Reads ``characters``, ``character_levels``, ``character_exp``, and
        ``battle_reward_grants.request_json`` (never querying a nonexistent
        ``exp`` column). Loads all matching rows without premature SQL slicing
        so callers always sort before applying protocol limits.
        """
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        has_levels = "character_levels" in tables
        has_exp = "character_exp" in tables
        has_grants = "battle_reward_grants" in tables
        has_vip = "character_vip" in tables
        has_effects = "character_item_effects" in tables

        if char_ids is not None:
            if not char_ids:
                return []
            placeholders = ",".join("?" for _ in char_ids)
            rows = db.execute(
                f"SELECT char_id, char_name, sex FROM characters WHERE char_id IN ({placeholders}) ORDER BY char_id ASC",
                tuple(char_ids),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT char_id, char_name, sex FROM characters ORDER BY char_id ASC"
            ).fetchall()

        if not rows:
            return []

        cid_list = [int(r[0]) for r in rows]
        placeholders = ",".join("?" for _ in cid_list)

        levels_map: dict[int, int] = {}
        if has_levels:
            for cid, lvl in db.execute(
                f"SELECT char_id, level FROM character_levels WHERE char_id IN ({placeholders})",
                tuple(cid_list),
            ).fetchall():
                levels_map[int(cid)] = max(1, int(lvl))

        exp_map: dict[int, int] = {}
        if has_exp:
            for cid, xp in db.execute(
                f"SELECT char_id, exp FROM character_exp WHERE char_id IN ({placeholders})",
                tuple(cid_list),
            ).fetchall():
                exp_map[int(cid)] = max(0, int(xp))

        wins_map: dict[int, int] = {}
        losses_map: dict[int, int] = {}
        draws_map: dict[int, int] = {}
        if has_grants:
            grant_cols = {
                r[1] for r in db.execute("PRAGMA table_info(battle_reward_grants)").fetchall()
            }
            if "request_json" in grant_cols:
                for cid, req_json in db.execute(
                    f"SELECT char_id, request_json FROM battle_reward_grants "
                    f"WHERE char_id IN ({placeholders}) AND operation_id LIKE 'battle:%'",
                    tuple(cid_list),
                ).fetchall():
                    outcome, _exp = _classify_battle_grant(req_json)
                    icid = int(cid)
                    if outcome == "win":
                        wins_map[icid] = wins_map.get(icid, 0) + 1
                    elif outcome == "loss":
                        losses_map[icid] = losses_map.get(icid, 0) + 1
                    elif outcome == "draw":
                        draws_map[icid] = draws_map.get(icid, 0) + 1

        labels = {}
        if "character_nameplates" in tables:
            labels = dict(db.execute(
                f"SELECT char_id, label_id FROM character_nameplates WHERE active=1 AND char_id IN ({placeholders})",
                tuple(cid_list),
            ))
        vip_map: dict[int, tuple[int, int]] = {}
        name_color_map: dict[int, int] = {}
        now_ts = int(self._clock())
        if has_vip:
            for cid, vtype, vlevel, expire_at in db.execute(
                f"SELECT char_id, vip_type, vip_level, expire_at FROM character_vip "
                f"WHERE char_id IN ({placeholders})",
                tuple(cid_list),
            ).fetchall():
                if int(vtype or 0) > 0 and int(expire_at or 0) > now_ts:
                    vip_map[int(cid)] = (max(1, min(7, int(vlevel or 1))), int(vtype))
        if has_effects:
            for cid, exp_at, pval in db.execute(
                f"SELECT char_id, expire_at, param_value FROM character_item_effects "
                f"WHERE effect_key='time:5' AND char_id IN ({placeholders})",
                tuple(cid_list),
            ).fetchall():
                if int(exp_at or 0) > now_ts:
                    name_color_map[int(cid)] = int(pval or 0) & 0xFF

        records: list[SocialPlayerRecord] = []
        for cid, cname, sex in rows:
            icid = int(cid)
            lvl = levels_map.get(icid, 1)
            rem_exp = exp_map.get(icid, 0)
            total_exp = _cumulative_exp(lvl, rem_exp)
            online, in_battle = self._presence(icid)
            wins = wins_map.get(icid, 0)
            losses = losses_map.get(icid, 0)
            draws = draws_map.get(icid, 0)
            vip_level, vip_type = vip_map.get(icid, (0, 0))
            name_color = name_color_map.get(icid, 0)
            records.append(
                SocialPlayerRecord(
                    char_id=icid,
                    name=str(cname),
                    online=online,
                    in_battle=in_battle,
                    vip_level=vip_level,
                    vip_type=vip_type,
                    level=lvl,
                    sex=int(sex or 0),
                    name_color=name_color,
                    label=labels.get(icid, 0),
                    wins=wins,
                    losses=losses,
                    draws=draws,
                    total_exp=total_exp,
                    score=total_exp,
                )
            )
        return records

    def _load_equipped_item_blobs(self, db, char_id: int) -> tuple[bytes, ...]:
        """Serialize real persistent equipped cosmetics as native ``ItemData`` blobs (``0x1005e6c0``)."""
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "character_equipment" not in tables or "character_inventory" not in tables:
            return ()
        now = int(self._clock())
        rows = db.execute(
            """SELECT ci.instance_id, ci.item_id, ce.equip_pos, ci.quantity, ci.bound, ci.expires_at
               FROM character_equipment ce
               JOIN character_inventory ci ON ci.instance_id = ce.instance_id
               WHERE ce.char_id = ? AND ci.char_id = ?
               ORDER BY ce.equip_pos ASC""",
            (char_id, char_id),
        ).fetchall()
        blobs: list[bytes] = []
        for inst_id, item_id, equip_pos, qty, bound, expires_at in rows:
            inst = int(inst_id)
            iid = int(item_id)
            pos = int(equip_pos)
            exp_ts = int(expires_at or 0)
            if not (1 <= inst <= 0xFFFFFFFF and 1 <= iid <= 0xFFFF and 0 <= pos < 16):
                continue
            attr = ItemAttribute(
                num=max(1, min(int(qty or 1), 0xFFFFFFFF)),
                bind=bool(bound),
                overdue_time_in_sec=exp_ts if exp_ts > 0 else None,
                overdue=(exp_ts > 0 and exp_ts <= now),
                viewed=True,
            )
            blobs.append(
                WireItem(
                    instance_id=inst,
                    item_base_id=iid,
                    bag_type=PackageID.EQUIP,
                    slot=pos,
                    attribute=attr,
                ).encode()
            )
        return tuple(blobs)

    @staticmethod
    def _resolve_target_char_id(db, target_id: int, target_name: str) -> int | None:
        if target_id > 0:
            row = db.execute("SELECT char_id FROM characters WHERE char_id=?", (target_id,)).fetchone()
            return int(row[0]) if row else None
        cleaned = (target_name or "").strip()
        if not cleaned:
            return None
        row = db.execute("SELECT char_id FROM characters WHERE char_name=?", (cleaned,)).fetchone()
        return int(row[0]) if row else None

    def _ids_for_relation(self, db, char_id: int, rel: int) -> list[int]:
        return [
            int(r[0])
            for r in db.execute(
                "SELECT target_char_id FROM character_social_links "
                "WHERE owner_char_id=? AND relation_type=? ORDER BY created_at DESC, target_char_id ASC LIMIT ?",
                (char_id, rel, MAX_LIST_ENTRIES),
            ).fetchall()
        ]

    def _ordered_records(self, db, ids: list[int]) -> list[SocialPlayerRecord]:
        if not ids:
            return []
        by_id = {r.char_id: r for r in self._load_character_records(db, ids)}
        return [by_id[i] for i in ids if i in by_id]

    def add_relation(self, account: str, char_id: int, target_char_id: int, relation_type: int) -> bool:
        if relation_type not in (RELATION_FRIEND, RELATION_BLACKLIST, RELATION_FAN, RELATION_BATTLEMATE):
            raise ValueError("invalid relation_type")
        if char_id == target_char_id:
            return False
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("social actor is not owned")
            target_exists = db.execute("SELECT 1 FROM characters WHERE char_id=?", (target_char_id,)).fetchone()
            if not target_exists:
                return False
            db.execute(
                "INSERT INTO character_social_links(owner_char_id,target_char_id,relation_type,created_at) "
                "VALUES(?,?,?,?) ON CONFLICT(owner_char_id,target_char_id,relation_type) DO NOTHING",
                (char_id, target_char_id, relation_type, int(self._clock())),
            )
            return True

    def remove_relation(self, account: str, char_id: int, target_char_id: int, relation_type: int) -> None:
        if relation_type not in (RELATION_FRIEND, RELATION_BLACKLIST, RELATION_FAN, RELATION_BATTLEMATE):
            raise ValueError("invalid relation_type")
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("social actor is not owned")
            db.execute(
                "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                (char_id, target_char_id, relation_type),
            )

    def handle(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], None],
    ) -> list[bytes] | None:
        if len(payload) < 2 or payload[0] != FAMILY_SOCIAL:
            return None
        sub = payload[1]
        handled_ops = (
            C2S_SOCIAL_LIST_REQ,
            C2S_SOCIAL_ADD_FRIEND,
            C2S_SOCIAL_REMOVE_FRIEND,
            C2S_SOCIAL_PAGE_REQ,
            C2S_SOCIAL_BLACKLIST_REQ,
            C2S_SOCIAL_ADD_BLACKLIST,
            C2S_SOCIAL_REMOVE_BLACKLIST,
            C2S_SOCIAL_FANS_LIST_REQ,
            C2S_SOCIAL_REMOVE_FAN,
            C2S_SOCIAL_BATTLEMATE_LIST_REQ,
            C2S_SOCIAL_REMOVE_BATTLEMATE,
            C2S_RANKING_LIST_REQ,
            C2S_RANKING_PLAYER_QUERY,
            0x27,
            0x29,
        )
        if sub not in handled_ops:
            return None

        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("social actor is not owned")

            frames: list[bytes] = []
            now = int(self._clock())

            if sub == C2S_SOCIAL_LIST_REQ:
                SocialListRequest.decode(payload)
                friends = self._ordered_records(db, self._ids_for_relation(db, char_id, RELATION_FRIEND))
                fans_count = len(self._ids_for_relation(db, char_id, RELATION_FAN))
                frames.append(encode_friend_list_s2c(friends))
                frames.append(SocialNewFansCountResponse(fans_count).encode())

            elif sub == C2S_SOCIAL_BLACKLIST_REQ:
                SocialBlacklistRequest.decode(payload)
                blacklist = self._ordered_records(db, self._ids_for_relation(db, char_id, RELATION_BLACKLIST))
                frames.append(encode_blacklist_s2c(blacklist))

            elif sub == C2S_SOCIAL_FANS_LIST_REQ:
                SocialFansListRequest.decode(payload)
                fans = self._ordered_records(db, self._ids_for_relation(db, char_id, RELATION_FAN))
                frames.append(encode_fans_list_s2c(fans))
                frames.append(SocialNewFansCountResponse(len(fans)).encode())

            elif sub == C2S_SOCIAL_BATTLEMATE_LIST_REQ:
                SocialBattleMateListRequest.decode(payload)
                mates = self._ordered_records(db, self._ids_for_relation(db, char_id, RELATION_BATTLEMATE))
                frames.append(encode_battlemate_list_s2c(mates))

            elif sub == C2S_SOCIAL_ADD_FRIEND:
                req = SocialAddFriendRequest.decode(payload)
                tid = self._resolve_target_char_id(db, req.target_id, req.target_name)
                if tid is None or tid == char_id:
                    return []
                # Cannot friend someone currently blacklisted; remove from blacklist first or reject cleanly.
                in_bl = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, tid, RELATION_BLACKLIST),
                ).fetchone()
                if in_bl:
                    return []
                target_recs = self._load_character_records(db, [tid])
                if not target_recs:
                    return []
                frames.append(encode_add_friend_s2c(target_recs[0]))
                for f in frames:
                    prepare_delivery(f)
                db.execute(
                    "INSERT INTO character_social_links(owner_char_id,target_char_id,relation_type,created_at) "
                    "VALUES(?,?,?,?) ON CONFLICT(owner_char_id,target_char_id,relation_type) DO NOTHING",
                    (char_id, tid, RELATION_FRIEND, now),
                )
                db.execute(
                    "INSERT INTO character_social_links(owner_char_id,target_char_id,relation_type,created_at) "
                    "VALUES(?,?,?,?) ON CONFLICT(owner_char_id,target_char_id,relation_type) DO NOTHING",
                    (tid, char_id, RELATION_FAN, now),
                )
                return frames

            elif sub == C2S_SOCIAL_REMOVE_FRIEND:
                req = SocialRemoveFriendRequest.decode(payload)
                existed = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_FRIEND),
                ).fetchone()
                if not existed:
                    return []
                frames.append(encode_remove_friend_s2c(req.target_id))
                for f in frames:
                    prepare_delivery(f)
                db.execute(
                    "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_FRIEND),
                )
                db.execute(
                    "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (req.target_id, char_id, RELATION_FAN),
                )
                return frames

            elif sub == C2S_SOCIAL_ADD_BLACKLIST:
                req = SocialAddBlacklistRequest.decode(payload)
                tid = self._resolve_target_char_id(db, req.target_id, req.target_name)
                if tid is None or tid == char_id:
                    return []
                target_recs = self._load_character_records(db, [tid])
                if not target_recs:
                    return []
                was_friend = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, tid, RELATION_FRIEND),
                ).fetchone() is not None
                if was_friend:
                    frames.append(encode_remove_friend_s2c(tid))
                frames.append(encode_add_blacklist_s2c(target_recs[0]))
                for f in frames:
                    prepare_delivery(f)
                if was_friend:
                    db.execute(
                        "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                        (char_id, tid, RELATION_FRIEND),
                    )
                    db.execute(
                        "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                        (tid, char_id, RELATION_FAN),
                    )
                db.execute(
                    "INSERT INTO character_social_links(owner_char_id,target_char_id,relation_type,created_at) "
                    "VALUES(?,?,?,?) ON CONFLICT(owner_char_id,target_char_id,relation_type) DO NOTHING",
                    (char_id, tid, RELATION_BLACKLIST, now),
                )
                return frames

            elif sub == C2S_SOCIAL_REMOVE_BLACKLIST:
                req = SocialRemoveBlacklistRequest.decode(payload)
                existed = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_BLACKLIST),
                ).fetchone()
                if not existed:
                    return []
                frames.append(encode_remove_blacklist_s2c(req.target_id))
                for f in frames:
                    prepare_delivery(f)
                db.execute(
                    "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_BLACKLIST),
                )
                return frames

            elif sub == C2S_SOCIAL_REMOVE_FAN:
                req = SocialTarget0d12Request.decode(payload)
                existed = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_FAN),
                ).fetchone()
                if not existed:
                    return []
                frames.append(encode_remove_fan_s2c(req.target_id))
                for f in frames:
                    prepare_delivery(f)
                db.execute(
                    "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_FAN),
                )
                return frames

            elif sub == C2S_SOCIAL_REMOVE_BATTLEMATE:
                req = SocialTarget0d17Request.decode(payload)
                existed = db.execute(
                    "SELECT 1 FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_BATTLEMATE),
                ).fetchone()
                if not existed:
                    return []
                frames.append(encode_remove_battlemate_s2c(req.target_id))
                for f in frames:
                    prepare_delivery(f)
                db.execute(
                    "DELETE FROM character_social_links WHERE owner_char_id=? AND target_char_id=? AND relation_type=?",
                    (char_id, req.target_id, RELATION_BATTLEMATE),
                )
                return frames

            elif sub == C2S_SOCIAL_PAGE_REQ:
                req = SocialPageRequest.decode(payload)
                all_others = [r for r in self._load_character_records(db) if r.char_id != char_id]
                all_others.sort(key=lambda r: (not r.online, -r.level, r.char_id))
                max_page = max(1, math.ceil(len(all_others) / PAGE_SIZE))
                cur_page = max(1, min(req.page_index or 1, max_page))
                start = (cur_page - 1) * PAGE_SIZE
                page_entries = all_others[start : start + PAGE_SIZE]
                frames.append(encode_page_list_s2c(cur_page, max_page, page_entries))
                if cur_page == 1:
                    frames.append(encode_recommend_list_s2c(all_others[:MAX_RECOMMEND_ENTRIES]))

            elif sub == C2S_RANKING_LIST_REQ:
                req = RankingListRequest.decode(payload)
                if not (1 <= req.rank_type <= 3):
                    raise ValueError(f"unsupported rank_type {req.rank_type}")
                rtype = req.rank_type
                # Load ALL characters before sorting; never truncate before ranking.
                all_recs = self._load_character_records(db)
                if rtype == 1:
                    all_recs.sort(key=lambda r: (-r.total_exp, -r.level, r.char_id))
                elif rtype == 2:
                    all_recs.sort(key=lambda r: (-r.wins, r.losses, -r.level, r.char_id))
                else:
                    all_recs.sort(key=lambda r: (-r.kills, r.deaths, -r.wins, r.char_id))
                frames.append(encode_ranking_list_s2c(rtype, all_recs[:MAX_RANKING_ENTRIES]))

            elif sub == C2S_RANKING_PLAYER_QUERY:
                req = RankingPlayerQueryRequest.decode(payload)
                row = db.execute("SELECT sex FROM characters WHERE char_id=?", (req.char_id,)).fetchone()
                if row is None:
                    frames.append(encode_inspect_player_s2c(0, (), found=False))
                else:
                    equip_blobs = self._load_equipped_item_blobs(db, req.char_id)
                    frames.append(encode_inspect_player_s2c(int(row[0] or 0), equip_blobs, found=True))

            elif sub == 0x27:
                # Native RequestCommmendFriend (0x10083e30, 2B) -> S2C 0d/28 (0x1009a4e5)
                if len(payload) != 2:
                    raise ValueError("C2S 0d/27 RequestCommmendFriend requires exactly 2 bytes")
                existing = set(self._ids_for_relation(db, char_id, RELATION_FRIEND)) | set(
                    self._ids_for_relation(db, char_id, RELATION_BLACKLIST)
                )
                candidates = [
                    r for r in self._load_character_records(db)
                    if r.char_id != char_id and r.char_id not in existing
                ]
                candidates.sort(key=lambda r: (not r.online, -r.level, r.char_id))
                frames.append(encode_recommend_list_s2c(candidates[:MAX_RECOMMEND_ENTRIES]))

            elif sub == 0x29:
                # Native AddCommmendFriend (0x10083ca0, <BBB + N*u32) -> S2C 0d/03 per added friend
                if len(payload) < 3:
                    raise ValueError("C2S 0d/29 AddCommmendFriend requires >= 3 bytes")
                count = payload[2]
                if len(payload) != 3 + 4 * count:
                    raise ValueError(f"C2S 0d/29 expected {3 + 4 * count} bytes, got {len(payload)}")
                blacklisted = set(self._ids_for_relation(db, char_id, RELATION_BLACKLIST))
                added_ids: list[int] = []
                for idx in range(count):
                    tid = struct.unpack_from("<I", payload, 3 + idx * 4)[0]
                    if tid == 0 or tid == char_id or tid in blacklisted or tid in added_ids:
                        continue
                    recs = self._load_character_records(db, [tid])
                    if not recs:
                        continue
                    added_ids.append(tid)
                    frames.append(encode_add_friend_s2c(recs[0]))
                for f in frames:
                    prepare_delivery(f)
                for tid in added_ids:
                    db.execute(
                        "INSERT OR IGNORE INTO character_social_links(owner_char_id, target_char_id, relation_type, created_at) "
                        "VALUES(?, ?, ?, ?)",
                        (char_id, tid, RELATION_FRIEND, now),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO character_social_links(owner_char_id, target_char_id, relation_type, created_at) "
                        "VALUES(?, ?, ?, ?)",
                        (tid, char_id, RELATION_FAN, now),
                    )
                return frames

            for f in frames:
                prepare_delivery(f)
            return frames

    def claim_recommend_friend_bonus(
        self,
        account: str,
        char_id: int,
        level: int,
        *,
        reward_store=None,
        prepare_delivery: Callable[[bytes], None] | None = None,
    ) -> tuple[bool, int, list[bytes]]:
        """Award once-per-level ``tableFriendRecommend`` Exp & Star bonus after ``C2S 0d/29``.

        Returns ``(awarded, new_level, s2c_frames)``.
        Emits native ``06/03`` MoneySnapshot, ``07/0e`` authoritative total score/exp sync
        (``0x100814f6``), ``07/0f`` 6B level-up sync (``0x100813fb``) on level increase,
        and a system notice.
        """
        cur_level = max(1, int(level))
        now = int(self._clock())
        exp_bonus, star_bonus = recommend_friend_bonus_for_level(cur_level)
        try:
            from server.myhero_money_codec import encode_money_snapshot
            from server.myhero_outer_loop_codec import ChatSystemMessage
            from server.myhero_wave18_codec import encode_level_up_s2c, encode_score_exp_sync_s2c
        except ModuleNotFoundError:
            from myhero_money_codec import encode_money_snapshot  # type: ignore[no-redef]
            from myhero_outer_loop_codec import ChatSystemMessage  # type: ignore[no-redef]
            from myhero_wave18_codec import encode_level_up_s2c, encode_score_exp_sync_s2c  # type: ignore[no-redef]

        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            owned = self.wallets._character_id(db, account)
            if owned != int(char_id):
                raise ValueError("recommend friend actor is not owned by account")
            already = db.execute(
                "SELECT 1 FROM character_recommend_rewards WHERE char_id=? AND claimed_level=?",
                (int(char_id), cur_level),
            ).fetchone()
            if already is not None:
                return (False, cur_level, [])
            db.execute(
                "INSERT INTO character_recommend_rewards(char_id, claimed_level, exp_awarded, star_awarded, claimed_at) "
                "VALUES(?, ?, ?, ?, ?)",
                (int(char_id), cur_level, exp_bonus, star_bonus, now),
            )

        new_level = cur_level
        new_rem_exp = 0
        cash = bind = unbind = 0
        if reward_store is not None:
            receipt = reward_store.grant(
                account,
                int(char_id),
                f"recommend_friend:lv{cur_level}",
                cash=star_bonus,
                exp=exp_bonus,
                prepare_delivery=lambda _b, _p, _a: (),
            )
            bal = receipt.wallet
            cash, bind, unbind = int(bal.cash), int(bal.bind), int(bal.unbind)
            new_level = max(1, int(receipt.progress.level))
            new_rem_exp = max(0, int(receipt.progress.exp))
        else:
            receipt = self.wallets.apply_for_account(
                account,
                {"cash": star_bonus},
                operation_id=f"recommend_friend:{char_id}:lv{cur_level}",
                reason=f"tableFriendRecommend bonus lv{cur_level}",
            )
            bal = receipt.balance
            cash, bind, unbind = int(bal.cash), int(bal.bind), int(bal.unbind)
            new_rem_exp = exp_bonus

        total_exp = _cumulative_exp(new_level, new_rem_exp)
        frames: list[bytes] = [
            encode_money_snapshot(cash=cash, bind=bind, unbind=unbind),
            encode_score_exp_sync_s2c(total_exp, total_exp),
        ]
        if new_level > cur_level:
            frames.append(encode_level_up_s2c(new_level))
        frames.append(
            ChatSystemMessage(
                f"推荐好友添加成功！获得 {exp_bonus} 经验、{star_bonus} 星星奖励。"
            ).encode()
        )
        if prepare_delivery is not None:
            for f in frames:
                prepare_delivery(f)
        return (True, new_level, frames)

    @staticmethod
    def describe_vip_perk(vip_level: int) -> dict | None:
        """Static ``VipLevel.tbl32`` catalog lookup only (not runtime VIP ownership/billing)."""
        entry = get_vip_entry(vip_level)
        if entry is None:
            return None
        return {
            "vip_level": entry.id,
            "extra_bag_grids": entry.vip_package_grid_num,
            "war_exp_pct": round(entry.add_war_award_exp_percent * 100),
            "war_money_pct": round(entry.add_war_award_money_percent * 100),
            "extra_friends": entry.add_max_friend_num,
            "extra_blacklist": entry.add_max_black_num,
            "extra_talent_points": entry.add_talent_point,
        }

    @staticmethod
    def lookup_system_message(msg_id: int) -> str | None:
        entry = get_system_message(msg_id)
        return entry.text if entry is not None else None


__all__ = [
    "RELATION_FRIEND",
    "RELATION_BLACKLIST",
    "RELATION_FAN",
    "RELATION_BATTLEMATE",
    "PAGE_SIZE",
    "SocialPlayerRecord",
    "encode_friend_list_s2c",
    "encode_add_friend_s2c",
    "encode_remove_friend_s2c",
    "encode_page_list_s2c",
    "encode_blacklist_s2c",
    "encode_add_blacklist_s2c",
    "encode_remove_blacklist_s2c",
    "encode_fans_list_s2c",
    "encode_remove_fan_s2c",
    "encode_battlemate_list_s2c",
    "encode_remove_battlemate_s2c",
    "encode_recommend_list_s2c",
    "encode_ranking_list_s2c",
    "encode_inspect_player_s2c",
    "LocalSocialService",
    "VIP_LEVEL_CATALOG",
]
