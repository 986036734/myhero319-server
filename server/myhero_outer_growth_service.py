"""Wave 12 outer-loop growth, configuration & progression service (pure stdlib + SQLite).

Implements binary-verified EngineCore.dll chains backed by additive SQLite tables
(``CREATE TABLE IF NOT EXISTS`` — zero schema breaks on existing tables):

1. **SystemConfig** (``C2S/S2C 07/0a``, ``<BBH`` + protobuf ``SystemConfig``):
   Persists Audio/Video/Function settings and enforces ``declineBattle``,
   ``declineStrangerMail``, ``declineFactionInvite``, and ``shieldStrangerPriChat``.
2. **NamePlates / Titles** (``Label.tbl32``, ``C2S 07/10`` buy 4B, ``C2S 07/11`` select 4B ->
   ``S2C 07/13`` snapshot, ``S2C 07/14`` bought, ``S2C 07/12`` active).
3. **Online / Newbie Award** (``UserReward.tbl32``, ``C2S 07/51`` 3B ->
   ``S2C 07/15`` countdown 7B, ``S2C 07/16`` claimable 7B, ``S2C 07/52`` hide 3B).
4. **Arsenal Profession Challenge** (``ArsenalData.tbl32``, ``C2S 07/3f`` 4B ->
   ``S2C 07/3e`` snapshot, ``S2C 07/40`` success 3B, ``S2C 07/41`` times 3B).
5. **Newbie Guide Progress & Rewards** (``Guide.tbl32``, ``C2S 07/67`` 3B ->
   ``S2C 07/66`` completed steps, ``S2C 07/69`` finish 2B).
6. **PassiveSkillBinary** talent points & plans (``PassiveSkillBinaryProto``).
7. **Friend Recommend** (``FriendRecommend.tbl32``, ``S2C 07/5a/5b/5d``) &
   **GiftBox / Key Count** (``S2C 07/56`` 6B ``<BBI``).
"""
from __future__ import annotations

import contextlib
import datetime
import json
import sqlite3
import struct
import time
from pathlib import Path
from typing import Any, Final

try:
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
        SystemConfigAudioProto,
        SystemConfigFunctionProto,
        SystemConfigProto,
        SystemConfigVideoProto,
    )
    from server.myhero_wallets import InsufficientBalanceError, WalletStore, _utc_now
    from server.myhero_inventory import InventoryStore
    from server.myhero_inventory_codec import encode_add_item
    from server.myhero_item_service import LocalItemService, _make_wire_item, _max_stack_for, encode_update_item_num
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_passive_skill_store import UnifiedPassiveSkillStore
    from server.myhero_progression_economy_catalog import (
        GUIDE_REWARD_CATALOG,
        LABEL_CATALOG,
        USER_REWARD_CATALOG,
        VIP_LEVEL_CATALOG,
    )
    from server.myhero_shop_codec import Currency
except ModuleNotFoundError:
    from myhero_money_codec import encode_money_snapshot
    from myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
        SystemConfigAudioProto,
        SystemConfigFunctionProto,
        SystemConfigProto,
        SystemConfigVideoProto,
    )
    from myhero_wallets import InsufficientBalanceError, WalletStore, _utc_now
    from myhero_inventory import InventoryStore
    from myhero_inventory_codec import encode_add_item
    from myhero_item_service import LocalItemService, _make_wire_item, _max_stack_for, encode_update_item_num
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_passive_skill_store import UnifiedPassiveSkillStore
    from myhero_progression_economy_catalog import (
        GUIDE_REWARD_CATALOG,
        LABEL_CATALOG,
        USER_REWARD_CATALOG,
        VIP_LEVEL_CATALOG,
    )
    from myhero_shop_codec import Currency

FAMILY_CHAR: Final[int] = 0x07

# NamePlates.lua record 521:408-426 checks level then bind/unbind/cash.
# ID 0 selects the default in the native UI and is never sold.
NATIVE_NAMEPLATES = {
    lid: (row.need_level, Currency.NAMES[int(row.price_raw.split('-')[0])], int(row.price_raw.split('-')[1]))
    for lid, row in LABEL_CATALOG.items() if lid
}

# Local online-award timer schedule (UserReward.tbl32 has no timer column).
# Rewards themselves (StarsNum, DiamondNum, SapphireNum, Item list) come strictly from
# 2923_UserReward.csv (USER_REWARD_CATALOG, 6 stages for AwardType 1 FreshmanReward / 2 OnlineReward).
_ONLINE_AWARD_WAIT_SECONDS: Final[dict[int, int]] = {
    1: 60,
    2: 180,
    3: 300,
    4: 600,
    5: 900,
    6: 1200,
}


def _parse_user_reward_items(raw: str) -> tuple[tuple[int, int, int, int], ...]:
    out: list[tuple[int, int, int, int]] = []
    for token in str(raw or "").split(";"):
        tok = token.strip()
        if not tok:
            continue
        parts = [int(x) for x in tok.split("-")]
        if len(parts) >= 4:
            out.append((parts[0], parts[1], parts[2], parts[3]))
        elif len(parts) == 2:
            out.append((parts[0], parts[1], 1, 0))
    return tuple(out)


NATIVE_ONLINE_AWARDS: Final[dict[int, tuple[int, int, int, tuple[tuple[int, int, int, int], ...]]]] = {
    lvl: (
        wait_sec,
        USER_REWARD_CATALOG[(1, lvl)].stars_num,
        USER_REWARD_CATALOG[(1, lvl)].diamond_num,
        _parse_user_reward_items(USER_REWARD_CATALOG[(1, lvl)].item_raw),
    )
    for lvl, wait_sec in _ONLINE_AWARD_WAIT_SECONDS.items()
    if (1, lvl) in USER_REWARD_CATALOG
}

# Guide.xml record 2583: GuideSegment.id indexes Guide.tbl32.
# Six main segments and one independent trigger (friend, 101).
NATIVE_GUIDE_REWARDS = {
    sid: (row.money_num, row.exp, tuple(tuple(map(int, token.split('-')))
                                      for token in row.item_list_raw.split(';') if token))
    for sid, row in GUIDE_REWARD_CATALOG.items()
}
MAX_GUIDE_STEP = max(GUIDE_REWARD_CATALOG)
DAILY_ARSENAL_CHALLENGE_LIMIT: Final[int] = 5


# ---------------------------------------------------------------------------
# Pure binary encoders (100% verified against EngineCore.dll 0x1008120e)
# ---------------------------------------------------------------------------

def encode_system_config_s2c(config: SystemConfigProto) -> bytes:
    """Encode native ``S2C 07/0a`` (``<BBH`` + protobuf ``SystemConfig``)."""
    pb = config.encode()
    return struct.pack("<BBH", FAMILY_CHAR, 0x0A, len(pb)) + pb


def encode_nameplate_active(label_id: int) -> bytes:
    """Encode native 4B ``S2C 07/12`` (``0x100ba4f0`` -> ``0x1191``)."""
    return struct.pack("<BBH", FAMILY_CHAR, 0x12, int(label_id) & 0xFFFF)


def encode_nameplate_list(active_label_id: int, owned_label_ids: tuple[int, ...] | list[int]) -> bytes:
    """Encode native ``S2C 07/13`` (``0x100ba3f0``, ``<BBHH`` + ``N*u16``)."""
    ids = [int(x) & 0xFFFF for x in owned_label_ids]
    body = b"".join(struct.pack("<H", x) for x in ids)
    return struct.pack("<BBHH", FAMILY_CHAR, 0x13, int(active_label_id) & 0xFFFF, len(ids)) + body


def encode_nameplate_bought(label_id: int) -> bytes:
    """Encode native 4B ``S2C 07/14`` (``0x100ba4b0`` -> ``0x1192`` + ``0x2c98``)."""
    return struct.pack("<BBH", FAMILY_CHAR, 0x14, int(label_id) & 0xFFFF)


def encode_online_award_countdown(step: int, target_unix_sec: int) -> bytes:
    """Encode native 7B ``S2C 07/15`` (``0x1008185e`` -> ``0x28be`` + ``0x28ba``)."""
    return struct.pack("<BBBI", FAMILY_CHAR, 0x15, int(step) & 0xFF, int(target_unix_sec) & 0xFFFFFFFF)


def encode_online_award_ready(step: int, target_unix_sec: int) -> bytes:
    """Encode native 7B ``S2C 07/16`` (``0x100818aa`` -> ``0x28be`` + ``0x28bb``)."""
    return struct.pack("<BBBI", FAMILY_CHAR, 0x16, int(step) & 0xFF, int(target_unix_sec) & 0xFFFFFFFF)


def encode_online_award_hide(flag: int = 1) -> bytes:
    """Encode native 3B ``S2C 07/52`` (``0x10081900`` -> ``0x28c1``)."""
    return struct.pack("<BBB", FAMILY_CHAR, 0x52, int(flag) & 0xFF)


def encode_arsenal_snapshot(remaining_times: int, unlocked_professions: tuple[int, ...] | list[int]) -> bytes:
    """Encode native ``S2C 07/3e`` (``0x100b9140``, ``<BBBB`` + ``N*u8``)."""
    profs = [int(p) & 0xFF for p in unlocked_professions]
    return struct.pack("<BBBB", FAMILY_CHAR, 0x3E, int(remaining_times) & 0xFF, len(profs)) + bytes(profs)


def encode_arsenal_challenge_success(profession_id: int) -> bytes:
    """Encode native 3B ``S2C 07/40`` (``0x100b9220``)."""
    return struct.pack("<BBB", FAMILY_CHAR, 0x40, int(profession_id) & 0xFF)


def encode_arsenal_remaining_times(remaining_times: int) -> bytes:
    """Encode native 3B ``S2C 07/41`` (``0x10081725`` -> ``0x11d0``)."""
    return struct.pack("<BBB", FAMILY_CHAR, 0x41, int(remaining_times) & 0xFF)


def encode_giftbox_key_count(count: int) -> bytes:
    """Encode native 6B ``S2C 07/56`` (``0x1008125a`` -> ``GiftMgr+0xfc``)."""
    return struct.pack("<BBI", FAMILY_CHAR, 0x56, max(0, int(count)) & 0xFFFFFFFF)


def encode_guide_completed_steps(steps: tuple[int, ...] | list[int]) -> bytes:
    """Encode native ``S2C 07/66`` (``0x10081f95``, ``<BBH`` + ``N*u8``)."""
    raw = bytes(int(s) & 0xFF for s in steps)
    return struct.pack("<BBH", FAMILY_CHAR, 0x66, len(raw)) + raw


def encode_guide_finished() -> bytes:
    """Encode native 2B ``S2C 07/69`` (``0x10081fb3 -> 0x1006c500``)."""
    return bytes((FAMILY_CHAR, 0x69))


def encode_recommend_friend_ids(char_ids_u8: list[int]) -> bytes:
    """Encode native ``S2C 07/5a`` (``0x100bd4f0``, ``<BBB`` + ``N*u8``)."""
    raw = bytes(int(x) & 0xFF for x in char_ids_u8[:255])
    return struct.pack("<BBB", FAMILY_CHAR, 0x5A, len(raw)) + raw


def default_system_config() -> SystemConfigProto:
    return SystemConfigProto(
        audio=SystemConfigAudioProto(
            bgm_on=True,
            bgm_volume=0.8,
            game_sound_on=True,
            game_sound_volume=0.8,
        ),
        video=SystemConfigVideoProto(
            full_screen=False,
            shadow_type=1,
            anti_aliasing=0,
            particle_effects=2,
        ),
        func=SystemConfigFunctionProto(
            name_always_show=True,
            shield_building_tips=False,
            decline_battle=False,
            decline_stranger_mail=False,
            decline_faction_invite=False,
            shield_stranger_pri_chat=False,
        ),
    )


class _GuideBagFull(Exception):
    pass


class LocalOuterGrowthService:
    """SQLite-backed Wave 12 service for SystemConfig, NamePlates, OnlineAward, Arsenal, Guide & PassiveSkills."""

    def __init__(self, db_path: str | Path, wallet_store: WalletStore | None = None, *,
                 initial_award_type: int = 1) -> None:
        if initial_award_type not in (1, 2):
            raise ValueError("unsupported online award type")
        self.initial_award_type = initial_award_type
        self.db_path = Path(db_path)
        self.wallet_store = wallet_store
        if wallet_store is not None:
            if wallet_store.path != self.db_path.resolve():
                raise ValueError("progress and wallet must use the same database")
            InventoryStore(self.db_path)
        self._init_schema()
        self._passive_store = UnifiedPassiveSkillStore(self.db_path)

    @contextlib.contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS character_system_configs (
                    char_id INTEGER PRIMARY KEY,
                    config_blob BLOB NOT NULL,
                    decline_battle INTEGER NOT NULL DEFAULT 0,
                    decline_stranger_mail INTEGER NOT NULL DEFAULT 0,
                    decline_faction_invite INTEGER NOT NULL DEFAULT 0,
                    shield_stranger_prichat INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS character_nameplates (
                    char_id INTEGER NOT NULL,
                    label_id INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 0,
                    acquired_at INTEGER NOT NULL,
                    PRIMARY KEY (char_id, label_id)
                );
                CREATE TABLE IF NOT EXISTS character_online_awards (
                    char_id INTEGER PRIMARY KEY,
                    current_step INTEGER NOT NULL DEFAULT 1,
                    next_ready_sec INTEGER NOT NULL DEFAULT 0,
                    completed INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    award_type INTEGER NOT NULL DEFAULT 1 CHECK(award_type IN (1,2))
                );
                CREATE TABLE IF NOT EXISTS character_arsenal_progress (
                    char_id INTEGER PRIMARY KEY,
                    remaining_times INTEGER NOT NULL DEFAULT 5,
                    unlocked_json TEXT NOT NULL DEFAULT '[]',
                    updated_day TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS character_guide_progress (
                    char_id INTEGER PRIMARY KEY,
                    steps_json TEXT NOT NULL DEFAULT '[]',
                    finished INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS character_passive_skills (
                    char_id INTEGER PRIMARY KEY,
                    plan_blob BLOB NOT NULL,
                    select_plan_index INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                """
            )

            conn.execute("BEGIN IMMEDIATE")
            if "award_type" not in {r[1] for r in conn.execute("PRAGMA table_info(character_online_awards)")}:
                conn.execute(
                    "ALTER TABLE character_online_awards ADD COLUMN award_type INTEGER NOT NULL "
                    "DEFAULT 1 CHECK(award_type IN (1,2))"
                )
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wallet_operations'").fetchone():
                    # Wave 34 could mislabel stage 2. Prefer the first receipt, never the last one.
                    conn.execute("""
                        UPDATE character_online_awards AS a SET award_type=2
                        WHERE EXISTS (SELECT 1 FROM wallet_operations w WHERE w.char_id=a.char_id
                            AND w.operation_id='online_award_'||a.char_id||'_type2_step1')
                        AND NOT EXISTS (SELECT 1 FROM wallet_operations w WHERE w.char_id=a.char_id
                            AND w.operation_id IN ('online_award_'||a.char_id||'_type1_step1',
                                                  'online_award_'||a.char_id||'_step1'))
                    """)
                    # Pre-wave 34 completed at step 5, leaving current_step=6.
                    conn.execute("""
                        UPDATE character_online_awards AS a SET completed=0, next_ready_sec=updated_at+?
                        WHERE completed=1 AND current_step=6
                        AND EXISTS (SELECT 1 FROM wallet_operations w WHERE w.char_id=a.char_id
                            AND w.operation_id='online_award_'||a.char_id||'_step5')
                        AND NOT EXISTS (SELECT 1 FROM wallet_operations w WHERE w.char_id=a.char_id
                            AND w.operation_id IN ('online_award_'||a.char_id||'_step6',
                                                  'online_award_'||a.char_id||'_type1_step6',
                                                  'online_award_'||a.char_id||'_type2_step6'))
                    """, (_ONLINE_AWARD_WAIT_SECONDS[6],))

    @staticmethod
    def _today() -> str:
        return datetime.date.today().isoformat()

    # ------------------------------------------------------------------
    # 1. SystemConfig (C2S/S2C 07/0a) & Privacy Checks
    # ------------------------------------------------------------------
    def get_system_config(self, char_id: int) -> SystemConfigProto:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT config_blob FROM character_system_configs WHERE char_id=?",
                (int(char_id),),
            ).fetchone()
        if row is None:
            return default_system_config()
        try:
            return SystemConfigProto.decode(bytes(row[0]))
        except ValueError:
            return default_system_config()

    def save_system_config(self, char_id: int, payload: bytes) -> list[bytes]:
        if len(payload) < 4 or payload[:2] != b"\x07\x0a":
            return []
        pb_len = struct.unpack_from("<H", payload, 2)[0]
        if len(payload) != 4 + pb_len:
            raise ValueError(f"C2S 07/0a SystemConfig length mismatch: header={pb_len}, actual={len(payload) - 4}")
        cfg = SystemConfigProto.decode(payload[4:])
        raw = cfg.encode()
        now = int(time.time())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO character_system_configs
                    (char_id, config_blob, decline_battle, decline_stranger_mail,
                     decline_faction_invite, shield_stranger_prichat, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(char_id) DO UPDATE SET
                    config_blob=excluded.config_blob,
                    decline_battle=excluded.decline_battle,
                    decline_stranger_mail=excluded.decline_stranger_mail,
                    decline_faction_invite=excluded.decline_faction_invite,
                    shield_stranger_prichat=excluded.shield_stranger_prichat,
                    updated_at=excluded.updated_at
                """,
                (
                    int(char_id),
                    raw,
                    int(bool(cfg.func.decline_battle)),
                    int(bool(cfg.func.decline_stranger_mail)),
                    int(bool(cfg.func.decline_faction_invite)),
                    int(bool(cfg.func.shield_stranger_pri_chat)),
                    now,
                ),
            )
        # Never echo S2C 07/0a back in response to C2S 07/0a: EngineCore re-applies
        # D3D9 RenderSystem anti-aliasing/video options (~350ms main-thread stall) and
        # immediately re-emits C2S 07/0a, causing an infinite freeze loop.
        return []

    def get_privacy_flags(self, char_id: int) -> dict[str, bool]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT decline_battle, decline_stranger_mail, decline_faction_invite, shield_stranger_prichat "
                "FROM character_system_configs WHERE char_id=?",
                (int(char_id),),
            ).fetchone()
        if row is None:
            return {
                "decline_battle": False,
                "decline_stranger_mail": False,
                "decline_faction_invite": False,
                "shield_stranger_pri_chat": False,
            }
        return {
            "decline_battle": bool(row[0]),
            "decline_stranger_mail": bool(row[1]),
            "decline_faction_invite": bool(row[2]),
            "shield_stranger_pri_chat": bool(row[3]),
        }

    # ------------------------------------------------------------------
    # 2. NamePlates (Label.tbl32, C2S 07/10 buy, C2S 07/11 select)
    # ------------------------------------------------------------------
    def get_nameplates(self, char_id: int) -> tuple[int, list[int]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT label_id, active FROM character_nameplates WHERE char_id=? ORDER BY label_id",
                (int(char_id),),
            ).fetchall()
        owned = [int(r[0]) for r in rows]
        active = next((int(r[0]) for r in rows if r[1]), 0)
        return active, owned

    def active_label(self, char_id: int) -> int:
        return self.get_nameplates(char_id)[0]

    def buy_nameplate(self, account: str | None, char_id: int, label_id: int, *, char_level: int = 1) -> list[bytes]:
        spec = NATIVE_NAMEPLATES.get(int(label_id))
        if spec is None:
            return []
        need_level, currency, price = spec
        if int(char_level) < need_level:
            return []
        if self.wallet_store is None or account is None:
            return []
        frames = []
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            owned = conn.execute("SELECT label_id, active FROM character_nameplates WHERE char_id=?",
                                 (char_id,)).fetchall()
            if any(lid == label_id for lid, _ in owned):
                active = next((lid for lid, selected in owned if selected), 0)
                return [encode_nameplate_bought(label_id), encode_nameplate_active(active)]
            try:
                frames.append(self._wallet_frame(conn, account, char_id, {currency: -price},
                                                f"nameplate_buy_{char_id}_{label_id}", f"buy nameplate {label_id}"))
            except InsufficientBalanceError:
                return []
            conn.execute(
                "INSERT INTO character_nameplates(char_id, label_id, active, acquired_at) VALUES (?, ?, 0, ?)",
                (char_id, label_id, int(time.time())),
            )
        frames.append(encode_nameplate_bought(label_id))
        return frames

    def select_nameplate(self, char_id: int, label_id: int) -> list[bytes]:
        lid = int(label_id)
        _, owned = self.get_nameplates(char_id)
        if lid != 0 and lid not in owned:
            return []
        with self._conn() as conn:
            conn.execute("UPDATE character_nameplates SET active=0 WHERE char_id=?", (int(char_id),))
            if lid != 0:
                conn.execute(
                    "UPDATE character_nameplates SET active=1 WHERE char_id=? AND label_id=?",
                    (int(char_id), lid),
                )
        return [encode_nameplate_active(lid)]

    # ------------------------------------------------------------------
    # 3. Online / Freshman Award (UserReward.tbl32, C2S 07/51 -> 07/15 / 07/16 / 07/52)
    #    EngineCore.dll proof:
    #    - 0x1008185e (S2C 07/15): AwardType=1 FreshmanReward -> 0x28be + 0x28ba UserReward(1, level)
    #    - 0x100818aa (S2C 07/16): AwardType=2 OnlineReward   -> 0x28be + 0x28bb UserReward(2, level)
    #    - 0x10081900 (S2C 07/52): AwardType 1|2 -> 0x28c1 ege_UI_HideAwardButton (close + fly VFX)
    #    - 0x10086750 (C2S 07/51): CheckAwardButton(AwardType) sends payload[2]=AwardType (1 or 2)
    # ------------------------------------------------------------------
    @staticmethod
    def _encode_award_stage(award_type: int, step: int, target_unix_sec: int) -> bytes:
        if int(award_type) == 2:
            return encode_online_award_ready(step, target_unix_sec)
        return encode_online_award_countdown(step, target_unix_sec)

    @staticmethod
    def _award_paid(conn, char_id: int, step: int) -> bool:
        # One slot per character. Older servers used an untyped receipt.
        prefix = f"online_award_{char_id}_"
        return conn.execute(
            "SELECT 1 FROM wallet_operations WHERE char_id=? AND operation_id IN (?,?,?) LIMIT 1",
            (char_id, prefix + f"step{step}", prefix + f"type1_step{step}", prefix + f"type2_step{step}"),
        ).fetchone() is not None

    def _award_on(self, conn, char_id, now, *, initial_type=None, reconcile=False):
        # All callers hold BEGIN IMMEDIATE through initialization and any grants.
        row = conn.execute(
            "SELECT award_type,current_step,next_ready_sec,completed FROM character_online_awards WHERE char_id=?",
            (char_id,),
        ).fetchone()
        if row is None:
            atype = self.initial_award_type if initial_type is None else int(initial_type)
            if atype not in (1, 2):
                raise ValueError("unsupported online award type")
            step, ready, done = 1, now + _ONLINE_AWARD_WAIT_SECONDS[1], 0
            conn.execute(
                "INSERT INTO character_online_awards(char_id,award_type,current_step,next_ready_sec,completed,updated_at) "
                "VALUES (?,?,?,?,0,?)", (char_id, atype, step, ready, now),
            )
        else:
            atype, step, ready, done = row
        # A restored progress row can lag the wallet. Advance only across proven
        # receipts, without crediting inventory twice or reusing a historical balance.
        if reconcile and self.wallet_store is not None and not done:
            old_step = step
            while step in _ONLINE_AWARD_WAIT_SECONDS and self._award_paid(conn, char_id, step):
                step += 1
            if step != old_step:
                done = int(step not in _ONLINE_AWARD_WAIT_SECONDS)
                ready = now + _ONLINE_AWARD_WAIT_SECONDS.get(step, 0)
                conn.execute(
                    "UPDATE character_online_awards SET current_step=?,next_ready_sec=?,completed=?,updated_at=? "
                    "WHERE char_id=?", (step, ready, done, now, char_id),
                )
        return atype, step, ready, done

    def get_online_award_frame(
        self, char_id: int, *, now_sec: int | None = None, award_type: int | None = None
    ) -> bytes:
        """Only the first server offer selects the type. Reconnects retain that offer."""
        now = int(time.time()) if now_sec is None else int(now_sec)
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            atype, step, ready_at, completed = self._award_on(
                conn, char_id, now, initial_type=award_type, reconcile=True
            )
        if completed or step not in _ONLINE_AWARD_WAIT_SECONDS:
            return encode_online_award_hide(atype)
        return self._encode_award_stage(atype, step, ready_at)

    def claim_online_award(
        self, account: str | None, char_id: int, award_type: int, *,
        now_sec: int | None = None, wire: bool = False,
    ) -> list[bytes]:
        now = int(time.time()) if now_sec is None else int(now_sec)
        if self.wallet_store is None or account is None or award_type not in (1, 2):
            return []
        frames: list[bytes] = []
        try:
            with self._conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if self.wallet_store._character_id(conn, account) != char_id:
                    raise ValueError("online award character does not belong to account")
                if wire and not conn.execute(
                    "SELECT 1 FROM character_online_awards WHERE char_id=?", (char_id,)
                ).fetchone():
                    return []
                atype, step, ready_at, completed = self._award_on(conn, char_id, now)
                if completed or atype != award_type or step not in _ONLINE_AWARD_WAIT_SECONDS:
                    return []
                if now < ready_at:
                    # Repeating a 07/15 or 07/16 appends duplicate preview items in Lua.
                    return [] if wire else [self._encode_award_stage(atype, step, ready_at)]
                if self._award_paid(conn, char_id, step):
                    return []
                entry = USER_REWARD_CATALOG[(atype, step)]
                reward_items = _parse_user_reward_items(entry.item_raw)
                changes: dict[str, int] = {}
                if entry.stars_num > 0:
                    changes["cash"] = int(entry.stars_num)
                if entry.diamond_num > 0:
                    changes["unbind"] = int(entry.diamond_num)
                if entry.sapphire_num > 0:
                    changes["bind"] = int(entry.sapphire_num)
                if changes:
                    frames.append(
                        self._wallet_frame(
                            conn,
                            account,
                            char_id,
                            changes,
                            f"online_award_{char_id}_type{atype}_step{step}",
                            f"user reward type {atype} step {step}",
                        )
                    )
                for item in reward_items:
                    frames.append(self._grant_guide_item(conn, char_id, item, now))
                next_step = step + 1
                done = next_step not in _ONLINE_AWARD_WAIT_SECONDS
                next_ready = now + _ONLINE_AWARD_WAIT_SECONDS.get(next_step, 0)
                conn.execute(
                    "UPDATE character_online_awards SET current_step=?,next_ready_sec=?,completed=?,updated_at=? "
                    "WHERE char_id=?", (next_step, next_ready, int(done), now, char_id),
                )
                frames.append(encode_online_award_hide(atype))
                if not done:
                    frames.append(self._encode_award_stage(atype, next_step, next_ready))
        except _GuideBagFull:
            return [ChatSystemMessage("背包已满，请腾出空位后再领取奖励。").encode()]
        return frames

    # ------------------------------------------------------------------
    # 4. Arsenal Profession Challenge (C2S 07/3f -> S2C 07/3e, 07/40, 07/41)
    # ------------------------------------------------------------------
    def get_arsenal_state(self, char_id: int) -> tuple[int, list[int]]:
        today = self._today()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT remaining_times, unlocked_json, updated_day FROM character_arsenal_progress WHERE char_id=?",
                (int(char_id),),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO character_arsenal_progress(char_id, remaining_times, unlocked_json, updated_day) "
                    "VALUES (?, ?, '[]', ?)",
                    (int(char_id), DAILY_ARSENAL_CHALLENGE_LIMIT, today),
                )
                return DAILY_ARSENAL_CHALLENGE_LIMIT, []
            rem, unlocked_raw, day = int(row[0]), row[1], str(row[2])
            unlocked = [int(x) for x in json.loads(unlocked_raw)]
            if day != today:
                rem = DAILY_ARSENAL_CHALLENGE_LIMIT
                conn.execute(
                    "UPDATE character_arsenal_progress SET remaining_times=?, updated_day=? WHERE char_id=?",
                    (rem, today, int(char_id)),
                )
            return rem, unlocked

    def challenge_arsenal_profession(self, char_id: int, profession_id: int) -> list[bytes]:
        pid = int(profession_id) & 0xFF
        if pid == 0:
            return []
        rem, unlocked = self.get_arsenal_state(char_id)
        if rem <= 0:
            return [encode_arsenal_remaining_times(0)]
        rem = max(0, rem - 1)
        if pid not in unlocked:
            unlocked.append(pid)
            unlocked.sort()
        with self._conn() as conn:
            conn.execute(
                "UPDATE character_arsenal_progress SET remaining_times=?, unlocked_json=?, updated_day=? WHERE char_id=?",
                (rem, json.dumps(unlocked), self._today(), int(char_id)),
            )
        return [encode_arsenal_challenge_success(pid), encode_arsenal_remaining_times(rem)]

    # ------------------------------------------------------------------
    # 5. Newbie Guide (Guide.tbl32, C2S 07/67 -> S2C 07/66, 07/69)
    # ------------------------------------------------------------------
    def get_guide_state(self, char_id: int) -> tuple[list[int], bool]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT steps_json, finished FROM character_guide_progress WHERE char_id=?",
                (int(char_id),),
            ).fetchone()
        if row is None:
            return [], False
        return [int(x) for x in json.loads(row[0])], bool(row[1])

    def _wallet_frame(self, conn, account, char_id, changes, op, reason):
        receipt = self.wallet_store.apply_in_transaction(
            conn, account, changes, operation_id=op, reason=reason, expected_char_id=char_id
        )
        balance = receipt.balance
        return encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind)

    @staticmethod
    def _grant_guide_item(conn, char_id, item, now):
        item_id, qty, bound, duration = item
        expires = now + duration if duration else 0
        cap = LocalItemService._bag_capacity_on(conn, char_id, 1, now)
        rows = conn.execute(
            "SELECT slot,instance_id,item_id,quantity,bound,expires_at FROM character_inventory "
            "WHERE char_id=? AND bag_id=1 ORDER BY slot", (char_id,)
        ).fetchall()
        for slot, iid, bid, count, bind, expiry in rows:
            if (slot < cap and (bid, bind, expiry) == (item_id, bound, expires)
                    and count + qty <= _max_stack_for(item_id)):
                conn.execute("UPDATE character_inventory SET quantity=? WHERE instance_id=?", (count+qty, iid))
                return encode_update_item_num(iid, count+qty)
        used = {r[0] for r in rows}
        slot = next((i for i in range(cap) if i not in used), None)
        if slot is None:
            raise _GuideBagFull()
        cur = conn.execute(
            "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
            "VALUES (?,1,?,?,?,?,?,?)", (char_id, slot, item_id, qty, bound, expires, _utc_now())
        )
        return encode_add_item(_make_wire_item(cur.lastrowid, item_id, 1, slot, qty, bool(bound), expires, now))

    def complete_guide_step(self, account: str | None, char_id: int, step_id: int) -> list[bytes]:
        sid = int(step_id)
        if sid not in NATIVE_GUIDE_REWARDS and sid != 101:
            return []
        try:
            with self._conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT steps_json,finished FROM character_guide_progress WHERE char_id=?",
                                   (char_id,)).fetchone()
                steps, finished = (json.loads(row[0]), bool(row[1])) if row else ([], False)
                frames = []
                if sid not in steps:
                    amount, _, items = NATIVE_GUIDE_REWARDS.get(sid, (0, 0, ()))
                    now = int(time.time())
                    if amount or items:
                        if self.wallet_store is None or account is None:
                            return []
                        if amount:
                            currency = Currency.NAMES[GUIDE_REWARD_CATALOG[sid].money_type]
                            frames.append(self._wallet_frame(conn, account, char_id, {currency: amount},
                                          f"guide_reward_{char_id}_step{sid}", f"guide step {sid} reward"))
                        for item in items:
                            frames.append(self._grant_guide_item(conn, char_id, item, now))
                    steps.append(sid)
                    steps.sort()
                    finished = finished or sid == MAX_GUIDE_STEP
                    conn.execute(
                        "INSERT INTO character_guide_progress(char_id,steps_json,finished,updated_at) "
                        "VALUES (?,?,?,?) ON CONFLICT(char_id) DO UPDATE SET steps_json=excluded.steps_json,"
                        "finished=excluded.finished, updated_at=excluded.updated_at",
                        (char_id, json.dumps(steps), int(finished), now),
                    )
                frames.append(encode_guide_completed_steps(steps))
                if finished:
                    frames.append(encode_guide_finished())
                return frames
        except _GuideBagFull:
            return [ChatSystemMessage("\u80cc\u5305\u5df2\u6ee1\uff0c\u8bf7\u817e\u51fa\u7a7a\u4f4d\u540e\u91cd\u8bd5\u3002").encode()]

    # ------------------------------------------------------------------
    # 6. PassiveSkillBinary (Unified with PassiveSkillTreeService)
    # ------------------------------------------------------------------
    def get_passive_skills(self, char_id: int, *, level: int = 1, vip_level: int = 0) -> PassiveSkillBinaryProto:
        """Read canonical passive skills unified with ``PassiveSkillTreeService``.

        Uses ``CharacterLevel`` (all 89 rows have ``rewardTalentPointNum = 0``) and
        ``VipLevel.addTalentPoint`` for unpersisted defaults instead of fabricating points.
        """
        return self._passive_store.get_proto(
            char_id,
            level=level,
            vip_level=vip_level,
            default_plan_count=1,
        )

    def save_passive_skills(self, char_id: int, binary: PassiveSkillBinaryProto) -> PassiveSkillBinaryProto:
        """Atomically persist ``PassiveSkillBinaryProto`` to both passive tables."""
        return self._passive_store.save_proto(char_id, binary)

    def switch_passive_skill_plan(
        self,
        char_id: int,
        plan_index: int,
        *,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        """Atomically select an existing passive skill plan without losing unknown IDs or metadata."""
        return self._passive_store.switch_plan(char_id, plan_index, level=level, vip_level=vip_level)

    # ------------------------------------------------------------------
    # 7. GiftBox/Key count & Login snapshot builder
    # ------------------------------------------------------------------
    def count_giftbox_keys(self, char_id: int) -> int:
        with self._conn() as conn:
            tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='character_inventory'"
            ).fetchone()
            if tbl is None:
                return 0
            row = conn.execute(
                "SELECT COALESCE(SUM(quantity), 0) FROM character_inventory "
                "WHERE char_id=? AND item_id IN (9001, 9002, 9003, 9990, 9991, 9992, 9993, 9994, 9995, 9996, 9997, 9998, 9999)",
                (int(char_id),),
            ).fetchone()
            return int(row[0]) if row and row[0] is not None else 0

    def login_sync_frames(
        self, char_id: int, *, level: int = 1, include_system_config: bool = True
    ) -> list[bytes]:
        """Build safe login sync frames for Wave 12 outer-loop features."""
        frames: list[bytes] = []
        if include_system_config:
            frames.append(encode_system_config_s2c(self.get_system_config(char_id)))
        active_label, owned_labels = self.get_nameplates(char_id)
        if owned_labels or active_label:
            frames.append(encode_nameplate_list(active_label, owned_labels))
        award = self.get_online_award_frame(char_id)
        # 07/52 plays the claim animation. A completed login has no button to close.
        if award[1] != 0x52:
            frames.append(award)
        rem, unlocked = self.get_arsenal_state(char_id)
        frames.append(encode_arsenal_snapshot(rem, unlocked))
        steps, finished = self.get_guide_state(char_id)
        if steps:
            frames.append(encode_guide_completed_steps(steps))
        if finished:
            frames.append(encode_guide_finished())
        keys = self.count_giftbox_keys(char_id)
        if keys > 0:
            frames.append(encode_giftbox_key_count(keys))
        return frames

    def handle(
        self,
        account: str | None,
        char_id: int,
        payload: bytes,
        *,
        char_level: int = 1,
    ) -> list[bytes] | None:
        """Dispatch Wave 12 C2S family 0x07 packets."""
        if len(payload) < 2 or payload[0] != FAMILY_CHAR:
            return None
        cmd = payload[1]
        if cmd == 0x0A:
            return self.save_system_config(char_id, payload)
        if cmd == 0x10 and len(payload) == 4:
            label_id = struct.unpack_from("<H", payload, 2)[0]
            return self.buy_nameplate(account, char_id, label_id, char_level=char_level)
        if cmd == 0x11 and len(payload) == 4:
            label_id = struct.unpack_from("<H", payload, 2)[0]
            return self.select_nameplate(char_id, label_id)
        if cmd == 0x3F and len(payload) == 4:
            return self.challenge_arsenal_profession(char_id, payload[2])
        if cmd == 0x51:
            if len(payload) != 3:
                return []
            return self.claim_online_award(account, char_id, payload[2], wire=True)
        if cmd == 0x67 and len(payload) == 3:
            return self.complete_guide_step(account, char_id, payload[2])
        return None
