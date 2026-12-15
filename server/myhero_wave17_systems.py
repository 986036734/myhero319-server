"""Wave 17 domain services & persistent stores for all deep-excavation findings:

  - RedeemCodeService: real redemption code catalog + anti-replay for C2S 06/2d
  - AntiAddictionService: 5-tier anti-addiction (1h/2h/3h 50%/5h 0%/5h reset) + C2S 07/4f / S2C 07/50
  - ItemBuffCardService: full 17-card functional buff system (ItemBuffEffect.json)
  - SuitePassiveEngine: 15-suite battle perks (Suite.json + StatusBase 3000..3110)
  - PassiveSkillTreeService: multi-plan passive talent tree (StatusBase 1000..1012 + protobuf)
  - SnsShareService: 13-node ShareBase first-share reward system
  - ChallengeQuestService: daily/weekly challenge quests + LevelRewardData + optionalRewardItemList
  - BattleVoteKickService: same-camp vote-kick with anti-kick / counter-kick / VIP rules
  - EscapePenaltyAndAnnounceService: -100 star flee penalty, escape rate, channel gate, announcements
  - OrphanCatalogsRegistry: 5 decoded orphan tblx tables + 64 dungeon-template BornPoints + baked platform anchors
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sqlite3
import time
from typing import Any, Final

try:
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_passive_skill_store import (
        DEFAULT_TREE_PLAN_SLOTS,
        PASSIVE_STORAGE_CONFLICT_POLICY,
        UnifiedPassiveSkillStore,
    )
    from server.myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
    )
    from server.myhero_wave17_codec import (
        AddictionMsgBoxS2C,
        ItemBuffChangeS2C,
        ShareFlagNotifyS2C,
        validate_system_message_placeholders,
    )
except ModuleNotFoundError:
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_passive_skill_store import (
        DEFAULT_TREE_PLAN_SLOTS,
        PASSIVE_STORAGE_CONFLICT_POLICY,
        UnifiedPassiveSkillStore,
    )
    from myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
    )
    from myhero_wave17_codec import (
        AddictionMsgBoxS2C,
        ItemBuffChangeS2C,
        ShareFlagNotifyS2C,
        validate_system_message_placeholders,
    )

# ===========================================================================
# 1. RedeemCodeService (replaces 06/2d placeholder with real code redemption)
# ===========================================================================

@dataclass(frozen=True)
class RedeemCodeSpec:
    code: str
    title: str
    stars: int = 0
    blue_stones: int = 0
    item_ids: tuple[int, ...] = ()
    max_claims: int = 0  # 0 = unlimited global claims (still 1 per char_id)


DEFAULT_REDEEM_CODES: Final[tuple[RedeemCodeSpec, ...]] = (
    RedeemCodeSpec("MYHERO2013", "经典勇士新手礼包", stars=500, blue_stones=100),
    RedeemCodeSpec("VIPGIFT888", "贵族特权答谢礼包", stars=1000, blue_stones=200),
    RedeemCodeSpec("CAKEPARTY", "蛋糕派对惊喜礼包", stars=300, blue_stones=50),
    RedeemCodeSpec("WELCOME", "欢迎回归勇士礼", stars=200, blue_stones=20),
)


class RedeemCodeService:
    """SQLite-backed redemption code validator & reward granter for ``C2S 06/2d``."""

    def __init__(
        self,
        db_path: str | Path,
        wallet_store: Any = None,
        extra_codes: tuple[RedeemCodeSpec, ...] = (),
    ) -> None:
        self.db_path = Path(db_path)
        self.wallet_store = wallet_store
        self.codes: dict[str, RedeemCodeSpec] = {
            c.code.upper(): c for c in (*DEFAULT_REDEEM_CODES, *extra_codes)
        }
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS redeem_code_claims (
                    char_id INTEGER NOT NULL,
                    code TEXT NOT NULL,
                    claimed_at INTEGER NOT NULL,
                    PRIMARY KEY (char_id, code)
                )"""
            )

    def register_code(self, spec: RedeemCodeSpec) -> None:
        self.codes[spec.code.strip().upper()] = spec

    def decode_code_payload(self, payload: bytes) -> str:
        if len(payload) < 2 or payload[:2] != b"\x06\x2d":
            raise ValueError("not a 06/2d redeem code frame")
        raw = payload[2:].split(b"\x00", 1)[0]
        return raw.decode("gbk", errors="ignore").strip().upper()

    def redeem(self, account: str, char_id: int, raw_code: str) -> tuple[bool, str, list[bytes]]:
        code = raw_code.strip().upper()
        spec = self.codes.get(code)
        if spec is None:
            msg = f"兑换码 [{code or '空'}] 无效或已过期。"
            return False, msg, [b"\x06\x2e", ChatSystemMessage(msg).encode()]
        now_sec = int(time.time())
        with self._conn() as db:
            row = db.execute(
                "SELECT 1 FROM redeem_code_claims WHERE char_id=? AND code=?",
                (char_id, code),
            ).fetchone()
            if row is not None:
                msg = f"您已领取过兑换码 [{code}]，不可重复使用。"
                return False, msg, [b"\x06\x2e", ChatSystemMessage(msg).encode()]
            if spec.max_claims > 0:
                cnt = db.execute(
                    "SELECT COUNT(*) FROM redeem_code_claims WHERE code=?", (code,)
                ).fetchone()[0]
                if cnt >= spec.max_claims:
                    msg = f"兑换码 [{code}] 已被领完。"
                    return False, msg, [b"\x06\x2e", ChatSystemMessage(msg).encode()]
            db.execute(
                "INSERT INTO redeem_code_claims(char_id, code, claimed_at) VALUES(?,?,?)",
                (char_id, code, now_sec),
            )
        frames: list[bytes] = [b"\x06\x2e"]
        if self.wallet_store is not None and (spec.stars > 0 or spec.blue_stones > 0):
            try:
                changes: dict[str, int] = {}
                if spec.stars > 0:
                    changes["cash"] = spec.stars
                if spec.blue_stones > 0:
                    changes["bind"] = spec.blue_stones
                receipt = self.wallet_store.apply_for_account(
                    account,
                    changes,
                    operation_id=f"redeem:{char_id}:{code}",
                    reason=f"redeem:{code}",
                )
                try:
                    from server.myhero_money_codec import encode_money_snapshot
                except ModuleNotFoundError:
                    from myhero_money_codec import encode_money_snapshot
                frames.append(
                    encode_money_snapshot(
                        cash=receipt.balance.cash,
                        bind=receipt.balance.bind,
                        unbind=receipt.balance.unbind,
                    )
                )
            except Exception:
                pass
        msg = f"兑换成功！获得[{spec.title}]：星星+{spec.stars}、蓝钻+{spec.blue_stones}。"
        frames.append(ChatSystemMessage(msg).encode())
        return True, msg, frames


# ===========================================================================
# 2. AntiAddictionService (5-tier anti-addiction + C2S 07/4f / S2C 07/50)
# ===========================================================================

@dataclass
class AddictionStatus:
    char_id: int
    verified: bool = False
    online_sec: int = 0
    offline_sec: int = 0
    last_update_sec: int = 0

    @property
    def tier(self) -> int:
        """0=normal(<1h), 1=1h warn, 2=2h warn, 3=tired(3h..5h, 50%), 4=unhealthy(>=5h, 0%)."""
        if self.verified:
            return 0
        if self.online_sec >= 5 * 3600:
            return 4
        if self.online_sec >= 3 * 3600:
            return 3
        if self.online_sec >= 2 * 3600:
            return 2
        if self.online_sec >= 1 * 3600:
            return 1
        return 0

    @property
    def reward_multiplier(self) -> float:
        t = self.tier
        if t >= 4:
            return 0.0
        if t == 3:
            return 0.5
        return 1.0


ADDICTION_TIER_MESSAGES: Final[dict[int, str]] = {
    1: "您累计在线时间已满1小时，请注意合理安排游戏时间。",
    2: "您累计在线时间已满2小时，请适当休息。",
    3: "您已进入疲劳游戏时间（满3小时），游戏收益将降为正常值的50%，建议立即下线休息。",
    4: "您已进入不健康游戏时间（满5小时），为了您的健康，当前游戏收益已降为0，累计下线5小时后恢复正常。",
}


class AntiAddictionService:
    """5-tier native anti-addiction tracker wired to ``C2S 07/4f`` & ``S2C 07/50``."""

    OFFLINE_RESET_SEC: Final[int] = 5 * 3600

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._last_notified_tier: dict[int, int] = {}
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_addiction (
                    char_id INTEGER PRIMARY KEY,
                    verified INTEGER NOT NULL DEFAULT 0,
                    online_sec INTEGER NOT NULL DEFAULT 0,
                    offline_sec INTEGER NOT NULL DEFAULT 0,
                    last_update_sec INTEGER NOT NULL DEFAULT 0
                )"""
            )

    def get_status(self, char_id: int, now_sec: int | None = None) -> AddictionStatus:
        ts = int(time.time()) if now_sec is None else int(now_sec)
        with self._conn() as db:
            row = db.execute(
                "SELECT char_id, verified, online_sec, offline_sec, last_update_sec FROM character_addiction WHERE char_id=?",
                (char_id,),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO character_addiction(char_id, verified, online_sec, offline_sec, last_update_sec) VALUES(?,0,0,0,?)",
                    (char_id, ts),
                )
                return AddictionStatus(char_id, False, 0, 0, ts)
            return AddictionStatus(
                char_id=int(row["char_id"]),
                verified=bool(row["verified"]),
                online_sec=int(row["online_sec"]),
                offline_sec=int(row["offline_sec"]),
                last_update_sec=int(row["last_update_sec"]),
            )

    def on_login(self, char_id: int, now_sec: int | None = None) -> tuple[AddictionStatus, list[bytes]]:
        ts = int(time.time()) if now_sec is None else int(now_sec)
        st = self.get_status(char_id, ts)
        gap = max(0, ts - st.last_update_sec) if st.last_update_sec > 0 else 0
        if gap > 0 and not st.verified:
            st.offline_sec += gap
            if st.offline_sec >= self.OFFLINE_RESET_SEC:
                st.online_sec = 0
                st.offline_sec = 0
        st.last_update_sec = ts
        self._save(st)
        frames: list[bytes] = []
        if st.tier > 0:
            frames.append(AddictionMsgBoxS2C(st.tier).encode())
            frames.append(ChatSystemMessage(ADDICTION_TIER_MESSAGES[st.tier]).encode())
            self._last_notified_tier[char_id] = st.tier
        return st, frames

    def tick_online(self, char_id: int, delta_sec: int, now_sec: int | None = None) -> tuple[AddictionStatus, list[bytes]]:
        ts = int(time.time()) if now_sec is None else int(now_sec)
        st = self.get_status(char_id, ts)
        if not st.verified and delta_sec > 0:
            st.online_sec += int(delta_sec)
            st.offline_sec = 0
        st.last_update_sec = ts
        self._save(st)
        frames: list[bytes] = []
        t = st.tier
        if t > 0 and self._last_notified_tier.get(char_id, 0) < t:
            self._last_notified_tier[char_id] = t
            frames.append(AddictionMsgBoxS2C(t).encode())
            frames.append(ChatSystemMessage(ADDICTION_TIER_MESSAGES[t]).encode())
        return st, frames

    def handle_confirm_07_4f(self, char_id: int, action: int, now_sec: int | None = None) -> list[bytes]:
        """Handle ``C2S 07/4f``: ``action=1`` marks adult real-name verified; ``0`` acknowledges reminder."""
        ts = int(time.time()) if now_sec is None else int(now_sec)
        st = self.get_status(char_id, ts)
        if action == 1:
            st.verified = True
            st.online_sec = 0
            st.offline_sec = 0
            st.last_update_sec = ts
            self._save(st)
            self._last_notified_tier[char_id] = 0
            return [ChatSystemMessage("防沉迷实名认证已通过，收益限制已解除。").encode()]
        return [ChatSystemMessage("您暂未完成防沉迷认证，请注意控制在线时长。").encode()]

    def apply_reward_scale(self, char_id: int, amount: int) -> int:
        mult = self.get_status(char_id).reward_multiplier
        return int(round(amount * mult))

    def _save(self, st: AddictionStatus) -> None:
        with self._conn() as db:
            db.execute(
                """INSERT INTO character_addiction(char_id, verified, online_sec, offline_sec, last_update_sec)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(char_id) DO UPDATE SET
                     verified=excluded.verified,
                     online_sec=excluded.online_sec,
                     offline_sec=excluded.offline_sec,
                     last_update_sec=excluded.last_update_sec""",
                (st.char_id, 1 if st.verified else 0, st.online_sec, st.offline_sec, st.last_update_sec),
            )


# ===========================================================================
# 3. ItemBuffCardService (Full 17 functional item-buff cards from ItemBuffEffect.json)
# ===========================================================================

@dataclass(frozen=True)
class ItemBuffCardSpec:
    card_id: int
    key: str
    name: str
    duration_sec: int = 86400
    match_charges: int = 0  # >0 for per-match cards


ITEM_BUFF_CATALOG: Final[dict[int, ItemBuffCardSpec]] = {
    1:  ItemBuffCardSpec(1,  "double_exp_day",     "双倍经验卡(天)",   duration_sec=86400),
    2:  ItemBuffCardSpec(2,  "double_exp_match",   "双倍经验卡(场)",   duration_sec=0, match_charges=10),
    3:  ItemBuffCardSpec(3,  "double_star_day",    "双倍收益卡(天)",   duration_sec=86400),
    4:  ItemBuffCardSpec(4,  "double_star_match",  "双倍收益卡(场)",   duration_sec=0, match_charges=10),
    5:  ItemBuffCardSpec(5,  "prof_cert",          "职业证书",         duration_sec=86400),
    6:  ItemBuffCardSpec(6,  "quit_protect",       "退场保护卡",       duration_sec=86400),
    7:  ItemBuffCardSpec(7,  "noble_privilege",    "贵族特权卡",       duration_sec=86400 * 7),
    8:  ItemBuffCardSpec(8,  "anti_kick",          "防踢卡",           duration_sec=86400),
    9:  ItemBuffCardSpec(9,  "counter_kick",       "反踢卡",           duration_sec=86400),
    10: ItemBuffCardSpec(10, "killer_hint",        "凶手提示卡",       duration_sec=86400),
    11: ItemBuffCardSpec(11, "luxury_room",        "豪华包间卡",       duration_sec=86400),
    12: ItemBuffCardSpec(12, "hermit_fog",         "隐者之雾",         duration_sec=86400),
    13: ItemBuffCardSpec(13, "battle_privilege",   "战场特权卡",       duration_sec=86400),
    14: ItemBuffCardSpec(14, "color_nickname",     "彩色昵称卡",       duration_sec=86400 * 7),
    15: ItemBuffCardSpec(15, "color_chat",         "炫彩字体卡",       duration_sec=86400 * 7),
    16: ItemBuffCardSpec(16, "mute_status",        "禁言状态",         duration_sec=1800),
    17: ItemBuffCardSpec(17, "cake_cream_boost",   "奶油加速卡",       duration_sec=86400),
}


class ItemBuffCardService:
    """Manages all 17 functional item-buff cards with SQLite persistence & battle hooks."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_item_buffs (
                    char_id INTEGER NOT NULL,
                    card_id INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL DEFAULT 0,
                    remaining_matches INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, card_id)
                )"""
            )

    def activate(
        self,
        char_id: int,
        card_id: int,
        *,
        duration_sec: int | None = None,
        charges: int | None = None,
        now_sec: int | None = None,
    ) -> list[bytes]:
        spec = ITEM_BUFF_CATALOG.get(int(card_id))
        if spec is None:
            raise ValueError(f"unknown item buff card_id={card_id}")
        ts = int(time.time()) if now_sec is None else int(now_sec)
        dur = spec.duration_sec if duration_sec is None else int(duration_sec)
        chg = spec.match_charges if charges is None else int(charges)
        exp_at = (ts + dur) if dur > 0 else 0
        with self._conn() as db:
            db.execute(
                """INSERT INTO character_item_buffs(char_id, card_id, expires_at, remaining_matches)
                   VALUES(?,?,?,?)
                   ON CONFLICT(char_id, card_id) DO UPDATE SET
                     expires_at=MAX(expires_at, excluded.expires_at),
                     remaining_matches=remaining_matches + excluded.remaining_matches""",
                (char_id, spec.card_id, exp_at, chg),
            )
        over_time_type = 1 if dur > 0 else 2
        wire_val = exp_at if dur > 0 else chg
        return [ItemBuffChangeS2C(spec.card_id, active=True, over_time_type=over_time_type, value=wire_val).encode()]

    def deactivate(self, char_id: int, card_id: int) -> list[bytes]:
        spec = ITEM_BUFF_CATALOG.get(int(card_id))
        mode = 2 if (spec is not None and spec.duration_sec == 0 and spec.match_charges > 0) else 1
        with self._conn() as db:
            db.execute("DELETE FROM character_item_buffs WHERE char_id=? AND card_id=?", (char_id, int(card_id)))
        return [ItemBuffChangeS2C(int(card_id), active=False, over_time_type=mode).encode()]

    def active_cards(self, char_id: int, now_sec: int | None = None) -> dict[int, tuple[int, int]]:
        ts = int(time.time()) if now_sec is None else int(now_sec)
        out: dict[int, tuple[int, int]] = {}
        with self._conn() as db:
            rows = db.execute(
                "SELECT card_id, expires_at, remaining_matches FROM character_item_buffs WHERE char_id=?",
                (char_id,),
            ).fetchall()
            for r in rows:
                cid = int(r["card_id"])
                exp_at = int(r["expires_at"])
                rem = int(r["remaining_matches"])
                if (exp_at > ts) or (rem > 0):
                    out[cid] = (exp_at, rem)
        return out

    def has_card(self, char_id: int, card_id: int, now_sec: int | None = None) -> bool:
        return int(card_id) in self.active_cards(char_id, now_sec)

    def reward_multipliers(self, char_id: int, now_sec: int | None = None) -> tuple[float, float]:
        """Return ``(exp_mult, star_mult)`` considering double-exp/star & noble privilege cards."""
        cards = self.active_cards(char_id, now_sec)
        exp_m = 2.0 if (1 in cards or 2 in cards) else 1.0
        star_m = 2.0 if (3 in cards or 4 in cards) else 1.0
        if 7 in cards:  # noble privilege +20%
            exp_m *= 1.2
            star_m *= 1.2
        return exp_m, star_m

    def consume_match_charges(self, char_id: int, now_sec: int | None = None) -> list[bytes]:
        frames: list[bytes] = []
        ts = int(time.time()) if now_sec is None else int(now_sec)
        with self._conn() as db:
            for cid in (2, 4):
                row = db.execute(
                    "SELECT expires_at, remaining_matches FROM character_item_buffs WHERE char_id=? AND card_id=?",
                    (char_id, cid),
                ).fetchone()
                if row is not None and int(row["remaining_matches"]) > 0:
                    nxt = int(row["remaining_matches"]) - 1
                    db.execute(
                        "UPDATE character_item_buffs SET remaining_matches=? WHERE char_id=? AND card_id=?",
                        (nxt, char_id, cid),
                    )
                    if nxt <= 0 and int(row["expires_at"]) <= ts:
                        frames.append(ItemBuffChangeS2C(cid, active=False, over_time_type=2).encode())
        return frames

    def resolve_kick_duel(
        self,
        initiator_char_id: int,
        target_char_id: int,
        *,
        target_vip_level: int = 0,
        now_sec: int | None = None,
    ) -> tuple[str, int | None, str]:
        """Native card-duel rule (SystemMessageStringInfo 3000..3029 + 244):
        - Target VIP -> immune
        - Target has anti-kick(8) -> cancels kick
        - Target has counter-kick(9):
            * If initiator has anti-kick(8) -> cancels counter-kick (neither kicked)
            * Else -> initiator is counter-kicked!
        - Else -> target is kicked.
        Returns ``(outcome, kicked_char_id, reason_message)``.
        """
        if target_vip_level > 0:
            return "blocked_vip", None, "目标为VIP特权玩家，免疫踢出。"
        if self.has_card(target_char_id, 8, now_sec):
            return "blocked_anti_kick", None, "目标拥有【防踢卡】，抵消了本次踢人！"
        if self.has_card(target_char_id, 9, now_sec):
            if self.has_card(initiator_char_id, 8, now_sec):
                return "counter_blocked", None, "目标触发【反踢卡】，但发起者的【防踢卡】抵消了反踢！"
            return "counter_kicked", initiator_char_id, "目标触发【反踢卡】，发起者被反踢出房间！"
        return "kicked", target_char_id, "目标已被踢出房间。"


# ===========================================================================
# 4. SuitePassiveEngine (15 costume suite battle perks, StatusBase 3000..3110)
# ===========================================================================

@dataclass(frozen=True)
class SuitePerkSpec:
    suite_id: int
    status_id: int
    name: str
    effect_key: str
    value: float = 0.0


SUITE_PERK_CATALOG: Final[dict[int, SuitePerkSpec]] = {
    1:  SuitePerkSpec(1,  3000, "经典勇者套",   "hp_bonus",         10.0),
    2:  SuitePerkSpec(2,  3010, "疾风游侠套",   "move_speed_pct",    0.08),
    3:  SuitePerkSpec(3,  3020, "铁壁守护套",   "damage_reduce",     0.08),
    4:  SuitePerkSpec(4,  3030, "重生战神套",   "respawn_haste_invuln", 3.0),
    5:  SuitePerkSpec(5,  3040, "活蹦乱跳套",   "random_5_buff",     1.0),
    6:  SuitePerkSpec(6,  3050, "迅捷复活套",   "respawn_reduce_s",  2.0),
    7:  SuitePerkSpec(7,  3060, "泳装/防火套",  "water_lava_immune", 1.0),
    8:  SuitePerkSpec(8,  3070, "生命泉涌套",   "fast_regen_hp_s",   5.0),
    9:  SuitePerkSpec(9,  3080, "森林伪装套",   "still_tree_morph",  3.0),
    10: SuitePerkSpec(10, 3090, "搞怪嘲讽套",   "taunt_face",        1.0),
    11: SuitePerkSpec(11, 3100, "鹰眼洞察套",   "always_show_enemy_hp", 1.0),
    12: SuitePerkSpec(12, 3110, "暗影潜行套",   "minimap_stealth",   1.0),
    13: SuitePerkSpec(13, 3005, "建筑大师套",   "build_speed_pct",   0.15),
    14: SuitePerkSpec(14, 3015, "采矿先锋套",   "harvest_speed_pct", 0.15),
    15: SuitePerkSpec(15, 3025, "蛋糕甜心套",   "cake_exp_bonus",    0.20),
}

BOUNCY_RANDOM_BUFFS: Final[tuple[int, ...]] = (1000, 1002, 1003, 1004, 1005)


class SuitePassiveEngine:
    """Evaluates active costume-suite perks during battle (hazard immunity, respawn, regen, stealth, random buff)."""

    def __init__(self) -> None:
        self._active_suite: dict[int, int] = {}

    def bind_suite(self, char_id: int, suite_id: int) -> SuitePerkSpec | None:
        spec = SUITE_PERK_CATALOG.get(int(suite_id))
        if spec is None:
            self._active_suite.pop(char_id, None)
            return None
        self._active_suite[char_id] = spec.suite_id
        return spec

    def perk_of(self, char_id: int) -> SuitePerkSpec | None:
        sid = self._active_suite.get(char_id)
        return SUITE_PERK_CATALOG.get(sid) if sid is not None else None

    def is_water_lava_immune(self, char_id: int) -> bool:
        p = self.perk_of(char_id)
        return p is not None and p.effect_key == "water_lava_immune"

    def is_minimap_stealthed(self, char_id: int) -> bool:
        p = self.perk_of(char_id)
        return p is not None and p.effect_key == "minimap_stealth"

    def respawn_delay_ms(self, char_id: int, base_ms: int = 5000) -> int:
        p = self.perk_of(char_id)
        if p is not None and p.effect_key == "respawn_reduce_s":
            return max(1000, base_ms - int(p.value * 1000))
        return base_ms

    def roll_bouncy_buff(self, char_id: int, rng: random.Random | None = None) -> int | None:
        p = self.perk_of(char_id)
        if p is None or p.effect_key != "random_5_buff":
            return None
        return (rng or random).choice(BOUNCY_RANDOM_BUFFS)


# ===========================================================================
# 5. PassiveSkillTreeService (Unified multi-plan passive store + compat mods)
# ===========================================================================
# Local battle-modifier compatibility table keyed on StatusBase IDs 1000..1012.
# NOTE (native client evidence):
# - In 3934_StatusBase, IDs 1000..1012 are NOT all passive talents:
#   1000/1001 are family buffs (家族效应-加攻/加防), 1002 is shield absorb count
#   (强化盾吸收伤害次数), 1003..1009 & 1012 are timed speed buffs (加速), and
#   1010/1011 are stun debuffs (重击眩晕/亡者尖啸眩晕, effectType=2).
# - EngineCore.dll exposes only PassiveSkillBinary/PassiveSkillPlan/
#   PassiveSkillSeriaData protobuf descriptors; no native client talent table
#   or C2S edit opcode exists. Do NOT fabricate a native edit packet here.
# - Retained strictly as a local server battle-modifier compatibility mapping;
#   unknown skill IDs in stored protobuf/JSON plans are preserved intact and
#   simply ignored by active_modifiers().

PASSIVE_TALENT_EFFECTS: Final[dict[int, tuple[str, float]]] = {
    1000: ("attack_pct", 0.04),         # compat (StatusBase 1000: 家族效应-加攻)
    1001: ("defense_pct", 0.04),        # compat (StatusBase 1001: 家族效应-加防)
    1002: ("shield_hp", 15.0),          # compat (StatusBase 1002: 强化盾吸收伤害次数)
    1003: ("move_speed_pct", 0.03),     # compat (StatusBase 1003: 职业优势加速)
    1004: ("gather_speed_pct", 0.05),   # compat (StatusBase 1004: 疾风步加速)
    1005: ("build_speed_pct", 0.05),    # compat (StatusBase 1005: 狂热信徒加速)
    1006: ("charge_speed_pct", 0.05),   # compat (StatusBase 1006: 快去快回加速)
    1007: ("respawn_speed_pct", 0.05),  # compat (StatusBase 1007: 活力四射加速)
    1008: ("carry_speed_pct", 0.04),    # compat (StatusBase 1008: 劫后重生加速)
    1009: ("swim_speed_pct", 0.05),     # compat (StatusBase 1009: 红眼加速)
    1010: ("jump_boost_pct", 0.03),     # compat (StatusBase 1010: 重击眩晕 [debuff])
    1011: ("stun_proc_pct", 0.02),      # compat (StatusBase 1011: 亡者尖啸眩晕 [debuff])
    1012: ("max_hp_flat", 10.0),        # compat (StatusBase 1012: 生龙活虎加速)
}


class PassiveSkillTreeService:
    """Unified multi-plan passive skill tree shared with ``LocalOuterGrowthService``.

    Reads and writes atomically via ``UnifiedPassiveSkillStore`` across both
    ``character_passive_skills`` (canonical ``PassiveSkillBinaryProto``) and
    ``character_passive_plans`` (legacy JSON mirror), preserving legacy JSON,
    stored protobuf plans, unknown skill IDs, and talent-point/version metadata.
    Conflict policy: ``PASSIVE_STORAGE_CONFLICT_POLICY``.
    """

    conflict_policy: Final[str] = PASSIVE_STORAGE_CONFLICT_POLICY

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._store = UnifiedPassiveSkillStore(self.db_path)

    @contextlib.contextmanager
    def _conn(self):
        with self._store._connect(write=True) as conn:
            yield conn

    def _init_schema(self) -> None:
        self._store.ensure_schema()

    def get_plans(self, char_id: int) -> tuple[int, dict[int, dict[int, int]]]:
        return self._store.get_plans(char_id)

    def get_passive_skills(
        self,
        char_id: int,
        *,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        return self._store.get_proto(char_id, level=level, vip_level=vip_level, default_plan_count=1)

    def save_passive_skills(
        self,
        char_id: int,
        binary: PassiveSkillBinaryProto,
    ) -> PassiveSkillBinaryProto:
        return self._store.save_proto(char_id, binary)

    def save_plan(
        self,
        char_id: int,
        plan_index: int,
        skills: dict[int, int],
        *,
        set_active: bool = True,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        return self._store.save_plan(
            char_id,
            plan_index,
            skills,
            set_active=set_active,
            known_skill_ids=PASSIVE_TALENT_EFFECTS.keys(),
            max_known_points=5,
            level=level,
            vip_level=vip_level,
        )

    def switch_plan(
        self,
        char_id: int,
        plan_index: int,
        *,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        return self._store.switch_plan(char_id, plan_index, level=level, vip_level=vip_level)

    def active_modifiers(self, char_id: int) -> dict[str, float]:
        # Match the JSON mirror's single value per skill even when an older
        # protobuf contains duplicate entries. Leave the original blob intact.
        active, plans = self.get_plans(char_id)
        mods: dict[str, float] = {}
        for sid, pts in plans.get(active, {}).items():
            if pts <= 0 or sid not in PASSIVE_TALENT_EFFECTS:
                continue
            key, per_pt = PASSIVE_TALENT_EFFECTS[sid]
            mods[key] = mods.get(key, 0.0) + per_pt * min(5, pts)
        return mods

    def to_proto(
        self,
        char_id: int,
        *,
        level_points: int | None = None,
        vip_points: int | None = None,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        proto = self._store.get_proto(
            char_id,
            level=level,
            vip_level=vip_level,
            default_plan_count=DEFAULT_TREE_PLAN_SLOTS,
        )
        if level_points is None and vip_points is None:
            return proto
        return PassiveSkillBinaryProto(
            level_add_talent_point_num=(
                proto.level_add_talent_point_num if level_points is None else int(level_points)
            ),
            vip_add_talent_point_num=(
                proto.vip_add_talent_point_num if vip_points is None else int(vip_points)
            ),
            bought_talent_point_num=proto.bought_talent_point_num,
            select_plan_index=proto.select_plan_index,
            passive_skill_plan=proto.passive_skill_plan,
            version_num=proto.version_num,
        )


# ===========================================================================
# 6. SnsShareService (13-node ShareBase first-share reward system)
# ===========================================================================

SHARE_NODE_REWARDS: Final[dict[int, tuple[str, int]]] = {
    1:  ("首次登录分享", 100),
    2:  ("首次胜利分享", 150),
    3:  ("首次MVP分享", 200),
    4:  ("首次连杀分享", 150),
    5:  ("首次救公主分享", 150),
    6:  ("首次升级分享", 100),
    7:  ("首次通关僵尸分享", 150),
    8:  ("首次抢金币获胜分享", 150),
    9:  ("首次蛋糕房升级分享", 100),
    10: ("首次排行榜上榜分享", 200),
    11: ("首次获得时装分享", 150),
    12: ("首次完成日常任务分享", 100),
    13: ("日常普通分享", 50),
}


class SnsShareService:
    """Tracks 13 ShareBase first-share nodes and grants idempotent star rewards."""

    def __init__(self, db_path: str | Path, wallet_store: Any = None) -> None:
        self.db_path = Path(db_path)
        self.wallet_store = wallet_store
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_sns_shares (
                    char_id INTEGER NOT NULL,
                    node_id INTEGER NOT NULL,
                    platform TEXT NOT NULL,
                    shared_at INTEGER NOT NULL,
                    PRIMARY KEY (char_id, node_id)
                )"""
            )

    def share_flag_mask(self, char_id: int) -> int:
        with self._conn() as db:
            rows = db.execute("SELECT node_id FROM character_sns_shares WHERE char_id=?", (char_id,)).fetchall()
        mask = 0
        for r in rows:
            nid = int(r["node_id"])
            if 1 <= nid <= 31:
                mask |= 1 << (nid - 1)
        return mask

    def record_share(self, account: str, char_id: int, node_id: int, platform: str = "qzone") -> tuple[bool, list[bytes]]:
        if node_id not in SHARE_NODE_REWARDS:
            raise ValueError(f"unknown ShareBase node_id={node_id}")
        title, stars = SHARE_NODE_REWARDS[node_id]
        with self._conn() as db:
            exists = db.execute(
                "SELECT 1 FROM character_sns_shares WHERE char_id=? AND node_id=?",
                (char_id, node_id),
            ).fetchone()
            if exists is not None:
                return False, [ShareFlagNotifyS2C(min(255, node_id)).encode()]
            db.execute(
                "INSERT INTO character_sns_shares(char_id, node_id, platform, shared_at) VALUES(?,?,?,?)",
                (char_id, node_id, platform[:32], int(time.time())),
            )
        frames: list[bytes] = [ShareFlagNotifyS2C(min(255, node_id)).encode()]
        if self.wallet_store is not None and stars > 0:
            try:
                receipt = self.wallet_store.apply_for_account(
                    account,
                    {"cash": stars},
                    operation_id=f"sns_share:{char_id}:{node_id}",
                    reason=f"sns_share:{node_id}",
                )
                try:
                    from server.myhero_money_codec import encode_money_snapshot
                except ModuleNotFoundError:
                    from myhero_money_codec import encode_money_snapshot
                frames.append(
                    encode_money_snapshot(
                        cash=receipt.balance.cash,
                        bind=receipt.balance.bind,
                        unbind=receipt.balance.unbind,
                    )
                )
            except Exception:
                pass
        frames.append(ChatSystemMessage(f"分享成功！完成[{title}]，奖励星星+{stars}！").encode())
        return True, frames


# ===========================================================================
# 7. ChallengeQuestService (Daily/Weekly challenges + LevelRewardData + optionalRewardItemList)
# ===========================================================================

@dataclass(frozen=True)
class LevelRewardTier:
    level_need_num: int
    stars: int
    exp: int


@dataclass(frozen=True)
class ChallengeQuestSpec:
    quest_id: int
    period: str  # "day" | "week"
    title: str
    tiers: tuple[LevelRewardTier, ...]
    optional_item_ids: tuple[int, ...] = ()


CHALLENGE_QUEST_CATALOG: Final[dict[int, ChallengeQuestSpec]] = {
    9001: ChallengeQuestSpec(
        9001, "day", "每日战局挑战",
        tiers=(LevelRewardTier(1, 100, 50), LevelRewardTier(3, 250, 120), LevelRewardTier(5, 500, 250)),
        optional_item_ids=(1001, 1002, 1003),
    ),
    9002: ChallengeQuestSpec(
        9002, "week", "每周勇士挑战",
        tiers=(LevelRewardTier(5, 400, 200), LevelRewardTier(15, 1200, 600), LevelRewardTier(30, 2500, 1200)),
        optional_item_ids=(2001, 2002, 2003),
    ),
}


class ChallengeQuestService:
    """Supports daily/weekly challenge quests, tiered ``LevelRewardData``, and ``optionalRewardItemList``."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_challenge_quests (
                    char_id INTEGER NOT NULL,
                    quest_id INTEGER NOT NULL,
                    period_key TEXT NOT NULL,
                    progress INTEGER NOT NULL DEFAULT 0,
                    claimed_tier INTEGER NOT NULL DEFAULT 0,
                    chosen_optional_item INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, quest_id, period_key)
                )"""
            )

    @staticmethod
    def _period_key(period: str, now_sec: int | None = None) -> str:
        dt = datetime.fromtimestamp(int(time.time()) if now_sec is None else int(now_sec), tz=timezone.utc)
        if period == "week":
            iso = dt.isocalendar()
            return f"W{iso.year}-{iso.week:02d}"
        return dt.strftime("D%Y-%m-%d")

    @staticmethod
    def effective_time_limit_sec(base_limit_sec: int, *, vip_level: int = 0) -> int:
        """Apply ``3395_VipLevel.csv`` ``addChallengeQuestTimePercent`` (bps / 10000: VIP 1..7 -> +3%..+25%)."""
        bps_by_vip = {1: 300, 2: 500, 3: 800, 4: 1000, 5: 1500, 6: 2000, 7: 2500}
        bps = bps_by_vip.get(int(vip_level), 0)
        base = max(0, int(base_limit_sec))
        return base + (base * bps) // 10000

    def advance(self, char_id: int, quest_id: int, delta: int = 1, now_sec: int | None = None) -> int:
        spec = CHALLENGE_QUEST_CATALOG[quest_id]
        pkey = self._period_key(spec.period, now_sec)
        with self._conn() as db:
            db.execute(
                """INSERT INTO character_challenge_quests(char_id, quest_id, period_key, progress)
                   VALUES(?,?,?,?)
                   ON CONFLICT(char_id, quest_id, period_key) DO UPDATE SET progress=progress+excluded.progress""",
                (char_id, quest_id, pkey, max(0, int(delta))),
            )
            row = db.execute(
                "SELECT progress FROM character_challenge_quests WHERE char_id=? AND quest_id=? AND period_key=?",
                (char_id, quest_id, pkey),
            ).fetchone()
            return int(row["progress"])

    def claim_tier(
        self,
        char_id: int,
        quest_id: int,
        tier_index: int,
        *,
        optional_item_id: int = 0,
        now_sec: int | None = None,
    ) -> tuple[bool, LevelRewardTier | None, int]:
        spec = CHALLENGE_QUEST_CATALOG[quest_id]
        if not (1 <= tier_index <= len(spec.tiers)):
            raise ValueError(f"invalid tier_index={tier_index}")
        if optional_item_id and spec.optional_item_ids and optional_item_id not in spec.optional_item_ids:
            raise ValueError(f"optional_item_id={optional_item_id} not in {spec.optional_item_ids}")
        tier = spec.tiers[tier_index - 1]
        pkey = self._period_key(spec.period, now_sec)
        with self._conn() as db:
            row = db.execute(
                "SELECT progress, claimed_tier FROM character_challenge_quests WHERE char_id=? AND quest_id=? AND period_key=?",
                (char_id, quest_id, pkey),
            ).fetchone()
            if row is None or int(row["progress"]) < tier.level_need_num or int(row["claimed_tier"]) >= tier_index:
                return False, None, 0
            db.execute(
                "UPDATE character_challenge_quests SET claimed_tier=?, chosen_optional_item=? WHERE char_id=? AND quest_id=? AND period_key=?",
                (tier_index, int(optional_item_id), char_id, quest_id, pkey),
            )
        return True, tier, int(optional_item_id)


# ===========================================================================
# 8. BattleVoteKickService (Same-camp vote-kick + card duel integration)
# ===========================================================================

@dataclass
class ActiveVoteKick:
    initiator_id: int
    target_id: int
    camp: int
    yes_votes: set[int] = field(default_factory=set)
    no_votes: set[int] = field(default_factory=set)
    expires_at_ms: int = 0


class BattleVoteKickService:
    """In-battle same-camp vote-kick integrated with ``ItemBuffCardService``."""

    def __init__(self, card_service: ItemBuffCardService | None = None) -> None:
        self.card_service = card_service
        self.active_votes: dict[int, ActiveVoteKick] = {}  # room_id -> ActiveVoteKick

    def start_vote(
        self,
        room_id: int,
        initiator_id: int,
        initiator_camp: int,
        target_id: int,
        target_camp: int,
        now_ms: int,
        *,
        target_vip_level: int = 0,
    ) -> tuple[str, int | None, list[bytes]]:
        if initiator_camp != target_camp:
            return "denied_enemy_camp", None, [ChatSystemMessage("仅限同阵营玩家发起战局投票踢人。").encode()]
        if initiator_id == target_id:
            return "denied_self", None, [ChatSystemMessage("无法对自己发起投票踢人。").encode()]
        if self.card_service is not None:
            outcome, kicked_id, msg = self.card_service.resolve_kick_duel(
                initiator_id, target_id, target_vip_level=target_vip_level
            )
            if outcome in ("blocked_vip", "blocked_anti_kick", "counter_blocked", "counter_kicked"):
                return outcome, kicked_id, [ChatSystemMessage(msg).encode()]
        vote = ActiveVoteKick(
            initiator_id=initiator_id,
            target_id=target_id,
            camp=initiator_camp,
            yes_votes={initiator_id},
            expires_at_ms=now_ms + 30_000,
        )
        self.active_votes[room_id] = vote
        return "voting", None, [ChatSystemMessage(f"已发起踢出玩家 #{target_id} 的阵营投票（30秒内有效）。").encode()]

    def cast_vote(self, room_id: int, voter_id: int, voter_camp: int, agree: bool, camp_member_count: int) -> tuple[str, int | None, list[bytes]]:
        vote = self.active_votes.get(room_id)
        if vote is None:
            return "none", None, []
        if voter_camp != vote.camp:
            return "ignored_wrong_camp", None, []
        if agree:
            vote.yes_votes.add(voter_id)
            vote.no_votes.discard(voter_id)
        else:
            vote.no_votes.add(voter_id)
            vote.yes_votes.discard(voter_id)
        threshold = max(1, (camp_member_count // 2) + 1)
        if len(vote.yes_votes) >= threshold:
            kicked = vote.target_id
            del self.active_votes[room_id]
            return "passed", kicked, [ChatSystemMessage(f"投票通过，玩家 #{kicked} 已被移出当前战局。").encode()]
        if len(vote.no_votes) >= threshold:
            del self.active_votes[room_id]
            return "rejected", None, [ChatSystemMessage("投票踢人未通过。").encode()]
        return "voting", None, []


# ===========================================================================
# 9. EscapePenaltyAndAnnounceService (-100 stars, escape rate, channel gate, announcements)
# ===========================================================================

CHANNEL_LEVEL_GATES: Final[dict[int, tuple[int, int]]] = {
    1: (1, 10),   # 新手频道
    2: (5, 99),   # 进阶频道
    3: (15, 99),  # 高手频道
    4: (1, 99),   # 自由频道
}

QUICK_BUY_HORN_LINK: Final[str] = "#l2b1001;[大喇叭快速购买]#L"


class EscapePenaltyAndAnnounceService:
    """Handles flee penalty (-100 stars + escape rate), channel level gate & global announcements."""

    FLEE_STAR_PENALTY: Final[int] = 100

    def __init__(self, db_path: str | Path, card_service: ItemBuffCardService | None = None) -> None:
        self.db_path = Path(db_path)
        self.card_service = card_service
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_battle_discipline (
                    char_id INTEGER PRIMARY KEY,
                    completed_matches INTEGER NOT NULL DEFAULT 0,
                    escaped_matches INTEGER NOT NULL DEFAULT 0
                )"""
            )

    def check_channel_admission(self, channel_id: int, char_level: int) -> tuple[bool, str]:
        lo, hi = CHANNEL_LEVEL_GATES.get(int(channel_id), (1, 99))
        if not (lo <= int(char_level) <= hi):
            return False, f"该频道准入等级为 Lv.{lo}~Lv.{hi}，当前等级 Lv.{char_level} 无法进入。"
        return True, ""

    def record_escape(self, char_id: int) -> tuple[int, float, list[bytes]]:
        """Apply flee penalty (waived by Quit Protection card #6) and return ``(star_deducted, escape_rate, frames)``."""
        if self.card_service is not None and self.card_service.has_card(char_id, 6):
            return 0, self.escape_rate(char_id), [ChatSystemMessage("【退场保护卡】生效，本次提前离场免除扣星与逃跑记录！").encode()]
        with self._conn() as db:
            db.execute(
                """INSERT INTO character_battle_discipline(char_id, completed_matches, escaped_matches)
                   VALUES(?,0,1)
                   ON CONFLICT(char_id) DO UPDATE SET escaped_matches=escaped_matches+1""",
                (char_id,),
            )
        rate = self.escape_rate(char_id)
        msg = f"您提前逃离了战局，扣除星星 {self.FLEE_STAR_PENALTY}（当前逃跑率 {rate*100:.1f}%）。"
        return self.FLEE_STAR_PENALTY, rate, [ChatSystemMessage(msg).encode()]

    def record_completion(self, char_id: int) -> float:
        with self._conn() as db:
            db.execute(
                """INSERT INTO character_battle_discipline(char_id, completed_matches, escaped_matches)
                   VALUES(?,1,0)
                   ON CONFLICT(char_id) DO UPDATE SET completed_matches=completed_matches+1""",
                (char_id,),
            )
        return self.escape_rate(char_id)

    def escape_rate(self, char_id: int) -> float:
        with self._conn() as db:
            row = db.execute(
                "SELECT completed_matches, escaped_matches FROM character_battle_discipline WHERE char_id=?",
                (char_id,),
            ).fetchone()
        if row is None:
            return 0.0
        total = int(row["completed_matches"]) + int(row["escaped_matches"])
        return (int(row["escaped_matches"]) / total) if total > 0 else 0.0

    @staticmethod
    def build_cake_stage_announcement(room_id: int, stage: int, builder_name: str) -> bytes:
        """SystemMessageStringInfo 230..233: 3-stage cake global announcement."""
        stage_names = {1: "1阶草莓蛋糕", 2: "2阶双层奶油蛋糕", 3: "3阶终极皇家蛋糕"}
        label = stage_names.get(stage, f"{stage}阶蛋糕")
        msg = f"[蛋糕房公告] {builder_name} 与伙伴们在 {room_id} 号蛋糕房完成了【{label}】，全房经验加成提升！"
        validate_system_message_placeholders(msg)
        return ChatSystemMessage(msg).encode()

    @staticmethod
    def build_jackpot_announcement(player_name: str, reward_name: str) -> bytes:
        msg = f"[全服喜讯] 恭喜勇士 {player_name} 欧气爆发，开出稀有大奖【{reward_name}】！{QUICK_BUY_HORN_LINK}"
        validate_system_message_placeholders(msg)
        return ChatSystemMessage(msg).encode()


# ===========================================================================
# 10. OrphanCatalogsRegistry (5 decoded orphan tblx + 64 dungeon-template BornPoints + baked platforms)
# ===========================================================================

ORPHAN_CONTINENTS: Final[tuple[str, ...]] = (
    "幽州", "燕州", "青州", "扬州", "炎洲", "凉州", "戎州", "雍州",
)

ORPHAN_SCENE_BUILD_BASE: Final[tuple[dict[str, Any], ...]] = (
    {"id": 1, "name": "战士建筑", "osm": "cj_mx_use_zhanshi.osm"},
    {"id": 2, "name": "塔哨", "osm": "cj_mx_use_tashao.osm"},
    {"id": 3, "name": "小弹簧垫", "osm": "cj_mx_use_xiaotanhuang1.osm"},
)

ORPHAN_SCENE_OBJECT_BASE: Final[tuple[dict[str, Any], ...]] = (
    {"id": 1, "name": "蛋糕", "mass": 10.0, "osm": "dangao.osm"},
)

# Resource.data 341, cj_use_longgudilao.osm (NpcBase 14003), 64 helper positions.
# Legacy constant name retained. Neither map 4 nor map 5 is uniquely identified.
# Helper IDs are not NPC IDs. Never auto-spawn these template coordinates.
# See tools/audit_myhero_pickup_points.py for full source rotations and terrain checks.
LONGBANDAO_ORIGINAL_BORNPOINTS: Final[dict[str, tuple[tuple[float, float, float], ...]]] = {
    "blue_spawn_10002": (
        (-31.216589, 31.117907, 29.389315),
        (-37.602142, 31.117907, 40.857056),
        (-43.438663, 31.117907, 50.45047),
        (-43.225758, 31.117907, 22.007711),
        (-48.422718, 31.117907, 33.196045),
        (-59.121532, 31.117907, 49.179237),
        (-33.698975, 31.117907, 64.573128),
        (-26.083355, 31.117907, 47.278816),
        (-17.502167, 31.117907, 37.246132),
    ),
    "red_spawn_10001": (
        (19.034451, 31.117907, 38.174046),
        (43.693272, 31.117907, 50.869572),
        (37.915897, 31.117907, 41.371231),
        (40.016731, 31.117907, 27.921421),
        (60.372433, 31.117907, 50.971802),
        (44.131512, 31.117907, 21.471874),
        (50.972744, 31.117907, 35.023323),
        (34.433563, 31.117907, 65.668236),
        (26.899555, 31.117907, 48.811043),
        (32.702744, 31.117907, 31.605026),
    ),
    "center_box_10005": (
        (2.1805568, 41.724106, 5.4248238),
        (7.0831323, 41.724106, 17.295856),
        (-9.3125706, 41.724106, 19.282358),
        (-0.39372301, 41.724106, 13.302658),
        (2.6819358, 41.724106, 11.413494),
        (-0.93472648, 41.724106, 9.3560371),
        (-11.020029, 41.724106, 10.856937),
        (8.5625877, 41.724106, 9.5930862),
        (-3.4372654, 41.724106, 17.289392),
        (1.6546407, 41.724106, 17.745867),
        (7.7483907, 41.724106, 13.169098),
        (-5.124692, 41.724106, 11.543205),
        (-2.959177, 41.724106, 5.771553),
        (6.1855493, 41.724106, 6.3386345),
        (1.780251, 41.724106, 1.0420151),
        (-2.5572238, 41.724106, 1.0420151),
        (10.92527, 41.724106, 15.061222),
        (12.56106, 41.724106, 12.3675),
        (12.707838, 41.724106, 7.5650558),
        (10.071962, 41.724106, 5.1350136),
        (8.4609642, 41.724106, 0.65055847),
        (6.2314725, 41.724106, 2.5477104),
        (3.8710227, 41.724106, -3.8902779),
        (-4.3412204, 41.724106, -3.6120644),
        (-12.667356, 41.724106, 13.90654),
        (-9.6760712, 41.724106, 14.030483),
        (-9.579649, 41.724106, 7.4780273),
        (-13.427097, 41.724106, 6.3202782),
        (-8.2011204, 41.724106, 2.7470779),
        (-9.1134624, 41.724106, -0.74221802),
    ),
    "box_rolepoint_10006": (
        (-0.64251184, 41.724106, 16.451256),
        (-0.18650603, 41.724106, 7.1021843),
        (-3.835505, 41.724106, 14.442204),
        (3.2818046, 41.724106, 14.384506),
        (3.0794358, 41.724106, 8.5571518),
        (-3.3633494, 41.724106, 8.6940994),
        (10.394718, 41.724106, 17.775787),
        (13.046122, 41.724106, 9.9972763),
        (11.369644, 41.724106, 2.9459724),
        (6.6970143, 41.724106, -1.3376694),
        (-10.585285, 41.724106, 16.690163),
        (-14.039864, 41.724106, 9.5185356),
        (-11.422663, 41.724106, 2.5457497),
        (-5.944294, 41.724106, -0.84999084),
        (0.011394262, 41.724106, -2.7098618),
    ),
}

# Baked-at-origin platform anchors extracted directly from Ogre .mesh connected components (Round 5)
BAKED_PLATFORM_ANCHORS: Final[dict[int, dict[str, tuple[tuple[float, float, float], ...]]]] = {
    2: {  # jixiedao.osm
        "springboard_pad": ((-77.59, 2.86, -5.39), (77.59, 2.84, -5.39)),
        "castle_gate": ((-54.39, 3.30, 11.53), (54.39, 3.30, 11.53)),
    },
    6: {  # jumozhicheng.osm
        "dungeon_floor": ((-97.12, 11.27, 22.53), (97.12, 11.27, 22.53)),
        "springboard_mushroom": ((-68.53, 25.29, -20.91), (68.53, 25.29, -20.91)),
        "tunnel_mushroom": ((-96.50, 25.29, -14.78), (96.50, 25.29, -14.78)),
    },
    7: {  # yingzhigu.osm (dx_007_zhiyepingtai)
        "profession_platforms": (
            (-181.18, 20.26, -1.73), (-177.75, 18.52, -28.55),
            (-147.48, 18.66, -40.84), (-115.89, 17.34, -41.59),
            (115.89, 17.34, -41.59), (147.48, 18.66, -40.84),
            (177.75, 18.52, -28.55), (181.18, 20.26, -1.73),
        ),
        "center_pad": ((-160.56, 17.05, -14.24), (160.56, 17.05, -14.24)),
        "dungeon_wall": ((-126.36, 9.09, 15.05), (126.36, 9.09, 15.05)),
    },
    8: {  # dixiacheng.osm
        "throne_pad": ((-105.14, 10.51, -94.18), (105.14, 10.51, -94.18)),
        "leaked_profession_buildings": (
            (-65.13, 0.25, -31.85), (-61.95, 0.28, -18.98), (-69.45, 5.35, -46.77),
            (-110.43, 5.40, -35.92), (-108.58, 0.25, -18.94),
        ),
    },
}
