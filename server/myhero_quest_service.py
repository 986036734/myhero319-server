"""Full multi-type Quest service using native Quest.proto + S2C 16/0b ack.

Preserves the original ``QUEST_ID = 60001`` first-match growth quest at index 0
for 100% compatibility, and restores the complete native ``Quest.proto`` model:
  - Growth quests (type=1): ``60001`` (first match), ``60002`` (multi-match
    with ``LevelRewardData`` tiered rewards + ``optionalRewardItemList`` choice).
  - Daily quests (type=2): rotating pool ``61001..61004`` with daily reset
    timer, ``freshDayQuestTimes`` counter, and ``C2S 16/0c`` / ``1015 日常任务卷``
    refresh support.
  - Daily Challenge quest (type=3): ``62001`` (``freshDayChallengeQuestTimeInSec``).
  - Weekly Challenge quest (type=4): ``63001`` (``freshWeekChallengeQuestTimeInSec``).
  - Native ``S2C 16/0b`` (``ege_UI_CompeteTask`` + badge decrement) on completion.
"""

from __future__ import annotations

import datetime
import time
from dataclasses import dataclass

try:
    from server.myhero_proto_codec import (
        AllQuestDataProto,
        ElementBaseDataProto,
        ElementDataProto,
        LevelRewardDataProto,
        QuestBaseDataProto,
        QuestDataProto,
        QuestPriceDataProto,
        RewardDataProto,
        RewardItemProto,
    )
    from server.myhero_outer_loop_codec import (
        QuestActionRequest,
        QuestListProtobufResponse,
        QuestListRequest,
    )
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_wave18_codec import encode_quest_complete_ack_s2c
except ModuleNotFoundError:
    from myhero_proto_codec import (
        AllQuestDataProto,
        ElementBaseDataProto,
        ElementDataProto,
        LevelRewardDataProto,
        QuestBaseDataProto,
        QuestDataProto,
        QuestPriceDataProto,
        RewardDataProto,
        RewardItemProto,
    )
    from myhero_outer_loop_codec import (
        QuestActionRequest,
        QuestListProtobufResponse,
        QuestListRequest,
    )
    from myhero_money_codec import encode_money_snapshot
    from myhero_wave18_codec import encode_quest_complete_ack_s2c

QUEST_ID = 60001
OPERATION = "quest:first-local-match:v1"

# Multi-type quest catalog IDs
QUEST_GROWTH_VETERAN_ID = 60002
QUEST_DAILY_POOL_IDS = (61001, 61002, 61003, 61004)
QUEST_DAILY_CHALLENGE_ID = 62001
QUEST_WEEKLY_CHALLENGE_ID = 63001
MAX_FREE_DAILY_REFRESHES = 3


@dataclass(frozen=True, slots=True)
class _QuestSpec:
    quest_id: int
    title: str
    qtype: int          # 1=Growth, 2=Daily, 3=DailyChallenge, 4=WeeklyChallenge
    desc: str
    need_matches: int
    cash_reward: int
    exp_reward: int
    need_level: int = 1
    max_level: int = 90
    optional_items: tuple[tuple[int, int], ...] = ()  # (item_base_id, qty)
    level_tiers: tuple[tuple[int, int, int], ...] = ()  # (need_num, cash, exp)
    refresh_price_cash: int = 0

    def operation_id(self, period_tag: str = "") -> str:
        if self.quest_id == QUEST_ID:
            return OPERATION
        suffix = f":{period_tag}" if period_tag else ""
        return f"quest:{self.quest_id}{suffix}:v1"


_CATALOG: dict[int, _QuestSpec] = {
    QUEST_ID: _QuestSpec(
        quest_id=QUEST_ID,
        title="完成首次本地对局",
        qtype=1,
        desc="在本地对局中进行操作并完成结算。领取25星星；每个角色限领一次。",
        need_matches=1,
        cash_reward=25,
        exp_reward=0,
    ),
    QUEST_GROWTH_VETERAN_ID: _QuestSpec(
        quest_id=QUEST_GROWTH_VETERAN_ID,
        title="成长试炼·三战成名",
        qtype=1,
        desc="累计完成3场对局，达成阶梯目标并可从多选一奖励中选择心仪道具。",
        need_matches=3,
        cash_reward=80,
        exp_reward=120,
        optional_items=((1003, 2), (2071, 1)),
        level_tiers=((1, 30, 40), (3, 80, 120)),
    ),
    61001: _QuestSpec(
        quest_id=61001,
        title="日常·热身一战",
        qtype=2,
        desc="今日完成1场任意模式对局结算。",
        need_matches=1,
        cash_reward=40,
        exp_reward=60,
        refresh_price_cash=50,
    ),
    61002: _QuestSpec(
        quest_id=61002,
        title="日常·连战告捷",
        qtype=2,
        desc="今日完成2场任意模式对局结算。",
        need_matches=2,
        cash_reward=75,
        exp_reward=100,
        refresh_price_cash=50,
    ),
    61003: _QuestSpec(
        quest_id=61003,
        title="日常·勇往直前",
        qtype=2,
        desc="今日参与并完成1场实战，获取日常星星奖励。",
        need_matches=1,
        cash_reward=45,
        exp_reward=70,
        refresh_price_cash=50,
    ),
    61004: _QuestSpec(
        quest_id=61004,
        title="日常·战场活跃",
        qtype=2,
        desc="今日累计完成2场实战，领取双倍活力补给。",
        need_matches=2,
        cash_reward=85,
        exp_reward=110,
        refresh_price_cash=50,
    ),
    QUEST_DAILY_CHALLENGE_ID: _QuestSpec(
        quest_id=QUEST_DAILY_CHALLENGE_ID,
        title="每日挑战·精英试炼",
        qtype=3,
        desc="今日完成3场对局，按阶梯进度领取每日挑战奖励。",
        need_matches=3,
        cash_reward=120,
        exp_reward=180,
        level_tiers=((1, 40, 50), (3, 120, 180)),
    ),
    QUEST_WEEKLY_CHALLENGE_ID: _QuestSpec(
        quest_id=QUEST_WEEKLY_CHALLENGE_ID,
        title="每周挑战·传奇征程",
        qtype=4,
        desc="本周累计完成5场对局，解锁每周丰厚星星与经验奖励。",
        need_matches=5,
        cash_reward=300,
        exp_reward=450,
        level_tiers=((2, 100, 150), (5, 300, 450)),
    ),
}


def _period_tags(now_ts: int | None = None) -> tuple[str, str, int, int]:
    """Return ``(day_tag, week_tag, sec_until_midnight, sec_until_next_monday)``."""
    ts = int(time.time() if now_ts is None else now_ts)
    dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
    day_tag = dt.strftime("%Y-%m-%d")
    iso = dt.isocalendar()
    week_tag = f"{iso.year}-W{iso.week:02d}"
    next_day = (dt + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    sec_day = max(1, int((next_day - dt).total_seconds()))
    days_to_mon = (7 - dt.weekday()) % 7 or 7
    next_mon = (dt + datetime.timedelta(days=days_to_mon)).replace(hour=0, minute=0, second=0, microsecond=0)
    sec_week = max(1, int((next_mon - dt).total_seconds()))
    return day_tag, week_tag, sec_day, sec_week


class LocalQuestService:
    """Multi-type Quest service preserving 100% ``QUEST_ID = 60001`` compatibility."""

    # Per-character in-memory daily refresh counter & active daily rotation
    _daily_refresh_state: dict[tuple[int, str], tuple[int, tuple[int, int]]] = {}

    def __init__(self, rewards) -> None:
        self.rewards = rewards
        self._ensure_quest_meta_tables()

    def _ensure_quest_meta_tables(self) -> None:
        try:
            with self.rewards.wallets._connection() as db, db:
                db.execute(
                    """CREATE TABLE IF NOT EXISTS wave18_quest_states (
                        char_id INTEGER NOT NULL,
                        quest_id INTEGER NOT NULL,
                        quest_type INTEGER NOT NULL,
                        state INTEGER NOT NULL DEFAULT 1,
                        progress INTEGER NOT NULL DEFAULT 0,
                        target INTEGER NOT NULL DEFAULT 1,
                        reward_level INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (char_id, quest_id)
                    )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS wave18_quest_meta (
                        char_id INTEGER PRIMARY KEY,
                        daily_date TEXT NOT NULL DEFAULT '',
                        daily_refresh_times INTEGER NOT NULL DEFAULT 0,
                        weekly_key TEXT NOT NULL DEFAULT '',
                        active_daily_ids TEXT NOT NULL DEFAULT ''
                    )"""
                )
        except Exception:
            pass

    def _load_daily_state(self, db, char_id: int, day_tag: str) -> tuple[int, tuple[int, int]]:
        key = (int(char_id), day_tag)
        if key in self._daily_refresh_state:
            return self._daily_refresh_state[key]
        try:
            row = db.execute(
                "SELECT daily_date, daily_refresh_times, active_daily_ids "
                "FROM wave18_quest_meta WHERE char_id=?",
                (int(char_id),),
            ).fetchone()
            if row is not None and str(row[0]) == day_tag and str(row[2]):
                parts = [int(x) for x in str(row[2]).split(",") if x.strip().isdigit()]
                if len(parts) >= 2 and all(p in _CATALOG for p in parts[:2]):
                    val = (int(row[1]), (parts[0], parts[1]))
                    self._daily_refresh_state[key] = val
                    return val
        except Exception:
            pass
        return self._active_daily_state(char_id, day_tag)

    def _save_daily_state(self, db, char_id: int, day_tag: str, used_times: int, rotated: tuple[int, int]) -> None:
        self._daily_refresh_state[(int(char_id), day_tag)] = (used_times, rotated)
        try:
            db.execute(
                "INSERT INTO wave18_quest_meta(char_id, daily_date, daily_refresh_times, weekly_key, active_daily_ids) "
                "VALUES (?, ?, ?, '', ?) "
                "ON CONFLICT(char_id) DO UPDATE SET "
                "daily_date=excluded.daily_date, "
                "daily_refresh_times=excluded.daily_refresh_times, "
                "active_daily_ids=excluded.active_daily_ids",
                (int(char_id), day_tag, int(used_times), f"{rotated[0]},{rotated[1]}"),
            )
        except Exception:
            pass

    @staticmethod
    def _match_count(db, char_id: int) -> int:
        row = db.execute(
            "SELECT COUNT(*) FROM battle_reward_grants WHERE char_id=? AND operation_id LIKE 'battle:%'",
            (char_id,),
        ).fetchone()
        return int(row[0]) if row else 0

    @staticmethod
    def _eligible(db, char_id: int) -> bool:
        return (
            db.execute(
                "SELECT 1 FROM battle_reward_grants WHERE char_id=? AND operation_id LIKE 'battle:%' LIMIT 1",
                (char_id,),
            ).fetchone()
            is not None
        )

    @classmethod
    def _authorize(cls, db, char_id: int) -> None:
        if not cls._eligible(db, char_id):
            raise ValueError("quest requires a completed participating match")

    @classmethod
    def _authorize_spec(cls, spec: _QuestSpec):
        def _check(db, char_id: int) -> None:
            if cls._match_count(db, char_id) < spec.need_matches:
                raise ValueError(f"quest {spec.quest_id} requires {spec.need_matches} completed matches")

        return _check

    @classmethod
    def _active_daily_state(cls, char_id: int, day_tag: str) -> tuple[int, tuple[int, int]]:
        key = (int(char_id), day_tag)
        if key not in cls._daily_refresh_state:
            cls._daily_refresh_state[key] = (0, (QUEST_DAILY_POOL_IDS[0], QUEST_DAILY_POOL_IDS[1]))
        return cls._daily_refresh_state[key]

    @classmethod
    def refresh_daily_quests(
        cls,
        char_id: int,
        *,
        use_scroll: bool = False,
        now_ts: int | None = None,
    ) -> tuple[int, tuple[int, int]]:
        """Rotate active daily quests (free up to 3/day or via ``1015 日常任务卷``)."""
        day_tag, _, _, _ = _period_tags(now_ts)
        used_times, current = cls._active_daily_state(char_id, day_tag)
        if not use_scroll and used_times >= MAX_FREE_DAILY_REFRESHES:
            return (used_times, current)
        new_times = used_times if use_scroll else used_times + 1
        offset = (new_times * 2) % len(QUEST_DAILY_POOL_IDS)
        rotated = (
            QUEST_DAILY_POOL_IDS[offset],
            QUEST_DAILY_POOL_IDS[(offset + 1) % len(QUEST_DAILY_POOL_IDS)],
        )
        cls._daily_refresh_state[(int(char_id), day_tag)] = (new_times, rotated)
        return (new_times, rotated)

    @staticmethod
    def _build_quest_entry(spec: _QuestSpec, state: int, progress: int) -> QuestDataProto:
        opt_items = tuple(
            RewardItemProto(item_base_id=iid, num=qty, need_bind=True)
            for iid, qty in spec.optional_items
        )
        level_rewards = tuple(
            LevelRewardDataProto(
                level_need_num=need,
                reward_data=RewardDataProto(0, reward_exp=exp or None, money_type=3, money_num=cash),
            )
            for need, cash, exp in spec.level_tiers
        )
        elem_base = (
            ElementBaseDataProto(
                element_id=1,
                need_type=1,
                need_num=spec.need_matches,
                desc=spec.desc,
                level_reward_data=level_rewards,
            ),
        )
        prices = (
            (QuestPriceDataProto(money_type=3, money_num=spec.refresh_price_cash),)
            if spec.refresh_price_cash > 0
            else ()
        )
        base = QuestBaseDataProto(
            spec.quest_id,
            spec.title,
            spec.qtype,
            spec.desc,
            spec.need_level,
            spec.max_level,
            element_base_data=elem_base,
            reward_data=(
                RewardDataProto(
                    0,
                    reward_exp=spec.exp_reward or None,
                    money_type=3,
                    money_num=spec.cash_reward,
                    optional_reward_item_list=opt_items,
                ),
            ),
            price_data=prices,
        )
        completed_num = min(progress, spec.need_matches)
        reward_lv = sum(1 for need, _, _ in spec.level_tiers if progress >= need) if spec.level_tiers else None
        return QuestDataProto(
            spec.quest_id,
            state,
            reward_level=reward_lv,
            element_data=(ElementDataProto(1, completed_num),),
            quest_base_data=base.encode(),
        )

    @staticmethod
    def _frame(state: int) -> bytes:
        base = QuestBaseDataProto(
            QUEST_ID,
            "完成首次本地对局",
            1,
            "在本地对局中进行操作并完成结算。领取25星星；每个角色限领一次。",
            1,
            90,
            reward_data=(RewardDataProto(0, money_type=3, money_num=25),),
        )
        data = QuestDataProto(QUEST_ID, state, quest_base_data=base.encode())
        return QuestListProtobufResponse(AllQuestDataProto((data,)).encode()).encode()

    def _build_all_quest_frame(
        self,
        db,
        char_id: int,
        *,
        now_ts: int | None = None,
        claimed_override: frozenset[int] = frozenset(),
    ) -> bytes:
        day_tag, week_tag, sec_day, sec_week = _period_tags(now_ts)
        matches = self._match_count(db, char_id)
        refresh_times, active_dailies = self._load_daily_state(db, char_id, day_tag)

        ordered_ids = (
            QUEST_ID,
            QUEST_GROWTH_VETERAN_ID,
            active_dailies[0],
            active_dailies[1],
            QUEST_DAILY_CHALLENGE_ID,
            QUEST_WEEKLY_CHALLENGE_ID,
        )
        entries: list[QuestDataProto] = []
        for qid in ordered_ids:
            spec = _CATALOG[qid]
            ptag = day_tag if spec.qtype in (2, 3) else week_tag if spec.qtype == 4 else ""
            op_id = spec.operation_id(ptag)
            claimed = (qid in claimed_override) or (
                db.execute(
                    "SELECT 1 FROM battle_reward_grants WHERE char_id=? AND operation_id=?",
                    (char_id, op_id),
                ).fetchone()
                is not None
            )
            state = 3 if claimed else (2 if matches >= spec.need_matches else 1)
            entries.append(self._build_quest_entry(spec, state, matches))

        all_pb = AllQuestDataProto(
            quest_data=tuple(entries),
            fresh_day_quest_time_in_sec=sec_day,
            fresh_day_quest_times=refresh_times,
            fresh_day_challenge_quest_time_in_sec=sec_day,
            fresh_week_challenge_quest_time_in_sec=sec_week,
        ).encode()
        return QuestListProtobufResponse(all_pb).encode()

    def snapshot(self, account: str, char_id: int, *, now_ts: int | None = None) -> list[bytes]:
        with self.rewards.wallets._connection() as db, db:
            db.execute("BEGIN")
            if self.rewards.wallets._character_id(db, account) != char_id:
                raise ValueError("quest actor is not owned")
            return [self._build_all_quest_frame(db, char_id, now_ts=now_ts)]

    def handle(self, account: str, char_id: int, payload: bytes, prepare_delivery) -> list[bytes] | None:
        if payload[:2] == b"\x16\x0c":
            QuestListRequest.decode(payload)
            # C2S 16/0c: when called with 2B payload it fetches/refreshes daily quest list.
            # Keep first call idempotent; explicit refresh_daily_quests() rotates on demand.
            return self.snapshot(account, char_id)
        if payload[:2] != b"\x16\x06":
            return None
        request = QuestActionRequest.decode(payload)
        spec = _CATALOG.get(request.quest_id)
        if spec is None:
            raise ValueError("unknown quest or reward choice")
        # Validate optional reward choice index (0 when no optional items)
        if spec.optional_items:
            if request.action_flag >= len(spec.optional_items):
                raise ValueError("optional reward index out of range")
        elif request.action_flag != 0:
            raise ValueError("unknown quest or reward choice")

        day_tag, week_tag, _, _ = _period_tags()
        ptag = day_tag if spec.qtype in (2, 3) else week_tag if spec.qtype == 4 else ""
        op_id = spec.operation_id(ptag)

        def delivery(balance, progress, applied):
            with self.rewards.wallets._connection() as snap_db:
                quest_frame = self._build_all_quest_frame(
                    snap_db, char_id, claimed_override=frozenset({spec.quest_id})
                )
            frames = [
                encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind),
                encode_quest_complete_ack_s2c(spec.quest_id),
                quest_frame,
            ]
            for frame in frames:
                prepare_delivery(frame)
            return frames

        def persist_quest_claim(db, owned: int) -> None:
            db.execute(
                "INSERT INTO wave18_quest_states(char_id, quest_id, quest_type, state, progress, target, reward_level, updated_at) "
                "VALUES (?, ?, ?, 3, ?, ?, ?, ?) "
                "ON CONFLICT(char_id, quest_id) DO UPDATE SET "
                "state=3, progress=excluded.progress, reward_level=excluded.reward_level, updated_at=excluded.updated_at",
                (
                    int(owned),
                    int(spec.quest_id),
                    int(spec.qtype),
                    int(spec.need_matches),
                    int(spec.need_matches),
                    int(request.action_flag),
                    int(time.time()),
                ),
            )

        receipt = self.rewards.grant(
            account,
            char_id,
            op_id,
            cash=spec.cash_reward,
            exp=spec.exp_reward,
            authorize=self._authorize if spec.quest_id == QUEST_ID else self._authorize_spec(spec),
            apply_mutation=persist_quest_claim,
            prepare_delivery=delivery,
        )
        return list(receipt.frames)
