"""3.19 P6 Subsystem: Quests (`16/*` + `Quest.proto`), Daily Active-Value Boxes (`07/81..82`),
Free Nostalgia Activities (`0f/01..09` + `Activity.proto`), and Guide Notices (`18/*`).

Evidence & policy boundaries:
- Wire formats for 16/01, 16/03, 16/04, 16/05, 16/06, 16/07, 16/0b, 16/11, 16/12, 16/13,
  07/81, 07/82, 0f/01, 0f/06, 0f/07, 0f/08, 0f/09, and 18/* are [原版已验证] directly from
  `myhero_319_protocol_spec.json` and 3.19 `Quest.proto` / `Activity.proto`.
- Daily task IDs and reward rows are read from 3.19 `DailyTaskConfig.tbl32` & `TaskReward.tbl32`.
- Active-value chest thresholds (20/50/80/100) and zero-cost nostalgia activity definitions are
  [重构版自定]; real-money recharge activities (`chargeSumReward` / `chargeOneTimeReward`) are
  permanently disabled (strictly non-commercial, <100 invited players).
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import struct
import threading
import time
from typing import Any

from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_p2 import encode_money_snapshot, encode_system_message
from server.myhero_319_protocol import ProtoRegistry319, default_proto_registry319

QUEST_STATE_ACCEPTED = 1
QUEST_STATE_COMPLETED = 2
QUEST_STATE_TURNED_IN = 3
MAX_DAILY_ACTIVE = 100
DAILY_QUESTS_PER_LOOP = 2
MAX_DAILY_LOOPS = 8
GROWTH_DAY_KEY = "forever"

# [重构版自定] Daily active value box thresholds & rewards (virtual currency / verified item 9401 only)
ACTIVE_BOX_CONFIG: dict[int, dict[str, Any]] = {
    1: {"need_active": 20,  "star": 100, "bind": 10, "item_id": 9401, "item_num": 1},
    2: {"need_active": 50,  "star": 200, "bind": 20, "item_id": 9401, "item_num": 2},
    3: {"need_active": 80,  "star": 350, "bind": 30, "item_id": 9401, "item_num": 3},
    4: {"need_active": 100, "star": 500, "bind": 50, "item_id": 9401, "item_num": 5},
}

# [重构版自定] Free nostalgia-server activity definitions (zero real-money charge tiers)
FREE_ACTIVITIES: tuple[dict[str, Any], ...] = (
    {
        "id": 1001,
        "icon": "act_welcome",
        "name": "疯狂勇士怀旧重聚礼",
        "timeDesc": "怀旧测试期间免费开放（不收费、不盈利）",
        "content": "欢迎回归 3.19 怀旧服！本服仅限受邀老玩家免费体验，无任何充值入口。点击参加即可免费领取启程星币与纪念补给。",
        "tipsInfo": "免费领取怀旧补给",
        "star": 300,
        "bind": 50,
        "item_id": 9401,
        "item_num": 2,
    },
)


def _utc_day(now_dt: datetime | None = None) -> str:
    dt = now_dt if now_dt is not None else datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")


def _fixed_cycle_boundaries(now_dt: datetime | None = None) -> tuple[int, int]:
    """Fixed UTC calendar boundaries: (next_midnight_epoch, next_monday_midnight_epoch)."""
    dt = (now_dt if now_dt is not None else datetime.now(timezone.utc)).astimezone(timezone.utc)
    day_start = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    next_day = day_start + timedelta(days=1)
    days_until_monday = (7 - day_start.weekday()) % 7 or 7
    next_monday = day_start + timedelta(days=days_until_monday)
    return int(next_day.timestamp()), int(next_monday.timestamp())


def _parse_reward_items(raw: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for part in str(raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        segs = part.split("-")
        if len(segs) >= 2 and segs[0].isdigit() and segs[1].isdigit():
            out.append((int(segs[0]), max(1, int(segs[1]))))
    return out


class P6Store319:
    """SQLite WAL persistence for quests, daily active-value chests, and free activity claims."""

    def __init__(self, database: Path):
        self.path = Path(database)
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return closing(conn)

    def _init_schema(self) -> None:
        with self._connect() as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS quests_319 (
                    char_id INTEGER NOT NULL,
                    quest_id INTEGER NOT NULL,
                    state INTEGER NOT NULL,
                    completed_num INTEGER NOT NULL DEFAULT 0,
                    need_num INTEGER NOT NULL DEFAULT 1,
                    reward_id INTEGER NOT NULL DEFAULT 1,
                    day_key TEXT NOT NULL,
                    PRIMARY KEY (char_id, quest_id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_active_319 (
                    char_id INTEGER NOT NULL,
                    day_key TEXT NOT NULL,
                    active_value INTEGER NOT NULL DEFAULT 0,
                    opened_boxes TEXT NOT NULL DEFAULT '',
                    daily_bonus_claimed INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, day_key)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_claims_319 (
                    char_id INTEGER NOT NULL,
                    activity_id INTEGER NOT NULL,
                    claimed_at TEXT NOT NULL,
                    PRIMARY KEY (char_id, activity_id)
                )
                """
            )

    def ensure_daily_quests(
        self, char_id: int, daily_defs: list[tuple[int, int]], *, day_key: str | None = None
    ) -> list[dict[str, Any]]:
        day = day_key or _utc_day()
        growth_qid = daily_defs[0][0] if daily_defs else -1
        with self._connect() as db, db:
            # Cross-day refresh: purge stale daily quests from previous days (preserve persistent growth quest)
            db.execute(
                "DELETE FROM quests_319 WHERE char_id=? AND quest_id!=? AND day_key!=? AND day_key!=?",
                (char_id, growth_qid, day, GROWTH_DAY_KEY),
            )
            rows = db.execute(
                "SELECT quest_id, state, completed_num, need_num, reward_id, day_key "
                "FROM quests_319 WHERE char_id=? ORDER BY quest_id",
                (char_id,),
            ).fetchall()
            existing = {int(r[0]): r for r in rows}
            # Ensure persistent growth quest exists once
            if daily_defs and growth_qid not in existing:
                db.execute(
                    "INSERT OR IGNORE INTO quests_319(char_id,quest_id,state,completed_num,need_num,reward_id,day_key) "
                    "VALUES (?,?,?,0,1,?,?)",
                    (char_id, growth_qid, QUEST_STATE_ACCEPTED, daily_defs[0][1], GROWTH_DAY_KEY),
                )
            # Ensure today has at least one seeded daily challenge quest
            has_today_daily = any(
                int(r[0]) != growth_qid and str(r[5]) == day
                for r in rows
            )
            if not has_today_daily and len(daily_defs) >= 2:
                qid, rid = daily_defs[1]
                db.execute(
                    "INSERT OR IGNORE INTO quests_319(char_id,quest_id,state,completed_num,need_num,reward_id,day_key) "
                    "VALUES (?,?,?,0,1,?,?)",
                    (char_id, qid, QUEST_STATE_ACCEPTED, rid, day),
                )
            rows = db.execute(
                "SELECT quest_id, state, completed_num, need_num, reward_id, day_key "
                "FROM quests_319 WHERE char_id=? ORDER BY quest_id",
                (char_id,),
            ).fetchall()
        return [
            {
                "quest_id": int(r[0]),
                "state": int(r[1]),
                "completed_num": int(r[2]),
                "need_num": int(r[3]),
                "reward_id": int(r[4]),
                "day_key": str(r[5]),
            }
            for r in rows
        ]

    def list_quests(self, char_id: int) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT quest_id, state, completed_num, need_num, reward_id, day_key "
                "FROM quests_319 WHERE char_id=? ORDER BY quest_id",
                (char_id,),
            ).fetchall()
        return [
            {
                "quest_id": int(r[0]),
                "state": int(r[1]),
                "completed_num": int(r[2]),
                "need_num": int(r[3]),
                "reward_id": int(r[4]),
                "day_key": str(r[5]),
            }
            for r in rows
        ]

    def advance_accepted_quests(self, char_id: int, delta: int = 1) -> list[dict[str, Any]]:
        updated: list[dict[str, Any]] = []
        with self._connect() as db, db:
            rows = db.execute(
                "SELECT quest_id, state, completed_num, need_num, reward_id "
                "FROM quests_319 WHERE char_id=? AND state=?",
                (char_id, QUEST_STATE_ACCEPTED),
            ).fetchall()
            for qid, _st, comp, need, rid in rows:
                new_comp = min(int(need), int(comp) + delta)
                new_state = QUEST_STATE_COMPLETED if new_comp >= int(need) else QUEST_STATE_ACCEPTED
                db.execute(
                    "UPDATE quests_319 SET completed_num=?, state=? WHERE char_id=? AND quest_id=?",
                    (new_comp, new_state, char_id, int(qid)),
                )
                updated.append({
                    "quest_id": int(qid),
                    "state": new_state,
                    "completed_num": new_comp,
                    "need_num": int(need),
                    "reward_id": int(rid),
                })
        return updated

    def turn_in_quest(self, char_id: int, quest_id: int, *, day_key: str | None = None) -> dict[str, Any] | None:
        day = day_key or _utc_day()
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT reward_id, day_key FROM quests_319 "
                "WHERE char_id=? AND quest_id=? AND state=? AND (day_key=? OR day_key=?)",
                (char_id, quest_id, QUEST_STATE_COMPLETED, day, GROWTH_DAY_KEY),
            ).fetchone()
            if row is None:
                return None
            cur = db.execute(
                "UPDATE quests_319 SET state=? "
                "WHERE char_id=? AND quest_id=? AND state=? AND (day_key=? OR day_key=?)",
                (QUEST_STATE_TURNED_IN, char_id, quest_id, QUEST_STATE_COMPLETED, day, GROWTH_DAY_KEY),
            )
            if cur.rowcount != 1:
                return None
            return {"quest_id": quest_id, "reward_id": int(row[0]), "day_key": str(row[1])}

    def accept_next_daily(
        self, char_id: int, daily_defs: list[tuple[int, int]], *, day_key: str | None = None
    ) -> dict[str, Any] | None:
        day = day_key or _utc_day()
        growth_qid = daily_defs[0][0] if daily_defs else -1
        # Refresh stale days first so yesterday's rows never block today's daily pool
        self.ensure_daily_quests(char_id, daily_defs, day_key=day)
        with self._connect() as db, db:
            have = {
                int(r[0])
                for r in db.execute(
                    "SELECT quest_id FROM quests_319 WHERE char_id=? AND (day_key=? OR quest_id=?)",
                    (char_id, day, growth_qid),
                ).fetchall()
            }
            for qid, rid in daily_defs[1:]:
                if qid not in have:
                    db.execute(
                        "INSERT INTO quests_319(char_id,quest_id,state,completed_num,need_num,reward_id,day_key) "
                        "VALUES (?,?,?,0,1,?,?)",
                        (char_id, qid, QUEST_STATE_ACCEPTED, rid, day),
                    )
                    return {
                        "quest_id": qid,
                        "state": QUEST_STATE_ACCEPTED,
                        "completed_num": 0,
                        "need_num": 1,
                        "reward_id": rid,
                        "day_key": day,
                    }
        return None

    def get_active(self, char_id: int, *, day_key: str | None = None) -> tuple[int, list[int], bool]:
        day = day_key or _utc_day()
        with self._connect() as db, db:
            row = db.execute(
                "SELECT active_value, opened_boxes, daily_bonus_claimed "
                "FROM daily_active_319 WHERE char_id=? AND day_key=?",
                (char_id, day),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO daily_active_319(char_id,day_key,active_value,opened_boxes,daily_bonus_claimed) "
                    "VALUES (?,?,0,'',0)",
                    (char_id, day),
                )
                return 0, [], False
            opened = [int(x) for x in str(row[1]).split(",") if x.strip().isdigit()]
            return min(MAX_DAILY_ACTIVE, int(row[0])), opened, bool(row[2])

    def add_active(self, char_id: int, delta: int, *, day_key: str | None = None) -> int:
        day = day_key or _utc_day()
        val, _, _ = self.get_active(char_id, day_key=day)
        new_val = min(MAX_DAILY_ACTIVE, val + max(0, delta))
        with self._connect() as db, db:
            db.execute(
                "UPDATE daily_active_319 SET active_value=? WHERE char_id=? AND day_key=?",
                (new_val, char_id, day),
            )
        return new_val

    def mark_active_box_opened(self, char_id: int, box_id: int) -> list[int] | None:
        day = _utc_day()
        val, opened, _ = self.get_active(char_id)
        cfg = ACTIVE_BOX_CONFIG.get(box_id)
        if cfg is None or box_id in opened or val < cfg["need_active"]:
            return None
        new_opened = sorted([*opened, box_id])
        with self._connect() as db, db:
            db.execute(
                "UPDATE daily_active_319 SET opened_boxes=? WHERE char_id=? AND day_key=?",
                (",".join(str(x) for x in new_opened), char_id, day),
            )
        return new_opened

    def mark_daily_bonus_claimed(self, char_id: int) -> bool:
        day = _utc_day()
        _, _, claimed = self.get_active(char_id)
        if claimed:
            return False
        with self._connect() as db, db:
            db.execute(
                "UPDATE daily_active_319 SET daily_bonus_claimed=1 WHERE char_id=? AND day_key=?",
                (char_id, day),
            )
        return True

    def claim_activity(self, char_id: int, activity_id: int) -> bool:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT 1 FROM activity_claims_319 WHERE char_id=? AND activity_id=?",
                (char_id, activity_id),
            ).fetchone()
            if row is not None:
                return False
            db.execute(
                "INSERT INTO activity_claims_319(char_id,activity_id,claimed_at) VALUES (?,?,?)",
                (char_id, activity_id, datetime.now(timezone.utc).isoformat()),
            )
            return True


class P6QuestActivityService319:
    """Authoritative 3.19 P6 Quest, Daily Active-Value Chest, and Free Activity service."""

    def __init__(
        self,
        database: Path,
        wallet_store: Any,
        p2_service: Any,
        *,
        catalog: TableCatalog319 | None = None,
        protos: ProtoRegistry319 | None = None,
        session_by_char=None,
    ):
        self.store = P6Store319(database)
        self.wallet_store = wallet_store
        self.p2 = p2_service
        self.protos = protos or default_proto_registry319()
        self.session_by_char = session_by_char or (lambda _cid: None)
        cat = catalog or default_catalog319()
        seen_qids: set[int] = set()
        self.daily_defs: list[tuple[int, int]] = []
        for r in cat.tables["DailyTaskConfig"]["rows"]:
            tid = int(r["taskID"])
            if tid not in seen_qids:
                seen_qids.add(tid)
                self.daily_defs.append((tid, int(r["rewardID"])))
        self.rewards_by_id: dict[int, dict[str, Any]] = {}
        for r in cat.tables["TaskReward"]["rows"]:
            rid = int(r["rewardID"])
            if rid not in self.rewards_by_id:
                self.rewards_by_id[rid] = r
        self._lock = threading.RLock()

    # ---- Wire Encoders ([原版已验证] 3.19 Protobuf + fixed headers) ----

    def _quest_type_for_id(self, quest_id: int) -> int:
        # 3.19 Quest.lua: type=1 GrowTaskList, type=2 Daily Challenge, type=3 Weekly PVE, type=4 Weekly PVP
        if quest_id == 32001:
            return 3
        if quest_id == 32002:
            return 4
        if self.daily_defs and quest_id == self.daily_defs[0][0]:
            return 1
        return 2

    def _build_quest_base_proto(self, q: dict[str, Any], *, quest_type: int | None = None):
        qb_cls = self.protos.get_message_class("command.quest.QuestBaseData")
        eb_cls = self.protos.get_message_class("command.quest.ElementBaseData")
        rw_cls = self.protos.get_message_class("command.quest.RewardData")
        qtype = quest_type if quest_type is not None else int(q.get("quest_type") or self._quest_type_for_id(q["quest_id"]))
        rew = self.rewards_by_id.get(q["reward_id"], {})
        title_prefix = {1: "成长任务", 2: "日常挑战", 3: "每周远征挑战", 4: "每周竞技挑战"}.get(qtype, "每日挑战")
        return qb_cls(
            questID=q["quest_id"],
            title=f"{title_prefix} #{q['quest_id']}",
            type=qtype,
            desc="完成一场 3.19 对局以推进任务并领取星币与活跃度奖励。",
            elementBaseData=[eb_cls(elementID=1, needType=1, needNum=q["need_num"], desc="完成对局")],
            rewardData=[rw_cls(
                rewardType=1,
                rewardExp=int(rew.get("exp", 50) or 50),
                moneyType=int(rew.get("moneyType", 3) or 3),
                moneyNum=int(rew.get("moneyNum", 100) or 100),
                activeValue=max(20, int(rew.get("activeValue", 20) or 20)),
            )],
            needLevel=1,
            maxLevel=199,
            subType=1,
            hard=1,
        )

    def _build_quest_proto(self, q: dict[str, Any], *, quest_type: int | None = None):
        q_cls = self.protos.get_message_class("command.quest.QuestData")
        el_cls = self.protos.get_message_class("command.quest.ElementData")
        base = self._build_quest_base_proto(q, quest_type=quest_type)
        return q_cls(
            questID=q["quest_id"],
            state=q["state"],
            rewardLevel=1,
            elementData=[el_cls(elementID=1, completedNum=q["completed_num"])],
            questBaseData=base.SerializeToString(),
        )

    def encode_week_quest_data(self, char_id: int) -> bytes:
        """Encode 16/17 S2C_SendWeekQuestDataCommand (type=3 PVE & type=4 PVP) for Quest.lua ChallengeTaskList.

        Real 3.19 client parses WeekQuestData.questDataPVE / questDataPVP directly as QuestBaseData
        (verified from 22:35 real-client exe log where QuestData's field #5 collided with QuestBaseData.desc).
        """
        wk_cls = self.protos.get_message_class("command.quest.WeekQuestData")
        pve_q = {"quest_id": 32001, "state": QUEST_STATE_ACCEPTED, "completed_num": 0, "need_num": 1, "reward_id": 1}
        pvp_q = {"quest_id": 32002, "state": QUEST_STATE_ACCEPTED, "completed_num": 0, "need_num": 1, "reward_id": 1}
        pb = wk_cls(
            questDataPVE=self._build_quest_base_proto(pve_q, quest_type=3).SerializeToString(),
            questDataPVP=self._build_quest_base_proto(pvp_q, quest_type=4).SerializeToString(),
            buyPVEMoneyType=3,
            buyPVEMoney=0,
            buyPVPMoneyType=3,
            buyPVPMoney=0,
        ).SerializeToString()
        return struct.pack("<BBH", 0x16, 0x17, len(pb)) + pb

    def _completed_daily_ids(self, quests: list[dict[str, Any]], *, day_key: str | None = None) -> list[int]:
        """Only count today's turned-in Daily Challenge quests (type==2), excluding persistent Growth quests (type==1)."""
        day = day_key or _utc_day()
        out: list[int] = []
        for q in quests:
            qid = int(q["quest_id"])
            if int(q["state"]) != QUEST_STATE_TURNED_IN:
                continue
            if self._quest_type_for_id(qid) != 2:
                continue
            q_day = str(q.get("day_key") or day)
            if q_day != day:
                continue
            out.append(qid)
        return out

    def _all_quest_envelope(
        self,
        quest_protos: list[Any],
        completed_daily_ids: list[int] | None = None,
        *,
        now_dt: datetime | None = None,
    ) -> bytes:
        """[原版已验证] family_16_task.cpp:134,198 AllQuestData with shared loop & fixed calendar fresh-time fields."""
        all_cls = self.protos.get_message_class("command.quest.AllQuestData")
        next_day_sec, next_week_sec = _fixed_cycle_boundaries(now_dt)
        done_ids = list(completed_daily_ids or ())
        done_cnt = len(done_ids)
        loop_idx = min(MAX_DAILY_LOOPS, (done_cnt // DAILY_QUESTS_PER_LOOP) + 1)
        num_in_loop = (done_cnt % DAILY_QUESTS_PER_LOOP) + 1
        return all_cls(
            questData=quest_protos,
            freshDayChallengeQuestTimeInSec=next_day_sec,
            freshWeekChallengePveQuestTimeInSec=next_week_sec,
            freshWeekChallengePvpQuestTimeInSec=next_week_sec,
            dayChallengeQuestLoop=loop_idx,
            dayChallengeQuestNumInLoop=num_in_loop,
            dayChallengeQuestCompleteQuestIDVec=done_ids,
            blueVipFreshHardTimes=3,
        ).SerializeToString()

    def encode_all_quests(
        self, quests: list[dict[str, Any]], *, day_key: str | None = None, now_dt: datetime | None = None
    ) -> bytes:
        active_qs = [self._build_quest_proto(q) for q in quests if q["state"] != QUEST_STATE_TURNED_IN]
        done_ids = self._completed_daily_ids(quests, day_key=day_key)
        pb = self._all_quest_envelope(active_qs, completed_daily_ids=done_ids, now_dt=now_dt)
        return struct.pack("<BBH", 0x16, 0x03, len(pb)) + pb

    def encode_add_quest(
        self,
        q: dict[str, Any],
        *,
        all_quests: list[dict[str, Any]] | None = None,
        day_key: str | None = None,
        now_dt: datetime | None = None,
    ) -> bytes:
        # [原版已验证] family_16_task.cpp:134 parses 16/01 as AllQuestData; preserve cycle metadata from full list
        done_ids = self._completed_daily_ids(all_quests or [], day_key=day_key)
        pb = self._all_quest_envelope([self._build_quest_proto(q)], completed_daily_ids=done_ids, now_dt=now_dt)
        return struct.pack("<BBH", 0x16, 0x01, len(pb)) + pb

    @staticmethod
    def encode_active_value(value: int, max_value: int = MAX_DAILY_ACTIVE) -> bytes:
        """[原版已验证] 10B 07/80 S2C_SendActiveValueCommand (clamped to 0..max_value)."""
        cap = max(1, int(max_value))
        cur = max(0, min(cap, int(value)))
        return struct.pack("<BBII", 7, 0x80, cur, cap)

    @staticmethod
    def encode_active_boxes(opened: list[int]) -> bytes:
        return struct.pack("<BBH", 7, 0x81, len(opened)) + b"".join(struct.pack("<H", b) for b in opened)

    @staticmethod
    def _pb_varint(val: int) -> bytes:
        out = bytearray()
        v = val
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    @classmethod
    def _pb_len_field(cls, field_num: int, data: bytes) -> bytes:
        tag = (field_num << 3) | 2
        return cls._pb_varint(tag) + cls._pb_varint(len(data)) + data

    def encode_all_activities(self) -> bytes:
        base_cls = self.protos.get_message_class("command.activity.ActivityListBaseData")
        raw_all = bytearray()
        for idx, act in enumerate(FREE_ACTIVITIES, start=1):
            base_bytes = base_cls(
                id=act["id"],
                icon=act["icon"],
                timeType=1,
                showPriority=idx,
                tipsInfo=act["tipsInfo"],
                activityType=1,
            ).SerializeToString()
            # ActivityListData: field 1 = baseData (raw serialized PB), field 2 = isOpen (varint 1)
            item_bytes = self._pb_len_field(1, base_bytes) + b"\x10\x01"
            raw_all.extend(self._pb_len_field(1, item_bytes))
        pb = bytes(raw_all)
        return struct.pack("<BBI", 0x0F, 0x01, len(pb)) + pb

    def encode_activity_detail(self, act: dict[str, Any]) -> bytes:
        base_cls = self.protos.get_message_class("command.activity.ActivityBaseData")
        rew_cls = self.protos.get_message_class("command.activity.ActivityReward")
        ri_cls = self.protos.get_message_class("command.activity.RewardItem")
        base_bytes = base_cls(
            id=act["id"],
            name=act["name"],
            timeDesc=act["timeDesc"],
            content=act["content"],
            blueVipReward=rew_cls(desc="", moneyType=0, moneyValue=0, addStar=0, addExp=0),
            commonReward=rew_cls(
                desc="怀旧服免费补给",
                itemList=[ri_cls(itemBaseID=act["item_id"], itemNum=act["item_num"], overdueTimeInSec=0, needBind=True)],
                moneyType=1,
                moneyValue=act["bind"],
                addStar=act["star"],
                addExp=0,
            ),
            needLevel=1,
            maxEffectTimes=1,
        ).SerializeToString()
        # ActivityDetailData: field 1 = baseData (raw serialized PB, avoids latin1 UTF-8 double-encoding)
        pb = self._pb_len_field(1, base_bytes)
        return struct.pack("<BBI", 0x0F, 0x08, len(pb)) + pb

    # ---- Login Bootstrap & Cross-Module P5 Match Hook ----

    def encode_start_activity(self, activity_id: int) -> bytes:
        """[原版已验证] family_0f_activity.cpp:395 4B 0f/04 S2C_StartActivityCommand."""
        return struct.pack("<BBH", 0x0F, 0x04, activity_id & 0xFFFF)

    def encode_end_activity(self, activity_id: int) -> bytes:
        """[原版已验证] family_0f_activity.cpp:399 4B 0f/05 S2C_EndActivityCommand."""
        return struct.pack("<BBH", 0x0F, 0x05, activity_id & 0xFFFF)

    def login_bootstrap_frames(self, char_id: int) -> list[bytes]:
        with self._lock:
            quests = self.store.ensure_daily_quests(char_id, self.daily_defs)
            active_val, opened, _ = self.store.get_active(char_id)
            if active_val == 0:
                # Daily first-login active value (+10) so active-value bar visibly initializes
                active_val = self.store.add_active(char_id, 10)
            frames = [
                self.encode_all_quests(quests),
                self.encode_week_quest_data(char_id),
                self.encode_active_value(active_val, 100),
                self.encode_active_boxes(opened),
                self.encode_all_activities(),
            ]
            for act in FREE_ACTIVITIES[:3]:
                frames.append(self.encode_start_activity(int(act["id"])))
            return frames

    def on_match_settled(self, room: Any, world: Any, win_camp: int) -> None:
        """Called automatically by Rooms319 when a P5 match finishes: advances quests + daily active value."""
        with self._lock:
            for cid in world.combat.combatants:
                self.store.ensure_daily_quests(cid, self.daily_defs)
                updated = self.store.advance_accepted_quests(cid, delta=1)
                new_active = self.store.add_active(cid, 25)
                sess = self.session_by_char(cid)
                if sess is not None:
                    for q in updated:
                        sess.pending_frames.append(struct.pack("<BBHBI", 0x16, 0x04, q["quest_id"], 1, q["completed_num"]))
                        sess.pending_frames.append(struct.pack("<BBHB", 0x16, 0x05, q["quest_id"], q["state"]))
                    sess.pending_frames.append(self.encode_active_value(new_active, 100))

    # ---- C2S Dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x16 and sub in (0x06, 0x0D, 0x0F, 0x11, 0x12, 0x14, 0x15, 0x16):
            return True
        if fam == 0x07 and sub == 0x82:
            return True
        if fam == 0x0F and sub in (0x06, 0x07):
            return True
        if fam == 0x18 and sub in (0x10, 0x1A, 0x1B, 0x21, 0x22, 0x24):
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        cid = session.selected_character_id
        account = getattr(session, "authenticated_account", None)
        if cid is None or not account:
            return []
        fam, sub = payload[0], payload[1]
        with self._lock:
            if fam == 0x16:
                return self._handle_quest(cid, account, sub, payload)
            if fam == 0x07 and sub == 0x82 and len(payload) == 3:
                return self._handle_active_box(cid, account, payload[2])
            if fam == 0x0F:
                return self._handle_activity(cid, account, sub, payload)
            if fam == 0x18:
                return []  # Client guide/UI telemetry acknowledged cleanly
        return []

    def _handle_quest(self, cid: int, account: str, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x0D and len(payload) == 4:  # C2S_RequestStartRoomQuestCommand -> 16/0e + 16/10 (family_16_task.cpp:337,358)
            qid, = struct.unpack_from("<H", payload, 2)
            return [
                struct.pack("<BBH", 0x16, 0x0E, qid),
                struct.pack("<BBHHH", 0x16, 0x10, qid, 1, qid),
            ]

        if sub == 0x06 and len(payload) == 5:  # C2S_HandOverQuestCommand
            qid, _opt = struct.unpack_from("<HB", payload, 2)
            # Refresh cross-day boundary before turn-in so stale yesterday dailies are purged & rejected
            self.store.ensure_daily_quests(cid, self.daily_defs)
            done = self.store.turn_in_quest(cid, qid)
            if done is None:
                return [struct.pack("<BBH", 0x16, 0x13, 1)]
            rew = self.rewards_by_id.get(done["reward_id"], {})
            star_gain = max(50, int(rew.get("moneyNum", 100) or 100))
            active_gain = max(20, int(rew.get("activeValue", 20) or 20))
            self.wallet_store.apply_for_account(
                account, {"cash": star_gain},
                operation_id=f"p6_quest_{cid}_{qid}_{done['day_key']}",
                reason=f"quest {qid} reward",
            )
            new_active = self.store.add_active(cid, active_gain)
            frames = [
                struct.pack("<BBH", 0x16, 0x0B, qid),
                struct.pack("<BBH", 0x16, 0x07, qid),
                self.encode_active_value(new_active, MAX_DAILY_ACTIVE),
                *self.p2.encode_money_delta(account, star_delta=star_gain, source_type=2),
            ]
            items = _parse_reward_items(rew.get("itemList", "")) or [(9401, 1)]
            for base_id, cnt in items:
                frames.extend(self.p2.grant_item(cid, base_id, cnt))
            return frames

        if sub == 0x11:  # C2S_RequestAcceptNextDailyQuestCommand
            nq = self.store.accept_next_daily(cid, self.daily_defs)
            if nq is None:
                return [struct.pack("<BBH", 0x16, 0x13, 2)]
            all_qs = self.store.list_quests(cid)
            return [self.encode_add_quest(nq, all_quests=all_qs)]

        if sub == 0x12:  # C2S_RequestDailyRewardCommand
            if not self.store.mark_daily_bonus_claimed(cid):
                return [struct.pack("<BBH", 0x16, 0x13, 3)]
            self.wallet_store.apply_for_account(
                account, {"cash": 150},
                operation_id=f"p6_daily_bonus_{cid}_{_utc_day()}",
                reason="daily quest completion bonus",
            )
            return [self._wallet_frame(account), encode_system_message("已领取今日每日任务奖励 +150 星币")]

        if sub in (0x14, 0x15, 0x16):  # Refresh quest hard / Reset Week PVE / Reset Week PVP
            return [self.encode_week_quest_data(cid)]

        return []

    def _handle_active_box(self, cid: int, account: str, box_id: int) -> list[bytes]:
        opened = self.store.mark_active_box_opened(cid, box_id)
        if opened is None:
            return [encode_system_message("活跃度不足或该宝箱已领取")]
        cfg = ACTIVE_BOX_CONFIG[box_id]
        self.wallet_store.apply_for_account(
            account,
            {"cash": cfg["star"], "bind": cfg["bind"]},
            operation_id=f"p6_active_box_{cid}_{_utc_day()}_{box_id}",
            reason=f"daily active value box {box_id}",
        )
        frames = [
            self.encode_active_boxes(opened),
            *self.p2.encode_money_delta(account, star_delta=cfg["star"], blue_delta=cfg["bind"], source_type=3),
        ]
        frames.extend(self.p2.grant_item(cid, cfg["item_id"], cfg["item_num"]))
        return frames

    def _handle_activity(self, cid: int, account: str, sub: int, payload: bytes) -> list[bytes]:
        if len(payload) < 4:
            return []
        act_id, = struct.unpack_from("<H", payload, 2)
        act = next((a for a in FREE_ACTIVITIES if a["id"] == act_id), None)
        if act is None:
            return [encode_system_message("该活动未开放")]
        if sub == 0x07:
            return [self.encode_activity_detail(act)]
        if sub == 0x06:
            if not self.store.claim_activity(cid, act_id):
                return [encode_system_message("你已领取过该怀旧活动奖励")]
            self.wallet_store.apply_for_account(
                account,
                {"cash": act["star"], "bind": act["bind"]},
                operation_id=f"p6_activity_{cid}_{act_id}",
                reason=f"free nostalgia activity {act_id}",
            )
            frames = [
                struct.pack("<BBHI", 0x0F, 0x09, act_id, 1),
                self._wallet_frame(account),
            ]
            frames.extend(self.p2.grant_item(cid, act["item_id"], act["item_num"]))
            return frames
        return []

    def _wallet_frame(self, account: str) -> bytes:
        bal = self.wallet_store.get_for_account(account)
        return encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind)
