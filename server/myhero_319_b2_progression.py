"""3.19 Batch 2 Deep-Native Progression & Hall Subsystems.

Wires previously unused 3.19 client `.tbl32` tables and native opcodes with SQLite WAL persistence
and strictly zero real-money monetization:
- GiftBag.tbl32 (102 rows) + FuDai.tbl32 (48 rows) -> real 06/08 item opening + 07/1e S2C_OpenBoxCommand
- PackageOpen.tbl32 (35 rows) -> 06/22 C2S_OpenPackageCapacityCommand + dynamic 06/26 capacity sync
- ExchangeEquip.tbl32 (72 rows) -> 06/34 C2S_RequestExchangeEquipCommand (material crafting/exchange)
- Label.tbl32 (22 rows) -> 07/10 BuyLabel, 07/11 SelectLabel, 07/12..14 label sync
- UserReward.tbl32 (30 rows) -> 07/51..52 level/milestone rewards
- SignDayReward.tbl32 (4 rows: 7/14/21/28d) -> 07/9c cumulative sign-in rewards
- BlueVipReward.tbl32 (14 rows, free nostalgia policy) -> 07/75..7c, 07/8b..8c
- PassiveSkillBinary -> 07/35 login sync & 07/37 C2S_RequestSavePassiveSkillPlanCommand
- LotteryAllGridData -> 07/24..28 virtual-currency 9-grid draw (zero real money)
- HeroGiftBox -> 07/56, 07/58
- WarriorTarget.tbl32 (75 rows) -> 07/7d S2C_NotifyUserTargetResultCommand evaluator
- SquareNpcInfo.tbl32 (9 rows) -> active Square NPC catalog metadata

Distinction of authority:
- All wire formats, opcodes, protobuf fields, and table rows are [原版已验证] from 3.19 client assets.
- FuDai roll weights, Lottery virtual-currency grid pools, and free BlueVip nostalgia access are
  [重构版自定] because server-side drop tables and Tencent QQ Blue-VIP billing APIs are absent.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sqlite3
import struct
import threading
import time
from typing import Any

from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_p2 import (
    MONEY_TYPE_TO_FIELD,
    PKG_MAIN,
    PKG_MAIN_2,
    PKG_VIP,
    encode_money_snapshot,
    encode_system_message,
    parse_item_reward_list,
)
from server.myhero_319_protocol import ProtoRegistry319, default_proto_registry319
from server.myhero_wallets import InsufficientBalanceError

# [重构版自定] Verified 3.19 ItemBase IDs used for FuDai / virtual-currency Lottery drops
_FUDAI_LOOT_POOL: tuple[tuple[int, int], ...] = (
    (2016, 1), (2036, 1), (2071, 1), (2072, 1), (2073, 1),
    (3001, 20), (3051, 3), (3101, 1), (9401, 1),
)


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _parse_material_list(raw: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for part in str(raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        segs = part.split("-")
        if len(segs) >= 2 and segs[0].isdigit() and segs[1].isdigit():
            out.append((int(segs[0]), max(1, int(segs[1]))))
    return out


def _parse_label_price(raw: str) -> tuple[int, int]:
    segs = str(raw or "3-0").strip().split("-")
    if len(segs) >= 2 and segs[0].isdigit() and segs[1].isdigit():
        return int(segs[0]), int(segs[1])
    return 3, 0


class B2Store319:
    """SQLite WAL persistence for Batch 2 progression features."""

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
                """CREATE TABLE IF NOT EXISTS package_capacity_319 (
                    char_id INTEGER NOT NULL,
                    pkg_id INTEGER NOT NULL,
                    stage INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, pkg_id)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS user_labels_319 (
                    char_id INTEGER PRIMARY KEY,
                    selected_label INTEGER NOT NULL DEFAULT 0,
                    owned_json TEXT NOT NULL DEFAULT '[0]'
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS user_rewards_319 (
                    char_id INTEGER NOT NULL,
                    reward_type INTEGER NOT NULL,
                    claimed_level INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, reward_type)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS sign_day_claims_319 (
                    char_id INTEGER NOT NULL,
                    day_num INTEGER NOT NULL,
                    is_vip INTEGER NOT NULL DEFAULT 0,
                    month_key TEXT NOT NULL,
                    PRIMARY KEY (char_id, day_num, is_vip, month_key)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS blue_rewards_319 (
                    char_id INTEGER PRIMARY KEY,
                    last_day_claim TEXT NOT NULL DEFAULT '',
                    last_high_day_claim TEXT NOT NULL DEFAULT '',
                    next_level_index INTEGER NOT NULL DEFAULT 1
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS passive_skills_319 (
                    char_id INTEGER PRIMARY KEY,
                    selected_plan INTEGER NOT NULL DEFAULT 0,
                    plans_json TEXT NOT NULL DEFAULT '{"0": [], "1": []}'
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS lottery_state_319 (
                    char_id INTEGER PRIMARY KEY,
                    day_key TEXT NOT NULL DEFAULT '',
                    free_refresh_left INTEGER NOT NULL DEFAULT 3,
                    grids_json TEXT NOT NULL DEFAULT '[]',
                    opened_json TEXT NOT NULL DEFAULT '[]',
                    hero_box_num INTEGER NOT NULL DEFAULT 1
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS b2_misc_319 (
                    char_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    val_json TEXT NOT NULL DEFAULT '[]',
                    PRIMARY KEY (char_id, kind)
                )"""
            )

    def get_misc_list(self, char_id: int, kind: str) -> list[int]:
        with self._connect() as db:
            row = db.execute(
                "SELECT val_json FROM b2_misc_319 WHERE char_id=? AND kind=?", (char_id, kind)
            ).fetchone()
        return [int(x) for x in json.loads(row[0])] if row else []

    def add_misc_int(self, char_id: int, kind: str, value: int) -> tuple[bool, list[int]]:
        cur = self.get_misc_list(char_id, kind)
        added = value not in cur
        if added:
            cur = sorted(set(cur) | {value})
            with self._connect() as db, db:
                db.execute(
                    "INSERT INTO b2_misc_319(char_id,kind,val_json) VALUES (?,?,?) "
                    "ON CONFLICT(char_id,kind) DO UPDATE SET val_json=excluded.val_json",
                    (char_id, kind, json.dumps(cur)),
                )
        return added, cur

    def get_misc_dict(self, char_id: int, kind: str) -> dict[str, int]:
        with self._connect() as db:
            row = db.execute(
                "SELECT val_json FROM b2_misc_319 WHERE char_id=? AND kind=?", (char_id, kind)
            ).fetchone()
        return {str(k): int(v) for k, v in json.loads(row[0]).items()} if row else {}

    def set_misc_dict_entry(self, char_id: int, kind: str, key: str, value: int) -> dict[str, int]:
        cur = self.get_misc_dict(char_id, kind)
        cur[str(key)] = int(value)
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO b2_misc_319(char_id,kind,val_json) VALUES (?,?,?) "
                "ON CONFLICT(char_id,kind) DO UPDATE SET val_json=excluded.val_json",
                (char_id, kind, json.dumps(cur)),
            )
        return cur

    # ---- PackageOpen ----
    def get_pkg_stages(self, char_id: int) -> dict[int, int]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT pkg_id, stage FROM package_capacity_319 WHERE char_id=?", (char_id,)
            ).fetchall()
        return {int(r[0]): int(r[1]) for r in rows}

    def set_pkg_stage(self, char_id: int, pkg_id: int, stage: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO package_capacity_319(char_id,pkg_id,stage) VALUES (?,?,?) "
                "ON CONFLICT(char_id,pkg_id) DO UPDATE SET stage=excluded.stage",
                (char_id, pkg_id, stage),
            )

    # ---- Labels ----
    def get_labels(self, char_id: int) -> tuple[int, list[int]]:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT selected_label, owned_json FROM user_labels_319 WHERE char_id=?", (char_id,)
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO user_labels_319(char_id,selected_label,owned_json) VALUES (?,0,'[0]')", (char_id,))
                return 0, [0]
            return int(row[0]), [int(x) for x in json.loads(row[1] or "[0]")]

    def add_label(self, char_id: int, label_id: int) -> tuple[int, list[int]]:
        sel, owned = self.get_labels(char_id)
        if label_id not in owned:
            owned = sorted(set(owned) | {label_id})
            with self._connect() as db, db:
                db.execute(
                    "UPDATE user_labels_319 SET owned_json=? WHERE char_id=?",
                    (json.dumps(owned), char_id),
                )
        return sel, owned

    def select_label(self, char_id: int, label_id: int) -> bool:
        _, owned = self.get_labels(char_id)
        if label_id != 0 and label_id not in owned:
            return False
        with self._connect() as db, db:
            db.execute("UPDATE user_labels_319 SET selected_label=? WHERE char_id=?", (label_id, char_id))
        return True

    # ---- UserReward ----
    def get_claimed_user_reward_level(self, char_id: int, reward_type: int) -> int:
        with self._connect() as db:
            row = db.execute(
                "SELECT claimed_level FROM user_rewards_319 WHERE char_id=? AND reward_type=?",
                (char_id, reward_type),
            ).fetchone()
        return int(row[0]) if row else 0

    def set_claimed_user_reward_level(self, char_id: int, reward_type: int, level: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO user_rewards_319(char_id,reward_type,claimed_level) VALUES (?,?,?) "
                "ON CONFLICT(char_id,reward_type) DO UPDATE SET claimed_level=excluded.claimed_level",
                (char_id, reward_type, level),
            )

    # ---- SignDayReward ----
    def claim_sign_day_reward(self, char_id: int, day_num: int, is_vip: bool) -> bool:
        month_key = datetime.now(timezone.utc).strftime("%Y-%m")
        with self._connect() as db, db:
            row = db.execute(
                "SELECT 1 FROM sign_day_claims_319 WHERE char_id=? AND day_num=? AND is_vip=? AND month_key=?",
                (char_id, day_num, int(is_vip), month_key),
            ).fetchone()
            if row is not None:
                return False
            db.execute(
                "INSERT INTO sign_day_claims_319(char_id,day_num,is_vip,month_key) VALUES (?,?,?,?)",
                (char_id, day_num, int(is_vip), month_key),
            )
            return True

    def list_sign_day_claims(self, char_id: int) -> tuple[list[int], list[int]]:
        month_key = datetime.now(timezone.utc).strftime("%Y-%m")
        with self._connect() as db:
            rows = db.execute(
                "SELECT day_num, is_vip FROM sign_day_claims_319 WHERE char_id=? AND month_key=? ORDER BY day_num",
                (char_id, month_key),
            ).fetchall()
        normal = [int(r[0]) for r in rows if not int(r[1])]
        vip = [int(r[0]) for r in rows if int(r[1])]
        return normal, vip

    # ---- BlueVipReward ----
    def get_blue_state(self, char_id: int) -> dict[str, Any]:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT last_day_claim, last_high_day_claim, next_level_index FROM blue_rewards_319 WHERE char_id=?",
                (char_id,),
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO blue_rewards_319(char_id) VALUES (?)", (char_id,))
                return {"last_day_claim": "", "last_high_day_claim": "", "next_level_index": 1}
            return {
                "last_day_claim": str(row[0]),
                "last_high_day_claim": str(row[1]),
                "next_level_index": int(row[2]),
            }

    def update_blue_state(
        self,
        char_id: int,
        *,
        last_day_claim: str | None = None,
        last_high_day_claim: str | None = None,
        next_level_index: int | None = None,
    ) -> dict[str, Any]:
        self.get_blue_state(char_id)
        with self._connect() as db, db:
            if last_day_claim is not None:
                db.execute("UPDATE blue_rewards_319 SET last_day_claim=? WHERE char_id=?", (last_day_claim, char_id))
            if last_high_day_claim is not None:
                db.execute("UPDATE blue_rewards_319 SET last_high_day_claim=? WHERE char_id=?", (last_high_day_claim, char_id))
            if next_level_index is not None:
                db.execute("UPDATE blue_rewards_319 SET next_level_index=? WHERE char_id=?", (next_level_index, char_id))
        return self.get_blue_state(char_id)

    # ---- PassiveSkillBinary ----
    def get_passive_skills(self, char_id: int) -> tuple[int, dict[int, list[tuple[int, int]]]]:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT selected_plan, plans_json FROM passive_skills_319 WHERE char_id=?", (char_id,)
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO passive_skills_319(char_id) VALUES (?)", (char_id,))
                return 0, {0: [], 1: []}
            raw_plans = json.loads(row[1] or '{"0": [], "1": []}')
            plans = {int(k): [(int(a), int(b)) for a, b in v] for k, v in raw_plans.items()}
            return int(row[0]), plans

    def save_passive_plan(self, char_id: int, plan_index: int, pairs: list[tuple[int, int]]) -> tuple[int, dict[int, list[tuple[int, int]]]]:
        _, plans = self.get_passive_skills(char_id)
        plans[plan_index] = pairs
        with self._connect() as db, db:
            db.execute(
                "UPDATE passive_skills_319 SET selected_plan=?, plans_json=? WHERE char_id=?",
                (plan_index, json.dumps({str(k): v for k, v in plans.items()}), char_id),
            )
        return plan_index, plans

    # ---- Lottery + HeroGiftBox ----
    def get_lottery(self, char_id: int) -> dict[str, Any]:
        today = _utc_day()
        with self._connect() as db, db:
            row = db.execute(
                "SELECT day_key, free_refresh_left, grids_json, opened_json, hero_box_num "
                "FROM lottery_state_319 WHERE char_id=?",
                (char_id,),
            ).fetchone()
            if row is None:
                grids = self._generate_grids()
                db.execute(
                    "INSERT INTO lottery_state_319(char_id,day_key,free_refresh_left,grids_json,opened_json,hero_box_num) "
                    "VALUES (?,?,3,?,'[]',1)",
                    (char_id, today, json.dumps(grids)),
                )
                return {"day_key": today, "free_refresh_left": 3, "grids": grids, "opened": [], "hero_box_num": 1}
            day_key, free_left, g_json, o_json, hero_num = row
            grids = json.loads(g_json or "[]") or self._generate_grids()
            opened = [int(x) for x in json.loads(o_json or "[]")]
            if str(day_key) != today:
                free_left = 3
                db.execute(
                    "UPDATE lottery_state_319 SET day_key=?, free_refresh_left=3 WHERE char_id=?",
                    (today, char_id),
                )
            return {
                "day_key": today,
                "free_refresh_left": int(free_left),
                "grids": grids,
                "opened": opened,
                "hero_box_num": int(hero_num),
            }

    def save_lottery(
        self, char_id: int, *, free_refresh_left: int, grids: list[dict[str, Any]], opened: list[int], hero_box_num: int | None = None
    ) -> dict[str, Any]:
        today = _utc_day()
        with self._connect() as db, db:
            if hero_box_num is not None:
                db.execute(
                    "UPDATE lottery_state_319 SET day_key=?, free_refresh_left=?, grids_json=?, opened_json=?, hero_box_num=? WHERE char_id=?",
                    (today, free_refresh_left, json.dumps(grids), json.dumps(opened), hero_box_num, char_id),
                )
            else:
                db.execute(
                    "UPDATE lottery_state_319 SET day_key=?, free_refresh_left=?, grids_json=?, opened_json=? WHERE char_id=?",
                    (today, free_refresh_left, json.dumps(grids), json.dumps(opened), char_id),
                )
        return self.get_lottery(char_id)

    @staticmethod
    def _generate_grids() -> list[dict[str, Any]]:
        """[重构版自定] Generate a balanced 9-grid virtual-currency lottery board."""
        rng = random.Random()
        pool = [
            {"star": 200, "bluestone": 0, "exp": 0, "item_id": 0, "item_num": 0},
            {"star": 500, "bluestone": 0, "exp": 0, "item_id": 0, "item_num": 0},
            {"star": 0, "bluestone": 20, "exp": 0, "item_id": 0, "item_num": 0},
            {"star": 0, "bluestone": 0, "exp": 100, "item_id": 0, "item_num": 0},
            {"star": 0, "bluestone": 0, "exp": 0, "item_id": 9401, "item_num": 1},
            {"star": 0, "bluestone": 0, "exp": 0, "item_id": 3001, "item_num": 30},
            {"star": 0, "bluestone": 0, "exp": 0, "item_id": 3051, "item_num": 5},
            {"star": 0, "bluestone": 0, "exp": 0, "item_id": 3101, "item_num": 2},
            {"star": 300, "bluestone": 10, "exp": 50, "item_id": 0, "item_num": 0},
        ]
        rng.shuffle(pool)
        return [{"gridIndex": idx, **entry} for idx, entry in enumerate(pool)]


class B2ProgressionService319:
    """Authoritative 3.19 Batch 2 service wiring 10 previously unused native `.tbl32` tables."""

    def __init__(
        self,
        database: Path,
        wallet_store: Any,
        p2_service: Any,
        *,
        catalog: TableCatalog319 | None = None,
        protos: ProtoRegistry319 | None = None,
    ):
        self.store = B2Store319(database)
        self.wallet_store = wallet_store
        self.p2 = p2_service
        self.protos = protos or default_proto_registry319()
        self.catalog = catalog or default_catalog319()
        self._lock = threading.RLock()

        # Index all Batch 2 native tables from 3.19 .tbl32 ([原版已验证])
        self.gift_bags: dict[int, dict[str, Any]] = self.catalog.by_id("GiftBag")
        self.fudais: dict[int, dict[str, Any]] = self.catalog.by_id("FuDai")
        self.package_open: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["ID"]), int(r["stage"])): r for r in self.catalog.tables["PackageOpen"]["rows"]
        }
        self.exchange_equips: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["equipID"]), int(r["overDueTimeInSec"])): r for r in self.catalog.tables["ExchangeEquip"]["rows"]
        }
        self.labels: dict[int, dict[str, Any]] = self.catalog.by_id("Label")
        self.user_rewards: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["ID"]), int(r["level"])): r for r in self.catalog.tables["UserReward"]["rows"]
        }
        self.sign_day_rewards: dict[int, dict[str, Any]] = self.catalog.by_id("SignDayReward")
        self.blue_vip_rewards: list[dict[str, Any]] = list(self.catalog.tables["BlueVipReward"]["rows"])
        self.warrior_targets: list[dict[str, Any]] = list(self.catalog.tables["WarriorTarget"]["rows"])
        self.square_npcs: dict[int, dict[str, Any]] = self.catalog.by_id("SquareNpcInfo")
        # Batch D native tables ([原版已验证])
        self.function_limits: dict[int, dict[str, Any]] = self.catalog.by_id("FunctionLimit")
        self.share_bases: dict[int, list[dict[str, Any]]] = {}
        for r in self.catalog.tables["ShareBase"]["rows"]:
            self.share_bases.setdefault(int(r["Type"]), []).append(r)
        self.version_broadcasts: list[dict[str, Any]] = list(self.catalog.tables["VersionBoardcast"]["rows"])

    # ---- Cross-Module Helpers (used by P2Service319 & Rooms319) ----

    def package_capacity_bonus(self, char_id: int) -> dict[int, int]:
        """Each PackageOpen stage unlocks +6 slots on that package (matching 3.19 6-column bag grid)."""
        stages = self.store.get_pkg_stages(char_id)
        return {pkg_id: st * 6 for pkg_id, st in stages.items()}

    def open_gift_or_fudai(self, account: str, char_id: int, base_id: int, count: int) -> list[bytes] | None:
        """Called by P2Service319 when player uses an item (`06/08`) matching GiftBag or FuDai."""
        bag_row = self.gift_bags.get(base_id)
        is_fudai = base_id in self.fudais and base_id > 0
        if bag_row is None and not is_fudai:
            return None

        granted_items: list[tuple[int, int, bool, int]] = []
        money_deltas: dict[str, int] = {}
        total_star = 0
        total_exp = 0
        if bag_row is not None:
            for _ in range(max(1, count)):
                if int(bag_row.get("star", 0)) > 0:
                    money_deltas["cash"] = money_deltas.get("cash", 0) + int(bag_row["star"])
                    total_star += int(bag_row["star"])
                if int(bag_row.get("blueStone", 0)) > 0:
                    money_deltas["bind"] = money_deltas.get("bind", 0) + int(bag_row["blueStone"])
                if int(bag_row.get("diamond", 0)) > 0:
                    money_deltas["unbind"] = money_deltas.get("unbind", 0) + int(bag_row["diamond"])
                total_exp += int(bag_row.get("exp", 0))
                granted_items.extend(parse_item_reward_list(bag_row.get("itemList", "")))
        else:
            # [重构版自定] FuDai random reward from verified 3.19 ItemBase pool
            rng = random.Random()
            for _ in range(max(1, count)):
                pick_id, pick_num = rng.choice(_FUDAI_LOOT_POOL)
                granted_items.append((pick_id, pick_num, True, 0))
                money_deltas["cash"] = money_deltas.get("cash", 0) + 100
                total_star += 100

        frames: list[bytes] = []
        if money_deltas:
            self.wallet_store.apply_for_account(
                account,
                money_deltas,
                operation_id=f"b2_open_{char_id}_{base_id}_{time.time_ns()}",
                reason=f"open gift/fudai {base_id} x{count}",
            )
            frames.append(self._wallet_frame(account))
        for gid, gnum, gbind, goverdue in granted_items:
            if gid not in self.p2.catalog.items:
                continue
            try:
                it = self.p2.store.add_item(char_id, gid, gnum, bind=gbind, overdue_sec=goverdue)
                frames.append(self.p2.encode_add_one_item(it))
                frames.append(struct.pack("<BBBH", 6, 0x2F, 1, it.base_id & 0xFFFF))
            except ValueError:
                pass
        # Emit 07/1e S2C_OpenBoxCommand (BoxData PB)
        box_cls = self.protos.get_message_class("command.userdata.BoxData")
        box_pb = box_cls(star=total_star, exp=total_exp, level=1).SerializeToString()
        frames.append(struct.pack("<BBH", 7, 0x1E, len(box_pb)) + box_pb)
        return frames

    def evaluate_warrior_target(self, char_id: int, mode_type: int, elapsed_sec: float, won: bool) -> bytes | None:
        """Evaluate 3.19 WarriorTarget.tbl32 (75 rows) -> 16B 07/7d S2C_NotifyUserTargetResultCommand."""
        if not won:
            return None
        candidates = [r for r in self.warrior_targets if int(r["modeType"]) == mode_type]
        if not candidates:
            return None
        # Choose highest star level (1..3) matching completion speed
        star_level = 3 if elapsed_sec <= 300 else (2 if elapsed_sec <= 600 else 1)
        return struct.pack("<BBIBBII", 7, 0x7D, char_id, star_level, 3, star_level * 100, 0)

    # ---- Encoders ([原版已验证] 3.19 wire formats) ----

    def encode_labels(self, char_id: int) -> bytes:
        sel, owned = self.store.get_labels(char_id)
        return struct.pack("<BBHH", 7, 0x13, sel, len(owned)) + b"".join(struct.pack("<H", x) for x in owned)

    def encode_blue_reward_state(self, char_id: int) -> bytes:
        st = self.store.get_blue_state(char_id)
        today = _utc_day()
        flags = self.p2.store.list_func_used(char_id)
        new_claimed = (99, 779) in flags
        day_claimed = st["last_day_claim"] == today
        high_claimed = st["last_high_day_claim"] == today
        return struct.pack("<BB???H", 7, 0x7C, new_claimed, day_claimed, high_claimed, st["next_level_index"])

    def encode_passive_skills(self, char_id: int, char_level: int = 30) -> bytes:
        sel, plans = self.store.get_passive_skills(char_id)
        vip = self.p2.store.get_vip(char_id, self.p2.catalog)
        bin_cls = self.protos.get_message_class("command.userdata.PassiveSkillBinary")
        plan_cls = self.protos.get_message_class("command.userdata.PassiveSkillPlan")
        item_cls = self.protos.get_message_class("command.userdata.PassiveSkillSeriaData")
        pb_plans = []
        for idx in sorted(plans.keys()):
            pb_plans.append(
                plan_cls(
                    passiveSkillData=[item_cls(skillID=sid, talentPoint=pt) for sid, pt in plans[idx]]
                )
            )
        pb = bin_cls(
            levelAddTalentPointNum=max(1, char_level),
            vipAddTalentPointNum=vip.vip_level if vip.is_vip else 0,
            boughtTalentPointNum=0,
            selectPlanIndex=sel,
            passiveSkillPlan=pb_plans,
        ).SerializeToString()
        return struct.pack("<BBH", 7, 0x35, len(pb)) + pb

    def _build_lottery_grid_pb(self, g: dict[str, Any]):
        g_cls = self.protos.get_message_class("command.userdata.LotteryGridData")
        return g_cls(
            gridIndex=int(g["gridIndex"]),
            star=int(g.get("star", 0)),
            empty=False,
            freeOpenChance=False,
            exp=int(g.get("exp", 0)),
            bluestone=int(g.get("bluestone", 0)),
        )

    def encode_lottery_frames(self, char_id: int, *, fresh_type: int = 0) -> list[bytes]:
        st = self.store.get_lottery(char_id)
        all_cls = self.protos.get_message_class("command.userdata.LotteryAllGridData")
        all_grids = [self._build_lottery_grid_pb(g) for g in st["grids"]]
        opened_bytes = [
            self._build_lottery_grid_pb(g).SerializeToString()
            for g in st["grids"]
            if int(g["gridIndex"]) in st["opened"]
        ]
        pb = all_cls(
            quality=1,
            gridNum=len(all_grids),
            openedGridData=opened_bytes,
            allGridData=all_grids,
            openGridCost=100,
        ).SerializeToString()
        return [
            struct.pack("<BBH", 7, 0x24, st["free_refresh_left"]),
            struct.pack("<BBBH", 7, 0x28, fresh_type, len(pb)) + pb,
            struct.pack("<BBI", 7, 0x56, st["hero_box_num"]),
        ]

    # ---- Login Bootstrap ----

    def is_function_unlocked(self, func_id: int, role_lv: int) -> tuple[bool, str, int]:
        """Check 3.19 FunctionLimit.tbl32 unlock level for a window/feature ID."""
        row = self.function_limits.get(int(func_id))
        if row is None:
            return True, "", 1
        need_lv = int(row.get("LimitLevel", 1))
        name = str(row.get("FuncName", ""))
        return role_lv >= need_lv, name, need_lv

    def encode_share_rewards(self, char_id: int) -> bytes:
        """[原版已验证] 07/5a S2C_SendGameShareRewardCommand: <BBB + uint8[num] typeList."""
        claimed = [t & 0xFF for t in self.store.get_misc_list(char_id, "game_shares") if 0 <= t <= 255]
        return struct.pack("<BBB", 7, 0x5A, len(claimed)) + bytes(claimed)

    def encode_version_broadcast(self) -> bytes | None:
        """[原版已验证] VersionBoardcast.tbl32 login announcement via 05/09."""
        if not self.version_broadcasts:
            return None
        text = str(self.version_broadcasts[0].get("BoardcastText", "")).strip()
        if not text:
            return None
        return encode_system_message(text, channel=1)

    def login_bootstrap_frames(self, char_id: int, *, char_level: int = 30) -> list[bytes]:
        with self._lock:
            frames = [
                self.encode_labels(char_id),
                self.encode_blue_reward_state(char_id),
                self.encode_passive_skills(char_id, char_level=char_level),
                *self.encode_lottery_frames(char_id, fresh_type=0),
                self.encode_share_rewards(char_id),
            ]
            vb = self.encode_version_broadcast()
            if vb is not None:
                frames.append(vb)
            return frames

    # ---- C2S Dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x06 and sub in (0x22, 0x34):
            return True
        if fam == 0x07 and sub in (0x10, 0x11, 0x25, 0x26, 0x37, 0x51, 0x58, 0x5C, 0x67, 0x75, 0x77, 0x8C, 0x95, 0x97, 0x9C, 0x9E, 0xA2):
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        cid = session.selected_character_id
        account = getattr(session, "authenticated_account", None)
        if cid is None or not account:
            return []
        role_lv = getattr(getattr(session.postauth_machine, "character", None), "level", 1) or 1
        lvl_store = getattr(session, "level_store", None)
        if lvl_store is not None:
            try:
                role_lv = int(lvl_store.get_for_account(account).level) or role_lv
            except Exception:
                pass
        fam, sub = payload[0], payload[1]
        with self._lock:
            if fam == 0x06:
                if sub == 0x22 and len(payload) == 4:
                    return self._handle_open_package(account, cid, role_lv, payload[2], payload[3])
                if sub == 0x34 and len(payload) == 10:
                    item_id, overdue_days = struct.unpack_from("<II", payload, 2)
                    return self._handle_exchange_equip(cid, item_id, overdue_days)
                return []
            if fam == 0x07:
                if sub == 0x10 and len(payload) == 4:
                    return self._handle_buy_label(account, cid, role_lv, struct.unpack_from("<H", payload, 2)[0])
                if sub == 0x11 and len(payload) == 4:
                    return self._handle_select_label(cid, struct.unpack_from("<H", payload, 2)[0])
                if sub == 0x25 and len(payload) == 4:
                    return self._handle_fresh_lottery(account, cid)
                if sub == 0x26 and len(payload) == 3:
                    return self._handle_open_lottery_grid(account, cid, payload[2])
                if sub == 0x37 and len(payload) >= 6:
                    return self._handle_save_passive_plan(cid, role_lv, payload)
                if sub == 0x51 and len(payload) == 3:
                    return self._handle_user_reward(account, cid, role_lv, payload[2])
                if sub == 0x58:
                    return self._handle_open_hero_box(account, cid)
                if sub == 0x75:
                    return self._handle_blue_day_reward(account, cid, high=False)
                if sub == 0x8C:
                    return self._handle_blue_day_reward(account, cid, high=True)
                if sub == 0x77:
                    return self._handle_blue_level_reward(account, cid, role_lv)
                if sub == 0x9C and len(payload) == 7:
                    day_num, is_vip = struct.unpack_from("<I?", payload, 2)
                    return self._handle_sign_day_reward(cid, day_num, is_vip)
                if sub == 0x95 and len(payload) == 4:  # C2S_RequestBuyFacialActionCommand
                    action_id, = struct.unpack_from("<H", payload, 2)
                    _added, owned = self.store.add_misc_int(cid, "facial_actions", action_id)
                    return [
                        struct.pack("<BBH", 7, 0x96, len(owned)) + b"".join(struct.pack("<H", a & 0xFFFF) for a in owned),
                        struct.pack("<BBH", 7, 0xA0, action_id),
                    ]
                if sub == 0x97 and len(payload) == 6:  # C2S_BuyUserClubSkillCommand
                    skill_id, skill_lv = struct.unpack_from("<HH", payload, 2)
                    skills = self.store.set_misc_dict_entry(cid, "club_skills", str(skill_id), max(1, skill_lv))
                    return [
                        struct.pack("<BBHH", 7, 0x98, skill_id, max(1, skill_lv)),
                        struct.pack("<BBI", 0x0A, 0x30, len(skills)),
                    ]
                if sub == 0xA2 and len(payload) == 4:  # C2S_RequestLoginDayRewardCommand
                    day, = struct.unpack_from("<H", payload, 2)
                    added, days = self.store.add_misc_int(cid, "login_day_rewards", max(1, day))
                    frames: list[bytes] = []
                    if added:
                        self.wallet_store.apply_for_account(
                            account, {"cash": 100 * max(1, min(day, 7))},
                            operation_id=f"login_day_{cid}_{day}_{time.time_ns()}",
                            reason=f"login day reward {day}",
                        )
                        frames.append(self.p2._wallet_frame(account))
                    body = b"".join(struct.pack("<HB", d & 0xFFFF, 2) for d in days)
                    frames.append(struct.pack("<BBHI", 7, 0xA3, len(days), int(time.time()) - 86400 * 7) + body)
                    return frames
                if sub == 0x9E and len(payload) == 3:  # C2S_CheckOpenWindowCommand (FunctionLimit.tbl32)
                    win_type = payload[2]
                    unlocked, fname, need_lv = self.is_function_unlocked(win_type, role_lv)
                    if not unlocked:
                        return [encode_system_message(f"需要达到 {need_lv} 级才可开启【{fname}】")]
                    return [struct.pack("<BBB", 7, 0x9F, win_type)]
                if sub == 0x5C and len(payload) == 5:  # C2S_GameShareSuccessCommand (ShareBase.tbl32)
                    share_type, sub_type = struct.unpack_from("<BH", payload, 2)
                    rows = self.share_bases.get(share_type)
                    if not rows:
                        return [encode_system_message("分享类型无效")]
                    if sub_type != 0:
                        valid_subs: set[int] = set()
                        for r in rows:
                            for seg in str(r.get("SubType", "0")).split(";"):
                                if seg.strip().isdigit():
                                    valid_subs.add(int(seg.strip()))
                        if valid_subs and 0 not in valid_subs and sub_type not in valid_subs:
                            return [encode_system_message("分享子类型无效")]
                    added, _ = self.store.add_misc_int(cid, "game_shares", share_type)
                    frames = [struct.pack("<BBB", 7, 0x5D, share_type)]
                    if added:
                        self.wallet_store.apply_for_account(
                            account, {"cash": 100},
                            operation_id=f"share_{cid}_{share_type}_{time.time_ns()}",
                            reason=f"game share reward type {share_type}",
                        )
                        frames.append(self.p2._wallet_frame(account))
                    return frames
                if sub == 0x67 and len(payload) == 3:  # C2S_RequestCompleteGuideStageCommand
                    stage = payload[2]
                    self.store.add_misc_int(cid, "guide_stages", stage)
                    return [struct.pack("<BBBH", 7, 0x68, stage, 0)]
        return []

    # ---- Individual Handlers ----

    def _handle_open_package(self, account: str, cid: int, role_lv: int, pkg_id: int, stage_idx: int) -> list[bytes]:
        stages = self.store.get_pkg_stages(cid)
        next_stage = stages.get(pkg_id, 0) + 1
        req_stage = stage_idx if stage_idx >= next_stage else next_stage
        row = self.package_open.get((pkg_id, req_stage)) or self.package_open.get((pkg_id, next_stage))
        if row is None:
            return [encode_system_message("该背包已达到最大扩容阶段")]
        if role_lv < int(row["needLevel"]):
            return [encode_system_message(f"需要达到 {row['needLevel']} 级才可扩容")]
        mtype = int(row["moneyType"])
        cost = int(row["moneyValue"])
        field = MONEY_TYPE_TO_FIELD.get(mtype, "cash")
        if cost > 0:
            try:
                self.wallet_store.apply_for_account(
                    account, {field: -cost},
                    operation_id=f"pkg_open_{cid}_{pkg_id}_{row['stage']}_{time.time_ns()}",
                    reason=f"expand package {pkg_id} stage {row['stage']}",
                )
            except InsufficientBalanceError:
                return [encode_system_message("货币不足，无法扩容背包")]
        self.store.set_pkg_stage(cid, pkg_id, int(row["stage"]))
        vip = self.p2.store.get_vip(cid, self.p2.catalog)
        return [self._wallet_frame(account), self.p2.encode_package_capacities(vip.is_vip, cid)]

    def _handle_exchange_equip(self, cid: int, equip_id: int, overdue_days: int) -> list[bytes]:
        row = self.exchange_equips.get((equip_id, overdue_days))
        if row is None:
            # Fallback to first matching equip_id entry if client passes 0/permanent
            row = next((r for (eid, _), r in self.exchange_equips.items() if eid == equip_id), None)
        if row is None:
            return [encode_system_message("未找到对应的装备兑换配方")]
        materials = _parse_material_list(row["materialList"])
        if not materials:
            return [encode_system_message("兑换配方材料为空")]
        bag = self.p2.store.list_items(cid)
        # Verify sufficient total quantity per material base_id
        for mat_id, need_qty in materials:
            have = sum(it.num for it in bag if it.base_id == mat_id and it.pkg_id in (PKG_MAIN, PKG_MAIN_2, PKG_VIP))
            if have < need_qty:
                return [encode_system_message("兑换材料不足")]
        # Consume materials across stacks
        frames: list[bytes] = []
        for mat_id, need_qty in materials:
            rem_need = need_qty
            for it in [x for x in self.p2.store.list_items(cid) if x.base_id == mat_id and x.pkg_id in (PKG_MAIN, PKG_MAIN_2, PKG_VIP)]:
                if rem_need <= 0:
                    break
                take = min(it.num, rem_need)
                _, left = self.p2.store.consume_item(cid, it.serial_id, take)
                rem_need -= take
                frames.append(
                    struct.pack("<BBI", 6, 3, it.serial_id) if left == 0 else struct.pack("<BBIH", 6, 0x0A, it.serial_id, left)
                )
        overdue_sec = int(row["overDueTimeInSec"]) * 86400 if int(row["overDueTimeInSec"]) > 0 else 0
        new_it = self.p2.store.add_item(cid, equip_id, 1, bind=True, overdue_sec=overdue_sec)
        frames.append(self.p2.encode_add_one_item(new_it))
        frames.append(struct.pack("<BBBH", 6, 0x2F, 1, new_it.base_id & 0xFFFF))
        return frames

    def _handle_buy_label(self, account: str, cid: int, role_lv: int, label_id: int) -> list[bytes]:
        row = self.labels.get(label_id)
        if row is None:
            return [encode_system_message("称号不存在")]
        if role_lv < int(row["needLevel"]):
            return [encode_system_message(f"需要达到 {row['needLevel']} 级才可购买该称号")]
        _, owned = self.store.get_labels(cid)
        if label_id in owned:
            self.store.select_label(cid, label_id)
            return [struct.pack("<BBH", 7, 0x12, label_id)]
        mtype, cost = _parse_label_price(row["price"])
        field = MONEY_TYPE_TO_FIELD.get(mtype, "cash")
        if cost > 0:
            try:
                self.wallet_store.apply_for_account(
                    account, {field: -cost},
                    operation_id=f"label_{cid}_{label_id}_{time.time_ns()}",
                    reason=f"buy label {label_id}",
                )
            except InsufficientBalanceError:
                return [encode_system_message("货币不足，无法购买称号")]
        self.store.add_label(cid, label_id)
        self.store.select_label(cid, label_id)
        return [
            self._wallet_frame(account),
            struct.pack("<BBH", 7, 0x14, label_id),
            struct.pack("<BBH", 7, 0x12, label_id),
        ]

    def _handle_select_label(self, cid: int, label_id: int) -> list[bytes]:
        if not self.store.select_label(cid, label_id):
            return [encode_system_message("尚未拥有该称号")]
        return [struct.pack("<BBH", 7, 0x12, label_id)]

    def _handle_fresh_lottery(self, account: str, cid: int) -> list[bytes]:
        st = self.store.get_lottery(cid)
        free_left = st["free_refresh_left"]
        frames: list[bytes] = []
        if free_left > 0:
            free_left -= 1
        else:
            # [重构版自定] 100 stars for extra refreshes after daily free quota
            try:
                self.wallet_store.apply_for_account(
                    account, {"cash": -100},
                    operation_id=f"lot_fresh_{cid}_{time.time_ns()}",
                    reason="refresh lottery grid",
                )
            except InsufficientBalanceError:
                return [encode_system_message("星币不足，无法刷新九宫格")]
            frames.append(self._wallet_frame(account))
        new_grids = self.store._generate_grids()
        self.store.save_lottery(cid, free_refresh_left=free_left, grids=new_grids, opened=[])
        frames.extend(self.encode_lottery_frames(cid, fresh_type=1))
        return frames

    def _handle_open_lottery_grid(self, account: str, cid: int, grid_idx: int) -> list[bytes]:
        st = self.store.get_lottery(cid)
        if not 0 <= grid_idx < len(st["grids"]) or grid_idx in st["opened"]:
            return [encode_system_message("该格子已开启或无效")]
        open_cost = 100
        try:
            self.wallet_store.apply_for_account(
                account, {"cash": -open_cost},
                operation_id=f"lot_open_{cid}_{grid_idx}_{time.time_ns()}",
                reason=f"open lottery grid {grid_idx}",
            )
        except InsufficientBalanceError:
            return [encode_system_message("星币不足，无法开启抽奖格子")]
        grid = st["grids"][grid_idx]
        new_opened = sorted([*st["opened"], grid_idx])
        self.store.save_lottery(cid, free_refresh_left=st["free_refresh_left"], grids=st["grids"], opened=new_opened)

        deltas: dict[str, int] = {}
        if int(grid.get("star", 0)) > 0:
            deltas["cash"] = int(grid["star"])
        if int(grid.get("bluestone", 0)) > 0:
            deltas["bind"] = int(grid["bluestone"])
        if deltas:
            self.wallet_store.apply_for_account(
                account, deltas,
                operation_id=f"lot_prize_{cid}_{grid_idx}_{time.time_ns()}",
                reason=f"lottery prize grid {grid_idx}",
            )
        pb = self._build_lottery_grid_pb(grid).SerializeToString()
        frames: list[bytes] = [
            struct.pack("<BBIH", 7, 0x27, open_cost, len(pb)) + pb,
            self._wallet_frame(account),
        ]
        if int(grid.get("item_id", 0)) > 0:
            frames.extend(self.p2.grant_item(cid, int(grid["item_id"]), max(1, int(grid.get("item_num", 1)))))
        return frames

    def _handle_save_passive_plan(self, cid: int, role_lv: int, payload: bytes) -> list[bytes]:
        plan_index, num = struct.unpack_from("<HH", payload, 2)
        if plan_index > 3 or len(payload) < 6 + num * 3:
            return []
        pairs: list[tuple[int, int]] = []
        total_pts = 0
        for i in range(num):
            sid, pt = struct.unpack_from("<HB", payload, 6 + i * 3)
            pairs.append((sid, pt))
            total_pts += pt
        vip = self.p2.store.get_vip(cid, self.p2.catalog)
        max_pts = max(1, role_lv) + (vip.vip_level if vip.is_vip else 0)
        if total_pts > max_pts:
            return [encode_system_message(f"天赋点超出上限（可用 {max_pts} 点）")]
        self.store.save_passive_plan(cid, plan_index, pairs)
        return [self.encode_passive_skills(cid, char_level=role_lv)]

    def _handle_user_reward(self, account: str, cid: int, role_lv: int, reward_type: int) -> list[bytes]:
        claimed_lv = self.store.get_claimed_user_reward_level(cid, reward_type)
        # Find next unclaimed milestone row for reward_type where level <= role_lv
        candidates = sorted(
            (lv, row) for (rt, lv), row in self.user_rewards.items()
            if rt == reward_type and lv > claimed_lv and lv <= role_lv
        )
        if not candidates:
            return [encode_system_message("暂无可领取的成长奖励")]
        target_lv, row = candidates[0]
        deltas: dict[str, int] = {}
        if int(row.get("StarsNum", 0)) > 0:
            deltas["cash"] = int(row["StarsNum"])
        if int(row.get("SapphireNum", 0)) > 0:
            deltas["bind"] = int(row["SapphireNum"])
        if int(row.get("DiamondNum", 0)) > 0:
            deltas["unbind"] = int(row["DiamondNum"])
        if deltas:
            self.wallet_store.apply_for_account(
                account, deltas,
                operation_id=f"user_reward_{cid}_{reward_type}_{target_lv}",
                reason=f"UserReward type={reward_type} lv={target_lv}",
            )
        self.store.set_claimed_user_reward_level(cid, reward_type, target_lv)
        frames = [struct.pack("<BBB", 7, 0x52, reward_type)]
        if deltas:
            frames.append(self._wallet_frame(account))
        for gid, gnum, gbind, goverdue in parse_item_reward_list(row.get("Item", "")):
            if gid in self.p2.catalog.items:
                frames.extend(self.p2.grant_item(cid, gid, gnum, bind=gbind))
        return frames

    def _handle_open_hero_box(self, account: str, cid: int) -> list[bytes]:
        st = self.store.get_lottery(cid)
        if st["hero_box_num"] <= 0:
            return [encode_system_message("当前没有可开启的勇士宝箱")]
        new_num = st["hero_box_num"] - 1
        self.store.save_lottery(
            cid, free_refresh_left=st["free_refresh_left"], grids=st["grids"], opened=st["opened"], hero_box_num=new_num
        )
        frames = self.open_gift_or_fudai(account, cid, 9401, 1) or []
        frames.append(struct.pack("<BBI", 7, 0x56, new_num))
        return frames

    def _handle_blue_day_reward(self, account: str, cid: int, *, high: bool) -> list[bytes]:
        today = _utc_day()
        st = self.store.get_blue_state(cid)
        key = "last_high_day_claim" if high else "last_day_claim"
        resp_sub = 0x8B if high else 0x76
        if st[key] == today:
            return [struct.pack("<BBB", 7, resp_sub, 1)]
        row = self.blue_vip_rewards[1 if high and len(self.blue_vip_rewards) > 1 else 0]
        deltas: dict[str, int] = {}
        if int(row.get("star", 0)) > 0:
            deltas["cash"] = int(row["star"])
        if int(row.get("blueStone", 0)) > 0:
            deltas["bind"] = int(row["blueStone"])
        if deltas:
            self.wallet_store.apply_for_account(
                account, deltas,
                operation_id=f"blue_{'high_' if high else ''}day_{cid}_{today}",
                reason="free nostalgia blue daily reward",
            )
        self.store.update_blue_state(cid, **{key: today})
        frames = [struct.pack("<BBB", 7, resp_sub, 0), self.encode_blue_reward_state(cid)]
        if deltas:
            frames.append(self._wallet_frame(account))
        for gid, gnum, gbind, _ in parse_item_reward_list(row.get("itemList", "")):
            if gid in self.p2.catalog.items:
                frames.extend(self.p2.grant_item(cid, gid, gnum, bind=gbind))
        return frames

    def _handle_blue_level_reward(self, account: str, cid: int, role_lv: int) -> list[bytes]:
        st = self.store.get_blue_state(cid)
        idx = st["next_level_index"]
        if idx < 1 or idx > len(self.blue_vip_rewards):
            return [struct.pack("<BBBB", 7, 0x78, 1, idx & 0xFF)]
        row = self.blue_vip_rewards[idx - 1]
        if role_lv < int(row.get("level", 1)):
            return [struct.pack("<BBBB", 7, 0x78, 2, idx & 0xFF)]
        deltas: dict[str, int] = {}
        if int(row.get("star", 0)) > 0:
            deltas["cash"] = int(row["star"])
        if int(row.get("blueStone", 0)) > 0:
            deltas["bind"] = int(row["blueStone"])
        if deltas:
            self.wallet_store.apply_for_account(
                account, deltas,
                operation_id=f"blue_lv_{cid}_{idx}",
                reason=f"free nostalgia blue level reward idx={idx}",
            )
        next_idx = idx + 1
        self.store.update_blue_state(cid, next_level_index=next_idx)
        frames = [struct.pack("<BBBB", 7, 0x78, 0, next_idx & 0xFF), self.encode_blue_reward_state(cid)]
        if deltas:
            frames.append(self._wallet_frame(account))
        for gid, gnum, gbind, _ in parse_item_reward_list(row.get("itemList", "")):
            if gid in self.p2.catalog.items:
                frames.extend(self.p2.grant_item(cid, gid, gnum, bind=gbind))
        return frames

    def _handle_sign_day_reward(self, cid: int, day_num: int, is_vip: bool) -> list[bytes]:
        row = self.sign_day_rewards.get(day_num)
        if row is None:
            return [encode_system_message("累签奖励档位无效")]
        sign_st = self.p2.store.get_signin(cid)
        if len(sign_st["signed_days"]) < day_num:
            return [encode_system_message(f"本月累计签到未满 {day_num} 天")]
        if is_vip:
            vip = self.p2.store.get_vip(cid, self.p2.catalog)
            if not vip.is_vip:
                return [encode_system_message("需要 VIP 状态才可领取 VIP 累签礼")]
        if not self.store.claim_sign_day_reward(cid, day_num, is_vip):
            return [encode_system_message("该累签奖励已领取")]
        reward_item_id = int(row["vipReward"] if is_vip else row["normalReward"])
        frames = self.p2.grant_item(cid, reward_item_id, 1)
        normal_claims, vip_claims = self.store.list_sign_day_claims(cid)
        frames.append(self.p2.encode_signin_data(sign_st, normal_claims=normal_claims, vip_claims=vip_claims))
        return frames

    def _wallet_frame(self, account: str) -> bytes:
        bal = self.wallet_store.get_for_account(account)
        return encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind)
