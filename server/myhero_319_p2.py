"""3.19 P2 Subsystem: Inventory/Fashion Suites, Virtual-Currency Shop, VIP, Mail, Sign-In, and Config Persistence.

Evidence & policy boundaries:
- Wire formats, protobuf schemas (`Item.proto`, `ItemAttribute.proto`, `Mail.proto`, `UserData.proto`,
  `SystemConfig.proto`), `eMoneyType_*` (1=BlueStone/bind, 2=Diamond/unbind, 3=Star/cash),
  `ePackageID_*` (1=Main, 2=Time, 3=Equip, 4=Vip, 5=Temp, 6=Main_2), and all 3.19 `.tbl32` rows
  (`ShopItem`, `ItemBase`, `EquipBase`, `Suite`, `LoginSignReward`, `VipLevel`, `VipType`) are
  [原版已验证] directly from `artifacts/myhero_319_baseline`.
- Real-money payments (`1a/01`, `1a/02`) are permanently disabled; shop/VIP only use virtual currencies.
- Default unlocked bag capacity (25), virtual-currency VIP opening policy, repair-sign fee, and
  unconfirmed overflow/consumable rules are explicitly documented as [重构版自定].
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
import struct
import time
from typing import Any, Callable, Iterable

from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_protocol import ProtoRegistry319, default_proto_registry319
from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
from server.myhero_money_codec import encode_money_snapshot
from server.myhero_wallets import InsufficientBalanceError, WalletStore

# [原版已验证] 3.19 EngineCore.dll @ 0x1014401a..0x10144368
MONEY_BLUESTONE = 1  # bind
MONEY_DIAMOND = 2    # unbind
MONEY_STAR = 3       # cash

MONEY_TYPE_TO_FIELD = {
    MONEY_BLUESTONE: "bind",
    MONEY_DIAMOND: "unbind",
    MONEY_STAR: "cash",
}

PKG_MAIN = 1
PKG_TIME = 2
PKG_EQUIP = 3
PKG_VIP = 4
PKG_TEMP = 5
PKG_MAIN_2 = 6

VALID_PACKAGES = frozenset({PKG_MAIN, PKG_TIME, PKG_EQUIP, PKG_VIP, PKG_TEMP, PKG_MAIN_2})
BAG_PACKAGES = (PKG_MAIN, PKG_MAIN_2, PKG_VIP)

# [重构版自定] Default unlocked grid counts within 3.19 client's 25-cell UI layout.
DEFAULT_MAIN_CAPACITY = 25
DEFAULT_MAIN2_CAPACITY = 25
DEFAULT_VIP_CAPACITY = 25
DEFAULT_TEMP_CAPACITY = 25

MAIL_STATE_UNREAD = 1
MAIL_STATE_READ = 2
MAIL_STATE_CLAIMED = 3

MAIL_TYPE_SYSTEM = 1
MAIL_TYPE_USER = 2
MAIL_TYPE_GIFT = 3


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _today_ymd() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _today_ym() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _today_day() -> int:
    return datetime.now(timezone.utc).day


def encode_system_message(text: str, channel: int = 1) -> bytes:
    """[原版已验证] S2C 05/09 S2C_SystemMessageUserCommand: <BBH + utf8 bytes."""
    raw = text.encode("utf-8")
    return struct.pack("<BBBH", 5, 9, channel & 0xFF, len(raw)) + raw


def parse_shop_prices(price_str: str) -> dict[tuple[int, int], int]:
    """Parse 3.19 ShopItem.tbl32 `price` ('moneyType-cost-overdueSec;...') -> {(moneyType, overdueSec): cost}."""
    out: dict[tuple[int, int], int] = {}
    for part in str(price_str or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = part.split("-")
        if len(bits) != 3:
            continue
        try:
            mtype, cost, overdue = int(bits[0]), int(bits[1]), int(bits[2])
        except ValueError:
            continue
        if mtype in MONEY_TYPE_TO_FIELD and cost >= 0 and overdue >= 0:
            out[(mtype, overdue)] = cost
    return out


def parse_item_reward_list(text: str) -> list[tuple[int, int, bool, int]]:
    """Parse 3.19 'itemBaseID-num-bind-overdueSec;...' reward strings (e.g. LoginSignReward / VipLevel)."""
    items: list[tuple[int, int, bool, int]] = []
    for part in str(text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = part.split("-")
        if len(bits) < 2:
            continue
        try:
            base_id = int(bits[0])
            num = int(bits[1])
            bind = bool(int(bits[2])) if len(bits) >= 3 else True
            overdue = int(bits[3]) if len(bits) >= 4 else 0
        except ValueError:
            continue
        if base_id > 0 and num > 0:
            items.append((base_id, num, bind, overdue))
    return items


@dataclass(frozen=True, slots=True)
class BagItem319:
    serial_id: int
    char_id: int
    base_id: int
    pkg_id: int
    slot: int
    num: int
    bind: bool
    overdue_sec: int
    used: bool
    viewed: bool
    init_day: int


@dataclass(frozen=True, slots=True)
class VipState319:
    char_id: int
    vip_type: int
    vip_level: int
    grow_value: int
    end_time_sec: int
    is_vip: bool
    last_daily_reward_day: str
    last_overdue_notice_day: str


@dataclass(frozen=True, slots=True)
class SuiteActivation319:
    suite_id: int
    name: str
    required_items: tuple[int, ...]
    buff_ids: tuple[int, ...]
    affect_statuses: tuple[int, ...]


class P2Catalog319:
    """Read-only indexed view over 3.19 P2 tables from TableCatalog319."""

    def __init__(self, catalog: TableCatalog319 | None = None):
        cat = catalog or default_catalog319()
        self.items: dict[int, dict[str, Any]] = {
            int(r["id"]): r for r in cat.tables["ItemBase"]["rows"]
        }
        self.equips: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["EquipBase"]["rows"]
        }
        self.shop_items: dict[tuple[int, int, int, int], dict[str, Any]] = {}
        self.shop_prices: dict[tuple[int, int, int, int], dict[tuple[int, int], int]] = {}
        for r in cat.tables["ShopItem"]["rows"]:
            key = (int(r["ID"]), int(r["firstPageID"]), int(r["secondPageID"]), int(r["pos"]))
            self.shop_items[key] = r
            self.shop_prices[key] = parse_shop_prices(r.get("price", ""))
        self.suites: list[SuiteActivation319] = []
        for r in cat.tables["Suite"]["rows"]:
            req = tuple(int(x) for x in str(r.get("groupList", "")).split(";") if x.strip().isdigit())
            buffs = tuple(int(x) for x in str(r.get("buffIDList", "")).split(";") if x.strip().isdigit())
            aff = tuple(
                int(chunk)
                for chunk in str(r.get("SuiteAffectStatus", "")).replace(";", "-").split("-")
                if chunk.strip().isdigit()
            )
            if req:
                self.suites.append(SuiteActivation319(
                    suite_id=int(r["ID"]),
                    name=str(r.get("groupName", "")),
                    required_items=req,
                    buff_ids=buffs,
                    affect_statuses=aff,
                ))
        self.sign_rewards: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["LoginSignReward"]["rows"]
        }
        self.vip_levels: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["VipLevel"]["rows"]
        }
        self.vip_types: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["VipType"]["rows"]
        }
        self.vip_open_by_days: dict[int, dict[str, Any]] = {
            int(r["VipTimeInDay"]): r for r in cat.tables["VipOpen"]["rows"]
        }

    def active_suites(self, equipped_base_ids: Iterable[int]) -> list[SuiteActivation319]:
        """Return every 3.19 fashion suite whose full required piece set is currently equipped."""
        equipped = set(equipped_base_ids)
        return [s for s in self.suites if set(s.required_items).issubset(equipped)]

    def vip_level_for_grow(self, grow_value: int, is_vip: bool) -> int:
        """Compute 3.19 VIP level from VipLevel.tbl32 `maxGrowValue` thresholds."""
        if not is_vip:
            return 0
        level = 1
        for lv_id in sorted(self.vip_levels):
            if lv_id <= 0:
                continue
            level = lv_id
            if grow_value < int(self.vip_levels[lv_id]["maxGrowValue"]):
                break
        return level


_P2_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS bag_items_319 (
        serial_id INTEGER PRIMARY KEY AUTOINCREMENT,
        char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        base_id INTEGER NOT NULL,
        pkg_id INTEGER NOT NULL,
        slot INTEGER NOT NULL,
        num INTEGER NOT NULL CHECK (num >= 1),
        bind INTEGER NOT NULL DEFAULT 1,
        overdue_sec INTEGER NOT NULL DEFAULT 0,
        used INTEGER NOT NULL DEFAULT 0,
        viewed INTEGER NOT NULL DEFAULT 0,
        init_day INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        UNIQUE(char_id, pkg_id, slot)
    )""",
    """CREATE TABLE IF NOT EXISTS vip_state_319 (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE,
        vip_type INTEGER NOT NULL DEFAULT 0,
        vip_level INTEGER NOT NULL DEFAULT 0,
        grow_value INTEGER NOT NULL DEFAULT 0,
        end_time_sec INTEGER NOT NULL DEFAULT 0,
        is_vip INTEGER NOT NULL DEFAULT 0,
        last_daily_reward_day TEXT NOT NULL DEFAULT '',
        last_overdue_notice_day TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS mails_319 (
        mail_id INTEGER PRIMARY KEY AUTOINCREMENT,
        to_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        from_char_id INTEGER NOT NULL DEFAULT 0,
        from_name TEXT NOT NULL DEFAULT '系统',
        mail_type INTEGER NOT NULL DEFAULT 1,
        mail_state INTEGER NOT NULL DEFAULT 1,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        money_type INTEGER NOT NULL DEFAULT 0,
        money_amount INTEGER NOT NULL DEFAULT 0,
        items_json TEXT NOT NULL DEFAULT '[]',
        attachment_claimed INTEGER NOT NULL DEFAULT 0,
        created_at_sec INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS signin_state_319 (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE,
        month_ym TEXT NOT NULL,
        continue_days INTEGER NOT NULL DEFAULT 0,
        last_sign_date TEXT NOT NULL DEFAULT '',
        signed_days_json TEXT NOT NULL DEFAULT '[]',
        repair_days_json TEXT NOT NULL DEFAULT '[]',
        month_rewards_json TEXT NOT NULL DEFAULT '[]',
        vip_month_rewards_json TEXT NOT NULL DEFAULT '[]',
        week_reward_week TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS user_config_319 (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE,
        config_pb BLOB,
        sys_info_pb BLOB,
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS func_used_319 (
        char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        func_type INTEGER NOT NULL,
        func_id INTEGER NOT NULL,
        PRIMARY KEY (char_id, func_type, func_id)
    )""",
)


class P2Store319:
    """SQLite WAL persistence for 3.19 P2 inventory, VIP, mail, sign-in, and client config."""

    def __init__(self, db_path: str | Path):
        self.path = _checked_db_path(db_path).resolve()
        with self._connect() as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            for stmt in _P2_SCHEMA:
                db.execute(stmt)

    @contextlib.contextmanager
    def _connect(self):
        db = sqlite3.connect(
            self.path.as_uri() + "?mode=rw",
            uri=True,
            timeout=DEFAULT_BUSY_TIMEOUT_SECONDS,
        )
        try:
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @staticmethod
    def _row_to_item(row: tuple) -> BagItem319:
        return BagItem319(
            serial_id=int(row[0]),
            char_id=int(row[1]),
            base_id=int(row[2]),
            pkg_id=int(row[3]),
            slot=int(row[4]),
            num=int(row[5]),
            bind=bool(row[6]),
            overdue_sec=int(row[7]),
            used=bool(row[8]),
            viewed=bool(row[9]),
            init_day=int(row[10]),
        )

    def list_items(self, char_id: int) -> list[BagItem319]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? ORDER BY pkg_id, slot",
                (char_id,),
            ).fetchall()
        return [self._row_to_item(r) for r in rows]

    def get_item(self, char_id: int, serial_id: int) -> BagItem319 | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
        return self._row_to_item(row) if row else None

    def _find_free_slot(self, db: sqlite3.Connection, char_id: int, packages: tuple[int, ...], cap: int = 25) -> tuple[int, int] | None:
        for pkg in packages:
            used = {
                int(r[0])
                for r in db.execute(
                    "SELECT slot FROM bag_items_319 WHERE char_id=? AND pkg_id=?",
                    (char_id, pkg),
                ).fetchall()
            }
            for s in range(cap):
                if s not in used:
                    return pkg, s
        return None

    def add_item_in_tx(
        self,
        db: sqlite3.Connection,
        char_id: int,
        base_id: int,
        num: int,
        *,
        bind: bool = True,
        overdue_sec: int = 0,
        packages: tuple[int, ...] = (PKG_MAIN, PKG_MAIN_2, PKG_TEMP),
    ) -> BagItem319:
        slot_pos = self._find_free_slot(db, char_id, packages)
        if slot_pos is None:
            raise ValueError("bag full")
        pkg_id, slot = slot_pos
        now_sec = int(time.time())
        abs_overdue = (now_sec + overdue_sec) if overdue_sec > 0 else 0
        init_day = (overdue_sec // 86400) if overdue_sec > 0 else 0
        cur = db.execute(
            "INSERT INTO bag_items_319(char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day,created_at) "
            "VALUES (?,?,?,?,?,?,?,0,0,?,?)",
            (char_id, base_id, pkg_id, slot, num, int(bind), abs_overdue, init_day, _utc_now()),
        )
        return BagItem319(
            serial_id=int(cur.lastrowid),
            char_id=char_id,
            base_id=base_id,
            pkg_id=pkg_id,
            slot=slot,
            num=num,
            bind=bind,
            overdue_sec=abs_overdue,
            used=False,
            viewed=False,
            init_day=init_day,
        )

    def add_item(
        self,
        char_id: int,
        base_id: int,
        num: int = 1,
        *,
        bind: bool = True,
        overdue_sec: int = 0,
        packages: tuple[int, ...] = (PKG_MAIN, PKG_MAIN_2, PKG_TEMP),
    ) -> BagItem319:
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            return self.add_item_in_tx(db, char_id, base_id, num, bind=bind, overdue_sec=overdue_sec, packages=packages)

    def move_item(self, char_id: int, serial_id: int, dest_pkg: int, dest_slot: int) -> BagItem319:
        if dest_pkg not in VALID_PACKAGES or not 0 <= dest_slot <= 255:
            raise ValueError("invalid destination location")
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
            if row is None:
                raise ValueError("item not found")
            occ = db.execute(
                "SELECT serial_id FROM bag_items_319 WHERE char_id=? AND pkg_id=? AND slot=?",
                (char_id, dest_pkg, dest_slot),
            ).fetchone()
            if occ is not None and int(occ[0]) != serial_id:
                raise ValueError("destination slot occupied")
            used_flag = 1 if dest_pkg == PKG_EQUIP else int(row[8])
            db.execute(
                "UPDATE bag_items_319 SET pkg_id=?, slot=?, used=?, viewed=1 WHERE serial_id=?",
                (dest_pkg, dest_slot, used_flag, serial_id),
            )
            return BagItem319(
                int(row[0]), int(row[1]), int(row[2]), dest_pkg, dest_slot,
                int(row[5]), bool(row[6]), int(row[7]), bool(used_flag), True, int(row[10]),
            )

    def swap_items(self, char_id: int, src_id: int, dest_id: int, dest_pkg: int, dest_slot: int) -> tuple[BagItem319, BagItem319]:
        if dest_pkg not in VALID_PACKAGES or not 0 <= dest_slot <= 255:
            raise ValueError("invalid swap location")
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            srow = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, src_id),
            ).fetchone()
            drow = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, dest_id),
            ).fetchone()
            if srow is None or drow is None or src_id == dest_id:
                raise ValueError("swap items not found")
            src_pkg, src_slot = int(srow[3]), int(srow[4])
            # Temporary negative slot to satisfy UNIQUE(char_id, pkg_id, slot)
            db.execute("UPDATE bag_items_319 SET slot=-1 WHERE serial_id=?", (src_id,))
            db.execute("UPDATE bag_items_319 SET pkg_id=?, slot=?, viewed=1 WHERE serial_id=?", (src_pkg, src_slot, dest_id))
            db.execute("UPDATE bag_items_319 SET pkg_id=?, slot=?, viewed=1 WHERE serial_id=?", (dest_pkg, dest_slot, src_id))
            src_new = BagItem319(
                int(srow[0]), int(srow[1]), int(srow[2]), dest_pkg, dest_slot,
                int(srow[5]), bool(srow[6]), int(srow[7]), bool(dest_pkg == PKG_EQUIP or srow[8]), True, int(srow[10]),
            )
            dst_new = BagItem319(
                int(drow[0]), int(drow[1]), int(drow[2]), src_pkg, src_slot,
                int(drow[5]), bool(drow[6]), int(drow[7]), bool(src_pkg == PKG_EQUIP or drow[8]), True, int(drow[10]),
            )
            return src_new, dst_new

    def sort_package(self, char_id: int, pkg_id: int) -> list[int]:
        if pkg_id not in (PKG_MAIN, PKG_MAIN_2, PKG_VIP, PKG_TEMP):
            return []
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT serial_id, base_id FROM bag_items_319 WHERE char_id=? AND pkg_id=? ORDER BY base_id, serial_id",
                (char_id, pkg_id),
            ).fetchall()
            for idx, (sid, _) in enumerate(rows):
                db.execute("UPDATE bag_items_319 SET slot=? WHERE serial_id=?", (-(idx + 1), sid))
            for idx, (sid, _) in enumerate(rows):
                db.execute("UPDATE bag_items_319 SET slot=? WHERE serial_id=?", (idx, sid))
            return [int(r[0]) for r in rows]

    def consume_item(self, char_id: int, serial_id: int, count: int) -> tuple[BagItem319, int]:
        """Decrement item stack by `count`; returns (original_item, remaining_num)."""
        if count <= 0:
            raise ValueError("count must be positive")
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
            if row is None:
                raise ValueError("item not found")
            item = self._row_to_item(row)
            if count > item.num:
                raise ValueError("insufficient quantity")
            rem = item.num - count
            if rem == 0:
                db.execute("DELETE FROM bag_items_319 WHERE serial_id=?", (serial_id,))
            else:
                db.execute("UPDATE bag_items_319 SET num=? WHERE serial_id=?", (rem, serial_id))
            return item, rem

    def split_item(self, char_id: int, serial_id: int, split_num: int, dest_pkg: int, dest_slot: int) -> tuple[BagItem319, BagItem319]:
        if split_num <= 0 or dest_pkg not in VALID_PACKAGES or not 0 <= dest_slot <= 255:
            raise ValueError("invalid split request")
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
            if row is None or int(row[5]) <= split_num:
                raise ValueError("insufficient stack to split")
            occ = db.execute(
                "SELECT serial_id FROM bag_items_319 WHERE char_id=? AND pkg_id=? AND slot=?",
                (char_id, dest_pkg, dest_slot),
            ).fetchone()
            if occ is not None:
                raise ValueError("destination slot occupied")
            rem = int(row[5]) - split_num
            db.execute("UPDATE bag_items_319 SET num=?, viewed=1 WHERE serial_id=?", (rem, serial_id))
            cur = db.execute(
                "INSERT INTO bag_items_319(char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (char_id, int(row[2]), dest_pkg, dest_slot, split_num, int(row[6]), int(row[7]), 0, 1, int(row[10]), _utc_now()),
            )
            src_it = BagItem319(
                int(row[0]), char_id, int(row[2]), int(row[3]), int(row[4]),
                rem, bool(row[6]), int(row[7]), bool(row[8]), True, int(row[10]),
            )
            dst_it = BagItem319(
                int(cur.lastrowid), char_id, int(row[2]), dest_pkg, dest_slot,
                split_num, bool(row[6]), int(row[7]), False, True, int(row[10]),
            )
            return src_it, dst_it

    def union_items(self, char_id: int, src_id: int, dest_id: int) -> BagItem319:
        if src_id == dest_id:
            raise ValueError("cannot union item with itself")
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            srow = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, src_id),
            ).fetchone()
            drow = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, dest_id),
            ).fetchone()
            if srow is None or drow is None or int(srow[2]) != int(drow[2]):
                raise ValueError("union mismatch")
            merged_num = min(65535, int(srow[5]) + int(drow[5]))
            merged_bind = 1 if (int(srow[6]) or int(drow[6])) else 0
            db.execute("DELETE FROM bag_items_319 WHERE serial_id=?", (src_id,))
            db.execute(
                "UPDATE bag_items_319 SET num=?, bind=?, viewed=1 WHERE serial_id=?",
                (merged_num, merged_bind, dest_id),
            )
            return BagItem319(
                int(drow[0]), char_id, int(drow[2]), int(drow[3]), int(drow[4]),
                merged_num, bool(merged_bind), int(drow[7]), bool(drow[8]), True, int(drow[10]),
            )

    def bind_item(self, char_id: int, serial_id: int) -> BagItem319 | None:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
            if row is None:
                return None
            db.execute("UPDATE bag_items_319 SET bind=1, viewed=1 WHERE serial_id=?", (serial_id,))
            return BagItem319(
                int(row[0]), char_id, int(row[2]), int(row[3]), int(row[4]),
                int(row[5]), True, int(row[7]), bool(row[8]), True, int(row[10]),
            )

    def extend_overdue(self, char_id: int, serial_id: int, add_sec: int) -> BagItem319 | None:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT serial_id,char_id,base_id,pkg_id,slot,num,bind,overdue_sec,used,viewed,init_day "
                "FROM bag_items_319 WHERE char_id=? AND serial_id=?",
                (char_id, serial_id),
            ).fetchone()
            if row is None:
                return None
            base_ts = max(int(time.time()), int(row[7]))
            new_ts = base_ts + max(0, add_sec)
            db.execute("UPDATE bag_items_319 SET overdue_sec=?, viewed=1 WHERE serial_id=?", (new_ts, serial_id))
            return BagItem319(
                int(row[0]), char_id, int(row[2]), int(row[3]), int(row[4]),
                int(row[5]), bool(row[6]), new_ts, bool(row[8]), True, int(row[10]),
            )

    def get_vip(self, char_id: int, catalog: P2Catalog319, now_sec: int | None = None) -> VipState319:
        now = int(time.time()) if now_sec is None else now_sec
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO vip_state_319(char_id) VALUES (?)", (char_id,))
            row = db.execute(
                "SELECT char_id,vip_type,vip_level,grow_value,end_time_sec,is_vip,last_daily_reward_day,last_overdue_notice_day "
                "FROM vip_state_319 WHERE char_id=?",
                (char_id,),
            ).fetchone()
            is_vip = bool(row[5]) and int(row[4]) > now
            vip_lv = catalog.vip_level_for_grow(int(row[3]), is_vip)
            if bool(row[5]) != is_vip or int(row[2]) != vip_lv:
                db.execute(
                    "UPDATE vip_state_319 SET is_vip=?, vip_level=? WHERE char_id=?",
                    (int(is_vip), vip_lv, char_id),
                )
            return VipState319(
                char_id=char_id,
                vip_type=int(row[1]),
                vip_level=vip_lv,
                grow_value=int(row[3]),
                end_time_sec=int(row[4]),
                is_vip=is_vip,
                last_daily_reward_day=str(row[6]),
                last_overdue_notice_day=str(row[7]),
            )

    def activate_vip(
        self, char_id: int, days: int, catalog: P2Catalog319, *, vip_type: int = 1, now_sec: int | None = None
    ) -> VipState319:
        now = int(time.time()) if now_sec is None else now_sec
        add_sec = days * 86400
        daily_grow = int(catalog.vip_types.get(vip_type, {}).get("dayAddGrowValue", 10))
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO vip_state_319(char_id) VALUES (?)", (char_id,))
            row = db.execute(
                "SELECT grow_value, end_time_sec FROM vip_state_319 WHERE char_id=?", (char_id,)
            ).fetchone()
            base_end = max(now, int(row[1]))
            new_end = base_end + add_sec
            new_grow = int(row[0]) + days * daily_grow
            new_lv = catalog.vip_level_for_grow(new_grow, True)
            db.execute(
                "UPDATE vip_state_319 SET vip_type=?, vip_level=?, grow_value=?, end_time_sec=?, is_vip=1 "
                "WHERE char_id=?",
                (vip_type, new_lv, new_grow, new_end, char_id),
            )
        return self.get_vip(char_id, catalog, now_sec=now)

    def mark_vip_overdue_notified(self, char_id: int, day_str: str) -> None:
        with self._connect() as db, db:
            db.execute("UPDATE vip_state_319 SET last_overdue_notice_day=? WHERE char_id=?", (day_str, char_id))

    def create_mail(
        self,
        to_char_id: int,
        title: str,
        body: str,
        *,
        from_char_id: int = 0,
        from_name: str = "系统",
        mail_type: int = MAIL_TYPE_SYSTEM,
        money_type: int = 0,
        money_amount: int = 0,
        items: list[dict[str, Any]] | None = None,
    ) -> int:
        with self._connect() as db, db:
            cur = db.execute(
                "INSERT INTO mails_319(to_char_id,from_char_id,from_name,mail_type,mail_state,title,body,"
                "money_type,money_amount,items_json,attachment_claimed,created_at_sec) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,0,?)",
                (
                    to_char_id, from_char_id, from_name, mail_type, MAIL_STATE_UNREAD,
                    title[:31], body[:512], money_type, money_amount,
                    json.dumps(items or [], ensure_ascii=False), int(time.time()),
                ),
            )
            return int(cur.lastrowid)

    def list_mails(self, char_id: int) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT mail_id,to_char_id,from_char_id,from_name,mail_type,mail_state,title,body,"
                "money_type,money_amount,items_json,attachment_claimed,created_at_sec "
                "FROM mails_319 WHERE to_char_id=? ORDER BY mail_id DESC LIMIT 50",
                (char_id,),
            ).fetchall()
        out = []
        for r in rows:
            items = json.loads(r[10] or "[]")
            out.append({
                "mail_id": int(r[0]), "to_char_id": int(r[1]), "from_char_id": int(r[2]),
                "from_name": str(r[3]), "mail_type": int(r[4]), "mail_state": int(r[5]),
                "title": str(r[6]), "body": str(r[7]), "money_type": int(r[8]),
                "money_amount": int(r[9]), "items": items, "attachment_claimed": bool(r[11]),
                "created_at_sec": int(r[12]),
            })
        return out

    def count_unread_mails(self, char_id: int) -> int:
        with self._connect() as db:
            return int(db.execute(
                "SELECT COUNT(*) FROM mails_319 WHERE to_char_id=? AND mail_state=?",
                (char_id, MAIL_STATE_UNREAD),
            ).fetchone()[0])

    def get_mail_and_mark_read(self, char_id: int, mail_id: int) -> dict[str, Any] | None:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT mail_id,to_char_id,from_char_id,from_name,mail_type,mail_state,title,body,"
                "money_type,money_amount,items_json,attachment_claimed,created_at_sec "
                "FROM mails_319 WHERE to_char_id=? AND mail_id=?",
                (char_id, mail_id),
            ).fetchone()
            if row is None:
                return None
            if int(row[5]) == MAIL_STATE_UNREAD:
                db.execute("UPDATE mails_319 SET mail_state=? WHERE mail_id=?", (MAIL_STATE_READ, mail_id))
            return {
                "mail_id": int(row[0]), "to_char_id": int(row[1]), "from_char_id": int(row[2]),
                "from_name": str(row[3]), "mail_type": int(row[4]),
                "mail_state": MAIL_STATE_READ if int(row[5]) == MAIL_STATE_UNREAD else int(row[5]),
                "title": str(row[6]), "body": str(row[7]), "money_type": int(row[8]),
                "money_amount": int(row[9]), "items": json.loads(row[10] or "[]"),
                "attachment_claimed": bool(row[11]), "created_at_sec": int(row[12]),
            }

    def delete_mail(self, char_id: int, mail_id: int) -> bool:
        with self._connect() as db, db:
            cur = db.execute(
                "DELETE FROM mails_319 WHERE to_char_id=? AND mail_id=? "
                "AND (attachment_claimed=1 OR (money_amount=0 AND items_json='[]'))",
                (char_id, mail_id),
            )
            return cur.rowcount > 0

    def delete_all_claimable_mails(self, char_id: int) -> int:
        with self._connect() as db, db:
            cur = db.execute(
                "DELETE FROM mails_319 WHERE to_char_id=? "
                "AND (attachment_claimed=1 OR (money_amount=0 AND items_json='[]'))",
                (char_id,),
            )
            return cur.rowcount

    def find_char_id_by_name(self, name: str) -> int | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT char_id FROM characters WHERE char_name=? COLLATE NOCASE", (name,)
            ).fetchone()
        return int(row[0]) if row else None

    def save_user_config(self, char_id: int, config_pb: bytes) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO user_config_319(char_id, config_pb, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(char_id) DO UPDATE SET config_pb=excluded.config_pb, updated_at=excluded.updated_at",
                (char_id, config_pb, _utc_now()),
            )

    def save_client_sys_info(self, char_id: int, sys_info_pb: bytes) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO user_config_319(char_id, sys_info_pb, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(char_id) DO UPDATE SET sys_info_pb=excluded.sys_info_pb, updated_at=excluded.updated_at",
                (char_id, sys_info_pb, _utc_now()),
            )

    def load_user_config(self, char_id: int) -> bytes | None:
        with self._connect() as db:
            row = db.execute("SELECT config_pb FROM user_config_319 WHERE char_id=?", (char_id,)).fetchone()
        return bytes(row[0]) if row and row[0] else None

    def add_func_used(self, char_id: int, func_type: int, func_id: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT OR IGNORE INTO func_used_319(char_id, func_type, func_id) VALUES (?,?,?)",
                (char_id, func_type, func_id),
            )

    def list_func_used(self, char_id: int) -> list[tuple[int, int]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT func_type, func_id FROM func_used_319 WHERE char_id=? ORDER BY func_type, func_id",
                (char_id,),
            ).fetchall()
        return [(int(r[0]), int(r[1])) for r in rows]

    def get_signin(self, char_id: int) -> dict[str, Any]:
        ym = _today_ym()
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT month_ym,continue_days,last_sign_date,signed_days_json,repair_days_json,"
                "month_rewards_json,vip_month_rewards_json,week_reward_week "
                "FROM signin_state_319 WHERE char_id=?",
                (char_id,),
            ).fetchone()
            if row is None or row[0] != ym:
                db.execute(
                    "INSERT INTO signin_state_319(char_id,month_ym,continue_days,last_sign_date,"
                    "signed_days_json,repair_days_json,month_rewards_json,vip_month_rewards_json,week_reward_week) "
                    "VALUES (?,?,0,'','[]','[]','[]','[]','') "
                    "ON CONFLICT(char_id) DO UPDATE SET month_ym=excluded.month_ym, continue_days=0,"
                    "last_sign_date='', signed_days_json='[]', repair_days_json='[]',"
                    "month_rewards_json='[]', vip_month_rewards_json='[]'",
                    (char_id, ym),
                )
                return {
                    "month_ym": ym, "continue_days": 0, "last_sign_date": "",
                    "signed_days": [], "repair_days": [], "month_rewards": [],
                    "vip_month_rewards": [], "week_reward_week": "",
                }
            return {
                "month_ym": str(row[0]), "continue_days": int(row[1]), "last_sign_date": str(row[2]),
                "signed_days": json.loads(row[3] or "[]"), "repair_days": json.loads(row[4] or "[]"),
                "month_rewards": json.loads(row[5] or "[]"), "vip_month_rewards": json.loads(row[6] or "[]"),
                "week_reward_week": str(row[7]),
            }


class P2Service319:
    """3.19 P2 protocol handler wired into Game319."""

    def __init__(
        self,
        db_path: str | Path,
        wallet_store: WalletStore,
        *,
        catalog: P2Catalog319 | None = None,
        protos: ProtoRegistry319 | None = None,
        online_lookup: Callable[[int], Any] | None = None,
    ):
        self.store = P2Store319(db_path)
        self.wallet_store = wallet_store
        self.catalog = catalog or P2Catalog319()
        self.protos = protos or default_proto_registry319()
        self.online_lookup = online_lookup
        self.b2: Any = None
        self.b3: Any = None

    # ---- Wire encoders ([原版已验证] against 3.19 spec & .proto files) ----

    def encode_item_serialize(self, item: BagItem319) -> bytes:
        attr_cls = self.protos.get_message_class("command.item.ItemAttribute")
        attr = attr_cls(
            num=item.num,
            bind=item.bind,
            overdueTimeInSec=item.overdue_sec,
            overdue=bool(item.overdue_sec and item.overdue_sec <= int(time.time())),
            received=True,
            used=item.used,
            viewed=item.viewed,
            initTimeInDay=item.init_day,
        )
        pb = attr.SerializeToString()
        return struct.pack("<IHBBH", item.serial_id, item.base_id & 0xFFFF, item.pkg_id, item.slot, len(pb)) + pb

    def encode_add_one_item(self, item: BagItem319) -> bytes:
        return b"\x06\x01" + self.encode_item_serialize(item)

    def encode_batch_items(self, items: list[BagItem319]) -> bytes:
        all_cls = self.protos.get_message_class("command.userdata.AllItemData")
        msg = all_cls()
        for it in items:
            msg.itemData.append(self.encode_item_serialize(it))
        pb = msg.SerializeToString()
        return struct.pack("<BBH", 6, 2, len(pb)) + pb

    def encode_package_capacities(self, is_vip: bool, char_id: int | None = None) -> bytes:
        bonus = self.b2.package_capacity_bonus(char_id) if (self.b2 is not None and char_id is not None) else {}
        main_cap = min(255, DEFAULT_MAIN_CAPACITY + bonus.get(PKG_MAIN, 0))
        vip_cap = min(255, (DEFAULT_VIP_CAPACITY + bonus.get(PKG_VIP, 0)) if is_vip else 0)
        main2_cap = min(255, DEFAULT_MAIN2_CAPACITY + bonus.get(PKG_MAIN_2, 0))
        return struct.pack(
            "<BBBBIBB", 6, 0x1F, main_cap, 0, 0, vip_cap, main2_cap
        )

    def encode_scene_equips(self, char_id: int, items: list[BagItem319]) -> bytes:
        equipped = [it for it in items if it.pkg_id == PKG_EQUIP]
        body = b"".join(struct.pack("<BH", it.slot & 0xFF, it.base_id & 0xFFFF) for it in equipped)
        return struct.pack("<BBIB", 4, 0x24, char_id, len(equipped)) + body

    def encode_vip_data(self, vip: VipState319) -> bytes:
        return struct.pack(
            "<BBBHI I?".replace(" ", ""),
            7, 0x49, vip.vip_type, vip.vip_level, vip.grow_value, vip.end_time_sec, vip.is_vip,
        )

    def encode_signin_data(
        self,
        state: dict[str, Any],
        *,
        normal_claims: list[int] | None = None,
        vip_claims: list[int] | None = None,
    ) -> bytes:
        today_ymd = _today_ymd()
        today_day = _today_day()
        is_today = state["last_sign_date"] == today_ymd
        pb_cls = self.protos.get_message_class("command.userdata.SignRewardDayList")
        msg = pb_cls(today=today_day)
        msg.signDayVec.extend(state["signed_days"])
        msg.repairSignDayVec.extend(state["repair_days"])
        msg.signMonthRewardDay.extend(normal_claims if normal_claims is not None else state["month_rewards"])
        msg.signVipMonthRewardDay.extend(vip_claims if vip_claims is not None else state["vip_month_rewards"])
        pb = msg.SerializeToString()
        return struct.pack(
            "<BBBBBBH",
            7, 0x62,
            min(255, state["continue_days"]),
            int(is_today),
            int(state["continue_days"] >= 7 and not state["week_reward_week"]),
            3,  # maxRepairNum [重构版自定]
            len(pb),
        ) + pb

    def encode_func_used_all(self, pairs: list[tuple[int, int]]) -> bytes:
        cls = self.protos.get_message_class("command.userdata.FuctionUseData")
        msg = cls()
        for ftype, fid in pairs:
            entry = msg.fuctionVec.add()
            entry.type = ftype
            entry.id = fid
        pb = msg.SerializeToString()
        return struct.pack("<BBH", 7, 0x74, len(pb)) + pb

    def encode_mail_list(self, mails: list[dict[str, Any]]) -> bytes:
        list_cls = self.protos.get_message_class("command.mail.MailTitleList")
        msg = list_cls()
        for m in mails:
            t = msg.mail.add()
            t.createTimeInSec = m["created_at_sec"]
            t.mailType = m["mail_type"]
            t.mailID = m["mail_id"]
            t.fromID = m["from_char_id"]
            t.destID = m["to_char_id"]
            t.mailState = m["mail_state"]
            t.title = m["title"]
            t.fromUserName = m["from_name"]
            t.haveAttachment = bool((m["money_amount"] > 0 or m["items"]) and not m["attachment_claimed"])
        pb = msg.SerializeToString()
        return struct.pack("<BBH", 0x12, 0x06, len(pb)) + pb

    def encode_mail_detail(self, mail: dict[str, Any]) -> bytes:
        all_cls = self.protos.get_message_class("command.mail.AllItemData")
        all_items = all_cls()
        if not mail["attachment_claimed"]:
            for idx, entry in enumerate(mail["items"]):
                dummy = BagItem319(
                    serial_id=idx + 1,
                    char_id=mail["to_char_id"],
                    base_id=int(entry["base_id"]),
                    pkg_id=PKG_TEMP,
                    slot=idx,
                    num=int(entry.get("num", 1)),
                    bind=bool(entry.get("bind", True)),
                    overdue_sec=int(entry.get("overdue_sec", 0)),
                    used=False,
                    viewed=False,
                    init_day=0,
                )
                all_items.itemData.append(self.encode_item_serialize(dummy))
        detail_cls = self.protos.get_message_class("command.mail.MailDetail")
        detail = detail_cls(
            mailID=mail["mail_id"],
            mainText=mail["body"],
            money=0 if mail["attachment_claimed"] else mail["money_amount"],
            allItemData=all_items.SerializeToString(),
            moneyType=mail["money_type"],
        )
        pb = detail.SerializeToString()
        return struct.pack("<BBH", 0x12, 0x07, len(pb)) + pb

    def _wallet_frame(self, account: str) -> bytes:
        bal = self.wallet_store.get_for_account(account)
        return encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind)

    # ---- Login bootstrap frames ----

    def login_bootstrap_frames(self, char_id: int) -> list[bytes]:
        vip = self.store.get_vip(char_id, self.catalog)
        items = self.store.list_items(char_id)
        frames = [self.encode_package_capacities(vip.is_vip, char_id)]
        if items:
            frames.append(self.encode_batch_items(items))
        frames.append(self.encode_scene_equips(char_id, items))
        frames.append(self.encode_vip_data(vip))
        # Passive VIP expiry notification (07/4c) if previously active and now expired
        today = _today_ymd()
        if vip.end_time_sec > 0 and not vip.is_vip and vip.last_overdue_notice_day != today:
            self.store.mark_vip_overdue_notified(char_id, today)
            frames.append(struct.pack("<BBB", 7, 0x4C, 0))
        frames.append(self.encode_signin_data(self.store.get_signin(char_id)))
        funcs = self.store.list_func_used(char_id)
        if funcs:
            frames.append(self.encode_func_used_all(funcs))
        cfg = self.store.load_user_config(char_id)
        if cfg:
            frames.append(struct.pack("<BBH", 7, 0x0A, len(cfg)) + cfg)
        unread = self.store.count_unread_mails(char_id)
        if unread > 0:
            frames.append(struct.pack("<BBI", 0x12, 0x08, unread))
        return frames

    def active_suite_buffs(self, char_id: int) -> list[SuiteActivation319]:
        equipped_ids = [it.base_id for it in self.store.list_items(char_id) if it.pkg_id == PKG_EQUIP]
        return self.catalog.active_suites(equipped_ids)

    def equip_combat_bonuses(self, char_id: int) -> tuple[set[int], dict[int, int]]:
        """[原版已验证] Aggregate active Suite.tbl32 `buffIDList`, EquipBase.tbl32 `buffID`,
        and EquipBase.tbl32 `addHPValue` (keyed by professionID, 0=all professions) for battle start.
        """
        buffs: set[int] = set()
        hp_by_prof: dict[int, int] = {}
        equipped = [it for it in self.store.list_items(char_id) if it.pkg_id == PKG_EQUIP]
        for s in self.catalog.active_suites(it.base_id for it in equipped):
            for bid in s.buff_ids:
                if bid > 0:
                    buffs.add(bid)
        for it in equipped:
            row = self.catalog.equips.get(it.base_id)
            if not row:
                continue
            for chunk in str(row.get("buffID", "")).replace(",", ";").split(";"):
                if chunk.strip().isdigit() and int(chunk.strip()) > 0:
                    buffs.add(int(chunk.strip()))
            try:
                add_hp = int(float(row.get("addHPValue", 0) or 0))
            except (ValueError, TypeError):
                add_hp = 0
            if add_hp > 0:
                pid = int(row.get("professionID", 0) or 0)
                hp_by_prof[pid] = hp_by_prof.get(pid, 0) + add_hp
        return buffs, hp_by_prof

    # ---- Main C2S dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x06 and sub in (0x04, 0x05, 0x06, 0x07, 0x08, 0x12, 0x1B, 0x1C, 0x1E, 0x21, 0x24, 0x27, 0x2C, 0x2D, 0x31):
            return True
        if fam == 0x07 and sub in (0x0A, 0x30, 0x31, 0x48, 0x4F, 0x60, 0x64, 0x65, 0x6A, 0x73, 0x79, 0x8E, 0x9D):
            return True
        if fam == 0x12 and sub in (0x01, 0x02, 0x03, 0x04, 0x05, 0x09, 0x0D):
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        char_id = session.selected_character_id
        account = session.authenticated_account
        if char_id is None or not account:
            return []
        fam, sub = payload[0], payload[1]

        if fam == 0x06:
            return self._handle_item_shop(session, account, char_id, sub, payload)
        if fam == 0x07:
            return self._handle_userdata(session, account, char_id, sub, payload)
        if fam == 0x12:
            return self._handle_mail(session, account, char_id, sub, payload)
        return []

    # ---- Family 0x06: Bag, Equip & Virtual-Currency Shop ----

    def _handle_item_shop(self, session: Any, account: str, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x1B:  # C2S_BuyShopItemCommand
            return self._buy_shop_items(session, account, char_id, payload, is_gift=False)
        if sub == 0x2D:  # C2S_BuyShopItemAndSendCommand
            return self._buy_shop_items(session, account, char_id, payload, is_gift=True)
        if sub == 0x07 and len(payload) == 8:  # C2S_RequestMoveItemUserCommand
            serial_id, dest_pkg, dest_slot = struct.unpack_from("<IBB", payload, 2)
            try:
                moved = self.store.move_item(char_id, serial_id, dest_pkg, dest_slot)
            except ValueError:
                return []
            frames = [struct.pack("<BBIBB", 6, 9, moved.serial_id, moved.pkg_id, moved.slot)]
            if dest_pkg == PKG_EQUIP or True:
                frames.append(self.encode_scene_equips(char_id, self.store.list_items(char_id)))
            return frames
        if sub == 0x04 and len(payload) == 12:  # C2S_RequestSwapItemUserCommand
            src_id, dest_id, dest_pkg, dest_slot = struct.unpack_from("<IIBB", payload, 2)
            try:
                src_new, dst_new = self.store.swap_items(char_id, src_id, dest_id, dest_pkg, dest_slot)
            except ValueError:
                return []
            frames = [
                struct.pack(
                    "<BBIIBBBB", 6, 0x0B,
                    src_new.serial_id, dst_new.serial_id,
                    dst_new.pkg_id, dst_new.slot,
                    src_new.pkg_id, src_new.slot,
                ),
                self.encode_scene_equips(char_id, self.store.list_items(char_id)),
            ]
            return frames
        if sub == 0x1E and len(payload) == 3:  # C2S_RequestSortItemsInPack
            pkg_id = payload[2]
            ordered = self.store.sort_package(char_id, pkg_id)
            return [struct.pack("<BBBH", 6, 0x20, pkg_id, len(ordered)) + b"".join(struct.pack("<I", s) for s in ordered)]
        if sub == 0x21 and len(payload) == 8:  # C2S_SellPackageItemCommand
            serial_id, num = struct.unpack_from("<IH", payload, 2)
            item = self.store.get_item(char_id, serial_id)
            if item is None or num <= 0 or num > item.num:
                return []
            meta = self.catalog.items.get(item.base_id)
            if not meta or not int(meta.get("CanSold", 1)):
                return [encode_system_message("该物品不可出售")]
            sell_price = int(meta.get("sellPrice", 0)) * num
            sell_mtype = int(meta.get("sellMoneyType", MONEY_STAR))
            field = MONEY_TYPE_TO_FIELD.get(sell_mtype, "cash")
            _, rem = self.store.consume_item(char_id, serial_id, num)
            frames = [
                struct.pack("<BBI", 6, 3, serial_id) if rem == 0 else struct.pack("<BBIH", 6, 0x0A, serial_id, rem)
            ]
            if sell_price > 0:
                self.wallet_store.apply_for_account(
                    account, {field: sell_price},
                    operation_id=f"sell_{serial_id}_{time.time_ns()}",
                    reason=f"sell item {item.base_id} x{num}",
                )
                frames.append(self._wallet_frame(account))
            return frames
        if sub == 0x08 and len(payload) >= 12:  # C2S_RequestUseItemUserCommand
            serial_id, _use_type, num = struct.unpack_from("<IIH", payload, 2)
            use_cnt = max(1, num)
            try:
                item, rem = self.store.consume_item(char_id, serial_id, use_cnt)
            except ValueError:
                return [struct.pack("<BBI", 6, 0x16, serial_id)]
            frames = [struct.pack("<BBI", 6, 0x33, serial_id)]
            frames.append(
                struct.pack("<BBI", 6, 3, serial_id) if rem == 0 else struct.pack("<BBIH", 6, 0x0A, serial_id, rem)
            )
            if self.b2 is not None:
                opened = self.b2.open_gift_or_fudai(account, char_id, item.base_id, use_cnt)
                if opened:
                    frames.extend(opened)
            if self.b3 is not None:
                social_fx = self.b3.handle_use_flower_or_egg(char_id, item.base_id, use_cnt, payload[12:])
                if social_fx:
                    frames.extend(social_fx)
            return frames
        if sub == 0x24:  # C2S_FetchTempPackageAllItemsCommand
            frames: list[bytes] = []
            for it in self.store.list_items(char_id):
                if it.pkg_id != PKG_TEMP:
                    continue
                with self.store._connect() as db:
                    free = self.store._find_free_slot(db, char_id, (PKG_MAIN, PKG_MAIN_2))
                if free is None:
                    break
                moved = self.store.move_item(char_id, it.serial_id, free[0], free[1])
                frames.append(struct.pack("<BBIBB", 6, 9, moved.serial_id, moved.pkg_id, moved.slot))
            return frames
        if sub == 0x27 and len(payload) == 3:  # C2S_SyncOpenPackageCommand
            vip = self.store.get_vip(char_id, self.catalog)
            return [self.encode_package_capacities(vip.is_vip, char_id)]
        if sub == 0x05 and len(payload) == 10:  # C2S_RequestSplitItemUserCommand
            serial_id, num, dest_pkg, dest_slot = struct.unpack_from("<IHBB", payload, 2)
            try:
                src_it, dst_it = self.store.split_item(char_id, serial_id, num, dest_pkg, dest_slot)
            except ValueError:
                return []
            return [struct.pack("<BBIH", 6, 0x0A, src_it.serial_id, src_it.num), self.encode_add_one_item(dst_it)]
        if sub == 0x06 and len(payload) == 10:  # C2S_RequestUnionItemUserCommand
            src_id, dest_id = struct.unpack_from("<II", payload, 2)
            try:
                merged = self.store.union_items(char_id, src_id, dest_id)
            except ValueError:
                return []
            return [struct.pack("<BBI", 6, 3, src_id), struct.pack("<BBIH", 6, 0x0A, merged.serial_id, merged.num)]
        if sub == 0x12 and len(payload) == 10:  # RequestBindItem
            serial_id, _mat = struct.unpack_from("<II", payload, 2)
            bound = self.store.bind_item(char_id, serial_id)
            return [self.encode_add_one_item(bound)] if bound is not None else []
        if sub == 0x1C and len(payload) == 6:  # C2S_RequestItemUserCommand
            serial_id, = struct.unpack_from("<I", payload, 2)
            it = self.store.get_item(char_id, serial_id)
            return [self.encode_add_one_item(it)] if it is not None else []
        if sub == 0x2C and len(payload) == 10:  # C2S_RequestItemDataUserCommand -> 06/18
            owner_id, serial_id = struct.unpack_from("<II", payload, 2)
            it = self.store.get_item(owner_id, serial_id)
            if it is None:
                return []
            return [struct.pack("<BBI", 6, 0x18, owner_id) + self.encode_item_serialize(it)]
        if sub == 0x31 and len(payload) == 10:  # C2S_AddItemOverdueTimeCommand -> 06/1d
            serial_id, add_sec = struct.unpack_from("<II", payload, 2)
            upd = self.store.extend_overdue(char_id, serial_id, add_sec)
            if upd is None:
                return []
            return [struct.pack("<BBII?", 6, 0x1D, upd.serial_id, upd.overdue_sec, upd.used)]
        return []

    def _buy_shop_items(self, session: Any, account: str, char_id: int, payload: bytes, *, is_gift: bool) -> list[bytes]:
        # 06/1b: <BBBH + BuyItemData pb (offset 5); 06/2d: <BBH + BuyItemData pb (offset 4)
        hdr_len = 4 if is_gift else 5
        if len(payload) < hdr_len:
            return [encode_system_message("商城请求格式无效")]
        pb_len, = struct.unpack_from("<H", payload, hdr_len - 2)
        pb_bytes = payload[hdr_len:hdr_len + pb_len]
        if len(pb_bytes) != pb_len:
            return [encode_system_message("商城请求长度不匹配")]

        buy_cls = self.protos.get_message_class("command.item.BuyItemData")
        req = buy_cls()
        try:
            req.ParseFromString(pb_bytes)
        except Exception:
            return [encode_system_message("商城数据解析失败")]
        if not req.shopItemDataVec:
            return [encode_system_message("购物车为空")]

        # 1. Server-authoritative catalog price lookup (NEVER trust client quotes)
        totals: dict[str, int] = {"cash": 0, "bind": 0, "unbind": 0}
        grants: list[tuple[int, int, bool, int]] = []  # (base_id, num, bind, overdue_sec)
        for line in req.shopItemDataVec:
            key = (int(line.shopType), int(line.firstPage), int(line.secondPage), int(line.pos))
            row = self.catalog.shop_items.get(key)
            prices = self.catalog.shop_prices.get(key)
            if row is None or not prices:
                return [encode_system_message("商品不存在或已下架")]
            mtype = int(line.moneyType)
            overdue = int(line.overdueTimeInSec)
            qty = int(line.num)
            if qty <= 0 or qty > 999 or mtype not in MONEY_TYPE_TO_FIELD:
                return [encode_system_message("购买数量或币种无效")]
            unit_cost = prices.get((mtype, overdue))
            if unit_cost is None:
                return [encode_system_message("所选时长或币种不可购买")]
            base_id = int(row["itemBaseID"])
            if base_id not in self.catalog.items:
                return [encode_system_message("商品对应物品表配置缺失")]
            totals[MONEY_TYPE_TO_FIELD[mtype]] += unit_cost * qty
            grants.append((base_id, qty, bool(int(row.get("needBind", 1))), overdue))

        deltas = {k: -v for k, v in totals.items() if v > 0}
        recipient_id = char_id
        if is_gift:
            dest_name = (req.destUserName or "").strip()
            found = self.store.find_char_id_by_name(dest_name)
            if found is None:
                return [encode_system_message("目标玩家不存在")]
            recipient_id = found

        # 2. Single atomic SQLite transaction: debit wallet + insert items (or mail if gift)
        op_id = f"shop319_{char_id}_{time.time_ns()}"
        created_items: list[BagItem319] = []
        try:
            with self.store._connect() as db, db:
                db.execute("BEGIN IMMEDIATE")
                if deltas:
                    self.wallet_store.apply_in_transaction(
                        db, account, deltas,
                        operation_id=op_id,
                        reason=f"shop319 {'gift' if is_gift else 'buy'} {len(grants)} lines",
                        expected_char_id=char_id,
                    )
                if not is_gift:
                    for base_id, qty, bind, overdue in grants:
                        created_items.append(self.store.add_item_in_tx(
                            db, char_id, base_id, qty, bind=bind, overdue_sec=overdue,
                        ))
        except InsufficientBalanceError:
            return [encode_system_message("余额不足，购买失败")]
        except ValueError as exc:
            return [encode_system_message(f"购买失败：{exc}")]

        frames: list[bytes] = [self._wallet_frame(account)]
        if is_gift:
            mail_items = [{"base_id": b, "num": q, "bind": bd, "overdue_sec": od} for b, q, bd, od in grants]
            sender_name = session.postauth_machine.character.char_name if session.postauth_machine.character else "好友"
            self.store.create_mail(
                recipient_id,
                f"来自 {sender_name} 的商城礼物",
                req.text or "送你一份礼物！",
                from_char_id=char_id,
                from_name=sender_name,
                mail_type=MAIL_TYPE_GIFT,
                items=mail_items,
            )
            if self.online_lookup:
                peer = self.online_lookup(recipient_id)
                if peer is not None:
                    peer.pending_frames.append(
                        struct.pack("<BBI", 0x12, 0x08, self.store.count_unread_mails(recipient_id))
                    )
            frames.append(encode_system_message("赠送成功，已通过邮件发送给对方"))
            return frames

        for it in created_items:
            frames.append(self.encode_add_one_item(it))
            frames.append(struct.pack("<BBBH", 6, 0x2F, 1, it.base_id & 0xFFFF))
        return frames

    # ---- Family 0x07: VIP, Daily Sign-In, System Config & Guide Flags ----

    def _handle_userdata(self, session: Any, account: str, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x0A and len(payload) >= 4:  # S2C2S_UserConfigDataCommand
            pb_len, = struct.unpack_from("<H", payload, 2)
            if len(payload) == 4 + pb_len:
                self.store.save_user_config(char_id, payload[4:])
            return []
        if sub == 0x6A and len(payload) >= 4:  # C2S_SendClientSysDataCommand
            pb_len, = struct.unpack_from("<H", payload, 2)
            if len(payload) == 4 + pb_len:
                self.store.save_client_sys_info(char_id, payload[4:])
            return []
        if sub == 0x73 and len(payload) == 6:  # C2S_SetFuctionUsedCommand
            ftype, fid = struct.unpack_from("<HH", payload, 2)
            self.store.add_func_used(char_id, ftype, fid)
            return []
        if sub in (0x30, 0x31):  # Open/CloseWindowCommand (stateful UI ping, no mandatory reply)
            return []
        if sub == 0x48 and len(payload) == 4:  # C2S_RequestOpenVipCommand (VipOpen.tbl32 tiers + 虚拟币开通)
            days, = struct.unpack_from("<H", payload, 2)
            tier = self.catalog.vip_open_by_days.get(days)
            if tier is not None:
                vip_type = int(tier.get("vipType", 1))
                discount = float(tier.get("discountRate", 1.0) or 1.0)
            else:
                days = max(1, min(days, 365))
                vip_type = 3 if days >= 180 else (2 if days >= 90 else 1)
                discount = 1.0
            # [重构版自定] Zero real-money nostalgia policy: 10 virtual diamonds/day × native VipOpen discountRate.
            cost = max(1, int(round(days * 10 * discount)))
            try:
                self.wallet_store.apply_for_account(
                    account, {"unbind": -cost},
                    operation_id=f"vip319_{char_id}_{time.time_ns()}",
                    reason=f"open virtual VIP {days}d (vipType={vip_type})",
                )
            except InsufficientBalanceError:
                return [encode_system_message("钻石不足，无法开通 VIP")]
            vip = self.store.activate_vip(char_id, days, self.catalog, vip_type=vip_type)
            return [
                self._wallet_frame(account),
                self.encode_vip_data(vip),
                struct.pack("<BBIH?B", 7, 0x4A, vip.grow_value, vip.vip_level, vip.is_vip, vip.vip_type),
                struct.pack("<BBI", 7, 0x4B, vip.end_time_sec),
                self.encode_package_capacities(vip.is_vip),
            ]
        if sub == 0x60:  # C2S_RequestDailyDataCommmand -> 07/61 S2C_SendDailyDataCommand (UserDailyData PB)
            cls = self.protos.get_message_class("command.userdata.UserDailyData")
            role_lv = getattr(getattr(session.postauth_machine, "character", None), "level", 1) or 1
            lvl_store = getattr(session, "level_store", None)
            if lvl_store is not None:
                try:
                    role_lv = int(lvl_store.get_for_account(account).level) or role_lv
                except Exception:
                    pass
            pb = cls(
                initLevel=int(role_lv),
                exp=0,
                star=0,
                blueStone=0,
                killNum=0,
                killedNum=0,
                firstBloodTimes=0,
                maxSerialKillNum=0,
                revengeTimes=0,
                gameShareTimes=0,
                completeWarTimes=0,
                handoverDayQuestNum=0,
                freshLotteryTimes=0,
                useCreamNum=0,
                limitSerialKillNum=0,
            ).SerializeToString()
            return [struct.pack("<BBH", 7, 0x61, len(pb)) + pb]
        if sub == 0x4F and len(payload) == 3:  # C2S_RequestPlayWithAddictionTypeCommand (MainLogicService.cpp:4448-4473)
            # Safely report healthy/adult state (0) so playtest sessions are never interrupted
            return [struct.pack("<BBB", 7, 0x4E, 0)]
        if sub == 0x8E and len(payload) == 8:  # C2S_SendOutGuideStepCommand (GuideManager.cpp:3442-3456)
            seg, step = struct.unpack_from("<Hi", payload, 2)
            from server.myhero_319_map_geometry import default_map_geometry319
            geom = default_map_geometry319()
            self.store.add_func_used(char_id, 98, ((seg & 0xFFFF) << 16) | (step & 0xFFFF))
            gseg = geom.guide_segments.get(seg)
            if gseg is not None and gseg.key_step_id > 0 and step >= gseg.key_step_id:
                self.store.add_func_used(char_id, 97, seg & 0xFFFF)
            return []
        if sub == 0x64:  # C2S_RequestLoginSignRewardCommand (strictly 3.19 LoginSignReward.tbl32, ID 0 = 9401)
            return self._handle_daily_signin(account, char_id)
        if sub == 0x79:  # C2S_RequestBlueNewRewardCommand -> 07/7a (one-time newbie gift, zero real money)
            flags = self.store.list_func_used(char_id)
            if (99, 779) in flags:
                return [struct.pack("<BBB", 7, 0x7A, 1)]
            self.store.add_func_used(char_id, 99, 779)
            self.wallet_store.apply_for_account(
                account, {"cash": 200},
                operation_id=f"bluenew319_{char_id}",
                reason="one-time newbie gift",
            )
            frames = [struct.pack("<BBB", 7, 0x7A, 0), *self.encode_money_delta(account, star_delta=200, source_type=1)]
            frames.extend(self.grant_item(char_id, 9401, 2))
            return frames
        if sub == 0x9D and len(payload) == 6:  # C2S_RepairSignDayCommand
            day, = struct.unpack_from("<I", payload, 2)
            return self._handle_repair_signin(account, char_id, day)
        return []

    def encode_money_delta(
        self,
        account: str,
        *,
        diamond_delta: int = 0,
        blue_delta: int = 0,
        star_delta: int = 0,
        source_type: int = 1,
    ) -> list[bytes]:
        """[原版已验证] family_15_money.cpp:35-72 instant virtual currency refresh (15/00..03) + floating gain (15/04..06).
        Strictly virtual currency only; zero real-money purchase paths.
        """
        bal = self.wallet_store.get_for_account(account)
        frames: list[bytes] = [encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind)]
        if diamond_delta != 0:
            frames.append(struct.pack("<BBI", 0x15, 0x00, max(0, int(bal.unbind))))
            if diamond_delta > 0:
                frames.append(struct.pack("<BBB", 0x15, 0x06, source_type & 0xFF))
        if blue_delta != 0:
            frames.append(struct.pack("<BBI", 0x15, 0x01, max(0, int(bal.bind))))
            if blue_delta > 0:
                frames.append(struct.pack("<BBB", 0x15, 0x05, source_type & 0xFF))
        if star_delta != 0:
            frames.append(struct.pack("<BBI", 0x15, 0x02, max(0, int(bal.cash))))
            if star_delta > 0:
                frames.append(struct.pack("<BBB", 0x15, 0x04, source_type & 0xFF))
        return frames

    def _handle_daily_signin(self, account: str, char_id: int) -> list[bytes]:
        state = self.store.get_signin(char_id)
        today_ymd = _today_ymd()
        today_day = _today_day()
        if state["last_sign_date"] == today_ymd or today_day in state["signed_days"]:
            return [encode_system_message("今天已经签到过了")]
        reward_idx = len(state["signed_days"])  # 0-based -> 3.19 LoginSignReward ID 0 = item 9401!
        reward_row = self.catalog.sign_rewards.get(reward_idx) or self.catalog.sign_rewards.get(0)
        new_signed = sorted(set(state["signed_days"]) | {today_day})
        new_continue = state["continue_days"] + 1
        granted_items: list[BagItem319] = []
        money_deltas: dict[str, int] = {}
        if reward_row:
            if int(reward_row.get("star", 0)) > 0:
                money_deltas["cash"] = int(reward_row["star"])
            if int(reward_row.get("blueStone", 0)) > 0:
                money_deltas["bind"] = int(reward_row["blueStone"])
            if int(reward_row.get("diamond", 0)) > 0:
                money_deltas["unbind"] = int(reward_row["diamond"])
        with self.store._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE signin_state_319 SET continue_days=?, last_sign_date=?, signed_days_json=? WHERE char_id=?",
                (new_continue, today_ymd, json.dumps(new_signed), char_id),
            )
            if money_deltas:
                self.wallet_store.apply_in_transaction(
                    db, account, money_deltas,
                    operation_id=f"signin319_{char_id}_{today_ymd}",
                    reason=f"daily sign-in reward row {reward_idx}",
                    expected_char_id=char_id,
                )
            if reward_row:
                for base_id, num, bind, overdue in parse_item_reward_list(reward_row.get("itemList", "")):
                    granted_items.append(self.store.add_item_in_tx(db, char_id, base_id, num, bind=bind, overdue_sec=overdue))
        frames = [self.encode_signin_data(self.store.get_signin(char_id))]
        if money_deltas:
            frames.append(self._wallet_frame(account))
        for it in granted_items:
            frames.append(self.encode_add_one_item(it))
            frames.append(struct.pack("<BBBH", 6, 0x2F, 2, it.base_id & 0xFFFF))
        return frames

    def _handle_repair_signin(self, account: str, char_id: int, day: int) -> list[bytes]:
        state = self.store.get_signin(char_id)
        today_day = _today_day()
        if not 1 <= day < today_day or day in state["signed_days"] or day in state["repair_days"]:
            return [encode_system_message("该日期无需补签")]
        new_signed = sorted(set(state["signed_days"]) | {day})
        new_repair = sorted(set(state["repair_days"]) | {day})
        with self.store._connect() as db, db:
            db.execute(
                "UPDATE signin_state_319 SET signed_days_json=?, repair_days_json=?, continue_days=continue_days+1 "
                "WHERE char_id=?",
                (json.dumps(new_signed), json.dumps(new_repair), char_id),
            )
        return [self.encode_signin_data(self.store.get_signin(char_id))]

    # ---- Family 0x12: Mail System ----

    def _handle_mail(self, session: Any, account: str, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x09:  # C2S_RequestNewMailListCommand
            mails = self.store.list_mails(char_id)
            return [self.encode_mail_list(mails)]
        if sub == 0x02 and len(payload) == 6:  # C2S_FetchMailCommand
            mail_id, = struct.unpack_from("<I", payload, 2)
            mail = self.store.get_mail_and_mark_read(char_id, mail_id)
            if mail is None:
                return []
            return [self.encode_mail_detail(mail)]
        if sub == 0x03 and len(payload) == 6:  # C2S_FetchMailAttachmentCommand (atomic anti-double-claim)
            mail_id, = struct.unpack_from("<I", payload, 2)
            return self._claim_mail_attachment(account, char_id, mail_id)
        if sub == 0x04 and len(payload) == 6:  # C2S_DeleteMailCommand
            mail_id, = struct.unpack_from("<I", payload, 2)
            self.store.delete_mail(char_id, mail_id)
            return [self.encode_mail_list(self.store.list_mails(char_id))]
        if sub == 0x05:  # C2S_DeleteAllMailCommand
            self.store.delete_all_claimable_mails(char_id)
            return [self.encode_mail_list(self.store.list_mails(char_id))]
        if sub == 0x01 and len(payload) >= 68:  # C2S_CreateMailCommand
            dest_name = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            title = payload[34:66].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            text_len, = struct.unpack_from("<H", payload, 66)
            body = payload[68:68 + text_len].decode("utf-8", "replace")
            dest_id = self.store.find_char_id_by_name(dest_name)
            if dest_id is None:
                return [encode_system_message("收件人不存在")]
            sender_name = session.postauth_machine.character.char_name if session.postauth_machine.character else ""
            self.store.create_mail(dest_id, title or "新邮件", body, from_char_id=char_id, from_name=sender_name, mail_type=MAIL_TYPE_USER)
            if self.online_lookup:
                peer = self.online_lookup(dest_id)
                if peer is not None:
                    peer.pending_frames.append(
                        struct.pack("<BBI", 0x12, 0x08, self.store.count_unread_mails(dest_id))
                    )
            return [encode_system_message("邮件发送成功")]
        return []

    def _claim_mail_attachment(self, account: str, char_id: int, mail_id: int) -> list[bytes]:
        granted_items: list[BagItem319] = []
        money_granted = False
        with self.store._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT money_type, money_amount, items_json, attachment_claimed "
                "FROM mails_319 WHERE to_char_id=? AND mail_id=?",
                (char_id, mail_id),
            ).fetchone()
            if row is None:
                return [encode_system_message("邮件不存在")]
            if bool(row[3]):
                return [encode_system_message("该邮件附件已领取，不可重复领取")]
            mtype, mamount = int(row[0]), int(row[1])
            items = json.loads(row[2] or "[]")
            if mamount == 0 and not items:
                return [encode_system_message("该邮件没有可领取的附件")]
            if mamount > 0 and mtype in MONEY_TYPE_TO_FIELD:
                self.wallet_store.apply_in_transaction(
                    db, account, {MONEY_TYPE_TO_FIELD[mtype]: mamount},
                    operation_id=f"mail319_claim_{mail_id}",
                    reason=f"claim mail {mail_id} attachment",
                    expected_char_id=char_id,
                )
                money_granted = True
            for entry in items:
                granted_items.append(self.store.add_item_in_tx(
                    db, char_id, int(entry["base_id"]), int(entry.get("num", 1)),
                    bind=bool(entry.get("bind", True)), overdue_sec=int(entry.get("overdue_sec", 0)),
                ))
            db.execute(
                "UPDATE mails_319 SET attachment_claimed=1, mail_state=? WHERE mail_id=?",
                (MAIL_STATE_CLAIMED, mail_id),
            )

        frames: list[bytes] = []
        if money_granted:
            frames.append(self._wallet_frame(account))
        for it in granted_items:
            frames.append(self.encode_add_one_item(it))
            frames.append(struct.pack("<BBBH", 6, 0x2F, 3, it.base_id & 0xFFFF))
        mail = self.store.get_mail_and_mark_read(char_id, mail_id)
        if mail is not None:
            frames.append(self.encode_mail_detail(mail))
        frames.append(self.encode_mail_list(self.store.list_mails(char_id)))
        return frames

    def grant_item(self, char_id: int, base_id: int, num: int = 1, *, bind: bool = True) -> list[bytes]:
        """Grant an item into persistent SQLite bag and return S2C 06/01 push frames."""
        try:
            it = self.store.add_item(char_id, base_id, num, bind=bind)
        except ValueError:
            return []
        return [self.encode_add_one_item(it)]
