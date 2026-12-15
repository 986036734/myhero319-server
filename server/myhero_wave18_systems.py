"""Data-driven Wave 18 server mechanics & persistence for MyHero (2013).

Restores original server rules directly from client tables (`EquipBase.tbl32`,
`Suite.tbl32`, `ItemBase.tbl32`, `StatusBase.tbl32`, `KeyCharacter.tbl32`):
  1. Level-tiered combat stat scaling across all 85 stat-bearing equips.
  2. All 15 equipment suites + 18 single-equip passive skills (3000..3110).
  3. Chat sensitive-word filtering (`KeyCharacter.tbl32`).
  4. Persistent item cooldowns (`coldTimeInSec`), overdue tracking, and
     battle flee penalties (`TableMessage 32`, `04/70`, `1006 逃兵路引`).
  5. Equipped chat bubble skin lookup (`ItemBase (2,10)` 9 bubble skins) and
     luxury-room priority helper (`ItemBase 2021..2024`).
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Sequence

DEFAULT_TABLES_DIR = (
    Path(__file__).resolve().parent.parent / "artifacts" / "reports" / "client_database_55_tables"
)

# Random buffs triggered by Suite passive 3040 (活蹦乱跳) when using springs/portals:
# (buff_id, duration_sec, label)
SPRING_RANDOM_BUFFS: tuple[tuple[int, int, str], ...] = (
    (3042, 15, "火焰buff"),
    (3043, 3, "无敌"),
    (3044, 1, "回血"),
    (3045, 10, "加速"),
    (3046, 8, "魔法盾"),
)

# Zombie mode chest buffs (StatusBase 1600..1603):
ZOMBIE_CHEST_BUFFS: tuple[tuple[int, int, str], ...] = (
    (1600, 10, "加速"),
    (1601, 10, "加攻"),
    (1602, 10, "加防"),
    (1603, 5, "无敌"),
)

# Chicken / duck polymorph buffs (StatusBase 347 / 350 -> ChangeToNpc 15000 / 15001):
POLYMORPH_BUFFS: dict[int, tuple[int, int]] = {
    347: (15000, 15),  # 小鸡 15s
    350: (15001, 15),  # 小鸭 15s
}

LUXURY_ROOM_ITEM_IDS: frozenset[int] = frozenset({2021, 2022, 2023, 2024})
RENAME_SCROLL_ITEM_ID = 1005
CLEAR_FLEE_ITEM_ID = 1006
REFRESH_DAILY_QUEST_ITEM_ID = 1015
SMALL_SPEAKER_ITEM_ID = 1003
BIG_SPEAKER_ITEM_ID = 1004


def _load_table_rows(tables_dir: Path, stem: str) -> list[dict]:
    path = tables_dir / f"{stem}.json"
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    return list(raw.get("rows", raw)) if isinstance(raw, dict) else list(raw)


def parse_level_tiered_value(spec: object, char_level: int) -> float:
    """Parse ``EquipBase`` tier spec like ``'1-7-1000;8-15-2000;16-30-3000;31-999-3000'``."""
    text = str(spec or "").strip()
    if not text or text in ("0", "0.0", "null", "None"):
        return 0.0
    lv = max(1, int(char_level))
    if "-" not in text and ";" not in text:
        try:
            return float(text)
        except ValueError:
            return 0.0
    last_val = 0.0
    for seg in text.split(";"):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split("-")
        if len(parts) == 3:
            try:
                lo, hi, val = int(parts[0]), int(parts[1]), float(parts[2])
            except ValueError:
                continue
            last_val = val
            if lo <= lv <= hi:
                return val
    return last_val


@dataclass(frozen=True, slots=True)
class EquipCombatProfile:
    """Aggregated level-scaled stats & active passive buffs from equipped gear + sets."""
    hp_pct_bp: int = 0            # basis points (1000 = +10% HP)
    atk_pct_bp: int = 0           # basis points (1000 = +10% ATK)
    def_pct_bp: int = 0           # basis points (1000 = +10% DEF)
    hp_flat: int = 0
    atk_flat: int = 0
    def_flat: int = 0
    move_speed_add: float = 0.0   # additive move speed (e.g. +0.3/+0.5/+0.8)
    move_speed_pct_bp: int = 0
    active_buff_ids: frozenset[int] = field(default_factory=frozenset)
    completed_suite_ids: tuple[int, ...] = ()
    bubble_skin_item_id: int = 0

    def scale_hp(self, base_hp: int) -> int:
        return max(1, int(round(base_hp * (1.0 + self.hp_pct_bp / 10000.0) + self.hp_flat)))

    def scale_attack(self, base_atk: int) -> int:
        return max(1, int(round(base_atk * (1.0 + self.atk_pct_bp / 10000.0) + self.atk_flat)))

    def scale_defense(self, base_def: int) -> int:
        return max(0, int(round(base_def * (1.0 + self.def_pct_bp / 10000.0) + self.def_flat)))

    def mitigate_damage(self, raw_damage: int) -> int:
        if raw_damage <= 0:
            return 0
        if self.def_pct_bp <= 0 and self.def_flat <= 0:
            return raw_damage
        reduced = raw_damage / (1.0 + self.def_pct_bp / 10000.0) - (self.def_flat * 0.25)
        return max(1, int(round(reduced)))

    def scale_move_speed(self, base_speed: float) -> float:
        return max(0.5, base_speed * (1.0 + self.move_speed_pct_bp / 10000.0) + self.move_speed_add)

    # --- StatusBase 3000..3110 runtime helpers ---
    @property
    def bonus_exp_rate(self) -> float:
        return 0.15 if 3000 in self.active_buff_ids else 0.0  # 白富美

    @property
    def bonus_star_rate(self) -> float:
        return 0.15 if 3010 in self.active_buff_ids else 0.0  # 高帅富

    @property
    def kill_bonus_score(self) -> int:
        return 25 if 3020 in self.active_buff_ids else 0     # 我要打十个

    @property
    def has_revenge_respawn(self) -> bool:
        return 3030 in self.active_buff_ids                  # 复仇心切 (+无敌 +加速3031)

    @property
    def has_spring_random_buff(self) -> bool:
        return 3040 in self.active_buff_ids                  # 活蹦乱跳 (传送/弹簧随机5Buff)

    @property
    def respawn_time_reduction_sec(self) -> float:
        return 2.0 if 3050 in self.active_buff_ids else 0.0  # 春哥

    @property
    def immune_terrain_hazard(self) -> bool:
        return 3060 in self.active_buff_ids                  # 你抓不到我 (免水域/熔岩)

    @property
    def fast_idle_regen_multiplier(self) -> float:
        return 1.5 if 3070 in self.active_buff_ids else 1.0  # 哇！吃货！

    @property
    def has_idle_tree_disguise(self) -> bool:
        return 3080 in self.active_buff_ids                  # 看灰机 (站立变大树3081)

    @property
    def has_taunt_on_lock(self) -> bool:
        return 3090 in self.active_buff_ids                  # 嘲讽脸

    @property
    def sees_enemy_hp_bars(self) -> bool:
        return 3100 in self.active_buff_ids                  # 节约手指

    @property
    def hidden_on_minimap(self) -> bool:
        return 3110 in self.active_buff_ids                  # 猜猜我在哪？


class EquipStatAndSuiteEngine:
    """Computes battle stats, set bonuses, sell prices & cooldowns from client tables."""

    def __init__(self, tables_dir: Path | str = DEFAULT_TABLES_DIR) -> None:
        tdir = Path(tables_dir)
        self._equips: dict[int, dict] = {}
        for r in _load_table_rows(tdir, "EquipBase"):
            try:
                self._equips[int(r["ID"])] = r
            except (KeyError, TypeError, ValueError):
                continue

        self._suites: list[tuple[int, frozenset[int], tuple[int, ...]]] = []
        for r in _load_table_rows(tdir, "Suite"):
            try:
                sid = int(r["ID"])
            except (KeyError, TypeError, ValueError):
                continue
            pieces = frozenset(
                int(x) for x in str(r.get("groupList", "")).split(";") if x.strip().isdigit()
            )
            buffs = tuple(
                int(x) for x in str(r.get("buffIDList", "")).split(";") if x.strip().isdigit()
            )
            if pieces:
                self._suites.append((sid, pieces, buffs))

        self._items: dict[int, dict] = {}
        self._bubble_item_ids: set[int] = set()
        for r in _load_table_rows(tdir, "ItemBase"):
            try:
                iid = int(r["id"])
            except (KeyError, TypeError, ValueError):
                continue
            self._items[iid] = r
            if int(r.get("Type") or 0) == 2 and int(r.get("subType") or 0) == 10:
                self._bubble_item_ids.add(iid)

    def equip_count(self) -> int:
        return len(self._equips)

    def suite_count(self) -> int:
        return len(self._suites)

    def item_sell_price(self, item_id: int) -> tuple[int, int]:
        """Return ``(sell_money_type, sell_price)`` from ``ItemBase.tbl32`` (default cash=3)."""
        row = self._items.get(int(item_id))
        if not row:
            return (3, 10)
        price = int(row.get("sellPrice") or 0)
        mtype = int(row.get("sellMoneyType") or 3)
        if mtype not in (1, 2, 3):
            mtype = 3
        return (mtype, max(1, price))

    def item_cooldown_sec(self, item_id: int) -> int:
        """Return ``coldTimeInSec`` from ``ItemBase.tbl32`` (e.g. 86400 for 1005 改名卷轴)."""
        row = self._items.get(int(item_id))
        if row:
            cd = int(row.get("coldTimeInSec") or 0)
            if cd > 0:
                return cd
        if int(item_id) == RENAME_SCROLL_ITEM_ID:
            return 86400
        return 0

    def item_overdue_deal_type(self, item_id: int) -> int:
        row = self._items.get(int(item_id))
        return int(row.get("overdueDealType") or 0) if row else 0

    def compute_profile(self, equipped_item_ids: Iterable[int], char_level: int = 1) -> EquipCombatProfile:
        eq_set = {int(x) for x in equipped_item_ids if int(x) > 0}
        hp_bp = atk_bp = def_bp = spd_bp = 0
        hp_flat = atk_flat = def_flat = 0
        spd_add = 0.0
        buffs: set[int] = set()
        bubble_id = 0

        for iid in eq_set:
            if iid in self._bubble_item_ids and bubble_id == 0:
                bubble_id = iid
            row = self._equips.get(iid)
            if not row:
                continue
            hp_bp += int(round(parse_level_tiered_value(row.get("addHPValuePercent"), char_level)))
            atk_bp += int(round(parse_level_tiered_value(row.get("addAttackValuePercent"), char_level)))
            def_bp += int(round(parse_level_tiered_value(row.get("addDefenceValuePercent"), char_level)))
            spd_bp += int(round(parse_level_tiered_value(row.get("addMoveSpeedValuePercent"), char_level)))
            hp_flat += int(round(parse_level_tiered_value(row.get("addHPValue"), char_level)))
            atk_flat += int(round(parse_level_tiered_value(row.get("addAttackValue"), char_level)))
            def_flat += int(round(parse_level_tiered_value(row.get("addDefenceValue"), char_level)))
            spd_add += parse_level_tiered_value(row.get("addMoveSpeedValue"), char_level)
            raw_b = str(row.get("buffID", "") or "").strip()
            for tok in raw_b.split(";"):
                if tok.strip().isdigit() and int(tok.strip()) > 0:
                    buffs.add(int(tok.strip()))

        completed_suites: list[int] = []
        for sid, pieces, sbuffs in self._suites:
            if pieces.issubset(eq_set):
                completed_suites.append(sid)
                buffs.update(sbuffs)

        return EquipCombatProfile(
            hp_pct_bp=hp_bp,
            atk_pct_bp=atk_bp,
            def_pct_bp=def_bp,
            hp_flat=hp_flat,
            atk_flat=atk_flat,
            def_flat=def_flat,
            move_speed_add=round(spd_add, 4),
            move_speed_pct_bp=spd_bp,
            active_buff_ids=frozenset(buffs),
            completed_suite_ids=tuple(completed_suites),
            bubble_skin_item_id=bubble_id,
        )

    @staticmethod
    def roll_spring_random_buff(rng: random.Random | None = None) -> tuple[int, int, str]:
        """Pick one of the 5 ``StatusBase 3042..3046`` buffs for 活蹦乱跳 (3040)."""
        picker = rng or random
        return picker.choice(SPRING_RANDOM_BUFFS)

    @staticmethod
    def roll_zombie_chest_buff(rng: random.Random | None = None) -> tuple[int, int, str]:
        """Pick one of the 4 ``StatusBase 1600..1603`` zombie-mode chest buffs."""
        picker = rng or random
        return picker.choice(ZOMBIE_CHEST_BUFFS)


class KeyCharacterFilter:
    """Sensitive-word filter backed by ``KeyCharacter.tbl32``."""

    def __init__(self, tables_dir: Path | str = DEFAULT_TABLES_DIR, extra_words: Sequence[str] = ()) -> None:
        words: list[str] = []
        for r in _load_table_rows(Path(tables_dir), "KeyCharacter"):
            kw = str(r.get("KeyWord") or "").strip()
            if kw:
                words.append(kw)
        for w in extra_words:
            w = w.strip()
            if w:
                words.append(w)
        # Longest first to avoid partial shadowing
        self._words: tuple[str, ...] = tuple(sorted(set(words), key=len, reverse=True))
        if self._words:
            self._pattern = re.compile("|".join(re.escape(w) for w in self._words), re.IGNORECASE)
        else:
            self._pattern = None

    @property
    def word_count(self) -> int:
        return len(self._words)

    def contains_sensitive(self, text: str) -> bool:
        return bool(self._pattern and self._pattern.search(text))

    def sanitize(self, text: str) -> str:
        if not self._pattern or not text:
            return text
        return self._pattern.sub(lambda m: "*" * len(m.group(0)), text)


class Wave18PersistenceStore:
    """SQLite store for Wave 18 item cooldowns, flee penalties & overdue state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS wave18_item_cooldowns (
                        char_id INTEGER NOT NULL,
                        item_id INTEGER NOT NULL,
                        ready_at_ts INTEGER NOT NULL,
                        PRIMARY KEY (char_id, item_id)
                    );
                    CREATE TABLE IF NOT EXISTS wave18_flee_penalties (
                        char_id INTEGER PRIMARY KEY,
                        flee_count INTEGER NOT NULL DEFAULT 0,
                        pending_star_penalty INTEGER NOT NULL DEFAULT 0,
                        cooldown_until_ts INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS wave18_quest_states (
                        char_id INTEGER NOT NULL,
                        quest_id INTEGER NOT NULL,
                        quest_type INTEGER NOT NULL,
                        state INTEGER NOT NULL DEFAULT 1,
                        progress INTEGER NOT NULL DEFAULT 0,
                        target INTEGER NOT NULL DEFAULT 1,
                        reward_level INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (char_id, quest_id)
                    );
                    CREATE TABLE IF NOT EXISTS wave18_quest_meta (
                        char_id INTEGER PRIMARY KEY,
                        daily_date TEXT NOT NULL DEFAULT '',
                        daily_refresh_times INTEGER NOT NULL DEFAULT 0,
                        weekly_key TEXT NOT NULL DEFAULT '',
                        active_daily_ids TEXT NOT NULL DEFAULT ''
                    );
                    """
                )
        finally:
            conn.close()

    # --- Item Cooldowns (ItemBase.coldTimeInSec) ---
    def remaining_cooldown(
        self, char_id: int, item_id: int, *, now: int | None = None, db: sqlite3.Connection | None = None
    ) -> int:
        ts = int(time.time() if now is None else now)
        if db is not None:
            row = db.execute(
                "SELECT ready_at_ts FROM wave18_item_cooldowns WHERE char_id=? AND item_id=?",
                (int(char_id), int(item_id)),
            ).fetchone()
        else:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT ready_at_ts FROM wave18_item_cooldowns WHERE char_id=? AND item_id=?",
                    (int(char_id), int(item_id)),
                ).fetchone()
            finally:
                conn.close()
        if not row:
            return 0
        return max(0, int(row[0]) - ts)

    def set_cooldown(
        self,
        char_id: int,
        item_id: int,
        duration_sec: int,
        *,
        now: int | None = None,
        db: sqlite3.Connection | None = None,
    ) -> int:
        if duration_sec <= 0:
            return 0
        ts = int(time.time() if now is None else now)
        ready = ts + int(duration_sec)
        sql = (
            "INSERT INTO wave18_item_cooldowns (char_id, item_id, ready_at_ts) VALUES (?, ?, ?) "
            "ON CONFLICT(char_id, item_id) DO UPDATE SET ready_at_ts=excluded.ready_at_ts"
        )
        if db is not None:
            db.execute(sql, (int(char_id), int(item_id), ready))
        else:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(sql, (int(char_id), int(item_id), ready))
            finally:
                conn.close()
        return ready

    # --- Flee Penalties (TableMessage 32 + 04/70 + 1006 逃兵路引) ---
    def record_flee(
        self,
        char_id: int,
        *,
        star_penalty: int = 50,
        cooldown_sec: int = 180,
        exempt: bool = False,
        now: int | None = None,
    ) -> dict[str, int]:
        ts = int(time.time() if now is None else now)
        if exempt:
            return {"flee_count": 0, "pending_star_penalty": 0, "cooldown_until_ts": 0, "exempt": 1}
        until = ts + max(0, int(cooldown_sec))
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO wave18_flee_penalties (char_id, flee_count, pending_star_penalty, cooldown_until_ts, updated_at)
                    VALUES (?, 1, ?, ?, ?)
                    ON CONFLICT(char_id) DO UPDATE SET
                        flee_count = flee_count + 1,
                        pending_star_penalty = pending_star_penalty + excluded.pending_star_penalty,
                        cooldown_until_ts = MAX(cooldown_until_ts, excluded.cooldown_until_ts),
                        updated_at = excluded.updated_at
                    """,
                    (int(char_id), max(0, int(star_penalty)), until, ts),
                )
                row = conn.execute("SELECT * FROM wave18_flee_penalties WHERE char_id=?", (int(char_id),)).fetchone()
        finally:
            conn.close()
        return {
            "flee_count": int(row["flee_count"]),
            "pending_star_penalty": int(row["pending_star_penalty"]),
            "cooldown_until_ts": int(row["cooldown_until_ts"]),
            "exempt": 0,
        }

    def get_flee_state(self, char_id: int, *, now: int | None = None) -> dict[str, int]:
        ts = int(time.time() if now is None else now)
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM wave18_flee_penalties WHERE char_id=?", (int(char_id),)).fetchone()
        finally:
            conn.close()
        if not row:
            return {"flee_count": 0, "pending_star_penalty": 0, "cooldown_remaining": 0, "cooldown_until_ts": 0}
        until = int(row["cooldown_until_ts"])
        return {
            "flee_count": int(row["flee_count"]),
            "pending_star_penalty": int(row["pending_star_penalty"]),
            "cooldown_remaining": max(0, until - ts),
            "cooldown_until_ts": until,
        }

    def clear_flee_record(
        self, char_id: int, *, now: int | None = None, db: sqlite3.Connection | None = None
    ) -> int:
        """Used by ``1006 逃兵路引``: zero out flee count, pending star fine, and cooldown."""
        ts = int(time.time() if now is None else now)
        sel = "SELECT flee_count FROM wave18_flee_penalties WHERE char_id=?"
        upd = (
            "INSERT INTO wave18_flee_penalties (char_id, flee_count, pending_star_penalty, cooldown_until_ts, updated_at) "
            "VALUES (?, 0, 0, 0, ?) "
            "ON CONFLICT(char_id) DO UPDATE SET flee_count=0, pending_star_penalty=0, cooldown_until_ts=0, updated_at=excluded.updated_at"
        )
        if db is not None:
            row = db.execute(sel, (int(char_id),)).fetchone()
            prev = int(row[0]) if row else 0
            db.execute(upd, (int(char_id), ts))
            return prev
        conn = self._connect()
        try:
            with conn:
                row = conn.execute(sel, (int(char_id),)).fetchone()
                prev = int(row[0]) if row else 0
                conn.execute(upd, (int(char_id), ts))
        finally:
            conn.close()
        return prev

    def consume_pending_star_penalty(self, char_id: int) -> int:
        conn = self._connect()
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                return self.apply_star_penalty_in_transaction(conn, char_id)
        finally:
            conn.close()

    @staticmethod
    def apply_star_penalty_in_transaction(conn, char_id, available=None):
        if not conn.in_transaction:
            raise ValueError("penalty deduction requires an open transaction")
        row = conn.execute(
            "SELECT pending_star_penalty FROM wave18_flee_penalties WHERE char_id=?",
            (int(char_id),),
        ).fetchone()
        pending = max(0, int(row[0])) if row else 0
        fine = pending if available is None else min(pending, max(0, int(available)))
        if fine:
            conn.execute(
                "UPDATE wave18_flee_penalties SET pending_star_penalty=pending_star_penalty-? WHERE char_id=?",
                (fine, int(char_id)),
            )
        return fine


_DEFAULT_EQUIP_ENGINE: EquipStatAndSuiteEngine | None = None
_DEFAULT_KEY_FILTER: KeyCharacterFilter | None = None


def get_default_equip_engine() -> EquipStatAndSuiteEngine:
    global _DEFAULT_EQUIP_ENGINE
    if _DEFAULT_EQUIP_ENGINE is None:
        _DEFAULT_EQUIP_ENGINE = EquipStatAndSuiteEngine()
    return _DEFAULT_EQUIP_ENGINE


def get_default_key_filter() -> KeyCharacterFilter:
    global _DEFAULT_KEY_FILTER
    if _DEFAULT_KEY_FILTER is None:
        _DEFAULT_KEY_FILTER = KeyCharacterFilter()
    return _DEFAULT_KEY_FILTER
