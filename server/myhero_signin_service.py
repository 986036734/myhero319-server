"""Transactional, table-driven daily sign-in state, claim, and persistence service.

Works alongside ``WalletStore`` and ``InventoryStore`` without modifying their
schemas or files. All sign-in state updates, claim journal entries, currency
credits, and item grants execute inside a **single** SQLite ``BEGIN IMMEDIATE``
transaction on one connection (never multi-connection split reward granting).

Date, Timezone, and Streak Policy
---------------------------------
- Calendar day is evaluated in ``tz`` (defaults to ``DEFAULT_SIGNIN_TZ``, fixed
  ``UTC+08:00`` / Beijing time, pure stdlib without requiring ``tzdata``).
- ``streak_mode="consecutive"`` (default, matching ``LoginSignReward.tbl32``
  column ``连续签到天数``):
  - First ever sign-in -> ``sign_days = 1, signed_today = 0``.
  - Same day after claiming -> ``sign_days = cycle_day, signed_today = 1``.
  - Next consecutive calendar day (``today == last_sign_date + 1 day``) ->
    ``cycle_day + 1`` (or ``1`` after completing Day 7).
  - Gap of ``>= 2`` calendar days -> resets ``sign_days = 1``.
- ``streak_mode="cumulative"``:
  - Advances ``(cycle_day % 7) + 1`` on any later calendar day without reset.
- Clock rollback (``today < last_sign_date``) is rejected with
  :class:`SignInClockError` and never grants rewards.
- Completing Day 7 sets ``week_reward_pending = True`` (``S2C 07/62`` byte 4 = 1),
  enabling ``C2S 07/65`` (``GetWeekSignReward``) to claim ``ID=0`` (``9994-1-1-0;``).
  Local policy: each completed cycle earns one gift. The UI carries only
  availability, so unclaimed cycles are redeemed one per successful request.
"""

from __future__ import annotations

import contextlib
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone, tzinfo
import json
from pathlib import Path
import sqlite3
import time
from typing import Callable, Iterator, Literal

try:
    from server import myhero_signin_codec as wire
    from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from server.myhero_inventory import InventoryFullError, InventoryItem, InventoryStore
    from server.myhero_inventory_codec import DEFAULT_MAIN_BAG_CAPACITY, PackageID
    from server.myhero_postauth_codec import QueryDailySignRequest
    from server.myhero_wallets import (
        CURRENCIES,
        MAX_BALANCE,
        BalanceLimitError,
        OperationConflictError,
        WalletBalance,
        WalletStore,
        _utc_now,
    )
except ModuleNotFoundError:
    import myhero_signin_codec as wire
    from myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from myhero_inventory import InventoryFullError, InventoryItem, InventoryStore
    from myhero_inventory_codec import DEFAULT_MAIN_BAG_CAPACITY, PackageID
    from myhero_postauth_codec import QueryDailySignRequest
    from myhero_wallets import (
        CURRENCIES,
        MAX_BALANCE,
        BalanceLimitError,
        OperationConflictError,
        WalletBalance,
        WalletStore,
        _utc_now,
    )


DEFAULT_SIGNIN_TZ: timezone = timezone(timedelta(hours=8), name="UTC+08:00")
VALID_STREAK_MODES = ("consecutive", "cumulative")
StreakMode = Literal["consecutive", "cumulative"]
ExpGrantFn = Callable[[sqlite3.Connection, int, int], None]

SignInCatalog = wire.SignInCatalog
SignInCodecError = wire.SignInCodecError
SignRewardEntry = wire.SignRewardEntry
DailySignRequest = wire.DailySignRequest
GetWeekSignRewardRequest = wire.GetWeekSignRewardRequest


def build_local_signin_service(db_path: str | Path, catalog_path: str | Path) -> "SignInService":
    """Load an explicit, reviewed export; production does not import RE tools."""
    data = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise SignInCodecError("unsupported sign-in catalog format")
    entries = []
    for row in data["rows"]:
        entries.append(SignRewardEntry(
            reward_id=row["reward_id"], exp=row["exp"], diamond=row["diamond"],
            star=row["star"], blue_stone=row["blue_stone"],
            items=tuple(wire.SignRewardItemSpec(**item) for item in row["items"])))
    return SignInService(db_path, SignInCatalog(entries))

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS character_signin_state (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE,
        cycle_day INTEGER NOT NULL DEFAULT 0 CHECK (typeof(cycle_day)='integer' AND cycle_day BETWEEN 0 AND 7),
        last_sign_date TEXT,
        week_reward_pending INTEGER NOT NULL DEFAULT 0 CHECK (week_reward_pending IN (0, 1)),
        total_signs INTEGER NOT NULL DEFAULT 0 CHECK (typeof(total_signs)='integer' AND total_signs >= 0),
        updated_at TEXT NOT NULL
    )""",
    # A legacy character can have a pending flag but no claim history.
    # Remember that single earned credit before the first new journal write.
    """CREATE TABLE IF NOT EXISTS character_signin_legacy_week (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS character_signin_claims (
        claim_id INTEGER PRIMARY KEY AUTOINCREMENT,
        char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        claim_kind TEXT NOT NULL CHECK (claim_kind IN ('daily', 'week')),
        claim_date TEXT NOT NULL,
        reward_id INTEGER NOT NULL CHECK (reward_id BETWEEN 0 AND 7),
        operation_id TEXT NOT NULL,
        reward_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (char_id, operation_id)
    )""",
    """CREATE UNIQUE INDEX IF NOT EXISTS idx_signin_daily_once
        ON character_signin_claims(char_id, claim_date) WHERE claim_kind='daily'""",
    """CREATE INDEX IF NOT EXISTS idx_character_signin_claims_char_date
        ON character_signin_claims(char_id, claim_date, claim_kind)""",
)


class SignInServiceError(Exception):
    """Base error for daily sign-in service operations."""


class SignInOwnershipError(SignInServiceError):
    """Raised when ``expected_char_id`` does not match the account's character."""


class SignInValidationError(SignInServiceError):
    """Raised when a C2S packet or caller argument violates protocol rules."""


class SignInClockError(SignInServiceError):
    """Raised when current server date is earlier than the persisted last sign date."""


class SignInNotEligibleError(SignInServiceError):
    """Raised when claiming the 7-day week reward without pending eligibility."""


class SignInUnsupportedRewardError(SignInServiceError):
    """Raised when a table reward requires an unconfigured grant handler (e.g. exp)."""


@dataclass(frozen=True, slots=True)
class DailySignState:
    """Computed authoritative daily sign-in state for one character on ``current_date``."""

    account: str
    char_id: int
    current_date: str
    sign_days: int
    signed_today: bool
    week_reward_can_get: bool
    can_sign_today: bool
    next_reward_day: int | None
    last_sign_date: str | None
    total_signs: int
    timezone_name: str
    streak_mode: str

    def to_wire_frame(self) -> bytes:
        return wire.encode_daily_sign_state_packet(
            sign_days=self.sign_days,
            signed_today=self.signed_today,
            week_reward_can_get=self.week_reward_can_get,
        )


@dataclass(frozen=True, slots=True)
class SignInStateResult:
    """Result of querying daily sign-in state (``C2S 07/60``)."""

    state: DailySignState
    frames: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class SignInClaimResult:
    """Result of a daily (``07/64``) or week (``07/65``) sign-in claim."""

    claim_kind: Literal["daily", "week"]
    applied: bool
    idempotent: bool
    operation_id: str | None
    state: DailySignState
    reward: SignRewardEntry | None
    balance: WalletBalance
    granted_items: tuple[InventoryItem, ...]
    frames: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class SignInReloginSnapshot:
    """Consistent relogin state snapshot for sign-in, wallet, and inventory."""

    state: DailySignState
    balance: WalletBalance
    items: tuple[InventoryItem, ...]
    signin_frame: bytes


def load_signin_catalog_from_archive(
    resource_path: str | Path,
    index_path: str | Path,
) -> SignInCatalog:
    """Read-only helper loading ``LoginSignReward.tbl32`` + ``ItemBase.tbl32`` via ``PairedArchive``."""
    from tools.probe_myhero_scene_assets import PairedArchive
    from tools.recover_myhero_level_cap import parse_tblx_rows

    archive = PairedArchive(Path(resource_path), Path(index_path))
    try:
        sign_hit = archive.read_by_name("LoginSignReward.tbl32")
        item_hit = archive.read_by_name("ItemBase.tbl32")
        if sign_hit is None:
            raise FileNotFoundError("LoginSignReward.tbl32 not found in archive")
        if item_hit is None:
            raise FileNotFoundError("ItemBase.tbl32 not found in archive")
        sign_rows = parse_tblx_rows(sign_hit[2])["rows"]
        item_rows = parse_tblx_rows(item_hit[2])["rows"]
    finally:
        archive.close()
    return SignInCatalog.from_tblx_rows(sign_rows, item_rows)


def _check_positive_int(value: object, label: str, minimum: int = 0, maximum: int = 0xFFFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise SignInValidationError(f"{label} must be an integer in {minimum}..{maximum}")
    return value


class SignInService:
    """Account-bound, transactional daily sign-in service backed by SQLite."""

    def __init__(
        self,
        db_path: str | Path,
        catalog: SignInCatalog,
        *,
        main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
        tz: tzinfo = DEFAULT_SIGNIN_TZ,
        streak_mode: StreakMode = "consecutive",
        clock: Callable[[], float] | None = None,
        grant_exp: ExpGrantFn | None = None,
    ) -> None:
        if not isinstance(catalog, SignInCatalog):
            raise SignInValidationError("catalog must be a SignInCatalog")
        if streak_mode not in VALID_STREAK_MODES:
            raise SignInValidationError(f"streak_mode must be one of {VALID_STREAK_MODES}")
        if not isinstance(tz, tzinfo):
            raise SignInValidationError("tz must be a datetime.tzinfo instance")
        if grant_exp is not None and not callable(grant_exp):
            raise SignInValidationError("grant_exp must be callable or None")
        _check_positive_int(main_capacity, "main_capacity", 1, 25)

        self.db_path = _checked_db_path(db_path).resolve()
        self.catalog = catalog
        self.main_capacity = int(main_capacity)
        self.tz = tz
        self.streak_mode: StreakMode = streak_mode
        self._clock = clock
        self._grant_exp = grant_exp

        # Reuse existing store schema validation without altering WalletStore/InventoryStore.
        self.inventory = InventoryStore(self.db_path)
        self.wallets = self.inventory.wallets
        self.ensure_schema()

    @classmethod
    def from_v3_archive(
        cls,
        db_path: str | Path,
        v3_dir: str | Path = Path("artifacts") / "myhero_original_baseline_v3",
        **kwargs: object,
    ) -> "SignInService":
        root = Path(v3_dir)
        catalog = load_signin_catalog_from_archive(
            root / "Resource.data",
            root / "Data.index.txt",
        )
        return cls(db_path, catalog, **kwargs)  # type: ignore[arg-type]

    def ensure_schema(self) -> None:
        """Create sign-in state and claim journal tables if absent."""
        with self._write_transaction() as db:
            # The original UNIQUE constraint also rejected two different
            # weekly gifts redeemed on one date. SQLite cannot drop an
            # automatic constraint index without rebuilding the table.
            for name, in db.execute(
                "SELECT name FROM pragma_index_list('character_signin_claims') WHERE [unique]=1"
            ).fetchall():
                columns = [r[0] for r in db.execute(
                    "SELECT name FROM pragma_index_info(?) ORDER BY seqno", (name,)
                )]
                if columns == ["char_id", "claim_date", "claim_kind"]:
                    self._upgrade_claim_journal(db)
                    break

    @classmethod
    def _upgrade_claim_journal(cls, db: sqlite3.Connection) -> None:
        # All DDL and copying share the caller's BEGIN IMMEDIATE. Keep the
        # original claim dates, row identifiers, operation IDs and JSON.
        db.execute("ALTER TABLE character_signin_claims RENAME TO signin_claims_v1")
        cls.ensure_schema_on(db)
        db.execute("INSERT INTO character_signin_claims SELECT * FROM signin_claims_v1")
        db.execute("DROP TABLE signin_claims_v1")
        # Named indexes stayed with the old table until DROP.
        cls.ensure_schema_on(db)

    @staticmethod
    def ensure_schema_on(db: sqlite3.Connection) -> None:
        """Create sign-in tables on an existing SQLite connection/transaction."""
        for stmt in _SCHEMA:
            db.execute(stmt)

    @contextlib.contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        with self.wallets._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self.ensure_schema_on(db)
                yield db
            except BaseException:
                if db.in_transaction:
                    db.rollback()
                raise
            else:
                if db.in_transaction:
                    db.commit()

    def _now_ts(self, now: int | None) -> int:
        if now is not None:
            return _check_positive_int(now, "now", 0, 0xFFFFFFFF)
        if self._clock is not None:
            return _check_positive_int(int(self._clock()), "clock()", 0, 0xFFFFFFFF)
        return int(time.time())

    def _local_date(self, ts: int) -> date:
        return datetime.fromtimestamp(ts, tz=self.tz).date()

    def current_date(self) -> str:
        """Use the same clock and timezone for push refresh and claim eligibility."""
        return self._local_date(self._now_ts(None)).isoformat()

    def _tz_label(self, ts: int) -> str:
        dt = datetime.fromtimestamp(ts, tz=self.tz)
        return dt.tzname() or str(self.tz)

    def _resolve_character(
        self,
        db: sqlite3.Connection,
        account: str,
        *,
        expected_char_id: int | None,
    ) -> int:
        char_id = self.wallets._character_id(db, account)
        if expected_char_id is not None:
            _check_positive_int(expected_char_id, "expected_char_id", 1)
            if char_id != expected_char_id:
                raise SignInOwnershipError(
                    f"account {account!r} owns char_id={char_id}, not expected_char_id={expected_char_id}"
                )
        return char_id

    def _load_raw_state_on(
        self,
        db: sqlite3.Connection,
        char_id: int,
    ) -> tuple[int, str | None, bool, int]:
        row = db.execute(
            "SELECT cycle_day, last_sign_date, week_reward_pending, total_signs "
            "FROM character_signin_state WHERE char_id = ?",
            (char_id,),
        ).fetchone()
        if row is None:
            return 0, None, False, 0
        pending, _ = self._week_balance(db, char_id, bool(row[2]))
        return int(row[0]), row[1], pending > 0, int(row[3])

    @staticmethod
    def _remember_legacy_week(db: sqlite3.Connection, char_id: int) -> None:
        db.execute(
            "INSERT OR IGNORE INTO character_signin_legacy_week(char_id) "
            "SELECT char_id FROM character_signin_state WHERE char_id=? AND week_reward_pending=1 "
            "AND NOT EXISTS (SELECT 1 FROM character_signin_claims WHERE char_id=?)",
            (char_id, char_id),
        )

    @staticmethod
    def _week_balance(db: sqlite3.Connection, char_id: int, legacy_pending: bool) -> tuple[int, int]:
        # Count actual day-seven awards, not total_signs // 7: broken
        # streaks can include any number of partial cycles.
        earned, paid, daily = db.execute(
            "SELECT COUNT(*) FILTER (WHERE claim_kind='daily' AND reward_id=7), "
            "COUNT(*) FILTER (WHERE claim_kind='week'), "
            "COUNT(*) FILTER (WHERE claim_kind='daily') "
            "FROM character_signin_claims WHERE char_id=?", (char_id,)
        ).fetchone()
        if not daily and not paid:
            return int(legacy_pending), 0
        legacy = db.execute(
            "SELECT 1 FROM character_signin_legacy_week WHERE char_id=?", (char_id,)
        ).fetchone()
        return max(0, earned + int(legacy is not None) - paid), paid

    def _compute_state(
        self,
        *,
        account: str,
        char_id: int,
        cycle_day: int,
        last_sign_date: str | None,
        week_reward_pending: bool,
        total_signs: int,
        now_ts: int,
    ) -> DailySignState:
        today_obj = self._local_date(now_ts)
        today_str = today_obj.isoformat()
        tz_label = self._tz_label(now_ts)

        if last_sign_date is None:
            return DailySignState(
                account=account,
                char_id=char_id,
                current_date=today_str,
                sign_days=1,
                signed_today=False,
                week_reward_can_get=week_reward_pending,
                can_sign_today=True,
                next_reward_day=1,
                last_sign_date=None,
                total_signs=total_signs,
                timezone_name=tz_label,
                streak_mode=self.streak_mode,
            )

        last_obj = date.fromisoformat(last_sign_date)
        if today_obj < last_obj:
            raise SignInClockError(
                f"server date {today_str} precedes persisted last_sign_date {last_sign_date}"
            )
        if today_obj == last_obj:
            return DailySignState(
                account=account,
                char_id=char_id,
                current_date=today_str,
                sign_days=cycle_day,
                signed_today=True,
                week_reward_can_get=week_reward_pending,
                can_sign_today=False,
                next_reward_day=None,
                last_sign_date=last_sign_date,
                total_signs=total_signs,
                timezone_name=tz_label,
                streak_mode=self.streak_mode,
            )

        delta_days = (today_obj - last_obj).days
        if delta_days == 1 or self.streak_mode == "cumulative":
            next_day = 1 if cycle_day >= wire.MAX_SIGN_DAY else cycle_day + 1
        else:
            # Consecutive mode: missing >= 1 calendar day resets streak to Day 1.
            next_day = 1

        return DailySignState(
            account=account,
            char_id=char_id,
            current_date=today_str,
            sign_days=next_day,
            signed_today=False,
            week_reward_can_get=week_reward_pending,
            can_sign_today=True,
            next_reward_day=next_day,
            last_sign_date=last_sign_date,
            total_signs=total_signs,
            timezone_name=tz_label,
            streak_mode=self.streak_mode,
        )

    def _effective_main_capacity(self, db: sqlite3.Connection, char_id: int) -> int:
        try:
            row = db.execute(
                "SELECT unlocked_slots FROM character_bag_slots WHERE char_id = ? AND bag_type = 1",
                (char_id,),
            ).fetchone()
        except sqlite3.OperationalError:
            return self.main_capacity
        if row is None:
            return self.main_capacity
        return max(self.main_capacity, min(25, int(row[0])))

    def _grant_reward_in_tx(
        self,
        db: sqlite3.Connection,
        char_id: int,
        reward: SignRewardEntry,
        *,
        operation_id: str,
        reason: str,
        now_ts: int,
        created_at: str,
    ) -> tuple[WalletBalance, tuple[InventoryItem, ...]]:
        """Credit currencies and grant items inside the caller's single SQLite tx."""
        if reward.exp > 0:
            if self._grant_exp is None:
                raise SignInUnsupportedRewardError(
                    f"reward ID={reward.reward_id} grants exp={reward.exp} without an exp grant handler"
                )
            self._grant_exp(db, char_id, reward.exp)

        needed_slots = sum(
            (spec.quantity + spec.max_stack - 1) // spec.max_stack
            for spec in reward.items
        )
        occupied = {
            int(r[0])
            for r in db.execute(
                "SELECT slot FROM character_inventory WHERE char_id = ? AND bag_id = ?",
                (char_id, int(PackageID.MAIN)),
            )
        }
        eff_cap = self._effective_main_capacity(db, char_id)
        free_slots = [slot for slot in range(eff_cap) if slot not in occupied]
        if len(free_slots) < needed_slots:
            raise InventoryFullError(
                f"need {needed_slots} free Main bag slot(s), only {len(free_slots)} available"
            )

        current_wallet = self.wallets._ensure_wallet(db, char_id)
        deltas_map = reward.currency_deltas
        if deltas_map:
            deltas = tuple(deltas_map.get(cur, 0) for cur in CURRENCIES)
            new_values = tuple(
                getattr(current_wallet, cur) + deltas_map.get(cur, 0)
                for cur in CURRENCIES
            )
            if any(v > MAX_BALANCE for v in new_values):
                raise BalanceLimitError("sign-in reward would exceed MAX_BALANCE")
            existing_op = db.execute(
                "SELECT delta_cash, delta_bind, delta_unbind, reason "
                "FROM wallet_operations WHERE char_id = ? AND operation_id = ?",
                (char_id, operation_id),
            ).fetchone()
            if existing_op is not None:
                raise OperationConflictError(
                    f"wallet operation_id {operation_id!r} already committed"
                )
            db.execute(
                "UPDATE character_wallets SET cash=?, bind=?, unbind=?, updated_at=? WHERE char_id=?",
                (*new_values, created_at, char_id),
            )
            db.execute(
                "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (char_id, operation_id, *deltas, reason, *new_values, created_at),
            )
            balance = WalletBalance(char_id, *new_values)
        else:
            balance = current_wallet

        free_iter = iter(free_slots)
        granted: list[InventoryItem] = []
        for spec in reward.items:
            remaining = spec.quantity
            expires_at = (
                _check_positive_int(now_ts + spec.duration_seconds, "expires_at", 1)
                if spec.duration_seconds > 0
                else 0
            )
            while remaining > 0:
                qty = min(remaining, spec.max_stack)
                slot = next(free_iter)
                cur = db.execute(
                    "INSERT INTO character_inventory "
                    "(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        char_id,
                        int(PackageID.MAIN),
                        slot,
                        spec.item_id,
                        qty,
                        int(spec.bound),
                        expires_at,
                        created_at,
                    ),
                )
                granted.append(
                    InventoryItem(
                        instance_id=int(cur.lastrowid),
                        char_id=char_id,
                        bag_id=int(PackageID.MAIN),
                        slot=slot,
                        item_id=spec.item_id,
                        quantity=qty,
                        bound=spec.bound,
                        expires_at=expires_at,
                    )
                )
                remaining -= qty

        return balance, tuple(granted)

    def _read_wallet_on(self, db: sqlite3.Connection, char_id: int) -> WalletBalance:
        row = db.execute(
            "SELECT cash, bind, unbind FROM character_wallets WHERE char_id = ?",
            (char_id,),
        ).fetchone()
        if row is None:
            return WalletBalance(char_id, 0, 0, 0)
        return WalletBalance(char_id, int(row[0]), int(row[1]), int(row[2]))

    def query_state(
        self,
        account: str,
        *,
        now: int | None = None,
        expected_char_id: int | None = None,
    ) -> SignInStateResult:
        """Query the character's authoritative sign-in state (``C2S 07/60``)."""
        now_ts = self._now_ts(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN")
            self.ensure_schema_on(db)
            char_id = self._resolve_character(db, account, expected_char_id=expected_char_id)
            cycle_day, last_date, week_pending, total_signs = self._load_raw_state_on(db, char_id)
            state = self._compute_state(
                account=account,
                char_id=char_id,
                cycle_day=cycle_day,
                last_sign_date=last_date,
                week_reward_pending=week_pending,
                total_signs=total_signs,
                now_ts=now_ts,
            )
            return SignInStateResult(state=state, frames=(state.to_wire_frame(),))

    def snapshot_for_relogin(
        self,
        account: str,
        *,
        now: int | None = None,
        expected_char_id: int | None = None,
    ) -> SignInReloginSnapshot:
        """Read consistent sign-in state, wallet balance, and inventory for relogin."""
        now_ts = self._now_ts(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN")
            self.ensure_schema_on(db)
            char_id = self._resolve_character(db, account, expected_char_id=expected_char_id)
            cycle_day, last_date, week_pending, total_signs = self._load_raw_state_on(db, char_id)
            state = self._compute_state(
                account=account,
                char_id=char_id,
                cycle_day=cycle_day,
                last_sign_date=last_date,
                week_reward_pending=week_pending,
                total_signs=total_signs,
                now_ts=now_ts,
            )
            balance = self._read_wallet_on(db, char_id)
            if any(not 0 <= getattr(balance, c) <= MAX_BALANCE for c in CURRENCIES):
                raise BalanceLimitError("stored wallet exceeds client display limit")
            rows = db.execute(
                "SELECT instance_id, char_id, bag_id, slot, item_id, quantity, bound, expires_at "
                "FROM character_inventory WHERE char_id = ? ORDER BY bag_id, slot",
                (char_id,),
            ).fetchall()
            items = tuple(InventoryItem(*r[:6], bool(r[6]), int(r[7])) for r in rows)
            return SignInReloginSnapshot(
                state=state,
                balance=balance,
                items=items,
                signin_frame=state.to_wire_frame(),
            )

    def apply_daily_claim_in_tx(
        self,
        db: sqlite3.Connection,
        account: str,
        *,
        now: int | None = None,
        expected_char_id: int | None = None,
        include_reward_effects: bool = True,
        prepare_delivery: Callable[[SignInClaimResult], None] | None = None,
    ) -> SignInClaimResult:
        """Execute a daily sign-in claim (``C2S 07/64``) inside caller's active SQLite tx."""
        if not db.in_transaction:
            raise SignInValidationError("daily claim requires an active transaction")
        if prepare_delivery is not None and not callable(prepare_delivery):
            raise SignInValidationError("prepare_delivery must be callable or None")
        now_ts = self._now_ts(now)
        self.ensure_schema_on(db)
        char_id = self._resolve_character(db, account, expected_char_id=expected_char_id)
        cycle_day, last_date, week_pending, total_signs = self._load_raw_state_on(db, char_id)
        state = self._compute_state(
            account=account,
            char_id=char_id,
            cycle_day=cycle_day,
            last_sign_date=last_date,
            week_reward_pending=week_pending,
            total_signs=total_signs,
            now_ts=now_ts,
        )

        # Idempotent same-day retry: never grant rewards twice.
        if not state.can_sign_today:
            balance = self._read_wallet_on(db, char_id)
            result = SignInClaimResult(
                claim_kind="daily",
                applied=False,
                idempotent=True,
                operation_id=None,
                state=state,
                reward=None,
                balance=balance,
                granted_items=(),
                frames=(state.to_wire_frame(),),
            )
            if prepare_delivery is not None:
                prepare_delivery(result)
            return result

        assert state.next_reward_day is not None
        claim_day = state.next_reward_day
        reward = self.catalog.day_reward(claim_day)
        created_at = _utc_now()
        operation_id = f"signin:daily:{state.current_date}:day{claim_day}"

        balance, granted_items = self._grant_reward_in_tx(
            db,
            char_id,
            reward,
            operation_id=operation_id,
            reason=f"daily signin day {claim_day}",
            now_ts=now_ts,
            created_at=created_at,
        )

        if week_pending:
            self._remember_legacy_week(db, char_id)
        new_week_pending = week_pending or (claim_day == wire.MAX_SIGN_DAY)
        new_total_signs = total_signs + 1
        db.execute(
            "INSERT INTO character_signin_state "
            "(char_id, cycle_day, last_sign_date, week_reward_pending, total_signs, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(char_id) DO UPDATE SET "
            "cycle_day=excluded.cycle_day, "
            "last_sign_date=excluded.last_sign_date, "
            "week_reward_pending=excluded.week_reward_pending, "
            "total_signs=excluded.total_signs, "
            "updated_at=excluded.updated_at",
            (char_id, claim_day, state.current_date, int(new_week_pending), new_total_signs, created_at),
        )
        reward_json = json.dumps(
            {
                "reward_id": reward.reward_id,
                "exp": reward.exp,
                "diamond": reward.diamond,
                "star": reward.star,
                "blue_stone": reward.blue_stone,
                "items": [asdict(it) for it in granted_items],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        db.execute(
            "INSERT INTO character_signin_claims "
            "(char_id, claim_kind, claim_date, reward_id, operation_id, reward_json, created_at) "
            "VALUES (?, 'daily', ?, ?, ?, ?, ?)",
            (char_id, state.current_date, reward.reward_id, operation_id, reward_json, created_at),
        )

        new_state = DailySignState(
            account=account,
            char_id=char_id,
            current_date=state.current_date,
            sign_days=claim_day,
            signed_today=True,
            week_reward_can_get=new_week_pending,
            can_sign_today=False,
            next_reward_day=None,
            last_sign_date=state.current_date,
            total_signs=new_total_signs,
            timezone_name=state.timezone_name,
            streak_mode=self.streak_mode,
        )
        eff_cap = self._effective_main_capacity(db, char_id)
        frames = wire.build_signin_reward_frames(
            sign_days=new_state.sign_days,
            signed_today=new_state.signed_today,
            week_reward_can_get=new_state.week_reward_can_get,
            reward=reward,
            granted_items=granted_items,
            cash=balance.cash if reward.currency_deltas else None,
            bind=balance.bind if reward.currency_deltas else None,
            unbind=balance.unbind if reward.currency_deltas else None,
            main_capacity=eff_cap,
            allowed_item_ids=self.catalog.allowed_item_ids,
            include_reward_effects=include_reward_effects,
        )
        result = SignInClaimResult(
            claim_kind="daily",
            applied=True,
            idempotent=False,
            operation_id=operation_id,
            state=new_state,
            reward=reward,
            balance=balance,
            granted_items=granted_items,
            frames=frames,
        )
        if prepare_delivery is not None:
            prepare_delivery(result)
        return result

    def apply_week_claim_in_tx(
        self,
        db: sqlite3.Connection,
        account: str,
        *,
        now: int | None = None,
        expected_char_id: int | None = None,
        include_reward_effects: bool = True,
        prepare_delivery: Callable[[SignInClaimResult], None] | None = None,
    ) -> SignInClaimResult:
        """Execute a 7-day cycle bonus claim (``C2S 07/65``) inside caller's active SQLite tx."""
        if not db.in_transaction:
            raise SignInValidationError("week claim requires an active transaction")
        if prepare_delivery is not None and not callable(prepare_delivery):
            raise SignInValidationError("prepare_delivery must be callable or None")
        now_ts = self._now_ts(now)
        self.ensure_schema_on(db)
        char_id = self._resolve_character(db, account, expected_char_id=expected_char_id)
        cycle_day, last_date, week_pending, total_signs = self._load_raw_state_on(db, char_id)
        state = self._compute_state(
            account=account,
            char_id=char_id,
            cycle_day=cycle_day,
            last_sign_date=last_date,
            week_reward_pending=week_pending,
            total_signs=total_signs,
            now_ts=now_ts,
        )

        if not week_pending:
            already_today = db.execute(
                "SELECT 1 FROM character_signin_claims "
                "WHERE char_id = ? AND claim_date = ? AND claim_kind = 'week'",
                (char_id, state.current_date),
            ).fetchone()
            if already_today is None:
                raise SignInNotEligibleError(
                    "7-day cycle reward is not pending for this character"
                )
            balance = self._read_wallet_on(db, char_id)
            result = SignInClaimResult(
                claim_kind="week",
                applied=False,
                idempotent=True,
                operation_id=None,
                state=state,
                reward=None,
                balance=balance,
                granted_items=(),
                frames=(state.to_wire_frame(),),
            )
            if prepare_delivery is not None:
                prepare_delivery(result)
            return result

        reward = self.catalog.week_reward()
        created_at = _utc_now()
        self._remember_legacy_week(db, char_id)
        pending, paid = self._week_balance(db, char_id, week_pending)
        # One operation per cycle, including multiple claims on the same date.
        operation_id = f"signin:week:cycle{paid + 1}"

        balance, granted_items = self._grant_reward_in_tx(
            db,
            char_id,
            reward,
            operation_id=operation_id,
            reason="weekly 7-day signin bonus",
            now_ts=now_ts,
            created_at=created_at,
        )

        db.execute(
            "UPDATE character_signin_state SET week_reward_pending = ?, updated_at = ? WHERE char_id = ?",
            (int(pending > 1), created_at, char_id),
        )
        reward_json = json.dumps(
            {
                "reward_id": reward.reward_id,
                "exp": reward.exp,
                "diamond": reward.diamond,
                "star": reward.star,
                "blue_stone": reward.blue_stone,
                "items": [asdict(it) for it in granted_items],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        db.execute(
            "INSERT INTO character_signin_claims "
            "(char_id, claim_kind, claim_date, reward_id, operation_id, reward_json, created_at) "
            "VALUES (?, 'week', ?, ?, ?, ?, ?)",
            (char_id, state.current_date, reward.reward_id, operation_id, reward_json, created_at),
        )

        new_state = DailySignState(
            account=account,
            char_id=char_id,
            current_date=state.current_date,
            sign_days=state.sign_days,
            signed_today=state.signed_today,
            week_reward_can_get=pending > 1,
            can_sign_today=state.can_sign_today,
            next_reward_day=state.next_reward_day,
            last_sign_date=state.last_sign_date,
            total_signs=total_signs,
            timezone_name=state.timezone_name,
            streak_mode=self.streak_mode,
        )
        eff_cap = self._effective_main_capacity(db, char_id)
        frames = wire.build_signin_reward_frames(
            sign_days=new_state.sign_days,
            signed_today=new_state.signed_today,
            week_reward_can_get=new_state.week_reward_can_get,
            reward=reward,
            granted_items=granted_items,
            cash=balance.cash if reward.currency_deltas else None,
            bind=balance.bind if reward.currency_deltas else None,
            unbind=balance.unbind if reward.currency_deltas else None,
            main_capacity=eff_cap,
            allowed_item_ids=self.catalog.allowed_item_ids,
            include_reward_effects=include_reward_effects,
        )
        result = SignInClaimResult(
            claim_kind="week",
            applied=True,
            idempotent=False,
            operation_id=operation_id,
            state=new_state,
            reward=reward,
            balance=balance,
            granted_items=granted_items,
            frames=frames,
        )
        if prepare_delivery is not None:
            prepare_delivery(result)
        return result

    def claim_daily(
        self,
        account: str,
        *,
        payload: bytes | None = None,
        now: int | None = None,
        expected_char_id: int | None = None,
        include_reward_effects: bool = True,
        prepare_delivery: Callable[[SignInClaimResult], None] | None = None,
    ) -> SignInClaimResult:
        """Atomically claim today's daily sign-in reward (``C2S 07/64``)."""
        if payload is not None:
            try:
                DailySignRequest.decode(payload)
            except SignInCodecError as exc:
                raise SignInValidationError(str(exc)) from exc
        with self._write_transaction() as db:
            return self.apply_daily_claim_in_tx(
                db,
                account,
                now=now,
                expected_char_id=expected_char_id,
                include_reward_effects=include_reward_effects,
                prepare_delivery=prepare_delivery,
            )

    def claim_week_reward(
        self,
        account: str,
        *,
        payload: bytes | None = None,
        now: int | None = None,
        expected_char_id: int | None = None,
        include_reward_effects: bool = True,
        prepare_delivery: Callable[[SignInClaimResult], None] | None = None,
    ) -> SignInClaimResult:
        """Atomically claim the 7-day cycle bonus gift bag (``C2S 07/65``)."""
        if payload is not None:
            try:
                GetWeekSignRewardRequest.decode(payload)
            except SignInCodecError as exc:
                raise SignInValidationError(str(exc)) from exc
        with self._write_transaction() as db:
            return self.apply_week_claim_in_tx(
                db,
                account,
                now=now,
                expected_char_id=expected_char_id,
                include_reward_effects=include_reward_effects,
                prepare_delivery=prepare_delivery,
            )

    def handle_c2s_payload(
        self,
        account: str,
        payload: bytes,
        *,
        now: int | None = None,
        expected_char_id: int | None = None,
        include_reward_effects: bool = True,
        prepare_delivery: Callable[[SignInClaimResult], None] | None = None,
    ) -> SignInStateResult | SignInClaimResult:
        """Decode and dispatch ``C2S 07/60``, ``07/64``, or ``07/65`` strictly."""
        try:
            pkt = wire.decode_c2s_signin_packet(payload)
        except SignInCodecError as exc:
            raise SignInValidationError(str(exc)) from exc

        if isinstance(pkt, QueryDailySignRequest):
            return self.query_state(account, now=now, expected_char_id=expected_char_id)
        if isinstance(pkt, DailySignRequest):
            return self.claim_daily(
                account,
                now=now,
                expected_char_id=expected_char_id,
                include_reward_effects=include_reward_effects,
                prepare_delivery=prepare_delivery,
            )
        if isinstance(pkt, GetWeekSignRewardRequest):
            return self.claim_week_reward(
                account,
                now=now,
                expected_char_id=expected_char_id,
                include_reward_effects=include_reward_effects,
                prepare_delivery=prepare_delivery,
            )
        raise SignInValidationError(f"unexpected decoded packet type: {type(pkt).__name__}")
