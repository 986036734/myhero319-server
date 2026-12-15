"""Persistent cosmetic equipment state, validation, and S2C delivery service.

Works alongside ``InventoryStore`` without modifying its schema. Equipped
instances use the actual bag 3/slot in character_inventory; this frees their
former main-bag cell for purchases. character_equipment records worn cosmetics.
"""

from __future__ import annotations

from contextlib import contextmanager
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

try:
    from server import myhero_equipment_codec as wire
    from server.myhero_inventory import InventoryItem, InventoryStore, _utc_now
    from server.myhero_loadout_codec import EquipSlotItem
    from server.myhero_wallets import UnknownAccountError
except ModuleNotFoundError:
    import myhero_equipment_codec as wire
    from myhero_inventory import InventoryItem, InventoryStore, _utc_now
    from myhero_loadout_codec import EquipSlotItem
    from myhero_wallets import UnknownAccountError

DEFAULT_MAIN_BAG_CAPACITY = wire.DEFAULT_MAIN_BAG_CAPACITY
EQUIP_BAG_CAPACITY = wire.EQUIP_BAG_CAPACITY
EquipmentCatalog = wire.EquipmentCatalog
EquipmentCodecError = wire.EquipmentCodecError
MoveItemRequest = wire.MoveItemRequest
PackageID = wire.PackageID
SwapItemRequest = wire.SwapItemRequest
build_login_inventory_and_equip_frames = wire.build_login_inventory_and_equip_frames
build_merged_actor_equip_sync = wire.build_merged_actor_equip_sync
decode_c2s_equipment_packet = wire.decode_c2s_equipment_packet
encode_move_item_response = wire.encode_move_item_response
encode_swap_item_response = wire.encode_swap_item_response
merge_actor_equip_slots = wire.merge_actor_equip_slots


class EquipmentServiceError(Exception):
    """Base error for equipment service operations."""


class EquipmentOwnershipError(EquipmentServiceError):
    """Raised when an instance is missing or owned by another character."""


class EquipmentValidationError(EquipmentServiceError):
    """Raised when an item or packet violates equip rules."""


class EquipmentSlotError(EquipmentServiceError):
    """Raised when a target bag or slot is invalid or occupied."""


class EquipmentExpiredError(EquipmentServiceError):
    """Raised when attempting to equip an expired item."""


class EquipmentStateError(EquipmentServiceError):
    """Raised when an operation conflicts with current equipped state."""


class EquipmentDeliveryError(EquipmentServiceError):
    """Raised when pre-commit S2C delivery preparation fails."""


@dataclass(frozen=True, slots=True)
class EquippedSlotEntry:
    char_id: int
    equip_pos: int
    instance_id: int
    item_id: int
    bag_slot: int
    bound: bool
    expires_at: int
    updated_at: str


@dataclass(frozen=True, slots=True)
class EquipmentSnapshot:
    account: str
    char_id: int
    equipped: tuple[EquippedSlotEntry, ...]
    main_bag_items: tuple[InventoryItem, ...]
    main_capacity: int
    equip_capacity: int = EQUIP_BAG_CAPACITY

    @property
    def equipped_by_pos(self) -> dict[int, int]:
        """Return ``{equip_pos: item_id}`` mapping for persistent cosmetics."""
        return {entry.equip_pos: entry.item_id for entry in self.equipped}


@dataclass(frozen=True, slots=True)
class EquipmentActionResult:
    action: str
    account: str
    char_id: int
    frames: tuple[bytes, ...]
    snapshot: EquipmentSnapshot
    moved_instance_id: int
    replaced_instance_id: int | None = None
    equip_pos: int | None = None
    bag_slot: int | None = None
    idempotent: bool = False


class EquipmentService:
    """Transactional persistent cosmetic equipment manager backed by SQLite."""

    def __init__(
        self,
        db_path: str | Path,
        catalog: EquipmentCatalog,
        *,
        main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.catalog = catalog
        self.main_capacity = int(main_capacity)
        self.inventory = InventoryStore(self.db_path)
        self.wallets = self.inventory.wallets
        self._clock = clock
        self.ensure_schema()

    def ensure_schema(self) -> None:
        """Create only the dedicated ``character_equipment`` table if absent."""
        with self._write_transaction():
            pass

    @contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a write operation inside ``BEGIN IMMEDIATE`` with explicit commit/rollback."""
        with self.wallets._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_schema_on(db)
                yield db
            except BaseException:
                if db.in_transaction:
                    db.rollback()
                raise
            else:
                if db.in_transaction:
                    db.commit()

    def _ensure_schema_on(self, db: sqlite3.Connection) -> None:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS character_equipment (
                char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
                equip_pos INTEGER NOT NULL,
                instance_id INTEGER NOT NULL UNIQUE REFERENCES character_inventory(instance_id) ON DELETE CASCADE,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (char_id, equip_pos),
                CHECK (equip_pos >= 0 AND equip_pos <= 8)
            )
            """
        )
        db.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_character_equipment_char
                ON character_equipment(char_id, equip_pos)
            """
        )

    def _now_ts(self, now: int | None) -> int:
        if now is not None:
            return int(now)
        if self._clock is not None:
            return int(self._clock())
        import time

        return int(time.time())

    def _row_to_item(self, row: sqlite3.Row | tuple[object, ...]) -> InventoryItem:
        return InventoryItem(
            instance_id=int(row[0]),
            char_id=int(row[1]),
            bag_id=int(row[2]),
            slot=int(row[3]),
            item_id=int(row[4]),
            quantity=int(row[5]),
            bound=bool(row[6]),
            expires_at=int(row[7]),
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

    def _load_snapshot_on(
        self,
        db: sqlite3.Connection,
        account: str,
        char_id: int,
    ) -> EquipmentSnapshot:
        inv_rows = db.execute(
            """
            SELECT instance_id, char_id, bag_id, slot, item_id, quantity, bound, expires_at
              FROM character_inventory
             WHERE char_id = ? AND bag_id = ?
             ORDER BY slot ASC, instance_id ASC
            """,
            (char_id, int(PackageID.MAIN)),
        ).fetchall()
        all_main_items = [self._row_to_item(r) for r in inv_rows]

        eq_rows = db.execute(
            """
            SELECT e.char_id, e.equip_pos, e.instance_id, e.updated_at,
                   i.item_id, i.slot AS bag_slot, i.bound, i.expires_at
              FROM character_equipment e
              JOIN character_inventory i ON i.instance_id = e.instance_id
             WHERE e.char_id = ?
             ORDER BY e.equip_pos ASC
            """,
            (char_id,),
        ).fetchall()

        equipped_entries = tuple(
            EquippedSlotEntry(
                char_id=int(r[0]),
                equip_pos=int(r[1]),
                instance_id=int(r[2]),
                updated_at=str(r[3]),
                item_id=int(r[4]),
                bag_slot=int(r[5]),
                bound=bool(r[6]),
                expires_at=int(r[7]),
            )
            for r in eq_rows
        )
        equipped_ids = {entry.instance_id for entry in equipped_entries}
        unequipped_main = tuple(item for item in all_main_items if item.instance_id not in equipped_ids)
        return EquipmentSnapshot(
            account=account,
            char_id=char_id,
            equipped=equipped_entries,
            main_bag_items=unequipped_main,
            main_capacity=self._effective_main_capacity(db, char_id),
            equip_capacity=EQUIP_BAG_CAPACITY,
        )

    def snapshot(self, account: str) -> EquipmentSnapshot:
        """Read current unequipped main-bag items and equipped cosmetic entries."""
        with self.wallets._connection() as db:
            self._ensure_schema_on(db)
            char_id = self.wallets._character_id(db, account)
            return self._load_snapshot_on(db, account, char_id)

    def build_login_restore_frames(
        self,
        account: str,
        *,
        allowed_item_ids: set[int] | frozenset[int] | None = None,
        now: int | None = None,
    ) -> tuple[bytes, ...]:
        """Build S2C login frames (06/02 + 06/23(1) + 06/23(3)) restoring bag & equipped cosmetics."""
        snap = self.snapshot(account)
        equipped_wire = [
            (
                InventoryItem(
                    instance_id=entry.instance_id,
                    char_id=entry.char_id,
                    bag_id=int(PackageID.MAIN),
                    slot=entry.bag_slot,
                    item_id=entry.item_id,
                    quantity=1,
                    bound=entry.bound,
                    expires_at=entry.expires_at,
                ),
                entry.equip_pos,
            )
            for entry in snap.equipped
        ]
        # Main-bag consumables need not appear in EquipBase. The caller may
        # supply the complete ItemBase whitelist, never an equipment-only list.
        filter_ids = allowed_item_ids
        return build_login_inventory_and_equip_frames(
            snap.main_bag_items,
            equipped_wire,
            main_capacity=snap.main_capacity,
            allowed_item_ids=filter_ids,
            now=self._now_ts(now),
        )

    def encode_inventory_items(self, items, *, allowed_item_ids=None, now=None, main_capacity: int | None = None):
        """Encode one consistent InventoryStore snapshot, including bags 1, 3, 4 (VIP), and 6 (Main_2)."""
        if any(i.bag_id not in (1, 3, 4, 6) for i in items):
            raise EquipmentValidationError('only Main(1), Equip(3), Vip(4) and Main_2(6) snapshots are supported')
        now_ts = self._now_ts(now)
        eff_cap = self.main_capacity if main_capacity is None else max(self.main_capacity, min(25, int(main_capacity)))
        main_items = tuple(i for i in items if i.bag_id == 1)
        if main_capacity is None and main_items:
            max_slot = max(i.slot for i in main_items)
            if eff_cap <= max_slot < 25:
                eff_cap = max_slot + 1
        frames = list(
            build_login_inventory_and_equip_frames(
                main_items,
                tuple((i, i.slot) for i in items if i.bag_id == 3),
                main_capacity=eff_cap,
                allowed_item_ids=allowed_item_ids,
                now=now_ts,
            )
        )
        extra_items = [i for i in items if i.bag_id in (4, 6)]
        if extra_items:
            try:
                from server.myhero_inventory_codec import ItemAttribute, WireItem, encode_all_items_snapshot
            except ModuleNotFoundError:
                from myhero_inventory_codec import ItemAttribute, WireItem, encode_all_items_snapshot
            extra_wire = []
            for item in extra_items:
                if allowed_item_ids is not None and item.item_id not in allowed_item_ids:
                    raise EquipmentValidationError(f"item_id {item.item_id} is not in allowed_item_ids")
                attr = ItemAttribute(
                    num=item.quantity,
                    bind=True if item.bound else None,
                    overdue_time_in_sec=item.expires_at if item.expires_at > 0 else None,
                    overdue=bool(item.expires_at > 0 and item.expires_at <= now_ts),
                    viewed=True,
                )
                extra_wire.append(
                    WireItem(
                        instance_id=item.instance_id,
                        item_base_id=item.item_id,
                        bag_type=int(item.bag_id),
                        slot=item.slot,
                        attribute=attr,
                    )
                )
            frames.append(encode_all_items_snapshot(extra_wire))
        return tuple(frames)

    def build_actor_equip_sync_frame(
        self,
        account: str,
        *,
        right_weapon_item_id: int = 0,
        left_shield_item_id: int = 0,
    ) -> bytes:
        """Build SODM ``04/24`` merging persistent cosmetics (0..8) with temp combat 129/130."""
        snap = self.snapshot(account)
        return build_merged_actor_equip_sync(
            snap.char_id,
            snap.equipped_by_pos,
            right_weapon_item_id=right_weapon_item_id,
            left_shield_item_id=left_shield_item_id,
        )

    def merge_slots_with_battle_loadout(
        self,
        account: str,
        *,
        right_weapon_item_id: int = 0,
        left_shield_item_id: int = 0,
    ) -> tuple[EquipSlotItem, ...]:
        """Return merged 04/24 slots (0..8 persistent + 129/130 combat) without altering profession."""
        snap = self.snapshot(account)
        return merge_actor_equip_slots(
            snap.equipped_by_pos,
            right_weapon_item_id=right_weapon_item_id,
            left_shield_item_id=left_shield_item_id,
        )

    def _require_owned_main_item(
        self,
        db: sqlite3.Connection,
        char_id: int,
        instance_id: int,
    ) -> InventoryItem:
        if instance_id <= 0:
            raise EquipmentValidationError(f"invalid instance_id: {instance_id}")
        row = db.execute(
            """
            SELECT instance_id, char_id, bag_id, slot, item_id, quantity, bound, expires_at
              FROM character_inventory
             WHERE instance_id = ?
            """,
            (int(instance_id),),
        ).fetchone()
        if row is None:
            raise EquipmentOwnershipError(f"unknown item instance {instance_id}")
        item = self._row_to_item(row)
        if item.char_id != char_id:
            raise EquipmentOwnershipError(
                f"instance {instance_id} belongs to char_id={item.char_id}, not char_id={char_id}"
            )
        if item.bag_id not in (int(PackageID.MAIN), int(PackageID.EQUIP)):
            raise EquipmentValidationError(
                f"instance {instance_id} is in unsupported bag_id={item.bag_id}"
            )
        if item.quantity <= 0:
            raise EquipmentValidationError(f"instance {instance_id} has non-positive quantity {item.quantity}")
        return item

    def _validate_equippable(
        self,
        item: InventoryItem,
        *,
        target_slot: int | None,
        char_level: int,
        now_ts: int,
    ) -> int:
        if item.expires_at > 0 and item.expires_at <= now_ts:
            raise EquipmentExpiredError(
                f"instance {item.instance_id} (item_id={item.item_id}) expired at {item.expires_at} <= {now_ts}"
            )
        try:
            spec = self.catalog.require_persistent_cosmetic(
                item.item_id,
                target_slot=target_slot,
                char_level=char_level,
            )
        except EquipmentCodecError as exc:
            msg = str(exc)
            if "expected slot" in msg or "equipPos" in msg:
                raise EquipmentSlotError(msg) from exc
            raise EquipmentValidationError(msg) from exc
        return spec.equip_pos

    def _swap_inventory_slots(
        self,
        db: sqlite3.Connection,
        char_id: int,
        first_instance_id: int,
        first_slot: int,
        second_instance_id: int,
        second_slot: int,
    ) -> None:
        rows = db.execute(
            'SELECT instance_id,bag_id,slot FROM character_inventory '
            'WHERE char_id=? AND instance_id IN (?,?)',
            (char_id, first_instance_id, second_instance_id)).fetchall()
        coords = {row[0]: (row[1], row[2]) for row in rows}
        first_bag, first_slot = coords[first_instance_id]
        second_bag, second_slot = coords[second_instance_id]
        max_row = db.execute(
            "SELECT COALESCE(MAX(slot), 0) AS max_slot FROM character_inventory WHERE char_id = ? AND bag_id = ?",
            (char_id, int(PackageID.MAIN)),
        ).fetchone()
        temp_slot = int(max_row[0]) + 1
        if temp_slot > 65535:
            raise EquipmentSlotError('no temporary coordinate available for atomic swap')
        db.execute(
            "UPDATE character_inventory SET bag_id=1, slot = ? WHERE instance_id = ?",
            (temp_slot, first_instance_id),
        )
        db.execute(
            "UPDATE character_inventory SET bag_id=?, slot = ? WHERE instance_id = ?",
            (first_bag, first_slot, second_instance_id),
        )
        db.execute(
            "UPDATE character_inventory SET bag_id=?, slot = ? WHERE instance_id = ?",
            (second_bag, second_slot, first_instance_id),
        )

    def _run_prepare_delivery(
        self,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None,
        frames: tuple[bytes, ...],
    ) -> None:
        if prepare_delivery is None:
            return
        try:
            prepare_delivery(frames)
        except EquipmentDeliveryError:
            raise
        except Exception as exc:
            raise EquipmentDeliveryError(f"delivery preparation failed: {exc}") from exc

    def equip(
        self,
        account: str,
        instance_id: int,
        *,
        expected_char_id: int | None = None,
        target_slot: int | None = None,
        char_level: int = 1,
        now: int | None = None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None = None,
    ) -> EquipmentActionResult:
        """Equip an owned persistent cosmetic item (into empty slot -> 06/09, or replace -> 06/0b)."""
        now_ts = self._now_ts(now)
        with self._write_transaction() as db:
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != int(expected_char_id):
                raise EquipmentOwnershipError(
                    f"character mismatch for {account!r}: expected {expected_char_id}, got {char_id}"
                )

            item = self._require_owned_main_item(db, char_id, int(instance_id))
            equip_pos = self._validate_equippable(
                item,
                target_slot=target_slot,
                char_level=char_level,
                now_ts=now_ts,
            )

            existing_self = db.execute(
                "SELECT equip_pos FROM character_equipment WHERE instance_id = ?",
                (item.instance_id,),
            ).fetchone()
            if existing_self is not None:
                cur_pos = int(existing_self[0])
                if cur_pos != equip_pos:
                    raise EquipmentStateError(
                        f"instance {item.instance_id} already equipped at slot {cur_pos}"
                    )
                snap = self._load_snapshot_on(db, account, char_id)
                return EquipmentActionResult(
                    action="equip_idempotent",
                    account=account,
                    char_id=char_id,
                    frames=(),
                    snapshot=snap,
                    moved_instance_id=item.instance_id,
                    equip_pos=equip_pos,
                    idempotent=True,
                )

            occupant = db.execute(
                """
                SELECT e.instance_id, i.slot AS bag_slot
                  FROM character_equipment e
                  JOIN character_inventory i ON i.instance_id = e.instance_id
                 WHERE e.char_id = ? AND e.equip_pos = ?
                """,
                (char_id, equip_pos),
            ).fetchone()

            if occupant is None:
                db.execute('UPDATE character_inventory SET bag_id=3,slot=? WHERE instance_id=?',
                           (equip_pos, item.instance_id))
                db.execute(
                    """
                    INSERT INTO character_equipment (char_id, equip_pos, instance_id, updated_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (char_id, equip_pos, item.instance_id, _utc_now()),
                )
                frames = (
                    encode_move_item_response(item.instance_id, int(PackageID.EQUIP), equip_pos),
                )
                self._run_prepare_delivery(prepare_delivery, frames)
                snap = self._load_snapshot_on(db, account, char_id)
                return EquipmentActionResult(
                    action="equip",
                    account=account,
                    char_id=char_id,
                    frames=frames,
                    snapshot=snap,
                    moved_instance_id=item.instance_id,
                    equip_pos=equip_pos,
                )

            old_id = int(occupant[0])
            old_shadow_slot = int(occupant[1])
            new_bag_slot = item.slot

            db.execute(
                "UPDATE character_equipment SET instance_id = ?, updated_at = ? WHERE char_id = ? AND equip_pos = ?",
                (item.instance_id, _utc_now(), char_id, equip_pos),
            )
            self._swap_inventory_slots(
                db,
                char_id,
                item.instance_id,
                new_bag_slot,
                old_id,
                old_shadow_slot,
            )
            # S2C 0x06/0x0b places incoming item in (EQUIP, equip_pos) and displaced item in main slot
            frames = (
                encode_swap_item_response(
                    item.instance_id,
                    old_id,
                    int(PackageID.EQUIP),
                    equip_pos,
                    int(PackageID.MAIN),
                    new_bag_slot,
                ),
            )
            self._run_prepare_delivery(prepare_delivery, frames)
            snap = self._load_snapshot_on(db, account, char_id)
            return EquipmentActionResult(
                action="replace",
                account=account,
                char_id=char_id,
                frames=frames,
                snapshot=snap,
                moved_instance_id=item.instance_id,
                replaced_instance_id=old_id,
                equip_pos=equip_pos,
                bag_slot=new_bag_slot,
            )

    def unequip_slot(
        self,
        account: str,
        equip_pos: int,
        *,
        expected_char_id: int | None = None,
        dst_slot: int | None = None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None = None,
    ) -> EquipmentActionResult:
        """Idempotently unequip whichever cosmetic occupies ``equip_pos``."""
        if equip_pos < 0 or equip_pos > 8:
            raise EquipmentSlotError(f"unsupported persistent equip_pos {equip_pos}; expected 0..8")
        with self._write_transaction() as db:
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != int(expected_char_id):
                raise EquipmentOwnershipError(
                    f"character mismatch for {account!r}: expected {expected_char_id}, got {char_id}"
                )
            row = db.execute(
                "SELECT instance_id FROM character_equipment WHERE char_id = ? AND equip_pos = ?",
                (char_id, int(equip_pos)),
            ).fetchone()
            if row is None:
                snap = self._load_snapshot_on(db, account, char_id)
                return EquipmentActionResult(
                    action="unequip_noop",
                    account=account,
                    char_id=char_id,
                    frames=(),
                    snapshot=snap,
                    moved_instance_id=0,
                    equip_pos=int(equip_pos),
                    idempotent=True,
                )
            return self._unequip_instance_on(
                db,
                account,
                char_id,
                int(row[0]),
                int(equip_pos),
                dst_slot=dst_slot,
                prepare_delivery=prepare_delivery,
            )

    def unequip(
        self,
        account: str,
        instance_id: int,
        *,
        expected_char_id: int | None = None,
        dst_slot: int | None = None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None = None,
    ) -> EquipmentActionResult:
        """Unequip a specific instance back to Main(1). Idempotent if already unequipped."""
        with self._write_transaction() as db:
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != int(expected_char_id):
                raise EquipmentOwnershipError(
                    f"character mismatch for {account!r}: expected {expected_char_id}, got {char_id}"
                )
            item = self._require_owned_main_item(db, char_id, int(instance_id))
            row = db.execute(
                "SELECT equip_pos FROM character_equipment WHERE char_id = ? AND instance_id = ?",
                (char_id, item.instance_id),
            ).fetchone()
            if row is None:
                snap = self._load_snapshot_on(db, account, char_id)
                return EquipmentActionResult(
                    action="unequip_noop",
                    account=account,
                    char_id=char_id,
                    frames=(),
                    snapshot=snap,
                    moved_instance_id=item.instance_id,
                    bag_slot=item.slot,
                    idempotent=True,
                )
            return self._unequip_instance_on(
                db,
                account,
                char_id,
                item.instance_id,
                int(row[0]),
                dst_slot=dst_slot,
                prepare_delivery=prepare_delivery,
            )

    def _unequip_instance_on(
        self,
        db: sqlite3.Connection,
        account: str,
        char_id: int,
        instance_id: int,
        equip_pos: int,
        *,
        dst_slot: int | None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None,
    ) -> EquipmentActionResult:
        item = self._require_owned_main_item(db, char_id, instance_id)
        eff_cap = self._effective_main_capacity(db, char_id)
        occupied = {row[0] for row in db.execute(
            'SELECT slot FROM character_inventory WHERE char_id=? AND bag_id=1', (char_id,))}
        target_bag_slot = (next((p for p in range(eff_cap) if p not in occupied), -1)
                           if dst_slot is None else int(dst_slot))
        if target_bag_slot < 0 or target_bag_slot >= eff_cap:
            raise EquipmentSlotError(
                f"unequip dst_slot {target_bag_slot} out of range 0..{eff_cap - 1}"
            )

        if target_bag_slot in occupied:
            raise EquipmentSlotError('main bag destination is occupied')
        db.execute('UPDATE character_inventory SET bag_id=1,slot=? WHERE instance_id=?',
                   (target_bag_slot, item.instance_id))

        db.execute(
            "DELETE FROM character_equipment WHERE char_id = ? AND instance_id = ?",
            (char_id, item.instance_id),
        )
        frames = (
            encode_move_item_response(item.instance_id, int(PackageID.MAIN), target_bag_slot),
        )
        self._run_prepare_delivery(prepare_delivery, frames)
        snap = self._load_snapshot_on(db, account, char_id)
        return EquipmentActionResult(
            action="unequip",
            account=account,
            char_id=char_id,
            frames=frames,
            snapshot=snap,
            moved_instance_id=item.instance_id,
            equip_pos=equip_pos,
            bag_slot=target_bag_slot,
        )

    def swap_instances(
        self,
        account: str,
        src_instance_id: int,
        dst_instance_id: int,
        *,
        expected_char_id: int | None = None,
        char_level: int = 1,
        now: int | None = None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None = None,
    ) -> EquipmentActionResult:
        """Handle C2S 0x06/0x04 swap where one side is equipped and one is in Main(1)."""
        if int(src_instance_id) == int(dst_instance_id):
            raise EquipmentValidationError("cannot swap an item instance with itself")
        now_ts = self._now_ts(now)
        with self._write_transaction() as db:
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != int(expected_char_id):
                raise EquipmentOwnershipError(
                    f"character mismatch for {account!r}: expected {expected_char_id}, got {char_id}"
                )

            src_item = self._require_owned_main_item(db, char_id, int(src_instance_id))
            dst_item = self._require_owned_main_item(db, char_id, int(dst_instance_id))

            src_eq = db.execute(
                "SELECT equip_pos FROM character_equipment WHERE char_id = ? AND instance_id = ?",
                (char_id, src_item.instance_id),
            ).fetchone()
            dst_eq = db.execute(
                "SELECT equip_pos FROM character_equipment WHERE char_id = ? AND instance_id = ?",
                (char_id, dst_item.instance_id),
            ).fetchone()

            if src_eq is None and dst_eq is not None:
                incoming, outgoing = src_item, dst_item
                target_pos = int(dst_eq[0])
            elif src_eq is not None and dst_eq is None:
                incoming, outgoing = dst_item, src_item
                target_pos = int(src_eq[0])
            else:
                raise EquipmentSlotError(
                    "0x06/0x04 equipment swap requires exactly one item currently equipped in bag 3"
                )

            self._validate_equippable(
                incoming,
                target_slot=target_pos,
                char_level=char_level,
                now_ts=now_ts,
            )
            incoming_bag_slot = incoming.slot
            outgoing_shadow_slot = outgoing.slot

            db.execute(
                "UPDATE character_equipment SET instance_id = ?, updated_at = ? WHERE char_id = ? AND equip_pos = ?",
                (incoming.instance_id, _utc_now(), char_id, target_pos),
            )
            self._swap_inventory_slots(
                db,
                char_id,
                incoming.instance_id,
                incoming_bag_slot,
                outgoing.instance_id,
                outgoing_shadow_slot,
            )
            frames = (
                encode_swap_item_response(
                    incoming.instance_id,
                    outgoing.instance_id,
                    int(PackageID.EQUIP),
                    target_pos,
                    int(PackageID.MAIN),
                    incoming_bag_slot,
                ),
            )
            self._run_prepare_delivery(prepare_delivery, frames)
            snap = self._load_snapshot_on(db, account, char_id)
            return EquipmentActionResult(
                action="replace",
                account=account,
                char_id=char_id,
                frames=frames,
                snapshot=snap,
                moved_instance_id=incoming.instance_id,
                replaced_instance_id=outgoing.instance_id,
                equip_pos=target_pos,
                bag_slot=incoming_bag_slot,
            )

    def handle_c2s_packet(
        self,
        account: str,
        frame: bytes,
        *,
        expected_char_id: int | None = None,
        char_level: int = 1,
        now: int | None = None,
        prepare_delivery: Callable[[tuple[bytes, ...]], None] | None = None,
    ) -> EquipmentActionResult:
        """Decode C2S 0x06/0x07 or 0x06/0x04 and execute the corresponding DB + S2C transition."""
        try:
            req = decode_c2s_equipment_packet(frame)
        except EquipmentCodecError as exc:
            raise EquipmentValidationError(str(exc)) from exc

        if isinstance(req, MoveItemRequest):
            if req.dst_bag == int(PackageID.EQUIP):
                return self.equip(
                    account,
                    req.instance_id,
                    expected_char_id=expected_char_id,
                    target_slot=req.dst_slot,
                    char_level=char_level,
                    now=now,
                    prepare_delivery=prepare_delivery,
                )
            if req.dst_bag == int(PackageID.MAIN):
                return self.unequip(
                    account,
                    req.instance_id,
                    expected_char_id=expected_char_id,
                    dst_slot=req.dst_slot,
                    prepare_delivery=prepare_delivery,
                )
            raise EquipmentSlotError(
                f"unsupported destination bag {req.dst_bag} in 0x06/0x07; only Main(1) and Equip(3) are wired"
            )

        if isinstance(req, SwapItemRequest):
            return self.swap_instances(
                account,
                req.src_instance_id,
                req.dst_instance_id,
                expected_char_id=expected_char_id,
                char_level=char_level,
                now=now,
                prepare_delivery=prepare_delivery,
            )

        raise EquipmentValidationError(f"unsupported decoded request: {req!r}")


def build_local_equipment_service(
    db_path: str | Path,
    *,
    report_path: str | Path | None = None,
    archive_dir: str | Path | None = None,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    clock: Callable[[], float] | None = None,
) -> EquipmentService:
    """Build an ``EquipmentService`` using recovered JSON report or original paired archive."""
    if report_path is not None:
        import json

        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
        catalog = EquipmentCatalog.from_report_dict(report)
        return EquipmentService(db_path, catalog, main_capacity=main_capacity, clock=clock)

    if archive_dir is not None:
        base = Path(archive_dir)
        from tools.probe_myhero_scene_assets import PairedArchive
        from tools.recover_myhero_level_cap import parse_tblx_rows

        archive = PairedArchive(base / "Resource.data", base / "Data.index.txt")
        known_keys = {
            "ItemBase": (440234037, 1481837396),
            "EquipBase": (2247741167, 1330809616),
        }
        tables: dict[str, list[dict[str, object]]] = {}
        try:
            for code, key in known_keys.items():
                pair = archive.by_key.get(key)
                if pair is not None:
                    raw = archive.read_record(*pair)
                    if raw.startswith(b"tblx"):
                        parsed = parse_tblx_rows(raw)
                        if parsed.get("root_attributes", {}).get("code") == code:
                            tables[code] = list(parsed["rows"])
            if len(tables) < len(known_keys):
                for rec, ent in archive.by_key.values():
                    raw = archive.read_record(rec, ent)
                    if not raw.startswith(b"tblx"):
                        continue
                    parsed = parse_tblx_rows(raw)
                    code = parsed.get("root_attributes", {}).get("code")
                    if code in known_keys and code not in tables:
                        tables[str(code)] = list(parsed["rows"])
                        if len(tables) == len(known_keys):
                            break
        finally:
            archive.close()
        if "ItemBase" not in tables or "EquipBase" not in tables:
            raise KeyError("missing ItemBase or EquipBase tblx table in paired archive")
        catalog = EquipmentCatalog.from_tblx_rows(tables["ItemBase"], tables["EquipBase"])
        return EquipmentService(db_path, catalog, main_capacity=main_capacity, clock=clock)

    default_report = Path(__file__).resolve().parents[1] / "artifacts" / "reports" / "gemini_equipment_protocol_20261201.json"
    if default_report.is_file():
        import json

        report = json.loads(default_report.read_text(encoding="utf-8"))
        catalog = EquipmentCatalog.from_report_dict(report)
        return EquipmentService(db_path, catalog, main_capacity=main_capacity, clock=clock)

    raise FileNotFoundError(
        "pass report_path or archive_dir, or generate artifacts/reports/gemini_equipment_protocol_20261201.json first"
    )
