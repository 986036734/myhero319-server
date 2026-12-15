"""Trusted local shop checkout: wallet debit and inventory grants commit together.

Offers come from a server-owned catalog, not client-supplied prices. Logical bag
slots here are storage positions; a wire adapter must use verified client layouts.
Idempotency applies to the same server operation ID, not arbitrary repeated clicks.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from collections.abc import Callable
import json
from pathlib import Path
import time

try:
    from server.myhero_wallets import (
        WalletStore, WalletBalance, MAX_BALANCE, CURRENCIES,
        BalanceLimitError, InsufficientBalanceError, OperationConflictError, _text, _utc_now,
    )
except ModuleNotFoundError:
    from myhero_wallets import (
        WalletStore, WalletBalance, MAX_BALANCE, CURRENCIES,
        BalanceLimitError, InsufficientBalanceError, OperationConflictError, _text, _utc_now,
    )


class InventoryFullError(ValueError):
    pass


def _integer(value: int, name: str, minimum: int = 0, maximum: int = 0xffffffff) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f'{name} must be an integer in {minimum}..{maximum}')
    return value


@dataclass(frozen=True, slots=True)
class ShopOffer:
    """Server-validated offer, including the selected quantity/duration variant."""
    offer_id: int
    item_id: int
    currency: str
    unit_price: int
    grant_quantity: int = 1
    max_stack: int = 1
    bound: bool = False
    duration_seconds: int = 0

    def __post_init__(self):
        _integer(self.offer_id, 'offer_id', 1)
        _integer(self.item_id, 'item_id', 1)
        if self.currency not in CURRENCIES:
            raise ValueError('unsupported shop currency')
        _integer(self.unit_price, 'unit_price', 0, MAX_BALANCE)
        _integer(self.grant_quantity, 'grant_quantity', 1)
        _integer(self.max_stack, 'max_stack', 1)
        _integer(self.duration_seconds, 'duration_seconds')
        if type(self.bound) is not bool:
            raise ValueError('bound must be bool')


@dataclass(frozen=True, slots=True)
class CartLine:
    offer: ShopOffer
    count: int = 1

    def __post_init__(self):
        if not isinstance(self.offer, ShopOffer):
            raise ValueError('a server-validated offer is required')
        _integer(self.count, 'count', 1, 0xffff)
        _integer(self.count * self.offer.grant_quantity, 'total quantity', 1)


@dataclass(frozen=True, slots=True)
class InventoryItem:
    instance_id: int
    char_id: int
    bag_id: int
    slot: int
    item_id: int
    quantity: int
    bound: bool
    expires_at: int


@dataclass(frozen=True, slots=True)
class CheckoutReceipt:
    operation_id: str
    items: tuple[InventoryItem, ...]
    balance: WalletBalance
    applied: bool


@dataclass(frozen=True, slots=True)
class InventorySnapshot:
    balance: WalletBalance
    items: tuple[InventoryItem, ...]


class InventoryStore:
    def __init__(self, db_path: str | Path):
        self.wallets = WalletStore(db_path)
        self.path = self.wallets.path
        with self.wallets._connection() as db, db:
            db.execute('''CREATE TABLE IF NOT EXISTS character_inventory (
                instance_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(instance_id BETWEEN 1 AND 4294967295),
                char_id INTEGER NOT NULL REFERENCES characters(char_id),
                bag_id INTEGER NOT NULL CHECK(bag_id BETWEEN 1 AND 255),
                slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 65535),
                item_id INTEGER NOT NULL CHECK(item_id BETWEEN 1 AND 4294967295),
                quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 4294967295),
                bound INTEGER NOT NULL CHECK(bound IN (0,1)),
                expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 0 AND 4294967295),
                created_at TEXT NOT NULL,
                UNIQUE(char_id,bag_id,slot)
            )''')
            db.execute('''CREATE TABLE IF NOT EXISTS shop_orders (
                char_id INTEGER NOT NULL REFERENCES characters(char_id),
                operation_id TEXT NOT NULL,
                request_json TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(char_id,operation_id)
            )''')

    def list_for_account(self, account: str) -> tuple[InventoryItem, ...]:
        return self.snapshot_for_account(account).items

    def snapshot_for_account(self, account: str) -> InventorySnapshot:
        """Read current wallet and all inventory from one SQLite snapshot."""
        with self.wallets._connection() as db:
            with db:
                db.execute('BEGIN')
                char_id = self.wallets._character_id(db, account)
                wallet = db.execute('SELECT cash,bind,unbind FROM character_wallets WHERE char_id=?',
                                    (char_id,)).fetchone() or (0, 0, 0)
                if any(type(value) is not int or not 0 <= value <= MAX_BALANCE for value in wallet):
                    raise BalanceLimitError('stored wallet exceeds the client display limit')
                rows = db.execute(
                    'SELECT instance_id,char_id,bag_id,slot,item_id,quantity,bound,expires_at '
                    'FROM character_inventory WHERE char_id=? ORDER BY bag_id,slot', (char_id,),
                ).fetchall()
                items = tuple(InventoryItem(*row[:6], bool(row[6]), row[7]) for row in rows)
                return InventorySnapshot(WalletBalance(char_id, *wallet), items)

    def checkout(self, account: str, lines: tuple[CartLine, ...], *,
                 operation_id: str, capacity: int, now: int | None = None,
                 prepare_delivery: Callable[[CheckoutReceipt], None] | None = None,
                 expected_char_id: int | None = None) -> CheckoutReceipt:
        """Commit an entire cart or nothing, including mixed currencies.

        Capacity is trusted server policy for logical bag 1; the network adapter
        may not copy it from a client packet. New stacks are used, without merging
        or equipping existing items. No client protocol success is implied here.
        prepare_delivery may serialize/validate response bytes in memory only.
        A new purchase rolls back if serialization fails before commit. Network
        sends happen after commit; interrupted delivery is restored from inventory
        on the next login, rather than granting the purchase a second time.
        """
        operation_id = _text(operation_id, 'operation_id', ascii_only=True)
        if prepare_delivery is not None and not callable(prepare_delivery):
            raise ValueError('prepare_delivery must be a callable')
        if expected_char_id is not None:
            _integer(expected_char_id, 'expected_char_id', 1)
        if len(operation_id) > 120:
            raise ValueError('shop operation_id is limited to 120 characters')
        if not isinstance(lines, (tuple, list)) or not 1 <= len(lines) <= 255:
            raise ValueError('cart must contain 1..255 lines')
        lines = tuple(lines)
        if not all(isinstance(line, CartLine) for line in lines):
            raise ValueError('cart must contain validated CartLine values')
        _integer(capacity, 'capacity', 1, 65536)
        now = int(time.time()) if now is None else _integer(now, 'now')
        request_json = json.dumps([asdict(line) for line in lines], sort_keys=True, separators=(',', ':'))
        costs = {currency: 0 for currency in CURRENCIES}
        needed = 0
        for line in lines:
            costs[line.offer.currency] += line.count * line.offer.unit_price
            quantity = line.count * line.offer.grant_quantity
            needed += (quantity + line.offer.max_stack - 1) // line.offer.max_stack
            if line.offer.duration_seconds:
                _integer(now + line.offer.duration_seconds, 'expiry time')
        with self.wallets._connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != expected_char_id:
                raise ValueError('selected character no longer belongs to this account')
            previous = db.execute('SELECT request_json,receipt_json FROM shop_orders '
                                  'WHERE char_id=? AND operation_id=?', (char_id, operation_id)).fetchone()
            if previous:
                if previous[0] != request_json:
                    raise OperationConflictError('shop operation_id has different committed arguments')
                value = json.loads(previous[1])
                receipt = CheckoutReceipt(operation_id,
                    tuple(InventoryItem(**item) for item in value['items']),
                    WalletBalance(**value['balance']), False)
                if prepare_delivery is not None:
                    prepare_delivery(receipt)
                return receipt
            if needed > capacity:
                raise InventoryFullError('cart requires more slots than the bag capacity')
            current = self.wallets._ensure_wallet(db, char_id)
            values = tuple(getattr(current, currency) - costs[currency] for currency in CURRENCIES)
            if any(value < 0 for value in values):
                raise InsufficientBalanceError('currency balance is insufficient for the cart')
            occupied = {row[0] for row in db.execute(
                'SELECT slot FROM character_inventory WHERE char_id=? AND bag_id=1', (char_id,))}
            if sum(slot < capacity for slot in occupied) + needed > capacity:
                raise InventoryFullError('bag has insufficient free slots')
            free = iter(slot for slot in range(capacity) if slot not in occupied)
            created_at = _utc_now()
            db.execute('UPDATE character_wallets SET cash=?,bind=?,unbind=?,updated_at=? WHERE char_id=?',
                       (*values, created_at, char_id))
            # Reuse the wallet journal format so purchases and grants have one
            # consistent per-currency ledger. Any insert failure rolls back debit.
            db.execute('INSERT INTO wallet_operations VALUES (?,?,?,?,?,?,?,?,?,?)',
                       (char_id, 'shop:' + operation_id, *(-costs[c] for c in CURRENCIES),
                        'shop checkout', *values, created_at))
            granted = []
            for line in lines:
                remaining = line.count * line.offer.grant_quantity
                expiry = now + line.offer.duration_seconds if line.offer.duration_seconds else 0
                while remaining:
                    quantity = min(remaining, line.offer.max_stack)
                    slot = next(free)
                    cursor = db.execute('INSERT INTO character_inventory '
                        '(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) '
                        'VALUES (?,1,?,?,?,?,?,?)',
                        (char_id, slot, line.offer.item_id, quantity, int(line.offer.bound), expiry, created_at))
                    granted.append(InventoryItem(cursor.lastrowid, char_id, 1, slot,
                                                 line.offer.item_id, quantity, line.offer.bound, expiry))
                    remaining -= quantity
            balance = WalletBalance(char_id, *values)
            receipt = CheckoutReceipt(operation_id, tuple(granted), balance, True)
            if prepare_delivery is not None:
                prepare_delivery(receipt)
            receipt_json = json.dumps({'items': [asdict(item) for item in granted],
                                      'balance': asdict(balance)}, sort_keys=True, separators=(',', ':'))
            db.execute('INSERT INTO shop_orders VALUES (?,?,?,?,?)',
                       (char_id, operation_id, request_json, receipt_json, created_at))
            return receipt
