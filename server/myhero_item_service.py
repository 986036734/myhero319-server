"""Persistent item lifecycle & item-function service (Family ``0x06``) for MyHero (2013).

All C2S/S2C wire layouts below are statically verified against legacy ``EngineCore.dll``:
- ``C2S 06/04`` (12B ``<BBIIH``): Swap / merge two items in bags ``1, 4, 6`` -> ``S2C 06/0b`` or ``06/0a + 06/03``.
- ``C2S 06/05`` (10B ``<BBIHH``): Split stackable item -> ``S2C 06/0a + 06/01``.
- ``C2S 06/07`` ( 8B ``<BBIH``): Move item to empty slot in bags ``1, 4, 6`` -> ``S2C 06/09``.
- ``C2S 06/08`` (13B ``<BBIIHB``): Use item (consumables, buff/VIP/anti-kick/color/cert cards,
  utility scrolls, suite boxes ``9001..9003``, level & 7-day gift boxes ``9990..9999``).
- ``C2S 06/1e`` ( 3B ``<BBB``): Sort/tidy bag ``1, 4, 6`` (stack merge + compact) -> ``06/03 + 06/0a + 06/14 + 06/23``.
- ``C2S 06/21`` ( 8B ``<BBIH``): Delete/destroy item (full or partial stack) -> ``S2C 06/03`` or ``06/0a``.

Additive SQLite table only (``character_item_effects``); never alters existing tables.
Dual-entry safe.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sqlite3
import struct
import time
from typing import Callable, Final, Iterable
import uuid

try:
    from server.myhero_equipment_codec import (
        encode_move_item_response,
        encode_swap_item_response,
    )
    from server.myhero_inventory import InventoryStore
    from server.myhero_inventory_codec import (
        ItemAttribute,
        PackageID,
        WireItem,
        encode_add_item,
        encode_package_capacity,
    )
    from server.myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_progression_economy_catalog import VIP_LEVEL_CATALOG
    from server.myhero_vip_bag_service import (
        DEFAULT_BAG_SLOTS,
        MAX_BAG_SLOTS,
        compute_vip_level,
        encode_vip_full_sync,
        encode_vip_level_sync,
        encode_vip_type_sync,
    )
    from server.myhero_wallets import MAX_BALANCE, WalletStore, _utc_now
except ModuleNotFoundError:
    from myhero_equipment_codec import (
        encode_move_item_response,
        encode_swap_item_response,
    )
    from myhero_inventory import InventoryStore
    from myhero_inventory_codec import (
        ItemAttribute,
        PackageID,
        WireItem,
        encode_add_item,
        encode_package_capacity,
    )
    from myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
    from myhero_money_codec import encode_money_snapshot
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_progression_economy_catalog import VIP_LEVEL_CATALOG
    from myhero_vip_bag_service import (
        DEFAULT_BAG_SLOTS,
        MAX_BAG_SLOTS,
        compute_vip_level,
        encode_vip_full_sync,
        encode_vip_level_sync,
        encode_vip_type_sync,
    )
    from myhero_wallets import MAX_BALANCE, WalletStore, _utc_now

try:
    from server.myhero_wave18_codec import (
        ItemBuffWireEntry,
        decode_sell_item_request,
        encode_bag_sync_notice_s2c,
        encode_giftbox_open_result_s2c,
        encode_giftbox_state_s2c,
        encode_item_buff_add_s2c,
        encode_item_buff_init_s2c,
        encode_item_buff_remove_s2c,
        encode_item_buff_update_s2c,
        encode_money_notice_s2c,
    )
    from server.myhero_wave18_systems import (
        Wave18PersistenceStore,
        get_default_equip_engine,
    )
    from server.myhero_progression_economy_catalog import get_vip_entry
except ModuleNotFoundError:
    from myhero_wave18_codec import (
        ItemBuffWireEntry,
        decode_sell_item_request,
        encode_bag_sync_notice_s2c,
        encode_giftbox_open_result_s2c,
        encode_giftbox_state_s2c,
        encode_item_buff_add_s2c,
        encode_item_buff_init_s2c,
        encode_item_buff_remove_s2c,
        encode_item_buff_update_s2c,
        encode_money_notice_s2c,
    )
    from myhero_wave18_systems import (
        Wave18PersistenceStore,
        get_default_equip_engine,
    )
    from myhero_progression_economy_catalog import get_vip_entry


FAMILY_ITEM: Final[int] = 0x06
CMD_S2C_REMOVE_ITEM: Final[int] = 0x03
CMD_S2C_UPDATE_ITEM_NUM: Final[int] = 0x0A
CMD_S2C_BATCH_MOVE_ITEMS: Final[int] = 0x14

STORAGE_BAGS: Final[frozenset[int]] = frozenset({int(PackageID.MAIN), int(PackageID.VIP), int(PackageID.MAIN_2)})

# Gift boxes & Suite boxes (sub_type == 6 in ItemBase.tbl32):
# item_id -> (min_level, stars, bind_diamonds, [(reward_item_id, qty, duration_sec), ...])
GIFT_BOX_CONTENTS: Final[dict[int, tuple[int, int, int, tuple[tuple[int, int, int], ...]]]] = {
    9001: (1, 0, 0, ((10053, 1, 0), (10054, 1, 0), (10055, 1, 0), (10056, 1, 0))),
    9002: (1, 0, 0, ((10061, 1, 0), (10062, 1, 0), (10063, 1, 0), (10064, 1, 0))),
    9003: (1, 0, 0, ((18011, 1, 0), (10001, 1, 0), (19502, 1, 0), (50006, 1, 0))),
    9999: (1, 200, 300, ()),
    9998: (5, 300, 400, ((10007, 1, 3 * 86400),)),
    9997: (10, 400, 500, ((1003, 1, 0), (2061, 1, 0))),
    9996: (15, 500, 600, ((10008, 1, 3 * 86400), (50006, 1, 3 * 86400))),
    9995: (20, 600, 700, ((2071, 2, 0), (2072, 2, 0))),
    9994: (1, 500, 500, ((2001, 1, 0), (2011, 1, 0))),
    9993: (25, 700, 800, ((10006, 1, 3 * 86400),)),
    9992: (30, 800, 900, ((2036, 1, 0), (2011, 1, 0))),
    9991: (35, 900, 1000, ((10005, 1, 3 * 86400),)),
    9990: (40, 1000, 1100, ((19502, 1, 3 * 86400), (18011, 1, 86400))),
}

# Human-readable labels for ItemBase.tbl32 `use_effect` categories `(kind, sub_kind)`.
EFFECT_LABELS: Final[dict[tuple[int, int], str]] = {
    (1, 1): "双倍经验（限时）",
    (1, 2): "双倍星星收益（限时）",
    (1, 3): "豪华包间特权",
    (1, 4): "隐者之雾（无面者）",
    (1, 5): "彩色昵称",
    (1, 6): "炫彩聊天字体",
    (1, 8): "防踢卡保护",
    (1, 9): "反踢卡反制",
    (2, 1): "双倍经验（按场）",
    (2, 2): "双倍星星收益（按场）",
    (2, 3): "贵族特权",
    (2, 4): "职业证书",
    (2, 5): "退场保护",
    (2, 6): "战场特权",
}


@dataclass(frozen=True, slots=True)
class SplitItemRequest:
    instance_id: int
    count: int
    dst_bag: int
    dst_slot: int


@dataclass(frozen=True, slots=True)
class UseItemRequest:
    instance_id: int
    count: int
    param: int
    extra: int


@dataclass(frozen=True, slots=True)
class DeleteItemRequest:
    instance_id: int
    count: int


def encode_remove_item(instance_id: int) -> bytes:
    """Encode 6B S2C ``06/03`` (``0x1008323c -> 0x100396f0``): ``<BBI``."""
    return struct.pack("<BBI", FAMILY_ITEM, CMD_S2C_REMOVE_ITEM, int(instance_id) & 0xFFFFFFFF)


def encode_update_item_num(instance_id: int, num: int) -> bytes:
    """Encode 8B S2C ``06/0a`` (``0x10083266 -> 0x10039720``): ``<BBIH``."""
    return struct.pack(
        "<BBIH",
        FAMILY_ITEM,
        CMD_S2C_UPDATE_ITEM_NUM,
        int(instance_id) & 0xFFFFFFFF,
        max(0, min(0xFFFF, int(num))),
    )


def encode_batch_move_items(moves: Iterable[tuple[int, int, int]]) -> bytes:
    """Encode ``4 + 6*N`` B S2C ``06/14`` (``0x100832d6``): ``<BBH`` + ``N * <IH``."""
    items = list(moves)
    parts = [struct.pack("<BBH", FAMILY_ITEM, CMD_S2C_BATCH_MOVE_ITEMS, len(items))]
    for instance_id, bag_id, slot in items:
        packed_pos = (int(bag_id) & 0xFF) | ((int(slot) & 0xFF) << 8)
        parts.append(struct.pack("<IH", int(instance_id) & 0xFFFFFFFF, packed_pos))
    return b"".join(parts)


def decode_split_item_request(payload: bytes) -> SplitItemRequest:
    """Decode 10B C2S ``06/05`` (``0x10038e60``): ``<BBIHH``."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 10:
        raise ValueError("06/05 split item requires exactly 10 bytes")
    if payload[0] != FAMILY_ITEM or payload[1] != 0x05:
        raise ValueError("unexpected opcode for 06/05 split item")
    inst_id, count, dst_pos = struct.unpack_from("<IHH", payload, 2)
    return SplitItemRequest(
        instance_id=inst_id,
        count=count,
        dst_bag=dst_pos & 0xFF,
        dst_slot=(dst_pos >> 8) & 0xFF,
    )


def decode_use_item_request(payload: bytes) -> UseItemRequest:
    """Decode 13B C2S ``06/08`` (``0x10039005 / 0x10039146``): ``<BBIIHB``."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 13:
        raise ValueError("06/08 use item requires exactly 13 bytes")
    if payload[0] != FAMILY_ITEM or payload[1] != 0x08:
        raise ValueError("unexpected opcode for 06/08 use item")
    inst_id, count, param, extra = struct.unpack_from("<IIHB", payload, 2)
    return UseItemRequest(instance_id=inst_id, count=count, param=param, extra=extra)


def decode_delete_item_request(payload: bytes) -> DeleteItemRequest:
    """Decode 8B C2S ``06/21`` (``0x10038ee5``): ``<BBIH``."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 8:
        raise ValueError("06/21 delete item requires exactly 8 bytes")
    if payload[0] != FAMILY_ITEM or payload[1] != 0x21:
        raise ValueError("unexpected opcode for 06/21 delete item")
    inst_id, count = struct.unpack_from("<IH", payload, 2)
    return DeleteItemRequest(instance_id=inst_id, count=count)


def _max_stack_for(item_id: int) -> int:
    entry = ITEM_BASE_CATALOG.get(int(item_id))
    if entry is None:
        return 1
    return max(1, min(999, int(entry.max_overlay_num or 1)))


def _make_wire_item(
    instance_id: int,
    item_id: int,
    bag_id: int,
    slot: int,
    quantity: int,
    bound: bool,
    expires_at: int,
    now_ts: int,
    *,
    viewed: bool = False,
) -> WireItem:
    return WireItem(
        instance_id=int(instance_id),
        item_base_id=int(item_id),
        bag_type=int(bag_id),
        slot=int(slot),
        attribute=ItemAttribute(
            num=int(quantity),
            bind=True if bound else None,
            overdue_time_in_sec=(int(expires_at) if expires_at > 0 else None),
            overdue=bool(expires_at > 0 and expires_at <= now_ts),
            viewed=viewed,
        ),
    )


class LocalItemService:
    """Transactional item management (move/swap/merge/split/delete/sort) and item functions (06/08)."""

    def __init__(self, db_path: str | Path) -> None:
        self.inventory = InventoryStore(db_path)
        self.wallets = self.inventory.wallets
        self.path = self.wallets.path
        self.wave18_store = Wave18PersistenceStore(self.path)
        with self.wallets._connection() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_item_effects (
                    char_id INTEGER NOT NULL REFERENCES characters(char_id),
                    effect_key TEXT NOT NULL,
                    expire_at INTEGER NOT NULL DEFAULT 0,
                    remaining_count INTEGER NOT NULL DEFAULT 0,
                    param_value INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (char_id, effect_key)
                )"""
            )

    @staticmethod
    def _bag_capacity_on(db: sqlite3.Connection, char_id: int, bag_id: int, now_ts: int) -> int:
        if bag_id == int(PackageID.MAIN):
            default_cap = DEFAULT_BAG_SLOTS[PackageID.MAIN]
            try:
                row = db.execute(
                    "SELECT unlocked_slots FROM character_bag_slots WHERE char_id=? AND bag_type=1",
                    (char_id,),
                ).fetchone()
                if row is not None:
                    return max(default_cap, min(MAX_BAG_SLOTS[PackageID.MAIN], int(row[0])))
            except sqlite3.OperationalError:
                pass
            return default_cap
        if bag_id == int(PackageID.MAIN_2):
            try:
                row = db.execute(
                    "SELECT unlocked_slots FROM character_bag_slots WHERE char_id=? AND bag_type=6",
                    (char_id,),
                ).fetchone()
                if row is not None:
                    return max(0, min(MAX_BAG_SLOTS[PackageID.MAIN_2], int(row[0])))
            except sqlite3.OperationalError:
                pass
            return 0
        if bag_id == int(PackageID.VIP):
            try:
                row = db.execute(
                    "SELECT vip_type, vip_level, expire_at FROM character_vip WHERE char_id=?",
                    (char_id,),
                ).fetchone()
                if row is not None and int(row[0] or 0) > 0 and int(row[2] or 0) > now_ts:
                    lvl = max(1, min(7, int(row[1] or 1)))
                    return int(VIP_LEVEL_CATALOG[lvl].vip_package_grid_num)
            except sqlite3.OperationalError:
                pass
            return 0
        return 0

    def is_equipped_instance(self, account: str, char_id: int, instance_id: int) -> bool:
        with self.wallets._connection() as db:
            row = db.execute(
                "SELECT bag_id FROM character_inventory WHERE char_id=? AND instance_id=?",
                (char_id, int(instance_id)),
            ).fetchone()
            return row is not None and int(row[0]) == int(PackageID.EQUIP)

    def move_item(
        self,
        account: str,
        char_id: int,
        instance_id: int,
        dst_bag: int,
        dst_slot: int,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        """Handle C2S ``06/07`` drag-move inside or between storage bags ``1, 4, 6``."""
        if dst_bag not in STORAGE_BAGS:
            raise ValueError(f"unsupported storage destination bag {dst_bag}")
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("item actor is not owned by account")
            cap = self._bag_capacity_on(db, char_id, dst_bag, now_ts)
            if not (0 <= dst_slot < cap):
                raise ValueError(f"destination slot {dst_slot} out of unlocked range 0..{cap - 1}")
            row = db.execute(
                "SELECT bag_id, slot FROM character_inventory WHERE char_id=? AND instance_id=?",
                (char_id, int(instance_id)),
            ).fetchone()
            if row is None:
                raise ValueError("unknown item instance")
            src_bag, src_slot = int(row[0]), int(row[1])
            if src_bag not in STORAGE_BAGS:
                raise ValueError("move_item only handles storage bags 1, 4, 6")
            if src_bag == dst_bag and src_slot == dst_slot:
                return []
            occ = db.execute(
                "SELECT instance_id FROM character_inventory WHERE char_id=? AND bag_id=? AND slot=?",
                (char_id, dst_bag, dst_slot),
            ).fetchone()
            if occ is not None:
                raise ValueError("destination slot is occupied")
            frame = encode_move_item_response(instance_id, dst_bag, dst_slot)
            if prepare_delivery is not None:
                prepare_delivery(frame)
            db.execute(
                "UPDATE character_inventory SET bag_id=?, slot=? WHERE instance_id=?",
                (dst_bag, dst_slot, int(instance_id)),
            )
            return [frame]

    def swap_or_merge_items(
        self,
        account: str,
        char_id: int,
        src_instance_id: int,
        dst_instance_id: int,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        """Handle C2S ``06/04`` between two storage-bag items: merge identical stacks or swap."""
        if int(src_instance_id) == int(dst_instance_id):
            return []
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("item actor is not owned by account")
            rows = db.execute(
                "SELECT instance_id, bag_id, slot, item_id, quantity, bound, expires_at "
                "FROM character_inventory WHERE char_id=? AND instance_id IN (?, ?)",
                (char_id, int(src_instance_id), int(dst_instance_id)),
            ).fetchall()
            by_id = {int(r[0]): r for r in rows}
            if int(src_instance_id) not in by_id or int(dst_instance_id) not in by_id:
                raise ValueError("swap target item is absent")
            src = by_id[int(src_instance_id)]
            dst = by_id[int(dst_instance_id)]
            src_bag, src_slot, src_item, src_qty, src_bound, src_exp = (
                int(src[1]), int(src[2]), int(src[3]), int(src[4]), bool(src[5]), int(src[6])
            )
            dst_bag, dst_slot, dst_item, dst_qty, dst_bound, dst_exp = (
                int(dst[1]), int(dst[2]), int(dst[3]), int(dst[4]), bool(dst[5]), int(dst[6])
            )
            if src_bag not in STORAGE_BAGS or dst_bag not in STORAGE_BAGS:
                raise ValueError("swap_or_merge_items only handles storage bags 1, 4, 6")

            max_stack = _max_stack_for(src_item)
            if (
                src_item == dst_item
                and src_bound == dst_bound
                and src_exp == dst_exp
                and max_stack > 1
                and dst_qty < max_stack
            ):
                transfer = min(src_qty, max_stack - dst_qty)
                new_dst_qty = dst_qty + transfer
                new_src_qty = src_qty - transfer
                frames = [encode_update_item_num(dst_instance_id, new_dst_qty)]
                if new_src_qty == 0:
                    frames.append(encode_remove_item(src_instance_id))
                else:
                    frames.append(encode_update_item_num(src_instance_id, new_src_qty))
                if prepare_delivery is not None:
                    for raw in frames:
                        prepare_delivery(raw)
                db.execute(
                    "UPDATE character_inventory SET quantity=? WHERE instance_id=?",
                    (new_dst_qty, int(dst_instance_id)),
                )
                if new_src_qty == 0:
                    db.execute("DELETE FROM character_inventory WHERE instance_id=?", (int(src_instance_id),))
                else:
                    db.execute(
                        "UPDATE character_inventory SET quantity=? WHERE instance_id=?",
                        (new_src_qty, int(src_instance_id)),
                    )
                return frames

            # Atomic coordinate swap via high temp slot on src_bag
            max_slot_row = db.execute(
                "SELECT COALESCE(MAX(slot), 0) FROM character_inventory WHERE char_id=? AND bag_id=?",
                (char_id, src_bag),
            ).fetchone()
            temp_slot = int(max_slot_row[0]) + 1
            frame = encode_swap_item_response(
                src_instance_id, dst_instance_id, dst_bag, dst_slot, src_bag, src_slot
            )
            if prepare_delivery is not None:
                prepare_delivery(frame)
            db.execute(
                "UPDATE character_inventory SET bag_id=?, slot=? WHERE instance_id=?",
                (src_bag, temp_slot, int(src_instance_id)),
            )
            db.execute(
                "UPDATE character_inventory SET bag_id=?, slot=? WHERE instance_id=?",
                (src_bag, src_slot, int(dst_instance_id)),
            )
            db.execute(
                "UPDATE character_inventory SET bag_id=?, slot=? WHERE instance_id=?",
                (dst_bag, dst_slot, int(src_instance_id)),
            )
            return [frame]

    def split_item(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        """Handle C2S ``06/05`` stack split -> S2C ``06/0a`` + ``06/01``."""
        req = decode_split_item_request(payload)
        if req.dst_bag not in STORAGE_BAGS:
            raise ValueError("split destination must be a storage bag")
        if req.count <= 0:
            raise ValueError("split count must be positive")
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("item actor is not owned by account")
            cap = self._bag_capacity_on(db, char_id, req.dst_bag, now_ts)
            if not (0 <= req.dst_slot < cap):
                raise ValueError("split destination slot out of unlocked range")
            row = db.execute(
                "SELECT bag_id, item_id, quantity, bound, expires_at FROM character_inventory "
                "WHERE char_id=? AND instance_id=?",
                (char_id, req.instance_id),
            ).fetchone()
            if row is None:
                raise ValueError("split source item not found")
            src_bag, item_id, qty, bound, expires_at = (
                int(row[0]), int(row[1]), int(row[2]), bool(row[3]), int(row[4])
            )
            if src_bag not in STORAGE_BAGS:
                raise ValueError("cannot split equipped item")
            if req.count >= qty:
                raise ValueError("split count must be strictly less than stack quantity")
            occ = db.execute(
                "SELECT 1 FROM character_inventory WHERE char_id=? AND bag_id=? AND slot=?",
                (char_id, req.dst_bag, req.dst_slot),
            ).fetchone()
            if occ is not None:
                raise ValueError("split destination slot is occupied")
            remain = qty - req.count
            db.execute(
                "UPDATE character_inventory SET quantity=? WHERE instance_id=?",
                (remain, req.instance_id),
            )
            cur = db.execute(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (char_id, req.dst_bag, req.dst_slot, item_id, req.count, int(bound), expires_at, _utc_now()),
            )
            new_id = int(cur.lastrowid)
            frames = [
                encode_update_item_num(req.instance_id, remain),
                encode_add_item(
                    _make_wire_item(new_id, item_id, req.dst_bag, req.dst_slot, req.count, bound, expires_at, now_ts, viewed=True)
                ),
            ]
            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            return frames

    def delete_item(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
    ) -> list[bytes]:
        """Handle native C2S ``06/21`` (0x10038eb0, CursorFunc_ItemSell) sell/delete item."""
        return self.sell_item(account, char_id, payload, prepare_delivery)

    def sort_bag(
        self,
        account: str,
        char_id: int,
        bag_type: int,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        """Handle C2S ``06/1e`` bag sort/tidy: merge stacks, sort by type/id, compact to ``0..N-1``."""
        if bag_type not in STORAGE_BAGS:
            return []
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("sort actor is not owned by account")
            cap = self._bag_capacity_on(db, char_id, bag_type, now_ts)
            if cap <= 0:
                return []
            rows = db.execute(
                "SELECT instance_id, slot, item_id, quantity, bound, expires_at "
                "FROM character_inventory WHERE char_id=? AND bag_id=? ORDER BY slot ASC, instance_id ASC",
                (char_id, bag_type),
            ).fetchall()
            if not rows:
                return [encode_package_capacity(bag_type, cap)]

            # Step 1: Merge identical stackable items
            frames: list[bytes] = []
            merged: list[list[int]] = []  # [instance_id, slot, item_id, qty, bound, expires_at]
            deleted_ids: list[int] = []
            updated_nums: list[tuple[int, int]] = []
            for r in rows:
                iid, slot, item_id, qty, bound, exp = (
                    int(r[0]), int(r[1]), int(r[2]), int(r[3]), int(r[4]), int(r[5])
                )
                max_st = _max_stack_for(item_id)
                if max_st > 1:
                    for existing in merged:
                        if (
                            existing[2] == item_id
                            and existing[4] == bound
                            and existing[5] == exp
                            and existing[3] < max_st
                        ):
                            take = min(qty, max_st - existing[3])
                            existing[3] += take
                            qty -= take
                            updated_nums.append((existing[0], existing[3]))
                            if qty == 0:
                                deleted_ids.append(iid)
                                break
                if qty > 0:
                    if qty != int(r[3]):
                        updated_nums.append((iid, qty))
                    merged.append([iid, slot, item_id, qty, bound, exp])

            # Step 2: Sort by native (item_type, sub_type, item_id, instance_id)
            def _sort_key(rec: list[int]) -> tuple[int, int, int, int]:
                entry = ITEM_BASE_CATALOG.get(rec[2])
                if entry is not None:
                    return (int(entry.item_type), int(entry.sub_type), rec[2], rec[0])
                return (99, 99, rec[2], rec[0])

            merged.sort(key=_sort_key)

            # Step 3: Commit deletions, quantity updates, and collision-free compacted slots 0..N-1
            for did in deleted_ids:
                db.execute("DELETE FROM character_inventory WHERE instance_id=?", (did,))
                frames.append(encode_remove_item(did))
            seen_num: dict[int, int] = {}
            for uid, nqty in updated_nums:
                seen_num[uid] = nqty
            for uid, nqty in seen_num.items():
                db.execute("UPDATE character_inventory SET quantity=? WHERE instance_id=?", (nqty, uid))
                frames.append(encode_update_item_num(uid, nqty))

            # Assign temporary high slots first to avoid UNIQUE(char_id, bag_id, slot) collisions
            moves: list[tuple[int, int, int]] = []
            need_move = any(rec[1] != idx for idx, rec in enumerate(merged))
            if need_move:
                base_tmp = 1000
                for idx, rec in enumerate(merged):
                    db.execute(
                        "UPDATE character_inventory SET slot=? WHERE instance_id=?",
                        (base_tmp + idx, rec[0]),
                    )
                for idx, rec in enumerate(merged):
                    db.execute(
                        "UPDATE character_inventory SET slot=? WHERE instance_id=?",
                        (idx, rec[0]),
                    )
                    moves.append((rec[0], bag_type, idx))
                frames.append(encode_batch_move_items(moves))
            frames.append(encode_package_capacity(bag_type, cap))
            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            return frames

    def consume_chat_horn(self, account: str, char_id: int, item_id: int) -> bytes | None:
        """Consume one matching, unexpired horn from an owned storage bag."""
        if item_id not in (1003, 1004):
            raise ValueError("not a chat horn")
        bags = sorted(STORAGE_BAGS)
        params = ",".join("?" for _ in bags)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("chat actor is not owned by account")
            row = db.execute(
                "SELECT instance_id, quantity FROM character_inventory "
                f"WHERE char_id=? AND item_id=? AND bag_id IN ({params}) "
                "AND quantity>0 AND (expires_at=0 OR expires_at>?) "
                "ORDER BY expires_at=0, expires_at, bound DESC, instance_id LIMIT 1",
                (char_id, item_id, *bags, int(time.time())),
            ).fetchone()
            if row is None:
                return None
            return self._consume_item_on(db, row[0], row[1], 1)

    def _consume_item_on(
        self,
        db: sqlite3.Connection,
        instance_id: int,
        current_qty: int,
        consume_qty: int,
    ) -> bytes:
        remain = current_qty - consume_qty
        if remain <= 0:
            db.execute("DELETE FROM character_inventory WHERE instance_id=?", (instance_id,))
            return encode_remove_item(instance_id)
        db.execute("UPDATE character_inventory SET quantity=? WHERE instance_id=?", (remain, instance_id))
        return encode_update_item_num(instance_id, remain)

    def _upsert_effect_on(
        self,
        db: sqlite3.Connection,
        char_id: int,
        effect_key: str,
        *,
        add_seconds: int = 0,
        add_count: int = 0,
        param_value: int = 0,
        now_ts: int,
    ) -> tuple[int, int]:
        row = db.execute(
            "SELECT expire_at, remaining_count, param_value FROM character_item_effects "
            "WHERE char_id=? AND effect_key=?",
            (char_id, effect_key),
        ).fetchone()
        old_exp = int(row[0]) if row is not None else 0
        old_cnt = int(row[1]) if row is not None else 0
        new_exp = (max(now_ts, old_exp) + add_seconds) if add_seconds > 0 else old_exp
        new_cnt = (max(0, old_cnt) + add_count) if add_count > 0 else old_cnt
        new_param = param_value if param_value else (int(row[2]) if row is not None else 0)
        db.execute(
            """INSERT INTO character_item_effects(char_id, effect_key, expire_at, remaining_count, param_value, updated_at)
               VALUES(?, ?, ?, ?, ?, ?)
               ON CONFLICT(char_id, effect_key) DO UPDATE SET
                   expire_at=excluded.expire_at,
                   remaining_count=excluded.remaining_count,
                   param_value=excluded.param_value,
                   updated_at=excluded.updated_at""",
            (char_id, effect_key, new_exp, new_cnt, new_param, _utc_now()),
        )
        return new_exp, new_cnt

    def _credit_wallet_on(
        self,
        db: sqlite3.Connection,
        char_id: int,
        *,
        stars: int = 0,
        bind: int = 0,
        unbind: int = 0,
        op_id: str,
        reason: str,
    ) -> bytes:
        row = db.execute(
            "SELECT cash, bind, unbind FROM character_wallets WHERE char_id=?", (char_id,)
        ).fetchone()
        c0, b0, u0 = (int(row[0]), int(row[1]), int(row[2])) if row is not None else (0, 0, 0)
        c1 = min(MAX_BALANCE, c0 + stars)
        b1 = min(MAX_BALANCE, b0 + bind)
        u1 = min(MAX_BALANCE, u0 + unbind)
        iso = _utc_now()
        if row is None:
            db.execute(
                "INSERT INTO character_wallets(char_id, cash, bind, unbind, updated_at) VALUES(?,?,?,?,?)",
                (char_id, c1, b1, u1, iso),
            )
        else:
            db.execute(
                "UPDATE character_wallets SET cash=?, bind=?, unbind=?, updated_at=? WHERE char_id=?",
                (c1, b1, u1, iso, char_id),
            )
        db.execute(
            "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (char_id, op_id, c1 - c0, b1 - b0, u1 - u0, reason, c1, b1, u1, iso),
        )
        return encode_money_snapshot(cash=c1, bind=b1, unbind=u1)

    def use_item(
        self,
        account: str,
        char_id: int,
        char_level: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        """Handle C2S ``06/08`` UseItem for all ``type=3`` cards, scrolls, VIP certs, and gift/suite boxes."""
        req = decode_use_item_request(payload)
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("use_item actor is not owned by account")
            row = db.execute(
                "SELECT bag_id, slot, item_id, quantity, bound, expires_at FROM character_inventory "
                "WHERE char_id=? AND instance_id=?",
                (char_id, req.instance_id),
            ).fetchone()
            if row is None:
                raise ValueError("item instance not found")
            bag_id, _slot, item_id, qty, _bound, expires_at = (
                int(row[0]), int(row[1]), int(row[2]), int(row[3]), bool(row[4]), int(row[5])
            )
            if bag_id not in STORAGE_BAGS:
                raise ValueError("cannot use equipped item")
            if expires_at > 0 and expires_at <= now_ts:
                return [ChatSystemMessage("该道具已过期，无法使用。").encode()]
            entry = ITEM_BASE_CATALOG.get(item_id)
            if entry is None:
                return [ChatSystemMessage(f"未知道具 {item_id}，无法使用。").encode()]
            if char_level < entry.user_level:
                return [
                    ChatSystemMessage(
                        f"使用失败：{entry.name} 需要角色等级 {entry.user_level}（当前 {char_level} 级）。"
                    ).encode()
                ]

            frames: list[bytes] = []

            # 1. Gift Boxes & Suite Boxes (9001..9003, 9990..9999)
            if item_id in GIFT_BOX_CONTENTS:
                min_lvl, stars, bind_dia, rewards = GIFT_BOX_CONTENTS[item_id]
                if char_level < min_lvl:
                    return [
                        ChatSystemMessage(
                            f"打开失败：{entry.name} 需要角色等级 {min_lvl}（当前 {char_level} 级）。"
                        ).encode()
                    ]
                # Check free Main-bag slots BEFORE consuming the box!
                main_cap = self._bag_capacity_on(db, char_id, int(PackageID.MAIN), now_ts)
                occupied = {
                    int(r[0])
                    for r in db.execute(
                        "SELECT slot FROM character_inventory WHERE char_id=? AND bag_id=?",
                        (char_id, int(PackageID.MAIN)),
                    ).fetchall()
                }
                # If box itself is in Main bag and qty == 1, its slot will become free upon consumption
                if bag_id == int(PackageID.MAIN) and qty == 1:
                    occupied.discard(_slot)
                free_slots = [s for s in range(main_cap) if s not in occupied]
                if len(free_slots) < len(rewards):
                    return [
                        ChatSystemMessage(
                            f"打开失败：背包空位不足（需要 {len(rewards)} 格，当前剩余 {len(free_slots)} 格）。"
                        ).encode()
                    ]
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                if stars > 0 or bind_dia > 0:
                    frames.append(
                        self._credit_wallet_on(
                            db,
                            char_id,
                            stars=stars,
                            bind=bind_dia,
                            op_id=f"giftbox:{item_id}:{uuid.uuid4().hex[:12]}",
                            reason=f"open gift box {entry.name}",
                        )
                    )
                iso = _utc_now()
                granted_names: list[str] = []
                for slot_idx, (r_item_id, r_qty, r_dur) in zip(free_slots, rewards):
                    r_exp = (now_ts + r_dur) if r_dur > 0 else 0
                    cur = db.execute(
                        "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                        "VALUES(?,1,?,?,?,?,?,?)",
                        (char_id, slot_idx, r_item_id, r_qty, 1, r_exp, iso),
                    )
                    new_iid = int(cur.lastrowid)
                    frames.append(
                        encode_add_item(
                            _make_wire_item(new_iid, r_item_id, 1, slot_idx, r_qty, True, r_exp, now_ts, viewed=False)
                        )
                    )
                    rentry = ITEM_BASE_CATALOG.get(r_item_id)
                    granted_names.append(f"{rentry.name if rentry else r_item_id}×{r_qty}")
                parts = []
                if stars:
                    parts.append(f"星星×{stars}")
                if bind_dia:
                    parts.append(f"绑定钻石×{bind_dia}")
                parts.extend(granted_names)
                frames.append(encode_giftbox_open_result_s2c(flag=1, item_id=item_id, count=1))
                frames.append(ChatSystemMessage(f"已打开【{entry.name}】，获得：{'、'.join(parts)}！").encode())
                if prepare_delivery is not None:
                    for raw in frames:
                        prepare_delivery(raw)
                return frames

            # 2. Parse native ItemBase.tbl32 `use_effect` string ("kind-sub-value-param")
            eff = (entry.use_effect or "").strip()
            if eff and len(eff.split("-")) == 4:
                kind, sub_kind, val, param = (int(p) for p in eff.split("-"))
                # 2a. VIP Privilege Card (3-1-<days>-0: items 2081/2082/2083)
                if kind == 3 and sub_kind == 1 and val > 0:
                    db.execute(
                        """CREATE TABLE IF NOT EXISTS character_vip (
                            char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                            vip_type INTEGER NOT NULL DEFAULT 0 CHECK(vip_type BETWEEN 0 AND 255),
                            vip_level INTEGER NOT NULL DEFAULT 1 CHECK(vip_level BETWEEN 1 AND 7),
                            grow_value INTEGER NOT NULL DEFAULT 0 CHECK(grow_value >= 0),
                            expire_at INTEGER NOT NULL DEFAULT 0 CHECK(expire_at >= 0),
                            updated_at INTEGER NOT NULL DEFAULT 0
                        )"""
                    )
                    vrow = db.execute(
                        "SELECT vip_type, vip_level, grow_value, expire_at FROM character_vip WHERE char_id=?",
                        (char_id,),
                    ).fetchone()
                    old_type = int(vrow[0]) if vrow is not None else 0
                    old_lvl = int(vrow[1]) if vrow is not None else 1
                    old_grow = int(vrow[2]) if vrow is not None else 0
                    old_exp = int(vrow[3]) if vrow is not None else 0
                    new_exp = max(now_ts, old_exp) + val * 86400
                    new_type = max(1, old_type)
                    new_grow = old_grow + val * 10
                    new_lvl = compute_vip_level(new_grow)
                    vip_grid = VIP_LEVEL_CATALOG[new_lvl].vip_package_grid_num
                    db.execute(
                        """INSERT INTO character_vip(char_id, vip_type, vip_level, grow_value, expire_at, updated_at)
                           VALUES(?,?,?,?,?,?)
                           ON CONFLICT(char_id) DO UPDATE SET
                               vip_type=excluded.vip_type,
                               vip_level=excluded.vip_level,
                               grow_value=excluded.grow_value,
                               expire_at=excluded.expire_at,
                               updated_at=excluded.updated_at""",
                        (char_id, new_type, new_lvl, new_grow, new_exp, now_ts),
                    )
                    frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                    frames.append(encode_vip_full_sync(new_type, new_lvl, new_grow, new_exp))
                    if new_lvl > old_lvl:
                        frames.append(encode_vip_level_sync(new_grow, new_lvl))
                    frames.append(encode_vip_type_sync(new_type))
                    frames.append(encode_package_capacity(PackageID.VIP, vip_grid))
                    frames.append(
                        ChatSystemMessage(
                            f"已使用【{entry.name}】：VIP延长 {val} 天（VIP{new_lvl}，VIP包裹 {vip_grid} 格）！"
                        ).encode()
                    )
                    if prepare_delivery is not None:
                        for raw in frames:
                            prepare_delivery(raw)
                    return frames

                # 2b. Timed Buff Card (1-sub-seconds-param)
                if kind == 1:
                    eff_key = f"time:{sub_kind}"
                    dur_sec = max(60, val)
                    # Note: ItemBase 2065..2068 ("7天" colored name) has 86400 in tbl32; respect 7d if name says 7天.
                    if sub_kind == 5 and "7天" in entry.name and dur_sec < 604800:
                        dur_sec = 604800
                    prev_row = db.execute(
                        "SELECT expire_at FROM character_item_effects WHERE char_id=? AND effect_key=?",
                        (char_id, eff_key),
                    ).fetchone()
                    was_active = prev_row is not None and int(prev_row[0] or 0) > now_ts
                    new_exp, _ = self._upsert_effect_on(
                        db, char_id, eff_key, add_seconds=dur_sec, param_value=param, now_ts=now_ts
                    )
                    frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                    buff_enc = encode_item_buff_update_s2c if was_active else encode_item_buff_add_s2c
                    frames.append(
                        buff_enc(ItemBuffWireEntry(1, sub_kind, max(0, new_exp - now_ts)))
                    )
                    label = EFFECT_LABELS.get((kind, sub_kind), entry.name)
                    days_txt = f"{dur_sec // 86400}天" if dur_sec >= 86400 else f"{dur_sec // 3600}小时"
                    frames.append(ChatSystemMessage(f"已激活【{entry.name}】（{label}，时长 +{days_txt}）！").encode())
                    if prepare_delivery is not None:
                        for raw in frames:
                            prepare_delivery(raw)
                    return frames

                # 2c. Match/Count Buff Card (2-sub-matches-param)
                if kind == 2:
                    eff_key = f"count:{sub_kind}"
                    add_n = max(1, val)
                    prev_row = db.execute(
                        "SELECT remaining_count FROM character_item_effects WHERE char_id=? AND effect_key=?",
                        (char_id, eff_key),
                    ).fetchone()
                    was_active = prev_row is not None and int(prev_row[0] or 0) > 0
                    _exp, total_n = self._upsert_effect_on(
                        db, char_id, eff_key, add_count=add_n, param_value=param, now_ts=now_ts
                    )
                    frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                    buff_enc = encode_item_buff_update_s2c if was_active else encode_item_buff_add_s2c
                    frames.append(buff_enc(ItemBuffWireEntry(2, sub_kind, total_n)))
                    label = EFFECT_LABELS.get((kind, sub_kind), entry.name)
                    frames.append(
                        ChatSystemMessage(f"已激活【{entry.name}】（{label}，当前剩余 {total_n} 场/次）！").encode()
                    )
                    if prepare_delivery is not None:
                        for raw in frames:
                            prepare_delivery(raw)
                    return frames

            # 3. Special Utility Items without `use_effect`
            w18_store = self.wave18_store
            item_cd = get_default_equip_engine().item_cooldown_sec(item_id)
            if item_cd > 0:
                rem_cd = w18_store.remaining_cooldown(char_id, item_id, now=now_ts, db=db)
                if rem_cd > 0:
                    hrs = max(1, (rem_cd + 3599) // 3600)
                    return [ChatSystemMessage(f"道具【{entry.name}】冷却中，约 {hrs} 小时后可再次使用。").encode()]

            if item_id == 1005:  # 改名卷轴 (ItemBase.coldTimeInSec = 86400)
                self._upsert_effect_on(db, char_id, "utility:rename_permit", add_count=1, now_ts=now_ts)
                if item_cd > 0:
                    w18_store.set_cooldown(char_id, item_id, item_cd, now=now_ts, db=db)
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(ChatSystemMessage("已使用【改名卷轴】：已获得 1 次角色改名权限（24小时冷却）。").encode())
            elif item_id == 1006:  # 逃兵路引
                self._upsert_effect_on(db, char_id, "utility:deserter_cleared", add_count=1, now_ts=now_ts)
                w18_store.clear_flee_record(char_id, now=now_ts, db=db)
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(ChatSystemMessage("已使用【逃兵路引】：您的逃跑记录与冷却已清零！").encode())
            elif item_id == 1015:  # 日常任务卷
                self._upsert_effect_on(db, char_id, "utility:daily_quest_refresh", add_count=1, now_ts=now_ts)
                try:
                    from server.myhero_quest_service import LocalQuestService
                except ModuleNotFoundError:
                    from myhero_quest_service import LocalQuestService
                LocalQuestService.refresh_daily_quests(char_id, use_scroll=True, now_ts=now_ts)
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(ChatSystemMessage("已使用【日常任务卷】：今日日常任务列表已刷新！").encode())
            elif item_id in (2071, 2072):  # 魔晶 / 魔元
                self._upsert_effect_on(db, char_id, f"magicbox:boost:{item_id}", add_count=1, now_ts=now_ts)
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(encode_giftbox_state_s2c(item_id, subcmd=0x5F))
                frames.append(ChatSystemMessage(f"已充能【{entry.name}】：下次刷新魔盒将提升品质！").encode())
            elif item_id == 2073:  # 礼盒钥匙
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(
                    self._credit_wallet_on(
                        db, char_id, stars=150, op_id=f"key:{req.instance_id}:{uuid.uuid4().hex[:8]}",
                        reason="use gift key 2073",
                    )
                )
                frames.append(encode_giftbox_open_result_s2c(flag=1, item_id=2073, count=1))
                frames.append(encode_giftbox_state_s2c(1, subcmd=0x57))
                frames.append(ChatSystemMessage("已使用【礼盒钥匙】，开启礼盒获得 150 星星！").encode())
            elif item_id == 2095:  # 战局踢出
                self._upsert_effect_on(db, char_id, "utility:battle_kick", add_count=1, now_ts=now_ts)
                frames.append(self._consume_item_on(db, req.instance_id, qty, 1))
                frames.append(ChatSystemMessage("已激活【战局踢出】道具权限！").encode())
            elif item_id in (1003, 1004):  # 小喇叭 / 大喇叭
                return [ChatSystemMessage(f"请在聊天频道直接发送消息使用【{entry.name}】。").encode()]
            else:
                return [ChatSystemMessage(f"道具【{entry.name}】不可直接使用。").encode()]

            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            return frames

    # ------------------------------------------------------------------
    # Live Gameplay Effect Queries (Battle Rewards, Kick Defense, Social)
    # ------------------------------------------------------------------

    def battle_reward_multipliers(self, char_id: int, *, consume_match: bool = True, now: int | None = None) -> tuple[int, int]:
        """Return ``(exp_multiplier, star_multiplier)`` from active timed + match cards (1x/2x/3x)."""
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            return self.match_multipliers_in_transaction(db, char_id, now_ts, consume_match=consume_match)

    @staticmethod
    def match_multipliers_in_transaction(db, char_id, now_ts, *, consume_match=True, updates=None):
        if not db.in_transaction:
            raise ValueError("card usage requires an open transaction")
        factors = []
        for kind in (1, 2):
            timed = LocalItemService._timed_effect_in(db, char_id, kind, now_ts)
            counted, frames = LocalItemService._count_effect_in(db, char_id, kind, consume_match)
            if updates is not None:
                updates.extend(frames)
            factors.append(1 + int(timed) + int(counted))
        return tuple(factors)

    def check_kick_defense(self, char_id: int, *, now: int | None = None) -> str | None:
        """Return ``'reverse'`` (反踢卡 1-9), ``'block'`` (防踢卡 1-8), or ``None``."""
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db:
            rows = {
                str(r[0]): int(r[1])
                for r in db.execute(
                    "SELECT effect_key, expire_at FROM character_item_effects "
                    "WHERE char_id=? AND effect_key IN ('time:8', 'time:9')",
                    (int(char_id),),
                ).fetchall()
            }
            if rows.get("time:9", 0) > now_ts:
                return "reverse"
            if rows.get("time:8", 0) > now_ts:
                return "block"
            return None

    def get_name_color(self, char_id: int, *, now: int | None = None) -> int:
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db:
            row = db.execute(
                "SELECT expire_at, param_value FROM character_item_effects "
                "WHERE char_id=? AND effect_key='time:5'",
                (int(char_id),),
            ).fetchone()
            if row is not None and int(row[0]) > now_ts:
                return int(row[1]) & 0xFF
            return 0

    # ------------------------------------------------------------------
    # Native C2S 06/21 (0x10038eb0, CursorFunc_ItemSell) Sell Item,
    # Native ItemBuff Sync (07/2a..2f), and Privilege Card / VipLevel Hooks
    # ------------------------------------------------------------------

    def sell_item(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
    ) -> list[bytes]:
        """Handle native C2S ``06/21`` (0x10038eb0) sell/destroy item -> 06/03|06/0a + wallet credit."""
        req = decode_sell_item_request(payload)
        engine = get_default_equip_engine()
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("item actor is not owned by account")
            row = db.execute(
                "SELECT bag_id, item_id, quantity FROM character_inventory WHERE char_id=? AND instance_id=?",
                (char_id, req.instance_id),
            ).fetchone()
            if row is None:
                raise ValueError("sell item not found")
            bag_id, item_id, qty = int(row[0]), int(row[1]), int(row[2])
            if bag_id not in STORAGE_BAGS:
                raise ValueError("unequip item before selling it")
            if req.count > qty:
                raise ValueError("sell count exceeds item quantity")
            money_type, unit_price = engine.item_sell_price(item_id)
            total_gain = max(0, unit_price * req.count)
            remain = qty - req.count
            frames: list[bytes] = [
                encode_remove_item(req.instance_id) if remain == 0 else encode_update_item_num(req.instance_id, remain)
            ]
            if remain == 0:
                db.execute("DELETE FROM character_inventory WHERE instance_id=?", (req.instance_id,))
            else:
                db.execute("UPDATE character_inventory SET quantity=? WHERE instance_id=?", (remain, req.instance_id))
            if total_gain > 0:
                stars = total_gain if money_type == 3 else 0
                bind_dia = total_gain if money_type == 2 else 0
                unbind_dia = total_gain if money_type == 1 else 0
                frames.append(
                    self._credit_wallet_on(
                        db,
                        char_id,
                        stars=stars,
                        bind=bind_dia,
                        unbind=unbind_dia,
                        op_id=f"sell:{req.instance_id}:{uuid.uuid4().hex[:8]}",
                        reason=f"sell item {item_id} x{req.count}",
                    )
                )
                frames.append(encode_money_notice_s2c(money_type, total_gain, insufficient=False))
                entry = ITEM_BASE_CATALOG.get(item_id)
                iname = entry.name if entry else str(item_id)
                cur_name = {1: "钻石", 2: "绑定钻石", 3: "星星"}.get(money_type, "星星")
                frames.append(ChatSystemMessage(f"已出售【{iname}】×{req.count}，获得 {total_gain} {cur_name}。").encode())
            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            return frames

    def encode_login_item_buffs(self, char_id: int, *, now: int | None = None) -> bytes:
        """Build native ``S2C 07/2a`` batch init frame for all active timed & match buffs."""
        now_ts = int(time.time()) if now is None else int(now)
        entries: list[ItemBuffWireEntry] = []
        with self.wallets._connection() as db:
            rows = db.execute(
                "SELECT effect_key, expire_at, remaining_count FROM character_item_effects WHERE char_id=?",
                (int(char_id),),
            ).fetchall()
        for eff_key, exp_at, rem_cnt in rows:
            key = str(eff_key)
            if key.startswith("time:") and int(exp_at) > now_ts:
                try:
                    sub = int(key.split(":", 1)[1])
                    entries.append(ItemBuffWireEntry(1, sub, max(1, int(exp_at) - now_ts)))
                except ValueError:
                    pass
            elif key.startswith("count:") and int(rem_cnt) > 0:
                try:
                    sub = int(key.split(":", 1)[1])
                    entries.append(ItemBuffWireEntry(2, sub, int(rem_cnt)))
                except ValueError:
                    pass
        return encode_item_buff_init_s2c(entries, batch_update=False)

    def _has_timed_effect(self, char_id: int, sub_kind: int, *, now: int | None = None) -> bool:
        now_ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db:
            return self._timed_effect_in(db, char_id, sub_kind, now_ts)

    @staticmethod
    def _timed_effect_in(db, char_id, sub_kind, now_ts):
        row = db.execute(
            "SELECT expire_at FROM character_item_effects WHERE char_id=? AND effect_key=?",
            (int(char_id), f"time:{int(sub_kind)}"),
        ).fetchone()
        return row is not None and int(row[0]) > now_ts

    def _consume_count_effect(self, char_id: int, sub_kind: int, *, consume: bool = True) -> tuple[bool, list[bytes]]:
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            return self._count_effect_in(db, char_id, sub_kind, consume)

    @staticmethod
    def _count_effect_in(db, char_id, sub_kind, consume):
        if not db.in_transaction:
            raise ValueError("card use requires an open transaction")
        key = f"count:{int(sub_kind)}"
        row = db.execute(
            "SELECT remaining_count FROM character_item_effects WHERE char_id=? AND effect_key=?",
            (int(char_id), key),
        ).fetchone()
        rem = int(row[0]) if row is not None else 0
        if rem <= 0:
            return False, []
        frames: list[bytes] = []
        if consume:
            new_rem = rem - 1
            db.execute(
                "UPDATE character_item_effects SET remaining_count=?, updated_at=? WHERE char_id=? AND effect_key=?",
                (new_rem, _utc_now(), int(char_id), key),
            )
            if new_rem == 0:
                frames.append(encode_item_buff_remove_s2c(sub_kind, mode=2))
            else:
                frames.append(encode_item_buff_update_s2c(ItemBuffWireEntry(2, sub_kind, new_rem)))
        return True, frames

    def protect_match_loss_in_transaction(self, db, char_id, now_ts):
        if self._timed_effect_in(db, char_id, 4, now_ts):
            return True, []
        return self._count_effect_in(db, char_id, 6, True)

    def is_muted(self, char_id: int, *, now: int | None = None) -> bool:
        """ItemBuff (1,7): 禁言效果."""
        return self._has_timed_effect(char_id, 7, now=now)

    def has_color_chat(self, char_id: int, *, now: int | None = None) -> bool:
        """ItemBuff (1,6): 炫彩字体."""
        return self._has_timed_effect(char_id, 6, now=now)

    def has_luxury_room(self, char_id: int, *, vip_level: int = 0, now: int | None = None) -> bool:
        """ItemBuff (1,3) 豪华包间 or VipLevel.superRoom (VIP1..7)."""
        if vip_level > 0:
            ve = get_vip_entry(vip_level)
            if ve is not None and ve.super_room:
                return True
        return self._has_timed_effect(char_id, 3, now=now)

    def has_killer_highlight(self, char_id: int, *, now: int | None = None) -> bool:
        """ItemBuff (1,10): 凶手提示."""
        return self._has_timed_effect(char_id, 10, now=now)

    def check_flee_exempt(
        self,
        char_id: int,
        *,
        vip_level: int = 0,
        consume: bool = True,
        now: int | None = None,
    ) -> tuple[bool, list[bytes]]:
        """VipLevel.noRunOffPunish (VIP2+), ItemBuff (1,3) 豪华包间, or (2,5) 退场保护."""
        if vip_level > 0:
            ve = get_vip_entry(vip_level)
            if ve is not None and ve.no_run_off_punish:
                return True, []
        if self._has_timed_effect(char_id, 3, now=now):
            return True, []
        return self._consume_count_effect(char_id, 5, consume=consume)

    def check_loss_protection(self, char_id: int, *, consume: bool = True, now: int | None = None) -> tuple[bool, list[bytes]]:
        """ItemBuff (1,4) 隐者之雾 or (2,6) 战场特权."""
        if self._has_timed_effect(char_id, 4, now=now):
            return True, []
        return self._consume_count_effect(char_id, 6, consume=consume)

    def check_keep_profession(self, char_id: int, *, consume: bool = True) -> tuple[bool, list[bytes]]:
        """ItemBuff (2,4) 职业证书: 死亡复活保留死亡前职业."""
        return self._consume_count_effect(char_id, 4, consume=consume)

    def check_noble_privilege(self, char_id: int, *, consume: bool = True) -> tuple[bool, list[bytes]]:
        """ItemBuff (2,3) 贵族特权: 死亡扣积分不受时间倍数影响."""
        return self._consume_count_effect(char_id, 3, consume=consume)


__all__ = [
    "FAMILY_ITEM",
    "CMD_S2C_REMOVE_ITEM",
    "CMD_S2C_UPDATE_ITEM_NUM",
    "CMD_S2C_BATCH_MOVE_ITEMS",
    "STORAGE_BAGS",
    "GIFT_BOX_CONTENTS",
    "SplitItemRequest",
    "UseItemRequest",
    "DeleteItemRequest",
    "encode_remove_item",
    "encode_update_item_num",
    "encode_batch_move_items",
    "decode_split_item_request",
    "decode_use_item_request",
    "decode_delete_item_request",
    "LocalItemService",
]
