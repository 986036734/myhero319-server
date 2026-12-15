"""Local checkout orchestration, enabled only with a verified native grant encoder."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from server.myhero_inventory import CheckoutReceipt, InventoryItem, InventoryStore
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_shop_catalog import ShopCatalog
    from server.myhero_inventory_codec import build_login_snapshot_frames, build_purchase_grant_frames
except ModuleNotFoundError:
    from myhero_inventory import CheckoutReceipt, InventoryItem, InventoryStore
    from myhero_money_codec import encode_money_snapshot
    from myhero_shop_catalog import ShopCatalog
    from myhero_inventory_codec import build_login_snapshot_frames, build_purchase_grant_frames


@dataclass(frozen=True, slots=True)
class ShopCheckoutResult:
    receipt: CheckoutReceipt | None
    packets: tuple[bytes, ...]


class LocalShopService:
    def __init__(self, inventory: InventoryStore, catalog: ShopCatalog, *,
                 encode_inventory: Callable[[tuple[InventoryItem, ...]], Sequence[bytes]],
                 capacity: int,
                 encode_grant: Callable[[tuple[InventoryItem, ...]], Sequence[bytes]] | None = None):
        if not callable(encode_inventory):
            raise ValueError('a verified native inventory encoder is required')
        if type(capacity) is not int or not 1 <= capacity <= 65536:
            raise ValueError('invalid trusted bag capacity')
        self.inventory = inventory
        self.catalog = catalog
        self.encode_inventory = encode_inventory
        self.encode_grant = encode_grant or encode_inventory
        self.capacity = capacity

    def _encode_inventory(
        self,
        items: tuple[InventoryItem, ...],
        *,
        grant: bool = False,
        capacity: int | None = None,
    ) -> tuple[bytes, ...]:
        encoder = self.encode_grant if grant else self.encode_inventory
        eff_cap = self.capacity if capacity is None else capacity
        try:
            packets = encoder(items, main_capacity=eff_cap)
        except TypeError:
            packets = encoder(items)
        if not isinstance(packets, (list, tuple)) or not packets:
            raise ValueError('native inventory encoder must initialize even an empty bag')
        if any(not isinstance(packet, bytes) or len(packet) < 2 or packet[0] != 0x06 for packet in packets):
            raise ValueError('native inventory encoder returned an invalid frame')
        return tuple(packets)

    def snapshot(
        self,
        account: str,
        *,
        expected_char_id: int | None = None,
        capacity: int | None = None,
    ) -> tuple[bytes, ...]:
        saved = self.inventory.snapshot_for_account(account)
        if expected_char_id is not None and saved.balance.char_id != expected_char_id:
            raise ValueError('inventory does not belong to the selected character')
        packets = self._encode_inventory(saved.items, capacity=capacity)
        balance = saved.balance
        return packets + (encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind),)

    def purchase(
        self,
        account: str,
        payload: bytes,
        *,
        operation_id: str,
        expected_char_id: int | None = None,
        capacity: int | None = None,
        vip_level: int = 0,
    ) -> ShopCheckoutResult:
        plan = self.catalog.plan(payload)
        if not plan.lines:
            return ShopCheckoutResult(None, ())
        lines = plan.lines
        if vip_level > 0:
            try:
                from server.myhero_progression_economy_catalog import get_vip_entry
            except ModuleNotFoundError:
                from myhero_progression_economy_catalog import get_vip_entry
            ve = get_vip_entry(int(vip_level))
            if ve is not None and ve.shop_price_discount_percent > 0:
                from dataclasses import replace
                disc = min(5000, max(0, int(ve.shop_price_discount_percent)))
                lines = tuple(
                    replace(
                        ln,
                        offer=replace(
                            ln.offer,
                            unit_price=max(1, (int(ln.offer.unit_price) * (10000 - disc)) // 10000),
                        ),
                    )
                    for ln in lines
                )
        eff_cap = self.capacity if capacity is None else capacity
        if type(eff_cap) is not int or not 1 <= eff_cap <= 65536:
            raise ValueError('invalid trusted bag capacity')
        receipt = self.inventory.checkout(
            account, lines, operation_id=operation_id, capacity=eff_cap,
            prepare_delivery=lambda candidate: self._encode_inventory(
                candidate.items, grant=True, capacity=eff_cap
            ),
            expected_char_id=expected_char_id,
        )
        # Always send the current consistent saved state. An idempotent retry's
        # historical receipt must not overwrite a later balance in the UI.
        if not receipt.applied:
            return ShopCheckoutResult(
                receipt,
                self.snapshot(account, expected_char_id=expected_char_id, capacity=eff_cap),
            )
        saved = self.inventory.snapshot_for_account(account)
        if expected_char_id is not None and saved.balance.char_id != expected_char_id:
            raise ValueError('inventory does not belong to the selected character')
        balance = saved.balance
        return ShopCheckoutResult(
            receipt,
            self._encode_inventory(receipt.items, grant=True, capacity=eff_cap) + (
                encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind),
            ),
        )


def build_local_shop_service(database: str | Path, catalog_path: str | Path) -> LocalShopService:
    """Use catalog IDs independently matched to the local ItemBase table."""
    catalog = ShopCatalog.from_file(catalog_path)
    allowed = frozenset(catalog.stack_limits)
    try:
        try:
            from server.myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
        except ModuleNotFoundError:
            from myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
        allowed = allowed | frozenset(ITEM_BASE_CATALOG.keys())
    except Exception:
        pass
    default_capacity = 15  # Verified original Main-bag default; UI has 25 total cells.
    return LocalShopService(
        InventoryStore(database), catalog, capacity=default_capacity,
        encode_inventory=lambda items, main_capacity=default_capacity: build_login_snapshot_frames(
            items, main_capacity=main_capacity, allowed_item_ids=allowed),
        encode_grant=lambda items, main_capacity=default_capacity: build_purchase_grant_frames(
            items, main_capacity=main_capacity, allowed_item_ids=allowed),
    )
