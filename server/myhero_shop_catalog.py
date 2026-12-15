"""Resolve native cart coordinates to trusted prices and storage checkout lines.

This adapter neither debits wallets nor generates client success packets. Its
stack-limit allowlist must contain only item kinds the wire grant adapter supports.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path

try:
    from server.myhero_inventory import CartLine as CheckoutLine, ShopOffer
    from server.myhero_shop_codec import (
        Currency, Quote, ShopCodecError, ShopItemTable, decode_cart_purchase, quote_cart_purchase,
    )
except ModuleNotFoundError:
    from myhero_inventory import CartLine as CheckoutLine, ShopOffer
    from myhero_shop_codec import (
        Currency, Quote, ShopCodecError, ShopItemTable, decode_cart_purchase, quote_cart_purchase,
    )


class UnsupportedShopItemError(ShopCodecError):
    pass


@dataclass(frozen=True, slots=True)
class CheckoutPlan:
    lines: tuple[CheckoutLine, ...]
    quote: Quote


class ShopCatalog:
    def __init__(self, table: ShopItemTable, *, stack_limits: Mapping[int, int]):
        if not isinstance(table, ShopItemTable) or table.shop_id != 1:
            raise ValueError('only the verified outfit shop 1 is supported')
        self.table = table
        self.stack_limits = dict(stack_limits)
        for item_id, maximum in self.stack_limits.items():
            if (type(item_id) is not int or not 1 <= item_id <= 0xffff
                    or type(maximum) is not int or not 1 <= maximum <= 0xffffffff):
                raise ValueError('stack limits require valid item IDs and positive integer limits')

    @classmethod
    def from_file(cls, path: str | Path, *, stack_limits: Mapping[int, int] | None = None) -> 'ShopCatalog':
        with Path(path).open('rb') as stream:
            raw = stream.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise ValueError('shop catalog is too large')
        data = json.loads(raw.decode('utf-8-sig'))
        if (not isinstance(data, dict) or type(data.get('schema_version')) is not int
                or data['schema_version'] != 1 or type(data.get('shop_id')) is not int
                or data['shop_id'] != 1 or not isinstance(data.get('rows'), list)
                or not 1 <= len(data['rows']) <= 1000):
            raise ValueError('invalid shop catalog schema')
        bounds = {'ID': (1, 255), 'firstPageID': (0, 255), 'secondPageID': (0, 255),
                  'pos': (0, 255), 'itemBaseID': (1, 65535), 'needBind': (0, 1)}
        for row in data['rows']:
            if not isinstance(row, dict) or not isinstance(row.get('price'), str):
                raise ValueError('invalid shop row')
            for key, (minimum, maximum) in bounds.items():
                if type(row.get(key)) is not int or not minimum <= row[key] <= maximum:
                    raise ValueError(f'invalid shop field {key}')
        if stack_limits is None:
            supplied = data.get('item_limits')
            if not isinstance(supplied, dict) or not supplied:
                raise ValueError('verified ItemBase stack limits are required')
            stack_limits = {}
            for key, value in supplied.items():
                if (not isinstance(key, str) or not key.isascii() or not key.isdigit()
                        or str(int(key)) != key):
                    raise ValueError('invalid ItemBase ID in stack limits')
                stack_limits[int(key)] = value
        return cls(ShopItemTable.from_tblx_rows(data['rows'], shop_id=1), stack_limits=stack_limits)

    def plan(self, payload: bytes) -> CheckoutPlan:
        quote = quote_cart_purchase(decode_cart_purchase(payload), self.table)
        lines = []
        for quoted in quote.lines:
            maximum = self.stack_limits.get(quoted.item_id)
            if maximum is None:
                raise UnsupportedShopItemError('item grant format has not been enabled for this product')
            # Include shop ID: the three page coordinates collide across shops.
            first, second, pos = quoted.row.offer_key
            offer_id = (self.table.shop_id << 24) | (first << 16) | (second << 8) | pos
            offer = ShopOffer(
                offer_id=offer_id, item_id=quoted.item_id,
                currency=Currency.NAMES[quoted.currency], unit_price=quoted.unit_price,
                grant_quantity=1, max_stack=maximum, bound=quoted.row.need_bind == 1,
                duration_seconds=quoted.duration_seconds,
            )
            lines.append(CheckoutLine(offer, quoted.line.count))
        return CheckoutPlan(tuple(lines), quote)
