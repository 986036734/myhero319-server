"""MyHero shop / cart-purchase protocol codec (family ``0x06`` cmd ``0x1b``).

Pure-data module (stdlib only, zero file, network, or database I/O). Every wire
offset, width, endianness, dispatch anchor, and jump-table case below is
statically verified against the legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_shop_protocol.py`` and
cross-checked against three real client captures.

Verified dispatch chain
-----------------------
1. ``NetWorkService`` family table ``0x100d2c9c[0x06]`` -> ``0x100d2ba6`` ->
   ``push 0x0c76`` -> raises internal event ``0x0c76``.
2. ``MainLogicService`` event switch ``0x100232ec`` (index table ``0x10025a24``,
   jump table ``0x100259dc``) routes ``0x0c76`` -> ``0x100236cb`` ->
   active ``GameProcedure`` object's ``vtable + 0x30``.
3. All 8 ``GameProcedure`` / ``GamePro_*`` vtables (base, CharCreate,
   CharSelect, Login, Hall, Square, PrepareRoom, Main) share the identical slot
   ``+0x30 = 0x10082fc0`` with zero overrides.
4. ``0x10082fc0`` switches on ``wire[1]`` via index table ``0x100835a4`` and
   jump table ``0x10083548`` for commands ``0x01..0x32``.

Family ``0x06`` is the **package / item** family, not a "shop" family: its
implemented commands raise the backpack events registered in the same binary
(``ege_Package_Clear`` = ``0x528``, ``ege_Package_Create`` = ``0x529``,
``ege_Package_AddOneItem`` = ``0x52a``, ``ege_Package_UpdateOneItem`` = ``0x52b``,
``ege_Package_DelOneItem`` = ``0x52c``). ``Shop.lua`` (rid ``3716``) is pure UI:
it only raises ``ege_UI_*`` events and never touches the socket, so the shop
request is assembled by native code.

**There is no shop success/failure S2C command.** In the ``0x10082fc0`` switch
both ``0x1b`` and ``0x1c`` resolve to the *default* case ``0x1008352e`` (ignore),
so a ``06 1b`` or ``06 1c`` frame sent by the server raises no event and shows
no UI feedback. Any "reply ``06 1c`` and call it a success" implementation is
therefore indistinguishable from silence on the client. Purchase feedback can
only reach the player through already-closed frames: the money family ``0x15``
(see ``server.myhero_money_codec``) and the package events above, whose wire
layouts are still unclosed (reported as a gap, not fabricated here).

Verified C2S wire layout (exact, no padding)
-------------------------------------------
- Cart purchase request (C2S ``0x06/0x1b``, ``5 + 10 * count`` bytes):
    - ``[0x00]``       u8      family = ``0x06``
    - ``[0x01]``       u8      command = ``0x1b``
    - ``[0x02]``       u8      operation = ``0x01`` (only observed value)
    - ``[0x03..0x04]`` u16 LE  cart line count ``n``
    - ``n`` x 10-byte line, starting at ``0x05``:
        - ``+0``  u8      ``first_page_id``   (``ShopItem.tbl32.firstPageID``)
        - ``+1``  u8      ``second_page_id``  (``ShopItem.tbl32.secondPageID``)
        - ``+2``  u8      ``pos``             (``ShopItem.tbl32.pos``)
        - ``+3``  u16 LE  ``count`` (quantity; always ``1`` in captures)
        - ``+5``  u32 LE  ``duration_seconds`` (``0`` = permanent, ``604800`` =
          7 days, ``1296000`` = 15 days, ``2592000`` = 30 days)
        - ``+9``  u8      ``currency`` (``eMoneyType_*`` id, see
          :class:`Currency`)

The client sends **no price and no item id**. ``(first_page_id, second_page_id,
pos)`` is the ``ShopItem.tbl32`` primary key; ``itemBaseID`` and the money cost
must be taken from that server-side table, so there is no client quote to trust.

Real captures (``artifacts/runtime/myhero_gateway.player_data_20261128_213820366.stderr.log``)
----------------------------------------------------------------------------------------------
- ``061b010000`` (5B): operation ``0x01``, ``count = 0`` (cart emptied/queried).
- ``061b010100 020103 0100 803a0900 02`` (15B, sent twice):
  ``first_page 2, second_page 1, pos 3``, ``count = 1``,
  ``duration = 604800``, ``currency = 2`` -> ``ShopItem.tbl32`` row
  ``ID=1, firstPageID=2, secondPageID=1, pos=3`` -> ``itemBaseID = 18006``,
  ``price = "2-300-604800;2-450-1296000;2-600-2592000"``.
- ``061b010400 ...`` (45B, 4 lines): ``(0,1,1) (0,2,1) (0,4,1) (0,3,1)``, each
  ``count = 1``, ``duration = 604800``, ``currency = 2`` -> the four
  ``secondPageID = 1..4`` page-head rows (``itemBaseID`` ``10054``, ``10053``,
  ``10055``, ``10056``).

The line order (``1,2,4,3``) is the cart slot order, not the page order, which
is why the cart is modelled as an ordered sequence and never re-sorted.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Final, Iterable, Mapping, Sequence

SHOP_FAMILY: Final[int] = 0x06
CMD_CART_PURCHASE: Final[int] = 0x1B

#: ``wire[2]`` proven operations in EngineCore.dll:
#: ``0x01`` cart checkout (``0x10062120``) and ``0x02`` direct single-item buy (``0x10060244``).
OP_CART_PURCHASE: Final[int] = 0x01
OP_DIRECT_PURCHASE: Final[int] = 0x02
SUPPORTED_OPERATIONS: Final[frozenset[int]] = frozenset({OP_CART_PURCHASE, OP_DIRECT_PURCHASE})

HEADER_SIZE: Final[int] = 5
CART_LINE_SIZE: Final[int] = 10
MAX_CART_LINES: Final[int] = 0xFFFF

#: Family ``0x06`` S2C commands that the client switch (``0x10082fc0``) routes
#: to the default ignore case. Sending any of them is a silent no-op.
S2C_UNHANDLED_COMMANDS: Final[frozenset[int]] = frozenset({0x1B, 0x1C})

_HEADER_STRUCT = struct.Struct("<BBBH")
_LINE_STRUCT = struct.Struct("<BBBHIB")


class ShopCodecError(ValueError):
    """Raised when a shop frame, cart line, or table lookup is invalid."""


class Currency:
    """``eMoneyType_*`` ids, verified from the client's ``RegisterGlobalInt`` calls.

    Only three ids exist and they are **1-based**:
    ``eMoneyType_BlueStone`` = ``1`` (``0x100fcaf3``),
    ``eMoneyType_Diamond`` = ``2`` (``0x100fcb3b``) and
    ``eMoneyType_Star`` = ``3`` (``0x100fcb83``). ``Shop.lua``'s
    ``Shop_GetMoneyIcon`` table (``{1=youxidaibi, 2=youxidaibi, 3=youxibi}``)
    agrees: ``3`` is the plain game coin, ``1``/``2`` the premium tokens.
    """

    BIND: Final[int] = 1
    UNBIND: Final[int] = 2
    CASH: Final[int] = 3

    NAMES: Final[Mapping[int, str]] = {1: "bind", 2: "unbind", 3: "cash"}


#: Duration values the shop tables actually offer (``price`` field 3rd column).
DURATION_PERMANENT: Final[int] = 0
DURATION_7_DAYS: Final[int] = 604800
DURATION_15_DAYS: Final[int] = 1296000
DURATION_30_DAYS: Final[int] = 2592000


def _as_bytes(payload: object, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ShopCodecError(f"{label} must be bytes-like, got {type(payload).__name__}")
    return bytes(payload)


def _check_u8(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShopCodecError(f"{name} must be an int (bool is not allowed), got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise ShopCodecError(f"{name} must be in 0..255, got {value}")
    return value


def _check_u16(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShopCodecError(f"{name} must be an int (bool is not allowed), got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise ShopCodecError(f"{name} must be in 0..65535, got {value}")
    return value


def _check_u32(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShopCodecError(f"{name} must be an int (bool is not allowed), got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise ShopCodecError(f"{name} must be in 0..4294967295, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class CartLine:
    """One 10-byte cart line of C2S ``0x06/0x1b``.

    ``first_page_id`` / ``second_page_id`` / ``pos`` are the ``ShopItem.tbl32``
    primary key. ``count`` is a quantity, not a price: the client never sends a
    price, so a captured frame cannot be used as a price claim.
    """

    first_page_id: int
    second_page_id: int
    pos: int
    count: int
    duration_seconds: int
    currency: int

    def __post_init__(self) -> None:
        _check_u8(self.first_page_id, "first_page_id")
        _check_u8(self.second_page_id, "second_page_id")
        _check_u8(self.pos, "pos")
        _check_u16(self.count, "count")
        _check_u32(self.duration_seconds, "duration_seconds")
        _check_u8(self.currency, "currency")
        if self.count == 0:
            raise ShopCodecError("count must be >= 1; a zero-quantity cart line is not sent by the client")
        if self.currency not in Currency.NAMES:
            raise ShopCodecError(
                f"currency must be one of {tuple(sorted(Currency.NAMES))}, got {self.currency}"
            )

    @property
    def offer_key(self) -> tuple[int, int, int]:
        return (self.first_page_id, self.second_page_id, self.pos)

    def to_dict(self) -> dict[str, int | str]:
        return {
            "first_page_id": self.first_page_id,
            "second_page_id": self.second_page_id,
            "pos": self.pos,
            "count": self.count,
            "duration_seconds": self.duration_seconds,
            "currency": self.currency,
            "currency_name": Currency.NAMES[self.currency],
        }


@dataclass(frozen=True, slots=True)
class CartPurchase:
    """Decoded C2S ``0x06/0x1b`` cart-purchase request."""

    operation: int
    lines: tuple[CartLine, ...]

    def __post_init__(self) -> None:
        _check_u8(self.operation, "operation")
        if self.operation not in SUPPORTED_OPERATIONS:
            raise ShopCodecError(
                f"unsupported operation 0x{self.operation:02x}; "
                f"only 0x{OP_CART_PURCHASE:02x} and 0x{OP_DIRECT_PURCHASE:02x} are closed"
            )
        for line in self.lines:
            if not isinstance(line, CartLine):
                raise ShopCodecError(f"lines must be CartLine, got {type(line).__name__}")

    def to_dict(self) -> dict[str, object]:
        return {
            "family": SHOP_FAMILY,
            "command": CMD_CART_PURCHASE,
            "operation": self.operation,
            "line_count": len(self.lines),
            "lines": [line.to_dict() for line in self.lines],
        }


def encode_cart_purchase(lines: Iterable[CartLine], *, operation: int = OP_CART_PURCHASE) -> bytes:
    """Encode C2S ``0x06/0x1b`` (``5 + 10 * len(lines)`` bytes).

    Operations ``0x01`` (cart checkout) and ``0x02`` (direct single-item buy,
    proven at ``0x10060244``) share the exact same 10-byte line layout;
    other ``wire[2]`` values are refused rather than guessed.
    """
    op = _check_u8(operation, "operation")
    if op not in SUPPORTED_OPERATIONS:
        raise ShopCodecError(
            f"unsupported operation 0x{op:02x}; "
            f"only 0x{OP_CART_PURCHASE:02x} and 0x{OP_DIRECT_PURCHASE:02x} are closed"
        )
    items = tuple(lines)
    if len(items) > MAX_CART_LINES:
        raise ShopCodecError(f"at most {MAX_CART_LINES} cart lines fit the u16 count")
    out = bytearray(_HEADER_STRUCT.pack(SHOP_FAMILY, CMD_CART_PURCHASE, op, len(items)))
    for line in items:
        if not isinstance(line, CartLine):
            raise ShopCodecError(f"lines must be CartLine, got {type(line).__name__}")
        out += _LINE_STRUCT.pack(
            line.first_page_id,
            line.second_page_id,
            line.pos,
            line.count,
            line.duration_seconds,
            line.currency,
        )
    return bytes(out)


def decode_cart_purchase(payload: bytes) -> CartPurchase:
    """Decode C2S ``0x06/0x1b`` strictly; unknown trailing bytes are rejected."""
    data = _as_bytes(payload)
    if len(data) < HEADER_SIZE:
        raise ShopCodecError(f"cart purchase must be at least {HEADER_SIZE} bytes, got {len(data)}")
    family, command, operation, count = _HEADER_STRUCT.unpack_from(data, 0)
    if family != SHOP_FAMILY:
        raise ShopCodecError(f"family must be 0x{SHOP_FAMILY:02x}, got 0x{family:02x}")
    if command != CMD_CART_PURCHASE:
        raise ShopCodecError(f"command must be 0x{CMD_CART_PURCHASE:02x}, got 0x{command:02x}")
    if operation not in SUPPORTED_OPERATIONS:
        raise ShopCodecError(
            f"unsupported operation 0x{operation:02x}; "
            f"only 0x{OP_CART_PURCHASE:02x} and 0x{OP_DIRECT_PURCHASE:02x} are closed"
        )
    expected = HEADER_SIZE + CART_LINE_SIZE * count
    if len(data) != expected:
        raise ShopCodecError(
            f"declared {count} cart line(s) require exactly {expected} bytes, got {len(data)}"
        )
    lines = []
    for index in range(count):
        offset = HEADER_SIZE + index * CART_LINE_SIZE
        first, second, pos, quantity, duration, currency = _LINE_STRUCT.unpack_from(data, offset)
        lines.append(
            CartLine(
                first_page_id=first,
                second_page_id=second,
                pos=pos,
                count=quantity,
                duration_seconds=duration,
                currency=currency,
            )
        )
    return CartPurchase(operation=operation, lines=tuple(lines))


@dataclass(frozen=True, slots=True)
class PriceOption:
    """One ``currency-price-duration`` triple of ``ShopItem.tbl32.price``.

    The field is a string like ``"2-500-604800;2-750-1296000"``: the first
    number is the ``eMoneyType_*`` currency id, the second the money cost, the
    third the granted duration in seconds (``0`` = permanent).
    """

    currency: int
    price: int
    duration_seconds: int

    def __post_init__(self) -> None:
        _check_u8(self.currency, "currency")
        _check_u32(self.price, "price")
        _check_u32(self.duration_seconds, "duration_seconds")

    def to_dict(self) -> dict[str, int | str]:
        return {
            "currency": self.currency,
            "currency_name": Currency.NAMES.get(self.currency, f"unknown_{self.currency}"),
            "price": self.price,
            "duration_seconds": self.duration_seconds,
        }


def parse_price_field(text: str) -> tuple[PriceOption, ...]:
    """Parse ``ShopItem.tbl32.price`` (``"cur-price-duration;cur-price-duration"``)."""
    if not isinstance(text, str):
        raise ShopCodecError(f"price field must be str, got {type(text).__name__}")
    options: list[PriceOption] = []
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split("-")
        if len(parts) != 3:
            raise ShopCodecError(f"price triple {chunk!r} is not 'currency-price-duration'")
        try:
            currency, price, duration = (int(part) for part in parts)
        except ValueError as exc:  # pragma: no cover - defensive
            raise ShopCodecError(f"price triple {chunk!r} is not numeric") from exc
        options.append(PriceOption(currency=currency, price=price, duration_seconds=duration))
    if not options:
        raise ShopCodecError("price field declares no options")
    return tuple(options)


@dataclass(frozen=True, slots=True)
class ShopItemRow:
    """One row of ``ShopItem.tbl32`` (158 rows in the shipped table)."""

    shop_id: int
    first_page_id: int
    second_page_id: int
    pos: int
    item_base_id: int
    prices: tuple[PriceOption, ...]
    need_bind: int
    icon_cover: str = ""

    def __post_init__(self) -> None:
        _check_u32(self.shop_id, "shop_id")
        _check_u8(self.first_page_id, "first_page_id")
        _check_u8(self.second_page_id, "second_page_id")
        _check_u8(self.pos, "pos")
        _check_u16(self.item_base_id, "item_base_id")
        if not self.prices:
            raise ShopCodecError("prices must not be empty")

    @classmethod
    def from_table_row(cls, row: Mapping[str, object]) -> "ShopItemRow":
        try:
            return cls(
                shop_id=int(row["ID"]),  # type: ignore[arg-type]
                first_page_id=int(row["firstPageID"]),  # type: ignore[arg-type]
                second_page_id=int(row["secondPageID"]),  # type: ignore[arg-type]
                pos=int(row["pos"]),  # type: ignore[arg-type]
                item_base_id=int(row["itemBaseID"]),  # type: ignore[arg-type]
                prices=parse_price_field(str(row["price"])),
                need_bind=int(row["needBind"]),  # type: ignore[arg-type]
                icon_cover=str(row.get("strIconCover") or ""),
            )
        except KeyError as exc:
            raise ShopCodecError(f"ShopItem row is missing column {exc.args[0]!r}") from exc

    @property
    def offer_key(self) -> tuple[int, int, int]:
        return (self.first_page_id, self.second_page_id, self.pos)

    def option_for(self, *, currency: int, duration_seconds: int) -> PriceOption:
        for option in self.prices:
            if option.currency == currency and option.duration_seconds == duration_seconds:
                return option
        offered = ", ".join(
            f"{option.currency}/{option.duration_seconds}s" for option in self.prices
        )
        raise ShopCodecError(
            f"offer {self.offer_key} does not sell currency {currency} for "
            f"{duration_seconds}s; offered: {offered}"
        )


class ShopItemTable:
    """Immutable ``ShopItem.tbl32`` view keyed by ``(first_page_id, second_page_id, pos)``.

    The table's own key is ``(ID, firstPageID, secondPageID, pos)`` and five
    offers collide across shop ``ID=1`` and ``ID=2`` (``(1,1,pos)`` for
    ``pos 1..5``), so a view is always scoped to one shop. The wire carries no
    shop id, which is only safe because the client opens the main shop
    (``eShopType_Main``, ``ShopItem.ID = 1``) from ``Shop.lua``.
    """

    __slots__ = ("_by_offer", "_rows", "_shop_id")

    def __init__(self, rows: Sequence[ShopItemRow], *, shop_id: int = 1) -> None:
        _check_u32(shop_id, "shop_id")
        by_offer: dict[tuple[int, int, int], ShopItemRow] = {}
        scoped: list[ShopItemRow] = []
        for row in rows:
            if row.shop_id != shop_id:
                continue
            if row.offer_key in by_offer:
                raise ShopCodecError(
                    f"duplicate ShopItem offer key {row.offer_key} inside shop {shop_id}"
                )
            by_offer[row.offer_key] = row
            scoped.append(row)
        if not scoped:
            raise ShopCodecError(f"ShopItem.tbl32 has no rows for shop {shop_id}")
        self._rows = tuple(scoped)
        self._by_offer = by_offer
        self._shop_id = shop_id

    @classmethod
    def from_tblx_rows(
        cls, rows: Iterable[Mapping[str, object]], *, shop_id: int = 1
    ) -> "ShopItemTable":
        return cls(tuple(ShopItemRow.from_table_row(row) for row in rows), shop_id=shop_id)

    def __len__(self) -> int:
        return len(self._rows)

    @property
    def rows(self) -> tuple[ShopItemRow, ...]:
        return self._rows

    @property
    def shop_id(self) -> int:
        return self._shop_id

    def get(self, first_page_id: int, second_page_id: int, pos: int) -> ShopItemRow:
        try:
            return self._by_offer[(first_page_id, second_page_id, pos)]
        except KeyError as exc:
            raise ShopCodecError(
                f"no ShopItem.tbl32 row for offer {(first_page_id, second_page_id, pos)} "
                f"in shop {self._shop_id}"
            ) from exc


@dataclass(frozen=True, slots=True)
class QuotedLine:
    """Authoritative, server-side resolution of one cart line."""

    line: CartLine
    row: ShopItemRow
    option: PriceOption

    @property
    def item_id(self) -> int:
        return self.row.item_base_id

    @property
    def unit_price(self) -> int:
        return self.option.price

    @property
    def total_price(self) -> int:
        return self.option.price * self.line.count

    @property
    def duration_seconds(self) -> int:
        return self.option.duration_seconds

    @property
    def currency(self) -> int:
        return self.option.currency

    def to_dict(self) -> dict[str, object]:
        return {
            "offer_key": list(self.row.offer_key),
            "shop_id": self.row.shop_id,
            "item_id": self.item_id,
            "count": self.line.count,
            "currency": self.currency,
            "currency_name": Currency.NAMES.get(self.currency, f"unknown_{self.currency}"),
            "unit_price": self.unit_price,
            "total_price": self.total_price,
            "duration_seconds": self.duration_seconds,
            "bound": self.row.need_bind == 1,
        }


@dataclass(frozen=True, slots=True)
class Quote:
    """Result of :func:`quote_cart_purchase`."""

    purchase: CartPurchase
    lines: tuple[QuotedLine, ...] = field(default_factory=tuple)

    @property
    def total_by_currency(self) -> dict[int, int]:
        totals: dict[int, int] = {}
        for quoted in self.lines:
            totals[quoted.currency] = totals.get(quoted.currency, 0) + quoted.total_price
        return totals

    def to_dict(self) -> dict[str, object]:
        return {
            "operation": self.purchase.operation,
            "lines": [quoted.to_dict() for quoted in self.lines],
            "total_by_currency": {
                Currency.NAMES.get(cur, f"unknown_{cur}"): total
                for cur, total in self.total_by_currency.items()
            },
        }


def quote_cart_purchase(purchase: CartPurchase, table: ShopItemTable) -> Quote:
    """Resolve every cart line against ``ShopItem.tbl32``.

    The client's ``duration_seconds`` and ``currency`` select a row's price
    option; both are validated against the table, so a client cannot invent a
    cheap option. ``count`` is taken from the wire, ``itemBaseID`` and money cost
    only from the table.
    """
    if not isinstance(purchase, CartPurchase):
        raise ShopCodecError(f"purchase must be CartPurchase, got {type(purchase).__name__}")
    if not isinstance(table, ShopItemTable):
        raise ShopCodecError(f"table must be ShopItemTable, got {type(table).__name__}")
    quoted: list[QuotedLine] = []
    seen: dict[tuple[int, int, int], int] = {}
    for line in purchase.lines:
        row = table.get(line.first_page_id, line.second_page_id, line.pos)
        option = row.option_for(currency=line.currency, duration_seconds=line.duration_seconds)
        if line.offer_key in seen:
            raise ShopCodecError(
                f"offer {line.offer_key} appears twice in one cart; the client de-duplicates"
            )
        seen[line.offer_key] = line.count
        quoted.append(QuotedLine(line=line, row=row, option=option))
    return Quote(purchase=purchase, lines=tuple(quoted))


def is_client_handled_s2c(command: int) -> bool:
    """``False`` for every ``0x06`` command the client ignores.

    ``0x1b`` and ``0x1c`` (and the other unhandled commands) fall through
    ``0x10082fc0`` to the default case ``0x1008352e``: no event, no UI. Do not
    send them as a purchase reply.
    """
    return _check_u8(command, "command") not in S2C_UNHANDLED_COMMANDS


def preserve_unknown_frame(payload: bytes) -> bytes:
    """Return an unrecognised frame verbatim (unknown fields are never rewritten)."""
    return _as_bytes(payload)
