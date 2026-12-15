"""MyHero currency / wallet balance protocol codec (family ``0x15``).

Pure-data module (stdlib only, zero file, network, or database I/O). Every wire
offset, width, endianness, event ID, and signedness risk below is independently
and statically verified against the legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_money_protocol.py``.

Verified client dispatch chain
------------------------------
1. ``NetWorkService`` (``0x100d2a7b..0x100d2a87``, table ``0x100d2c9c[0x15]`` ->
   ``0x100d2bc2``) dispatches family ``0x15`` as internal event ``0x0c77``.
2. ``MainLogicService`` (registered at ``0x1001fe86``, handled at
   ``0x100232ec`` -> ``0x100236e4``) forwards ``0x0c77`` to the active
   ``GameProcedure`` object's ``vtable + 0x34``.
3. All 8 ``GameProcedure`` / ``GamePro_*`` vtables (base, Login, CharCreate,
   CharSelect, Hall, Square, PrepareRoom, Main) share the identical slot
   ``+0x34 = 0x100835e0`` with zero overrides.

Verified wire layouts (all multi-byte integers unsigned 32-bit little-endian)
-----------------------------------------------------------------------------
The client handler ``0x100835e0`` switches on ``wire[1]`` (``0..6``, table
``0x10083710``) and performs **no payload length check**; this codec enforces
exact frame lengths.

- Combined balance snapshot (S2C ``0x15/0x03``, exact 14 bytes, ``0x100836ac``):
    - ``[0x00]``       u8      family = ``0x15``
    - ``[0x01]``       u8      command = ``0x03``
    - ``[0x02..0x05]`` u32 LE  ``unbind`` -> singleton ``+0x00`` -> event ``0x553``
    - ``[0x06..0x09]`` u32 LE  ``bind``   -> singleton ``+0x04`` -> event ``0x554``
    - ``[0x0a..0x0d]`` u32 LE  ``cash``   -> singleton ``+0x08`` -> event ``0x555``

  **Wire-order warning**: ``15 03`` carries ``(unbind, bind, cash)``, which is
  the reverse of ``WalletBalance(char_id, cash, bind, unbind)`` and the
  left-to-right ``Backpack.layout`` display order (``Cash`` gold/star left,
  ``BindMoney`` blue stone middle, ``UnbindMoney`` diamond right).
  ``encode_money_snapshot`` therefore uses keyword-only arguments
  ``(*, cash, bind, unbind)`` to prevent positional swaps.

- Closed single-currency updates (S2C ``0x15/0x00..0x02``, exact 6 bytes):
    - ``0x15/0x00`` (``0x1008363e``): ``15 00 <u32_le unbind>`` -> ``+0x00``, ``0x553``
    - ``0x15/0x01`` (``0x10083662``): ``15 01 <u32_le bind>``   -> ``+0x04``, ``0x554``
    - ``0x15/0x02`` (``0x10083687``): ``15 02 <u32_le cash>``   -> ``+0x08``, ``0x555``

Commands ``0x04..0x06`` (``0x100835f9``, ``0x10083610``, ``0x10083627``) read a
single ``u8`` and call UI notice helper ``0x1003d9e0``; they are outside
balance-snapshot scope and are intentionally not encoded or decoded here.

Signed 32-bit UI display caveat
-------------------------------
This codec faithfully accepts and encodes the full wire ``u32`` range
``0..0xFFFFFFFF``. However, static verification proves that **both** client Lua
read paths interpret the 32-bit value as **signed int32**:

1. ``UIManager::OnEvent`` (``0x1011716d`` -> ``0x1011c654``) formats events
   ``0x553``/``0x554``/``0x555`` with UTF-16LE ``L"EventParm = { m_nIntValue=%d; };"``
   (``0x1086ddd0``) via ``_vsnwprintf_s``.
2. Lua ``GetMoney(eMoneyType)`` (``0x10084d80``) pushes the singleton dword via
   signed ``fild dword ptr [esp + 4]`` (``0x10084e11``).

Any balance ``>= 0x80000000`` (``2,147,483,648``) will display as negative in
UI textboxes and break Lua affordability checks. Server wallet policy should cap
balances at ``SAFE_DISPLAY_MAX_INT32 = 0x7FFFFFFF`` (``2,147,483,647``) or lower.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MONEY_FAMILY = 0x15

CMD_SET_UNBIND = 0x00
CMD_SET_BIND = 0x01
CMD_SET_CASH = 0x02
CMD_SNAPSHOT = 0x03

SINGLE_MONEY_LENGTH = 6
MONEY_SNAPSHOT_LENGTH = 14

MIN_WIRE_U32 = 0
MAX_WIRE_U32 = 0xFFFFFFFF

#: Highest non-negative value under client signed ``%d`` (0x1086ddd0) and ``fild`` (0x10084e11).
#: Exposed for server wallet policy; this wire codec remains faithful to full u32.
SAFE_DISPLAY_MAX_INT32 = 0x7FFFFFFF

_SNAPSHOT_STRUCT = struct.Struct("<BBIII")
_SINGLE_STRUCT = struct.Struct("<BBI")

_CURRENCY_TO_CMD: dict[str, int] = {
    "unbind": CMD_SET_UNBIND,
    "bind": CMD_SET_BIND,
    "cash": CMD_SET_CASH,
}
_CMD_TO_CURRENCY: dict[int, str] = {
    CMD_SET_UNBIND: "unbind",
    CMD_SET_BIND: "bind",
    CMD_SET_CASH: "cash",
}


class MoneyCodecError(ValueError):
    """Raised when a money frame or currency amount is invalid."""


def _as_bytes(payload: object, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise MoneyCodecError(
            f"{label} must be bytes-like, got {type(payload).__name__}"
        )
    return bytes(payload)


def _check_u32(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MoneyCodecError(
            f"{name} must be an int (bool is not allowed), got {type(value).__name__}"
        )
    if not MIN_WIRE_U32 <= value <= MAX_WIRE_U32:
        raise MoneyCodecError(
            f"{name} must be in {MIN_WIRE_U32}..{MAX_WIRE_U32}, got {value}"
        )
    return value


@dataclass(frozen=True, slots=True)
class MoneySnapshot:
    """Combined S2C ``0x15/0x03`` wallet balance snapshot.

    Field names match ``server.myhero_wallets.WalletBalance``:
      - ``cash``:   gold / star (``ege_Money_Refresh_Cash`` / ``0x555``, wire ``[10:14]``)
      - ``bind``:   blue stone  (``ege_Money_Refresh_Bind`` / ``0x554``, wire ``[6:10]``)
      - ``unbind``: diamond     (``ege_Money_Refresh_Unbind`` / ``0x553``, wire ``[2:6]``)
    """

    cash: int
    bind: int
    unbind: int

    def __post_init__(self) -> None:
        _check_u32(self.cash, "cash")
        _check_u32(self.bind, "bind")
        _check_u32(self.unbind, "unbind")

    def to_dict(self) -> dict[str, int]:
        return {
            "family": MONEY_FAMILY,
            "command": CMD_SNAPSHOT,
            "cash": self.cash,
            "bind": self.bind,
            "unbind": self.unbind,
        }


def encode_money_snapshot(*, cash: int, bind: int, unbind: int) -> bytes:
    """Encode S2C ``0x15/0x03`` combined balance snapshot (exact 14 bytes).

    Wire layout (verified at ``0x100836ac``):
      ``15 03 <u32_le unbind>@2 <u32_le bind>@6 <u32_le cash>@10``
    """
    c = _check_u32(cash, "cash")
    b = _check_u32(bind, "bind")
    u = _check_u32(unbind, "unbind")
    return _SNAPSHOT_STRUCT.pack(MONEY_FAMILY, CMD_SNAPSHOT, u, b, c)


def decode_money_snapshot(payload: bytes) -> MoneySnapshot:
    """Decode S2C ``0x15/0x03`` combined balance snapshot (strict 14 bytes)."""
    data = _as_bytes(payload, label="payload")
    if len(data) != MONEY_SNAPSHOT_LENGTH:
        raise MoneyCodecError(
            f"money snapshot must be exactly {MONEY_SNAPSHOT_LENGTH} bytes, got {len(data)}"
        )
    family, cmd, unbind, bind, cash = _SNAPSHOT_STRUCT.unpack(data)
    if family != MONEY_FAMILY:
        raise MoneyCodecError(
            f"money snapshot family must be 0x{MONEY_FAMILY:02x}, got 0x{family:02x}"
        )
    if cmd != CMD_SNAPSHOT:
        raise MoneyCodecError(
            f"money snapshot command must be 0x{CMD_SNAPSHOT:02x}, got 0x{cmd:02x}"
        )
    return MoneySnapshot(cash=cash, bind=bind, unbind=unbind)


@dataclass(frozen=True, slots=True)
class SingleMoneyUpdate:
    """Closed single-currency S2C ``0x15/0x00..0x02`` frame (exact 6 bytes)."""

    currency: str
    amount: int
    command: int

    def __post_init__(self) -> None:
        if not isinstance(self.currency, str) or self.currency not in _CURRENCY_TO_CMD:
            raise MoneyCodecError(
                f"currency must be one of {tuple(_CURRENCY_TO_CMD)}, got {self.currency!r}"
            )
        if isinstance(self.command, bool) or not isinstance(self.command, int):
            raise MoneyCodecError(
                f"command must be an int, got {type(self.command).__name__}"
            )
        expected_cmd = _CURRENCY_TO_CMD[self.currency]
        if self.command != expected_cmd:
            raise MoneyCodecError(
                f"currency {self.currency!r} requires command 0x{expected_cmd:02x}, "
                f"got 0x{self.command:02x}"
            )
        _check_u32(self.amount, self.currency)

    def to_dict(self) -> dict[str, int | str]:
        return {
            "family": MONEY_FAMILY,
            "command": self.command,
            "currency": self.currency,
            "amount": self.amount,
        }


def encode_single_money(currency: str, amount: int) -> bytes:
    """Encode a closed 6-byte single-currency S2C frame (``0x15/0x00..0x02``).

    - ``"unbind"`` -> ``15 00 <u32_le amount>`` (``0x1008363e``, event ``0x553``)
    - ``"bind"``   -> ``15 01 <u32_le amount>`` (``0x10083662``, event ``0x554``)
    - ``"cash"``   -> ``15 02 <u32_le amount>`` (``0x10083687``, event ``0x555``)
    """
    if not isinstance(currency, str) or currency not in _CURRENCY_TO_CMD:
        raise MoneyCodecError(
            f"currency must be one of {tuple(_CURRENCY_TO_CMD)}, got {currency!r}"
        )
    cmd = _CURRENCY_TO_CMD[currency]
    val = _check_u32(amount, currency)
    return _SINGLE_STRUCT.pack(MONEY_FAMILY, cmd, val)


def decode_single_money(payload: bytes) -> SingleMoneyUpdate:
    """Decode a closed 6-byte single-currency S2C frame (``0x15/0x00..0x02``)."""
    data = _as_bytes(payload, label="payload")
    if len(data) != SINGLE_MONEY_LENGTH:
        raise MoneyCodecError(
            f"single-currency money frame must be exactly {SINGLE_MONEY_LENGTH} bytes, "
            f"got {len(data)}"
        )
    family, cmd, amount = _SINGLE_STRUCT.unpack(data)
    if family != MONEY_FAMILY:
        raise MoneyCodecError(
            f"money frame family must be 0x{MONEY_FAMILY:02x}, got 0x{family:02x}"
        )
    currency = _CMD_TO_CURRENCY.get(cmd)
    if currency is None:
        raise MoneyCodecError(
            f"unsupported single-currency command 0x{cmd:02x}; only 0x00..0x02 are closed"
        )
    return SingleMoneyUpdate(currency=currency, amount=amount, command=cmd)
