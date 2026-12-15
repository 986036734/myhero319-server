"""MyHero daily login sign-in wire protocol codec and table catalog.

Pure-data module (stdlib + sibling codec imports only; zero file, network, or
database I/O). Reuses ``QueryDailySignRequest`` (``07/60``) and
``DailySignStateResponse`` (``07/62``) from ``myhero_postauth_codec``,
``encode_money_snapshot`` (``15/03``) from ``myhero_money_codec``, and
``build_purchase_grant_frames`` (``06/02``) from ``myhero_inventory_codec``.

Every new wire offset, width, endianness, jump-table case, Lua binding, and
table/UI consumer path below is statically verified against ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_signin_protocol.py`` and
cross-checked against ``LoginSignReward.tbl32``, ``ItemBase.tbl32``,
``EveryDaySign.lua``, ``EveryDaySign_Btn.lua``, ``EveryDaySign.layout``, and
``MainOption.lua``.

Verified C2S -> S2C Daily Sign-In Chain
--------------------------------------
1. **Query state on Square entry**:
   - ``GamePro_Square::Enter`` (``0x100ae3f0`` -> ``0x100ae553``) invokes
     ``0x100ae790(0x109cbc98)``. If ``[0x109cbc98] == 0``, it emits
     ``C2S 07/60`` (:class:`QueryDailySignRequest`, 2B) via event ``0xc68``
     and sets ``[0x109cbc98] = 1``.
   - Return-to-login reset (``0x100c0649..0x100c065b``) clears
     ``0x109cbc98..0x109cbca1`` so re-login re-queries fresh state.
2. **State sync (``S2C 07/62``, 5B)**:
   - ``GamePro_Base::fam07`` (``0x100811b0``, inherited by ``Login``,
     ``CharSelect``, ``CharCreate``, ``Square``, ``Hall`` via ``0x100bacf0``
     and delegated by ``GamePro_Main`` default ``0x100b605b``) dispatches
     ``07/62`` at ``0x10081f5f``:
     - ``wire[2]`` (u8) -> ``[0x109cbc98 + 4]`` (``sign_days``, 1-based ``1..7``)
     - ``wire[3]`` (u8) -> ``[0x109cbc98 + 8]`` (``signed_today``, ``0`` or ``1``)
     - ``wire[4]`` (u8) -> ``[0x109cbc98 + 9]`` (``week_reward_can_get``, ``0`` or ``1``)
   - Each write invokes ``0x100aeb90(0x109cbc98)``, which loops ``day = 1..7``
     looking up ``ID = day`` in ``tableLoginSignReward`` (``LoginSignReward.tbl32``):
     - ``m_nSighed = 1`` if ``day < sign_days`` or (``day == sign_days`` and ``signed_today != 0``), else ``0``.
     - ``m_nCanSign = 1`` if ``day <= sign_days``, else ``0``.
     - Emits ``0x2d2a`` (``ege_SignReward_EveryDaySign_SetRewardInfo``) per day,
       ``0x2d30`` (``ege_SignReward_EveryDaySignBtn_ShowEffect``) with ``(signed_today == 0)``,
       and ``0x2d2b`` (``ege_SignReward_EveryDaySign_SetWeedRewardCanGet``) with ``week_reward_can_get``.
   - **Critical day-indexing invariant**: if ``sign_days == 0``, ``day <= 0``
     is false for all ``1..7`` and every sign button is disabled. Day-1
     eligible players must receive ``sign_days=1, signed_today=0``.
3. **Claim requests (exact 2B C2S, zero client-supplied amounts)**:
   - ``DailySign()`` Lua binding (``0x100808a6..0x100808c9`` -> ``0x10087400``)
     sends ``C2S 07/64`` (2B, :class:`DailySignRequest`).
   - ``GetWeekSignReward()`` Lua binding (``0x100808ce..0x100808f1`` -> ``0x10087460``)
     sends ``C2S 07/65`` (2B, :class:`GetWeekSignRewardRequest`).
4. **Reward grant & fly-icon effect packets**:
   - ``S2C 07/62`` refreshes sign-in UI state (``0x10081f5f``).
   - ``S2C 06/02`` (``AllItemData``) grants item instances into ``ePackageID_Main`` (1).
   - ``S2C 15/03`` (``MoneySnapshot``) syncs authoritative ``(unbind, bind, cash)``.
   - Reward fly-to-backpack effect (``0x2d2c`` ``ege_SignReward_EveryDaySign_RewardEffect``,
     handled in ``MainOption.lua``) is triggered with ``notice_type = 3`` by:
     - ``S2C 06/2f <u8 notice_type> <u16_le item_base_id>`` (5B, ``0x10083017 -> 0x1003d720``)
     - ``S2C 07/5e <u8 notice_type>`` (3B, ``0x10081215 -> 0x1003d880``, ``Program_Num_Exp``)
     - ``S2C 15/04 <u8 notice_type>`` (3B, ``0x100835f9 -> 0x1003d9e0(notice_type, 3)``, ``Program_Num_Stars`` / cash)
     - ``S2C 15/05 <u8 notice_type>`` (3B, ``0x10083610 -> 0x1003d9e0(notice_type, 1)``, ``Program_Num_Sapphire`` / bind)
     - ``S2C 15/06 <u8 notice_type>`` (3B, ``0x10083627 -> 0x1003d9e0(notice_type, 2)``, ``Program_Num_Diamond`` / unbind)

Unclosed / Earliest Unknown Points
----------------------------------
- ``GamePro_Base::fam07`` maps ``07/64`` and ``07/65`` to the default no-op
  ``0x10081fc2`` on S2C; no dedicated DailySign failure-code S2C packet exists
  in ``EngineCore.dll``. Rejected claims must not fabricate success or unverified
  error opcodes.
- ``LoginSignReward.tbl32`` rows ``10..17``, ``20..27``, ``30..37`` duplicate
  ``0..7`` and have no reader in ``EngineCore.dll`` (``0x100aeb90`` queries ``1..7``;
  ``ID=0`` holds the 7-day gift pack ``9994-1-1-0;``).
- ``UserReward.tbl32`` (18 rows, consumed at ``0x100262b0``) is a separate
  level-reward table and is intentionally outside daily sign-in Phase 1.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import ClassVar, Final, Iterable, Mapping, Sequence, Tuple, Union

try:
    from server.myhero_inventory_codec import (
        DEFAULT_MAIN_BAG_CAPACITY,
        INVENTORY_FAMILY,
        StorageInventoryItemLike,
        build_purchase_grant_frames,
    )
    from server.myhero_money_codec import (
        MONEY_FAMILY,
        SAFE_DISPLAY_MAX_INT32,
        encode_money_snapshot,
    )
    from server.myhero_postauth_codec import (
        DailySignStateResponse,
        PacketDirection,
        ProtocolDecodeError,
        ProtocolEncodeError,
        QueryDailySignRequest,
    )
except ModuleNotFoundError:
    from myhero_inventory_codec import (
        DEFAULT_MAIN_BAG_CAPACITY,
        INVENTORY_FAMILY,
        StorageInventoryItemLike,
        build_purchase_grant_frames,
    )
    from myhero_money_codec import (
        MONEY_FAMILY,
        SAFE_DISPLAY_MAX_INT32,
        encode_money_snapshot,
    )
    from myhero_postauth_codec import (
        DailySignStateResponse,
        PacketDirection,
        ProtocolDecodeError,
        ProtocolEncodeError,
        QueryDailySignRequest,
    )


USER_DATA_FAMILY: Final[int] = 0x07

CMD_QUERY_DAILY_SIGN: Final[int] = QueryDailySignRequest.COMMAND  # 0x60
CMD_DAILY_SIGN_STATE: Final[int] = DailySignStateResponse.COMMAND  # 0x62
CMD_DAILY_SIGN_CLAIM: Final[int] = 0x64
CMD_WEEK_SIGN_REWARD_CLAIM: Final[int] = 0x65
CMD_S2C_EXP_REWARD_EFFECT: Final[int] = 0x5E

CMD_S2C_ITEM_REWARD_EFFECT: Final[int] = 0x2F  # family 0x06

CMD_S2C_STAR_REWARD_EFFECT: Final[int] = 0x04    # family 0x15 -> money_type=3 (cash)
CMD_S2C_BIND_REWARD_EFFECT: Final[int] = 0x05    # family 0x15 -> money_type=1 (bind)
CMD_S2C_UNBIND_REWARD_EFFECT: Final[int] = 0x06  # family 0x15 -> money_type=2 (unbind)

REWARD_EFFECT_NOTICE_GIFTBOX: Final[int] = 1
REWARD_EFFECT_NOTICE_SIGN: Final[int] = 3

MIN_SIGN_DAY: Final[int] = 1
MAX_SIGN_DAY: Final[int] = 7
WEEK_REWARD_ID: Final[int] = 0

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

_ITEM_EFFECT_STRUCT = struct.Struct("<BBBH")
_THREE_BYTE_STRUCT = struct.Struct("<BBB")


class SignInCodecError(ValueError):
    """Raised when a sign-in frame or table specification is malformed."""


def _as_bytes(payload: object, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise SignInCodecError(
            f"{label} must be bytes-like, got {type(payload).__name__}"
        )
    return bytes(payload)


def _check_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SignInCodecError(
            f"{name} must be an int (bool not allowed), got {type(value).__name__}"
        )
    if not minimum <= value <= maximum:
        raise SignInCodecError(f"{name} must be in {minimum}..{maximum}, got {value}")
    return value


def _check_exact_header(
    raw: bytes,
    family: int,
    command: int,
    exact_len: int,
    name: str,
) -> None:
    if len(raw) != exact_len:
        raise SignInCodecError(
            f"{name} ({family:02x} {command:02x}) requires exact length {exact_len}B, got {len(raw)}B"
        )
    if raw[0] != family or raw[1] != command:
        raise SignInCodecError(
            f"{name} header mismatch: expected {family:02x} {command:02x}, "
            f"got {raw[0]:02x} {raw[1]:02x}"
        )


# ---------------------------------------------------------------------------
# Statically verified C2S claim packets & S2C reward-effect notice packets
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class DailySignRequest:
    """C2S ``07 64`` (exact 2B): Claim today's daily login sign-in reward.

    Constructed by Lua ``DailySign()`` (``0x100808a6..0x100808c9 -> 0x10087400``).
    Carries zero payload parameters; server determines day and reward from DB +
    ``LoginSignReward.tbl32``.
    """

    FAMILY: ClassVar[int] = USER_DATA_FAMILY
    COMMAND: ClassVar[int] = CMD_DAILY_SIGN_CLAIM
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "DailySignRequest":
        raw = _as_bytes(payload)
        _check_exact_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        return cls()


@dataclass(frozen=True, slots=True)
class GetWeekSignRewardRequest:
    """C2S ``07 65`` (exact 2B): Claim the 7-day cycle bonus gift bag.

    Constructed by Lua ``GetWeekSignReward()`` (``0x100808ce..0x100808f1 -> 0x10087460``).
    Carries zero payload parameters; server validates 7-day eligibility and
    grants ``LoginSignReward.tbl32`` row ``ID=0`` (``9994-1-1-0;``).
    """

    FAMILY: ClassVar[int] = USER_DATA_FAMILY
    COMMAND: ClassVar[int] = CMD_WEEK_SIGN_REWARD_CLAIM
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "GetWeekSignRewardRequest":
        raw = _as_bytes(payload)
        _check_exact_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        return cls()


@dataclass(frozen=True, slots=True)
class ItemRewardEffectNotice:
    """S2C ``06 2f`` (exact 5B): Trigger client reward-fly-to-pack icon animation.

    Dispatched at ``0x10083017 -> 0x1003d720(notice_type, item_base_id)``.
    ``notice_type=3`` emits ``ege_SignReward_EveryDaySign_RewardEffect`` (``0x2d2c``)
    with ``ItemBase.iconName``; ``notice_type=1`` emits ``0x2cfb``.
    """

    FAMILY: ClassVar[int] = INVENTORY_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_ITEM_REWARD_EFFECT
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 5

    item_base_id: int
    notice_type: int = REWARD_EFFECT_NOTICE_SIGN

    def __post_init__(self) -> None:
        _check_int(self.item_base_id, "item_base_id", 1, MAX_U16)
        _check_int(self.notice_type, "notice_type", 0, MAX_U8)

    def encode(self) -> bytes:
        return _ITEM_EFFECT_STRUCT.pack(
            self.FAMILY, self.COMMAND, self.notice_type, self.item_base_id
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ItemRewardEffectNotice":
        raw = _as_bytes(payload)
        _check_exact_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        _, _, notice_type, item_base_id = _ITEM_EFFECT_STRUCT.unpack(raw)
        return cls(item_base_id=item_base_id, notice_type=notice_type)


@dataclass(frozen=True, slots=True)
class ExpRewardEffectNotice:
    """S2C ``07 5e`` (exact 3B): Trigger EXP reward-fly icon animation.

    Dispatched at ``0x10081215 -> 0x1003d880(notice_type)``.
    ``notice_type=3`` emits ``0x2d2c`` with ``Program_Num_Exp``.
    """

    FAMILY: ClassVar[int] = USER_DATA_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_EXP_REWARD_EFFECT
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    notice_type: int = REWARD_EFFECT_NOTICE_SIGN

    def __post_init__(self) -> None:
        _check_int(self.notice_type, "notice_type", 0, MAX_U8)

    def encode(self) -> bytes:
        return _THREE_BYTE_STRUCT.pack(self.FAMILY, self.COMMAND, self.notice_type)

    @classmethod
    def decode(cls, payload: bytes) -> "ExpRewardEffectNotice":
        raw = _as_bytes(payload)
        _check_exact_header(raw, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        return cls(notice_type=raw[2])


_MONEY_EFFECT_CURRENCY_TO_CMD: Mapping[str, int] = {
    "cash": CMD_S2C_STAR_REWARD_EFFECT,
    "bind": CMD_S2C_BIND_REWARD_EFFECT,
    "unbind": CMD_S2C_UNBIND_REWARD_EFFECT,
}
_MONEY_EFFECT_CMD_TO_CURRENCY: Mapping[int, str] = {
    CMD_S2C_STAR_REWARD_EFFECT: "cash",
    CMD_S2C_BIND_REWARD_EFFECT: "bind",
    CMD_S2C_UNBIND_REWARD_EFFECT: "unbind",
}


@dataclass(frozen=True, slots=True)
class MoneyRewardEffectNotice:
    """S2C ``15 04/05/06`` (exact 3B): Trigger currency reward-fly icon animation.

    Verified at ``0x100835f9..0x1008363b -> 0x1003d9e0(notice_type, money_type)``:
    - ``15 04`` -> ``money_type=3`` (``Program_Num_Stars``, ``cash``)
    - ``15 05`` -> ``money_type=1`` (``Program_Num_Sapphire``, ``bind``)
    - ``15 06`` -> ``money_type=2`` (``Program_Num_Diamond``, ``unbind``)
    """

    FAMILY: ClassVar[int] = MONEY_FAMILY
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    currency: str
    notice_type: int = REWARD_EFFECT_NOTICE_SIGN

    def __post_init__(self) -> None:
        if not isinstance(self.currency, str) or self.currency not in _MONEY_EFFECT_CURRENCY_TO_CMD:
            raise SignInCodecError(
                f"currency must be one of {tuple(_MONEY_EFFECT_CURRENCY_TO_CMD)}, got {self.currency!r}"
            )
        _check_int(self.notice_type, "notice_type", 0, MAX_U8)

    @property
    def command(self) -> int:
        return _MONEY_EFFECT_CURRENCY_TO_CMD[self.currency]

    def encode(self) -> bytes:
        return _THREE_BYTE_STRUCT.pack(self.FAMILY, self.command, self.notice_type)

    @classmethod
    def decode(cls, payload: bytes) -> "MoneyRewardEffectNotice":
        raw = _as_bytes(payload)
        if len(raw) != cls.EXACT_LENGTH:
            raise SignInCodecError(
                f"MoneyRewardEffectNotice requires exact length {cls.EXACT_LENGTH}B, got {len(raw)}B"
            )
        if raw[0] != cls.FAMILY:
            raise SignInCodecError(
                f"MoneyRewardEffectNotice family must be 0x{cls.FAMILY:02x}, got 0x{raw[0]:02x}"
            )
        currency = _MONEY_EFFECT_CMD_TO_CURRENCY.get(raw[1])
        if currency is None:
            raise SignInCodecError(
                f"unsupported MoneyRewardEffectNotice command 0x{raw[1]:02x}; expected 0x04..0x06"
            )
        return cls(currency=currency, notice_type=raw[2])


C2SSignInPacket = Union[QueryDailySignRequest, DailySignRequest, GetWeekSignRewardRequest]


def decode_c2s_signin_packet(payload: bytes) -> C2SSignInPacket:
    """Strictly decode a supported C2S daily sign-in frame (``07/60``, ``07/64``, ``07/65``).

    Rejects any truncated, oversized, or client-amount-carrying frame so
    tampered payloads cannot bypass server-owned table authority.
    """
    raw = _as_bytes(payload)
    if len(raw) < 2:
        raise SignInCodecError(f"sign-in packet must be >= 2 bytes, got {len(raw)}B")
    if raw[0] != USER_DATA_FAMILY:
        raise SignInCodecError(
            f"sign-in packet must use family 0x{USER_DATA_FAMILY:02x}, got 0x{raw[0]:02x}"
        )
    cmd = raw[1]
    if cmd == CMD_QUERY_DAILY_SIGN:
        try:
            return QueryDailySignRequest.decode(raw)
        except ProtocolDecodeError as exc:
            raise SignInCodecError(str(exc)) from exc
    if cmd == CMD_DAILY_SIGN_CLAIM:
        return DailySignRequest.decode(raw)
    if cmd == CMD_WEEK_SIGN_REWARD_CLAIM:
        return GetWeekSignRewardRequest.decode(raw)
    raise SignInCodecError(f"unsupported C2S sign-in command 0x{cmd:02x}")


def encode_daily_sign_state_packet(
    *,
    sign_days: int,
    signed_today: bool | int,
    week_reward_can_get: bool | int,
) -> bytes:
    """Encode ``S2C 07/62`` (5B) using ``myhero_postauth_codec.DailySignStateResponse``."""
    days = _check_int(sign_days, "sign_days", 0, MAX_U8)
    signed_val = int(bool(signed_today)) if isinstance(signed_today, bool) else _check_int(signed_today, "signed_today", 0, 1)
    week_val = int(bool(week_reward_can_get)) if isinstance(week_reward_can_get, bool) else _check_int(week_reward_can_get, "week_reward_can_get", 0, 1)
    try:
        return DailySignStateResponse(
            sign_days=days,
            signed_today=signed_val,
            u8_at_04=week_val,
        ).encode()
    except ProtocolEncodeError as exc:
        raise SignInCodecError(str(exc)) from exc


# ---------------------------------------------------------------------------
# LoginSignReward.tbl32 & ItemBase.tbl32 pure-data catalog
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class SignRewardItemSpec:
    """One item token from ``LoginSignReward.itemList`` joined with ``ItemBase``."""

    item_id: int
    quantity: int
    bound: bool
    duration_seconds: int
    max_stack: int = 1
    name: str = ""
    icon_name: str = ""

    def __post_init__(self) -> None:
        _check_int(self.item_id, "item_id", 1, MAX_U16)
        _check_int(self.quantity, "quantity", 1, MAX_U32)
        if type(self.bound) is not bool:
            raise SignInCodecError("bound must be bool")
        _check_int(self.duration_seconds, "duration_seconds", 0, MAX_U32)
        _check_int(self.max_stack, "max_stack", 1, MAX_U32)


@dataclass(frozen=True, slots=True)
class SignRewardEntry:
    """One validated row from ``LoginSignReward.tbl32``."""

    reward_id: int
    exp: int
    diamond: int
    star: int
    blue_stone: int
    items: tuple[SignRewardItemSpec, ...]

    def __post_init__(self) -> None:
        _check_int(self.reward_id, "reward_id", 0, MAX_U32)
        _check_int(self.exp, "exp", 0, SAFE_DISPLAY_MAX_INT32)
        _check_int(self.diamond, "diamond", 0, SAFE_DISPLAY_MAX_INT32)
        _check_int(self.star, "star", 0, SAFE_DISPLAY_MAX_INT32)
        _check_int(self.blue_stone, "blue_stone", 0, SAFE_DISPLAY_MAX_INT32)

    @property
    def currency_deltas(self) -> dict[str, int]:
        """Return non-zero ``WalletStore`` deltas (cash=star, bind=blueStone, unbind=diamond)."""
        deltas: dict[str, int] = {}
        if self.star > 0:
            deltas["cash"] = self.star
        if self.blue_stone > 0:
            deltas["bind"] = self.blue_stone
        if self.diamond > 0:
            deltas["unbind"] = self.diamond
        return deltas


def parse_item_list_spec(raw: str) -> tuple[tuple[int, int, bool, int], ...]:
    """Parse ``LoginSignReward.itemList`` (``itemId-count-bind-durationSec;...``)."""
    if not isinstance(raw, str):
        raise SignInCodecError(f"itemList must be str, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        return ()
    tokens = [tok.strip() for tok in text.split(";") if tok.strip()]
    parsed: list[tuple[int, int, bool, int]] = []
    for tok in tokens:
        parts = [p.strip() for p in tok.split("-")]
        if len(parts) != 4 or any(not p.isascii() or not p.isdigit() for p in parts):
            raise SignInCodecError(f"malformed LoginSignReward itemList token: {tok!r}")
        item_id, count, bind_raw, duration_sec = (int(p) for p in parts)
        _check_int(item_id, "item_id", 1, MAX_U16)
        _check_int(count, "quantity", 1, MAX_U32)
        if bind_raw not in (0, 1):
            raise SignInCodecError(f"itemList bind flag must be 0 or 1, got {bind_raw!r}")
        _check_int(duration_sec, "duration_seconds", 0, MAX_U32)
        parsed.append((item_id, count, bind_raw == 1, duration_sec))
    return tuple(parsed)


class SignInCatalog:
    """Server-authoritative daily sign-in reward catalog backed by ``LoginSignReward.tbl32``."""

    def __init__(
        self,
        entries: Iterable[SignRewardEntry],
    ) -> None:
        by_id: dict[int, SignRewardEntry] = {}
        for entry in entries:
            if not isinstance(entry, SignRewardEntry):
                raise SignInCodecError(f"expected SignRewardEntry, got {type(entry).__name__}")
            if entry.reward_id in by_id:
                raise SignInCodecError(f"duplicate LoginSignReward ID {entry.reward_id}")
            by_id[entry.reward_id] = entry
        for req_id in range(0, MAX_SIGN_DAY + 1):
            if req_id not in by_id:
                raise SignInCodecError(
                    f"LoginSignReward catalog missing required active row ID={req_id}"
                )
        self._by_id: Mapping[int, SignRewardEntry] = by_id
        self._allowed_item_ids: frozenset[int] = frozenset(
            item.item_id
            for reward_id in range(0, MAX_SIGN_DAY + 1)
            for item in by_id[reward_id].items
        )

    @classmethod
    def from_tblx_rows(
        cls,
        login_sign_rows: Sequence[Mapping[str, object]],
        item_base_rows: Sequence[Mapping[str, object]],
    ) -> "SignInCatalog":
        """Build a validated catalog directly from parsed ``LoginSignReward.tbl32`` and ``ItemBase.tbl32`` rows."""
        if not login_sign_rows:
            raise SignInCodecError("login_sign_rows must not be empty")
        if not item_base_rows:
            raise SignInCodecError("item_base_rows must not be empty")

        items_by_id: dict[int, Mapping[str, object]] = {}
        for row in item_base_rows:
            raw_id = row.get("id")
            if isinstance(raw_id, int) and not isinstance(raw_id, bool) and 1 <= raw_id <= MAX_U16:
                items_by_id[raw_id] = row

        entries: list[SignRewardEntry] = []
        for row in login_sign_rows:
            reward_id = _check_int(row.get("ID"), "LoginSignReward.ID", 0, MAX_U32)
            exp = _check_int(row.get("exp"), "LoginSignReward.exp", 0, SAFE_DISPLAY_MAX_INT32)
            diamond = _check_int(row.get("diamond"), "LoginSignReward.diamond", 0, SAFE_DISPLAY_MAX_INT32)
            star = _check_int(row.get("star"), "LoginSignReward.star", 0, SAFE_DISPLAY_MAX_INT32)
            blue_stone = _check_int(row.get("blueStone"), "LoginSignReward.blueStone", 0, SAFE_DISPLAY_MAX_INT32)
            raw_list = row.get("itemList", "")
            specs: list[SignRewardItemSpec] = []
            for item_id, count, bound, duration_sec in parse_item_list_spec(str(raw_list)):
                ibase = items_by_id.get(item_id)
                if ibase is None:
                    raise SignInCodecError(
                        f"LoginSignReward ID={reward_id} references unknown ItemBase id={item_id}"
                    )
                raw_stack = ibase.get("maxOverlayNum", 1)
                max_stack = _check_int(raw_stack, f"ItemBase[{item_id}].maxOverlayNum", 1, MAX_U32)
                specs.append(
                    SignRewardItemSpec(
                        item_id=item_id,
                        quantity=count,
                        bound=bound,
                        duration_seconds=duration_sec,
                        max_stack=max_stack,
                        name=str(ibase.get("name", "")),
                        icon_name=str(ibase.get("iconName", "")),
                    )
                )
            entries.append(
                SignRewardEntry(
                    reward_id=reward_id,
                    exp=exp,
                    diamond=diamond,
                    star=star,
                    blue_stone=blue_stone,
                    items=tuple(specs),
                )
            )
        return cls(entries)

    @property
    def allowed_item_ids(self) -> frozenset[int]:
        """Item IDs referenced by active sign-in rows ``0..7``."""
        return self._allowed_item_ids

    @property
    def all_rows(self) -> Mapping[int, SignRewardEntry]:
        return self._by_id

    def day_reward(self, day: int) -> SignRewardEntry:
        """Return the ``LoginSignReward`` row for cycle day ``1..7``."""
        d = _check_int(day, "day", MIN_SIGN_DAY, MAX_SIGN_DAY)
        return self._by_id[d]

    def week_reward(self) -> SignRewardEntry:
        """Return the 7-day cycle bonus row (``ID=0``, ``9994-1-1-0;``)."""
        return self._by_id[WEEK_REWARD_ID]


def build_signin_reward_frames(
    *,
    sign_days: int,
    signed_today: bool | int,
    week_reward_can_get: bool | int,
    reward: SignRewardEntry | None = None,
    granted_items: Sequence[StorageInventoryItemLike] = (),
    cash: int | None = None,
    bind: int | None = None,
    unbind: int | None = None,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
    include_reward_effects: bool = True,
) -> tuple[bytes, ...]:
    """Build ordered S2C frames for a daily or week sign-in claim.

    Order:
    1. ``07/62`` (:class:`DailySignStateResponse`) updating client UI state.
    2. ``06/02`` (``AllItemData`` via ``build_purchase_grant_frames``, ``viewed=False``)
       if ``granted_items`` is non-empty.
    3. ``15/03`` (``MoneySnapshot``) if ``cash``/``bind``/``unbind`` are provided.
    4. Optional ``15/04``, ``15/05``, ``15/06``, ``07/5e``, ``06/2f`` fly-to-pack
       effect notices (``notice_type=3``) matching the granted reward fields.
    """
    frames: list[bytes] = [
        encode_daily_sign_state_packet(
            sign_days=sign_days,
            signed_today=signed_today,
            week_reward_can_get=week_reward_can_get,
        )
    ]
    if granted_items:
        frames.extend(
            build_purchase_grant_frames(
                granted_items,
                main_capacity=main_capacity,
                allowed_item_ids=allowed_item_ids,
                prefer_snapshot=True,
                include_capacity_sync=False,
            )
        )
    if cash is not None or bind is not None or unbind is not None:
        if cash is None or bind is None or unbind is None:
            raise SignInCodecError("cash, bind, and unbind must all be provided together")
        frames.append(encode_money_snapshot(cash=cash, bind=bind, unbind=unbind))

    if include_reward_effects and reward is not None:
        if reward.star > 0:
            frames.append(
                MoneyRewardEffectNotice(currency="cash", notice_type=REWARD_EFFECT_NOTICE_SIGN).encode()
            )
        if reward.blue_stone > 0:
            frames.append(
                MoneyRewardEffectNotice(currency="bind", notice_type=REWARD_EFFECT_NOTICE_SIGN).encode()
            )
        if reward.diamond > 0:
            frames.append(
                MoneyRewardEffectNotice(currency="unbind", notice_type=REWARD_EFFECT_NOTICE_SIGN).encode()
            )
        if reward.exp > 0:
            frames.append(
                ExpRewardEffectNotice(notice_type=REWARD_EFFECT_NOTICE_SIGN).encode()
            )
        seen_item_ids: set[int] = set()
        for item in granted_items:
            if item.item_id not in seen_item_ids:
                seen_item_ids.add(item.item_id)
                frames.append(
                    ItemRewardEffectNotice(
                        item_base_id=item.item_id,
                        notice_type=REWARD_EFFECT_NOTICE_SIGN,
                    ).encode()
                )
    return tuple(frames)
