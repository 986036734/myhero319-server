#!/usr/bin/env python3
"""Local LAN-only MyHero (2013) launcher & game-handshake gateway.

Static-analysis-backed implementation using only the Python 3 standard library.
Binds to 127.0.0.1 by default, enforces strict 24-bit frame length limits,
maintains a per-connection protocol state machine, emits structured hexadecimal
logs, and only generates minimal replies for commands proven by static analysis.
Unverified fields and unknown commands are recorded conservatively without
fabricating protocol data.
"""

from __future__ import annotations

import argparse
import asyncio
import configparser
import dataclasses
import enum
import json
import logging
import math
import secrets
import sqlite3
import struct
import threading
import time
from pathlib import Path
from typing import Any

try:
    from server.myhero_accounts import AccountStore
    from server.myhero_characters import (
        CharacterStore, CharacterNameTakenError, CharacterNotFoundError, UnknownAccountError,
    )
except ModuleNotFoundError:
    from myhero_accounts import AccountStore
    from myhero_characters import (
        CharacterStore, CharacterNameTakenError, CharacterNotFoundError, UnknownAccountError,
    )

try:
    from server.myhero_room_codec import decode_create_room_request, RoomCodecError
    from server.myhero_room_service import LocalRoomEntryService, LocalRoomEntryProfile
    from server.myhero_rooms import RoomStateError
except ModuleNotFoundError:
    from myhero_room_codec import decode_create_room_request, RoomCodecError
    from myhero_room_service import LocalRoomEntryService, LocalRoomEntryProfile
    from myhero_rooms import RoomStateError

try:
    from server.myhero_movement_codec import (
        MovementCodecError, decode_movement_request, encode_movement_response,
    )
except ModuleNotFoundError:
    from myhero_movement_codec import (
        MovementCodecError, decode_movement_request, encode_movement_response,
    )

try:
    from server.myhero_levels import LevelStore
    from server.myhero_wallets import WalletStore
    from server.myhero_inventory import InventoryFullError
    from server.myhero_wallets import InsufficientBalanceError
    from server.myhero_shop_codec import ShopCodecError
    from server.myhero_shop_service import LocalShopService, build_local_shop_service
    from server.myhero_magicbox_codec import (
        MAGICBOX_REQUIRED_LEVEL, MagicBoxCodecError,
        decode_magicbox_window_request, encode_magicbox_initialization,
    )
except ModuleNotFoundError:
    from myhero_levels import LevelStore
    from myhero_wallets import WalletStore
    from myhero_inventory import InventoryFullError
    from myhero_wallets import InsufficientBalanceError
    from myhero_shop_codec import ShopCodecError
    from myhero_shop_service import LocalShopService, build_local_shop_service
    from myhero_magicbox_codec import (
        MAGICBOX_REQUIRED_LEVEL, MagicBoxCodecError,
        decode_magicbox_window_request, encode_magicbox_initialization,
    )

try:
    from server.myhero_postauth_codec import (
        CharacterRecord,
        decode_packet,
        SetRoleNameResponse,
        SetRoleNameRequest,
        SetRoleNameOp,
        SelectCharRequest,
        PostAuthPhase,
        PacketDirection,
        CreateCharStatus,
        CreateCharResponse,
        CreateCharRequest,
        CharListRequest,
        GameProcType,
        GatewayLoginSuccessResponse,
        PostAuthSessionMachine,
        ProtocolError as PostAuthProtocolError,
        SexType,
    )
except ModuleNotFoundError:  # Direct execution: python server/myhero_gateway.py
    from myhero_postauth_codec import (  # type: ignore[no-redef]
        CharacterRecord,
        decode_packet,
        SetRoleNameResponse,
        SetRoleNameRequest,
        SetRoleNameOp,
        SelectCharRequest,
        PostAuthPhase,
        PacketDirection,
        CreateCharStatus,
        CreateCharResponse,
        CreateCharRequest,
        CharListRequest,
        GameProcType,
        GatewayLoginSuccessResponse,
        PostAuthSessionMachine,
        ProtocolError as PostAuthProtocolError,
        SexType,
    )


# Framing constants proven in MyHeroes.exe (FUN_00422af0 / FUN_00422c40 / FUN_00422d50)
# and EngineCore.dll (0x100d3390).
FRAME_HEADER_SIZE = 4
FRAME_LENGTH_MASK = 0x00FFFFFF
FRAME_FLAG_COMPRESSED_BATCH = 0x40000000  # bit 30
DEFAULT_MAX_FRAME_SIZE = 65536
HARD_MAX_FRAME_SIZE = FRAME_LENGTH_MASK

# Protocol families & commands proven by static analysis.
PROTOCOL_FAMILY_SYSTEM = 0x00
CMD_SYSTEM_PING_ECHO = 0x01
CMD_SYSTEM_NOOP = 0x02
CMD_SYSTEM_TIME_SYNC = 0x03

PROTOCOL_FAMILY_LOGIN = 0x01
CMD_GAME_AUTH_REQUEST = 0x01       # EngineCore first game-server handshake (90 bytes)
CMD_GAME_AUTH_ERROR = 0x02         # EngineCore auth error response (3+ bytes)
CMD_GAME_AUTH_REDIRECT = 0x03      # EngineCore gateway redirect response (68 bytes)
CMD_LAUNCHER_LOGIN_REQUEST = 0x05  # Launcher login request (90 bytes)
CMD_LAUNCHER_LOGIN_RESPONSE = 0x06 # Launcher login response (3 bytes)
CMD_SELECT_SERVER_REQUEST = 0x07   # Launcher select-server request (6 bytes)
CMD_SELECT_SERVER_RESPONSE = 0x08  # Launcher select-server response (3 bytes)
CMD_SERVER_STATE_REQUEST = 0x09    # Optional/synthetic query (MyHeroes.exe does not send)
CMD_SERVER_STATE_RESPONSE = 0x0A   # Server state list push/response (4 + 3*count bytes)

PROTOCOL_FAMILY_GATEWAY = 0x02
CMD_GATEWAY_AUTH_REQUEST = 0x01    # EngineCore second-stage gateway handshake (54 bytes)

# Compiled-in 32-bit constants proven in MyHeroes.exe & EngineCore.dll.
EXPECTED_LOGIN_MAGIC = 0x77DE8089
EXPECTED_GATEWAY_MAGIC = 0x77FC6D79

LOGIN_REQUEST_EXACT_SIZE = 0x5A     # 90 bytes: 1+1+4+2+2+48+32
SELECT_SERVER_EXACT_SIZE = 6        # 6 bytes: 1+1+2+2
GATEWAY_AUTH_EXACT_SIZE = 0x36      # 54 bytes: 1+1+4+48
REDIRECT_RESPONSE_SIZE = 68         # 68 bytes: 1+1+2+16+48
ACCOUNT_SLOT_SIZE = 48
MD5_HEX_SLOT_SIZE = 32
IP_SLOT_SIZE = 16


class LoginStatus(enum.IntEnum):
    """Status codes proven from launch.swf!LoginRetHandler."""

    SUCCESS = 0
    VERSION_MISMATCH = 2
    INVALID_CREDENTIALS = 4
    ACCOUNT_IN_USE = 6
    ACCOUNT_BANNED = 7
    SERVER_OFFLINE = 8
    INVALID_CREDENTIALS_13 = 13
    SERVER_OFFLINE_15 = 15
    SERVER_OFFLINE_17 = 17
    INVALID_CREDENTIALS_20 = 20
    SERVER_OFFLINE_25 = 25
    ACCOUNT_UNACTIVATED = 27
    INVALID_CREDENTIALS_28 = 28


class SelectServerStatus(enum.IntEnum):
    """Status codes proven from MyHeroes.exe!FUN_00410e70 and launch.swf!StartRetHandler."""

    SUCCESS = 0
    SERVER_OFFLINE_1 = 1
    SERVER_OFFLINE_2 = 2
    ACCOUNT_UNACTIVATED = 3


class ConnectionState(enum.Enum):
    """Launcher TCP connection state machine."""

    CONNECTED = "CONNECTED"
    AUTHENTICATED = "AUTHENTICATED"
    SERVER_SELECTED = "SERVER_SELECTED"
    CLOSED = "CLOSED"


class FrameError(ValueError):
    """Raised when a frame violates framing or safety limits."""


@dataclasses.dataclass(frozen=True)
class ServerEntry:
    index: int
    name: str
    ip: str
    port: int
    state: int = 1  # 0 = maintenance; 1 = online (launch.swf uses state + 1).


@dataclasses.dataclass(frozen=True)
class GatewayConfig:
    login_host: str = "127.0.0.1"
    login_port: int = 7002
    game_host: str = "127.0.0.1"
    game_port: int | None = None
    max_frame_size: int = DEFAULT_MAX_FRAME_SIZE
    strict_magic: bool = False
    strict_login_length: bool = False
    push_server_state_on_login: bool = False
    servers: tuple[ServerEntry, ...] = (
        ServerEntry(index=1, name="MyHero LAN Gateway", ip="127.0.0.1", port=7003, state=1),
    )
    game_redirect_target: tuple[str, int] | None = None
    accept_gateway_auth: bool = False
    postauth_character_name: str | None = None
    postauth_character_id: int = 10001
    postauth_character_sex: int = int(SexType.MALE)
    postauth_landing: str = "hall"
    account_db: Path | None = None
    persistent_player_data: bool = False
    shop_catalog: Path | None = None
    equipment_catalog: Path | None = None
    signin_catalog: Path | None = None
    experimental_rooms: bool = False
    room_spawn_file: Path | None = None
    experimental_battles: bool = False
    experimental_world_pickups: bool = False
    experimental_harvest: bool = False
    experimental_gameplay: bool = False
    experimental_rewards: bool = False
    special_modes_file: Path | None = None
    battle_collision_file: Path | None = None
    battle_world_file: Path | None = None
    battle_environment_file: Path | None = None
    custom_map_layouts_file: Path | None = None
    map_editor_port: int = 0
    disable_battle_bot: bool = False
    enable_multiplayer_rooms: bool = False
    online_award_type: int = 1

    def __post_init__(self) -> None:
        if self.online_award_type not in (1, 2):
            raise ValueError("online_award_type must be 1 (freshman) or 2 (online)")
        if self.special_modes_file is not None and not self.experimental_rewards:
            raise ValueError('special modes require the reviewed gameplay/rewards integration')
        if self.experimental_rewards and (not self.experimental_gameplay or not self.persistent_player_data):
            raise ValueError('battle rewards require gameplay and persistent player data')
        if self.experimental_gameplay and not self.experimental_harvest:
            raise ValueError('gameplay integration requires harvest and world pickup support')
        if self.experimental_harvest and (not self.experimental_world_pickups or self.battle_world_file is None):
            raise ValueError('harvest requires world pickups and an explicit battle world')
        if self.experimental_world_pickups and not self.experimental_battles:
            raise ValueError('world pickups require experimental battles')
        if self.battle_environment_file is not None and not self.experimental_battles:
            raise ValueError('battle environment requires experimental battles')
        if self.battle_world_file is not None and not self.experimental_battles:
            raise ValueError('battle world requires experimental battles')
        if self.experimental_battles and (not self.experimental_rooms or self.battle_collision_file is None):
            raise ValueError('experimental battles require experimental rooms and a collision export')
        if self.shop_catalog is not None and not self.persistent_player_data:
            raise ValueError('local shop requires persistent account player data')
        if self.equipment_catalog is not None and not self.persistent_player_data:
            raise ValueError('equipment requires persistent account player data')
        if self.signin_catalog is not None and not self.persistent_player_data:
            raise ValueError('sign-in requires persistent account player data')
        if self.persistent_player_data and (
                self.account_db is None or self.postauth_character_name is not None):
            raise ValueError('persistent player data requires account-backed characters')
        if not 1 <= self.max_frame_size <= HARD_MAX_FRAME_SIZE:
            raise ValueError(
                f"max_frame_size must be in 1..{HARD_MAX_FRAME_SIZE}, got {self.max_frame_size}"
            )
        if not 0 <= self.login_port <= 65535:
            raise ValueError(f"invalid login_port: {self.login_port}")
        if self.game_port is not None and not 0 <= self.game_port <= 65535:
            raise ValueError(f"invalid game_port: {self.game_port}")
        if not 0 <= self.postauth_character_id <= 0xFFFFFFFF:
            raise ValueError(f"invalid postauth_character_id: {self.postauth_character_id}")
        if self.postauth_character_sex not in (int(SexType.MALE), int(SexType.FEMALE)):
            raise ValueError(
                f"postauth_character_sex must be 1 (male) or 2 (female), "
                f"got {self.postauth_character_sex}"
            )
        if self.postauth_landing not in ("hall", "square"):
            raise ValueError(
                f"postauth_landing must be 'hall' or 'square', got {self.postauth_landing!r}"
            )
        if self.postauth_character_name is not None:
            encoded_name = self.postauth_character_name.encode("gbk")
            if not encoded_name or len(encoded_name) >= 32:
                raise ValueError(
                    "postauth_character_name must encode to 1..31 bytes in GBK"
                )

    def server_by_index(self, index: int) -> ServerEntry | None:
        for entry in self.servers:
            if entry.index == index:
                return entry
        return None


@dataclasses.dataclass(frozen=True)
class ParsedLoginPacket:
    """Parsed 0x01/0x05 (launcher login) or 0x01/0x01 (EngineCore game auth) request."""

    family: int
    command: int
    exact_layout: bool
    magic: int | None
    field_06_u16: int | None
    field_08_u16: int | None
    account: str | None
    account_trailing_hex: str | None
    password_md5: str | None
    password_md5_is_lower_hex: bool | None
    raw_hex: str


@dataclasses.dataclass(frozen=True)
class ParsedSelectServerPacket:
    """Parsed 0x01/0x07 select-server request."""

    family: int
    command: int
    exact_layout: bool
    field_02_u16: int | None
    server_index: int | None
    raw_hex: str


@dataclasses.dataclass(frozen=True)
class ParsedGatewayAuthPacket:
    """Parsed 0x02/0x01 EngineCore second-stage gateway handshake."""

    family: int
    command: int
    exact_layout: bool
    magic: int | None
    account_or_token: str | None
    trailing_hex: str | None
    raw_hex: str


def _extract_cstr_slot(slot: bytes) -> tuple[str, bytes]:
    nul = slot.find(b"\x00")
    if nul == -1:
        raw_text = slot
        tail = b""
    else:
        raw_text = slot[:nul]
        tail = slot[nul + 1 :]
    return raw_text.decode("latin1"), tail


def _is_lower_hex32(raw: bytes) -> bool:
    if len(raw) != MD5_HEX_SLOT_SIZE:
        return False
    return all(b in b"0123456789abcdef" for b in raw)


def encode_frame(payload: bytes, flags_byte: int = 0) -> bytes:
    """Encode a payload with the 4-byte little-endian 24-bit length frame header."""
    if not 0 <= flags_byte <= 0xFF:
        raise ValueError(f"flags_byte must be 0..255, got {flags_byte}")
    length = len(payload)
    if length > HARD_MAX_FRAME_SIZE:
        raise FrameError(f"payload size {length} exceeds 24-bit limit {HARD_MAX_FRAME_SIZE}")
    header = (flags_byte << 24) | length
    return struct.pack("<I", header) + payload


async def read_frame(
    reader: asyncio.StreamReader,
    max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
) -> tuple[int, int, bytes]:
    """Read one framed packet, returning (raw_header, flags_byte, payload).

    Enforces strict 24-bit length bounds and rejects zero-length or compressed-batch
    client frames conservatively.
    """
    if not 1 <= max_frame_size <= HARD_MAX_FRAME_SIZE:
        raise ValueError(f"invalid max_frame_size: {max_frame_size}")
    header_bytes = await reader.readexactly(FRAME_HEADER_SIZE)
    header = struct.unpack("<I", header_bytes)[0]
    size = header & FRAME_LENGTH_MASK
    flags_byte = (header >> 24) & 0xFF
    if header & FRAME_FLAG_COMPRESSED_BATCH:
        raise FrameError(
            f"unsupported compressed-batch frame flag set in header=0x{header:08x}"
        )
    if size == 0:
        raise FrameError(f"empty zero-length frame rejected header=0x{header:08x}")
    if size > max_frame_size:
        raise FrameError(
            f"frame size {size} exceeds configured limit {max_frame_size} (header=0x{header:08x})"
        )
    payload = await reader.readexactly(size)
    return header, flags_byte, payload


def parse_login_like_request(payload: bytes) -> ParsedLoginPacket:
    """Parse 90-byte 0x01/0x05 (launcher) or 0x01/0x01 (EngineCore) auth packet."""
    family = payload[0]
    command = payload[1]
    if len(payload) != LOGIN_REQUEST_EXACT_SIZE:
        return ParsedLoginPacket(
            family=family,
            command=command,
            exact_layout=False,
            magic=None,
            field_06_u16=None,
            field_08_u16=None,
            account=None,
            account_trailing_hex=None,
            password_md5=None,
            password_md5_is_lower_hex=None,
            raw_hex=payload.hex(),
        )
    magic, field_06, field_08 = struct.unpack_from("<IHH", payload, 2)
    account_slot = payload[10 : 10 + ACCOUNT_SLOT_SIZE]
    md5_slot = payload[58 : 58 + MD5_HEX_SLOT_SIZE]
    account, account_tail = _extract_cstr_slot(account_slot)
    md5_is_hex = _is_lower_hex32(md5_slot)
    md5_str = md5_slot.decode("latin1")
    return ParsedLoginPacket(
        family=family,
        command=command,
        exact_layout=True,
        magic=magic,
        field_06_u16=field_06,
        field_08_u16=field_08,
        account=account,
        account_trailing_hex=account_tail.hex(),
        password_md5=md5_str,
        password_md5_is_lower_hex=md5_is_hex,
        raw_hex=payload.hex(),
    )


def parse_select_server_request(payload: bytes) -> ParsedSelectServerPacket:
    """Parse 6-byte 0x01/0x07 select-server packet."""
    family = payload[0]
    command = payload[1]
    if len(payload) != SELECT_SERVER_EXACT_SIZE:
        return ParsedSelectServerPacket(
            family=family,
            command=command,
            exact_layout=False,
            field_02_u16=None,
            server_index=None,
            raw_hex=payload.hex(),
        )
    field_02, server_index = struct.unpack_from("<HH", payload, 2)
    return ParsedSelectServerPacket(
        family=family,
        command=command,
        exact_layout=True,
        field_02_u16=field_02,
        server_index=server_index,
        raw_hex=payload.hex(),
    )


def parse_gateway_auth_request(payload: bytes) -> ParsedGatewayAuthPacket:
    """Parse 54-byte 0x02/0x01 EngineCore second-stage gateway handshake."""
    family = payload[0]
    command = payload[1]
    if len(payload) != GATEWAY_AUTH_EXACT_SIZE:
        return ParsedGatewayAuthPacket(
            family=family,
            command=command,
            exact_layout=False,
            magic=None,
            account_or_token=None,
            trailing_hex=None,
            raw_hex=payload.hex(),
        )
    magic = struct.unpack_from("<I", payload, 2)[0]
    account_slot = payload[6 : 6 + ACCOUNT_SLOT_SIZE]
    account_or_token, tail = _extract_cstr_slot(account_slot)
    return ParsedGatewayAuthPacket(
        family=family,
        command=command,
        exact_layout=True,
        magic=magic,
        account_or_token=account_or_token,
        trailing_hex=tail.hex(),
        raw_hex=payload.hex(),
    )


def build_login_response(status: int) -> bytes:
    """Build minimal proven 3-byte 0x01/0x06 response."""
    return bytes((PROTOCOL_FAMILY_LOGIN, CMD_LAUNCHER_LOGIN_RESPONSE, status & 0xFF))


def build_select_server_response(status: int) -> bytes:
    """Build minimal proven 3-byte 0x01/0x08 response."""
    return bytes((PROTOCOL_FAMILY_LOGIN, CMD_SELECT_SERVER_RESPONSE, status & 0xFF))


def build_server_state_response(servers: tuple[ServerEntry, ...] | list[ServerEntry]) -> bytes:
    """Build exact 0x01/0x0a server state list: family, cmd, u16 count, (u16 index, u8 state)*."""
    if len(servers) > 0xFFFF:
        raise ValueError("too many server entries for uint16 count")
    parts = [struct.pack("<BBH", PROTOCOL_FAMILY_LOGIN, CMD_SERVER_STATE_RESPONSE, len(servers))]
    for entry in servers:
        parts.append(struct.pack("<HB", entry.index & 0xFFFF, entry.state & 0xFF))
    return b"".join(parts)


def build_game_redirect_response(ip: str, port: int, account_or_token: str) -> bytes:
    """Build proven 68-byte 0x01/0x03 EngineCore redirect payload.

    Layout proven by EngineCore.dll!0x100d261a:
      [0]      0x01
      [1]      0x03
      [2..3]   uint16_le port
      [4..19]  char[16] NUL-terminated IPv4 string
      [20..67] char[48] NUL-terminated account/token copied into 0x02/0x01
    """
    ip_bytes = ip.encode("ascii")
    if len(ip_bytes) >= IP_SLOT_SIZE:
        raise ValueError(f"IPv4 string too long for 16-byte slot: {ip!r}")
    tok_bytes = account_or_token.encode("latin1")
    if len(tok_bytes) >= ACCOUNT_SLOT_SIZE:
        raise ValueError(f"account/token too long for 48-byte slot: {len(tok_bytes)}")
    ip_slot = ip_bytes + b"\x00" * (IP_SLOT_SIZE - len(ip_bytes))
    tok_slot = tok_bytes + b"\x00" * (ACCOUNT_SLOT_SIZE - len(tok_bytes))
    return (
        struct.pack("<BBH", PROTOCOL_FAMILY_LOGIN, CMD_GAME_AUTH_REDIRECT, port & 0xFFFF)
        + ip_slot
        + tok_slot
    )


def build_gateway_auth_response(server_time_ms: int = 0) -> bytes:
    """Build the proven 10-byte ``02 03 <u64_le time_ms>`` gateway success packet.

    Earlier analysis incorrectly treated ``02 01 <status>`` as the success response.
    The family-0x02 vtable dispatch shows that packet is ignored in GamePro_Login;
    ``02 03`` is the response that triggers the client's ``03 0a`` character-list
    request.
    """
    return GatewayLoginSuccessResponse(server_time_ms=server_time_ms).encode()


def load_server_list(path: str | Path) -> tuple[str, int, tuple[ServerEntry, ...]]:
    """Load [loginserver] and [ServerList] sections matching MyHeroes.exe!FUN_0040fc00."""
    parser = configparser.ConfigParser()
    with Path(path).open("r", encoding="utf-8") as fh:
        parser.read_file(fh)

    login_ip = parser.get("loginserver", "ip", fallback="127.0.0.1").strip()
    login_port = parser.getint("loginserver", "port", fallback=7002)

    count = parser.getint("ServerList", "count", fallback=0)
    entries: list[ServerEntry] = []
    for idx in range(1, count + 1):
        name = parser.get("ServerList", f"name{idx}", fallback=f"Server{idx}").strip()
        server_index = parser.getint("ServerList", f"index{idx}", fallback=idx)
        ip = parser.get("ServerList", f"ip{idx}", fallback="127.0.0.1").strip()
        port = parser.getint("ServerList", f"port{idx}", fallback=7003)
        state = parser.getint("ServerList", f"state{idx}", fallback=1)
        if state not in (0, 1, 2, 3):
            raise ValueError(f"Unsupported server state for entry {idx}: {state}")
        entries.append(ServerEntry(index=server_index, name=name, ip=ip, port=port, state=state))
    return login_ip, login_port, tuple(entries)


def parse_host_port(value: str) -> tuple[str, int]:
    """Parse an explicit IPv4/hostname endpoint for argparse."""
    host, separator, port_text = value.rpartition(":")
    if not separator or not host or not port_text:
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    try:
        port = int(port_text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PORT must be a decimal integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("PORT must be between 1 and 65535")
    return host, port


def format_structured_log(event: str, **fields: Any) -> str:
    record = {"ts": round(time.time(), 6), "event": event, **fields}
    return json.dumps(record, ensure_ascii=False, sort_keys=True)


def logged_payload(payload: bytes) -> str:
    """Authentication payloads contain password equivalents or bearer tickets."""
    if payload[:2] in (b"\x01\x01", b"\x01\x03", b"\x01\x05", b"\x02\x01"):
        return "<authentication data redacted>"
    return payload.hex()


class AuthTickets:
    """Short-lived one-use tickets copied through the proven 48-byte redirect slot."""
    def __init__(self) -> None:
        self.pending: dict[str, tuple[str, float, str]] = {}
        self.lock = threading.Lock()

    @staticmethod
    def host(peer: Any) -> str:
        return str(peer[0]) if isinstance(peer, tuple) else str(peer)

    def issue(self, account: str, peer: Any) -> str:
        with self.lock:
            now = time.monotonic()
            self.pending = {key: value for key, value in self.pending.items() if value[1] > now}
            if len(self.pending) >= 1024:
                self.pending.pop(next(iter(self.pending)))
            token = secrets.token_hex(16)
            self.pending[token] = (account.lower(), now + 60, self.host(peer))
            return token

    def consume(self, token: str, peer: Any) -> str | None:
        with self.lock:
            value = self.pending.get(token)
            if value is None or value[1] <= time.monotonic() or value[2] != self.host(peer):
                return None
            self.pending.pop(token)
            return value[0]


class LauncherSession:
    """Pure protocol state machine for one launcher TCP connection."""

    def __init__(
        self,
        conn_id: int,
        peer: Any,
        config: GatewayConfig,
        logger: logging.Logger,
        account_store: AccountStore | None = None,
    ) -> None:
        self.conn_id = conn_id
        self.peer = peer
        self.config = config
        self.logger = logger
        self.account_store = account_store or (AccountStore(config.account_db) if config.account_db else None)
        self.state = ConnectionState.CONNECTED
        self.account: str | None = None
        self.password_md5: str | None = None
        self.selected_server: ServerEntry | None = None

    def _log(self, level: int, event: str, **fields: Any) -> None:
        self.logger.log(
            level,
            format_structured_log(
                event,
                role="login",
                conn_id=self.conn_id,
                peer=str(self.peer),
                state=self.state.value,
                **fields,
            ),
        )

    def handle_packet(self, header: int, flags_byte: int, payload: bytes) -> list[bytes]:
        """Process one decoded frame and return zero or more response payloads."""
        family = payload[0] if len(payload) >= 1 else None
        command = payload[1] if len(payload) >= 2 else None
        self._log(
            logging.INFO,
            "rx_frame",
            header_hex=f"0x{header:08x}",
            flags_byte=flags_byte,
            length=len(payload),
            family=family,
            command=command,
            payload_hex=logged_payload(payload),
        )
        if len(payload) < 2:
            self._log(
                logging.WARNING,
                "short_packet_ignored",
                length=len(payload),
                payload_hex=payload.hex(),
            )
            return []

        if family == PROTOCOL_FAMILY_SYSTEM:
            return self._handle_system_family(command, payload)
        if family == PROTOCOL_FAMILY_LOGIN:
            return self._handle_login_family(command, payload)

        self._log(
            logging.WARNING,
            "unknown_packet",
            family=family,
            command=command,
            length=len(payload),
            payload_hex=payload.hex(),
        )
        return []

    def _handle_system_family(self, command: int | None, payload: bytes) -> list[bytes]:
        if command == CMD_SYSTEM_PING_ECHO:
            return [payload]
        if command == CMD_SYSTEM_NOOP:
            return []
        self._log(
            logging.WARNING,
            "unknown_system_command",
            family=PROTOCOL_FAMILY_SYSTEM,
            command=command,
            payload_hex=payload.hex(),
        )
        return []

    def _handle_login_family(self, command: int | None, payload: bytes) -> list[bytes]:
        if command == CMD_LAUNCHER_LOGIN_REQUEST:
            return self._handle_login_request(payload)
        if command == CMD_SELECT_SERVER_REQUEST:
            return self._handle_select_server(payload)
        if command == CMD_SERVER_STATE_REQUEST:
            return self._handle_server_state_request(payload)

        self._log(
            logging.WARNING,
            "unknown_login_command",
            family=PROTOCOL_FAMILY_LOGIN,
            command=command,
            length=len(payload),
            payload_hex=payload.hex(),
        )
        return []

    def _handle_login_request(self, payload: bytes) -> list[bytes]:
        parsed = parse_login_like_request(payload)
        if not parsed.exact_layout and len(payload) >= 10:
            # Shape-only runtime evidence; never retain credentials or their digest.
            slot48 = payload[10:58]
            tail48 = slot48.split(b"\0", 1)[1] if b"\0" in slot48 else b"x"
            self._log(logging.INFO, "unrecognized_login_shape",
                      packet_length=len(payload),
                      header_magic=f"0x{struct.unpack_from('<I', payload, 2)[0]:08x}",
                      account48_zero_padded=not any(tail48),
                      trailing32_lower_hex=_is_lower_hex32(payload[-32:]),
                      trailing16_all_zero=payload[-16:] == b"\0" * 16)
        self._log(
            logging.INFO,
            "parsed_login_request",
            exact_layout=parsed.exact_layout,
            magic_hex=f"0x{parsed.magic:08x}" if parsed.magic is not None else None,
            magic_matches_expected=(
                parsed.magic == EXPECTED_LOGIN_MAGIC if parsed.magic is not None else None
            ),
            account=parsed.account,
            password_md5_is_lower_hex=parsed.password_md5_is_lower_hex,
            unverified_fields={
                "field_06_u16": parsed.field_06_u16,
                "field_08_u16": parsed.field_08_u16,
            },
        )

        if self.state != ConnectionState.CONNECTED:
            self._log(
                logging.WARNING,
                "unexpected_login_in_state",
                expected_state=ConnectionState.CONNECTED.value,
            )

        if not parsed.exact_layout and self.config.strict_login_length:
            return [build_login_response(LoginStatus.VERSION_MISMATCH)]

        if self.account_store is not None:
            # Database mode never inherits the diagnostic stub's permissive login.
            self.state = ConnectionState.CONNECTED
            self.account = None
            self.password_md5 = None
            valid = (
                parsed.exact_layout and parsed.magic == EXPECTED_LOGIN_MAGIC
                and parsed.password_md5_is_lower_hex
                and self.account_store.verify_md5(parsed.account or "", parsed.password_md5 or "")
            )
            if not valid:
                self._log(logging.INFO, "account_login_rejected", account=parsed.account)
                return [build_login_response(LoginStatus.INVALID_CREDENTIALS)]

        if parsed.exact_layout:
            if parsed.magic != EXPECTED_LOGIN_MAGIC:
                self._log(
                    logging.WARNING,
                    "unexpected_login_magic",
                    received=f"0x{parsed.magic:08x}",
                    expected=f"0x{EXPECTED_LOGIN_MAGIC:08x}",
                )
                if self.config.strict_magic:
                    return [build_login_response(LoginStatus.VERSION_MISMATCH)]
            if not parsed.account:
                return [build_login_response(LoginStatus.INVALID_CREDENTIALS)]
            self.account = parsed.account
            self.password_md5 = parsed.password_md5

        self.state = ConnectionState.AUTHENTICATED
        replies = [build_login_response(LoginStatus.SUCCESS)]
        if self.config.push_server_state_on_login:
            replies.append(build_server_state_response(self.config.servers))
        return replies

    def _handle_select_server(self, payload: bytes) -> list[bytes]:
        parsed = parse_select_server_request(payload)
        self._log(
            logging.INFO,
            "parsed_select_server",
            exact_layout=parsed.exact_layout,
            server_index=parsed.server_index,
            unverified_fields={
                "field_02_u16": parsed.field_02_u16,
            },
        )
        if self.state != ConnectionState.AUTHENTICATED:
            self._log(
                logging.WARNING,
                "select_server_before_auth",
                current_state=self.state.value,
            )
            return [build_select_server_response(SelectServerStatus.SERVER_OFFLINE_1)]

        if parsed.exact_layout and parsed.server_index is not None:
            if self.config.servers:
                entry = self.config.server_by_index(parsed.server_index)
                if entry is None:
                    self._log(
                        logging.WARNING,
                        "unknown_server_index",
                        server_index=parsed.server_index,
                    )
                    return [build_select_server_response(SelectServerStatus.SERVER_OFFLINE_1)]
                self.selected_server = entry
        elif self.config.strict_login_length:
            return [build_select_server_response(SelectServerStatus.SERVER_OFFLINE_1)]

        self.state = ConnectionState.SERVER_SELECTED
        return [build_select_server_response(SelectServerStatus.SUCCESS)]

    def _handle_server_state_request(self, payload: bytes) -> list[bytes]:
        self._log(
            logging.INFO,
            "parsed_server_state_request",
            length=len(payload),
            unverified_trailing_hex=payload[2:].hex(),
        )
        return [build_server_state_response(self.config.servers)]


class GameHandshakeSession:
    """Conservative diagnostic session for EngineCore's game-server port (e.g. 7003).

    Logs EngineCore's proven first handshake (0x01/0x01, 90 bytes) and second-stage
    gateway handshake (0x02/0x01, 54 bytes). When explicitly enabled, delegates only
    statically closed role/hall packets to ``PostAuthSessionMachine``; unknown packets
    are logged without fabricated replies.
    """

    def __init__(
        self,
        conn_id: int,
        peer: Any,
        config: GatewayConfig,
        logger: logging.Logger,
        account_store: AccountStore | None = None,
        auth_tickets: AuthTickets | None = None,
        character_store: CharacterStore | None = None,
        room_service: LocalRoomEntryService | None = None,
        level_store: LevelStore | None = None,
        wallet_store: WalletStore | None = None,
        shop_service: LocalShopService | None = None,
        battle_ground: Any = None,
        battle_world: Any = None,
        battle_environment: Any = None,
        equipment_service: Any = None,
        signin_service: Any = None,
        reward_store: Any = None,
        chat_hub: Any = None,
        mailbox: Any = None,
        social_service: Any = None,
        special_assets: Any = None,
        cake_store: Any = None,
        magicbox_service: Any = None,
        vip_bag_service: Any = None,
        item_service: Any = None,
        outer_growth_service: Any = None,
        wave13_service: Any = None,
        sessions_registry: dict[int, Any] | None = None,
        cake_room_pool: Any = None,
        redeem_code_service: Any = None,
        anti_addiction_service: Any = None,
        item_buff_service: Any = None,
        passive_skill_service: Any = None,
        sns_share_service: Any = None,
        challenge_quest_service: Any = None,
        vote_kick_service: Any = None,
        escape_service: Any = None,
        map_editor: Any = None,
    ) -> None:
        self.conn_id = conn_id
        self.peer = peer
        self.config = config
        self.logger = logger
        self.account_store = account_store or (AccountStore(config.account_db) if config.account_db else None)
        self.auth_tickets = auth_tickets or AuthTickets()
        # Explicit --local-character-name stays a temporary diagnostic override.
        # Normal database-backed sessions bind characters to the ticket owner.
        self.character_store = character_store
        if self.account_store is not None and config.postauth_character_name is None:
            self.character_store = self.character_store or CharacterStore(self.account_store.path)
        self.level_store = level_store
        self.wallet_store = wallet_store
        self.shop_service = shop_service
        self.equipment_service = equipment_service
        self.signin_service = signin_service
        self._signin_sent_date: str | None = None
        self._signin_retry_at = 0.0
        if config.persistent_player_data:
            if self.account_store is None or config.postauth_character_name is not None:
                raise ValueError('persistent player data requires account-backed characters')
            self.level_store = self.level_store or LevelStore(self.account_store.path)
            self.wallet_store = self.wallet_store or WalletStore(self.account_store.path)
        if config.equipment_catalog is not None:
            if self.equipment_service is None:
                try:
                    from server.myhero_equipment_service import build_local_equipment_service
                except ModuleNotFoundError:
                    from myhero_equipment_service import build_local_equipment_service
                self.equipment_service = build_local_equipment_service(
                    self.account_store.path, report_path=config.equipment_catalog)
            self._configure_equipment_snapshot()
        if config.signin_catalog is not None and self.signin_service is None:
            try:
                from server.myhero_signin_service import build_local_signin_service
            except ModuleNotFoundError:
                from myhero_signin_service import build_local_signin_service
            self.signin_service = build_local_signin_service(
                self.account_store.path, config.signin_catalog)
        self.authenticated_account: str | None = None
        self.selected_character_id: int | None = None
        self.battle = None
        self.reward_store=reward_store
        self.special_assets=special_assets
        self.cake_store=cake_store
        self.chat_hub=chat_hub
        self.map_editor=map_editor
        self.mailbox=mailbox
        self.social_service=social_service
        self.magicbox_service = magicbox_service
        if self.magicbox_service is None and self.wallet_store is not None:
            try:
                from server.myhero_magicbox_service import LocalMagicBoxService
            except ModuleNotFoundError:
                from myhero_magicbox_service import LocalMagicBoxService
            self.magicbox_service = LocalMagicBoxService(self.wallet_store)
        self.vip_bag_service = vip_bag_service
        if self.vip_bag_service is None and self.wallet_store is not None:
            try:
                from server.myhero_vip_bag_service import LocalVipBagService
            except ModuleNotFoundError:
                from myhero_vip_bag_service import LocalVipBagService
            self.vip_bag_service = LocalVipBagService(self.account_store.path)
        self.item_service = item_service
        if self.item_service is None and self.wallet_store is not None:
            try:
                from server.myhero_item_service import LocalItemService
            except ModuleNotFoundError:
                from myhero_item_service import LocalItemService
            self.item_service = LocalItemService(self.account_store.path)
        self.outer_growth_service = outer_growth_service
        if self.outer_growth_service is None and self.wallet_store is not None:
            try:
                from server.myhero_outer_growth_service import LocalOuterGrowthService
            except ModuleNotFoundError:
                from myhero_outer_growth_service import LocalOuterGrowthService
            self.outer_growth_service = LocalOuterGrowthService(
                self.account_store.path, wallet_store=self.wallet_store,
                initial_award_type=self.config.online_award_type,
            )
        self.wave13_service = wave13_service
        if self.wave13_service is None and self.wallet_store is not None:
            try:
                from server.myhero_wave13_service import LocalWave13Service
            except ModuleNotFoundError:
                from myhero_wave13_service import LocalWave13Service
            self.wave13_service = LocalWave13Service(
                self.account_store.path,
                character_store=self.character_store,
                wallet_store=self.wallet_store,
                mailbox=self.mailbox,
                shop_catalog=getattr(self.shop_service, "catalog", None),
            )
        self.sessions_registry = sessions_registry
        if self.sessions_registry is not None:
            self.sessions_registry[self.conn_id] = self
        try:
            from server.myhero_cake_runtime import CakeRoomPool
        except ModuleNotFoundError:
            from myhero_cake_runtime import CakeRoomPool
        self.cake_room_pool = cake_room_pool if cake_room_pool is not None else CakeRoomPool()
        self.redeem_code_service = redeem_code_service
        self.anti_addiction_service = anti_addiction_service
        self.item_buff_service = item_buff_service
        self.passive_skill_service = passive_skill_service
        self.sns_share_service = sns_share_service
        self.challenge_quest_service = challenge_quest_service
        self.vote_kick_service = vote_kick_service
        self.escape_service = escape_service
        self._system_config_synced = False
        if self.account_store is not None:
            try:
                from server.myhero_wave17_systems import (
                    AntiAddictionService,
                    BattleVoteKickService,
                    ChallengeQuestService,
                    EscapePenaltyAndAnnounceService,
                    ItemBuffCardService,
                    PassiveSkillTreeService,
                    RedeemCodeService,
                    SnsShareService,
                )
            except ModuleNotFoundError:
                from myhero_wave17_systems import (
                    AntiAddictionService,
                    BattleVoteKickService,
                    ChallengeQuestService,
                    EscapePenaltyAndAnnounceService,
                    ItemBuffCardService,
                    PassiveSkillTreeService,
                    RedeemCodeService,
                    SnsShareService,
                )
            if self.redeem_code_service is None:
                self.redeem_code_service = RedeemCodeService(
                    self.account_store.path, wallet_store=self.wallet_store
                )
            if self.anti_addiction_service is None:
                self.anti_addiction_service = AntiAddictionService(self.account_store.path)
            if self.item_buff_service is None:
                self.item_buff_service = ItemBuffCardService(self.account_store.path)
            if self.passive_skill_service is None:
                self.passive_skill_service = PassiveSkillTreeService(self.account_store.path)
            if self.sns_share_service is None:
                self.sns_share_service = SnsShareService(
                    self.account_store.path, wallet_store=self.wallet_store
                )
            if self.challenge_quest_service is None:
                self.challenge_quest_service = ChallengeQuestService(self.account_store.path)
            if self.vote_kick_service is None:
                self.vote_kick_service = BattleVoteKickService(self.item_buff_service)
            if self.escape_service is None:
                self.escape_service = EscapePenaltyAndAnnounceService(
                    self.account_store.path, self.item_buff_service
                )
        self.pending_frames=[]
        self._last_hall_list=None
        if chat_hub is not None:chat_hub.register(self)
        self.battle_ground = battle_ground
        self.battle_world = battle_world
        self.battle_environment = battle_environment
        if config.battle_environment_file is not None and battle_environment is None:
            try:
                from server.myhero_environment import MapEnvironment
            except ModuleNotFoundError:
                from myhero_environment import MapEnvironment
            self.battle_environment=MapEnvironment.load(config.battle_environment_file)
        if config.experimental_battles and battle_ground is None:
            try:
                from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
            except ModuleNotFoundError:
                from myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
            self.battle_ground = BattleGround.load(config.battle_collision_file,
                map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        if config.battle_world_file is not None and battle_world is None:
            try:
                from server.myhero_battle_world import BattleWorldLayout
            except ModuleNotFoundError:
                from myhero_battle_world import BattleWorldLayout
            self.battle_world = BattleWorldLayout.load(config.battle_world_file,config.battle_collision_file)
        self.room_service = ((room_service or LocalRoomEntryService())
                             if config.experimental_rooms else None)
        self.last_game_auth: ParsedLoginPacket | None = None
        self.last_gateway_auth: ParsedGatewayAuthPacket | None = None
        self.postauth_machine: PostAuthSessionMachine | None = None
        if config.accept_gateway_auth:
            character = None
            if config.postauth_character_name is not None:
                character = CharacterRecord(
                    char_id=config.postauth_character_id,
                    char_name=config.postauth_character_name,
                    sex=config.postauth_character_sex,
                )
            self.postauth_machine = PostAuthSessionMachine(
                target_landing=(
                    GameProcType.SQUARE
                    if config.postauth_landing == "square"
                    else GameProcType.HALL
                ),
                character=character,
                default_char_id=config.postauth_character_id,
                default_char_name=config.postauth_character_name or "Hero001",
                server_time_ms=int(time.time() * 1000),
                logger=logger,
            )

    def _log(self, level: int, event: str, **fields: Any) -> None:
        self.logger.log(
            level,
            format_structured_log(
                event,
                role="game",
                conn_id=self.conn_id,
                peer=str(self.peer),
                **fields,
            ),
        )

    def _persistent_character_mode(self) -> bool:
        return (self.account_store is not None and self.character_store is not None
                and self.config.postauth_character_name is None)

    def _room_peers(self, *, phase_filter=None) -> list[Any]:
        if self.room_service is None or self.selected_character_id is None:
            return []
        my_room = self.room_service.registry.room_for_character(self.selected_character_id)
        if my_room is None:
            return []
        pool = (
            tuple(self.sessions_registry.values())
            if self.sessions_registry is not None
            else (tuple(self.chat_hub.sessions.values()) if self.chat_hub is not None else ())
        )
        peers = []
        for peer in pool:
            if peer is self or peer.selected_character_id is None or peer.postauth_machine is None:
                continue
            if phase_filter is not None and peer.postauth_machine.phase not in phase_filter:
                continue
            proom = self.room_service.registry.room_for_character(peer.selected_character_id)
            if proom is not None and proom.room_id == my_room.room_id:
                peers.append(peer)
        return peers

    def _broadcast_room(self, frames: list[bytes] | tuple[bytes, ...], *, phase_filter=None) -> None:
        if not frames:
            return
        for peer in self._room_peers(phase_filter=phase_filter):
            for raw in frames:
                if len(peer.pending_frames) < 256:
                    peer.pending_frames.append(raw)

    def _broadcast_battle_world(self, frames: list[bytes] | tuple[bytes, ...]) -> None:
        """Broadcast shared world-state and camp-resource frames to battle peers in the same room."""
        if not frames or not self.config.enable_multiplayer_rooms or self.battle is None:
            return
        try:
            from server.myhero_shared_battle import split_broadcast_frames
        except ModuleNotFoundError:
            from myhero_shared_battle import split_broadcast_frames
        all_peers, same_camp = split_broadcast_frames(frames)
        if not all_peers and not same_camp:
            return
        peers = self._room_peers(phase_filter=(PostAuthPhase.BATTLE,))
        if not peers:
            return
        my_camp = self.battle.camp
        for peer in peers:
            for raw in all_peers:
                if len(peer.pending_frames) < 256:
                    peer.pending_frames.append(raw)
            if same_camp and peer.battle is not None and peer.battle.camp == my_camp:
                for raw in same_camp:
                    if len(peer.pending_frames) < 256:
                        peer.pending_frames.append(raw)

    def _effective_main_capacity(self) -> int:
        default_cap = self.shop_service.capacity if self.shop_service is not None else 15
        if (
            self.vip_bag_service is not None
            and self.authenticated_account is not None
            and self.selected_character_id is not None
        ):
            try:
                caps = self.vip_bag_service.get_bag_capacities(
                    self.authenticated_account, expected_char_id=self.selected_character_id
                )
                return max(default_cap, min(25, int(caps.get(1, default_cap))))
            except (ValueError, sqlite3.Error):
                pass
        return default_cap

    def _equipped_item_ids_for(self, account: str | None, char_id: int | None) -> tuple[int, ...]:
        """Collect all currently equipped item base IDs (bag_id == 3, PackageID.EQUIP) for EquipBase/Suite scaling."""
        if not account or not char_id or self.shop_service is None:
            return ()
        try:
            items = self.shop_service.inventory.list_for_account(account)
            return tuple(int(it.item_id) for it in items if int(it.bag_id) == 3)
        except (ValueError, AttributeError, sqlite3.Error):
            return ()

    def build_wave18_login_frames(self, char_id: int) -> list[bytes]:
        """Build native Wave 18 login sync frames: 07/2a ItemBuff batch, 07/5a SNS Share bitmap, VIP expiry 07/4b..4c."""
        frames: list[bytes] = []
        try:
            from server.myhero_wave18_codec import (
                encode_open_temp_backpack_s2c,
                encode_room_channels_s2c,
                encode_runoff_cooldown_s2c,
                encode_share_init_flags_s2c,
                encode_vip_expiry_notice_s2c,
            )
        except ModuleNotFoundError:
            from myhero_wave18_codec import (
                encode_open_temp_backpack_s2c,
                encode_room_channels_s2c,
                encode_runoff_cooldown_s2c,
                encode_share_init_flags_s2c,
                encode_vip_expiry_notice_s2c,
            )
        if self.config.experimental_gameplay:
            # S2C 07/54 (0x100812c8 -> 0x100328f0): enable 新手频道(2) & 初级频道(3) in RoomManager+0x1f4
            frames.append(encode_room_channels_s2c((2, 3)))
        if self.item_service is not None and hasattr(self.item_service, "encode_login_item_buffs"):
            try:
                frames.append(self.item_service.encode_login_item_buffs(char_id))
            except (ValueError, sqlite3.Error):
                pass
            try:
                flee_st = self.item_service.wave18_store.get_flee_state(char_id)
                if flee_st.get("cooldown_remaining", 0) > 0:
                    frames.append(encode_runoff_cooldown_s2c(int(flee_st["cooldown_until_ts"])))
            except (ValueError, sqlite3.Error, AttributeError):
                pass
        if self.wave13_service is not None and hasattr(self.wave13_service, "count_temporary_bag_items"):
            try:
                if self.wave13_service.count_temporary_bag_items(char_id) > 0:
                    frames.append(encode_open_temp_backpack_s2c())
            except (ValueError, sqlite3.Error):
                pass
        if self.sns_share_service is not None:
            try:
                mask = self.sns_share_service.share_flag_mask(char_id)
                nodes = [n for n in range(1, 32) if mask & (1 << (n - 1))]
                frames.append(encode_share_init_flags_s2c(nodes))
            except (ValueError, sqlite3.Error):
                pass
        if self.vip_bag_service is not None and self.authenticated_account is not None:
            try:
                with self.vip_bag_service.wallets._connection() as db:
                    vrow = db.execute(
                        "SELECT vip_level, expire_at FROM character_vip WHERE char_id=?",
                        (int(char_id),),
                    ).fetchone()
                if vrow is not None and int(vrow[1]) > 0:
                    rem = int(vrow[1]) - int(time.time())
                    if rem <= 0:
                        frames.append(encode_vip_expiry_notice_s2c(0, int(vrow[0]), expired=True))
                    elif rem <= 3 * 86400:
                        frames.append(encode_vip_expiry_notice_s2c(max(1, rem // 86400), int(vrow[0]), expired=False))
            except (ValueError, sqlite3.Error, AttributeError):
                pass
        return frames

    def _settle_before_battle_close(self) -> None:
        # SharedBattleWorld can finish a peer's match between socket polls.
        # Persist that result before discarding the session. Never auto-open a box.
        battle = self.battle
        character = self.postauth_machine.character if self.postauth_machine is not None else None
        if (self.reward_store is None or battle is None or not battle.finished or battle.reward_granted
                or character is None or self.authenticated_account is None
                or self.selected_character_id != character.char_id
                or battle.character.char_id != character.char_id):
            return
        try:
            self._collect_battle_reward()
        except (sqlite3.Error, ValueError) as error:
            self._log(logging.ERROR, 'battle_reward_storage_error', match_id=battle.match_id,
                      char_id=character.char_id, reason=str(error))

    def _release_room(self) -> None:
        peers = self._room_peers() if self.config.enable_multiplayer_rooms else []
        departed_id = self.selected_character_id
        drop_frames: list[bytes] = []
        if self.battle is not None:
            self._settle_before_battle_close()
            # Record mid-battle flee penalty if leaving an active unfinished PvP/PvE match
            if (self.battle.loaded and not self.battle.finished and self.battle.cake is None
                    and departed_id is not None and self.item_service is not None):
                try:
                    vip_lvl = (
                        int(self.vip_bag_service.get_vip_badge(departed_id)[0])
                        if self.vip_bag_service is not None else 0
                    )
                    exempt, _ = self.item_service.check_flee_exempt(departed_id, vip_level=vip_lvl, consume=True)
                    if not exempt:
                        rec = self.item_service.wave18_store.record_flee(departed_id, star_penalty=100)
                        cd_until = int(rec.get("cooldown_until_ts", 0))
                        if cd_until > 0 and len(self.pending_frames) < 256:
                            try:
                                from server.myhero_wave18_codec import encode_runoff_cooldown_s2c
                            except ModuleNotFoundError:
                                from myhero_wave18_codec import encode_runoff_cooldown_s2c
                            self.pending_frames.append(encode_runoff_cooldown_s2c(cd_until))
                except (ValueError, sqlite3.Error, AttributeError):
                    pass
            self.battle.close()
            drop_frames = list(getattr(self.battle, "_last_close_frames", ()))
            if departed_id is not None and peers:
                try:
                    from server.myhero_battle_vfx_codec import encode_battle_player_leave
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import encode_battle_player_leave
                drop_frames.append(encode_battle_player_leave(departed_id))
            self.battle = None
        if drop_frames and peers:
            try:
                from server.myhero_shared_battle import split_broadcast_frames
            except ModuleNotFoundError:
                from myhero_shared_battle import split_broadcast_frames
            all_drop, _ = split_broadcast_frames(drop_frames)
            for peer in peers:
                if peer.postauth_machine is not None and peer.postauth_machine.phase == PostAuthPhase.BATTLE:
                    for raw in all_drop:
                        if len(peer.pending_frames) < 256:
                            peer.pending_frames.append(raw)
        departure = None
        if self.room_service is not None:
            departure = self.room_service.leave(
                self.conn_id, migrate_host=self.config.enable_multiplayer_rooms
            )
        if departure is not None and peers and departed_id is not None:
            try:
                from server.myhero_room_service import encode_remove_prepare_player, encode_room_owner
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_room_service import encode_remove_prepare_player, encode_room_owner
                from myhero_outer_loop_codec import ChatSystemMessage
            out_frames = [encode_remove_prepare_player(departed_id)]
            if departure.new_host_char_id is not None:
                out_frames.append(encode_room_owner(departure.new_host_char_id))
                out_frames.append(ChatSystemMessage("原房主已离开，房主权限已自动移交。").encode())
            for peer in peers:
                for raw in out_frames:
                    if len(peer.pending_frames) < 256:
                        peer.pending_frames.append(raw)

    def _notify_friends_presence(self, char_id: int, online: bool) -> None:
        if self.social_service is None or not hasattr(self.social_service, "is_friend"):
            return
        try:
            from server.myhero_wave13_service import encode_friend_online_state
        except ModuleNotFoundError:
            from myhero_wave13_service import encode_friend_online_state
        frame = encode_friend_online_state(char_id, online)
        for peer in self._active_session_pool():
            pid = peer.selected_character_id
            if peer is self or pid is None or pid == char_id:
                continue
            if peer.postauth_machine is None or peer.postauth_machine.phase == PostAuthPhase.DISCONNECTED:
                continue
            try:
                if self.social_service.is_friend(pid, char_id) and len(peer.pending_frames) < 256:
                    peer.pending_frames.append(frame)
            except sqlite3.Error:
                continue

    def close(self) -> None:
        departed_char_id = self.selected_character_id
        if departed_char_id is not None and self.config.experimental_gameplay:
            self._notify_friends_presence(departed_char_id, False)
        if self.sessions_registry is not None:
            self.sessions_registry.pop(self.conn_id, None)
        if self.chat_hub is not None:self.chat_hub.unregister(self.conn_id)
        self.pending_frames.clear()
        self._release_room()
        self.selected_character_id = None
        self.authenticated_account = None
        if self.postauth_machine is not None:
            self.postauth_machine.phase = PostAuthPhase.DISCONNECTED

    def _handle_room_join(self, payload: bytes) -> list[bytes]:
        if self.room_service is None:
            return []
        machine = self.postauth_machine
        if (machine is None or self.selected_character_id is None
                or machine.phase not in (PostAuthPhase.HALL, PostAuthPhase.SQUARE, PostAuthPhase.PREPARE_ROOM)):
            return []
        try:
            try:
                from server.myhero_room_list_codec import EnterRoomRequest, EnterRoomErrorResponse
                from server.myhero_rooms import RoomNotFoundError, RoomFullError, AlreadyInRoomError
            except ModuleNotFoundError:
                from myhero_room_list_codec import EnterRoomRequest, EnterRoomErrorResponse
                from myhero_rooms import RoomNotFoundError, RoomFullError, AlreadyInRoomError
            request = EnterRoomRequest.decode(payload)
            self._load_owned_character()
            character = machine.character
            if character is None or character.char_id != self.selected_character_id:
                return []
            # Cross-scene C2S 0e/02 (EngineCore.dll 0x10024e5b InviteIntoRoomConfirm) is allowed
            # from SQUARE / PREPARE_ROOM when an active invite exists for (room_id, char_id).
            invited = self.room_service.has_invite(request.room_id, character.char_id)
            if machine.phase != PostAuthPhase.HALL and not invited:
                return []
            # Refuse joining a room whose host is already in battle.
            pool = (
                tuple(self.sessions_registry.values())
                if self.sessions_registry is not None
                else (tuple(self.chat_hub.sessions.values()) if self.chat_hub is not None else ())
            )
            try:
                target_room = self.room_service.registry.get_room(request.room_id)
            except RoomNotFoundError:
                return [EnterRoomErrorResponse(request.room_id, 1).encode()]
            for peer in pool:
                if peer.selected_character_id == target_room.host_char_id and peer.battle is not None:
                    return [EnterRoomErrorResponse(request.room_id, 5).encode()]
            # If accepting an invite while already inside another PrepareRoom, cleanly leave old room first.
            if machine.phase == PostAuthPhase.PREPARE_ROOM:
                cur_room = self.room_service.registry.room_for_character(character.char_id)
                if cur_room is not None and cur_room.room_id != request.room_id:
                    self._release_room()
            bypass_pw = self.room_service.consume_invite(request.room_id, character.char_id)
            try:
                room_id, self_frames, peer_frames = self.room_service.join(
                    self.conn_id,
                    character,
                    request.room_id,
                    password=request.password,
                    bypass_password=bypass_pw,
                    include_map_config=bool(self.config.experimental_gameplay),
                )
            except RoomNotFoundError:
                return [EnterRoomErrorResponse(request.room_id, 1).encode()]
            except RoomFullError:
                return [EnterRoomErrorResponse(request.room_id, 2).encode()]
            except AlreadyInRoomError:
                return [EnterRoomErrorResponse(request.room_id, 5).encode()]
            except RoomStateError as err:
                msg = str(err)
                code = 3 if msg == "password_required" else 4 if msg == "wrong_password" else 5
                return [EnterRoomErrorResponse(request.room_id, code).encode()]
            machine.phase = PostAuthPhase.PREPARE_ROOM
            machine.scene_sync_acked = False
            self._broadcast_room(peer_frames, phase_filter=(PostAuthPhase.PREPARE_ROOM,))
            self._log(
                logging.INFO,
                "multiplayer_room_joined",
                room_id=room_id,
                char_id=character.char_id,
                peer_count=len(self._room_peers()),
            )
            return self._merge_cosmetic_frames(self_frames)
        except ValueError as exc:
            self._log(logging.WARNING, "room_join_rejected", reason=str(exc))
            return []

    def _active_session_pool(self) -> tuple[Any, ...]:
        if self.sessions_registry is not None:
            return tuple(self.sessions_registry.values())
        if self.chat_hub is not None:
            return tuple(self.chat_hub.sessions.values())
        return ()

    def _handle_quick_join(self, payload: bytes) -> list[bytes]:
        if self.room_service is None:
            return []
        machine = self.postauth_machine
        if machine is None or machine.phase != PostAuthPhase.HALL or self.selected_character_id is None:
            return []
        try:
            try:
                from server.myhero_room_service import decode_fast_enter_room
                from server.myhero_room_list_codec import EnterRoomErrorResponse
                from server.myhero_rooms import RoomNotFoundError, RoomFullError, AlreadyInRoomError
            except ModuleNotFoundError:
                from myhero_room_service import decode_fast_enter_room
                from myhero_room_list_codec import EnterRoomErrorResponse
                from myhero_rooms import RoomNotFoundError, RoomFullError, AlreadyInRoomError
            mode_type, map_id, _flag = decode_fast_enter_room(payload)
            self._load_owned_character()
            character = machine.character
            if character is None or character.char_id != self.selected_character_id:
                return []
            fighting_hosts = {
                p.selected_character_id
                for p in self._active_session_pool()
                if p.selected_character_id is not None and p.battle is not None
            }
            target_room = self.room_service.find_quick_join_room(
                mode_type=mode_type, map_id=map_id, busy_host_ids=fighting_hosts
            )
            if target_room is None:
                return [EnterRoomErrorResponse(0, 6).encode()]
            try:
                room_id, self_frames, peer_frames = self.room_service.join(
                    self.conn_id, character, target_room.room_id, password=""
                )
            except RoomNotFoundError:
                return [EnterRoomErrorResponse(target_room.room_id, 1).encode()]
            except RoomFullError:
                return [EnterRoomErrorResponse(target_room.room_id, 2).encode()]
            except AlreadyInRoomError:
                return [EnterRoomErrorResponse(target_room.room_id, 5).encode()]
            except RoomStateError:
                return [EnterRoomErrorResponse(target_room.room_id, 6).encode()]
            machine.phase = PostAuthPhase.PREPARE_ROOM
            machine.scene_sync_acked = False
            self._broadcast_room(peer_frames, phase_filter=(PostAuthPhase.PREPARE_ROOM,))
            self._log(
                logging.INFO,
                "quick_join_room_entered",
                room_id=room_id,
                char_id=character.char_id,
                mode_type=mode_type,
                map_id=map_id,
            )
            return self._merge_cosmetic_frames(self_frames)
        except ValueError as exc:
            self._log(logging.WARNING, "quick_join_rejected", reason=str(exc))
            return []

    def _handle_room_kick(self, payload: bytes) -> list[bytes]:
        if self.room_service is None:
            return []
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (
            machine is None
            or machine.phase != PostAuthPhase.PREPARE_ROOM
            or not machine.scene_sync_acked
            or machine.character is None
            or char_id is None
            or machine.character.char_id != char_id
        ):
            return []
        try:
            try:
                from server.myhero_room_service import decode_kick_player_request
                from server.myhero_postauth_codec import EnterHallCommand, SceneSyncFinishCommand, SceneLoadDataType
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_room_service import decode_kick_player_request
                from myhero_postauth_codec import EnterHallCommand, SceneSyncFinishCommand, SceneLoadDataType
                from myhero_outer_loop_codec import ChatSystemMessage
            target_char_id = decode_kick_player_request(payload)
            peers_before = self._room_peers()
            target_peer = next(
                (p for p in peers_before if p.selected_character_id == target_char_id),
                None,
            )
            # Item-function hook: 防踢卡 (1-8) blocks kick; 反踢卡 (1-9) reverses kick onto the host!
            if self.item_service is not None and target_peer is not None:
                defense = self.item_service.check_kick_defense(target_char_id)
                if defense == "block":
                    notice_target = ChatSystemMessage("您的【防踢卡】生效，已免疫房主踢出！").encode()
                    if len(target_peer.pending_frames) < 256:
                        target_peer.pending_frames.append(notice_target)
                    return [ChatSystemMessage("踢出失败：对方拥有【防踢卡】保护！").encode()]
                if defense == "reverse":
                    # Reverse-kick the host out to Hall and auto-migrate room ownership!
                    self._release_room()
                    machine.phase = PostAuthPhase.HALL
                    machine.scene_sync_acked = False
                    notice_target = ChatSystemMessage("您的【反踢卡】生效，已将房主反踢出房间！").encode()
                    if len(target_peer.pending_frames) < 256:
                        target_peer.pending_frames.append(notice_target)
                    return [
                        EnterHallCommand().encode(),
                        self._hall_list_payload(),
                        SceneSyncFinishCommand(load_data_type=SceneLoadDataType.HALL).encode(),
                        ChatSystemMessage("对方拥有【反踢卡】，您已被反踢出房间！").encode(),
                    ]
            _departure, rem_frame = self.room_service.kick_member(
                self.conn_id, char_id, target_char_id
            )
            rem_frames = [rem_frame] if isinstance(rem_frame, (bytes, bytearray)) else list(rem_frame)
            for peer in peers_before:
                if peer is target_peer:
                    continue
                for raw in rem_frames:
                    if len(peer.pending_frames) < 256:
                        peer.pending_frames.append(raw)
            if target_peer is not None and target_peer.postauth_machine is not None:
                if target_peer.battle is not None:
                    target_peer.battle.close()
                    target_peer.battle = None
                target_peer.postauth_machine.phase = PostAuthPhase.HALL
                target_peer.postauth_machine.scene_sync_acked = False
                hall_frames = [
                    EnterHallCommand().encode(),
                    target_peer._hall_list_payload(),
                    SceneSyncFinishCommand(load_data_type=SceneLoadDataType.HALL).encode(),
                    ChatSystemMessage("您已被房主移出房间。").encode(),
                ]
                for raw in hall_frames:
                    if len(target_peer.pending_frames) < 256:
                        target_peer.pending_frames.append(raw)
            self._log(
                logging.INFO,
                "room_member_kicked",
                host_char_id=char_id,
                target_char_id=target_char_id,
            )
            return list(rem_frames)
        except (RoomStateError, ValueError) as exc:
            self._log(logging.WARNING, "room_kick_rejected", reason=str(exc))
            return []

    def _handle_room_invite(self, payload: bytes) -> list[bytes]:
        if self.room_service is None:
            return []
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (
            machine is None
            or machine.phase != PostAuthPhase.PREPARE_ROOM
            or not machine.scene_sync_acked
            or machine.character is None
            or char_id is None
            or machine.character.char_id != char_id
        ):
            return []
        try:
            try:
                from server.myhero_room_service import (
                    decode_invite_player_request,
                    encode_room_invite_popup,
                )
                from server.myhero_outer_loop_codec import ChatSystemMessage
                from server.myhero_battle_codec import require_battle_map
            except ModuleNotFoundError:
                from myhero_room_service import (
                    decode_invite_player_request,
                    encode_room_invite_popup,
                )
                from myhero_outer_loop_codec import ChatSystemMessage
                from myhero_battle_codec import require_battle_map
            target_ids = set(decode_invite_player_request(payload))
            room = self.room_service.registry.room_for_character(char_id)
            if room is None:
                return []
            try:
                mode_type = require_battle_map(room.map_id).mode_type
            except ValueError:
                mode_type = 1
            invite_pkt = encode_room_invite_popup(
                mode_type, room.room_id, machine.character.char_name
            )
            sent = 0
            declined = 0
            for peer in self._active_session_pool():
                pid = peer.selected_character_id
                if pid is None or pid == char_id or pid not in target_ids:
                    continue
                if peer.postauth_machine is None or peer.postauth_machine.phase in (
                    PostAuthPhase.BATTLE,
                    PostAuthPhase.BATTLE_LOADING,
                    PostAuthPhase.DISCONNECTED,
                ):
                    continue
                if pid in room.players:
                    continue
                if self.outer_growth_service is not None:
                    flags = self.outer_growth_service.get_privacy_flags(pid) or {}
                    if flags.get("decline_battle"):
                        declined += 1
                        continue
                if len(peer.pending_frames) < 256:
                    self.room_service.record_invite(room.room_id, pid)
                    peer.pending_frames.append(invite_pkt)
                    sent += 1
            self._log(
                logging.INFO,
                "room_invite_sent",
                room_id=room.room_id,
                inviter_char_id=char_id,
                targets=sorted(target_ids),
                delivered=sent,
            )
            if sent > 0:
                msg = f"已向 {sent} 位玩家发送房间邀请。"
            elif declined > 0:
                msg = "对方已开启拒绝战斗邀请。"
            else:
                msg = "目标玩家当前不在线或无法接收邀请。"
            return [ChatSystemMessage(msg).encode()]
        except ValueError as exc:
            self._log(logging.WARNING, "room_invite_rejected", reason=str(exc))
            return []

    def _handle_room_owner_data(self, payload: bytes) -> list[bytes]:
        if len(payload) != 6 or self.selected_character_id is None:
            return []
        try:
            try:
                from server.myhero_room_service import encode_room_owner_data
            except ModuleNotFoundError:
                from myhero_room_service import encode_room_owner_data
            target_char_id = int.from_bytes(payload[2:6], "little")
            name = ""
            for peer in self._active_session_pool():
                if (
                    peer.selected_character_id == target_char_id
                    and peer.postauth_machine is not None
                    and peer.postauth_machine.character is not None
                ):
                    name = peer.postauth_machine.character.char_name
                    break
            if not name and self.character_store is not None:
                try:
                    with self.character_store._connection() as db:
                        row = db.execute(
                            "SELECT char_name FROM characters WHERE char_id = ?",
                            (target_char_id,),
                        ).fetchone()
                        if row is not None:
                            name = str(row[0])
                except sqlite3.Error:
                    pass
            return [encode_room_owner_data(target_char_id, name.encode("utf-8"))]
        except ValueError:
            return []

    def _handle_room_entry(self, payload: bytes) -> list[bytes] | None:
        if self.room_service is None or payload[:2] != b'\x0e\x00':
            return None
        machine = self.postauth_machine
        if (machine is None or machine.phase not in
                (PostAuthPhase.SQUARE, PostAuthPhase.HALL, PostAuthPhase.PREPARE_ROOM)):
            self._log(logging.WARNING, 'room_entry_rejected', reason='character_not_selected')
            return []
        try:
            request = decode_create_room_request(payload)
            self._load_owned_character()
            character = machine.character
            if character is None or character.char_id != self.selected_character_id:
                self._log(logging.WARNING, 'room_entry_rejected', reason='character_not_selected')
                return []
            solo_map = {5: 801, 9: 802, 7: 206}.get(request.game_mode)
            if solo_map is not None:
                room_id, responses = self.room_service.enter_solo_with_frames(
                    self.conn_id, character, solo_map)
            else:
                room_id, responses = self.room_service.enter(
                    self.conn_id,
                    character,
                    request,
                    include_map_config=bool(self.config.experimental_gameplay),
                )
        except (RoomCodecError, RoomStateError) as exc:
            self._log(logging.WARNING, 'room_entry_rejected', reason=str(exc))
            return []
        machine.phase = PostAuthPhase.PREPARE_ROOM
        machine.scene_sync_acked = False
        self._log(logging.INFO, 'experimental_room_entry', room_id=room_id,
                  char_id=character.char_id, game_mode=request.game_mode,
                  prepare_map_id=self.room_service.profile.prepare_map_id,
                  match_map_id=self.room_service.profile.match_map_id,
                  profile='provisional_local_values', response_lengths=[len(p) for p in responses])
        return self._merge_cosmetic_frames(responses)

    def _configure_equipment_snapshot(self):
        if self.shop_service is not None and self.equipment_service is not None:
            service = self.equipment_service
            allowed = frozenset(self.shop_service.catalog.stack_limits)
            try:
                try:
                    from server.myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
                except ModuleNotFoundError:
                    from myhero_item_equip_message_catalog import ITEM_BASE_CATALOG
                allowed = allowed | frozenset(ITEM_BASE_CATALOG.keys())
            except Exception:
                pass
            # Use the same SQLite snapshot already read by the shop. No extra
            # connection or stale historical item coordinates during retries.
            self.shop_service.encode_inventory = (
                lambda items, main_capacity=None: service.encode_inventory_items(
                    items, allowed_item_ids=allowed, main_capacity=main_capacity
                )
            )

    def _merge_cosmetic_frames(self, frames):
        if self.equipment_service is None or self.selected_character_id is None:
            return frames
        try:
            from server.myhero_loadout_codec import ActorEquipSyncCommand
        except ModuleNotFoundError:
            from myhero_loadout_codec import ActorEquipSyncCommand
        result = []
        saw_spawn = merged = False
        for raw in frames:
            if raw[:2] == b'\x04\x01' and int.from_bytes(raw[2:6], 'little') == self.selected_character_id:
                saw_spawn = True
            if raw[:2] == b'\x04\x24' and int.from_bytes(raw[2:6], 'little') == self.selected_character_id:
                command = ActorEquipSyncCommand.decode(raw)
                slots = {item.equip_pos:item.item_base_id for item in command.items}
                raw = self.equipment_service.build_actor_equip_sync_frame(
                    self.authenticated_account, right_weapon_item_id=slots.get(129, 0),
                    left_shield_item_id=slots.get(130, 0))
                merged = True
            result.append(raw)
        if saw_spawn and not merged:
            frame = self.equipment_service.build_actor_equip_sync_frame(self.authenticated_account)
            index = next((i for i,p in enumerate(result) if p[:2] == b'\x02\x0d'), len(result))
            result.insert(index, frame)
        return result

    def _handle_equipment(self, payload):
        if payload[:2] not in (b'\x06\x07', b'\x06\x04'):
            return None
        if self.equipment_service is None and self.item_service is None:
            return []
        machine = self.postauth_machine
        if (machine is None or machine.character is None or self.selected_character_id is None
                or machine.character.char_id != self.selected_character_id
                or not machine.scene_sync_acked
                or machine.phase not in (PostAuthPhase.SQUARE, PostAuthPhase.HALL,
                                          PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE)):
            return []
        # Route non-equipment storage bag drags/swaps/merges (bags 1, 4, 6) through LocalItemService
        # while preserving EquipmentService for all Equip(3) transitions.
        if self.item_service is not None and self.authenticated_account is not None:
            try:
                if payload[:2] == b'\x06\x07' and len(payload) == 8:
                    inst_id, dst_pos = struct.unpack_from('<IH', payload, 2)
                    dst_bag = dst_pos & 0xFF
                    dst_slot = (dst_pos >> 8) & 0xFF
                    if dst_bag in (1, 4, 6) and not self.item_service.is_equipped_instance(
                        self.authenticated_account, self.selected_character_id, inst_id
                    ):
                        return self.item_service.move_item(
                            self.authenticated_account,
                            self.selected_character_id,
                            inst_id,
                            dst_bag,
                            dst_slot,
                            encode_frame,
                        )
                elif payload[:2] == b'\x06\x04' and len(payload) == 12:
                    src_id, dst_id = struct.unpack_from('<II', payload, 2)
                    if (
                        not self.item_service.is_equipped_instance(
                            self.authenticated_account, self.selected_character_id, src_id
                        )
                        and not self.item_service.is_equipped_instance(
                            self.authenticated_account, self.selected_character_id, dst_id
                        )
                    ):
                        return self.item_service.swap_or_merge_items(
                            self.authenticated_account,
                            self.selected_character_id,
                            src_id,
                            dst_id,
                            encode_frame,
                        )
            except (ValueError, sqlite3.Error) as error:
                self._log(logging.WARNING, 'item_move_swap_rejected', reason=str(error))
                return []
        if self.equipment_service is None:
            return []
        try:
            try:
                from server.myhero_equipment_service import EquipmentServiceError
            except ModuleNotFoundError:
                from myhero_equipment_service import EquipmentServiceError
            result = self.equipment_service.handle_c2s_packet(
                self.authenticated_account, payload, expected_char_id=self.selected_character_id,
                char_level=machine.character.level,
                prepare_delivery=lambda frames: tuple(encode_frame(p) for p in frames))
            frames = list(result.frames)
            if machine.phase in (PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE):
                weapon = self.battle.main_loadout.weapon_item_id if self.battle is not None else 0
                equip_frame = self.equipment_service.build_actor_equip_sync_frame(
                    self.authenticated_account, right_weapon_item_id=weapon,
                    left_shield_item_id=getattr(self.battle, 'main_shield_item_id', 0))
                frames.append(equip_frame)
                if machine.phase == PostAuthPhase.BATTLE and self.battle is not None:
                    self._broadcast_battle_world([equip_frame])
                    if self.battle.gameplay and hasattr(self.battle, 'refresh_equipment_profile'):
                        eq_ids = self._equipped_item_ids_for(self.authenticated_account, self.selected_character_id)
                        extra_eq = self.battle.refresh_equipment_profile(eq_ids)
                        if extra_eq:
                            frames.extend(extra_eq)
                            self._broadcast_battle_world(extra_eq)
            self._log(logging.INFO, 'equipment_changed', action=result.action,
                      char_id=result.char_id, instance_id=result.moved_instance_id,
                      equipped=result.snapshot.equipped_by_pos)
            return frames
        except (EquipmentServiceError, ValueError) as error:
            self._log(logging.WARNING, 'equipment_rejected', reason=str(error))
            return []

    def _signin_main_snapshot(self, items):
        # A persistent sign-in server can run without the shop or equipment
        # modules. Restore Main only, using viewed=True for existing items.
        try:
            from server.myhero_inventory_codec import build_login_snapshot_frames
        except ModuleNotFoundError:
            from myhero_inventory_codec import build_login_snapshot_frames
        main = tuple(item for item in items if item.bag_id == 1)
        return build_login_snapshot_frames(main, main_capacity=self._effective_main_capacity())

    async def refresh_signin_date(self) -> list[bytes]:
        # Square entry asks once and RequestOpenDailySignWindow reuses the
        # cached flags. A player online at midnight needs a fresh 07/62.
        machine = self.postauth_machine
        if (self._signin_sent_date is None or self.signin_service is None
                or machine is None or not machine.scene_sync_acked
                or machine.phase not in (PostAuthPhase.SQUARE, PostAuthPhase.HALL, PostAuthPhase.PREPARE_ROOM)
                or machine.character is None or machine.character.char_id != self.selected_character_id
                or not self.authenticated_account or time.monotonic() < self._signin_retry_at):
            return []
        if self.signin_service.current_date() <= self._signin_sent_date:
            return []
        self._signin_retry_at = time.monotonic() + 5.0
        # Reuse the read-only query route off the event loop. A failed read
        # leaves the previous date intact and retries with a short delay.
        return await asyncio.to_thread(self._handle_signin, b'\x07\x60')

    def _handle_signin(self, payload):
        if payload[:2] not in (b'\x07\x60', b'\x07\x64', b'\x07\x65'):
            return None
        if self.signin_service is None:
            return None  # Retain the diagnostic state-machine behavior unless enabled.
        machine = self.postauth_machine
        if (machine is None or machine.character is None or self.selected_character_id is None
                or machine.character.char_id != self.selected_character_id
                or machine.phase not in (PostAuthPhase.SQUARE, PostAuthPhase.HALL,
                                         PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE)):
            return []
        # Square::Enter queries before 04/1a; claims require the completed scene.
        if payload[:2] != b'\x07\x60' and not machine.scene_sync_acked:
            return []
        try:
            try:
                from server.myhero_signin_service import SignInServiceError
                from server.myhero_money_codec import encode_money_snapshot
            except ModuleNotFoundError:
                from myhero_signin_service import SignInServiceError
                from myhero_money_codec import encode_money_snapshot
            result = self.signin_service.handle_c2s_payload(
                self.authenticated_account, payload, expected_char_id=self.selected_character_id,
                prepare_delivery=lambda result: tuple(encode_frame(p) for p in result.frames))
            frames = list(result.frames)
            if getattr(result, 'idempotent', False):
                # Recover a committed reward after an interrupted response without
                # crediting again. Full snapshots also preserve worn cosmetics.
                snapshot = self.signin_service.snapshot_for_relogin(
                    self.authenticated_account, expected_char_id=self.selected_character_id)
                frames = [snapshot.signin_frame]
                if self.equipment_service is not None:
                    frames.extend(
                        self.equipment_service.encode_inventory_items(
                            snapshot.items, main_capacity=self._effective_main_capacity()
                        )
                    )
                elif self.shop_service is not None:
                    frames.extend(
                        self.shop_service._encode_inventory(
                            snapshot.items, capacity=self._effective_main_capacity()
                        )
                    )
                else:
                    frames.extend(self._signin_main_snapshot(snapshot.items))
                frames.append(encode_money_snapshot(cash=snapshot.balance.cash,
                    bind=snapshot.balance.bind, unbind=snapshot.balance.unbind))
            self._signin_sent_date = result.state.current_date
            self._signin_retry_at = 0.0
            self._log(logging.INFO, 'signin_result', char_id=self.selected_character_id,
                      command=payload[1], applied=getattr(result, 'applied', False),
                      sign_days=result.state.sign_days, signed_today=result.state.signed_today)
            return frames
        except (SignInServiceError, ValueError, sqlite3.Error) as error:
            self._log(logging.WARNING, 'signin_rejected', reason=str(error))
            # No invented error opcode. A well-formed rejected claim can still
            # restore the authoritative buttons without a success animation.
            if len(payload) == 2 and payload[1] != 0x60:
                try:
                    restored = self.signin_service.query_state(
                        self.authenticated_account, expected_char_id=self.selected_character_id)
                    self._signin_sent_date = restored.state.current_date
                    return list(restored.frames)
                except (SignInServiceError, ValueError, sqlite3.Error):
                    pass
            return []

    def _load_owned_character(self) -> None:
        if not self._persistent_character_mode() or self.postauth_machine is None:
            return
        if self.authenticated_account is None:
            self.postauth_machine.character = None
            return
        profile = self.character_store.get_for_account(self.authenticated_account)
        level = (self.level_store.get_for_account(self.authenticated_account).level
                 if profile is not None and self.level_store is not None else 1)
        self.postauth_machine.character = (CharacterRecord(
            char_id=profile.char_id, char_name=profile.char_name, sex=profile.sex,
            level=level,
        ) if profile is not None else None)

    def _wallet_snapshot(self) -> bytes:
        # Kept here to leave diagnostic/no-database sessions independent of the
        # optional player-data wire codec. Never accept client-supplied balances.
        try:
            from server.myhero_money_codec import encode_money_snapshot
        except ModuleNotFoundError:
            from myhero_money_codec import encode_money_snapshot
        balance = self.wallet_store.get_for_account(self.authenticated_account)
        if balance.char_id != self.selected_character_id:
            raise ValueError('wallet does not belong to the selected character')
        return encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind)

    def _handle_battle_control(self, payload: bytes) -> list[bytes] | None:
        if not self.config.experimental_battles:
            return None
        if payload[:2] == b'\x0e\x3f':
            # C2S 0e/3f (2B, 0x101ca890 CancelFightLoading): abort battle loading cleanly.
            machine = self.postauth_machine
            char_id = self.selected_character_id
            if (len(payload) != 2 or machine is None or char_id is None
                    or machine.phase not in (PostAuthPhase.BATTLE_LOADING, PostAuthPhase.BATTLE)):
                return []
            if self.battle is not None:
                peers = self._room_peers(phase_filter=(PostAuthPhase.BATTLE_LOADING, PostAuthPhase.BATTLE))
                self._settle_before_battle_close()
                self.battle.close()
                self.battle = None
                if peers:
                    try:
                        from server.myhero_battle_vfx_codec import encode_battle_player_leave
                    except ModuleNotFoundError:
                        from myhero_battle_vfx_codec import encode_battle_player_leave
                    leave_pkt = encode_battle_player_leave(char_id)
                    for peer in peers:
                        if len(peer.pending_frames) < 256:
                            peer.pending_frames.append(leave_pkt)
            machine.phase = PostAuthPhase.PREPARE_ROOM
            machine.scene_sync_acked = True
            self._log(logging.INFO, 'battle_loading_cancelled', char_id=char_id)
            return []
        if payload[:2] not in (b'\x0e\x17', b'\x0e\x19', b'\x0e\x37', b'\x04\x1a'):
            return None
        machine = self.postauth_machine
        if payload[:2] == b'\x04\x1a' and (machine is None or machine.phase != PostAuthPhase.BATTLE):
            return None  # Preserve existing Square/Hall/PrepareRoom ACK handling.
        try:
            try:
                from server import myhero_battle_codec as bc
                from server.myhero_battle_service import LocalBattleSession
                from server.myhero_battle_world import BattleWorldLayout
            except ModuleNotFoundError:
                import myhero_battle_codec as bc
                from myhero_battle_service import LocalBattleSession
                from myhero_battle_world import BattleWorldLayout
            request = bc.decode_c2s_battle_control(payload)
            char_id = self.selected_character_id
            if (machine is None or machine.character is None or char_id is None
                    or machine.character.char_id != char_id or self.room_service is None
                    or not self.room_service.owns_character(self.conn_id, char_id)):
                raise ValueError('battle actor is not selected and owned')
            if isinstance(request, bc.StartBattleRequest):
                if machine.phase != PostAuthPhase.PREPARE_ROOM or not machine.scene_sync_acked:
                    return []
                if not self.room_service.is_host(self.conn_id, char_id):
                    raise ValueError('only the room host may start battle')
                room = self.room_service.registry.room_for_character(char_id)
                extra_profile = (
                    self.special_assets.map_profile(room.map_id)
                    if self.special_assets is not None and room.map_id not in (1, 501)
                    else None
                )
                if extra_profile is not None:
                    ground = self.special_assets.ground_for_map(room.map_id)
                    world_kind = 'LOCAL_SOLO_ZOMBIE' if room.map_id == 401 else 'LOCAL_SOLO_EXTRA_MAP'
                    loaded_extra = (
                        self.special_assets.world_layout_for_map(room.map_id)
                        # The generic PvP template already contains an upgraded worker
                        # building. The guide spawns its own, in order. Editor overrides
                        # below remain explicit.
                        if room.map_id not in (301, 401, 801) else None
                    )
                    world_layout = (
                        loaded_extra if loaded_extra is not None else BattleWorldLayout(
                            room.map_id, (), world_kind, extra_profile['collision_sha256']
                        )
                    )
                    environment = self.special_assets.environment_for_map(room.map_id)
                else:
                    world = self.battle_world
                    if self.config.battle_world_file is not None:
                        # Re-read only before a new battle. Bad edits leave the
                        # player in PrepareRoom; an active battle keeps its own layout.
                        world = BattleWorldLayout.load(
                            self.config.battle_world_file, self.config.battle_collision_file
                        )
                        if self.config.experimental_gameplay and world.map_id != room.map_id:
                            from dataclasses import replace
                            world = replace(world, map_id=room.map_id)  # Same reviewed miwusenlin scene/collision.
                    ground = self.battle_ground
                    world_layout = world
                    environment = self.battle_environment
                if self.map_editor is not None:
                    coll_sha = world_layout.source_sha256 if world_layout is not None else ''
                    world_layout = self.map_editor.store.load_layout_for_map(
                        room.map_id, coll_sha, fallback_layout=world_layout
                    )
                move_speed = self.room_service._entry_profile().move_speed
                eq_ids = self._equipped_item_ids_for(self.authenticated_account, self.selected_character_id)
                host_passive_mods = (
                    self.passive_skill_service.active_modifiers(char_id)
                    if self.passive_skill_service is not None else {}
                )
                host_item_cards = (
                    tuple(self.item_buff_service.active_cards(char_id).keys())
                    if self.item_buff_service is not None else ()
                )
                battle = LocalBattleSession(
                    machine.character,
                    map_id=room.map_id,
                    ground=ground,
                    move_speed=move_speed,
                    world_layout=world_layout,
                    environment=environment,
                    world_pickups=self.config.experimental_world_pickups,
                    harvest=self.config.experimental_harvest,
                    gameplay=self.config.experimental_gameplay,
                    special_assets=self.special_assets,
                    enable_bot=not self.config.disable_battle_bot,
                    equipped_item_ids=eq_ids,
                    passive_modifiers=host_passive_mods,
                    active_item_cards=host_item_cards,
                    **(self.room_service.battle_options(self.conn_id) if self.config.experimental_gameplay else {}),
                )
                if self.map_editor is not None:
                    self.map_editor.apply_saved_anchors(battle)
                frames = battle.start_frames()
                self.battle = battle
                machine.phase = PostAuthPhase.BATTLE_LOADING
                machine.scene_sync_acked = False
                if self.config.enable_multiplayer_rooms:
                    try:
                        from server.myhero_shared_battle import SharedBattleWorld
                    except ModuleNotFoundError:
                        from myhero_shared_battle import SharedBattleWorld
                    shared_world = SharedBattleWorld(room.room_id, battle)
                    for peer in self._room_peers(phase_filter=(PostAuthPhase.PREPARE_ROOM,)):
                        if peer.postauth_machine is None or peer.postauth_machine.character is None:
                            continue
                        peer_opts = (
                            self.room_service.battle_options(peer.conn_id)
                            if self.config.experimental_gameplay
                            else {'camp': self.room_service.camp_for_character(peer.selected_character_id)}
                        )
                        peer_eq_ids = peer._equipped_item_ids_for(
                            peer.authenticated_account, peer.selected_character_id
                        )
                        peer_cid = peer.postauth_machine.character.char_id
                        peer_passive_mods = (
                            self.passive_skill_service.active_modifiers(peer_cid)
                            if self.passive_skill_service is not None else {}
                        )
                        peer_item_cards = (
                            tuple(self.item_buff_service.active_cards(peer_cid).keys())
                            if self.item_buff_service is not None else ()
                        )
                        peer_battle = LocalBattleSession(
                            peer.postauth_machine.character,
                            map_id=room.map_id,
                            ground=ground,
                            move_speed=move_speed,
                            world_layout=world_layout,
                            environment=environment,
                            world_pickups=self.config.experimental_world_pickups,
                            harvest=self.config.experimental_harvest,
                            gameplay=self.config.experimental_gameplay,
                            special_assets=self.special_assets,
                            enable_bot=False,
                            shared_world=shared_world,
                            equipped_item_ids=peer_eq_ids,
                            passive_modifiers=peer_passive_mods,
                            active_item_cards=peer_item_cards,
                            **peer_opts,
                        )
                        peer_battle.match_id = battle.match_id
                        peer_battle.end_time_sec = battle.end_time_sec
                        if peer.item_service is not None:
                            try:
                                p_noble, _ = peer.item_service.check_noble_privilege(peer_cid, consume=False)
                                peer_battle._noble_privilege = bool(peer_battle._noble_privilege or p_noble)
                                if hasattr(peer.item_service, "has_killer_highlight"):
                                    peer_battle._killer_hint_active = bool(
                                        peer_battle._killer_hint_active or peer.item_service.has_killer_highlight(peer_cid)
                                    )
                            except (ValueError, sqlite3.Error):
                                pass
                        peer.battle = peer_battle
                        peer.postauth_machine.phase = PostAuthPhase.BATTLE_LOADING
                        peer.postauth_machine.scene_sync_acked = False
                        for sf in peer_battle.start_frames():
                            if len(peer.pending_frames) < 256:
                                peer.pending_frames.append(sf)
                self._log(logging.INFO, 'battle_map_load_started', map_id=room.map_id,
                          char_id=char_id, bot_id=battle.bot_id)
                return frames
            if isinstance(request, bc.BattleMapLoadedAck):
                if machine.phase != PostAuthPhase.BATTLE_LOADING or self.battle is None:
                    return []
                frames = self._merge_cosmetic_frames(self.battle.map_loaded(request.map_id))
                if frames and self.config.enable_multiplayer_rooms:
                    try:
                        from server.myhero_prepare_room_codec import PreparePlayer
                        from server.myhero_postauth_codec import ScenePlayerPosCommand
                        from server.myhero_loadout_codec import build_actor_loadout_frames
                    except ModuleNotFoundError:
                        from myhero_prepare_room_codec import PreparePlayer
                        from myhero_postauth_codec import ScenePlayerPosCommand
                        from myhero_loadout_codec import build_actor_loadout_frames
                    peer_spawns = []
                    for peer in self._room_peers(phase_filter=(PostAuthPhase.BATTLE_LOADING, PostAuthPhase.BATTLE)):
                        if peer.battle is None or peer.postauth_machine is None or peer.postauth_machine.character is None:
                            continue
                        pch = peer.postauth_machine.character
                        ppos = peer.battle.main_position_at(peer.battle.now_ms())
                        vip_lvl, vip_type = (
                            self.vip_bag_service.get_vip_badge(pch.char_id)
                            if self.vip_bag_service is not None else (0, 0)
                        )
                        pp = PreparePlayer.from_text(
                            pch.char_id, pch.char_name, encoding='gbk',
                            sex=int(pch.sex), level=pch.level, camp=peer.battle.camp,
                            field_43=vip_lvl, field_44=vip_type,
                            label_id=self.outer_growth_service.active_label(pch.char_id) if self.outer_growth_service else 0,
                        )
                        peer_spawns.append(bc.encode_add_battle_player(pp))
                        peer_spawns.append(ScenePlayerPosCommand(
                            char_id=pch.char_id,
                            pos_x=ppos[0],
                            pos_y=bc.wire_y_from_ground_y(ppos[1]),
                            pos_z=ppos[2],
                            f32_at_12=peer.battle.move_speed,
                            f32_at_1a=3.0,
                            u32_at_1f=peer.battle.main_hp,
                            u32_at_23=peer.battle.main_max_hp,
                        ).encode())
                        peer_loadout = list(build_actor_loadout_frames(
                            pch.char_id, peer.battle.main_loadout, is_main_player=False, include_shield=True
                        ))
                        if peer.equipment_service is not None and peer.authenticated_account is not None:
                            try:
                                peer_eq_frame = peer.equipment_service.build_actor_equip_sync_frame(
                                    peer.authenticated_account,
                                    right_weapon_item_id=peer.battle.main_loadout.weapon_item_id,
                                    left_shield_item_id=getattr(peer.battle, 'main_shield_item_id', 0),
                                )
                                if any(raw[:2] == b'\x04\x24' for raw in peer_loadout):
                                    peer_loadout = [
                                        peer_eq_frame if raw[:2] == b'\x04\x24' else raw
                                        for raw in peer_loadout
                                    ]
                                else:
                                    peer_loadout.append(peer_eq_frame)
                            except (ValueError, sqlite3.Error):
                                pass
                        peer_spawns.extend(peer_loadout)
                    if self.battle.shared_world is not None:
                        peer_spawns.extend(self.battle.shared_world.build_live_carry_frames(exclude_char_id=char_id))
                    if peer_spawns:
                        sync_idx = next((i for i, raw in enumerate(frames) if raw[:2] == b'\x02\x0d'), len(frames))
                        frames = frames[:sync_idx] + peer_spawns + frames[sync_idx:]
                if frames and self.config.experimental_gameplay and self.battle.cake is None:
                    if self.item_service is not None:
                        try:
                            noble_ok, _ = self.item_service.check_noble_privilege(char_id, consume=False)
                            self.battle._noble_privilege = bool(self.battle._noble_privilege or noble_ok)
                            if hasattr(self.item_service, "has_killer_highlight"):
                                self.battle._killer_hint_active = bool(
                                    self.battle._killer_hint_active or self.item_service.has_killer_highlight(char_id)
                                )
                        except (ValueError, sqlite3.Error):
                            pass
                    hud_frames = self.battle.build_wave18_hud_start_frames()
                    if hud_frames:
                        sync_idx = next((i for i, raw in enumerate(frames) if raw[:2] == b'\x02\x0d'), len(frames))
                        frames = frames[:sync_idx] + hud_frames + frames[sync_idx:]
                if frames:
                    machine.phase = PostAuthPhase.BATTLE
                    machine.scene_sync_acked = False
                    self._log(logging.INFO, 'battle_actor_initialization', map_id=request.map_id,
                              char_id=char_id, bot_id=self.battle.bot_id,
                              loadout=self.battle.main_loadout.name,
                              weapon_item_id=self.battle.main_loadout.weapon_item_id,
                              shield_item_id=self.battle.main_shield_item_id,
                              learned_skills=list(self.battle.main_loadout.skill_ids),
                              world_npc_count=(len(self.battle.world_layout.objects)
                                               if self.battle.world_layout is not None else 0),
                              ground_weapon_count=len(self.battle.ground_weapons),
                              lengths=[len(raw) for raw in frames])
                else:
                    self._log(logging.WARNING, 'battle_map_ack_rejected', map_id=request.map_id)
                return frames
            if isinstance(request, bc.SceneSyncAck):
                if machine.phase == PostAuthPhase.BATTLE and self.battle is not None:
                    machine.scene_sync_acked = True
                    self.battle.scene_ready()
                    self._log(logging.INFO, 'battle_scene_ready', char_id=char_id)
                    out_ready: list[bytes] = []
                    if self.config.experimental_gameplay and self.battle.shared_world is not None:
                        sw = self.battle.shared_world
                        sw.loaded_char_ids.add(int(char_id))
                        try:
                            from server.myhero_battle_vfx_codec import encode_fight_loading_ok_count
                        except ModuleNotFoundError:
                            from myhero_battle_vfx_codec import encode_fight_loading_ok_count
                        ok_frame = encode_fight_loading_ok_count(len(sw.loaded_char_ids))
                        self._broadcast_battle_world([ok_frame])
                        out_ready.append(ok_frame)
                    if self.battle.cake is None and hasattr(self.battle, 'scene_ready_frames'):
                        ready_suite = self.battle.scene_ready_frames()
                        if ready_suite:
                            out_ready.extend(ready_suite)
                            self._broadcast_battle_world(
                                [f for f in ready_suite if f[:2] in (b'\x08\x12', b'\x08\x09', b'\x07\x08')]
                            )
                    if self.map_editor is not None:
                        try:
                            from server.myhero_outer_loop_codec import ChatSystemMessage
                        except ModuleNotFoundError:
                            from myhero_outer_loop_codec import ChatSystemMessage
                        ed_url = (
                            f"http://{self.map_editor.web_host}:{self.map_editor.web_port}"
                            if self.map_editor.web_port else "聊天指令模式"
                        )
                        out_ready.append(
                            ChatSystemMessage(
                                f"[地图建造插件已就绪] 输入 /edit 查看指令，或打开可视化建造台 {ed_url} 实时放置/保存建筑！"
                            ).encode()
                        )
                    if self.battle.cake is not None:
                        if self.reward_store is not None and self.authenticated_account is not None:
                            try:
                                from server.myhero_battle_vfx_codec import encode_cake_cream_count
                            except ModuleNotFoundError:
                                from myhero_battle_vfx_codec import encode_cake_cream_count
                            cream = int(getattr(self.battle.cake, 'cream_count', 0))
                            out_ready.append(encode_cake_cream_count(cream))
                        # Push Cake Room player roster (S2C 0e/48) immediately on entry so CakeRoomPlayerList.lua populates.
                        try:
                            from server.myhero_prepare_room_codec import PreparePlayer
                            from server.myhero_battle_codec import encode_add_battle_player
                        except ModuleNotFoundError:
                            from myhero_prepare_room_codec import PreparePlayer
                            from myhero_battle_codec import encode_add_battle_player
                        members = self.cake_room_pool.list_members(char_id) or (
                            [machine.character] if machine.character is not None else []
                        )
                        for mch in members:
                            pl = PreparePlayer.from_text(
                                mch.char_id, mch.char_name, encoding='gbk', sex=mch.sex, level=mch.level, camp=1
                            )
                            out_ready.append(b'\x0e\x48' + encode_add_battle_player(pl)[2:])
                    return out_ready
                return []
            # Cancellation is a countdown UI request. No unproven cancel frame is
            # echoed after the synchronous map unload/load has already started.
            return []
        except (ValueError,OSError,KeyError,TypeError) as error:
            self._log(logging.WARNING, 'battle_control_rejected', reason=str(error))
            return []

    def _hall_list_payload(self, channel_type: int = 0):
        try:
            from server.myhero_room_list_codec import RoomListResponse,RoomListEntry,RoomState
        except ModuleNotFoundError:
            from myhero_room_list_codec import RoomListResponse,RoomListEntry,RoomState
        states={}
        if self.chat_hub is not None:
            for peer in tuple(self.chat_hub.sessions.values()):
                if peer.selected_character_id is None:continue
                state=RoomState.WAITING
                if peer.battle is not None:
                    state=(RoomState.FINAL if peer.battle.finished else RoomState.FIGHTING
                           if peer.battle.loaded else RoomState.WAIT_START_PK)
                states[peer.selected_character_id]=state
        prioritized_rooms = (
            self.room_service.list_rooms_prioritized(
                item_service=self.item_service,
                vip_bag_service=self.vip_bag_service,
            )
            if hasattr(self.room_service, 'list_rooms_prioritized')
            else self.room_service.registry.list_rooms()
        )
        entries=tuple(RoomListEntry(room.room_id,room.room_name,room.map_id,
            self.room_service.has_password(room.room_id),len(room.players),
            room.capacity,states.get(room.host_char_id,RoomState.WAITING))
            for room in prioritized_rooms
            if room.map_id!=301 and (
                channel_type == 0
                or not hasattr(self.room_service, 'room_channel')
                or self.room_service.room_channel(room.room_id) == channel_type
                or (channel_type == 2 and self.room_service.room_channel(room.room_id) not in (2, 3))
            ))
        return RoomListResponse(channel_type,entries).encode()

    def _hall_channel_frames(self) -> list[bytes]:
        """Build S2C 07/54 (enable channels 2=NEWER & 3=PRIMER) + channel 2 & channel 3 room lists."""
        try:
            from server.myhero_wave18_codec import encode_room_channels_s2c
        except ModuleNotFoundError:
            from myhero_wave18_codec import encode_room_channels_s2c
        ch2 = self._hall_list_payload(channel_type=2)
        ch3 = self._hall_list_payload(channel_type=3)
        return [encode_room_channels_s2c((2, 3)), ch2, ch3]

    def _refresh_hall_list(self):
        if (self.postauth_machine is None or self.postauth_machine.phase!=PostAuthPhase.HALL
                or self.selected_character_id is None):return []
        ch2 = self._hall_list_payload(channel_type=2)
        ch3 = self._hall_list_payload(channel_type=3)
        snapshot = (ch2, ch3)
        if snapshot == self._last_hall_list:return []
        prev = (
            self._last_hall_list
            if isinstance(self._last_hall_list, tuple) and len(self._last_hall_list) == 2
            else (None, None)
        )
        self._last_hall_list = snapshot
        changed = [cur for cur, old in zip(snapshot, prev) if cur != old]
        return changed + [b'\x02\x0d\x00']

    def poll(self) -> list[bytes]:
        pending,self.pending_frames=self.pending_frames,[]
        if self.config.experimental_gameplay and self.room_service is not None:
            pending.extend(self._refresh_hall_list())
        if (self.battle is None or self.postauth_machine is None
                or self.postauth_machine.phase != PostAuthPhase.BATTLE
                or not self.postauth_machine.scene_sync_acked):
            return pending
        try:
            battle_frames = self._merge_cosmetic_frames(self.battle.poll())
            if battle_frames:
                self._broadcast_battle_world(battle_frames)
            frames = pending + battle_frames
            if self.battle.cake is not None and self.postauth_machine.character is not None:
                self.postauth_machine.character=dataclasses.replace(self.postauth_machine.character,
                    level=self.battle.cake.last_progress.level)
            try:
                frames.extend(self._collect_battle_reward())
            except (sqlite3.Error,ValueError) as error:
                self._log(logging.ERROR,'battle_reward_storage_error',reason=str(error))
            self._log_battle_health(frames)
            return frames
        except (ValueError,sqlite3.Error) as error:
            self._log(logging.ERROR, 'bot_update_rejected', reason=str(error))
            if self.battle.cake is not None:return pending
            self.battle.active = False
            return pending  # Keep the human connection and unrelated queued delivery alive.

    def _reward_delivery(self, balance, progress, applied, *, extra=(), chest_reward=None):
        try:
            from server.myhero_money_codec import encode_money_snapshot
            from server.myhero_battle_interact_codec import FightRewardBoxDataResponse
            from server.myhero_social_service import _cumulative_exp
            from server.myhero_wave18_codec import encode_level_up_s2c, encode_score_exp_sync_s2c
        except ModuleNotFoundError:
            from myhero_money_codec import encode_money_snapshot
            from myhero_battle_interact_codec import FightRewardBoxDataResponse
            from myhero_social_service import _cumulative_exp
            from myhero_wave18_codec import encode_level_up_s2c, encode_score_exp_sync_s2c
        frames = [encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind)]
        if applied:
            # 07/1e dispatches UpdateBoxItem (0x100b5fe9). Lua 4211 consumes a
            # grid slot on animation completion, even for a stars-only box.
            if chest_reward is not None:
                stars, exp = chest_reward
                frames.append(FightRewardBoxDataResponse(stars=stars, exp=exp, level=progress.level).encode())
            total_exp = _cumulative_exp(progress.level, progress.exp)
            frames.append(encode_score_exp_sync_s2c(total_exp, total_exp))
            if progress.level > self.postauth_machine.character.level:
                frames.append(encode_level_up_s2c(progress.level))
        frames.extend(extra)
        for raw in frames:
            encode_frame(raw)
        return tuple(frames)

    def _collect_battle_reward(self):
        battle = self.battle
        if self.reward_store is None or battle is None or battle.mode_type == 4 or not battle.finished:
            return []
        if battle.reward_granted:
            return battle.finish_reward_window()
        now = battle.now_ms()
        if now - battle.started_ms < 30000 or battle.activity_count < 1:
            battle.reward_granted = True
            return []
        try:
            from server.myhero_battle_world import WorldNpc
            from server.myhero_progression_economy_catalog import get_vip_entry
        except ModuleNotFoundError:
            from myhero_battle_world import WorldNpc
            from myhero_progression_economy_catalog import get_vip_entry

        cid = self.selected_character_id
        outcome = 'draw' if battle.win_camp == 0 else 'win' if battle.win_camp == battle.camp else 'loss'
        # Existing local payout schedule. A match result cannot be inferred
        # from the adjusted amounts (a doubled draw equals an ordinary win).
        base_cash, base_exp = {'win': (50, 100), 'draw': (25, 50), 'loss': (10, 25)}[outcome]
        chest = WorldNpc(0x55000001, 16007, battle.camp, battle.main_position_at(now),
                         (0, 0.0, 0, 0, 0), 'reward_chest')
        deadline = now // 1000 + 15
        previous_level = self.postauth_machine.character.level
        details = {}
        updates = []

        def resolve(db, actor):
            ts = int(time.time())
            cash, exp = base_cash, base_exp
            vip_level = 0
            if self.vip_bag_service is not None:
                state = self.vip_bag_service._read_vip(db, actor, ts)
                if state.vip_type:
                    vip_level = state.vip_level
            vip = get_vip_entry(vip_level) if vip_level else None
            limit = 1
            if vip is not None:
                limit = min(3, 1 + max(0, int(vip.add_war_box_open_num)))
                cash = round(cash * (1 + vip.add_war_award_money_percent)) + vip.add_war_award_money_value
                exp = round(exp * (1 + vip.add_war_award_exp_percent)) + vip.add_war_award_exp_value
            protection = False
            fine = 0
            if self.item_service is not None:
                exp_mult, star_mult = self.item_service.match_multipliers_in_transaction(
                    db, actor, ts, updates=updates)
                exp *= exp_mult
                cash *= star_mult
                fine = self.item_service.wave18_store.apply_star_penalty_in_transaction(db, actor, cash)
                cash -= fine
                if outcome == 'loss':
                    protection, card_frames = self.item_service.protect_match_loss_in_transaction(db, actor, ts)
                    updates.extend(card_frames)
            details.update(cash=cash, exp=exp, outcome=outcome, loss_protected=protection,
                           vip_level=vip_level, box_limit=limit, fine=fine)
            return details

        def deliver(balance, progress, applied):
            extra = list(updates)
            if self.config.experimental_gameplay:
                extra.extend(battle.build_post_match_wave18_frames(
                    deadline_sec=deadline, box_limit=details['box_limit']))
            extra.append(chest.spawn_frame())
            return self._reward_delivery(balance, progress, applied, extra=extra)

        def record(db, actor):
            if self.wave13_service is not None:
                self.wave13_service.record_daily_stat_in_transaction(
                    db, actor, init_level=previous_level, exp=details['exp'],
                    star=details['cash'], complete_war_times=1)

        receipt = self.reward_store.grant(
            self.authenticated_account, cid, 'battle:' + battle.match_id, cash=base_cash, exp=base_exp,
            resolve_match=resolve, prepare_delivery=deliver, apply_mutation=record)
        battle.reward_granted = True
        if not receipt.applied:
            return []
        battle.reward_chest = chest
        battle.reward_box_limit = details['box_limit']
        battle.reward_deadline_sec = deadline if self.config.experimental_gameplay else None
        self.postauth_machine.character = dataclasses.replace(
            self.postauth_machine.character, level=receipt.progress.level)
        self._log(logging.INFO, 'battle_reward_applied', match_id=battle.match_id,
                  char_id=cid, applied=True, **details)
        return list(receipt.frames)

    def _claim_battle_chest(self, npc_id):
        battle = self.battle
        if (self.reward_store is None or battle is None or not battle.finished
                or not battle.reward_granted or battle.reward_chest is None or battle.chest_claimed
                or npc_id != battle.reward_chest.instance_id):
            return []
        now = battle.now_ms()
        if battle.reward_deadline_sec is not None and now // 1000 >= battle.reward_deadline_sec:
            return battle.finish_reward_window()
        if not battle._in_melee_range(battle.main_position_at(now), battle.reward_chest.position, 4):
            raise ValueError('reward chest is outside trigger reach')
        try:
            from server.myhero_scene_npc_codec import encode_remove_scene_npc
        except ModuleNotFoundError:
            from myhero_scene_npc_codec import encode_remove_scene_npc
        index = battle.reward_boxes_opened + 1
        operation = 'chest:' + battle.match_id + (f':{index}' if index > 1 else '')
        next_chest = None
        extra = [encode_remove_scene_npc(npc_id)]
        if index < battle.reward_box_limit:
            next_chest = dataclasses.replace(battle.reward_chest, instance_id=npc_id + 1)
            extra.append(next_chest.spawn_frame())
        stars, exp = 10, 25
        receipt = self.reward_store.grant(self.authenticated_account, self.selected_character_id,
            operation, cash=stars, exp=exp,
            prepare_delivery=lambda b, p, a: self._reward_delivery(b, p, a, chest_reward=(stars, exp), extra=extra))
        battle.reward_boxes_opened = index
        battle.reward_chest = next_chest
        battle.chest_claimed = next_chest is None
        if self.postauth_machine.character is not None:
            self.postauth_machine.character = dataclasses.replace(
                self.postauth_machine.character, level=receipt.progress.level)
        self._log(logging.INFO, 'battle_chest_claimed', match_id=battle.match_id,
                  char_id=self.selected_character_id, applied=receipt.applied, box=index)
        return list(receipt.frames)

    def _log_battle_health(self, frames: list[bytes]) -> None:
        for raw in frames:
            if raw[:2] == b'\x09\x00':
                self._log(logging.INFO, 'battle_npc_hp_changed',
                          npc_id=int.from_bytes(raw[2:6], 'little'),
                          hp=int.from_bytes(raw[6:10], 'little'))
            if raw[:2] == b'\x04\x18' and self.battle is not None and self.battle.harvest is not None:
                obj_id=int.from_bytes(raw[3:7], 'little')
                if obj_id in self.battle.harvest.ground:
                    self._log(logging.INFO, 'battle_resource_on_ground', obj_id=obj_id,
                              item_id=int.from_bytes(raw[7:9], 'little'))
            if raw[:2] == b'\x07\x02':
                char_id, max_hp, current_hp = struct.unpack_from('<III', raw, 2)
                self._log(logging.INFO, 'battle_hp_changed', char_id=char_id,
                          current_hp=current_hp, max_hp=max_hp)
            elif raw[:2] == b'\x04\x15':
                self._log(logging.INFO, 'battle_actor_died',
                          char_id=int.from_bytes(raw[2:6], 'little'))
            elif raw[:2] in (b'\x04\x4b', b'\x04\x4c', b'\x04\x4d', b'\x04\x4e', b'\x07\x42'):
                w13 = getattr(self, 'wave13_service', None)
                cid = getattr(self, 'selected_character_id', None)
                if w13 is not None and cid is not None:
                    try:
                        if raw[:2] == b'\x04\x4d' and len(raw) >= 10:
                            killer, victim = struct.unpack_from('<II', raw, 2)
                            if killer == cid:
                                w13.record_daily_stat(cid, kill_num=1)
                            elif victim == cid:
                                w13.record_daily_stat(cid, killed_num=1)
                        elif raw[:2] == b'\x04\x4b' and len(raw) >= 6:
                            if struct.unpack_from('<I', raw, 2)[0] == cid:
                                w13.record_daily_stat(cid, first_blood_times=1)
                        elif raw[:2] == b'\x04\x4c' and len(raw) >= 4:
                            streak = struct.unpack_from('<H', raw, 2)[0]
                            w13.record_daily_stat(cid, serial_kill=streak)
                        elif raw[:2] == b'\x04\x4e' and len(raw) == 2:
                            w13.record_daily_stat(cid, revenge_times=1)
                        elif raw[:2] == b'\x07\x42' and getattr(self, 'battle', None) is not None and self.battle.cake is not None:
                            w13.record_daily_stat(cid, use_cream_num=1)
                    except (sqlite3.Error, ValueError):
                        pass
            elif raw[:2] == b'\x08\x09':
                status_id=int.from_bytes(raw[7:9], 'little')
                if status_id==2:
                    self._log(logging.INFO, 'battle_actor_respawned',
                              char_id=int.from_bytes(raw[2:6], 'little'))
                elif status_id==3:
                    self._log(logging.INFO, 'battle_water_changed',
                              char_id=int.from_bytes(raw[2:6], 'little'),inside=False)
            elif raw[:2] == b'\x08\x12' and int.from_bytes(raw[7:9], 'little')==3:
                self._log(logging.INFO, 'battle_water_changed',
                          char_id=int.from_bytes(raw[2:6], 'little'),inside=True)
            elif raw[:2] == b'\x07\x08':
                char_id,speed=struct.unpack_from('<If',raw,2)
                self._log(logging.INFO, 'battle_speed_changed',char_id=char_id,speed=speed)

    def _handle_world_pickup(self, payload: bytes) -> list[bytes] | None:
        if payload[:2] != b'\x04\x10':
            return None
        if not self.config.experimental_world_pickups:
            return []
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (self.battle is None or machine is None or machine.phase != PostAuthPhase.BATTLE
                or not machine.scene_sync_acked or machine.character is None
                or char_id != machine.character.char_id or self.room_service is None
                or not self.room_service.owns_character(self.conn_id, char_id)):
            self._log(logging.WARNING, 'battle_pickup_rejected', reason='actor_not_ready_or_owned')
            return []
        try:
            try:
                from server.myhero_world_pickup_codec import (
                    CarryPickupRequestCommand, encode_pickup_carry_release,
                )
            except ModuleNotFoundError:
                from myhero_world_pickup_codec import (
                    CarryPickupRequestCommand, encode_pickup_carry_release,
                )
            request = CarryPickupRequestCommand.decode(payload)
        except ValueError as error:
            self._log(logging.WARNING, 'battle_pickup_rejected', reason=str(error))
            return []
        try:
            frames = self.battle.pickup(request)
        except ValueError as error:
            self._log(logging.WARNING, 'battle_pickup_rejected', obj_id=request.obj_id,
                      obj_kind=request.obj_kind, reason=str(error))
            # Sending 04/10 clears MainPlayer+0x5f4 locally. A rejected kind-3
            # or battle-box kind-2 attempt also needs that gate restored; never resurrect the item.
            was_box = (
                request.obj_kind == 2
                and self.battle.mechanisms is not None
                and (
                    request.obj_id in self.battle.mechanisms.battle_boxes
                    or request.obj_id in self.battle.mechanisms.consumed_box_ids
                )
            )
            return ([encode_pickup_carry_release(request.obj_id, request.obj_kind)]
                    if (request.obj_kind == 3 or was_box) and self.battle.main_hp > 0 else [])
        opened_box = (
            request.obj_kind == 2
            and self.battle.mechanisms is not None
            and request.obj_id in self.battle.mechanisms.consumed_box_ids
        )
        if opened_box:
            self._log(logging.INFO, 'battle_box_opened', char_id=char_id, obj_id=request.obj_id)
        else:
            preset = self.battle.main_loadout
            material = self.battle.harvest is not None and self.battle.harvest.carried_for(char_id) is not None
            self._log(logging.INFO, 'battle_resource_picked_up' if material else 'battle_weapon_picked_up', char_id=char_id,
                      obj_id=request.obj_id, profession_id=preset.profession_id,
                      weapon_item_id=preset.weapon_item_id, learned_skills=list(preset.skill_ids))
        merged = self._merge_cosmetic_frames(frames)
        self._broadcast_battle_world(merged)
        return merged

    def _handle_resource_putdown(self, payload):
        if payload[:2] not in (b'\x04\x11', b'\x04\x3d', b'\x04\x50', b'\x04\x51'):
            return None
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (not self.config.experimental_harvest or self.battle is None or machine is None
                or machine.phase != PostAuthPhase.BATTLE or not machine.scene_sync_acked
                or machine.character is None or char_id != machine.character.char_id
                or self.room_service is None or not self.room_service.owns_character(self.conn_id, char_id)):
            return []
        try:
            if payload[:2] == b'\x04\x50':
                frames = self.battle.npc_motion(payload)
                self._broadcast_battle_world(frames)
                return frames
            try:
                from server.myhero_world_resource_codec import MaterialPutDownRequest, GroundResourceMotion, MaterialThrowRequest
            except ModuleNotFoundError:
                from myhero_world_resource_codec import MaterialPutDownRequest, GroundResourceMotion, MaterialThrowRequest
            if payload[:2] == b'\x04\x51':
                request = GroundResourceMotion.decode(payload)
                frames = self.battle.resource_motion(request)
                self._broadcast_battle_world(frames)
                return frames
            throwing = payload[:2] == b'\x04\x11'
            request = (MaterialThrowRequest.decode(payload) if throwing else MaterialPutDownRequest.decode(payload))
            magnitude = math.hypot(request.direction_x, request.direction_z)
            if not math.isfinite(magnitude) or not 1e-4 <= magnitude <= 2.0:
                raise ValueError('put-down direction must be non-zero finite with magnitude <= 2.0')
            direction = (request.direction_x / magnitude, request.direction_z / magnitude)
            frames = self.battle.throw_resource(request,direction) if throwing else self.battle.put_down_resource(direction)
            self._log(logging.INFO, 'battle_resource_put_down', char_id=char_id,
                      request_command=payload[1], direction=direction, applied=bool(frames))
            self._log_battle_health(frames)
            self._broadcast_battle_world(frames)
            return frames
        except ValueError as error:
            event = ('battle_resource_motion_rejected' if payload[:2] == b'\x04\x51'
                     else 'battle_resource_putdown_rejected')
            self._log(logging.WARNING, event, reason=str(error))
            return []

    def _handle_gameplay(self,payload:bytes)->list[bytes]|None:
        if not self.config.experimental_gameplay:return None
        # C2S 0e/58, 5a, 5c, 5e, 60, 62 (2B, SendPlayerAction) -> S2C 0e/59..63 (6B <BBI char_id)
        if payload[:1] == b'\x0e' and len(payload) == 2 and payload[1] in (0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62):
            char_id = self.selected_character_id
            machine = self.postauth_machine
            if char_id is None or machine is None or machine.phase not in (
                PostAuthPhase.SQUARE, PostAuthPhase.HALL, PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE
            ):
                return []
            try:
                from server.myhero_battle_vfx_codec import encode_player_action_broadcast
            except ModuleNotFoundError:
                from myhero_battle_vfx_codec import encode_player_action_broadcast
            frame = encode_player_action_broadcast(payload[1], char_id)
            if machine.phase == PostAuthPhase.BATTLE:
                self._broadcast_battle_world([frame])
            elif machine.phase == PostAuthPhase.PREPARE_ROOM:
                for peer in self._room_peers(phase_filter=(PostAuthPhase.PREPARE_ROOM,)):
                    if len(peer.pending_frames) < 256:
                        peer.pending_frames.append(frame)
            return [frame]
        # C2S 04/42 (6B coop carry start), 04/43 (2B coop carry cancel), 04/25 & 04/81 (6B scene interact)
        if payload[:2] in (b'\x04\x42', b'\x04\x43', b'\x04\x25', b'\x04\x81'):
            machine = self.postauth_machine
            char_id = self.selected_character_id
            if (self.battle is None or machine is None or machine.phase != PostAuthPhase.BATTLE
                    or not machine.scene_sync_acked or char_id is None):
                return []
            if payload[:2] == b'\x04\x43':
                if len(payload) != 2:
                    return []
                frames = self.battle.coop_carry_cancel()
            else:
                if len(payload) != 6:
                    return []
                obj_id = int.from_bytes(payload[2:6], 'little')
                if payload[:2] == b'\x04\x42':
                    frames = self.battle.coop_carry_start(obj_id)
                else:
                    frames = self.battle.scene_special_interact(obj_id, payload[1])
            if frames:
                self._broadcast_battle_world(frames)
            return frames
        if self.special_assets is not None and payload[:2]==b'\x0e\x66':
            return self._enter_cake_room(payload)
        if self.special_assets is not None and payload[:2] in (b'\x04\x72',b'\x04\x74'):
            machine=self.postauth_machine
            if (self.battle is None or self.battle.cake is None or machine.phase!=PostAuthPhase.BATTLE
                    or not machine.scene_sync_acked or not self.room_service.owns_character(self.conn_id,self.selected_character_id)):return []
            try:
                try:
                    from server.myhero_special_modes_codec import StartBuildCakeC2S,StopBuildCakeC2S
                except ModuleNotFoundError:
                    from myhero_special_modes_codec import StartBuildCakeC2S,StopBuildCakeC2S
                if payload[1]==0x72:
                    frames=self.battle.cake.start(StartBuildCakeC2S.decode(payload).cake_npc_id)
                    if frames and self.wave13_service is not None and self.selected_character_id is not None:
                        try:
                            self.wave13_service.record_daily_stat(self.selected_character_id, use_cream_num=1)
                        except (TypeError, sqlite3.Error, ValueError):
                            pass
                else:
                    StopBuildCakeC2S.decode(payload)
                    frames=self.battle.cake.stop()
                if frames and self.battle.cake.shared_room is not None:
                    member_ids = set(self.battle.cake.shared_room.members.keys())
                    for peer in self._active_session_pool():
                        if (peer is not self and peer.selected_character_id in member_ids
                                and peer.battle is not None and peer.battle.cake is not None):
                            for raw in frames:
                                if raw[:2] in (b'\x04\x73', b'\x04\x75', b'\x04\x76', b'\x04\x78') or raw[:1] == b'\x05':
                                    if len(peer.pending_frames) < 256:
                                        peer.pending_frames.append(raw)
                return frames
            except (ValueError,sqlite3.Error) as error:
                self._log(logging.WARNING,'cake_request_rejected',reason=str(error));return []
        if payload[:2]==b'\x04\x47' and len(payload)>=3 and self.selected_character_id is not None:
            if self.battle is not None and self.battle.active and not self.battle.closed:
                self.battle.set_facing_u8(payload[2])
            return []
        if payload[:2]==b'\x04\x61' and self.selected_character_id is not None:
            machine=self.postauth_machine
            if (machine is None or machine.phase!=PostAuthPhase.BATTLE
                    or not machine.scene_sync_acked or self.battle is None):
                return []
            try:
                frames=self.battle.handle_little_bomb_report(payload)
                if frames:
                    self._broadcast_battle_world(frames)
                return frames
            except ValueError as error:
                self._log(logging.WARNING,'little_bomb_report_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x04\x64' and self.selected_character_id is not None:
            machine=self.postauth_machine
            if (machine is None or machine.phase!=PostAuthPhase.BATTLE
                    or not machine.scene_sync_acked or self.battle is None):
                return []
            try:
                try:
                    from server.myhero_wave17_codec import ObjectHitNpcTriggerRequest
                except ModuleNotFoundError:
                    from myhero_wave17_codec import ObjectHitNpcTriggerRequest
                req=ObjectHitNpcTriggerRequest.decode(payload)
                frames=self.battle.handle_object_hit_npc(req.obj_id, req.obj_type, req.npc_id)
                if frames:
                    self._broadcast_battle_world(frames)
                return frames
            except ValueError as error:
                self._log(logging.WARNING,'object_hit_npc_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x06\x2c' and self.selected_character_id is not None:
            try:
                try:
                    from server.myhero_wave17_codec import SecondaryConfirmRequest
                    from server.myhero_outer_loop_codec import ChatSystemMessage
                except ModuleNotFoundError:
                    from myhero_wave17_codec import SecondaryConfirmRequest
                    from myhero_outer_loop_codec import ChatSystemMessage
                req=SecondaryConfirmRequest.decode(payload)
                self._log(logging.INFO,'secondary_confirm_acked',char_id=self.selected_character_id,
                          param1=req.param1,param2=req.param2)
                return [ChatSystemMessage('二级操作确认已生效。').encode()]
            except ValueError as error:
                self._log(logging.WARNING,'secondary_confirm_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x07\x4f' and self.selected_character_id is not None:
            try:
                try:
                    from server.myhero_wave17_codec import AddictionConfirmRequest
                    from server.myhero_outer_loop_codec import ChatSystemMessage
                except ModuleNotFoundError:
                    from myhero_wave17_codec import AddictionConfirmRequest
                    from myhero_outer_loop_codec import ChatSystemMessage
                req=AddictionConfirmRequest.decode(payload)
                if self.anti_addiction_service is not None:
                    return self.anti_addiction_service.handle_confirm_07_4f(self.selected_character_id, req.action)
                return [ChatSystemMessage('防沉迷状态确认已收到。').encode()]
            except (ValueError, sqlite3.Error) as error:
                self._log(logging.WARNING,'addiction_confirm_rejected',reason=str(error))
                return []
        if payload[:2] in (b'\x0e\x0e', b'\x0e\x0f') and self.room_service is not None:
            if not self.config.enable_multiplayer_rooms:
                return None
            return self._handle_quick_join(payload)
        if payload[:2] == b'\x0e\x26' and self.room_service is not None:
            return self._handle_room_kick(payload)
        if payload[:2] == b'\x0e\x25' and self.room_service is not None:
            return self._handle_room_invite(payload)
        if payload[:2] == b'\x0e\x64' and self.room_service is not None:
            return self._handle_room_owner_data(payload)
        if payload[:2]==b'\x0e\x02' and self.room_service is not None:
            if (self.selected_character_id is None
                    or self.postauth_machine.phase not in (
                        PostAuthPhase.HALL, PostAuthPhase.SQUARE, PostAuthPhase.PREPARE_ROOM
                    )):
                return []
            if self.config.enable_multiplayer_rooms:
                return self._handle_room_join(payload)
            if self.postauth_machine.phase != PostAuthPhase.HALL:
                return []
            try:
                try:
                    from server.myhero_room_list_codec import EnterRoomRequest,EnterRoomErrorResponse
                except ModuleNotFoundError:
                    from myhero_room_list_codec import EnterRoomRequest,EnterRoomErrorResponse
                request=EnterRoomRequest.decode(payload)
                exists=any(r.room_id==request.room_id for r in self.room_service.registry.list_rooms())
                return [EnterRoomErrorResponse(request.room_id,5 if exists else 1).encode()]
            except ValueError:return []
        if payload[:1]==b'\x16' and self.reward_store is not None:
            if self.selected_character_id is None or self.authenticated_account is None:return []
            try:
                try:
                    from server.myhero_quest_service import LocalQuestService
                except ModuleNotFoundError:
                    from myhero_quest_service import LocalQuestService
                out = LocalQuestService(self.reward_store).handle(self.authenticated_account,
                    self.selected_character_id,payload,encode_frame)
                if (payload[:2]==b'\x16\x06' and out and any(f[:2]==b'\x15\x03' for f in out)
                        and self.wave13_service is not None):
                    try:
                        self.wave13_service.record_daily_stat(
                            self.selected_character_id, handover_day_quest_num=1
                        )
                    except (sqlite3.Error, ValueError):
                        pass
                return out
            except (sqlite3.Error,ValueError) as error:
                self._log(logging.WARNING,'quest_request_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x12\x0d' and self.wave13_service is not None:
            if self.selected_character_id is None or self.authenticated_account is None:return []
            try:
                return self.wave13_service.submit_suggestion(
                    self.authenticated_account, self.selected_character_id, payload
                )
            except (sqlite3.Error, ValueError) as error:
                self._log(logging.WARNING, 'suggestion_request_rejected', reason=str(error))
                return []
        if payload[:1]==b'\x12' and self.mailbox is not None:
            if self.selected_character_id is None or self.authenticated_account is None:return []
            try:
                return self.mailbox.handle(self.authenticated_account,self.selected_character_id,payload,encode_frame)
            except (sqlite3.Error,ValueError) as error:
                self._log(logging.WARNING,'mail_request_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x0d\x22' and len(payload)==40 and self.selected_character_id is not None:
            if self.vip_bag_service is not None and self.authenticated_account is not None:
                try:
                    tid, sender_frames, target_frames = self.vip_bag_service.buy_vip_for_other(
                        self.authenticated_account, self.selected_character_id, payload, encode_frame
                    )
                    if tid is not None and target_frames:
                        for peer in self._active_session_pool():
                            if peer.selected_character_id == tid:
                                for raw in target_frames:
                                    if len(peer.pending_frames) < 256:
                                        peer.pending_frames.append(raw)
                    return sender_frames
                except (ValueError, sqlite3.Error) as error:
                    self._log(logging.WARNING, 'vip_gift_rejected', reason=str(error))
                    return []
            return []
        if payload[:2]==b'\x0d\x24' and len(payload)==6 and self.selected_character_id is not None:
            try:
                from server.myhero_wave13_service import encode_friend_online_state
            except ModuleNotFoundError:
                from myhero_wave13_service import encode_friend_online_state
            target_id = struct.unpack_from('<I', payload, 2)[0]
            online = any(
                peer.selected_character_id == target_id
                and peer.postauth_machine is not None
                and peer.postauth_machine.phase != PostAuthPhase.DISCONNECTED
                for peer in self._active_session_pool()
            )
            return [encode_friend_online_state(target_id, online)]
        if payload[:2]==b'\x0d\x23' and self.selected_character_id is not None:
            try:
                try:
                    from server.myhero_wave17_codec import RoomInviteListRequest
                    from server.myhero_prepare_room_config_codec import SendRoomUserStateDataResponse
                    from server.myhero_proto_codec import RoomBaseUserDataProto
                except ModuleNotFoundError:
                    from myhero_wave17_codec import RoomInviteListRequest
                    from myhero_prepare_room_config_codec import SendRoomUserStateDataResponse
                    from myhero_proto_codec import RoomBaseUserDataProto
                RoomInviteListRequest.decode(payload)
                candidates = []
                for idx, peer in enumerate(self._active_session_pool()):
                    if (peer is self or peer.selected_character_id is None
                            or peer.postauth_machine is None or peer.postauth_machine.character is None
                            or peer.postauth_machine.phase == PostAuthPhase.DISCONNECTED):
                        continue
                    pch = peer.postauth_machine.character
                    vip_lvl = 0
                    if self.vip_bag_service is not None and hasattr(self.vip_bag_service, "get_vip_badge"):
                        try:
                            vip_lvl = int(self.vip_bag_service.get_vip_badge(pch.char_id)[0])
                        except Exception:
                            vip_lvl = 0
                    # 3395_VipLevel.csv userListPosFront=1 (VIP 1..7) -> VIP players sorted first.
                    candidates.append((0 if vip_lvl >= 1 else 1, -vip_lvl, idx, pch))
                candidates.sort(key=lambda item: (item[0], item[1], item[2]))
                out = []
                for _, _, _, pch in candidates:
                    pb = RoomBaseUserDataProto(
                        name=pch.char_name,
                        level=max(1, int(pch.level)),
                        state=1,
                    ).encode()
                    out.append(SendRoomUserStateDataResponse(pch.char_id, pb).encode())
                return out
            except ValueError as error:
                self._log(logging.WARNING, 'room_invite_list_rejected', reason=str(error))
                return []
        if payload[:2]==b'\x0d\x20' and self.selected_character_id is not None and self.social_service is None:
            try:
                try:
                    from server.myhero_wave17_codec import SequenceUserDataRequest
                    from server.myhero_social_service import encode_inspect_player_s2c
                except ModuleNotFoundError:
                    from myhero_wave17_codec import SequenceUserDataRequest
                    from myhero_social_service import encode_inspect_player_s2c
                req = SequenceUserDataRequest.decode(payload)
                target_char = None
                for peer in self._active_session_pool():
                    if (peer.selected_character_id == req.user_id
                            and peer.postauth_machine is not None
                            and peer.postauth_machine.character is not None):
                        target_char = peer.postauth_machine.character
                        break
                if target_char is None and self.postauth_machine is not None and self.postauth_machine.character is not None:
                    if self.postauth_machine.character.char_id == req.user_id:
                        target_char = self.postauth_machine.character
                sex = int(target_char.sex) if target_char is not None else 1
                return [encode_inspect_player_s2c(sex, found=target_char is not None)]
            except ValueError as error:
                self._log(logging.WARNING, 'sequence_user_data_rejected', reason=str(error))
                return []
        if payload[:1]==b'\x0d' and self.social_service is not None:
            if self.selected_character_id is None or self.authenticated_account is None:return []
            try:
                out = list(
                    self.social_service.handle(
                        self.authenticated_account, self.selected_character_id, payload, encode_frame
                    )
                )
                if payload[:2] == b'\x0d\x29' and any(f[:2] == b'\x0d\x03' for f in out):
                    cur_lvl = (
                        self.postauth_machine.character.level
                        if self.postauth_machine is not None and self.postauth_machine.character is not None
                        else 1
                    )
                    awarded, new_lvl, bonus_frames = self.social_service.claim_recommend_friend_bonus(
                        self.authenticated_account,
                        self.selected_character_id,
                        cur_lvl,
                        reward_store=self.reward_store,
                        prepare_delivery=encode_frame,
                    )
                    if awarded:
                        if (self.postauth_machine is not None and self.postauth_machine.character is not None
                                and new_lvl > self.postauth_machine.character.level):
                            self.postauth_machine.character = dataclasses.replace(
                                self.postauth_machine.character, level=new_lvl
                            )
                        out.extend(bonus_frames)
                return out
            except (sqlite3.Error,ValueError) as error:
                self._log(logging.WARNING,'social_request_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x05\x02' and self.chat_hub is not None:
            try:return self.chat_hub.send_whisper_0502(self,payload)
            except ValueError as error:
                self._log(logging.WARNING,'whisper_0502_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x05\x03' and self.chat_hub is not None:
            try:
                map_cmd_frames = self._try_handle_prepare_map_chat_command(payload)
                if map_cmd_frames is not None:
                    return map_cmd_frames
                editor_cmd_frames = self._try_handle_map_editor_chat_command(payload)
                if editor_cmd_frames is not None:
                    return editor_cmd_frames
                return self.chat_hub.send(self,payload)
            except ValueError as error:
                self._log(logging.WARNING,'chat_request_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x05\x04' and self.chat_hub is not None:
            try:return self.chat_hub.send_private(self,payload)
            except ValueError as error:
                self._log(logging.WARNING,'private_chat_rejected',reason=str(error))
                return []
        if (len(payload)==2 and payload[0]==0x0e
                and payload[1] in (0x58,0x5a,0x5c,0x5e,0x60,0x62)):
            machine=self.postauth_machine
            char_id=self.selected_character_id
            if (machine is None or machine.character is None or char_id is None
                    or char_id!=machine.character.char_id):
                return []
            if machine.phase==PostAuthPhase.PREPARE_ROOM:
                if (not machine.scene_sync_acked or self.room_service is None
                        or not self.room_service.owns_character(self.conn_id,char_id)):
                    return []
                emote=struct.pack('<BBI',0x0e,payload[1]+1,char_id)
                if self.config.enable_multiplayer_rooms:
                    self._broadcast_room((emote,),phase_filter=(PostAuthPhase.PREPARE_ROOM,))
                return [emote]
            if machine.phase in (PostAuthPhase.SQUARE,PostAuthPhase.HALL):
                return [struct.pack('<BBI',0x0e,payload[1]+1,char_id)]
            return []
        if payload[:2]==b'\x07\x6a' and self.selected_character_id is not None:
            if self.wave13_service is not None:
                try:
                    self.wave13_service.ingest_client_sys_info(self.selected_character_id, payload)
                except (sqlite3.Error, ValueError):
                    pass
            return []
        if payload[:2]==b'\x07\x22' and self.selected_character_id is not None and self.authenticated_account is not None:
            if self.wave13_service is not None:
                try:
                    new_name, out = self.wave13_service.handle_change_name(
                        self.authenticated_account, self.selected_character_id, payload
                    )
                    if (new_name is not None and self.postauth_machine is not None
                            and self.postauth_machine.character is not None):
                        old = self.postauth_machine.character
                        self.postauth_machine.character = CharacterRecord(
                            char_id=old.char_id,
                            char_name=new_name,
                            sex=old.sex,
                            level=old.level,
                        )
                    return out
                except (sqlite3.Error, ValueError) as error:
                    self._log(logging.WARNING, 'rename_request_rejected', reason=str(error))
                    return []
        if payload[:2]==b'\x07\x5c' and len(payload)==5 and self.selected_character_id is not None:
            if self.sns_share_service is not None and self.authenticated_account is not None:
                try:
                    try:
                        from server.myhero_wave18_codec import (
                            decode_share_submit_request,
                            encode_share_reward_popup_s2c,
                            encode_share_update_flag_s2c,
                        )
                    except ModuleNotFoundError:
                        from myhero_wave18_codec import (
                            decode_share_submit_request,
                            encode_share_reward_popup_s2c,
                            encode_share_update_flag_s2c,
                        )
                    req = decode_share_submit_request(payload)
                    plat = {1: "qzone", 2: "weibo", 3: "qq"}.get(req.plat_type, f"plat_{req.plat_type}")
                    granted, sframes = self.sns_share_service.record_share(
                        self.authenticated_account, self.selected_character_id, req.share_node_id, plat
                    )
                    out = list(sframes)
                    out.append(encode_share_update_flag_s2c(req.plat_type, req.share_node_id))
                    if granted:
                        out.append(encode_share_reward_popup_s2c(req.plat_type, req.share_node_id, "分享成功，已发放星星奖励！"))
                        if self.wave13_service is not None:
                            try:
                                self.wave13_service.record_daily_stat(self.selected_character_id, game_share_times=1)
                            except (sqlite3.Error, ValueError):
                                pass
                    return out
                except (ValueError, sqlite3.Error) as error:
                    self._log(logging.WARNING, 'sns_share_rejected', reason=str(error))
                    return []
            return []
        if payload[:2]==b'\x07\x58' and len(payload)==2 and self.selected_character_id is not None:
            if self.outer_growth_service is not None:
                try:
                    from server.myhero_outer_growth_service import encode_giftbox_key_count
                except ModuleNotFoundError:
                    from myhero_outer_growth_service import encode_giftbox_key_count
                return [encode_giftbox_key_count(
                    self.outer_growth_service.count_giftbox_keys(self.selected_character_id)
                )]
            return []
        if payload[:2]==b'\x06\x31' and len(payload)==10 and self.selected_character_id is not None:
            if self.wave13_service is not None and self.authenticated_account is not None:
                try:
                    return self.wave13_service.handle_equip_add_fee(
                        self.authenticated_account, self.selected_character_id, payload
                    )
                except (sqlite3.Error, ValueError) as error:
                    self._log(logging.WARNING, 'equip_add_fee_rejected', reason=str(error))
                    return []
            return []
        if payload[:2]==b'\x06\x24' and len(payload)==2 and self.selected_character_id is not None:
            if self.wave13_service is not None:
                try:
                    return self.wave13_service.claim_temporary_bag(
                        self.selected_character_id,
                        main_capacity=self._effective_main_capacity(),
                    )
                except (sqlite3.Error, ValueError) as error:
                    self._log(logging.WARNING, 'temp_bag_claim_rejected', reason=str(error))
                    return []
            return [b'\x06\x1a']
        if payload==b'\x0e\x10' and self.selected_character_id is not None:
            # EngineCore.dll 0x10024103 (RoomList.lua:1017 ege_UI_EnterGuidePK):
            # 2B C2S 0e/10 enters Map 801 newbie tutorial solo challenge.
            machine = self.postauth_machine
            if (machine is not None
                    and machine.phase in (PostAuthPhase.HALL, PostAuthPhase.SQUARE)
                    and self.room_service is not None):
                if self.special_assets is not None and machine.character is not None:
                    try:
                        self._load_owned_character()
                        character = machine.character
                        if character is not None and character.char_id == self.selected_character_id:
                            room_id, responses = self.room_service.enter_solo_with_frames(
                                self.conn_id, character, 801)
                            machine.phase = PostAuthPhase.PREPARE_ROOM
                            machine.scene_sync_acked = False
                            self._log(
                                logging.INFO,
                                'tutorial_guide_entry',
                                room_id=room_id,
                                char_id=character.char_id,
                                map_id=801,
                            )
                            return self._merge_cosmetic_frames(responses)
                    except (RoomCodecError, RoomStateError) as exc:
                        self._log(logging.WARNING, 'tutorial_guide_entry_rejected', reason=str(exc))
                        return []
                if machine.phase == PostAuthPhase.HALL:
                    return [self._hall_list_payload()]
            return []
        if len(payload)==2 and payload in (b'\x02\x17', b'\x02\x1b'):
            return []
        if (payload[:2] in (b'\x07\x0a', b'\x07\x10', b'\x07\x11', b'\x07\x3f', b'\x07\x51', b'\x07\x67')
                and self.selected_character_id is not None
                and self.outer_growth_service is not None):
            try:
                char_level = (
                    self.postauth_machine.character.level
                    if self.postauth_machine is not None and self.postauth_machine.character is not None
                    else 1
                )
                out = self.outer_growth_service.handle(
                    self.authenticated_account,
                    self.selected_character_id,
                    payload,
                    char_level=char_level,
                )
                if out is not None:
                    return out
            except (ValueError, sqlite3.Error) as error:
                self._log(logging.WARNING, 'outer_growth_request_rejected', reason=str(error))
                return []
        if payload[:2]==b'\x07\x0a' and self.selected_character_id is not None:
            if len(payload)>=4 and int.from_bytes(payload[2:4],'little')==len(payload)-4:
                return []
            self._log(logging.WARNING,'settings_save_rejected',reason='invalid 07/0a protobuf length')
            return []
        if payload[:2]==b'\x07\x48' and self.selected_character_id is not None:
            if len(payload)!=4:
                self._log(logging.WARNING,'vip_open_rejected',reason='07/48 requires exactly 4 bytes')
                return []
            if self.vip_bag_service is not None and self.authenticated_account is not None:
                try:
                    return self.vip_bag_service.buy_vip(
                        self.authenticated_account, self.selected_character_id, payload, encode_frame
                    )
                except (ValueError, sqlite3.Error) as error:
                    self._log(logging.WARNING,'vip_open_rejected',reason=str(error))
                    return []
            try:
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_outer_loop_codec import ChatSystemMessage
            return [ChatSystemMessage('当前本地服暂未开放VIP开通功能。').encode()]
        if payload[:2]==b'\x06\x27' and self.selected_character_id is not None:
            if len(payload)!=3:
                return []
            bag_type=payload[2]
            if self.shop_service is not None and self.authenticated_account is not None:
                try:
                    items=self.shop_service.inventory.list_for_account(self.authenticated_account)
                    return [struct.pack('<BBII',0x06,0x28,item.instance_id,0) for item in items if item.bag_id==bag_type]
                except (ValueError,sqlite3.Error):
                    return []
            return []
        if payload[:2] in (b'\x06\x05', b'\x06\x08', b'\x06\x21') and self.selected_character_id is not None:
            if self.item_service is None or self.authenticated_account is None:
                return []
            machine = self.postauth_machine
            if machine is None or machine.character is None or machine.character.char_id != self.selected_character_id:
                return []
            try:
                if payload[:2] == b'\x06\x05':
                    return self.item_service.split_item(
                        self.authenticated_account, self.selected_character_id, payload, encode_frame
                    )
                if payload[:2] == b'\x06\x21':
                    return self.item_service.sell_item(
                        self.authenticated_account, self.selected_character_id, payload, encode_frame
                    )
                return self.item_service.use_item(
                    self.authenticated_account,
                    self.selected_character_id,
                    machine.character.level,
                    payload,
                    encode_frame,
                )
            except (ValueError, sqlite3.Error) as error:
                self._log(logging.WARNING, 'item_action_rejected', command=payload[1], reason=str(error))
                return []
        if payload[:2]==b'\x06\x1e' and self.selected_character_id is not None:
            if len(payload)!=3:
                return []
            if self.item_service is not None and self.authenticated_account is not None:
                try:
                    return self.item_service.sort_bag(
                        self.authenticated_account, self.selected_character_id, payload[2], encode_frame
                    )
                except (ValueError, sqlite3.Error) as error:
                    self._log(logging.WARNING, 'bag_sort_rejected', reason=str(error))
                    return []
            if self.shop_service is not None and self.authenticated_account is not None:
                try:
                    return list(
                        self.shop_service.snapshot(
                            self.authenticated_account,
                            expected_char_id=self.selected_character_id,
                            capacity=self._effective_main_capacity(),
                        )
                    )
                except (ValueError,sqlite3.Error):
                    return []
            return []
        if payload[:2]==b'\x06\x2d' and self.selected_character_id is not None:
            try:
                from server.myhero_wave13_service import is_native_shop_present_payload
            except ModuleNotFoundError:
                from myhero_wave13_service import is_native_shop_present_payload
            if (self.wave13_service is not None
                    and self.authenticated_account is not None
                    and is_native_shop_present_payload(payload)):
                try:
                    sender_name = (
                        self.postauth_machine.character.char_name
                        if self.postauth_machine is not None and self.postauth_machine.character is not None
                        else self.authenticated_account
                    )
                    return self.wave13_service.handle_shop_present(
                        self.authenticated_account,
                        self.selected_character_id,
                        sender_name,
                        payload,
                    )
                except (sqlite3.Error, ValueError) as error:
                    self._log(logging.WARNING, 'shop_present_rejected', reason=str(error))
                    return []
            if len(payload)!=60:
                return []
            if self.redeem_code_service is not None and self.authenticated_account is not None:
                try:
                    code=self.redeem_code_service.decode_code_payload(payload)
                    ok,msg,frames=self.redeem_code_service.redeem(
                        self.authenticated_account, self.selected_character_id, code
                    )
                    self._log(logging.INFO,'redeem_code_processed',char_id=self.selected_character_id,
                              code=code,ok=ok)
                    return frames
                except (ValueError, sqlite3.Error) as error:
                    self._log(logging.WARNING,'redeem_code_rejected',reason=str(error))
                    return []
            try:
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_outer_loop_codec import ChatSystemMessage
            return [b'\x06\x2e',ChatSystemMessage('兑换码服务需启用账号持久化存储。').encode()]
        if payload[:2]==b'\x0e\x47' and self.selected_character_id is not None:
            machine=self.postauth_machine
            if len(payload)!=2 or machine is None or machine.character is None:
                return []
            # Native EngineCore.dll (0x10262954 clicking Square NPC 11018 蛋糕房, and 0x10078fb5
            # AutoEnterRoomTime in Square/Hall) sends 2B C2S 0e/47 to enter the Cake Room (map 301).
            if (self.special_assets is not None
                    and self.battle is None
                    and machine.phase in (PostAuthPhase.SQUARE, PostAuthPhase.HALL)):
                return self._enter_cake_room(b'\x0e\x66\x00\x00\x00\x00')
            try:
                try:
                    from server.myhero_prepare_room_codec import PreparePlayer
                    from server.myhero_battle_codec import encode_add_battle_player
                except ModuleNotFoundError:
                    from myhero_prepare_room_codec import PreparePlayer
                    from myhero_battle_codec import encode_add_battle_player
                members = self.cake_room_pool.list_members(self.selected_character_id)
                if not members:
                    members = [machine.character]
                # S2C 0e/48 (0x100828c9 -> SODM+0x04 & CakeMgr 0x10078b50): 2B header + 70B stCharacterData
                out = []
                for mch in members:
                    player=PreparePlayer.from_text(
                        mch.char_id,mch.char_name,encoding='gbk',sex=mch.sex,level=mch.level,camp=1)
                    out.append(b'\x0e\x48'+encode_add_battle_player(player)[2:])
                return out
            except ValueError:
                return []
        if payload[:2]==b'\x18\x10' and self.selected_character_id is not None:
            try:
                try:
                    from server.myhero_outer_loop_codec import SelectGuideModeRequest
                    from server.myhero_wave17_codec import GuideControlModeS2C
                except ModuleNotFoundError:
                    from myhero_outer_loop_codec import SelectGuideModeRequest
                    from myhero_wave17_codec import GuideControlModeS2C
                req=SelectGuideModeRequest.decode(payload)
                # EngineCore.dll 0x100b8c00 only accepts Family 0x18 sub-opcodes 0x01..0x0f.
                # Never emit dropped phantom 18/1b; emit native 18/0f (0x100b8e4d) + director frames.
                if (self.battle is not None and self.battle.special is not None
                        and hasattr(self.battle.special, 'select_control_mode')):
                    return list(self.battle.special.select_control_mode(req.mode))
                return [GuideControlModeS2C(req.mode).encode()]
            except ValueError as error:
                self._log(logging.WARNING,'guide_request_rejected',reason=str(error))
                return []
        if payload[:2]==b'\x07\x3f' and self.selected_character_id is not None:
            if len(payload)!=4:
                self._log(logging.WARNING,'arsenal_request_rejected',reason='07/3f requires exactly 4 bytes')
                return []
            return [struct.pack('<BBB',0x07,0x40,payload[2])]
        if payload[:2]==b'\x06\x22' and self.selected_character_id is not None:
            try:
                if self.vip_bag_service is not None and self.authenticated_account is not None:
                    char_level = (
                        self.postauth_machine.character.level
                        if self.postauth_machine is not None and self.postauth_machine.character is not None
                        else 1
                    )
                    return self.vip_bag_service.expand_bag(
                        self.authenticated_account,
                        self.selected_character_id,
                        char_level,
                        payload,
                        encode_frame,
                    )
                try:
                    from server.myhero_outer_loop_codec import PackageOpenCellRequest,ChatSystemMessage
                    from server.myhero_progression_economy_catalog import PACKAGE_OPEN_CATALOG
                except ModuleNotFoundError:
                    from myhero_outer_loop_codec import PackageOpenCellRequest,ChatSystemMessage
                    from myhero_progression_economy_catalog import PACKAGE_OPEN_CATALOG
                req=PackageOpenCellRequest.decode(payload)
                entry=PACKAGE_OPEN_CATALOG.get((req.bag_type,req.target_cell))
                msg=(f'背包扩格(类型{req.bag_type}/阶段{req.target_cell})需等级{entry.need_level}、费用{entry.money_value}，本地服暂未开放扩格持久化。'
                     if entry is not None else '当前本地服暂未开放该背包扩格阶段。')
                return [ChatSystemMessage(msg).encode()]
            except (ValueError, sqlite3.Error) as error:
                self._log(logging.WARNING,'package_open_rejected',reason=str(error))
                return []
        commands=(b'\x04\x0d',b'\x04\x0e',b'\x04\x13',b'\x04\x1d',b'\x04\x26',b'\x04\x3e',b'\x04\x41',b'\x04\x2b',b'\x04\x64',
                  b'\x0e\x11',b'\x0e\x13',b'\x0e\x15',b'\x0e\x1c',b'\x0e\x27',
                  b'\x0e\x43',b'\x0e\x4f')
        if payload[:2] not in commands:return None
        machine=self.postauth_machine
        char_id=self.selected_character_id
        if (machine is None or machine.character is None or char_id!=machine.character.char_id
                or self.room_service is None or not self.room_service.owns_character(self.conn_id,char_id)):
            return []
        try:
            try:
                from server import myhero_prepare_room_config_codec as pc
                from server import myhero_build_codec as build
            except ModuleNotFoundError:
                import myhero_prepare_room_config_codec as pc
                import myhero_build_codec as build
            if payload[0]==0x04:
                if (machine.phase!=PostAuthPhase.BATTLE or not machine.scene_sync_acked
                        or self.battle is None):return []
                if payload[1]==0x0d:
                    if len(payload)!=10:raise ValueError('04/0d target lock requires exactly 10 bytes')
                    if self.battle.profession_combat is None:return []
                    kind,target_id=struct.unpack('<II',payload[2:10])
                    frames=self.battle.profession_combat.set_lock_target(kind,target_id)
                    self._broadcast_battle_world(frames)
                    return frames
                if payload[1]==0x0e:
                    if len(payload)!=2:raise ValueError('04/0e target unlock requires exactly 2 bytes')
                    if self.battle.profession_combat is None:return []
                    frames=self.battle.profession_combat.clear_lock_target()
                    self._broadcast_battle_world(frames)
                    return frames
                if payload[1]==0x1d:
                    if len(payload)!=6:raise ValueError('04/1d NPC interact requires exactly 6 bytes')
                    frames=self.battle.interact_npc(int.from_bytes(payload[2:6],'little'))
                    self._broadcast_battle_world(frames)
                    return frames
                if payload[1]==0x26:
                    if len(payload)!=6:raise ValueError('04/26 spring trigger requires exactly 6 bytes')
                    frames=self.battle.trigger_spring(int.from_bytes(payload[2:6],'little'))
                    self._broadcast_battle_world(frames)
                    return frames
                if payload[1]==0x2b:
                    if len(payload)!=6:raise ValueError('NPC trigger requires exactly 6 bytes')
                    npc_id=int.from_bytes(payload[2:6],'little')
                    if (self.battle.construction is not None
                            and npc_id in self.battle.construction.nodes
                            and self.battle.construction.nodes[npc_id].npc.base_id in (
                                12000,12001,12002,17007,17008,17009,17010,17011,17012,17013,17014,18000,18002)):
                        frames=self.battle.interact_npc(npc_id, trigger_cmd=0x2b)
                        self._broadcast_battle_world(frames)
                        return frames
                    if (self.battle.finished and self.battle.reward_granted
                            and self.battle.reward_chest is not None
                            and npc_id == self.battle.reward_chest.instance_id):
                        return self._claim_battle_chest(npc_id)
                    if (self.battle.active and not self.battle.finished and not self.battle.closed
                            and self.battle.gameplay and self.battle.mode_type != 4
                            and self.battle.mechanisms is not None):
                        if npc_id in self.battle.mechanisms.battle_boxes:
                            frames=self.battle.open_battle_box(npc_id)
                            if frames:
                                self._broadcast_battle_world(frames)
                            return frames
                        if npc_id in self.battle.mechanisms.coin_npcs:
                            frames=self.battle.collect_coin(npc_id, require_registered=True)
                            if frames:
                                self._broadcast_battle_world(frames)
                            return frames
                    return self._claim_battle_chest(npc_id)
                if payload[1]==0x64:
                    # Trigger 8 (OnOtherObjectHitNpcTrigger @ 0x100a1a60, 11B <BBIBI):
                    # obj_id (u32), obj_type (u8: 2=NPC, 3=NonChar), npc_id (u32)
                    if len(payload)!=11:raise ValueError('04/64 object-hit-npc trigger requires exactly 11 bytes')
                    obj_id, obj_type, npc_id = struct.unpack_from('<IBI', payload, 2)
                    frames = self.battle.handle_object_hit_npc(obj_id, obj_type, npc_id)
                    self._broadcast_battle_world(frames)
                    return frames
                if payload[1]==0x41:
                    if len(payload)!=6:raise ValueError('04/41 requires exactly 6 bytes')
                    frames=self.battle.deposit_resource(int.from_bytes(payload[2:6],'little'))
                elif payload[1]==0x13 and len(payload)==20 and payload[2]==2:
                    # Live EngineCore LittleBomb physics landing report: 20B C2S 04/13 with obj_kind==2 (NPC).
                    frames = self.battle.handle_little_bomb_report(payload)
                    if frames:
                        self._broadcast_battle_world(frames)
                    return frames
                else:
                    request=(build.ResourceHitAllyBuildingRequest if payload[1]==0x13
                             else build.ResourceHitAllyBuildingAltRequest).decode(payload)
                    if request.resource_kind!=3:raise ValueError('material object must be kind 3')
                    if payload[1]==0x13 and request.building_kind!=2:raise ValueError('building must be kind 2')
                    # Trigger 1 (OnCakeHitPrincess @ 0x100a0de0) sends C2S 04/13 or 04/3e when a thrown cake
                    # collides with a Princess NPC; route to feed_cake before attempting building deposit.
                    if (self.battle.special is not None and self.battle.mode_type == 1
                            and any(p.npc.instance_id == request.building_npc_id
                                    for p in getattr(self.battle.special, 'princesses', {}).values())):
                        frames = self.battle.handle_object_hit_npc(
                            request.resource_obj_id, request.resource_kind, request.building_npc_id
                        )
                        self._broadcast_battle_world(frames)
                        return frames
                    frames=self.battle.deposit_resource(request.building_npc_id,request.resource_obj_id)
                wood, stone = self.battle.construction.resources_for(self.battle.camp)
                self._log(logging.INFO,'battle_material_deposited',char_id=char_id,request_command=payload[1],
                          wood=wood,stone=stone)
                self._broadcast_battle_world(frames)
                return frames
            if payload[1]==0x43:
                if machine.phase not in (PostAuthPhase.PREPARE_ROOM,PostAuthPhase.BATTLE_LOADING):return []
                request=pc.UpdateLoadProgressRequest.decode(payload)
                if not 0<=request.progress_percent<=100:raise ValueError('loading percentage must be 0..100')
                lp=pc.UpdateLoadProgressResponse(char_id,request.progress_percent).encode()
                if self.config.enable_multiplayer_rooms:
                    self._broadcast_room((lp,),phase_filter=(PostAuthPhase.PREPARE_ROOM,PostAuthPhase.BATTLE_LOADING))
                return [lp]
            if machine.phase!=PostAuthPhase.PREPARE_ROOM or not machine.scene_sync_acked:return []
            if payload[1]==0x11 and len(payload)==6:
                frames=self.room_service.set_career_permission(self.conn_id,char_id,int.from_bytes(payload[2:6],'little'))
                if self.config.enable_multiplayer_rooms:
                    self._broadcast_room(frames,phase_filter=(PostAuthPhase.PREPARE_ROOM,))
                return frames
            from dataclasses import replace
            request=pc.decode_prepare_room_c2s(payload)
            config=self.room_service.room_config(self.conn_id)
            if isinstance(request,pc.MapConfigPayload):config=request
            elif isinstance(request,pc.SetRoomSizeRequest):config=replace(config,max_players=request.room_size)
            elif isinstance(request,pc.SetTeamLifeRequest):config=replace(config,team_life=request.team_life)
            elif isinstance(request,pc.SetTimeLimitRequest):config=replace(config,time_limit_or_bouts=request.time_seconds)
            elif isinstance(request,pc.ChangeCampRequest):
                frames=self.room_service.change_camp(self.conn_id,char_id,request.camp)
                if self.config.enable_multiplayer_rooms:
                    self._broadcast_room(frames,phase_filter=(PostAuthPhase.PREPARE_ROOM,))
                return frames
            elif isinstance(request,pc.SetModeTimeRequest) and config.map_id==401:
                config=replace(config,time_limit_or_bouts=request.value)
            elif isinstance(request,pc.SetModeTimeRequest) and config.map_id!=401 and request.value in (0, 1):
                frames=self.room_service.set_item_permission(self.conn_id,char_id,bool(request.value))
                if self.config.enable_multiplayer_rooms:
                    self._broadcast_room(frames,phase_filter=(PostAuthPhase.PREPARE_ROOM,))
                return frames
            else:raise ValueError('round-based mode is not enabled for this map')
            frames=self.room_service.set_config(self.conn_id,char_id,config)
            if self.config.enable_multiplayer_rooms:
                self._broadcast_room(frames,phase_filter=(PostAuthPhase.PREPARE_ROOM,))
            self._log(logging.INFO,'room_config_changed',char_id=char_id,map_id=config.map_id,
                      duration=config.time_limit_or_bouts,max_players=config.max_players,team_life=config.team_life)
            return frames
        except (ValueError,TypeError,KeyError,AttributeError,sqlite3.Error) as error:
            self._log(logging.WARNING,'gameplay_request_rejected',request_command=payload[1],reason=str(error))
            return []

    def _try_handle_map_editor_chat_command(self, payload: bytes) -> list[bytes] | None:
        """Handle live Minecraft-style map editor slash commands (``/edit``, ``/p``, ``/rot``, ``/save``, etc.)."""
        if self.map_editor is None or self.battle is None or not self.battle.active or self.battle.closed:
            return None
        if len(payload) < 4:
            return None
        raw_bytes = payload[3:].split(b'\x00', 1)[0]
        try:
            text = raw_bytes.decode('utf-8').strip()
        except UnicodeDecodeError:
            text = raw_bytes.decode('gbk', errors='ignore').strip()
        result = self.map_editor.handle_chat_command(self.battle, text)
        if result is None:
            return None
        world_frames, self_frames = result
        if world_frames:
            self._broadcast_battle_world(world_frames)
        return list(world_frames) + list(self_frames)

    def _try_handle_prepare_map_chat_command(self, payload: bytes) -> list[bytes] | None:
        """Allow PrepareRoom host to switch directly to any local map (including 7 樱之谷, 8 熔岩地下城,
        401 僵尸森林, 206 抢金币, 801 新手测试, 802 勇闯鸡阵) via ``/map <id|name>`` or list them with ``/maps``."""
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (machine is None or machine.character is None or char_id != machine.character.char_id
                or machine.phase != PostAuthPhase.PREPARE_ROOM or not machine.scene_sync_acked
                or self.room_service is None or not self.room_service.is_host(self.conn_id, char_id)):
            return None
        try:
            try:
                from server.myhero_outer_loop_codec import ChatSystemMessage
                from server.myhero_prepare_room_config_codec import MapConfigPayload
            except ModuleNotFoundError:
                from myhero_outer_loop_codec import ChatSystemMessage
                from myhero_prepare_room_config_codec import MapConfigPayload
            # C2S 05/03: [05, 03, channel_u8, text_utf8...] (may be NUL-terminated)
            if len(payload) < 4:
                return None
            raw_text = payload[3:].split(b'\x00', 1)[0].decode('utf-8', errors='ignore').strip()
            if not raw_text.startswith('/map'):
                return None
            parts = raw_text.split()
            aliases = {
                '迷雾森林': 1, '悬空飞艇': 2, '玛雅黄金城': 3, '龙墓半岛': 4, '龙墓群岛': 5,
                '巨蘑之城': 6, '樱之谷': 7, '婴之谷': 7, '熔岩地下城': 8,
                '岩浆竞技场': 101, '冰雪竞技场': 102, '蛋糕盛宴': 103,
                '抢金币': 206, '嘛哩嗷': 206, '僵尸': 401, '僵尸模式': 401, '僵尸森林': 401,
                '新手测试': 801, '勇闯鸡阵': 802,
            }
            if parts[0] == '/maps' or len(parts) < 2:
                return [ChatSystemMessage(
                    '可用地图指令 /map <编号或名称>: 1迷雾森林 2悬空飞艇 3玛雅黄金城 4龙墓半岛 5龙墓群岛 6巨蘑之城 7樱之谷 8熔岩地下城 101-103乱斗 206抢金币 401僵尸森林 501-509团战 801新手 802鸡阵'
                ).encode()]
            tok = parts[1]
            mid = int(tok) if tok.isdigit() else aliases.get(tok)
            if mid is None:
                return [ChatSystemMessage(f'未知地图: {tok}，输入 /maps 查看列表。').encode()]
            defaults = {
                1: (1, 1200, 6, 0), 501: (8, 1200, 10, 150),
                401: (6, 5, 6, 0), 206: (7, 240, 24, 0),
                801: (5, 300, 1, 0), 802: (9, 300, 1, 0),
            }
            if mid in defaults:
                mode_t, dur, cap, life = defaults[mid]
            elif self.special_assets is not None and mid in self.special_assets.extra_maps:
                spec = self.special_assets.extra_maps[mid]
                mode_t = int(spec['mode_type'])
                dur = int(spec['time_limits'][0])
                cap = int(spec['capacities'][0])
                life = int(spec['team_lives'][0])
            else:
                return [ChatSystemMessage(f'地图 {mid} 未加载或暂不支持。').encode()]
            cfg = MapConfigPayload(mid, dur, cap, mode_t, 0, life)
            frames = list(self.room_service.set_config(self.conn_id, char_id, cfg))
            notice = ChatSystemMessage(f'房间地图已切换为 {mid} (模式 {mode_t})！').encode()
            frames.append(notice)
            if self.config.enable_multiplayer_rooms:
                self._broadcast_room(frames, phase_filter=(PostAuthPhase.PREPARE_ROOM,))
            self._log(logging.INFO, 'room_config_changed', char_id=char_id, map_id=mid,
                      duration=dur, max_players=cap, team_life=life)
            return frames
        except (ValueError, KeyError, TypeError) as error:
            try:
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_outer_loop_codec import ChatSystemMessage
            return [ChatSystemMessage(f'切换地图失败: {error}').encode()]

    def _enter_cake_room(self,payload):
        machine=self.postauth_machine
        if (machine is None or machine.character is None or self.selected_character_id!=machine.character.char_id
                or machine.phase not in (PostAuthPhase.SQUARE,PostAuthPhase.HALL,PostAuthPhase.BATTLE)
                or self.battle is not None and self.battle.cake is None):return []
        created=False
        try:
            try:
                from server.myhero_special_modes_codec import ChangeCakeRoomC2S
                from server.myhero_battle_service import LocalBattleSession
                from server.myhero_battle_world import BattleWorldLayout
                from server.myhero_cake_runtime import CakeRuntime
                from server.myhero_battle_codec import encode_battle_direct_load
            except ModuleNotFoundError:
                from myhero_special_modes_codec import ChangeCakeRoomC2S
                from myhero_battle_service import LocalBattleSession
                from myhero_battle_world import BattleWorldLayout
                from myhero_cake_runtime import CakeRuntime
                from myhero_battle_codec import encode_battle_direct_load
            request=ChangeCakeRoomC2S.decode(payload)
            room=self.room_service.registry.room_for_character(self.selected_character_id)
            target_cake_rid=None
            if request.room_id:
                if request.room_id in self.cake_room_pool.rooms:
                    target_cake_rid=request.room_id
                elif room is None or request.room_id!=room.room_id:
                    raise ValueError('unknown local cake room')
            if self.battle is not None and self.battle.cake is not None:
                shared_room, switched = self.cake_room_pool.change_room(
                    self.selected_character_id,
                    machine.character,
                    target_room_id=target_cake_rid or 0,
                    now_ms=int(time.time()*1000),
                )
                if not switched:
                    try:
                        from server.myhero_outer_loop_codec import ChatSystemMessage
                    except ModuleNotFoundError:
                        from myhero_outer_loop_codec import ChatSystemMessage
                    return [ChatSystemMessage('切换蛋糕房冷却中，请稍候再试。').encode()]
                target_cake_rid = shared_room.room_id
            row=self.special_assets.maps[301]
            battle=LocalBattleSession(machine.character,map_id=301,ground=self.special_assets.grounds[301],
                move_speed=self.room_service.profile.move_speed,world_layout=BattleWorldLayout(301,(),'LOCAL_SOLO_CAKE',row['collision_sha256']),
                world_pickups=False,harvest=True,gameplay=True,special_assets=self.special_assets)
            battle.cake=CakeRuntime(
                battle,self.cake_store,self.authenticated_account,row['cake_position'],
                prepare_delivery=encode_frame,room_pool=self.cake_room_pool,room_id=target_cake_rid,
            )
            header=self.room_service.enter_cake(self.conn_id,machine.character);created=room is None
            # 04/14 switches procedure/camera, but never loads an OSM. The
            # native Base handler for 0e/33 unloads/loads it and emits 0e/37.
            # Wait for that ACK before spawning actors, just like a battle.
            member_count = (
                max(1, len(battle.cake.shared_room.members))
                if battle.cake.shared_room is not None else 1
            )
            frames=[*header,encode_battle_direct_load(301,user_num=member_count,max_user_num=24)]
            for raw in frames:encode_frame(raw)
            if self.battle is not None:
                self._settle_before_battle_close()
                if self.battle.cake is not None:
                    self.battle.cake.room_pool = None
                self.battle.close()
            self.battle=battle;machine.phase=PostAuthPhase.BATTLE_LOADING;machine.scene_sync_acked=False
            self._log(logging.INFO,'cake_room_load_started',char_id=self.selected_character_id,map_id=301)
            return frames
        except (ValueError,OSError,sqlite3.Error) as error:
            if created:self.room_service.leave(self.conn_id)
            self._log(logging.WARNING,'cake_entry_rejected',reason=str(error));return []

    def _handle_combat(self, payload: bytes) -> list[bytes] | None:
        if payload[:2] not in ((b'\x08\x01',b'\x08\x16',b'\x08\x18',b'\x08\x1b',b'\x08\x1c',b'\x08\x1d',b'\x08\x1e',b'\x08\x24',b'\x08\x26',b'\x08\x27') if self.config.experimental_gameplay else (b'\x08\x01',)):
            return None
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (self.battle is None or machine is None or machine.phase != PostAuthPhase.BATTLE
                or not machine.scene_sync_acked or machine.character is None
                or char_id != machine.character.char_id or self.room_service is None
                or not self.room_service.owns_character(self.conn_id, char_id)):
            self._log(logging.WARNING, 'battle_attack_rejected', reason='actor_not_ready_or_owned')
            return []
        try:
            if payload[1] in (0x1b,0x1c,0x1d,0x1e,0x24,0x26,0x27):
                if len(payload)!=2:raise ValueError('end-lock/switch/cancel request requires exactly 2 bytes')
                if payload[1] in (0x1b,0x1d,0x1e,0x26,0x27):
                    self.battle.profession_combat.clear_cast()
                    return []
                if payload[1]==0x24:
                    self.battle._touch_main_action(self.battle.now_ms())
                    frames = self.battle.profession_combat.cancel_attack()
                    self._broadcast_battle_world(frames)
                    return frames
                swapped = self._merge_cosmetic_frames(self.battle.switch_previous_weapon())
                self._broadcast_battle_world(swapped)
                return swapped
            try:
                from server.myhero_combat_codec import SkillReleaseRequest
            except ModuleNotFoundError:
                from myhero_combat_codec import SkillReleaseRequest
            if payload[1]==0x01:
                request = SkillReleaseRequest.decode(payload)
                # When ProfessionCombat is active, LocalBattleSession.attack() resolves BOTH
                # PvP human enemies/allies AND bots with real SkillBase.tbl32 CD/range/status/heal.
                pvp_frames = None
                if self.config.enable_multiplayer_rooms and self.battle.profession_combat is None:
                    pvp_frames = self._resolve_pvp_attack(request)
                frames = pvp_frames if pvp_frames is not None else self.battle.attack(request)
            else:
                try:
                    from server.myhero_profession_skill_codec import StartChargeSkillRequest,ReleaseMissileRequest
                except ModuleNotFoundError:
                    from myhero_profession_skill_codec import StartChargeSkillRequest,ReleaseMissileRequest
                request=(StartChargeSkillRequest if payload[1]==0x16 else ReleaseMissileRequest).decode(payload)
                self.battle._touch_main_action(self.battle.now_ms())
                runtime=self.battle.profession_combat
                frames=(runtime.start_charge(request.skill_id) if payload[1]==0x16 else runtime.missile(request))
            if frames:self.battle.activity_count+=1
            if frames and self.config.enable_multiplayer_rooms:
                self._broadcast_battle_world(frames)
        except ValueError as error:
            self._log(logging.WARNING, 'battle_attack_rejected', reason=str(error))
            if self.config.experimental_gameplay:
                try:
                    from server.myhero_profession_combat import SkillCastError
                    from server.myhero_profession_skill_codec import SkillUseErrorFrame
                except ModuleNotFoundError:
                    from myhero_profession_combat import SkillCastError
                    from myhero_profession_skill_codec import SkillUseErrorFrame
                if isinstance(error,SkillCastError):
                    self.battle.profession_combat.clear_cast()
                    return [SkillUseErrorFrame(request.skill_id,error.code).encode()]
            return []
        self._log(logging.INFO, 'battle_skill_resolved', char_id=char_id,
                  skill_id=request.skill_id, skill_level=getattr(request,'skill_level',1),
                  requested_targets=request.target_ids() if hasattr(request,'target_ids') else [],
                  response_lengths=[len(raw) for raw in frames])
        self._log_battle_health(frames)
        return frames

    def _resolve_pvp_attack(self, request) -> list[bytes] | None:
        """Resolve server-authoritative PvP hits when a skill targets another human in the same room."""
        if self.battle is None or not self.battle.active or self.battle.main_hp <= 0:
            return None
        peers = self._room_peers(phase_filter=(PostAuthPhase.BATTLE,))
        if not peers:
            return None
        peer_by_id = {
            p.selected_character_id: p
            for p in peers
            if p.battle is not None and p.battle.active and p.battle.main_hp > 0 and p.battle.camp != self.battle.camp
        }
        if not peer_by_id:
            return None
        targets = [t for t in request.targets if t.actor_kind == 1 and t.target_id in peer_by_id]
        if not targets:
            return None
        now = self.battle.now_ms()
        self.battle._touch_main_action(now)
        pos = self.battle.main_position_at(now)
        origin = (pos[0], pos[2])
        damage = 25
        frames: list[bytes] = []
        for t in targets:
            victim = peer_by_id[t.target_id]
            vpos = victim.battle.main_position_at(victim.battle.now_ms())
            if math.hypot(vpos[0] - pos[0], vpos[2] - pos[2]) > 25.0:
                continue
            victim.battle.main_hp = max(0, victim.battle.main_hp - damage)
            victim.battle._touch_main_action(victim.battle.now_ms())
            hit_seq = self.battle._hit_frames(
                self.selected_character_id,
                victim.selected_character_id,
                hp=victim.battle.main_hp,
                skill_id=request.skill_id,
                origin=origin,
                now=now,
                defender_session=victim.battle,
            )
            frames.extend(hit_seq)
        return frames or None

    def _handle_room_ready(self, payload: bytes) -> list[bytes] | None:
        # GamePro_PrepareRoom::ReadyForBattle(bool), verified at
        # 0x100b20d1 / 0x100b20e8. Requests carry no client-supplied actor ID.
        if payload[:2] not in (b'\x0e\x1b', b'\x0e\x20'):
            return None
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (len(payload) != 2 or machine is None
                or machine.phase != PostAuthPhase.PREPARE_ROOM
                or not machine.scene_sync_acked or self.room_service is None
                or machine.character is None or char_id is None
                or machine.character.char_id != char_id):
            self._log(logging.WARNING, 'room_ready_rejected', reason='actor_not_ready_or_owned')
            return []
        try:
            response = self.room_service.set_ready(self.conn_id, char_id, payload[1] == 0x1b)
        except RoomStateError as exc:
            self._log(logging.WARNING, 'room_ready_rejected', reason=str(exc))
            return []
        if self.config.enable_multiplayer_rooms:
            self._broadcast_room((response,), phase_filter=(PostAuthPhase.PREPARE_ROOM,))
        self._log(logging.INFO, 'room_ready_changed', char_id=char_id, ready=payload[1] == 0x1b)
        return [response]

    def _handle_movement(self, payload: bytes) -> list[bytes] | None:
        if payload[:2] == b'\x04\x47' and len(payload) == 3:
            machine = self.postauth_machine
            if (machine is not None and self.room_service is not None
                    and machine.phase in (PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE_LOADING, PostAuthPhase.BATTLE)):
                return []
            return None
        if payload[:2] == b'\x04\x08':
            machine = self.postauth_machine
            char_id = self.selected_character_id
            if (len(payload) != 22 or machine is None
                    or machine.phase not in (PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE)
                    or not machine.scene_sync_acked or self.room_service is None
                    or char_id is None or machine.character is None
                    or machine.character.char_id != char_id
                    or not self.room_service.owns_character(self.conn_id, char_id)):
                self._log(logging.WARNING, 'jump_rejected', reason='actor_not_ready_or_invalid_len')
                return []
            if (machine.phase == PostAuthPhase.BATTLE and self.battle is not None
                    and self.battle.main_hp <= 0):
                return []
            x, z, y, ts_ms = struct.unpack('<fffQ', payload[2:])
            if not all(math.isfinite(v) for v in (x, y, z)):
                self._log(logging.WARNING, 'jump_rejected', reason='non_finite_coordinates')
                return []
            extra = []
            if self.battle is not None and machine.phase == PostAuthPhase.BATTLE:
                self.battle.jump(x, y, z)
                extra = self.battle.drain_rest_clear()
            response = b'\x04\x09' + struct.pack('<I', char_id) + payload[2:]
            if self.config.enable_multiplayer_rooms:
                self._broadcast_room((response,), phase_filter=(machine.phase,))
                if extra and machine.phase == PostAuthPhase.BATTLE:
                    self._broadcast_battle_world(extra)
            self._log(logging.INFO, 'experimental_jump_reply', char_id=char_id,
                      position=[x, y, z], timestamp_ms=ts_ms, response_length=len(response))
            return [response, *extra]
        if payload[:2] not in (b'\x04\x03', b'\x04\x2c', b'\x04\x6c'):
            return None
        machine = self.postauth_machine
        char_id = self.selected_character_id
        if (machine is None or machine.phase not in (PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE)
                or not machine.scene_sync_acked or self.room_service is None
                or char_id is None or machine.character is None
                or machine.character.char_id != char_id
                or not self.room_service.owns_character(self.conn_id, char_id)):
            self._log(logging.WARNING, 'movement_rejected', reason='actor_not_ready_or_owned')
            return []
        if (machine.phase == PostAuthPhase.BATTLE and self.battle is not None
                and self.battle.main_hp <= 0):
            return []
        try:
            # C2S 04/6c (0x10049e90, 29B) shares the exact 29B compact fixed24 layout
            # of 04/03 (emitted on skill recoil / non-move displacement) and pairs with
            # native S2C 04/6d (0x10049c12, 33B) which triggers EvDrift (0x15) + NonMoveTime.
            is_drift = payload[:2] == b'\x04\x6c'
            wire = (b'\x04\x03' + payload[2:]) if is_drift else payload
            request = decode_movement_request(wire)
            response = encode_movement_response(request, char_id)
            if is_drift:
                try:
                    from server.myhero_battle_vfx_codec import encode_drift_movement_response
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import encode_drift_movement_response
                response = encode_drift_movement_response(response)
        except MovementCodecError as exc:
            self._log(logging.WARNING, 'movement_rejected', reason=str(exc))
            return []
        # This opt-in single-host room accepts the client's predicted movement.
        # Preserve its fixed24 coordinates and action timestamp byte-for-byte:
        # MainPlayer uses that timestamp to reconcile the local action queue.
        # 04/01 is only a spawn packet and would reset movement state here.
        # Collision authority and room-wide broadcasts are not implemented yet.
        self._log(logging.INFO, 'experimental_movement_reply', char_id=char_id,
                  command=request.command, start_position=request.start_position,
                  target_position=request.target_position, yaw=request.yaw,
                  timestamp_ms=request.timestamp_ms, response_length=len(response))
        extra = []
        if self.battle is not None and machine.phase == PostAuthPhase.BATTLE:
            self.battle.movement(request)
            extra = self.battle.drain_rest_clear()
        if self.config.enable_multiplayer_rooms:
            self._broadcast_room((response,), phase_filter=(machine.phase,))
            if extra and machine.phase == PostAuthPhase.BATTLE:
                self._broadcast_battle_world(extra)
        return [response, *extra]

    def _handle_magicbox_window(self, payload: bytes) -> list[bytes] | None:
        if payload[:2] not in (b'\x07\x30', b'\x07\x31', b'\x07\x25', b'\x07\x26'):
            return None
        machine = self.postauth_machine
        if (not self.config.persistent_player_data or machine is None
                or machine.character is None or self.selected_character_id is None
                or machine.character.char_id != self.selected_character_id
                or machine.character.level < MAGICBOX_REQUIRED_LEVEL
                or machine.phase not in (PostAuthPhase.SQUARE, PostAuthPhase.HALL,
                                         PostAuthPhase.PREPARE_ROOM)):
            return []
        if payload[:2] in (b'\x07\x30', b'\x07\x31'):
            try:
                action = decode_magicbox_window_request(payload)
            except MagicBoxCodecError as exc:
                self._log(logging.WARNING, 'magicbox_window_rejected', reason=str(exc))
                return []
            self._log(logging.INFO, 'magicbox_window_request', action=action,
                      char_id=self.selected_character_id, character_level=machine.character.level)
            if action != 'open':
                return []
            if self.magicbox_service is not None:
                return [self.magicbox_service.open_window_init_frame(self.selected_character_id)]
            return [encode_magicbox_initialization()]
        if self.magicbox_service is None or self.authenticated_account is None:
            return []
        try:
            if payload[:2] == b'\x07\x26':
                frames = self.magicbox_service.handle_open_grid(
                    self.authenticated_account, self.selected_character_id, payload, encode_frame
                )
                self._log(logging.INFO, 'magicbox_grid_opened', char_id=self.selected_character_id,
                          grid_index=payload[2] if len(payload) >= 3 else None,
                          response_lengths=[len(f) for f in frames])
                if frames and self.wave13_service is not None:
                    try:
                        self.wave13_service.record_daily_stat(
                            self.selected_character_id, fresh_lottery_times=1
                        )
                    except (sqlite3.Error, ValueError):
                        pass
                # S2C 07/5f (0x10072550, 46B <BBI36sI): broadcast MagicBox jackpot on top-tier star prize (>=20).
                prize_stars = getattr(self.magicbox_service, "_last_prize_stars", {}).get(
                    self.selected_character_id, 0
                )
                if frames and prize_stars >= 20 and self.config.experimental_gameplay:
                    try:
                        try:
                            from server.myhero_wave18_codec import encode_magicbox_jackpot_s2c
                        except ModuleNotFoundError:
                            from myhero_wave18_codec import encode_magicbox_jackpot_s2c
                        jackpot_pkt = encode_magicbox_jackpot_s2c(
                            0, machine.character.char_name, reward_id=prize_stars
                        )
                        frames.append(jackpot_pkt)
                        for peer in self._active_session_pool():
                            if peer is not self and len(peer.pending_frames) < 256:
                                peer.pending_frames.append(jackpot_pkt)
                    except Exception:
                        pass
                return frames
            frames = self.magicbox_service.handle_refresh(
                self.authenticated_account, self.selected_character_id, payload, encode_frame
            )
            self._log(logging.INFO, 'magicbox_refreshed', char_id=self.selected_character_id,
                      response_lengths=[len(f) for f in frames])
            if frames and self.wave13_service is not None:
                try:
                    self.wave13_service.record_daily_stat(
                        self.selected_character_id, fresh_lottery_times=1
                    )
                except (sqlite3.Error, ValueError):
                    pass
            return frames
        except (MagicBoxCodecError, ValueError, sqlite3.Error) as exc:
            self._log(logging.WARNING, 'magicbox_action_rejected', reason=str(exc))
            return []

    def _handle_shop_purchase(self, payload: bytes) -> list[bytes] | None:
        if self.shop_service is None or payload[:2] != b'\x06\x1b':
            return None
        machine = self.postauth_machine
        if (self.authenticated_account is None or machine is None
                or self.selected_character_id is None or machine.character is None
                or machine.character.char_id != self.selected_character_id
                or machine.phase not in (PostAuthPhase.SQUARE, PostAuthPhase.HALL,
                                         PostAuthPhase.PREPARE_ROOM)):
            self._log(logging.WARNING, 'shop_purchase_rejected', reason='character_not_selected')
            return []
        try:
            main_cap = self._effective_main_capacity()
            # The native request has no transaction ID. Mint one for this input;
            # storage retries reuse it. Identical later clicks are not silently
            # treated as retries, because they may be intentional purchases.
            operation_id = 'cart:' + secrets.token_hex(16)
            vip_lvl = 0
            if self.vip_bag_service is not None and self.selected_character_id is not None:
                try:
                    vip_lvl = int(self.vip_bag_service.get_vip_badge(self.selected_character_id)[0])
                except (ValueError, sqlite3.Error, AttributeError):
                    vip_lvl = 0
            result = self.shop_service.purchase(
                self.authenticated_account,
                payload,
                operation_id=operation_id,
                expected_char_id=self.selected_character_id,
                capacity=main_cap,
                vip_level=vip_lvl,
            )
        except (ShopCodecError, InventoryFullError, InsufficientBalanceError, ValueError) as exc:
            self._log(logging.WARNING, 'shop_purchase_rejected', reason=str(exc),
                      error_type=type(exc).__name__)
            # A generic refusal channel is not proven. Never disguise 06/2f
            # (an item notice) or an ignored 06/1c as a shop result.
            return []
        except sqlite3.Error as exc:
            self._log(logging.ERROR, 'shop_storage_error', error_type=type(exc).__name__)
            return []
        if result.receipt is None:
            self._log(logging.INFO, 'shop_cart_empty')
        else:
            self._log(logging.INFO, 'shop_checkout_committed', operation_id=operation_id,
                      char_id=result.receipt.balance.char_id, applied=result.receipt.applied,
                      items=[{'instance_id':item.instance_id,'item_id':item.item_id,
                              'quantity':item.quantity,'slot':item.slot} for item in result.receipt.items],
                      response_lengths=[len(packet) for packet in result.packets])
        packets = list(result.packets)
        if result.receipt is not None and self.config.experimental_gameplay:
            try:
                from server.myhero_shop_notice_codec import encode_shop_notice
            except ModuleNotFoundError:
                from myhero_shop_notice_codec import encode_shop_notice
            for item in result.receipt.items:
                packets.append(encode_shop_notice(1, item.item_id))
        return packets

    def _persistent_character_packets(self, payload: bytes):
        if not self._persistent_character_mode() or self.postauth_machine is None:
            return None
        packet = decode_packet(payload, PacketDirection.C2S)
        machine = self.postauth_machine
        if isinstance(packet, (CharListRequest, SelectCharRequest)):
            self._load_owned_character()
            return None  # Existing codec enforces the selected character ID.
        if isinstance(packet, CreateCharRequest):
            if machine.phase != PostAuthPhase.CHAR_CREATE:
                return [CreateCharResponse(status=CreateCharStatus.NAME_ERR_22)]
            try:
                profile = self.character_store.create_for_account(
                    self.authenticated_account, int(packet.sex))
            except (UnknownAccountError, ValueError):
                return [CreateCharResponse(status=CreateCharStatus.NAME_FORMAT_ERROR)]
            self._load_owned_character()
            machine.phase = PostAuthPhase.AWAITING_CHAR_LIST
            self._log(logging.INFO, "character_created_or_loaded", char_id=profile.char_id)
            return [CreateCharResponse(status=CreateCharStatus.OK)]
        if isinstance(packet, SetRoleNameRequest):
            if packet.op_type not in tuple(int(op) for op in SetRoleNameOp):
                self._log(logging.WARNING, "unknown_role_name_operation", op_type=packet.op_type)
                return []
            try:
                current = self.character_store.get_for_account(self.authenticated_account)
                if current is None and packet.op_type == int(SetRoleNameOp.LOGIN_CREATE):
                    profile = self.character_store.create_for_account(
                        self.authenticated_account, int(SexType.MALE), packet.name)
                    # Another authenticated session may have created this
                    # account's role after the read. A successful name response
                    # still has to commit the requested name.
                    if profile.char_name != packet.name:
                        profile = self.character_store.rename_for_account(
                            self.authenticated_account, packet.name)
                else:
                    profile = self.character_store.rename_for_account(
                        self.authenticated_account, packet.name)
            except (CharacterNameTakenError, CharacterNotFoundError, UnknownAccountError, ValueError):
                # Preserve the already-used, client-supported validation failure
                # response rather than inventing an unverified status code.
                return [SetRoleNameResponse(op_type=packet.op_type, status=3)]
            self._load_owned_character()
            self._log(logging.INFO, "character_name_saved", char_id=profile.char_id)
            return [SetRoleNameResponse(op_type=packet.op_type, status=1)]
        return None

    def _handle_postauth(self, payload: bytes) -> list[bytes]:
        if self.account_store is not None and self.authenticated_account is None:
            self._log(logging.WARNING, "unauthenticated_game_packet", length=len(payload))
            return []
        if self.postauth_machine is None:
            return []
        if payload[:2] == b'\x02\x09':
            if (payload != b'\x02\x09' or self.postauth_machine.phase in
                    (PostAuthPhase.AWAITING_GATEWAY_LOGIN, PostAuthPhase.DISCONNECTED)):
                return []
            try:
                from server.myhero_postauth_codec import ServerTimeSyncCommand
            except ModuleNotFoundError:
                from myhero_postauth_codec import ServerTimeSyncCommand
            now = self.battle.now_ms() if self.battle is not None else int(time.time()*1000)
            self._log(logging.INFO, 'native_clock_sync', server_time_ms=now)
            return [ServerTimeSyncCommand(server_time_ms=now, sync_param=0).encode()]
        before = self.postauth_machine.phase
        try:
            battle_responses = self._handle_battle_control(payload)
            if battle_responses is not None:
                return battle_responses
            signin_responses = self._handle_signin(payload)
            if signin_responses is not None:
                return signin_responses
            equipment_responses = self._handle_equipment(payload)
            if equipment_responses is not None:
                return equipment_responses
            pickup_responses = self._handle_world_pickup(payload)
            if pickup_responses is not None:
                return pickup_responses
            gameplay_responses = self._handle_gameplay(payload)
            if gameplay_responses is not None:
                return gameplay_responses
            putdown_responses = self._handle_resource_putdown(payload)
            if putdown_responses is not None:
                return putdown_responses
            combat_responses = self._handle_combat(payload)
            if combat_responses is not None:
                return combat_responses
            ready_responses = self._handle_room_ready(payload)
            if ready_responses is not None:
                return ready_responses
            movement_responses = self._handle_movement(payload)
            if movement_responses is not None:
                return movement_responses
            magicbox_responses = self._handle_magicbox_window(payload)
            if magicbox_responses is not None:
                return magicbox_responses
            shop_responses = self._handle_shop_purchase(payload)
            if shop_responses is not None:
                return shop_responses
            room_responses = self._handle_room_entry(payload)
            if room_responses is not None:
                return room_responses
            packets = self._persistent_character_packets(payload)
            if packets is None:
                packets = self.postauth_machine.handle_c2s_payload(payload)
        except sqlite3.Error as exc:
            self._log(logging.ERROR, "character_storage_error", error_type=type(exc).__name__)
            return []
        except PostAuthProtocolError as exc:
            self._log(
                logging.WARNING,
                "postauth_protocol_error",
                phase=before.name,
                error=str(exc),
                payload_hex=payload.hex(),
            )
            return []
        encoded = [packet.encode() for packet in packets]
        if self.reward_store is not None and self.postauth_machine.character is not None:
            from dataclasses import replace
            try:
                from server.myhero_postauth_codec import MainUserDataCommand
            except ModuleNotFoundError:
                from myhero_postauth_codec import MainUserDataCommand
            progress=self.reward_store.progress(self.authenticated_account,self.postauth_machine.character.char_id)
            encoded=[replace(MainUserDataCommand.decode(p),u16_at_27=progress.level,u32_at_2b=progress.exp).encode()
                     if p[:2]==b'\x07\x01' else p for p in encoded]
        if payload[:2] == b'\x03\x06' and any(p[:2] == b'\x07\x01' for p in encoded):
            self.selected_character_id = self.postauth_machine.character.char_id
            self._signin_sent_date = None
            self._signin_retry_at = 0.0
            if (self.config.persistent_player_data
                    and self.postauth_machine.character.level >= MAGICBOX_REQUIRED_LEVEL):
                # The client gate reads MagicBoxMgr+8, not the level field.
                # 07/28 is the sole initialization route that sets that flag.
                encoded.append(encode_magicbox_initialization())
        if (self.wallet_store is not None and self.selected_character_id is not None
                and self.postauth_machine.phase in
                (PostAuthPhase.SQUARE, PostAuthPhase.HALL, PostAuthPhase.PREPARE_ROOM)
                and (any(p[:2] == b'\x07\x01' for p in encoded)
                     or payload == b'\x04\x1a' and self.postauth_machine.scene_sync_acked)):
            try:
                if self.shop_service is not None:
                    encoded.extend(
                        self.shop_service.snapshot(
                            self.authenticated_account,
                            expected_char_id=self.selected_character_id,
                            capacity=self._effective_main_capacity(),
                        )
                    )
                else:
                    if self.equipment_service is not None:
                        encoded.extend(self.equipment_service.build_login_restore_frames(
                            self.authenticated_account))
                    elif self.signin_service is not None:
                        saved = self.signin_service.inventory.snapshot_for_account(self.authenticated_account)
                        if saved.balance.char_id != self.selected_character_id:
                            raise ValueError('sign-in inventory owner mismatch')
                        encoded.extend(self._signin_main_snapshot(saved.items))
                    encoded.append(self._wallet_snapshot())
                if self.vip_bag_service is not None:
                    encoded.extend(
                        self.vip_bag_service.login_sync_frames(
                            self.authenticated_account,
                            expected_char_id=self.selected_character_id,
                        )
                    )
                if (self.config.experimental_gameplay
                        and self.outer_growth_service is not None
                        and payload == b'\x04\x1a'
                        and self.postauth_machine.phase == PostAuthPhase.SQUARE):
                    char_level = (
                        self.postauth_machine.character.level
                        if self.postauth_machine.character is not None
                        else 1
                    )
                    encoded.extend(
                        self.outer_growth_service.login_sync_frames(
                            self.selected_character_id,
                            level=char_level,
                            include_system_config=not self._system_config_synced,
                        )
                    )
                    self._system_config_synced = True
                    if self.wave13_service is not None:
                        try:
                            from server.myhero_wave13_service import encode_user_daily_data
                        except ModuleNotFoundError:
                            from myhero_wave13_service import encode_user_daily_data
                        encoded.append(
                            encode_user_daily_data(
                                self.wave13_service.get_daily_data(
                                    self.selected_character_id, default_level=char_level
                                )
                            )
                        )
                        encoded.extend(
                            self.wave13_service.sweep_expired_items(self.selected_character_id)
                        )
                        encoded.extend(
                            self.wave13_service.near_expiry_notices(self.selected_character_id)
                        )
                    self._notify_friends_presence(self.selected_character_id, True)
                    encoded.extend(self.build_wave18_login_frames(self.selected_character_id))
            except (sqlite3.Error, ValueError) as exc:
                self._log(logging.ERROR, 'wallet_storage_error', error_type=type(exc).__name__)
                return []
        room_phases = (PostAuthPhase.PREPARE_ROOM, PostAuthPhase.BATTLE_LOADING, PostAuthPhase.BATTLE)
        if (before in room_phases and self.postauth_machine.phase not in room_phases):
            self._release_room()
            if (self.selected_character_id is not None and self.wave13_service is not None
                    and hasattr(self.wave13_service, "count_temporary_bag_items")):
                try:
                    if self.wave13_service.count_temporary_bag_items(self.selected_character_id) > 0:
                        try:
                            from server.myhero_wave18_codec import encode_open_temp_backpack_s2c
                        except ModuleNotFoundError:
                            from myhero_wave18_codec import encode_open_temp_backpack_s2c
                        encoded.append(encode_open_temp_backpack_s2c())
                except (ValueError, sqlite3.Error):
                    pass
        if (self.config.experimental_gameplay and self.room_service is not None
                and self.postauth_machine.phase==PostAuthPhase.HALL):
            if any(p[:2]==b'\x0e\x06' for p in encoded):
                hall_frames = self._hall_channel_frames()
                rebuilt: list[bytes] = []
                replaced = False
                for p in encoded:
                    if p[:2] == b'\x0e\x06' and not replaced:
                        rebuilt.extend(hall_frames)
                        replaced = True
                    elif p[:2] != b'\x0e\x06':
                        rebuilt.append(p)
                encoded = rebuilt
                self._last_hall_list = (hall_frames[1], hall_frames[2])
        if self.postauth_machine.phase == PostAuthPhase.DISCONNECTED:
            self.selected_character_id = None
        self._log(
            logging.INFO,
            "postauth_transition",
            phase_before=before.name,
            phase_after=self.postauth_machine.phase.name,
            response_count=len(encoded),
            responses=[
                {
                    "family": raw[0] if len(raw) >= 1 else None,
                    "command": raw[1] if len(raw) >= 2 else None,
                    "length": len(raw),
                }
                for raw in encoded
            ],
            unknown_count=len(self.postauth_machine.unknown_packets),
        )
        return encoded

    def handle_packet(self, header: int, flags_byte: int, payload: bytes) -> list[bytes]:
        family = payload[0] if len(payload) >= 1 else None
        command = payload[1] if len(payload) >= 2 else None
        self._log(
            logging.INFO,
            "rx_frame",
            header_hex=f"0x{header:08x}",
            flags_byte=flags_byte,
            length=len(payload),
            family=family,
            command=command,
            payload_hex=logged_payload(payload),
        )
        if len(payload) < 2:
            return []

        if family == PROTOCOL_FAMILY_SYSTEM and command == CMD_SYSTEM_PING_ECHO:
            return [payload]

        if family == PROTOCOL_FAMILY_LOGIN and command == CMD_GAME_AUTH_REQUEST:
            self._release_room()
            self.selected_character_id = None
            parsed = parse_login_like_request(payload)
            self.last_game_auth = parsed
            self._log(
                logging.INFO,
                "parsed_enginecore_game_auth",
                exact_layout=parsed.exact_layout,
                magic_hex=f"0x{parsed.magic:08x}" if parsed.magic is not None else None,
                magic_matches_expected=(
                    parsed.magic == EXPECTED_LOGIN_MAGIC if parsed.magic is not None else None
                ),
                server_index=parsed.field_08_u16,
                account=parsed.account,
                password_md5_is_lower_hex=parsed.password_md5_is_lower_hex,
                unverified_fields={
                    "field_06_u16": parsed.field_06_u16,
                },
            )
            if self.account_store is not None:
                self.authenticated_account = None
                if not (parsed.exact_layout and parsed.magic == EXPECTED_LOGIN_MAGIC
                        and parsed.password_md5_is_lower_hex
                        and self.account_store.verify_md5(parsed.account or "", parsed.password_md5 or "")):
                    return [bytes((PROTOCOL_FAMILY_LOGIN, CMD_GAME_AUTH_ERROR, 4))]
            if self.config.game_redirect_target and parsed.exact_layout and parsed.account:
                host, port = self.config.game_redirect_target
                token = (self.auth_tickets.issue(parsed.account, self.peer)
                         if self.account_store is not None else parsed.account)
                return [build_game_redirect_response(host, port, token)]
            return []

        if family == PROTOCOL_FAMILY_GATEWAY and command == CMD_GATEWAY_AUTH_REQUEST:
            self._release_room()
            self.selected_character_id = None
            parsed_gw = parse_gateway_auth_request(payload)
            self.last_gateway_auth = parsed_gw
            self._log(
                logging.INFO,
                "parsed_enginecore_gateway_auth",
                exact_layout=parsed_gw.exact_layout,
                magic_hex=f"0x{parsed_gw.magic:08x}" if parsed_gw.magic is not None else None,
                magic_matches_expected=(
                    parsed_gw.magic == EXPECTED_GATEWAY_MAGIC
                    if parsed_gw.magic is not None
                    else None
                ),
                account_or_token="<redacted>",
            )
            if self.account_store is not None:
                self.authenticated_account = None
                if parsed_gw.exact_layout and parsed_gw.magic == EXPECTED_GATEWAY_MAGIC:
                    self.authenticated_account = self.auth_tickets.consume(
                        parsed_gw.account_or_token or "", self.peer)
                if self.authenticated_account is None:
                    return [bytes((PROTOCOL_FAMILY_GATEWAY, 0x02, 4))]
            if self.config.accept_gateway_auth and parsed_gw.exact_layout:
                try:
                    self._load_owned_character()
                except sqlite3.Error as exc:
                    self.authenticated_account = None
                    self._log(logging.ERROR, "character_storage_error", error_type=type(exc).__name__)
                    return [bytes((PROTOCOL_FAMILY_GATEWAY, 0x02, 4))]
                return self._handle_postauth(payload)
            return []

        if self.postauth_machine is not None:
            return self._handle_postauth(payload)

        self._log(
            logging.WARNING,
            "unknown_game_packet",
            family=family,
            command=command,
            length=len(payload),
            payload_hex=payload.hex(),
        )
        return []


class MyHeroGateway:
    """Asyncio TCP gateway hosting the launcher listener and optional game-handshake listener."""

    def __init__(
        self,
        config: GatewayConfig,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self.logger = logger or logging.getLogger("myhero_gateway")
        self.account_store = AccountStore(config.account_db) if config.account_db else None
        self.character_store = (CharacterStore(self.account_store.path)
            if self.account_store is not None and config.postauth_character_name is None else None)
        if config.persistent_player_data and self.character_store is None:
            raise ValueError('persistent player data requires account-backed characters')
        self.level_store = (LevelStore(self.account_store.path)
                            if config.persistent_player_data else None)
        self.wallet_store = (WalletStore(self.account_store.path)
                             if config.persistent_player_data else None)
        self.magicbox_service = None
        self.vip_bag_service = None
        self.item_service = None
        self.outer_growth_service = None
        if self.wallet_store is not None:
            try:
                from server.myhero_magicbox_service import LocalMagicBoxService
                from server.myhero_vip_bag_service import LocalVipBagService
                from server.myhero_item_service import LocalItemService
                from server.myhero_outer_growth_service import LocalOuterGrowthService
            except ModuleNotFoundError:
                from myhero_magicbox_service import LocalMagicBoxService
                from myhero_vip_bag_service import LocalVipBagService
                from myhero_item_service import LocalItemService
                from myhero_outer_growth_service import LocalOuterGrowthService
            self.magicbox_service = LocalMagicBoxService(self.wallet_store)
            self.vip_bag_service = LocalVipBagService(self.account_store.path)
            self.item_service = LocalItemService(self.account_store.path)
            self.outer_growth_service = LocalOuterGrowthService(
                self.account_store.path, wallet_store=self.wallet_store,
                initial_award_type=self.config.online_award_type,
            )
        self._sessions: dict[int, Any] = {}
        try:
            from server.myhero_cake_runtime import CakeRoomPool
        except ModuleNotFoundError:
            from myhero_cake_runtime import CakeRoomPool
        self.cake_room_pool = CakeRoomPool()
        self.redeem_code_service = None
        self.anti_addiction_service = None
        self.item_buff_service = None
        self.passive_skill_service = None
        self.sns_share_service = None
        self.challenge_quest_service = None
        self.vote_kick_service = None
        self.escape_service = None
        if self.account_store is not None:
            try:
                from server.myhero_wave17_systems import (
                    AntiAddictionService,
                    BattleVoteKickService,
                    ChallengeQuestService,
                    EscapePenaltyAndAnnounceService,
                    ItemBuffCardService,
                    PassiveSkillTreeService,
                    RedeemCodeService,
                    SnsShareService,
                )
            except ModuleNotFoundError:
                from myhero_wave17_systems import (
                    AntiAddictionService,
                    BattleVoteKickService,
                    ChallengeQuestService,
                    EscapePenaltyAndAnnounceService,
                    ItemBuffCardService,
                    PassiveSkillTreeService,
                    RedeemCodeService,
                    SnsShareService,
                )
            self.redeem_code_service = RedeemCodeService(
                self.account_store.path, wallet_store=self.wallet_store
            )
            self.anti_addiction_service = AntiAddictionService(self.account_store.path)
            self.item_buff_service = ItemBuffCardService(self.account_store.path)
            self.passive_skill_service = PassiveSkillTreeService(self.account_store.path)
            self.sns_share_service = SnsShareService(
                self.account_store.path, wallet_store=self.wallet_store
            )
            self.challenge_quest_service = ChallengeQuestService(self.account_store.path)
            self.vote_kick_service = BattleVoteKickService(self.item_buff_service)
            self.escape_service = EscapePenaltyAndAnnounceService(
                self.account_store.path, self.item_buff_service
            )
        self.shop_service = (build_local_shop_service(self.account_store.path, config.shop_catalog)
                             if config.shop_catalog is not None else None)
        self.equipment_service = None
        self.signin_service = None
        self.reward_store=None
        self.special_assets=None
        self.cake_store=None
        self.chat_hub=None
        self.mailbox=None
        self.social_service=None
        self.wave13_service=None
        if config.experimental_gameplay:
            try:
                from server.myhero_chat_service import LocalChatHub
            except ModuleNotFoundError:
                from myhero_chat_service import LocalChatHub
            self.chat_hub=LocalChatHub()
            if self.wallet_store is not None:
                try:
                    from server.myhero_mail_service import LocalMailbox
                    from server.myhero_social_service import LocalSocialService
                except ModuleNotFoundError:
                    from myhero_mail_service import LocalMailbox
                    from myhero_social_service import LocalSocialService
                self.mailbox=LocalMailbox(
                    self.account_store.path,
                    privacy_checker=(
                        self.outer_growth_service.get_privacy_flags
                        if self.outer_growth_service is not None
                        else None
                    ),
                )
                self.social_service=LocalSocialService(
                    self.account_store.path,
                    presence_provider=self._character_presence,
                )
        if self.wallet_store is not None:
            try:
                from server.myhero_wave13_service import LocalWave13Service
            except ModuleNotFoundError:
                from myhero_wave13_service import LocalWave13Service
            self.wave13_service = LocalWave13Service(
                self.account_store.path,
                character_store=self.character_store,
                wallet_store=self.wallet_store,
                mailbox=self.mailbox,
                shop_catalog=getattr(self.shop_service, "catalog", None),
            )
        if config.experimental_rewards:
            try:
                from server.myhero_battle_rewards import BattleRewardStore
            except ModuleNotFoundError:
                from myhero_battle_rewards import BattleRewardStore
            self.reward_store=BattleRewardStore(self.account_store.path)
        if config.special_modes_file is not None:
            try:
                from server.myhero_special_mode_assets import SpecialModeAssets
                from server.myhero_cake_runtime import CakeStore
            except ModuleNotFoundError:
                from myhero_special_mode_assets import SpecialModeAssets
                from myhero_cake_runtime import CakeStore
            self.special_assets=SpecialModeAssets(config.special_modes_file)
            self.cake_store=CakeStore(self.reward_store)
        if config.equipment_catalog is not None:
            try:
                from server.myhero_equipment_service import build_local_equipment_service
            except ModuleNotFoundError:
                from myhero_equipment_service import build_local_equipment_service
            self.equipment_service = build_local_equipment_service(
                self.account_store.path, report_path=config.equipment_catalog)
        if config.signin_catalog is not None:
            try:
                from server.myhero_signin_service import build_local_signin_service
            except ModuleNotFoundError:
                from myhero_signin_service import build_local_signin_service
            self.signin_service = build_local_signin_service(
                self.account_store.path, config.signin_catalog)
        self.auth_tickets = AuthTickets()
        room_profile = (LocalRoomEntryProfile(match_map_id=501, capacity=10,
                            **(dict(team_life=150,header_u8_0d=0,header_u32_08=10)
                               if config.experimental_gameplay else {}))
                        if config.experimental_battles else None)
        self.battle_ground = None
        self.battle_world = None
        self.battle_environment = None
        if config.experimental_battles:
            # Preflight the complete optional battle dependency graph before
            # opening listeners. A broken import must fail startup, not drop a
            # live original-client connection when its owner clicks Start.
            try:
                from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
                from server.myhero_battle_service import LocalBattleSession
            except ModuleNotFoundError:
                from myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
                from myhero_battle_service import LocalBattleSession
            self.battle_ground = BattleGround.load(config.battle_collision_file,
                map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
            if config.battle_environment_file is not None:
                try:
                    from server.myhero_environment import MapEnvironment
                except ModuleNotFoundError:
                    from myhero_environment import MapEnvironment
                self.battle_environment=MapEnvironment.load(config.battle_environment_file)
                if (room_profile.match_map_id not in self.battle_environment.map_ids
                        or self.battle_environment.scene!='miwusenlin.osm'):
                    raise ValueError('environment does not match the configured battle scene')
            if config.battle_world_file is not None:
                try:
                    from server.myhero_battle_world import BattleWorldLayout
                except ModuleNotFoundError:
                    from myhero_battle_world import BattleWorldLayout
                self.battle_world = BattleWorldLayout.load(config.battle_world_file,config.battle_collision_file)
                if self.battle_world.map_id != room_profile.match_map_id:
                    raise ValueError('world layout does not match the configured room battle map')
        self.room_service = (
            LocalRoomEntryService(
                profile=room_profile,
                spawn_file=config.room_spawn_file,
                special_modes=self.special_assets is not None,
                extra_map_specs=(self.special_assets.extra_maps if self.special_assets is not None else None),
                label_provider=self.outer_growth_service.active_label if self.outer_growth_service else None,
                vip_provider=(
                    self.vip_bag_service.get_vip_badge if self.vip_bag_service is not None else None
                ),
            )
            if config.experimental_rooms else None
        )
        self.map_editor = None
        if config.custom_map_layouts_file is not None or config.map_editor_port > 0:
            try:
                from server.myhero_map_editor_plugin import CustomMapLayoutStore, MapEditorPlugin
            except ModuleNotFoundError:
                from myhero_map_editor_plugin import CustomMapLayoutStore, MapEditorPlugin
            store_path = (
                config.custom_map_layouts_file
                if config.custom_map_layouts_file is not None
                else Path("artifacts/runtime/myhero_custom_map_layouts.v1.json")
            )
            store = CustomMapLayoutStore(store_path, clear_all_defaults=True)

            def _active_battles():
                out = []
                for sess in tuple(self._sessions.values()):
                    b = getattr(sess, "battle", None)
                    if b is not None and b.active and not b.closed:
                        out.append((sess, b))
                return out

            def _editor_broadcast(conn, frames: list[bytes]) -> None:
                if not frames:
                    return
                conn.pending_frames.extend(frames)
                conn._broadcast_battle_world(frames)

            self.map_editor = MapEditorPlugin(
                store,
                web_port=config.map_editor_port if config.map_editor_port > 0 else None,
                web_host=config.game_host,
                active_battle_provider=_active_battles,
                broadcast_callback=_editor_broadcast,
            )
        self._next_conn_id = 1
        self.login_server: asyncio.AbstractServer | None = None
        self.game_server: asyncio.AbstractServer | None = None
        self.last_login_session: LauncherSession | None = None
        self.last_game_session: GameHandshakeSession | None = None
        self._client_writers: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task] = set()
        self._stopping = False

    def _alloc_conn_id(self) -> int:
        cid = self._next_conn_id
        self._next_conn_id += 1
        return cid

    async def start(self) -> None:
        self._stopping = False
        self.login_server = await asyncio.start_server(
            self._handle_login_client,
            self.config.login_host,
            self.config.login_port,
        )
        login_addrs = [str(sock.getsockname()) for sock in (self.login_server.sockets or ())]
        self.logger.info(
            format_structured_log("listener_started", role="login", addresses=login_addrs)
        )

        if self.config.game_port is not None:
            self.game_server = await asyncio.start_server(
                self._handle_game_client,
                self.config.game_host,
                self.config.game_port,
            )
            game_addrs = [str(sock.getsockname()) for sock in (self.game_server.sockets or ())]
            self.logger.info(
                format_structured_log("listener_started", role="game", addresses=game_addrs)
            )
        if self.map_editor is not None and self.config.map_editor_port > 0:
            bound_ed_port = self.map_editor.start_web_server()
            self.logger.info(
                format_structured_log(
                    "map_editor_web_started",
                    url=f"http://{self.config.game_host}:{bound_ed_port}",
                    store=str(self.map_editor.store.path),
                )
            )

    @property
    def bound_login_port(self) -> int:
        assert self.login_server is not None and self.login_server.sockets
        return int(self.login_server.sockets[0].getsockname()[1])

    @property
    def bound_game_port(self) -> int | None:
        if self.game_server is None or not self.game_server.sockets:
            return None
        return int(self.game_server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        self._stopping = True
        if self.map_editor is not None:
            self.map_editor.stop_web_server()
        servers = (self.login_server, self.game_server)
        for srv in servers:
            if srv is not None:
                srv.close()
        self.login_server = None
        self.game_server = None
        # Closing listeners alone leaves accepted clients and their session
        # state alive. Close those sockets too, including partial-frame reads.
        for writer in tuple(self._client_writers):
            writer.close()
        # Recent asyncio versions wait for accepted sockets in wait_closed().
        # Close clients first so a client awaiting a frame cannot block stop().
        for srv in servers:
            if srv is not None:
                await srv.wait_closed()
        current = asyncio.current_task()
        tasks = tuple(task for task in self._client_tasks if task is not current)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def serve_forever(self) -> None:
        await self.start()
        try:
            waiters = []
            if self.login_server is not None:
                waiters.append(self.login_server.serve_forever())
            if self.game_server is not None:
                waiters.append(self.game_server.serve_forever())
            if waiters:
                await asyncio.gather(*waiters)
        finally:
            await self.stop()

    async def _run_session_loop(
        self,
        role: str,
        session: LauncherSession | GameHandshakeSession,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        task = asyncio.current_task()
        self._client_writers.add(writer)
        if task is not None:
            self._client_tasks.add(task)
        self.logger.info(
            format_structured_log(
                "client_connected", role=role, conn_id=session.conn_id, peer=str(peer)
            )
        )
        frame_task = None
        try:
            # An accepted callback can start while stop() is closing listeners.
            if self._stopping:
                return
            frame_task = asyncio.create_task(read_frame(
                reader, max_frame_size=self.config.max_frame_size))
            while True:
                ticking = (isinstance(session, GameHandshakeSession)
                           and (session.battle is not None and session.battle.active
                                or session.chat_hub is not None
                                or self.config.enable_multiplayer_rooms))
                # Keep one read alive across bot ticks. Cancelling read_frame on
                # every timeout would discard a partially read TCP header/body.
                watch_signin = (isinstance(session, GameHandshakeSession)
                                and session._signin_sent_date is not None)
                timeout = .1 if ticking else (1.0 if watch_signin else None)
                done, _ = await asyncio.wait((frame_task,), timeout=timeout)
                responses = []
                if done:
                    header, flags_byte, payload = frame_task.result()
                    frame_task = asyncio.create_task(read_frame(
                        reader, max_frame_size=self.config.max_frame_size))
                    if self.account_store is not None:
                        responses = await asyncio.to_thread(session.handle_packet, header, flags_byte, payload)
                    else:
                        responses = session.handle_packet(header, flags_byte, payload)
                if isinstance(session, GameHandshakeSession):
                    responses.extend(session.poll())
                    if watch_signin:
                        responses.extend(await session.refresh_signin_date())
                for resp in responses:
                    frame = encode_frame(resp)
                    writer.write(frame)
                    await writer.drain()
                    fam = resp[0] if len(resp) >= 1 else None
                    cmd = resp[1] if len(resp) >= 2 else None
                    quiet_tx = getattr(self, "quiet_movement_logs", False) and (fam, cmd) in (
                        (0, 1), (2, 10), (4, 4), (4, 5), (4, 6), (4, 7), (4, 8), (4, 9), (4, 0x2D), (4, 0x48),
                    )
                    log_fn = self.logger.debug if quiet_tx else self.logger.info
                    log_fn(
                        format_structured_log(
                            "tx_frame",
                            role=role,
                            conn_id=session.conn_id,
                            peer=str(peer),
                            length=len(resp),
                            family=fam,
                            command=cmd,
                            payload_hex=logged_payload(resp),
                        )
                    )
        except asyncio.IncompleteReadError:
            self.logger.info(
                format_structured_log(
                    "client_disconnected", role=role, conn_id=session.conn_id, peer=str(peer)
                )
            )
        except (ConnectionError, FrameError, ValueError) as exc:
            self.logger.warning(
                format_structured_log(
                    "client_protocol_error",
                    role=role,
                    conn_id=session.conn_id,
                    peer=str(peer),
                    error=str(exc),
                )
            )
        finally:
            if frame_task is not None:
                if not frame_task.done():
                    frame_task.cancel()
                await asyncio.gather(frame_task, return_exceptions=True)
            if isinstance(session, LauncherSession):
                session.state = ConnectionState.CLOSED
            else:
                session.close()
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
            finally:
                self._client_writers.discard(writer)
                if task is not None:
                    self._client_tasks.discard(task)

    async def _handle_login_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        session = LauncherSession(
            conn_id=self._alloc_conn_id(),
            peer=writer.get_extra_info("peername"),
            config=self.config,
            logger=self.logger,
            account_store=self.account_store,
        )
        self.last_login_session = session
        await self._run_session_loop("login", session, reader, writer)

    def _character_presence(self, char_id: int) -> tuple[bool, bool]:
        if self.chat_hub is None:
            return (False, False)
        for peer in tuple(self.chat_hub.sessions.values()):
            if peer.selected_character_id == char_id and self.chat_hub.selected(peer):
                return (True, peer.battle is not None)
        return (False, False)

    async def _handle_game_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        session = GameHandshakeSession(
            conn_id=self._alloc_conn_id(),
            peer=writer.get_extra_info("peername"),
            config=self.config,
            logger=self.logger,
            account_store=self.account_store,
            auth_tickets=self.auth_tickets,
            character_store=self.character_store,
            room_service=self.room_service,
            level_store=self.level_store,
            wallet_store=self.wallet_store,
            shop_service=self.shop_service,
            battle_ground=self.battle_ground,
            battle_world=self.battle_world,
            battle_environment=self.battle_environment,
            equipment_service=self.equipment_service,
            signin_service=self.signin_service,
            reward_store=self.reward_store,
            chat_hub=self.chat_hub,
            mailbox=self.mailbox,
            social_service=self.social_service,
            special_assets=self.special_assets,
            cake_store=self.cake_store,
            magicbox_service=self.magicbox_service,
            vip_bag_service=self.vip_bag_service,
            item_service=self.item_service,
            outer_growth_service=self.outer_growth_service,
            wave13_service=self.wave13_service,
            sessions_registry=self._sessions,
            cake_room_pool=self.cake_room_pool,
            redeem_code_service=self.redeem_code_service,
            anti_addiction_service=self.anti_addiction_service,
            item_buff_service=self.item_buff_service,
            passive_skill_service=self.passive_skill_service,
            sns_share_service=self.sns_share_service,
            challenge_quest_service=self.challenge_quest_service,
            vote_kick_service=self.vote_kick_service,
            escape_service=self.escape_service,
            map_editor=self.map_editor,
        )
        self.last_game_session = session
        await self._run_session_loop("game", session, reader, writer)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind host for login/game listeners (default: 127.0.0.1)",
    )
    parser.add_argument("--port", type=int, default=None, help="login port (default: 7002 or ServerList)")
    parser.add_argument("--account-db", type=Path, default=None,
                        help="SQLite account database; enables real password verification")
    parser.add_argument('--shop-catalog', type=Path, default=None,
                        help='enable local shop checkout with a verified ShopItem/ItemBase catalog')
    parser.add_argument(
        "--game-port",
        type=int,
        default=None,
        help="optional local game-handshake diagnostic port (e.g. 7003)",
    )
    parser.add_argument(
        "--game-redirect-target",
        type=parse_host_port,
        default=None,
        metavar="HOST:PORT",
        help=(
            "explicitly reply to proven 0x01/0x01 game auth with a 0x01/0x03 "
            "redirect (for a same-listener LAN test, use 127.0.0.1:7003)"
        ),
    )
    parser.add_argument(
        "--accept-gateway-auth",
        action="store_true",
        help=(
            "enable the statically closed post-auth role/hall state machine; an exact "
            "0x02/0x01 request receives 0x02/0x03 plus server time"
        ),
    )
    parser.add_argument(
        "--local-character-name",
        default=None,
        help=(
            "temporary shared diagnostic character (GBK, max 31 bytes); omit to use "
            "account-bound persistent characters with --account-db"
        ),
    )
    parser.add_argument(
        "--local-character-id",
        type=int,
        default=10001,
        help="local synthetic character id (default: 10001)",
    )
    parser.add_argument(
        "--local-character-sex",
        type=int,
        choices=(int(SexType.MALE), int(SexType.FEMALE)),
        default=int(SexType.MALE),
        help="local character sex: 1=male, 2=female (default: 1)",
    )
    parser.add_argument(
        "--postauth-landing",
        choices=("hall", "square"),
        default="hall",
        help="first local destination after character selection (default: hall)",
    )
    parser.add_argument(
        "--server-list",
        type=Path,
        default=None,
        help="optional ServerList.txt / ServerList.gateway.txt path",
    )
    parser.add_argument(
        "--max-frame-size",
        type=int,
        default=DEFAULT_MAX_FRAME_SIZE,
        help=f"maximum allowed 24-bit payload size (default: {DEFAULT_MAX_FRAME_SIZE})",
    )
    parser.add_argument(
        "--strict-magic",
        action="store_true",
        help="reject 0x01/0x05 login requests whose 32-bit magic != 0x77DE8089 with status 2",
    )
    parser.add_argument(
        "--strict-login-length",
        action="store_true",
        help="require exact 90-byte 0x01/0x05 and 6-byte 0x01/0x07 payloads",
    )
    parser.add_argument(
        "--push-state-after-login",
        action="store_true",
        help="push 0x01/0x0a server state frame immediately after 0x01/0x06 success",
    )
    parser.add_argument(
        "--experimental-rooms",
        action="store_true",
        help="enable single-host PrepareRoom entry and ready actions",
    )
    parser.add_argument('--experimental-battles', action='store_true',
                        help='enable original-client map-load ACK and temporary computer opponent')
    parser.add_argument('--experimental-world-pickups', action='store_true',
                        help='enable two local ground-weapon pickup test points in battle')
    parser.add_argument('--experimental-harvest', action='store_true',
                        help='enable session-local resource harvest and carry compatibility rules')
    parser.add_argument('--online-award-type', type=int, choices=(1, 2), default=1,
                        help='First UserReward offer for new progress only (1 freshman, 2 online)')
    parser.add_argument('--experimental-gameplay',action='store_true',
                        help='enable reviewed construction, room config and timed settlement integration')
    parser.add_argument('--experimental-rewards',action='store_true',
                        help='enable idempotent local battle/chest cash and experience rewards')
    parser.add_argument('--special-modes-file',type=Path,default=None,
                        help='enable reviewed solo princess/zombie/cake profiles and terrain')
    parser.add_argument('--equipment-catalog', type=Path, default=None,
                        help='verified persistent cosmetic equipment catalog JSON')
    parser.add_argument('--signin-catalog', type=Path, default=None,
                        help='verified daily sign-in reward catalog JSON')
    parser.add_argument('--battle-collision-file', type=Path, default=None,
                        help='world-space miwusenlin collision export for bot walking')
    parser.add_argument('--battle-world-file', type=Path, default=None,
                        help='explicitly enabled and reviewed battle NPC layout JSON')
    parser.add_argument('--battle-environment-file', type=Path, default=None,
                        help='explicit map water geometry and local slowdown policy JSON')
    parser.add_argument('--custom-map-layouts', type=Path, default=None,
                        help='user-editable custom map layouts JSON (clears old layouts and persists live edits)')
    parser.add_argument('--map-editor-port', type=int, default=0,
                        help='optional local HTTP port for the live Minecraft-style Map Editor web panel (e.g. 18082)')
    parser.add_argument('--no-battle-bot', action='store_true',
                        help='disable local opponent bot spawn and AI during solo map exploration/battles')
    parser.add_argument('--multiplayer-rooms', action='store_true',
                        help='enable shared multi-human PrepareRoom joining and synchronized battles')
    parser.add_argument(
        '--persistent-player-data', action='store_true',
        help='load account-bound character levels and send persistent wallet balances',
    )
    parser.add_argument(
        "--room-spawn-file", type=Path, default=None,
        help="optional local JSON spawn point, re-read on each experimental room entry",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    login_port = 7002
    servers: tuple[ServerEntry, ...] = (
        ServerEntry(index=1, name="MyHero LAN Gateway", ip="127.0.0.1", port=7003, state=1),
    )
    if args.server_list is not None:
        _, sl_port, sl_servers = load_server_list(args.server_list)
        login_port = sl_port
        if sl_servers:
            servers = sl_servers

    if args.port is not None:
        login_port = args.port

    if not 1 <= login_port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.game_port is not None and not 1 <= args.game_port <= 65535:
        parser.error("--game-port must be between 1 and 65535")
    if not 1 <= args.max_frame_size <= HARD_MAX_FRAME_SIZE:
        parser.error(f"--max-frame-size must be between 1 and {HARD_MAX_FRAME_SIZE}")

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(message)s",
    )
    config = GatewayConfig(
        login_host=args.host,
        login_port=login_port,
        game_host=args.host,
        game_port=args.game_port,
        max_frame_size=args.max_frame_size,
        strict_magic=args.strict_magic,
        strict_login_length=args.strict_login_length,
        push_server_state_on_login=args.push_state_after_login,
        servers=servers,
        game_redirect_target=args.game_redirect_target,
        accept_gateway_auth=args.accept_gateway_auth,
        postauth_character_name=args.local_character_name,
        postauth_character_id=args.local_character_id,
        postauth_character_sex=args.local_character_sex,
        postauth_landing=args.postauth_landing,
        account_db=args.account_db,
        persistent_player_data=args.persistent_player_data,
        shop_catalog=args.shop_catalog,
        equipment_catalog=args.equipment_catalog,
        signin_catalog=args.signin_catalog,
        experimental_rooms=args.experimental_rooms,
        room_spawn_file=args.room_spawn_file,
        experimental_battles=args.experimental_battles,
        experimental_world_pickups=args.experimental_world_pickups,
        experimental_harvest=args.experimental_harvest,
        experimental_gameplay=args.experimental_gameplay,
        online_award_type=args.online_award_type,
        experimental_rewards=args.experimental_rewards,
        special_modes_file=args.special_modes_file,
        battle_collision_file=args.battle_collision_file,
        battle_world_file=args.battle_world_file,
        battle_environment_file=args.battle_environment_file,
        custom_map_layouts_file=args.custom_map_layouts,
        map_editor_port=args.map_editor_port,
        disable_battle_bot=args.no_battle_bot,
        enable_multiplayer_rooms=args.multiplayer_rooms,
    )
    gateway = MyHeroGateway(config)
    try:
        asyncio.run(gateway.serve_forever())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
