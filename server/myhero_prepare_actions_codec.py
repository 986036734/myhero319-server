"""Prepare-room action codec: S2C ready / cancel-ready / start for MyHero.

Pure-data module (stdlib only, zero file/network I/O). Models only fields and
dispatch facts that were read statically out of the shipped legacy
EngineCore.dll (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00,
image base 0x10000000) and re-read by
``tools/recover_myhero_prepare_actions.py evidence``.

Context: ``0x0e/0x2a`` (see ``server/myhero_prepare_room_codec.py``) is a full
roster snapshot that zeroes ``object+0x80/+0x81/+0x88`` on every player, so it
cannot carry ready state and it wipes whatever lived there. Until now the
message that actually owns ready state was unidentified. This module closes that
gap for the action half of the room protocol.

Two dispatch layers exist for family 0x0e and they disagree, which matters:

1. The room-list dispatcher ``0x10082890`` keys on ``cmd-3`` through the byte
   table ``0x10082f08`` and the dword table ``0x10082ecc``. It routes commands
   ``0x12..0x28`` (so 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1f, 0x21, 0x22, 0x23,
   0x24) to group 0x0e, whose target is ``0x10082ea4`` -- the shared epilogue
   that just does ``mov al,1`` and returns. In other words the room-list layer
   accepts and ignores them.
2. The in-room PrepareRoom component ``0x100b0810`` keys on ``cmd-0x12``
   (``0x100b0853 movzx eax,byte [ebx+1]`` / ``0x100b0857 add eax,-0x12`` /
   ``0x100b085e cmp eax,0x55``) through the byte table ``0x100b14fc`` and the
   dword table ``0x100b14a4``. It has real per-command cases, and its cmd 0x2a
   case tail-calls ``0x100b18e0`` (``0x100b0aac``), which is the exact function
   the room-list layer calls for 0x0e/0x2a at ``0x10082990``. So this switch is
   the same family 0x0e, dispatched in-room.

Every ready/cancel/start message below is a case of layer 2, and each case is
identified by the UI event id it fires. The event ids are named by the
registration table in ``0x100edxxx..0x100efxxx``, whose entries are the literal
byte pairs ``68 <id> 68 <string>``; those pairs were read back as evidence, e.g.
``0x100ee0e2 68d4040000 6844578610`` = (0x4d4, "ege_PrepareRoom_PlayerReady").

Proven layouts (all little endian, length is byte exact):

  0e/1f  u32 player_id            -> UI event 0x4d4 PlayerReady        len 6
  0e/21  u32 player_id            -> UI event 0x4d5 PlayerCancelReady  len 6
  0e/18  u16 ready_time, u16 prepare_seconds
                                  -> UI 0x4e2 PrepareTime(prepare_seconds)
                                     and UI 0x4e1 ReadyStart(ready_time +
                                     prepare_seconds)                   len 6
  0e/1a  (no payload)             -> UI 0x4d6 StartGame                len 2
  0e/14  u8 room_size             -> UI 0x4d0 SetRoomSize              len 3
  0e/16  u16 team_life            -> UI 0x4f8 SetTeamLife              len 4
  0e/23  u32 time_seconds         -> UI 0x4d1 SetTime; also manager+0x0c len 6
  0e/2f  u32 player_id            -> UI 0x4cf SetRoomOwner; manager+0x04 len 6
  0e/22  (no payload, arg is 1)   -> UI 0x4d2 SetCareerPermission     len 2
  0e/24  (no payload, arg is 1)   -> UI 0x4d3 SetItemPermission       len 2
  0e/50  u8 time_seconds          -> UI 0x4d1 SetTime                  len 3

What the client does *not* validate: none of these cases compare the frame
length, so a short frame is read past its end and a long frame is silently
truncated by the reader. ``decode_*`` therefore rejects short frames and
requires ``allow_longer=True`` to accept trailing bytes, which are preserved
verbatim.

Deliberately not modelled here:

* ``0x0e/0x17``. It is a real 2 byte C2S frame, captured repeatedly on every
  game connection that entered a prepare room, but it has no S2C handler in
  either dispatch layer: layer 1 sends it to the shared ignore stub, and layer 2
  sends it to the ignore bucket whose target is the same epilogue. No literal
  ``0e 17`` byte pair exists anywhere in ``.text``. Treat it as client-to-server
  only; never echo it and never invent a reply. See the report for the full
  negative evidence.
* ``0x0e/0x2a``. Owned by ``server/myhero_prepare_room_codec.py``; referenced
  here only as ``CMD_PREPARE_SNAPSHOT`` so sequence checks can name it.
* Battle, damage, matching, and any camp/team-assignment command. No independent
  camp or slot C2S/S2C command was found in this scope, and none is guessed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Mapping, Sequence

PREPARE_FAMILY = 0x0E

CMD_ROOM_SIZE = 0x14
CMD_TEAM_LIFE = 0x16
CMD_READY_PROGRESS = 0x18
CMD_START_GAME = 0x1A
CMD_PLAYER_READY = 0x1F
CMD_PLAYER_CANCEL_READY = 0x21
CMD_CAREER_PERMISSION = 0x22
CMD_SET_TIME = 0x23
CMD_ITEM_PERMISSION = 0x24
CMD_PREPARE_SNAPSHOT = 0x2A
CMD_ROOM_OWNER = 0x2F
CMD_SET_TIME_SHORT = 0x50

#: UI event ids fired by the actions above (proven by the ``68 <id> 68 <name>``
#: registration pairs and by the matching ``push 0xNNN`` at the case site).
EVENT_SET_ROOM_OWNER = 0x04CF
EVENT_SET_ROOM_SIZE = 0x04D0
EVENT_SET_TIME = 0x04D1
EVENT_SET_CAREER_PERMISSION = 0x04D2
EVENT_SET_ITEM_PERMISSION = 0x04D3
EVENT_PLAYER_READY = 0x04D4
EVENT_PLAYER_CANCEL_READY = 0x04D5
EVENT_START_GAME = 0x04D6
EVENT_ADD_USER = 0x04D9
EVENT_SEND_MAIN_ID = 0x04DA
EVENT_ADD_USER_END = 0x04DB
EVENT_CLEAR_USER = 0x04DC
EVENT_SET_MAP = 0x04DD
EVENT_READY_START = 0x04E1
EVENT_PREPARE_TIME = 0x04E2
EVENT_ADD_MAP_INFO = 0x04E9
EVENT_SET_ROOM_LOCK = 0x04EA
EVENT_SET_TEAM_LIFE = 0x04F8
EVENT_ADD_TEAM_LIFE = 0x04F9

#: Every UI event each command posts, in the order the case pushes them. 0x0e/0x18
#: is the only action that posts two: PrepareTime(prepare_seconds) then
#: ReadyStart(ready_time + prepare_seconds).
ACTION_EVENTS: Mapping[int, tuple[int, ...]] = {
    CMD_ROOM_SIZE: (EVENT_SET_ROOM_SIZE,),
    CMD_TEAM_LIFE: (EVENT_SET_TEAM_LIFE,),
    CMD_READY_PROGRESS: (EVENT_PREPARE_TIME, EVENT_READY_START),
    CMD_START_GAME: (EVENT_START_GAME,),
    CMD_PLAYER_READY: (EVENT_PLAYER_READY,),
    CMD_PLAYER_CANCEL_READY: (EVENT_PLAYER_CANCEL_READY,),
    CMD_CAREER_PERMISSION: (EVENT_SET_CAREER_PERMISSION,),
    CMD_SET_TIME: (EVENT_SET_TIME,),
    CMD_ITEM_PERMISSION: (EVENT_SET_ITEM_PERMISSION,),
    CMD_ROOM_OWNER: (EVENT_SET_ROOM_OWNER,),
    CMD_SET_TIME_SHORT: (EVENT_SET_TIME,),
}

#: The room-list layer accepts but ignores these commands
#: (``0x10082890`` -> group 0x0e -> ``0x10082ea4`` ``mov al,1``). Recorded so a
#: server author does not mistake "no crash" for "handled".
IGNORED_BY_ROOM_LIST_LAYER: tuple[int, ...] = (
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
    0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
)

#: In-room component commands that all share the ignore bucket (byte value 0x15),
#: whose jump target 0x100b146d is the same epilogue that the out-of-range ``ja``
#: uses. Reaching one of these is harmless: the component accepts the frame and
#: does nothing. It does not jump to zero, so this is not a crash hazard.
IGNORED_BY_COMPONENT: tuple[int, ...] = (
    0x13, 0x15, 0x17, 0x19, 0x1B, 0x1C, 0x1D, 0x1E, 0x20, 0x25, 0x26, 0x27,
    0x2B, 0x2C, 0x2D, 0x30, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x42, 0x43, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x51, 0x52, 0x53, 0x54,
    0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61,
    0x62, 0x63, 0x64, 0x65, 0x66,
)

#: The component epilogue that the ignore bucket shares with the bound check.
COMPONENT_IGNORE_EPILOGUE = 0x100B146D


class PrepareActionCodecError(ValueError):
    """Raised when a prepare-room action frame or field is invalid."""


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PrepareActionCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise PrepareActionCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PrepareActionCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise PrepareActionCodecError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PrepareActionCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise PrepareActionCodecError(f"{name} out of u32 range: {value}")
    return value


@dataclass(frozen=True)
class PrepareActionSpec:
    """Static description of one prepare-room action command."""

    command: int
    name: str
    length: int
    layout: str
    event_id: int
    case_va: int
    evidence: str

    def to_dict(self) -> dict:
        return {
            "command": self.command,
            "command_hex": f"0x{self.command:02x}",
            "name": self.name,
            "length": self.length,
            "layout": self.layout,
            "event_id": self.event_id,
            "event_id_hex": f"0x{self.event_id:04x}",
            "case_va": f"0x{self.case_va:08x}",
            "evidence": self.evidence,
        }


PREPARE_ACTION_SPECS: Mapping[int, PrepareActionSpec] = {
    CMD_PLAYER_READY: PrepareActionSpec(
        command=CMD_PLAYER_READY,
        name="PlayerReady",
        length=6,
        layout="u8 family, u8 cmd, u32 player_id",
        event_id=EVENT_PLAYER_READY,
        case_va=0x100B08EA,
        evidence="0x100b08ef 8b4b02 reads dword frame[2]; 0x100b08f8 68d4040000 pushes 0x4d4",
    ),
    CMD_PLAYER_CANCEL_READY: PrepareActionSpec(
        command=CMD_PLAYER_CANCEL_READY,
        name="PlayerCancelReady",
        length=6,
        layout="u8 family, u8 cmd, u32 player_id",
        event_id=EVENT_PLAYER_CANCEL_READY,
        case_va=0x100B0906,
        evidence="0x100b090b 8b4b02 reads dword frame[2]; 0x100b0914 68d5040000 pushes 0x4d5",
    ),
    CMD_READY_PROGRESS: PrepareActionSpec(
        command=CMD_READY_PROGRESS,
        name="PrepareTimeAndReadyStart",
        length=6,
        layout="u8 family, u8 cmd, u16 ready_time, u16 prepare_seconds",
        event_id=EVENT_PREPARE_TIME,
        case_va=0x100B0895,
        evidence=(
            "0x100b089a 0fb74b04 word frame[4] -> 0x100b08a4 push 0x4e2 PrepareTime; "
            "0x100b08b2 word frame[2] + 0x100b08bf 03ce add -> 0x100b08c2 push 0x4e1 ReadyStart"
        ),
    ),
    CMD_START_GAME: PrepareActionSpec(
        command=CMD_START_GAME,
        name="StartGame",
        length=2,
        layout="u8 family, u8 cmd (no payload read)",
        event_id=EVENT_START_GAME,
        case_va=0x100B08D0,
        evidence="0x100b08d7 6a00 push 0; 0x100b08de 68d6040000 push 0x4d6; no frame read",
    ),
    CMD_ROOM_SIZE: PrepareActionSpec(
        command=CMD_ROOM_SIZE,
        name="SetRoomSize",
        length=3,
        layout="u8 family, u8 cmd, u8 room_size",
        event_id=EVENT_SET_ROOM_SIZE,
        case_va=0x100B0875,
        evidence="0x100b087a 0fb64b02 byte frame[2] -> manager+0x10; 0x100b088b push 0x4d0",
    ),
    CMD_TEAM_LIFE: PrepareActionSpec(
        command=CMD_TEAM_LIFE,
        name="SetTeamLife",
        length=4,
        layout="u8 family, u8 cmd, u16 team_life",
        event_id=EVENT_SET_TEAM_LIFE,
        case_va=0x100B1180,
        evidence="0x100b1185 0fb74b02 word frame[2] -> manager+0x18; 0x100b119b push 0x4f8",
    ),
    CMD_SET_TIME: PrepareActionSpec(
        command=CMD_SET_TIME,
        name="SetTimeWide",
        length=6,
        layout="u8 family, u8 cmd, u32 time_seconds",
        event_id=EVENT_SET_TIME,
        case_va=0x100B093C,
        evidence="0x100b0941 8b4b02 dword frame[2] -> manager+0x0c; 0x100b0950 push 0x4d1",
    ),
    CMD_ROOM_OWNER: PrepareActionSpec(
        command=CMD_ROOM_OWNER,
        name="SetRoomOwner",
        length=6,
        layout="u8 family, u8 cmd, u32 player_id",
        event_id=EVENT_SET_ROOM_OWNER,
        case_va=0x100B10D8,
        evidence="0x100b10dd 8b4b02 dword frame[2] -> manager+0x04 (0x100b10e0 894804)",
    ),
    CMD_CAREER_PERMISSION: PrepareActionSpec(
        command=CMD_CAREER_PERMISSION,
        name="SetCareerPermission",
        length=2,
        layout="u8 family, u8 cmd (event arg is the constant 1)",
        event_id=EVENT_SET_CAREER_PERMISSION,
        case_va=0x100B0922,
        evidence="0x100b0929 6a01 push 1; 0x100b0930 68d2040000 push 0x4d2; no frame read",
    ),
    CMD_ITEM_PERMISSION: PrepareActionSpec(
        command=CMD_ITEM_PERMISSION,
        name="SetItemPermission",
        length=2,
        layout="u8 family, u8 cmd (event arg is the constant 1)",
        event_id=EVENT_SET_ITEM_PERMISSION,
        case_va=0x100B095A,
        evidence="0x100b0961 6a01 push 1; 0x100b0968 68d3040000 push 0x4d3; no frame read",
    ),
    CMD_SET_TIME_SHORT: PrepareActionSpec(
        command=CMD_SET_TIME_SHORT,
        name="SetTimeNarrow",
        length=3,
        layout="u8 family, u8 cmd, u8 time_seconds",
        event_id=EVENT_SET_TIME,
        case_va=0x100B0974,
        evidence="0x100b0979 0fb64b02 byte frame[2]; 0x100b097e 68d1040000 push 0x4d1",
    ),
}

#: Actions that carry a player id; the id must match an id already announced by
#: the 0x0e/0x2a roster or the UI cannot resolve the row.
PLAYER_ID_ACTIONS: frozenset[int] = frozenset(
    {CMD_PLAYER_READY, CMD_PLAYER_CANCEL_READY, CMD_ROOM_OWNER}
)

#: Proven ordering prerequisites, with the evidence class spelled out so a
#: consumer never treats an inference as a measurement.
ORDERING_PRECONDITIONS: tuple[dict, ...] = (
    {
        "statement": "0x0e/0x2a must arrive before any ready action for that player.",
        "class": "strong_inference",
        "why": (
            "0x0e/2a builds the 70 byte player entries that the ready event's "
            "player_id resolves against, and the snapshot zeroes "
            "object+0x80/+0x81/+0x88 on every player it fills."
        ),
    },
    {
        "statement": "Re-sending 0x0e/0x2a clears ready state; re-send ready after it.",
        "class": "proven",
        "why": (
            "0x101e10e8..0x101e1105 zeroes object+0x88 (word), +0x80 (byte) and "
            "+0x81 (byte) for every snapshot; no entry byte is copied into them."
        ),
    },
    {
        "statement": "0x0e/0x18 feeds PrepareTime and ReadyStart; 0x0e/0x1a fires StartGame.",
        "class": "proven",
        "why": "case 0x100b0895 posts 0x4e2 and 0x4e1; case 0x100b08d0 posts 0x4d6 with arg 0.",
    },
    {
        "statement": "The client performs no length check on any of these frames.",
        "class": "proven",
        "why": "each case reads fixed offsets from frame+2 and never compares a length.",
    },
)


def is_action_command(command: int) -> bool:
    """True when ``command`` is modelled by this module."""
    return command in PREPARE_ACTION_SPECS


def spec_for(command: int) -> PrepareActionSpec:
    try:
        return PREPARE_ACTION_SPECS[command]
    except KeyError:
        raise PrepareActionCodecError(
            f"0x{command:02x} is not a modelled prepare action; "
            f"known commands are {sorted(PREPARE_ACTION_SPECS)}"
        ) from None


@dataclass(frozen=True)
class PrepareActionPacket:
    """A decoded prepare-room action frame."""

    command: int
    name: str
    player_id: int | None = None
    ready_time: int | None = None
    prepare_seconds: int | None = None
    time_seconds: int | None = None
    room_size: int | None = None
    team_life: int | None = None
    event_id: int = 0
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    @property
    def is_player_event(self) -> bool:
        return self.command in PLAYER_ID_ACTIONS

    @property
    def event_ids(self) -> tuple[int, ...]:
        """Every UI event this command posts, in push order."""
        return ACTION_EVENTS.get(self.command, (self.event_id,))

    def to_dict(self) -> dict:
        out: dict = {
            "family": PREPARE_FAMILY,
            "command": self.command,
            "command_hex": f"0x{self.command:02x}",
            "name": self.name,
            "length": len(self.raw),
            "event_id": self.event_id,
            "event_id_hex": f"0x{self.event_id:04x}",
            "hex": self.raw.hex(),
            "trailing_hex": self.trailing.hex(),
        }
        for key in (
            "player_id",
            "ready_time",
            "prepare_seconds",
            "time_seconds",
            "room_size",
            "team_life",
        ):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        return out


def _header(command: int) -> bytes:
    spec_for(command)
    return bytes((PREPARE_FAMILY, command))


def encode_player_ready(player_id: int) -> bytes:
    """S2C 0x0e/0x1f: mark ``player_id`` ready (6 bytes)."""
    _check_u32("player_id", player_id)
    return _header(CMD_PLAYER_READY) + struct.pack("<I", player_id)


def encode_player_cancel_ready(player_id: int) -> bytes:
    """S2C 0x0e/0x21: clear ready state for ``player_id`` (6 bytes)."""
    _check_u32("player_id", player_id)
    return _header(CMD_PLAYER_CANCEL_READY) + struct.pack("<I", player_id)


def encode_ready_progress(ready_time: int, prepare_seconds: int) -> bytes:
    """S2C 0x0e/0x18: ``ready_time`` (u16) and ``prepare_seconds`` (u16).

    The client posts ``PrepareTime(prepare_seconds)`` and then
    ``ReadyStart(ready_time + prepare_seconds)``. ``ready_time`` is only ever
    observed as part of that sum; its standalone meaning is unproven, so callers
    must not treat it as a documented ready-player count.
    """
    _check_u16("ready_time", ready_time)
    _check_u16("prepare_seconds", prepare_seconds)
    return _header(CMD_READY_PROGRESS) + struct.pack("<HH", ready_time, prepare_seconds)


def encode_start_game() -> bytes:
    """S2C 0x0e/0x1a: fire the client StartGame UI event (2 bytes)."""
    return _header(CMD_START_GAME)


def encode_room_size(room_size: int) -> bytes:
    """S2C 0x0e/0x14: room size (u8), also stored to manager+0x10."""
    _check_u8("room_size", room_size)
    return _header(CMD_ROOM_SIZE) + bytes((room_size,))


def encode_team_life(team_life: int) -> bytes:
    """S2C 0x0e/0x16: team life (u16), also stored to manager+0x18."""
    _check_u16("team_life", team_life)
    return _header(CMD_TEAM_LIFE) + struct.pack("<H", team_life)


def encode_set_time(time_seconds: int) -> bytes:
    """S2C 0x0e/0x23: wide time value (u32), also stored to manager+0x0c."""
    _check_u32("time_seconds", time_seconds)
    return _header(CMD_SET_TIME) + struct.pack("<I", time_seconds)


def encode_set_time_short(time_seconds: int) -> bytes:
    """S2C 0x0e/0x50: narrow time value (u8); no manager store."""
    _check_u8("time_seconds", time_seconds)
    return _header(CMD_SET_TIME_SHORT) + bytes((time_seconds,))


def encode_room_owner(player_id: int) -> bytes:
    """S2C 0x0e/0x2f: new room owner (u32), also stored to manager+0x04."""
    _check_u32("player_id", player_id)
    return _header(CMD_ROOM_OWNER) + struct.pack("<I", player_id)


def encode_career_permission() -> bytes:
    """S2C 0x0e/0x22: fire SetCareerPermission with the constant arg 1."""
    return _header(CMD_CAREER_PERMISSION)


def encode_item_permission() -> bytes:
    """S2C 0x0e/0x24: fire SetItemPermission with the constant arg 1."""
    return _header(CMD_ITEM_PERMISSION)


def decode_prepare_action(frame: bytes, *, allow_longer: bool = False) -> PrepareActionPacket:
    """Decode one family 0x0e action frame, validating family, command and length."""
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        raise PrepareActionCodecError(f"frame must be bytes, got {type(frame).__name__}")
    raw = bytes(frame)
    if len(raw) < 2:
        raise PrepareActionCodecError(f"frame must be at least 2 bytes, got {len(raw)}")
    family, command = raw[0], raw[1]
    if family != PREPARE_FAMILY:
        raise PrepareActionCodecError(
            f"family 0x{family:02x} is not 0x{PREPARE_FAMILY:02x}"
        )
    spec = spec_for(command)
    if len(raw) < spec.length:
        raise PrepareActionCodecError(
            f"0x0e/{command:#04x} needs {spec.length} bytes, got {len(raw)}; "
            f"the client reads fixed offsets and never checks the length"
        )
    if len(raw) > spec.length and not allow_longer:
        raise PrepareActionCodecError(
            f"0x0e/{command:#04x} is {spec.length} bytes, got {len(raw)}; "
            f"pass allow_longer=True to keep trailing bytes"
        )
    trailing = raw[spec.length :]
    kwargs: dict = {}
    if command in (CMD_PLAYER_READY, CMD_PLAYER_CANCEL_READY, CMD_ROOM_OWNER):
        kwargs["player_id"] = struct.unpack_from("<I", raw, 2)[0]
    elif command == CMD_READY_PROGRESS:
        kwargs["ready_time"], kwargs["prepare_seconds"] = struct.unpack_from("<HH", raw, 2)
    elif command == CMD_SET_TIME:
        kwargs["time_seconds"] = struct.unpack_from("<I", raw, 2)[0]
    elif command == CMD_SET_TIME_SHORT:
        kwargs["time_seconds"] = raw[2]
    elif command == CMD_ROOM_SIZE:
        kwargs["room_size"] = raw[2]
    elif command == CMD_TEAM_LIFE:
        kwargs["team_life"] = struct.unpack_from("<H", raw, 2)[0]
    return PrepareActionPacket(
        command=command,
        name=spec.name,
        event_id=spec.event_id,
        trailing=trailing,
        raw=raw,
        **kwargs,
    )


def validate_action_for_roster(packet: PrepareActionPacket, player_ids: Sequence[int]) -> None:
    """Check that a player-scoped action names a player the roster announced.

    Duplicate ids collapse into a single ``stCharacterData`` in the client's
    SceneObjectDataManager, so a ready action for an id that was never announced
    silently does nothing visible.
    """
    if not packet.is_player_event:
        return
    known = tuple(player_ids)
    if packet.player_id not in known:
        raise PrepareActionCodecError(
            f"0x0e/{packet.command:#04x} names player_id {packet.player_id}, "
            f"which the 0x0e/0x2a roster did not announce; known ids are {known}"
        )


def validate_action_order(commands: Sequence[int]) -> None:
    """Reject sequences that provably break the client's room state machine.

    Only constraints with direct evidence are enforced: a ready/cancel action
    must be preceded by the roster snapshot, because the snapshot is what creates
    the entries the action resolves against and what clears the ready fields.
    """
    seen_snapshot = False
    for command in commands:
        if command in IGNORED_BY_COMPONENT:
            raise PrepareActionCodecError(
                f"0x{command:02x} shares the in-room ignore bucket (target "
                f"0x{COMPONENT_IGNORE_EPILOGUE:08x}); the client accepts it and does "
                f"nothing, so putting it in a start sequence only adds noise"
            )
        if command not in PREPARE_ACTION_SPECS and command != CMD_PREPARE_SNAPSHOT:
            raise PrepareActionCodecError(f"0x{command:02x} is not a modelled command")
        if command == CMD_PREPARE_SNAPSHOT:
            seen_snapshot = True
            continue
        if command in PLAYER_ID_ACTIONS and not seen_snapshot:
            raise PrepareActionCodecError(
                f"0x0e/{command:#04x} precedes any 0x0e/0x2a roster snapshot; the "
                f"client has no entry for the player id yet"
            )


def describe_actions() -> tuple[dict, ...]:
    """Return every modelled action with its layout, event id and case address."""
    return tuple(
        PREPARE_ACTION_SPECS[command].to_dict() for command in sorted(PREPARE_ACTION_SPECS)
    )
