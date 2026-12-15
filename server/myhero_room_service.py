"""PrepareRoom entry & complete multi-human room management for the compatibility gateway.

Supports solo and shared multi-human rooms with native EngineCore.dll opcodes:
- C2S ``0e/00``: CreateRoom (including optional UTF-8 password at ``wire[0x23..0x42]``)
- C2S ``0e/02``: EnterRoom (with ``S2C 0e/04`` error codes 1/2/3/4/5)
- C2S ``0e/0e`` (2B) & ``0e/0f`` (6B): Quick Join / FastEnterRoom
- C2S ``0e/25``: InvitePlayer -> 39B ``S2C 0e/4e`` InviteIntoRoom popup
- C2S ``0e/26`` (6B): KickPlayer -> ``S2C 0e/2e`` RemoveRoomUser + return target to Hall
- C2S ``0e/64`` (6B): RequestRoomOwnerData -> 70B ``S2C 0e/65``
- S2C ``0e/29`` (72B): AddRoomPrepareUser
- S2C ``0e/2e`` (6B): RemoveRoomUser
- S2C ``0e/2f`` (6B): SetRoomOwner (manual & auto host migration on host departure)
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import json
import math
from pathlib import Path
import struct
import threading
import time
from typing import Callable

try:
    from server.myhero_postauth_codec import CharacterRecord, MainUserDataCommand, ScenePlayerPosCommand, SceneSyncFinishCommand
    from server.myhero_prepare_room_codec import PreparePlayer, encode_prepare_room
    from server.myhero_room_codec import CreateRoomRequest, encode_room_info
    from server.myhero_rooms import RoomDeparture, RoomParticipant, RoomRegistry, RoomStateError
    from server.myhero_scene_transition_codec import require_prepare_room_map, encode_prepare_room_into_scene
    from server.myhero_prepare_actions_codec import (
        encode_player_cancel_ready,
        encode_player_ready,
        encode_room_owner,
    )
except ModuleNotFoundError:  # Direct gateway execution.
    from myhero_postauth_codec import CharacterRecord, MainUserDataCommand, ScenePlayerPosCommand, SceneSyncFinishCommand
    from myhero_prepare_room_codec import PreparePlayer, encode_prepare_room
    from myhero_room_codec import CreateRoomRequest, encode_room_info
    from myhero_rooms import RoomDeparture, RoomParticipant, RoomRegistry, RoomStateError
    from myhero_scene_transition_codec import require_prepare_room_map, encode_prepare_room_into_scene
    from myhero_prepare_actions_codec import (
        encode_player_cancel_ready,
        encode_player_ready,
        encode_room_owner,
    )


def encode_add_prepare_player(player: PreparePlayer) -> bytes:
    """Encode native 72B S2C ``0e/29`` (``AddRoomPrepareUser``, ``0x100b0988``)."""
    return bytes((0x0E, 0x29)) + player.to_bytes()


def encode_remove_prepare_player(char_id: int) -> bytes:
    """Encode native 6B S2C ``0e/2e`` (``RemoveRoomUser``, ``0x100b0ab6``)."""
    return struct.pack("<BBI", 0x0E, 0x2E, int(char_id) & 0xFFFFFFFF)


def decode_kick_player_request(payload: bytes) -> int:
    """Decode native 6B C2S ``0e/26`` (``KickPlayer``, ``0x100b3810``)."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 6 or payload[:2] != b"\x0e\x26":
        raise RoomStateError("0e/26 kick request requires exactly 6 bytes")
    return struct.unpack_from("<I", payload, 2)[0]


def decode_invite_player_request(payload: bytes) -> tuple[int, ...]:
    """Decode native C2S ``0e/25`` (``InvitePlayer``, ``0x10087210``): ``<BBH`` + ``u32 * count``."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < 4 or payload[:2] != b"\x0e\x25":
        raise RoomStateError("0e/25 invite request requires >= 4 bytes")
    count = struct.unpack_from("<H", payload, 2)[0]
    if count > 64 or len(payload) != 4 + count * 4:
        raise RoomStateError(f"0e/25 invite count={count} does not match length={len(payload)}")
    return tuple(struct.unpack_from(f"<{count}I", payload, 4)) if count else ()


def encode_room_invite_popup(mode_type: int, room_id: int, inviter_name: str) -> bytes:
    """Encode native 39B S2C ``0e/4e`` (``0x10031b2f..0x10031be0``): ``<BBBI32s``."""
    name_raw = inviter_name.encode("utf-8")[:31]
    name_raw = name_raw.decode("utf-8", errors="ignore").encode("utf-8")
    name_buf = name_raw + b"\x00" * (32 - len(name_raw))
    return struct.pack("<BBBI", 0x0E, 0x4E, int(mode_type) & 0xFF, int(room_id) & 0xFFFFFFFF) + name_buf


def decode_fast_enter_room(payload: bytes) -> tuple[int, int, int]:
    """Decode C2S ``0e/0e`` (2B instant quick join) or ``0e/0f`` (6B ``<BBBHB`` mode, map, flag)."""
    if not isinstance(payload, (bytes, bytearray)):
        raise RoomStateError("fast enter request must be bytes")
    if payload == b"\x0e\x0e":
        return (0, 0, 0)
    if len(payload) == 6 and payload[:2] == b"\x0e\x0f":
        _, _, mode_type, map_id, flag = struct.unpack("<BBBHB", payload)
        return (mode_type, map_id, flag)
    raise RoomStateError("fast enter request must be 2B 0e/0e or 6B 0e/0f")


def encode_room_owner_data(char_id: int, stats_blob: bytes = b"") -> bytes:
    """Encode native 70B S2C ``0e/65`` (``0x10031b05 -> 0x100327a0``): ``<BBI64s``."""
    blob = (bytes(stats_blob)[:64]).ljust(64, b"\x00")
    return struct.pack("<BBI", 0x0E, 0x65, int(char_id) & 0xFFFFFFFF) + blob


@dataclass(frozen=True)
class LocalRoomEntryProfile:
    prepare_map_id: int = 201  # ModeType=3, ready_leyuan.osm, verified local.
    match_map_id: int = 1  # Local policy: miwusenlin.osm, NOT the scene to enter now.
    capacity: int = 6  # One of map 1's tableGameMap userNumMaxLimitList values.
    header_u32_04: int = 1200
    header_u32_08: int = 6
    header_u8_0d: int = 24
    team_life: int = 1200
    header_u8_10: int = 1  # Proven eCampType_Blue; UDM main-player camp.
    move_speed: float = 18.0
    jump_height: float = 3.0
    current_hp: int = 100
    max_hp: int = 100
    spawn_x: float = 7.0
    spawn_y: float = 16.819878139457757
    spawn_z: float = 20.0

    def __post_init__(self):
        require_prepare_room_map(self.prepare_map_id)
        capacities = {1: (6, 10, 24), 501: (10, 20, 24)}
        if type(self.match_map_id) is not int or self.match_map_id not in capacities:
            raise RoomStateError("experimental entry supports reviewed match maps 1 and 501")
        if type(self.capacity) is not int or self.capacity not in capacities[self.match_map_id]:
            raise RoomStateError("capacity is not one of the selected map table values")
        if type(self.header_u8_10) is not int or self.header_u8_10 not in (1, 2):
            raise RoomStateError("an active room player must belong to Blue (1) or Red (2)")
        for name, value in (("move_speed", self.move_speed), ("jump_height", self.jump_height)):
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or not 0 < value <= 3.4028234663852886e38):
                raise RoomStateError(f"{name} must be a positive finite f32")
        if (type(self.current_hp) is not int or type(self.max_hp) is not int
                or not 1 <= self.current_hp <= self.max_hp <= 0xFFFFFFFF):
            raise RoomStateError("spawn HP must satisfy 1 <= current_hp <= max_hp <= u32 max")
        for value in (self.spawn_x, self.spawn_y, self.spawn_z):
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or abs(value) > 3.4028234663852886e38):
                raise RoomStateError("spawn coordinates must be finite f32 values")
        encode_prepare_room(
            map_id=self.match_map_id,
            players=(),
            field_04=self.header_u32_04,
            field_08=self.header_u32_08,
            field_0d=self.header_u8_0d,
            team_life=self.team_life,
            field_10=self.header_u8_10,
        )


class LocalRoomEntryService:
    """Own transient rooms by connection, supporting solo and multi-human PrepareRooms."""

    def __init__(
        self,
        profile: LocalRoomEntryProfile | None = None,
        *,
        spawn_file: str | Path | None = None,
        special_modes: bool = False,
        extra_map_specs: dict[int, dict] | None = None,
        vip_provider: Callable[[int], tuple[int, int]] | None = None,
        label_provider: Callable[[int], int] | None = None,
    ):
        self.profile = profile or LocalRoomEntryProfile()
        self.special_modes = special_modes
        self.extra_map_specs = dict(extra_map_specs) if extra_map_specs else {}
        self.spawn_file = Path(spawn_file) if spawn_file is not None else None
        self.vip_provider = vip_provider
        self.label_provider = label_provider
        self.registry = RoomRegistry()
        self._hosts: dict[int, int] = {}       # host connection_id -> character_id
        self._members: dict[int, int] = {}     # any member connection_id -> character_id
        self._configs = {}                     # connection_id -> MapConfigPayload (legacy compat)
        self._room_configs = {}                # room_id -> MapConfigPayload
        self._room_passwords: dict[int, bytes] = {}
        self._room_channels: dict[int, int] = {}            # room_id -> GameChannelType (0, 2=NEWER, 3=PRIMER)
        self._pending_invites: dict[tuple[int, int], float] = {}  # (room_id, target_char_id) -> expires_at
        self._camps: dict[int, int] = {}       # connection_id -> camp (1 or 2)
        self._char_camps: dict[int, int] = {}  # char_id -> camp (1 or 2)
        self._char_levels: dict[int, int] = {} # char_id -> level
        self._lock = threading.RLock()

    def record_invite(
        self, room_id: int, target_char_id: int, *, ttl_seconds: float = 120.0, now: float | None = None
    ) -> None:
        """Record an active room invitation so target can accept cross-scene (Square/PrepareRoom) without password."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._pending_invites[(int(room_id), int(target_char_id))] = ts + max(1.0, float(ttl_seconds))

    def has_invite(self, room_id: int, target_char_id: int, *, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            key = (int(room_id), int(target_char_id))
            exp = self._pending_invites.get(key)
            if exp is None:
                return False
            if exp < ts:
                self._pending_invites.pop(key, None)
                return False
            return True

    def consume_invite(self, room_id: int, target_char_id: int, *, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            key = (int(room_id), int(target_char_id))
            exp = self._pending_invites.pop(key, None)
            return exp is not None and exp >= ts

    def room_channel(self, room_id: int) -> int:
        with self._lock:
            return int(self._room_channels.get(int(room_id), 2))

    def _default_map_config_for_room(self, room, profile: LocalRoomEntryProfile):
        """Return a valid MapConfigPayload whose mode_type is always in PrepareRoominstallMap MODELIST ({1,2,6,8})."""
        try:
            from server.myhero_prepare_room_config_codec import MapConfigPayload
        except ModuleNotFoundError:
            from myhero_prepare_room_config_codec import MapConfigPayload
        map_id = int(room.map_id)
        if 101 <= map_id <= 103:
            mode_type, team_life, dur = 2, 0, 600
        elif map_id == 401:
            mode_type, team_life, dur = 6, 0, 1200
        elif 501 <= map_id <= 509:
            mode_type, team_life, dur = 8, 150, 600
        else:
            mode_type, team_life, dur = 1, 0, 600
        return MapConfigPayload(
            map_id=map_id,
            time_limit_or_bouts=dur,
            max_players=room.capacity,
            mode_type=mode_type,
            room_size_or_flag=0,
            team_life=team_life,
        )

    def _entry_profile(self) -> LocalRoomEntryProfile:
        if self.spawn_file is None:
            return self.profile
        try:
            with self.spawn_file.open("rb") as stream:
                data = stream.read(4097)
            if len(data) > 4096:
                raise ValueError("spawn file exceeds 4096 bytes")
            point = json.loads(data.decode("utf-8-sig"))
            required = {"prepare_map_id", "x", "y", "z"}
            if (not isinstance(point, dict) or not required.issubset(point)
                    or set(point) - required - {"move_speed"}):
                raise ValueError("expected prepare_map_id, x/y/z and optional move_speed")
            if (type(point["prepare_map_id"]) is not int
                    or point["prepare_map_id"] != self.profile.prepare_map_id):
                raise ValueError("spawn file map does not match the prepare map")
            return replace(
                self.profile,
                spawn_x=point["x"],
                spawn_y=point["y"],
                spawn_z=point["z"],
                move_speed=point.get("move_speed", self.profile.move_speed),
            )
        except (OSError, ValueError, UnicodeError) as error:
            raise RoomStateError(f"invalid local spawn configuration: {error}") from error

    def _make_prepare_player(self, participant: RoomParticipant, level: int, camp: int) -> PreparePlayer:
        vip_level, vip_type = (0, 0)
        if self.vip_provider is not None:
            try:
                vip_level, vip_type = self.vip_provider(participant.char_id)
            except Exception:
                vip_level, vip_type = (0, 0)
        return PreparePlayer.from_text(
            participant.char_id,
            participant.char_name,
            encoding="gbk",
            sex=int(participant.sex),
            field_05=max(1, int(level)),
            label_id=self.label_provider(participant.char_id) if self.label_provider else 0,
            field_43=int(vip_level) & 0xFF,
            field_44=int(vip_type) & 0xFF,
            field_45=camp,
        )

    def _spawn_pos_for_slot(self, profile: LocalRoomEntryProfile, slot: int) -> tuple[float, float, float]:
        offset = ((slot % 5) - 2) * 1.2 if slot > 0 else 0.0
        return (profile.spawn_x + offset, profile.spawn_y, profile.spawn_z)

    def _build_snapshot_packet(self, room, profile: LocalRoomEntryProfile, viewer_camp: int, selected_config=None) -> bytes:
        players = tuple(
            self._make_prepare_player(
                p,
                self._char_levels.get(p.char_id, 1),
                self._char_camps.get(p.char_id, profile.header_u8_10),
            )
            for p in room.players
        )
        locked = 1 if self._room_passwords.get(room.room_id) else 0
        if selected_config is not None:
            return encode_prepare_room(
                map_id=selected_config.map_id,
                players=players,
                field_04=selected_config.time_limit_or_bouts,
                field_08=selected_config.max_players,
                field_0d=selected_config.room_size_or_flag,
                team_life=selected_config.team_life,
                field_10=viewer_camp,
                room_locked=locked,
            )
        return encode_prepare_room(
            map_id=profile.match_map_id,
            players=players,
            field_04=profile.header_u32_04,
            field_08=profile.header_u32_08,
            field_0d=profile.header_u8_0d,
            team_life=profile.team_life,
            field_10=viewer_camp,
            room_locked=locked,
        )

    @staticmethod
    def _extract_create_password(request: CreateRoomRequest) -> bytes:
        """Extract clean UTF-8 room password from CreateRoomRequest.text_field_b_raw if non-empty."""
        raw = getattr(request, "text_field_b_raw", b"")
        if not raw or raw[0] == 0:
            return b""
        nul = raw.find(b"\x00")
        chunk = raw if nul < 0 else raw[:nul]
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            return b""
        if not text or any(ord(c) < 32 for c in text):
            return b""
        return chunk

    def enter(
        self,
        connection_id: int,
        character: CharacterRecord,
        request: CreateRoomRequest,
        *,
        password: bytes | None = None,
        include_map_config: bool = False,
    ) -> tuple[int, list[bytes]]:
        # Native C2S 0e/00 byte[2] (0x100c12d1) carries RoomManager+0x20c channel_type:
        # 0=NONE, 2=NEWER (新手频道), 3=PRIMER (初级频道); also accept direct modes 6/8.
        # Channel 1 (GameChannelType.SYS) is system-only and remains rejected.
        if request.game_mode not in (0, 2, 3, 6, 8):
            raise RoomStateError(f"unsupported room channel/mode {request.game_mode}")
        profile = self._entry_profile()
        initial_map_id = {6: 401, 8: 501}.get(request.game_mode, profile.match_map_id)
        room_channel = request.game_mode if request.game_mode in (2, 3) else 2
        participant = RoomParticipant(character.char_id, character.char_name, int(character.sex))
        main_data = MainUserDataCommand(
            character.char_id, character.char_name, character.sex, u16_at_27=character.level
        )
        main_data.encode()
        resolved_pw = self._extract_create_password(request) if password is None else bytes(password)
        with self._lock:
            existing = self.registry.room_for_character(character.char_id)
            if connection_id in self._hosts:
                if (self._hosts[connection_id] != character.char_id or existing is None
                        or existing.room_name != request.room_name
                        or existing.game_mode != request.game_mode):
                    raise RoomStateError("connection already owns a different room")
                room = existing
            else:
                room = self.registry.create_room(
                    participant,
                    request.room_name,
                    game_mode=request.game_mode,
                    map_id=initial_map_id,
                    capacity=profile.capacity,
                )
                self._hosts[connection_id] = character.char_id
                self._members[connection_id] = character.char_id
                self._room_channels[room.room_id] = room_channel
                if resolved_pw:
                    self._room_passwords[room.room_id] = resolved_pw
            camp = self._camps.get(connection_id, profile.header_u8_10)
            self._camps[connection_id] = camp
            self._char_camps[character.char_id] = camp
            self._char_levels[character.char_id] = main_data.u16_at_27
            selected_config = self._room_configs.get(room.room_id) or self._configs.get(connection_id)
            if selected_config is None and (include_map_config or request.game_mode in (6, 8)):
                selected_config = self._default_map_config_for_room(room, profile)
                self._room_configs[room.room_id] = selected_config
                self._configs[connection_id] = selected_config
            return room.room_id, self._entry_frames(
                room, profile, character, camp, selected_config, include_map_config)

    def enter_solo_with_frames(self, connection_id, character, map_id):
        """Start solo rooms with the same prepare-scene handshake as normal rooms."""
        profile = self._entry_profile()
        room, config = self.enter_solo_challenge(connection_id, character, map_id)
        return room.room_id, self._entry_frames(room, profile, character, 1, config, True)

    def _entry_frames(self, room, profile, character, camp, selected_config, include_map_config):
        snapshot_packet = self._build_snapshot_packet(room, profile, camp, selected_config)
        frames = [
            encode_room_info(room.room_id, room.host_char_id, room.room_name, room_type=0),
            encode_prepare_room_into_scene(profile.prepare_map_id),
            snapshot_packet,
        ]
        if include_map_config and selected_config is not None:
            frames.append(selected_config.encode_s2c_0e12())
        frames.extend([
            ScenePlayerPosCommand(
                char_id=character.char_id,
                pos_x=profile.spawn_x,
                pos_y=profile.spawn_y,
                pos_z=profile.spawn_z,
                f32_at_12=profile.move_speed,
                f32_at_1a=profile.jump_height,
                u32_at_1f=profile.current_hp,
                u32_at_23=profile.max_hp,
            ).encode(),
            SceneSyncFinishCommand(load_data_type=1).encode(),
        ])
        return frames


    def join(
        self,
        connection_id: int,
        character: CharacterRecord,
        room_id: int,
        *,
        password: bytes = b"",
        bypass_password: bool = False,
        include_map_config: bool = False,
    ) -> tuple[int, list[bytes], list[bytes]]:
        """Join an existing PrepareRoom as a peer. Returns ``(room_id, self_frames, peer_broadcast_frames)``."""
        profile = self._entry_profile()
        participant = RoomParticipant(character.char_id, character.char_name, int(character.sex))
        main_data = MainUserDataCommand(
            character.char_id, character.char_name, character.sex, u16_at_27=character.level
        )
        main_data.encode()
        with self._lock:
            room = self.registry.get_room(room_id)
            required_pw = self._room_passwords.get(room_id, b"")
            if required_pw and not bypass_password:
                if not password:
                    raise RoomStateError("password_required")
                if password != required_pw:
                    raise RoomStateError("wrong_password")
            updated = self.registry.join_room(room_id, participant)
            blue_n = sum(1 for p in room.players if self._char_camps.get(p.char_id, 1) == 1)
            red_n = sum(1 for p in room.players if self._char_camps.get(p.char_id, 1) == 2)
            camp = 2 if blue_n > red_n else 1
            self._members[connection_id] = character.char_id
            self._camps[connection_id] = camp
            self._char_camps[character.char_id] = camp
            self._char_levels[character.char_id] = main_data.u16_at_27
            selected_config = self._room_configs.get(room_id)
            if selected_config is None and include_map_config:
                selected_config = self._default_map_config_for_room(updated, profile)
                self._room_configs[room_id] = selected_config
            snapshot_packet = self._build_snapshot_packet(updated, profile, camp, selected_config)
            self_frames = [
                encode_room_info(updated.room_id, updated.host_char_id, updated.room_name, room_type=0),
                encode_prepare_room_into_scene(profile.prepare_map_id),
                snapshot_packet,
            ]
            if include_map_config and selected_config is not None:
                self_frames.append(selected_config.encode_s2c_0e12())
            guest_slot = next((p.slot for p in updated.players if p.char_id == character.char_id), 1)
            for p in updated.players:
                sx, sy, sz = self._spawn_pos_for_slot(profile, p.slot)
                self_frames.append(
                    ScenePlayerPosCommand(
                        char_id=p.char_id,
                        pos_x=sx,
                        pos_y=sy,
                        pos_z=sz,
                        f32_at_12=profile.move_speed,
                        f32_at_1a=profile.jump_height,
                        u32_at_1f=profile.current_hp,
                        u32_at_23=profile.max_hp,
                    ).encode()
                )
            for p in updated.players:
                if p.ready:
                    self_frames.append(encode_player_ready(p.char_id))
            self_frames.append(SceneSyncFinishCommand(load_data_type=1).encode())

            gx, gy, gz = self._spawn_pos_for_slot(profile, guest_slot)
            guest_prepare = self._make_prepare_player(participant, main_data.u16_at_27, camp)
            peer_frames = [
                encode_add_prepare_player(guest_prepare),
                ScenePlayerPosCommand(
                    char_id=character.char_id,
                    pos_x=gx,
                    pos_y=gy,
                    pos_z=gz,
                    f32_at_12=profile.move_speed,
                    f32_at_1a=profile.jump_height,
                    u32_at_1f=profile.current_hp,
                    u32_at_23=profile.max_hp,
                ).encode(),
            ]
            return updated.room_id, self_frames, peer_frames

    def leave(self, connection_id: int, *, migrate_host: bool = False) -> RoomDeparture | None:
        with self._lock:
            char_id = self._members.pop(connection_id, None)
            host_char = self._hosts.pop(connection_id, None)
            if char_id is None:
                char_id = host_char
            self._configs.pop(connection_id, None)
            self._camps.pop(connection_id, None)
            if char_id is None:
                return None
            self._char_camps.pop(char_id, None)
            self._char_levels.pop(char_id, None)
            departure = self.registry.leave_room(char_id, migrate_host=migrate_host)
            if departure is None:
                return None
            if departure.new_host_char_id is not None:
                # Re-bind _hosts to the promoted peer connection.
                new_host_conn = next(
                    (cid for cid, mid in self._members.items() if mid == departure.new_host_char_id),
                    None,
                )
                if new_host_conn is not None:
                    self._hosts[new_host_conn] = departure.new_host_char_id
                    if departure.before.room_id in self._room_configs:
                        self._configs[new_host_conn] = self._room_configs[departure.before.room_id]
            elif departure.after is None:
                rid = departure.before.room_id
                self._room_configs.pop(rid, None)
                self._room_passwords.pop(rid, None)
                self._room_channels.pop(rid, None)
                for key in tuple(self._pending_invites):
                    if key[0] == rid:
                        self._pending_invites.pop(key, None)
                removed_set = set(departure.removed_char_ids)
                for cid, mid in tuple(self._members.items()):
                    if mid in removed_set:
                        self._members.pop(cid, None)
                        self._camps.pop(cid, None)
                for mid in removed_set:
                    self._char_camps.pop(mid, None)
                    self._char_levels.pop(mid, None)
            return departure

    def kick_member(self, host_conn_id: int, host_char_id: int, target_char_id: int) -> tuple[int | None, bytes]:
        """Host kicks a non-host peer from the room. Returns ``(target_conn_id, S2C_0e_2e)``."""
        with self._lock:
            if not self.is_host(host_conn_id, host_char_id):
                raise RoomStateError("only the room owner can kick players")
            if target_char_id == host_char_id:
                raise RoomStateError("room owner cannot kick self")
            room = self.registry.room_for_character(host_char_id)
            if room is None or not any(p.char_id == target_char_id for p in room.players):
                raise RoomStateError("target player is not in this room")
            target_conn_id = next(
                (cid for cid, mid in self._members.items() if mid == target_char_id), None
            )
            if target_conn_id is not None:
                self._members.pop(target_conn_id, None)
                self._camps.pop(target_conn_id, None)
                self._configs.pop(target_conn_id, None)
            self._char_camps.pop(target_char_id, None)
            self._char_levels.pop(target_char_id, None)
            self.registry.leave_room(target_char_id)
            return target_conn_id, encode_remove_prepare_player(target_char_id)

    def transfer_host(self, host_conn_id: int, host_char_id: int, target_char_id: int) -> list[bytes]:
        """Explicitly transfer room ownership to another room member -> S2C ``0e/2f``."""
        with self._lock:
            if not self.is_host(host_conn_id, host_char_id):
                raise RoomStateError("only the room owner can transfer ownership")
            if target_char_id == host_char_id:
                raise RoomStateError("target is already room owner")
            room = self.registry.room_for_character(host_char_id)
            if room is None:
                raise RoomStateError("room not found")
            target_conn = next(
                (cid for cid, mid in self._members.items() if mid == target_char_id), None
            )
            if target_conn is None:
                raise RoomStateError("target player is not connected to this room")
            self.registry.transfer_host(room.room_id, target_char_id)
            self._hosts.pop(host_conn_id, None)
            self._hosts[target_conn] = target_char_id
            if room.room_id in self._room_configs:
                self._configs[target_conn] = self._room_configs[room.room_id]
            return [encode_room_owner(target_char_id)]

    def find_quick_join_room(
        self,
        *,
        mode_type: int = 0,
        map_id: int = 0,
        busy_host_ids: set[int] | frozenset[int] = frozenset(),
    ):
        """Find first open, unlocked, non-full, non-fighting Waiting room matching filters."""
        with self._lock:
            for room in self.registry.list_rooms():
                if room.map_id == 301:  # Skip Cake rooms
                    continue
                if room.host_char_id in busy_host_ids:
                    continue
                if self._room_passwords.get(room.room_id):
                    continue
                if len(room.players) >= room.capacity:
                    continue
                if map_id and room.map_id != map_id:
                    continue
                if mode_type:
                    cfg = self._room_configs.get(room.room_id)
                    room_mode = cfg.mode_type if cfg is not None else (8 if room.map_id == 501 else 1)
                    if room_mode != mode_type:
                        continue
                return room
            return None

    def set_ready(self, connection_id: int, character_id: int, ready: bool) -> bytes:
        if type(ready) is not bool:
            raise RoomStateError("ready must be a boolean")
        with self._lock:
            if not self.owns_character(connection_id, character_id):
                raise RoomStateError("connection does not own this room actor")
            self.registry.set_ready(character_id, ready)
            return encode_player_ready(character_id) if ready else encode_player_cancel_ready(character_id)

    def owns_character(self, connection_id: int, character_id: int) -> bool:
        with self._lock:
            if self._members.get(connection_id) != character_id and self._hosts.get(connection_id) != character_id:
                return False
            room = self.registry.room_for_character(character_id)
            return room is not None and any(p.char_id == character_id for p in room.players)

    def is_host(self, connection_id: int, character_id: int) -> bool:
        with self._lock:
            if self._hosts.get(connection_id) != character_id:
                return False
            room = self.registry.room_for_character(character_id)
            return room is not None and room.host_char_id == character_id

    def camp_for_character(self, character_id: int) -> int:
        with self._lock:
            return self._char_camps.get(character_id, self.profile.header_u8_10)

    def has_password(self, room_id: int) -> bool:
        with self._lock:
            return bool(self._room_passwords.get(room_id))

    def set_password(self, host_conn_id: int, host_char_id: int, password: bytes) -> None:
        with self._lock:
            if not self.is_host(host_conn_id, host_char_id):
                raise RoomStateError("only the room owner can change password")
            room = self.registry.room_for_character(host_char_id)
            if room is None:
                raise RoomStateError("room not found")
            if password:
                self._room_passwords[room.room_id] = bytes(password)
            else:
                self._room_passwords.pop(room.room_id, None)

    def room_config(self, connection_id: int):
        try:
            from server.myhero_prepare_room_config_codec import MapConfigPayload
        except ModuleNotFoundError:
            from myhero_prepare_room_config_codec import MapConfigPayload
        with self._lock:
            char_id = self._members.get(connection_id) or self._hosts.get(connection_id)
            room = self.registry.room_for_character(char_id) if char_id is not None else None
            if room is None:
                raise RoomStateError("connection does not own a room")
            return self._room_configs.get(
                room.room_id,
                self._configs.get(
                    connection_id,
                    MapConfigPayload(
                        room.map_id,
                        1200,
                        room.capacity,
                        8 if room.map_id == 501 else 1,
                        0,
                        150 if room.map_id == 501 else 0,
                    ),
                ),
            )

    def set_config(self, connection_id: int, character_id: int, config):
        with self._lock:
            if not self.is_host(connection_id, character_id):
                raise RoomStateError("room owner required")
            caps = {1: (6, 10, 24), 501: (10, 20, 24)}
            modes = {1: 1, 501: 8}
            times = {1: (600, 1200), 501: (600, 1200)}
            lives = {1: (0,), 501: (50, 100, 150)}
            if self.special_modes:
                caps[401] = (6, 10, 24)
                modes[401] = 6
                times[401] = (5, 8, 13, 600, 1200)
                lives[401] = (0,)
                # Wave 18: native GameMap.tbl32 special solo & gold-rush maps
                caps.setdefault(206, (6, 10, 24))
                modes.setdefault(206, 7)
                times.setdefault(206, (240,))
                lives.setdefault(206, (0,))
                caps.setdefault(801, (1,))
                modes.setdefault(801, 5)
                times.setdefault(801, (300,))
                lives.setdefault(801, (0,))
                caps.setdefault(802, (1,))
                modes.setdefault(802, 9)
                times.setdefault(802, (300,))
                lives.setdefault(802, (0,))
                for mid, spec in self.extra_map_specs.items():
                    caps[mid] = tuple(spec["capacities"])
                    modes[mid] = int(spec["mode_type"])
                    times[mid] = tuple(spec["time_limits"])
                    lives[mid] = tuple(spec["team_lives"])
            if (config.map_id not in caps or config.max_players not in caps[config.map_id]
                    or config.time_limit_or_bouts not in times[config.map_id]
                    or config.mode_type != modes[config.map_id]
                    or not 0 <= config.room_size_or_flag <= 24
                    or config.team_life not in lives[config.map_id]):
                raise RoomStateError("room option is outside the reviewed map table values")
            frame = config.encode_s2c_0e12()
            room = self.registry.configure(character_id, map_id=config.map_id, capacity=config.max_players)
            self._configs[connection_id] = config
            self._room_configs[room.room_id] = config
            return [frame]

    def change_camp(self, connection_id: int, character_id: int, camp: int):
        try:
            from server.myhero_prepare_room_config_codec import ChangeCampResponse
        except ModuleNotFoundError:
            from myhero_prepare_room_config_codec import ChangeCampResponse
        with self._lock:
            if not self.owns_character(connection_id, character_id) or camp not in (1, 2):
                raise RoomStateError("invalid camp change or owner")
            frame = ChangeCampResponse(character_id, camp).encode()
            self._camps[connection_id] = camp
            self._char_camps[character_id] = camp
            return [frame]

    def battle_options(self, connection_id: int):
        config = self.room_config(connection_id)
        char_id = self._members.get(connection_id) or self._hosts.get(connection_id)
        camp = self._char_camps.get(char_id, self._camps.get(connection_id, self.profile.header_u8_10))
        default_dur = 240 if config.map_id == 206 else 300
        options = dict(
            camp=camp,
            duration_seconds=1200 if config.map_id == 401 else (config.time_limit_or_bouts or default_dur),
            team_life=config.team_life or 150,
        )
        if config.map_id == 401:
            options["zombie_rounds"] = config.time_limit_or_bouts if config.time_limit_or_bouts in (5, 8, 13) else 5
        return options

    # ------------------------------------------------------------------
    # Wave 18 Restorations: PrepareRoom Permissions (0e/22, 0e/24, 0e/50),
    # Luxury-Room Top-Pinning, and Solo Challenge Maps (801/802/206)
    # ------------------------------------------------------------------

    def set_career_permission(self, connection_id: int, character_id: int, career_mask: int) -> list[bytes]:
        try:
            from server.myhero_wave18_codec import encode_room_career_permission_s2c
        except ModuleNotFoundError:
            from myhero_wave18_codec import encode_room_career_permission_s2c
        with self._lock:
            if not self.is_host(connection_id, character_id):
                raise RoomStateError("room owner required")
            room = self.registry.room_for_character(character_id)
            if room is None:
                raise RoomStateError("not in room")
            if not hasattr(self, "_room_career_masks"):
                self._room_career_masks: dict[int, int] = {}
            self._room_career_masks[room.room_id] = int(career_mask) & 0xFFFFFFFF
            return [encode_room_career_permission_s2c(career_mask)]

    def set_item_permission(self, connection_id: int, character_id: int, allow_items: bool) -> list[bytes]:
        try:
            from server.myhero_wave18_codec import encode_room_item_permission_s2c
        except ModuleNotFoundError:
            from myhero_wave18_codec import encode_room_item_permission_s2c
        with self._lock:
            if not self.is_host(connection_id, character_id):
                raise RoomStateError("room owner required")
            room = self.registry.room_for_character(character_id)
            if room is None:
                raise RoomStateError("not in room")
            if not hasattr(self, "_room_item_permissions"):
                self._room_item_permissions: dict[int, bool] = {}
            self._room_item_permissions[room.room_id] = bool(allow_items)
            return [encode_room_item_permission_s2c(bool(allow_items))]

    def set_room_time_limit(self, connection_id: int, character_id: int, minutes_or_index: int) -> list[bytes]:
        try:
            from server.myhero_wave18_codec import encode_room_set_time_s2c
        except ModuleNotFoundError:
            from myhero_wave18_codec import encode_room_set_time_s2c
        with self._lock:
            if not self.is_host(connection_id, character_id):
                raise RoomStateError("room owner required")
            return [encode_room_set_time_s2c(int(minutes_or_index))]

    def list_rooms_prioritized(self, item_service=None, vip_bag_service=None) -> list:
        """Sort active rooms with active ``ItemBuff (1,3)`` or ``VipLevel.superRoom`` hosts pinned first."""
        rooms = list(self.registry.list_rooms())
        if item_service is None and vip_bag_service is None:
            return rooms

        def _rank(r):
            owner_id = getattr(r, "owner_char_id", None) or getattr(r, "host_char_id", None)
            if owner_id is None and getattr(r, "players", None):
                first_player = r.players[0]
                owner_id = getattr(first_player, "player_id", None) or getattr(first_player, "char_id", None)
            vip_lvl = 0
            if owner_id and vip_bag_service is not None and hasattr(vip_bag_service, "get_vip_badge"):
                try:
                    vip_lvl = int(vip_bag_service.get_vip_badge(owner_id)[0])
                except Exception:
                    vip_lvl = 0
            try:
                if item_service is not None and hasattr(item_service, "has_luxury_room"):
                    is_lux = bool(owner_id and item_service.has_luxury_room(owner_id, vip_level=vip_lvl))
                else:
                    is_lux = vip_lvl >= 1
            except Exception:
                is_lux = False
            return (0 if is_lux else 1, getattr(r, "room_id", 0))

        rooms.sort(key=_rank)
        return rooms

    def enter_solo_challenge(self, connection_id: int, character: CharacterRecord, map_id: int):
        """Create/enter native solo challenge room for Map 801 (新手测试), 802 (勇闯鸡阵), or 206 (抢金币)."""
        if map_id not in (206, 801, 802):
            raise RoomStateError(f"unsupported solo challenge map {map_id}")
        try:
            from server.myhero_prepare_room_config_codec import MapConfigPayload
        except ModuleNotFoundError:
            from myhero_prepare_room_config_codec import MapConfigPayload
        mode_map = {206: (7, 240, 24), 801: (5, 300, 1), 802: (9, 300, 1)}
        mode_type, dur_sec, cap = mode_map[map_id]
        cfg = MapConfigPayload(map_id, dur_sec, cap, mode_type, 0, 0)
        with self._lock:
            room = self.registry.room_for_character(character.char_id)
            if room is None:
                title = {206: "嘛哩嗷抢金币", 801: "新手测试", 802: "勇闯鸡阵"}[map_id]
                room = self.registry.create_room(
                    RoomParticipant(character.char_id, character.char_name, character.sex),
                    title,
                    game_mode=mode_type,
                    map_id=map_id,
                    capacity=cap,
                )
            else:
                room = self.registry.configure(character.char_id, map_id=map_id, capacity=cap)
            self._hosts[connection_id] = character.char_id
            self._members[connection_id] = character.char_id
            self._configs[connection_id] = cfg
            self._room_configs[room.room_id] = cfg
            self._camps[connection_id] = 1
            self._char_camps[character.char_id] = 1
            self._char_levels[character.char_id] = character.level
            return room, cfg

    def enter_cake(self, connection_id: int, character: CharacterRecord):
        if not self.special_modes:
            raise RoomStateError("cake rooms are disabled")
        try:
            from server.myhero_prepare_room_config_codec import MapConfigPayload
        except ModuleNotFoundError:
            from myhero_prepare_room_config_codec import MapConfigPayload
        with self._lock:
            room = self.registry.room_for_character(character.char_id)
            if room is not None and (self._hosts.get(connection_id) != character.char_id or room.map_id != 301):
                raise RoomStateError("another room already owns this actor")
            if room is None:
                participant = RoomParticipant(character.char_id, character.char_name, int(character.sex))
                room = self.registry.create_room(participant, "Local Cake Room", game_mode=0, map_id=301, capacity=24)
                self._hosts[connection_id] = character.char_id
                self._members[connection_id] = character.char_id
            cfg = MapConfigPayload(301, 0, 24, 4, 0, 0)
            self._configs[connection_id] = cfg
            self._room_configs[room.room_id] = cfg
            self._camps[connection_id] = 1
            self._char_camps[character.char_id] = 1
            self._char_levels[character.char_id] = character.level
            player = self._make_prepare_player(
                RoomParticipant(character.char_id, character.char_name, int(character.sex)),
                character.level,
                1,
            )
            return [
                encode_room_info(room.room_id, room.host_char_id, room.room_name, room_type=0),
                encode_prepare_room(map_id=301, players=(player,), field_04=0, field_08=24, field_0d=0, team_life=0, field_10=1),
            ]
