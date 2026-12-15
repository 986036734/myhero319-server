"""In-memory 3.19 custom rooms. See EngineCore.pdb command::room and GamePro_PrepareRoom."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import logging
from pathlib import Path
import secrets
import struct
import threading
import time

from server import myhero_postauth_codec as post
from server import myhero_319_scene as scene319
from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_maya import preview_frames
from server.myhero_battle_codec import BattleDirectLoadCommand, BattleMapLoadedAck
from server.myhero_rooms import RoomParticipant, RoomRegistry, RoomStateError, RoomFullError
from server.myhero_room_list_codec import RoomListEntry, RoomListResponse
from tools.recover_myhero_level_cap import parse_tblx_rows

TABLES = Path(__file__).resolve().parents[1] / 'artifacts/myhero_319_baseline/resource/table'
MAP = struct.Struct('<HIIBBHB')
CREATE = struct.Struct('<BBB32s32s15s')
CHANNEL = 2  # eGameChannelType_Newer. A single channel for the local profile.
PHASE = post.PostAuthPhase


def choices(value):
    return tuple(int(part) for part in str(value).split(';') if part)


class Catalog319:
    def __init__(self, directory=TABLES):
        if Path(directory).resolve() == TABLES.resolve():
            self.full = default_catalog319()
        else:
            self.full = TableCatalog319(Path(directory), verify_archive_hash=False)
        self.maps = self.full.by_id('GameMap')
        self.modes = self.full.by_id('GameMode')
        self.levels = self.full.by_id('CharacterLevel')
        self.blocked = {r['KeyWord'].casefold() for r in self.full.by_id('KeyCharacter').values()
                        if r['KeyWord']}

    def validate_name(self, name):
        if any(word in name.casefold() for word in self.blocked):
            raise ValueError('reserved name')

    def validate_map(self, raw, level):
        map_id, seconds, capacity, mode_id, bouts, lives, difficulty = MAP.unpack(raw)
        row = self.maps.get(map_id)
        mode = self.modes.get(mode_id)
        if (not row or not mode or not mode['CreateRoomIndex'] or row['RandMap']
                or row['ModeType'] != mode_id or map_id not in choices(mode['MapIDList'])
                or level < max(row['unlockLevel'], mode['UnlockLevel'])):
            raise ValueError('map unavailable')
        if (capacity not in choices(row['userNumMaxLimitList'])
                or seconds not in (choices(row['timeLimitList']) or (0,))
                or bouts not in (choices(row['BoutTimesList']) or (0,))
                or lives not in (choices(row['TeamLifeList']) or (0,))
                or difficulty != row['difficulty']):
            raise ValueError('map parameters not offered by this client')
        return dict(game_mode=mode_id, map_id=map_id, capacity=capacity)


@dataclass
class Settings:
    raw: bytes
    password: bytes
    camps: dict[int, int]
    levels: dict[int, int]
    current: scene319.Round319 | None = None


def player_data(player, settings):
    # RoomUserData (115) + campType, isPrepare, eloGroup. No synthetic VIP or club.
    data = bytearray(118)
    cid = player.char_id
    struct.pack_into('<IBHH32s', data, 0, cid, player.sex, settings.levels[cid],
                     0, player.char_name.encode('utf8'))
    data[111] = 1
    struct.pack_into('<B?B', data, 115, settings.camps[cid], player.ready, 1)
    return bytes(data)


class Rooms319:
    """Serialise membership, connection ownership and outgoing notifications together."""
    def __init__(self, *, maya_trial=False):
        self.maya_trial = maya_trial
        self.lock = threading.RLock()
        self.catalog = Catalog319()
        self.registry = RoomRegistry()
        self.settings = {}
        self.members = {}
        self.lobby = set()
        self.starts = scene319.read_starts()

    def listing(self):
        entries = []
        for room in self.registry.list_rooms():
            settings = self.settings[room.room_id]
            bouts = MAP.unpack(settings.raw)[4]
            seconds = self.catalog.maps[room.map_id]['TimeOfOneBoutInSec']
            # 3.19 Lua constants 10145675..10145743 (v3 uses 1,2,3).
            state = 1 if settings.current is None else (4 if settings.current.started_ms else 3)
            entries.append(RoomListEntry(
                room.room_id, room.room_name, room.map_id, bool(settings.password),
                len(room.players), room.capacity, state, unread_u8_at_24=room.game_mode,
                unread_bytes_at_2b=struct.pack('<BBHB', 0, bouts, seconds, 0)))
        return RoomListResponse(CHANNEL, tuple(entries)).encode()

    def refresh(self):
        for viewer in self.lobby:
            viewer.list_changed = True

    def hall(self, session):
        with self.lock:
            self.leave(session)
            self.lobby.add(session)
            session.postauth_machine.phase = PHASE.HALL
            session.postauth_machine.scene_sync_acked = False
            session.list_changed = False
            return [b'\x02\x07\x01', self.listing(), b'\x02\x0d\x00']

    def leave(self, session):
        with self.lock:
            self.lobby.discard(session)
            session.list_changed = False
            session.pending_frames.clear()
            cid = session.selected_character_id
            if self.members.get(cid) is not session:
                return
            del self.members[cid]
            departure = self.registry.leave_room(cid, migrate_host=True)
            rid = departure.before.room_id
            if departure.after:
                settings = self.settings[rid]
                del settings.camps[cid], settings.levels[cid]
                if settings.current:
                    settings.current.positions.pop(cid, None)
                    settings.current.yaw_bytes.pop(cid, None)
                    settings.current.loaded.discard(cid)
                packets = [struct.pack('<BBI', 14, 46, cid)]
                if departure.new_host_char_id:
                    packets.append(struct.pack('<BBI', 14, 47, departure.new_host_char_id))
                for peer in departure.after.players:
                    self.members[peer.char_id].pending_frames.extend(packets)
                if settings.current and not settings.current.started_ms:
                    self._finish_loading(departure.after, settings)
            else:
                del self.settings[rid]
            self.refresh()

    def _enter(self, session, room, settings):
        cid = session.selected_character_id
        self.members[cid] = session
        self.lobby.discard(session)
        session.list_changed = False
        session.postauth_machine.phase = PHASE.PREPARE_ROOM
        session.postauth_machine.scene_sync_acked = False
        settings.levels[cid] = session.postauth_machine.character.level
        counts = Counter(settings.camps.values())
        # Local policy for the two teams, independent of player slot reuse.
        camp = (1 if counts[1] <= counts[2] else 2) if room.game_mode in (1, 8) else 0
        settings.camps[cid] = camp
        encoded = {p.char_id: player_data(p, settings) for p in room.players}
        for other in room.players:
            if other.char_id != cid:
                self.members[other.char_id].pending_frames.append(b'\x0e\x29' + encoded[cid])
        self.refresh()
        return self._prepare_frames(room, settings, cid, encoded)

    def _prepare_frames(self, room, settings, cid, encoded):
        info = struct.pack('<BBII32sB', 14, 3, room.room_id, room.host_char_id,
                           room.room_name.encode('utf8'), 1)
        # 201 is ready_leyuan.osm in GameMap and the bundled session before map 503.
        # Scene type and avatar position are provisional compatibility values.
        scene = scene319.into_scene(201, room.game_mode, time.time_ns() // 1_000_000)
        camp = settings.camps[cid]
        roster = (b'\x0e\x2a' + settings.raw + bytes([camp, bool(settings.password), len(encoded)])
                  + b''.join(encoded.values()))
        actor = post.ScenePlayerPosCommand(
            char_id=cid, pos_x=7.0, pos_y=16.819878, pos_z=20.0,
            f32_at_12=18.0, f32_at_1a=3.0, u32_at_1f=100, u32_at_23=100)
        return [info, scene, roster, actor.encode(), b'\x02\x0d\x01']

    def _start(self, session, room, settings):
        if session.selected_character_id != room.host_char_id or settings.current:
            return []
        for player in room.players:
            machine = self.members[player.char_id].postauth_machine
            if (machine.phase != PHASE.PREPARE_ROOM or not machine.scene_sync_acked
                    or (player.char_id != room.host_char_id and not player.ready)):
                return [b'\x0e\x1a']
        filename = self.catalog.maps[room.map_id]['strFileName']
        positions = scene319.start_positions(self.starts, filename, room, settings.camps)
        settings.current = scene319.Round319(positions, time.monotonic()+90)
        count = len(room.players)
        # 10063574 and 100639ED log Reverse:0 and Reverse:1 within ONE handler.
        load = BattleDirectLoadCommand(room.map_id, count, room.capacity, count, 0).encode()
        for player in room.players:
            peer = self.members[player.char_id]
            peer.postauth_machine.phase = PHASE.BATTLE_LOADING
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.append(load)
        self.refresh()
        return []

    def _finish_loading(self, room, settings):
        current = settings.current
        if current.started_ms or current.loaded != set(current.positions):
            return
        now_ms = time.time_ns() // 1_000_000
        mid, seconds, _, mode, bouts, lives, _ = MAP.unpack(settings.raw)
        bout_seconds = self.catalog.maps[mid]['TimeOfOneBoutInSec']
        scene = scene319.into_scene(mid, mode, now_ms)
        clocks = scene319.clock_frames(mode, seconds, bouts, lives, bout_seconds, now_ms//1000)
        current.started_ms = now_ms
        current.deadline = time.monotonic() + 5 + (seconds or bout_seconds)
        actors = {cid:scene319.actor(cid, pos) for cid,pos in current.positions.items()}
        for cid in current.positions:
            peer = self.members[cid]
            peer.postauth_machine.phase = PHASE.BATTLE
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.extend([scene, actors[cid]])
            peer.pending_frames.extend(packet for other,packet in actors.items() if other != cid)
            peer.pending_frames.extend(clocks)
            peer.pending_frames.append(post.SceneSyncFinishCommand(1).encode())
        self.refresh()

    def _return(self, room, settings):
        settings.current = None
        for player in room.players:
            if player.ready:
                room = self.registry.set_ready(player.char_id, False)
        encoded = {p.char_id:player_data(p,settings) for p in room.players}
        for cid in encoded:
            peer = self.members[cid]
            peer.postauth_machine.phase = PHASE.PREPARE_ROOM
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.clear()
            peer.pending_frames.extend(self._prepare_frames(room,settings,cid,encoded))
            peer.pending_frames.append(b'\x0e\x55')
        self.refresh()

    def tick(self, session):
        cid = session.selected_character_id
        if self.members.get(cid) is not session:
            return
        room = self.registry.room_for_character(cid)
        settings = self.settings[room.room_id]
        if settings.current and time.monotonic() >= settings.current.deadline:
            self._return(room,settings)

    def acknowledge_scene(self, session):
        """Emit once per player after scene sync, matching the 2024 load sequence."""
        with self.lock:
            machine = session.postauth_machine
            if machine.scene_sync_acked:
                return []
            machine.scene_sync_acked = True
            cid = session.selected_character_id
            if (not self.maya_trial or machine.phase != PHASE.BATTLE
                    or self.members.get(cid) is not session):
                return []
            room = self.registry.room_for_character(cid)
            current = self.settings[room.room_id].current
            if current is None or not current.started_ms or cid not in current.loaded:
                return []
            return preview_frames(room.map_id, room.game_mode)

    def _move(self, session, room, settings, payload):
        machine = session.postauth_machine
        if machine.phase not in (PHASE.PREPARE_ROOM,PHASE.BATTLE) or not machine.scene_sync_acked:
            return []
        cid = session.selected_character_id
        start, dest, stamp, frame = scene319.movement(payload,cid)
        turn = payload[:2] == scene319.TURN
        if machine.phase == PHASE.BATTLE:
            if turn:
                settings.current.yaw_bytes[cid] = payload[2]
            else:
                settings.current.positions[cid] = start
                if payload[:2] in (b'\x04\x03', b'\x04\x2c'):
                    settings.current.yaw_bytes[cid] = payload[-10]
        for player in room.players:
            peer = self.members[player.char_id]
            if (peer is not session and peer.postauth_machine.phase == machine.phase
                    and peer.postauth_machine.scene_sync_acked):
                peer.pending_frames.append(frame)
        return [] if turn else [frame]

    def _set_map(self, session, room, settings, payload):
        """Handle C2S 0e/11 (17B C2S_RequestSetMapCommand) -> broadcast S2C 0e/12 (17B S2C_NotifySetMapCommand)."""
        cid = session.selected_character_id
        if (cid != room.host_char_id or settings.current is not None or len(payload) != 17
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        raw = payload[2:]
        try:
            options = self.catalog.validate_map(raw, settings.levels[cid])
            updated = self.registry.configure(
                cid,
                map_id=options['map_id'],
                capacity=options['capacity'],
                game_mode=options['game_mode'],
            )
        except (ValueError, RoomStateError, struct.error) as exc:
            session._log(logging.INFO, 'set_map_319_rejected', raw_hex=raw.hex(), reason=str(exc))
            return []
        settings.raw = raw
        notices = [b'\x0e\x12' + raw]
        # Clear non-host ready flags when map/mode changes so guests re-confirm on the new map.
        for player in updated.players:
            if player.char_id != cid and player.ready:
                updated = self.registry.set_ready(player.char_id, False)
                notices.append(struct.pack('<BBI', 14, 33, player.char_id))
        for peer in updated.players:
            if peer.char_id != cid:
                self.members[peer.char_id].pending_frames.extend(notices)
        self.refresh()
        return notices

    def _set_camp(self, session, room, settings, payload):
        """Handle C2S 0e/27 (3B C2S_RequestSetCampCommand) -> broadcast S2C 0e/28 (7B S2C_NotifySetCampCommand)."""
        cid = session.selected_character_id
        if (settings.current is not None or len(payload) != 3
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        camp = payload[2]
        if room.game_mode not in (1, 8) or camp not in (1, 2):
            return []
        if settings.camps.get(cid) == camp:
            return []
        settings.camps[cid] = camp
        notices = [struct.pack('<BBIB', 14, 0x28, cid, camp)]
        if any(p.char_id == cid and p.ready for p in room.players):
            self.registry.set_ready(cid, False)
            notices.append(struct.pack('<BBI', 14, 33, cid))
        for peer in room.players:
            if peer.char_id != cid:
                self.members[peer.char_id].pending_frames.extend(notices)
        return notices

    def _kick(self, session, room, settings, payload):
        """Handle C2S 0e/26 (6B C2S_RequestKickUserCommand): host removes target and returns them to Hall."""
        cid = session.selected_character_id
        if (cid != room.host_char_id or settings.current is not None or len(payload) != 6
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        target_id, = struct.unpack_from('<I', payload, 2)
        if target_id == cid or target_id not in self.members:
            return []
        if not any(p.char_id == target_id for p in room.players):
            return []
        target_session = self.members[target_id]
        # Remove from room (broadcasts 0e/2e to remaining members including host) and return kicked player to Hall.
        self.leave(target_session)
        target_session.pending_frames.extend(self.hall(target_session))
        return []

    def handle(self, session, payload):
        with self.lock:
            cid = session.selected_character_id
            if self.members.get(cid) is session:
                room = self.registry.room_for_character(cid)
                settings = self.settings[room.room_id]
                if payload[:2] in scene319.MOVES:
                    return self._move(session,room,settings,payload)
                if payload == b'\x0e\x17':
                    return self._start(session,room,settings)
                if settings.current:
                    if session.postauth_machine.phase != PHASE.BATTLE_LOADING:
                        return []
                    if payload == b'\x0e\x19' and cid == room.host_char_id:
                        self._return(room,settings)
                    elif payload[:2] == b'\x0e\x37' and len(payload) == 4:
                        if BattleMapLoadedAck.decode(payload).map_id == room.map_id:
                            settings.current.loaded.add(cid)
                            self._finish_loading(room,settings)
                    return []
                if payload[:2] == b'\x0e\x11':
                    return self._set_map(session, room, settings, payload)
                if payload[:2] == b'\x0e\x27':
                    return self._set_camp(session, room, settings, payload)
                if payload[:2] == b'\x0e\x26':
                    return self._kick(session, room, settings, payload)
                if payload not in (b'\x0e\x1b', b'\x0e\x20'):
                    return []
                ready = payload[1] == 27
                if any(p.char_id == cid and p.ready == ready for p in room.players):
                    return []
                updated = self.registry.set_ready(cid, ready)
                notice = struct.pack('<BBI', 14, 31 if ready else 33, cid)
                for peer in updated.players:
                    if peer.char_id != cid:
                        self.members[peer.char_id].pending_frames.append(notice)
                return [notice]
            if session not in self.lobby or cid in self.members:
                return []
            role = session.postauth_machine.character
            player = RoomParticipant(cid, role.char_name, role.sex)
            if payload[:2] == b'\x0e\x00':
                try:
                    _, _, channel, name, password, raw = CREATE.unpack(payload)
                    if channel != CHANNEL or b'\0' not in name or b'\0' not in password:
                        raise ValueError('invalid header')
                    name = name.split(b'\0', 1)[0].decode('utf8')
                    self.catalog.validate_name(name)
                    options = self.catalog.validate_map(raw, role.level)
                    room = self.registry.create_room(player, name, **options)
                except (ValueError, struct.error):
                    return [post.CreateRoomErrorResponse(1).encode()]
                self.settings[room.room_id] = Settings(raw, password.split(b'\0', 1)[0], {}, {})
                return self._enter(session, room, self.settings[room.room_id])
            if payload[:2] == b'\x0e\x02':
                request = post.EnterRoomRequest.decode(payload)
                rid = request.room_id
                settings = self.settings.get(rid)
                def reject(code):
                    return [post.EnterRoomErrorResponse(rid, code).encode()]
                if not settings:
                    return reject(1)
                if settings.current:
                    return reject(5)
                if settings.password and not secrets.compare_digest(settings.password, request.password):
                    return reject(4 if request.password else 3)
                try:
                    self.catalog.validate_map(settings.raw, role.level)
                    room = self.registry.join_room(rid, player)
                except RoomFullError:
                    return reject(2)
                except (RoomStateError, ValueError):
                    return reject(1)
                return self._enter(session, room, settings)
            return []
