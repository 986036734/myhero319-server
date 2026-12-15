"""In-memory room lifecycle for the MyHero compatibility server.

This module does not emit wire messages. A gateway must validate the selected
map against its recovered catalog and derive participants from authenticated
character records. Numeric bounds here follow storage/wire widths, not a claim
about the original game's map-specific player limits.

Rooms are transient. For the first compatible server version, a host leaving
closes the room; guest departures free their slot. Host migration and battle
state require additional proven protocol messages before they can be enabled.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import threading
import unicodedata


class RoomStateError(ValueError):
    pass


class RoomNotFoundError(RoomStateError):
    pass


class AlreadyInRoomError(RoomStateError):
    pass


class RoomFullError(RoomStateError):
    pass


def _integer(value: int, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise RoomStateError(f'{name} must be an integer in {minimum}..{maximum}')
    return value


@dataclass(frozen=True)
class RoomParticipant:
    char_id: int
    char_name: str
    sex: int
    slot: int = -1
    ready: bool = False


@dataclass(frozen=True)
class RoomSnapshot:
    room_id: int
    host_char_id: int
    room_name: str
    game_mode: int
    map_id: int
    capacity: int
    players: tuple[RoomParticipant, ...]


@dataclass(frozen=True)
class RoomDeparture:
    before: RoomSnapshot
    after: RoomSnapshot | None
    removed_char_ids: tuple[int, ...]
    new_host_char_id: int | None = None


class RoomRegistry:
    """Thread-safe, account-independent room state keyed by authenticated role ID."""
    def __init__(self) -> None:
        self._rooms: dict[int, RoomSnapshot] = {}
        self._membership: dict[int, int] = {}
        self._next_room_id = 1
        self._lock = threading.RLock()

    @staticmethod
    def _participant(value: RoomParticipant) -> RoomParticipant:
        if not isinstance(value, RoomParticipant):
            raise RoomStateError('participant must come from a character record')
        _integer(value.char_id, 'char_id', 1, 0xffffffff)
        _integer(value.sex, 'sex', 1, 2)
        if not isinstance(value.char_name, str) or not value.char_name or '\0' in value.char_name:
            raise RoomStateError('participant needs a valid character name')
        # Supplied slot/readiness never grants client control over allocation.
        return replace(value, slot=-1, ready=False)

    def create_room(self, host: RoomParticipant, room_name: str, *, game_mode: int,
                    map_id: int, capacity: int) -> RoomSnapshot:
        host = self._participant(host)
        if (not isinstance(room_name, str) or not room_name.strip()
                or any(unicodedata.category(c) == 'Cc' for c in room_name)):
            raise RoomStateError('room name is empty or contains control characters')
        if len(room_name.encode('utf8')) > 31:
            raise RoomStateError('room name exceeds the 31-byte UTF-8 field')
        _integer(game_mode, 'game_mode', 0, 255)
        _integer(map_id, 'map_id', 0, 65535)
        _integer(capacity, 'capacity', 1, 255)
        with self._lock:
            if host.char_id in self._membership:
                raise AlreadyInRoomError('character already owns or joined a room')
            if self._next_room_id > 0xffffffff:
                raise RoomStateError('room id space exhausted')
            room_id = self._next_room_id
            self._next_room_id += 1
            room = RoomSnapshot(room_id, host.char_id, room_name, game_mode, map_id,
                                capacity, (replace(host, slot=0),))
            self._rooms[room_id] = room
            self._membership[host.char_id] = room_id
            return room

    def get_room(self, room_id: int) -> RoomSnapshot:
        _integer(room_id, 'room_id', 1, 0xffffffff)
        with self._lock:
            try:
                return self._rooms[room_id]
            except KeyError:
                raise RoomNotFoundError('room does not exist') from None

    def room_for_character(self, char_id: int) -> RoomSnapshot | None:
        _integer(char_id, 'char_id', 1, 0xffffffff)
        with self._lock:
            room_id = self._membership.get(char_id)
            return self._rooms.get(room_id) if room_id is not None else None

    def list_rooms(self) -> tuple[RoomSnapshot, ...]:
        with self._lock:
            return tuple(self._rooms[k] for k in sorted(self._rooms))

    def join_room(self, room_id: int, participant: RoomParticipant) -> RoomSnapshot:
        participant = self._participant(participant)
        with self._lock:
            room = self.get_room(room_id)
            existing = self._membership.get(participant.char_id)
            if existing == room_id:
                return room  # TCP/UI retry, no duplicate member.
            if existing is not None:
                raise AlreadyInRoomError('character is already in another room')
            if len(room.players) >= room.capacity:
                raise RoomFullError('room has reached its configured capacity')
            used = {player.slot for player in room.players}
            slot = next(i for i in range(room.capacity) if i not in used)
            updated = replace(room, players=tuple(sorted(
                (*room.players, replace(participant, slot=slot)), key=lambda p: p.slot)))
            self._rooms[room_id] = updated
            self._membership[participant.char_id] = room_id
            return updated

    def set_ready(self, char_id: int, ready: bool) -> RoomSnapshot:
        if type(ready) is not bool:
            raise RoomStateError('ready must be a boolean')
        with self._lock:
            room = self.room_for_character(char_id)
            if room is None:
                raise RoomNotFoundError('character is not in a room')
            updated = replace(room, players=tuple(
                replace(player, ready=ready) if player.char_id == char_id else player
                for player in room.players))
            self._rooms[room.room_id] = updated
            return updated

    def configure(self,host_id:int,*,map_id:int,capacity:int,game_mode:int|None=None)->RoomSnapshot:
        _integer(map_id,'map_id',0,65535)
        _integer(capacity,'capacity',1,255)
        if game_mode is not None:
            _integer(game_mode,'game_mode',0,255)
        with self._lock:
            room=self.room_for_character(host_id)
            if room is None or room.host_char_id!=host_id:
                raise RoomStateError('only the room owner can change room configuration')
            if capacity<len(room.players):raise RoomStateError('capacity is below current membership')
            updated=replace(
                room,
                map_id=map_id,
                capacity=capacity,
                game_mode=room.game_mode if game_mode is None else game_mode,
            )
            self._rooms[room.room_id]=updated
            return updated

    def transfer_host(self, room_id: int, new_host_char_id: int) -> RoomSnapshot:
        _integer(room_id, 'room_id', 1, 0xffffffff)
        _integer(new_host_char_id, 'new_host_char_id', 1, 0xffffffff)
        with self._lock:
            room = self.get_room(room_id)
            if not any(p.char_id == new_host_char_id for p in room.players):
                raise RoomStateError('new host must be a member of the room')
            updated = replace(room, host_char_id=new_host_char_id)
            self._rooms[room_id] = updated
            return updated

    def leave_room(self, char_id: int, *, migrate_host: bool = False) -> RoomDeparture | None:
        with self._lock:
            room = self.room_for_character(char_id)
            if room is None:
                return None
            if char_id == room.host_char_id:
                remaining_players = tuple(p for p in room.players if p.char_id != char_id)
                if migrate_host and remaining_players:
                    new_host_id = remaining_players[0].char_id
                    updated = replace(room, host_char_id=new_host_id, players=remaining_players)
                    self._rooms[room.room_id] = updated
                    del self._membership[char_id]
                    return RoomDeparture(room, updated, (char_id,), new_host_char_id=new_host_id)
                del self._rooms[room.room_id]
                removed = tuple(player.char_id for player in room.players)
                for player_id in removed:
                    del self._membership[player_id]
                return RoomDeparture(room, None, removed)
            remaining = replace(room, players=tuple(p for p in room.players if p.char_id != char_id))
            self._rooms[room.room_id] = remaining
            del self._membership[char_id]
            return RoomDeparture(room, remaining, (char_id,))
