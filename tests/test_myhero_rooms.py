from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
import unittest

from server.myhero_rooms import (
    AlreadyInRoomError, RoomFullError, RoomNotFoundError, RoomParticipant,
    RoomRegistry, RoomStateError,
)


def player(i):
    return RoomParticipant(i, f'Hero{i}', 1 if i % 2 else 2)


class RoomRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = RoomRegistry()

    def create(self, owner=1, capacity=2):
        return self.registry.create_room(player(owner), 'LAN room', game_mode=0, map_id=7, capacity=capacity)

    def test_join_retry_and_immutable_snapshot(self):
        first = self.create()
        updated = self.registry.join_room(first.room_id, player(2))
        self.assertEqual(len(first.players), 1)
        self.assertEqual([p.slot for p in updated.players], [0, 1])
        self.assertEqual(self.registry.join_room(first.room_id, player(2)), updated)
        with self.assertRaises(FrozenInstanceError):
            updated.capacity = 99
        ready = self.registry.set_ready(2, True)
        self.assertTrue(ready.players[1].ready)
        self.assertFalse(updated.players[1].ready)

    def test_full_and_cross_room_membership_are_atomic(self):
        one = self.create()
        self.registry.join_room(one.room_id, player(2))
        with self.assertRaises(RoomFullError):
            self.registry.join_room(one.room_id, player(3))
        self.assertIsNone(self.registry.room_for_character(3))
        two = self.create(4)
        with self.assertRaises(AlreadyInRoomError):
            self.registry.join_room(two.room_id, player(2))
        with self.assertRaises(AlreadyInRoomError):
            self.create(1)

    def test_guest_departure_frees_slot_host_departure_cleans_all(self):
        room = self.create(capacity=3)
        self.registry.join_room(room.room_id, player(2))
        self.registry.join_room(room.room_id, player(3))
        result = self.registry.leave_room(2)
        self.assertEqual(result.removed_char_ids, (2,))
        joined = self.registry.join_room(room.room_id, player(4))
        self.assertEqual(next(p.slot for p in joined.players if p.char_id == 4), 1)
        result = self.registry.leave_room(1)
        self.assertIsNone(result.after)
        for i in (1, 3, 4):
            self.assertIsNone(self.registry.room_for_character(i))
        self.assertEqual(self.registry.list_rooms(), ())
        self.assertIsNone(self.registry.leave_room(1))
        with self.assertRaises(RoomNotFoundError):
            self.registry.get_room(room.room_id)
        self.assertGreater(self.create().room_id, room.room_id)

    def test_concurrent_join_cannot_exceed_capacity(self):
        room = self.create(capacity=8)
        def join(i):
            try:
                return self.registry.join_room(room.room_id, player(i))
            except RoomFullError:
                return None
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(join, range(2, 27)))
        self.assertEqual(sum(r is not None for r in results), 7)
        final = self.registry.get_room(room.room_id)
        self.assertEqual(len(final.players), 8)
        self.assertEqual(len({p.slot for p in final.players}), 8)
        self.assertEqual(len({p.char_id for p in final.players}), 8)

    def test_utf8_name_limit_and_numeric_policy(self):
        name = '\u52c7' * 10 + 'A'
        room = self.registry.create_room(player(1), name, game_mode=0, map_id=0, capacity=1)
        self.assertEqual(len(room.room_name.encode('utf8')), 31)
        for bad in ('', '  ', 'a\0b', '\u52c7' * 11):
            with self.assertRaises(RoomStateError):
                self.registry.create_room(player(2), bad, game_mode=0, map_id=0, capacity=2)
        for kwargs in ({'game_mode': True}, {'map_id': -1}, {'capacity': 0}):
            values = dict(game_mode=0, map_id=0, capacity=2)
            values.update(kwargs)
            with self.assertRaises(RoomStateError):
                self.registry.create_room(player(2), 'valid', **values)
        with self.assertRaises(RoomStateError):
            self.registry.set_ready(1, 1)


if __name__ == '__main__':
    unittest.main()
