"""Native channel routing, authenticated inventory consumption and absence of duplicate delivery."""
from concurrent.futures import ThreadPoolExecutor
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from server.myhero_chat_service import LocalChatHub
from server.myhero_item_equip_message_catalog import SYSTEM_MESSAGE_CATALOG
from server.myhero_outer_loop_codec import (
    ChatChannelBroadcast, ChatSendRequest, ChatPrivateSendRequest, ChatSystemMessage,
)
from server.myhero_social_service import RELATION_BLACKLIST
from tests import test_myhero_outer_runtime as fixture


class Player(SimpleNamespace):
    pass


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.hub = LocalChatHub()
        camps = {1:1, 2:1, 3:2}
        self.room = SimpleNamespace(
            registry=SimpleNamespace(room_for_character=lambda cid: SimpleNamespace(room_id=1)),
            camp_for_character=camps.get)
        self.players = []
        for cid in camps:
            machine = SimpleNamespace(character=SimpleNamespace(char_id=cid, char_name=f'Player{cid}'),
                                      phase=SimpleNamespace(name='PREPARE_ROOM'))
            player = Player(postauth_machine=machine, selected_character_id=cid,
                            authenticated_account=f'a{cid}', conn_id=cid, battle=None,
                            room_service=self.room, pending_frames=[])
            self.players.append(player)
            self.hub.register(player)

    def test_team_in_prepare_uses_assigned_camps(self):
        a, b, c = self.players
        echo = self.hub.send(a, ChatSendRequest(4, '*cy').encode())
        self.assertEqual(b.pending_frames, echo)
        self.assertEqual(c.pending_frames, [])

    def test_team_uses_live_alliance_when_infected(self):
        a, b, c = self.players
        for p, infected in zip(self.players, [True, False, True]):
            p.battle = SimpleNamespace(camp=self.room.camp_for_character(p.conn_id), zombie_infected=infected)
        a.battle.is_ally = lambda other: other.zombie_infected == a.battle.zombie_infected
        echo = self.hub.send(a, ChatSendRequest(4, 'team').encode())
        self.assertEqual(b.pending_frames, [])
        self.assertEqual(c.pending_frames, echo)

    def test_full_target_queue_does_not_confirm_delivery(self):
        a, b, c = self.players
        b.pending_frames[:] = [b'full'] * 64
        response, = self.hub.send_private(a, ChatPrivateSendRequest('Player2', 'hello').encode())
        self.assertEqual(response[:2], b'\x05\x01')
        self.assertEqual(len(b.pending_frames), 64)
        self.assertFalse(c.pending_frames)


class ChatTcpTests(unittest.IsolatedAsyncioTestCase):
    base = fixture.OuterRuntimeTests
    asyncSetUp = base.asyncSetUp
    asyncTearDown = base.asyncTearDown
    connect = base.connect
    collect = base.collect
    receive = base.receive
    send = base.send

    def grant(self, item, qty=1, expires=0, bag=1):
        with self.gateway.item_service.wallets._connection() as db, db:
            return db.execute(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES(?,?,?,?,?,0,?,'test')",
                (self.alice.char_id, bag, 0, item, qty, expires)).lastrowid

    async def test_no_guild_does_not_broadcast_or_consume_cooldown(self):
        a, b = await self.connect(), await self.connect('room_bob')
        response, = await self.collect(a, ChatSendRequest(2, 'guild').encode())
        self.assertEqual(ChatSystemMessage.decode(response).message, SYSTEM_MESSAGE_CATALOG[152].text)
        msg = '表情 *cy *cm *db'
        echo, = await self.collect(a, ChatSendRequest(5, msg).encode())
        self.assertEqual(ChatChannelBroadcast.decode(echo).message, msg)
        self.assertEqual(await self.receive(b[0]), echo)
        self.assertEqual(await self.collect(b, b'\x00\x01barrier'), [b'\x00\x01barrier'])

    async def test_ordinary_session_cannot_broadcast_admin_channel(self):
        a, b = await self.connect(), await self.connect('room_bob')
        packet = struct.pack('<BBB32sH', 5, 2, 5, b'notice', 3) + b'ok\0'
        self.assertFalse(await self.collect(a, packet))
        self.assertEqual(await self.collect(b, b'\x00\x01check'), [b'\x00\x01check'])

    async def test_blacklist_in_either_direction_stops_private_delivery(self):
        a, b = await self.connect(), await self.connect('room_bob')
        social = self.gateway.social_service
        social.add_relation('room_bob', self.bob.char_id, self.alice.char_id, RELATION_BLACKLIST)
        for sender, recipient in ((a, self.bob), (b, self.alice)):
            msg, = await self.collect(sender, ChatPrivateSendRequest(recipient.char_name, 'test').encode())
            self.assertEqual(ChatSystemMessage.decode(msg).message, SYSTEM_MESSAGE_CATALOG[159].text)

    async def test_horn_uses_matching_stack_and_only_one_public_packet(self):
        a, b = await self.connect(), await self.connect('room_bob')
        instance = self.grant(1003, qty=2)
        rejected, = await self.collect(a, ChatSendRequest(1, 'wrong horn').encode())
        self.assertEqual(ChatSystemMessage.decode(rejected).message, SYSTEM_MESSAGE_CATALOG[154].text)
        public, update = await self.collect(a, ChatSendRequest(6, 'message').encode())
        self.assertEqual(update, struct.pack('<BBIH', 6, 10, instance, 1))
        self.assertEqual(ChatChannelBroadcast.decode(public).channel, 6)
        self.assertEqual(await self.receive(b[0]), public)
        self.assertEqual(await self.collect(b, b'\x00\x01only'), [b'\x00\x01only'])
        self.assertFalse(await self.collect(a, ChatSendRequest(6, 'again').encode()))
        self.assertEqual(self.gateway.item_service.inventory.list_for_account('room_alice')[0].quantity, 1)

    async def test_expired_and_temp_bag_ignored_last_horn_atomic(self):
        self.grant(1004, expires=1)
        self.grant(1004, bag=5)
        store = self.gateway.item_service
        def consume():
            return store.consume_chat_horn('room_alice', self.alice.char_id, 1004)
        self.assertIsNone(consume())
        last = self.grant(1004, bag=6)
        with self.assertRaises(ValueError):
            store.consume_chat_horn('room_bob', self.alice.char_id, 1004)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: consume(), range(2)))
        self.assertCountEqual(results, [None, struct.pack('<BBI', 6, 3, last)])
        self.assertEqual(len(store.inventory.list_for_account('room_alice')), 2)

    async def test_encoder_failure_rolls_back_and_does_not_broadcast(self):
        a, b = await self.connect(), await self.connect('room_bob')
        self.grant(1004)
        store = self.gateway.item_service
        request = ChatSendRequest(1, 'send once').encode()
        with patch('server.myhero_item_service.encode_remove_item', side_effect=ValueError('encode')):
            self.assertFalse(await self.collect(a, request))
        self.assertEqual(store.inventory.list_for_account('room_alice')[0].quantity, 1)
        self.assertEqual(await self.collect(b, b'\x00\x01barrier'), [b'\x00\x01barrier'])
        sent, removed = await self.collect(a, request)
        self.assertEqual(sent, await self.receive(b[0]))
        self.assertEqual(removed[:2], b'\x06\x03')
        self.assertFalse(store.inventory.list_for_account('room_alice'))
