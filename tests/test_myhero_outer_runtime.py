"""Authenticated local chat and owned persistent mail over real TCP."""
import asyncio
from dataclasses import replace
import struct
import unittest
from server.myhero_gateway import MyHeroGateway,encode_frame
from server.myhero_outer_loop_codec import ChatSendRequest,ChatChannelBroadcast
from server.myhero_postauth_codec import CharListRequest,SelectCharRequest
from server.myhero_proto_codec import MailTitleListProto,MailDetailProto
from tests import test_myhero_gameplay_flow as fixture
from tests.test_myhero_gateway import make_login_payload,make_gateway_auth_payload


class OuterRuntimeTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown=fixture.GameplayFlowTests.asyncTearDown
    receive=fixture.GameplayFlowTests.receive
    send=fixture.GameplayFlowTests.send
    collect=fixture.GameplayFlowTests.collect

    async def asyncSetUp(self):
        await fixture.GameplayFlowTests.asyncSetUp(self)
        config=replace(self.gateway.config,persistent_player_data=True)
        await self.gateway.stop();self.gateway=MyHeroGateway(config,self.gateway.logger);await self.gateway.start()
        await asyncio.to_thread(self.gateway.account_store.register,'room_bob','TestRoom_B1!')
        self.bob=self.characters.create_for_account('room_bob',1,'MailReceiver')

    async def connect(self,account='room_alice',selected=True):
        if account=='room_alice':name,password,char='room_alice','TestRoom_A1!',self.alice
        else:name,password,char='room_bob','TestRoom_B1!',self.bob
        first=await asyncio.open_connection('127.0.0.1',self.gateway.bound_game_port);self.clients.append(first)
        redirect,=await self.send(first,make_login_payload(name,password,command=1))
        token=redirect[20:68].split(b'\0',1)[0].decode('ascii')
        first[1].close();await first[1].wait_closed()
        client=await asyncio.open_connection('127.0.0.1',self.gateway.bound_game_port);self.clients.append(client)
        await self.send(client,make_gateway_auth_payload(token))
        await self.collect(client,CharListRequest().encode())
        if selected:await self.collect(client,SelectCharRequest(char.char_id).encode())
        return client

    @staticmethod
    def titles(frames):
        raw=next(p for p in frames if p[:2]==b'\x12\x06')
        assert len(raw)==4+int.from_bytes(raw[2:4],'little')
        return MailTitleListProto.decode(raw[4:]).mails

    async def test_chat_uses_authenticated_identity_and_delivers_to_other_connection(self):
        alice=await self.connect();alice_session=self.gateway.last_game_session
        bob=await self.connect('room_bob')
        raw=ChatSendRequest(5,'hello \u4e16\u754c').encode()
        out=await self.collect(alice,raw)
        self.assertEqual(len(out),1)
        self.assertEqual(await self.receive(bob[0]),out[0])
        native=ChatChannelBroadcast.decode(out[0])
        self.assertEqual((native.sender_id,native.sender_name,native.message),
                         (self.alice.char_id,self.alice.char_name,'hello \u4e16\u754c'))
        self.assertEqual(await self.collect(alice,raw),[])  # Rate limit does not enqueue a duplicate.
        ping=b'\x00\x01still alive'
        self.assertEqual(await self.collect(bob,ping),[ping])
        unselected=await self.connect(selected=False)
        self.assertEqual(await self.collect(unselected,raw),[])
        self.assertEqual(await self.collect(alice,ChatSendRequest(101,'private must not broadcast').encode()),[])
        conn_id=alice_session.conn_id
        alice[1].close();await alice[1].wait_closed()
        await self.collect(bob,b'\x00\x01disconnect barrier')
        for _ in range(20):
            if conn_id not in self.gateway.chat_hub.sessions:break
            await asyncio.sleep(.01)
        self.assertNotIn(conn_id,self.gateway.chat_hub.sessions)
        self.assertNotIn(conn_id,self.gateway.chat_hub.last_sent)

    async def test_system_mail_read_delete_and_encode_failure_are_owned_and_atomic(self):
        alice=await self.connect();box=self.gateway.mailbox
        box.add_system_mail('room_alice','test:mail-once','Notice','\u90ae\u4ef6\u6b63\u6587')
        box.add_system_mail('room_alice','test:mail-once','Notice','\u90ae\u4ef6\u6b63\u6587')
        frames=await self.collect(alice,b'\x12\x09');entry,=self.titles(frames)
        self.assertEqual((entry.mail_state,entry.from_id,entry.dest_id),(1,0,0))
        self.assertEqual(frames[-1],b'\x12\x08\x01\x00\x00\x00')
        mid=entry.mail_id;request=b'\x12\x02'+mid.to_bytes(4,'little')
        saved=fixture.snapshot(self.gateway.config.account_db)
        with self.assertRaises(ValueError):
            box.handle('room_alice',self.alice.char_id,request,
                       lambda _:(_ for _ in ()).throw(ValueError('encode failure')))
        self.assertEqual(fixture.snapshot(self.gateway.config.account_db),saved)
        bob=await self.connect('room_bob')
        self.assertEqual(await self.collect(bob,request),[])
        detail=await self.collect(alice,request)
        self.assertEqual(MailDetailProto.decode(detail[0][4:]).main_text,'\u90ae\u4ef6\u6b63\u6587')
        self.assertEqual(self.titles(detail)[0].mail_state,2)
        self.assertEqual(self.titles(await self.collect(alice,b'\x12\x03'+mid.to_bytes(4,'little'))),())
        self.assertEqual(await self.collect(alice,request),[])

    async def test_text_mail_native_packet_persists_two_independently_owned_copies(self):
        alice=await self.connect();bob=await self.connect('room_bob')
        body='local text mail \u6d4b\u8bd5'.encode('utf-8')+b'\0'
        raw=b'\x12\x01'+self.bob.char_name.encode().ljust(32,b'\0')+b'Title'.ljust(32,b'\0')+struct.pack('<H',len(body))+body
        sent,=self.titles(await self.collect(alice,raw))
        received,=self.titles(await self.collect(bob,b'\x12\x09'))
        self.assertEqual((sent.from_id,sent.dest_id,received.from_id,received.dest_id),
                         (0,self.bob.char_id,self.alice.char_id,0))
        await self.collect(alice,b'\x12\x03'+sent.mail_id.to_bytes(4,'little'))
        read=await self.collect(bob,b'\x12\x02'+received.mail_id.to_bytes(4,'little'))
        self.assertEqual(MailDetailProto.decode(read[0][4:]).main_text,body[:-1].decode())
        await self.gateway.stop();self.gateway=MyHeroGateway(self.gateway.config,self.gateway.logger);await self.gateway.start()
        reopened=await self.connect('room_bob')
        self.assertEqual(self.titles(await self.collect(reopened,b'\x12\x09'))[0].mail_id,received.mail_id)
        self.assertEqual(await self.collect(reopened,raw[:-1]),[])

    async def test_hall_lists_real_rooms_and_updates_after_owner_leaves(self):
        from server.myhero_room_list_codec import RoomListResponse,EnterRoomRequest,EnterRoomErrorResponse
        from tests.test_myhero_room_flow import FRAME_CONN6
        alice=await self.connect();bob=await self.connect('room_bob')
        await self.collect(alice,FRAME_CONN6)
        frames=await self.collect(bob,b'\x02\x06')
        listing=RoomListResponse.decode(next(p for p in frames if p[:2]==b'\x0e\x06'))
        entry,=listing.entries
        room=self.gateway.room_service.registry.list_rooms()[0]
        self.assertEqual((entry.room_id,entry.room_name,entry.cur_players),(room.room_id,room.room_name,1))
        rejected,=await self.collect(bob,EnterRoomRequest(room.room_id).encode())
        self.assertEqual(EnterRoomErrorResponse.decode(rejected).error_code,5)
        await self.collect(alice,b'\x02\x06')
        updated=await self.receive(bob[0]);finish=await self.receive(bob[0])
        self.assertEqual(RoomListResponse.decode(updated).entries,())
        self.assertEqual(finish,b'\x02\x0d\x00')


if __name__=='__main__':unittest.main()
