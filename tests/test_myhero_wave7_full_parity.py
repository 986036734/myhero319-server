"""Wave 7 full-parity tests: VIP, Bag Expansion, Private/World/Guild Chat,
Mail Attachments, Map Mechanisms (04/29 Secret Passage, 04/28 Catapult,
Castle Gate & Retractable Bridge), and Real 2-Client TCP Multi-Human Rooms & Battles."""
from __future__ import annotations

import asyncio
from dataclasses import replace
import struct
import unittest

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_gateway import MyHeroGateway
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_inventory import InventoryStore
from server.myhero_map_mechanisms import (
    decode_secret_passage,
    decode_spring_jump,
    encode_secret_passage,
)
def _f24(v: float) -> bytes:
    iv = int(v)
    return struct.pack("<hB", iv, int(round(abs(v - iv) * 256)) & 0xFF)
from server.myhero_outer_loop_codec import (
    ChatChannelBroadcast,
    ChatPrivateMessage,
    ChatPrivateSendRequest,
    ChatSendRequest,
    ChatSystemMessage,
    PackageOpenCellRequest,
    S2C_CHAT_PRIVATE_RECV,
    S2C_CHAT_PRIVATE_SENT,
)
from server.myhero_postauth_codec import CharListRequest, CharacterRecord, SelectCharRequest
from server.myhero_prepare_room_codec import decode_prepare_room
from server.myhero_prepare_room_config_codec import ChangeCampRequest
from server.myhero_proto_codec import MailAllItemDataProto, MailDetailProto, MailTitleListProto
from server.myhero_room_list_codec import EnterRoomErrorResponse, EnterRoomRequest, RoomListResponse
from server.myhero_vip_bag_service import LocalVipBagService
from server.myhero_wallets import WalletStore
from tests import test_myhero_gameplay_flow as fixture
from tests.test_myhero_gateway import make_gateway_auth_payload, make_login_payload
from tests.test_myhero_room_flow import FRAME_CONN6


class Wave7FullParityTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown = fixture.GameplayFlowTests.asyncTearDown
    receive = fixture.GameplayFlowTests.receive
    send = fixture.GameplayFlowTests.send
    collect = fixture.GameplayFlowTests.collect

    async def asyncSetUp(self):
        await fixture.GameplayFlowTests.asyncSetUp(self)
        config = replace(
            self.gateway.config,
            persistent_player_data=True,
            disable_battle_bot=True,
            enable_multiplayer_rooms=True,
        )
        await self.gateway.stop()
        self.gateway = MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()
        await asyncio.to_thread(self.gateway.account_store.register, "room_bob", "TestRoom_B1!")
        self.bob = self.characters.create_for_account("room_bob", 2, "Wave7Bob")

    async def connect(self, account="room_alice", selected=True):
        if account == "room_alice":
            name, password, char = "room_alice", "TestRoom_A1!", self.alice
        else:
            name, password, char = "room_bob", "TestRoom_B1!", self.bob
        first = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        self.clients.append(first)
        (redirect,) = await self.send(first, make_login_payload(name, password, command=1))
        token = redirect[20:68].split(b"\0", 1)[0].decode("ascii")
        first[1].close()
        await first[1].wait_closed()
        client = await asyncio.open_connection("127.0.0.1", self.gateway.bound_game_port)
        self.clients.append(client)
        await self.send(client, make_gateway_auth_payload(token))
        await self.collect(client, CharListRequest().encode())
        login_frames = []
        if selected:
            login_frames = await self.collect(client, SelectCharRequest(char.char_id).encode())
        return client, login_frames

    async def drain_pending(self, client, *, wait=0.18):
        """Wait briefly for peer-pushed frames, then collect via ping barrier."""
        await asyncio.sleep(wait)
        return await self.collect(client, b"\x00\x01barrier")

    async def test_vip_buy_persist_and_relogin_sync(self):
        wallets = WalletStore(self.gateway.config.account_db)
        alice, _ = await self.connect("room_alice")
        # Insufficient diamonds -> 05/01 notice, no VIP mutation
        fail = await self.collect(alice, struct.pack("<BBH", 0x07, 0x48, 30))
        self.assertEqual(len(fail), 1)
        self.assertIn("VIP", ChatSystemMessage.decode(fail[0]).message)

        # Grant 5000 unbind diamonds and buy 30-day VIP (cost 2980)
        wallets.apply_for_account("room_alice", {"unbind": 5000}, operation_id="wave7:seed_vip_diamonds", reason="wave7_test")
        ok = await self.collect(alice, struct.pack("<BBH", 0x07, 0x48, 30))
        vip_full = next(f for f in ok if f[:2] == b"\x07\x49")
        self.assertEqual(len(vip_full), 13)
        _, _, vtype, vlevel, vgrow, vexp = struct.unpack("<BBBHII", vip_full)
        self.assertEqual((vtype, vlevel, vgrow), (1, 1, 300))
        self.assertGreater(vexp, 0)
        self.assertIn(struct.pack("<BBB", 0x07, 0x4D, 1), ok)
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 4, 25), ok)
        self.assertEqual(wallets.get_for_account("room_alice").unbind, 5000 - 2980)

        # Relogin automatically restores 07/49 + 07/4d + 06/23(4, 25)
        alice[1].close()
        await alice[1].wait_closed()
        _, relogin_frames = await self.connect("room_alice")
        self.assertTrue(any(f[:2] == b"\x07\x49" for f in relogin_frames))
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 4, 25), relogin_frames)

    async def test_bag_expansion_persists_across_relogin(self):
        wallets = WalletStore(self.gateway.config.account_db)
        alice, _ = await self.connect("room_alice")
        # 0 stars -> rejected with 05/01 notice
        fail = await self.collect(alice, PackageOpenCellRequest(1, 1).encode())
        self.assertEqual(len(fail), 1)
        self.assertIn("背包扩格", ChatSystemMessage.decode(fail[0]).message)

        # Credit 300 stars -> expand bag 1 to stage 1 (cost 10 -> 16 slots), then stage 3 (cost 20+30=50 -> 18 slots)
        wallets.apply_for_account("room_alice", {"cash": 300}, operation_id="wave7:seed_bag_stars", reason="wave7_test")
        f1 = await self.collect(alice, PackageOpenCellRequest(1, 1).encode())
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 1, 16), f1)
        self.assertEqual(wallets.get_for_account("room_alice").cash, 290)

        f3 = await self.collect(alice, PackageOpenCellRequest(1, 3).encode())
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 1, 18), f3)
        self.assertEqual(wallets.get_for_account("room_alice").cash, 240)

        # Expand Main_2 bag (type 6) stage 1 (cost 110 -> 1 slot)
        f6 = await self.collect(alice, PackageOpenCellRequest(6, 1).encode())
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 6, 1), f6)
        self.assertEqual(wallets.get_for_account("room_alice").cash, 130)

        # Relogin restores both expanded capacities
        alice[1].close()
        await alice[1].wait_closed()
        _, relogin_frames = await self.connect("room_alice")
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 1, 18), relogin_frames)
        self.assertIn(struct.pack("<BBBB", 0x06, 0x23, 6, 1), relogin_frames)

    async def test_private_world_and_guild_chat_over_tcp(self):
        alice, _ = await self.connect("room_alice")
        bob, _ = await self.connect("room_bob")

        # Private chat C2S 05/04 -> sender gets 05/0b, receiver gets 05/06
        priv_req = ChatPrivateSendRequest(self.bob.char_name, "悄悄话测试").encode()
        sent = await self.collect(alice, priv_req)
        self.assertEqual(len(sent), 1)
        echo = ChatPrivateMessage.decode(sent[0])
        self.assertEqual((echo.command, echo.peer_id, echo.message), (S2C_CHAT_PRIVATE_SENT, self.bob.char_id, "悄悄话测试"))

        bob_in = await self.drain_pending(bob)
        recv_raw = next(f for f in bob_in if f[:2] == b"\x05\x06")
        recv = ChatPrivateMessage.decode(recv_raw)
        self.assertEqual((recv.command, recv.peer_id, recv.peer_name, recv.message),
                         (S2C_CHAT_PRIVATE_RECV, self.alice.char_id, self.alice.char_name, "悄悄话测试"))

        # Offline target returns 05/01 system notice
        await asyncio.sleep(0.28)
        off = await self.collect(alice, ChatPrivateSendRequest("NoSuchHero", "hi").encode())
        self.assertEqual(len(off), 1)
        self.assertIn("私聊", ChatSystemMessage.decode(off[0]).message)

        # World horn (1) crosses different phases (Alice enters PrepareRoom while Bob stays in Hall)
        await self.collect(alice, FRAME_CONN6)
        await self.collect(alice, b"\x04\x1a")
        await asyncio.sleep(0.28)
        # A world broadcast consumes one large horn in the sender's bag.
        with self.gateway.item_service.wallets._connection() as db, db:
            horn_id = db.execute(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES(?,1,0,1004,1,0,0,'test')", (self.alice.char_id,),
            ).lastrowid
        horn = await self.collect(alice, ChatSendRequest(1, "全服大喇叭").encode())
        self.assertEqual(ChatChannelBroadcast.decode(horn[0]).channel, 1)
        self.assertEqual(horn[1:], [struct.pack("<BBI", 6, 3, horn_id)])
        bob_horn = await self.drain_pending(bob)
        self.assertTrue(any(f[:2] == b"\x05\x05" and ChatChannelBroadcast.decode(f).message == "全服大喇叭" for f in bob_horn))

    async def test_mail_attachments_read_and_idempotent_claim(self):
        # Ensure inventory table exists
        inv = InventoryStore(self.gateway.config.account_db)
        wallets = WalletStore(self.gateway.config.account_db)
        self.gateway.mailbox.add_system_mail(
            "room_alice",
            "wave7:gift_mail_1",
            "系统奖励",
            "请查收星星与道具附件",
            stars=500,
            items=((1003, 2, True, 0),),
        )
        alice, _ = await self.connect("room_alice")
        lst = await self.collect(alice, b"\x12\x09")
        title_raw = next(f for f in lst if f[:2] == b"\x12\x06")
        (mail_title,) = MailTitleListProto.decode(title_raw[4:]).mails
        self.assertTrue(mail_title.have_attachment)

        # Read detail (12/02 -> 12/07) contains send_money=500 and MailAllItemDataProto
        det_frames = await self.collect(alice, b"\x12\x02" + mail_title.mail_id.to_bytes(4, "little"))
        det = MailDetailProto.decode(next(f for f in det_frames if f[:2] == b"\x12\x07")[4:])
        self.assertEqual(det.send_money, 500)
        att_items = MailAllItemDataProto.decode(det.all_item_data).item_data
        self.assertEqual(len(att_items), 1)

        # Claim attachment (12/04)
        claim = await self.collect(alice, b"\x12\x04" + mail_title.mail_id.to_bytes(4, "little"))
        self.assertTrue(any(f[:2] == b"\x06\x01" for f in claim))
        self.assertEqual(wallets.get_for_account("room_alice").cash, 500)
        items_after = inv.list_for_account("room_alice")
        self.assertEqual(len(items_after), 1)
        self.assertEqual((items_after[0].item_id, items_after[0].quantity), (1003, 2))
        refreshed_title = MailTitleListProto.decode(next(f for f in claim if f[:2] == b"\x12\x06")[4:]).mails[0]
        self.assertFalse(refreshed_title.have_attachment)

        # Repeated 12/04 claim is idempotent (no double grant!)
        again = await self.collect(alice, b"\x12\x04" + mail_title.mail_id.to_bytes(4, "little"))
        self.assertFalse(any(f[:2] == b"\x06\x01" for f in again))
        self.assertEqual(wallets.get_for_account("room_alice").cash, 500)
        self.assertEqual(len(inv.list_for_account("room_alice")), 1)

    def test_map_mechanisms_secret_passage_catapult_gate_and_bridge(self):
        # 1. Exact native S2C 04/29 wire round-trip
        raw_sp = encode_secret_passage(10001, "Midao_1", dir_flag=1)
        self.assertEqual(raw_sp[:7], struct.pack("<BBIB", 0x04, 0x29, 10001, 1))
        self.assertEqual(raw_sp[7:], b"Midao_1\x00")
        ev = decode_secret_passage(raw_sp)
        self.assertEqual((ev.char_id, ev.dir_flag, ev.shape_name), (10001, 1, "Midao_1"))

        # 2. Battle session with catapult (17005), gate (17007), bridge (18000), well (17011)
        ground = BattleGround.load(
            self.gateway.config.battle_collision_file,
            map_id=1,
            actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE,
        )
        pos = (0.0, float(ground.height_at(0.0, 0.0, 10.0) or 10.0), 0.0)
        objs = (
            WorldNpc(0x52000010, 17005, 1, pos, (0, 0.0, 0, 0, 0), "catapult", 100),
            WorldNpc(0x52000011, 17007, 1, pos, (0, 0.0, 0, 0, 0), "castle_gate", 100),
            WorldNpc(0x52000012, 18000, 1, pos, (0, 0.0, 0, 0, 0), "bridge", 100),
            WorldNpc(0x52000013, 17011, 1, pos, (0, 0.0, 0, 0, 0), "secret_well", 100),
        )
        layout = BattleWorldLayout(501, objs, "WAVE7_MECH_TEST", "0" * 64)
        battle = LocalBattleSession(
            CharacterRecord(10001, "MechHero", 1, 10),
            map_id=501,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            enable_bot=False,
        )
        battle.map_loaded(501)
        battle.scene_ready()

        # Catapult 17005 -> 18B S2C 04/28 with height 18.0
        sp_frames = battle.trigger_spring(0x52000010)
        self.assertEqual(len(sp_frames), 1)
        launch = decode_spring_jump(sp_frames[0])
        self.assertEqual(launch.char_id, 10001)
        self.assertAlmostEqual(launch.height, 18.0, places=3)

        # Reset position next to gate/bridge/well and interact
        battle.main_position = pos
        gate_frames = battle.interact_npc(0x52000011)
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in gate_frames))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in gate_frames))  # replaced with 17009 open gate

        bridge_frames = battle.interact_npc(0x52000012)
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in bridge_frames))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in bridge_frames))  # replaced with 18002 retracted bridge

        well_frames = battle.interact_npc(0x52000013)
        sp_ev = decode_secret_passage(next(f for f in well_frames if f[:2] == b"\x04\x29"))
        self.assertEqual(sp_ev.char_id, 10001)
        self.assertIn(sp_ev.shape_name, ("Line1", "Line2", "Line3", "Line4"))

    async def test_multiplayer_room_join_sync_battle_pvp_and_leave(self):
        alice, _ = await self.connect("room_alice")
        bob, _ = await self.connect("room_bob")

        # Alice creates PrepareRoom and syncs
        await self.collect(alice, FRAME_CONN6)
        await self.collect(alice, b"\x04\x1a")
        room = self.gateway.room_service.registry.list_rooms()[0]

        # Bob enters Hall, sees Alice's room, joins via C2S 0e/02
        hall_frames = await self.collect(bob, b"\x02\x06")
        listing = RoomListResponse.decode(next(f for f in hall_frames if f[:2] == b"\x0e\x06"))
        self.assertEqual(listing.entries[0].room_id, room.room_id)

        # Non-existent room returns S2C 0e/04 code 1
        not_found = await self.collect(bob, EnterRoomRequest(999999).encode())
        self.assertEqual(EnterRoomErrorResponse.decode(not_found[0]).error_code, 1)

        # Bob joins Alice's room
        join_frames = await self.collect(bob, EnterRoomRequest(room.room_id).encode())
        snap = decode_prepare_room(next(f for f in join_frames if f[:2] == b"\x0e\x2a"))
        self.assertEqual({p.player_id for p in snap.players}, {self.alice.char_id, self.bob.char_id})
        spawn_ids = {int.from_bytes(f[2:6], "little") for f in join_frames if f[:2] == b"\x04\x01"}
        self.assertEqual(spawn_ids, {self.alice.char_id, self.bob.char_id})
        await self.collect(bob, b"\x04\x1a")

        # Alice receives 72B S2C 0e/29 (AddRoomPrepareUser) + Bob's 04/01
        alice_pushed = await self.drain_pending(alice)
        add_user = next(f for f in alice_pushed if f[:2] == b"\x0e\x29")
        self.assertEqual(len(add_user), 72)
        self.assertEqual(int.from_bytes(add_user[2:6], "little"), self.bob.char_id)

        # Bob readies (0e/1b), emotes (0e/58), jumps (04/08), moves (04/03) -> Alice receives all 4 broadcasts!
        await self.collect(bob, b"\x0e\x1b")
        await self.collect(bob, b"\x0e\x58")
        await self.collect(bob, b"\x04\x08" + struct.pack("<fffQ", 7.0, 20.0, 16.8, 1000))
        mv = (
            b"\x04\x03"
            + _f24(7.0) + _f24(16.8) + _f24(20.0)
            + _f24(8.0) + _f24(16.8) + _f24(20.0)
            + b"\x00" + struct.pack("<Q", 1001)
        )
        await self.collect(bob, mv)

        alice_sync = await self.drain_pending(alice)
        self.assertIn(struct.pack("<BBI", 0x0E, 0x1F, self.bob.char_id), alice_sync)
        self.assertIn(struct.pack("<BBI", 0x0E, 0x59, self.bob.char_id), alice_sync)
        self.assertTrue(any(f[:2] == b"\x04\x09" and int.from_bytes(f[2:6], "little") == self.bob.char_id for f in alice_sync))
        self.assertTrue(any(f[:2] == b"\x04\x04" and int.from_bytes(f[2:6], "little") == self.bob.char_id for f in alice_sync))

        # Ensure Alice is Blue(1) and Bob is Red(2) for PvP
        await self.collect(bob, ChangeCampRequest(2).encode())
        alice_camp = await self.drain_pending(alice)
        self.assertTrue(any(f[:2] == b"\x0e\x28" for f in alice_camp))

        # Host (Alice) starts battle (0e/17) -> BOTH Alice and Bob receive 0e/31 (BattleStartLoad)!
        start_a = await self.collect(alice, b"\x0e\x17")
        self.assertTrue(any(f[:2] == b"\x0e\x31" for f in start_a))
        start_b = await self.drain_pending(bob)
        self.assertTrue(any(f[:2] == b"\x0e\x31" for f in start_b))

        # Both send BattleMapLoadedAck (0e/37) + SceneSyncAck (04/1a)
        loaded_a = await self.collect(alice, struct.pack("<BBH", 0x0E, 0x37, 501))
        loaded_b = await self.collect(bob, struct.pack("<BBH", 0x0E, 0x37, 501))
        self.assertTrue(any(f[:2] == b"\x0e\x29" and int.from_bytes(f[2:6], "little") == self.bob.char_id for f in loaded_a))
        self.assertTrue(any(f[:2] == b"\x0e\x29" and int.from_bytes(f[2:6], "little") == self.alice.char_id for f in loaded_b))
        await self.collect(alice, b"\x04\x1a")
        await self.collect(bob, b"\x04\x1a")

        # Move Bob right next to Alice's server position and test PvP hit sync!
        alice_sess = next(s for s in self.gateway._sessions.values() if s.selected_character_id == self.alice.char_id)
        bob_sess = next(s for s in self.gateway._sessions.values() if s.selected_character_id == self.bob.char_id)
        apos = alice_sess.battle.main_position
        bob_sess.battle.main_position = (apos[0] + 1.5, apos[1], apos[2])

        atk = SkillReleaseRequest(
            skill_id=2,
            skill_level=1,
            origin_x=apos[0],
            origin_z=apos[2],
            targets=(SkillReleaseTarget(target_id=self.bob.char_id, actor_kind=1),),
        ).encode()
        hit_a = await self.collect(alice, atk)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in hit_a))
        hp_a = next(f for f in hit_a if f[:2] == b"\x07\x02")
        self.assertEqual(struct.unpack_from("<III", hp_a, 2), (self.bob.char_id, 100, 90))
        self.assertEqual(bob_sess.battle.main_hp, 90)

        hit_b = await self.drain_pending(bob)
        self.assertTrue(any(f[:2] == b"\x07\x02" and struct.unpack_from("<III", f, 2) == (self.bob.char_id, 100, 90) for f in hit_b))

        # Bob disconnects -> Alice receives 6B S2C 0e/2e (RemoveRoomUser)
        bob[1].close()
        await bob[1].wait_closed()
        alice_leave = await self.drain_pending(alice, wait=0.25)
        self.assertIn(struct.pack("<BBI", 0x0E, 0x2E, self.bob.char_id), alice_leave)


if __name__ == "__main__":
    unittest.main()
