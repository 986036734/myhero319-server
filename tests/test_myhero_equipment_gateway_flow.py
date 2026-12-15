"""Real TCP: cosmetics, shop/relogin and battle weapon changes share one state."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from server.myhero_gateway import GatewayConfig, MyHeroGateway
from server.myhero_equipment_codec import encode_move_item_request
from server.myhero_inventory_codec import decode_all_items_snapshot
from server.myhero_loadout_codec import ActorEquipSyncCommand, ProfessionSyncCommand
from server.myhero_world_pickup_codec import AddNonCharacterCommand, CarryPickupRequestCommand
from server.myhero_battle_codec import BattleMapLoadedAck
from server.myhero_money_codec import decode_money_snapshot
from tests import test_myhero_shop_flow as shop_fixture
from tests.test_myhero_shop_catalog import SINGLE, CART
from tests.test_myhero_room_codec import FRAME_CONN6

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT/'artifacts/reports/myhero_equipment_root_replay_20261201.json'


class EquipmentGatewayTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = shop_fixture.ShopGatewayTests.asyncSetUp
    asyncTearDown = shop_fixture.ShopGatewayTests.asyncTearDown
    receive = shop_fixture.ShopGatewayTests.receive
    send = shop_fixture.ShopGatewayTests.send
    connect = shop_fixture.ShopGatewayTests.connect
    close_clients = shop_fixture.ShopGatewayTests.close_clients
    assert_ignored = shop_fixture.ShopGatewayTests.assert_ignored

    async def start_gateway(self):
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            postauth_landing='square', persistent_player_data=True,
            shop_catalog=ROOT/'artifacts/runtime/myhero_shop_catalog.v2.json',
            equipment_catalog=CATALOG, experimental_rooms=True,
            experimental_battles=True, experimental_world_pickups=True,
            battle_collision_file=ROOT/'artifacts/runtime/myhero_battle_map1_collision.json',
        ))
        await self.gateway.start()

    async def ready(self, client, account='buyer_alice'):
        return await self.send(client, b'\x04\x1a', len(self.gateway.shop_service.snapshot(account)))

    async def test_equipped_item_survives_purchase_and_server_restart(self):
        client, _ = await self.connect()
        await self.ready(client)
        purchase = await self.send(client, CART, 2)
        head = decode_all_items_snapshot(purchase[0])[0]
        moved, = await self.send(client, encode_move_item_request(head.instance_id, 3, 0))
        self.assertEqual(moved[:2], b'\x06\x09')
        new = await self.send(client, SINGLE, 2)
        item, = decode_all_items_snapshot(new[0])
        self.assertEqual(item.slot, head.slot)
        balance = decode_money_snapshot(new[-1])
        await self.gateway.stop()
        await self.close_clients()
        await self.start_gateway()
        client, login = await self.connect()
        restored, = [decode_all_items_snapshot(p) for p in login if p[:2] == b'\x06\x02']
        by_id = {i.instance_id: i for i in restored}
        self.assertEqual((by_id[head.instance_id].bag_type, by_id[head.instance_id].slot), (3, 0))
        self.assertEqual((by_id[item.instance_id].bag_type, by_id[item.instance_id].slot), (1, 0))
        self.assertEqual(decode_money_snapshot(login[-1]), balance)
        await self.ready(client)
        unequip, = await self.send(client, encode_move_item_request(head.instance_id, 1, 4))
        self.assertEqual(unequip[-2:], b'\x01\x04')
        self.assertEqual(self.gateway.equipment_service.snapshot('buyer_alice').equipped_by_pos, {})

    async def test_head_survives_prepare_battle_and_repeated_weapon_pickup(self):
        client, _ = await self.connect()
        await self.ready(client)
        purchase = await self.send(client, CART, 2)
        head = decode_all_items_snapshot(purchase[0])[0]
        await self.send(client, encode_move_item_request(head.instance_id, 3, 0))
        prepare = await self.send(client, FRAME_CONN6, 6)
        equip, = [ActorEquipSyncCommand.decode(p) for p in prepare if p[:2] == b'\x04\x24']
        self.assertEqual({i.equip_pos:i.item_base_id for i in equip.items}, {0:10054})
        await self.ready(client)
        self.assertEqual(await self.send(client, b'\x0e\x17'), [b'\x0e\x31'])
        battle_frames = await self.send(client, BattleMapLoadedAck(501).encode(), 13)
        own = [ActorEquipSyncCommand.decode(p) for p in battle_frames if p[:2] == b'\x04\x24'][0]
        self.assertEqual({i.equip_pos:i.item_base_id for i in own.items}, {0:10054,129:11,130:20})
        weapons = {AddNonCharacterCommand.decode(p).item_base_id:AddNonCharacterCommand.decode(p).obj_id
                   for p in battle_frames if p[:2] == b'\x04\x18'}
        battle = self.gateway.last_game_session.battle
        battle.now_ms = lambda: 10000
        battle.bot.alive = False
        await self.send(client, b'\x04\x1a', 0)
        axe = await self.send(client, CarryPickupRequestCommand(weapons[10]).encode(), 7)
        self.assertEqual(ProfessionSyncCommand.decode(axe[2]).profession_id, 2)
        own = ActorEquipSyncCommand.decode(axe[3])
        self.assertEqual({i.equip_pos:i.item_base_id for i in own.items}, {0:10054,129:10})
        change = await self.send(client, encode_move_item_request(head.instance_id, 1, 0), 2)
        self.assertEqual([p[:2] for p in change], [b'\x06\x09', b'\x04\x24'])
        self.assertEqual({i.equip_pos:i.item_base_id for i in ActorEquipSyncCommand.decode(change[1]).items}, {129:10})
        self.assertEqual(battle.main_loadout.profession_id, 2)
        put_back = await self.send(client, encode_move_item_request(head.instance_id, 3, 0), 2)
        self.assertEqual([p[:2] for p in put_back], [b'\x06\x09', b'\x04\x24'])
        sword = await self.send(client, CarryPickupRequestCommand(weapons[11]).encode(), 8)
        self.assertEqual({i.equip_pos:i.item_base_id for i in ActorEquipSyncCommand.decode(sword[3]).items}, {0:10054,129:11,130:20})
        self.assertEqual(battle.main_loadout.profession_id, 3)

    async def test_unready_and_other_character_items_are_not_equipped(self):
        alice, _ = await self.connect()
        purchase = await self.send(alice, CART, 2)
        head = decode_all_items_snapshot(purchase[0])[0]
        request = encode_move_item_request(head.instance_id, 3, 0)
        await self.assert_ignored(alice, request)  # Scene ACK is mandatory.
        bob, _ = await self.connect('buyer_bob')
        await self.ready(bob, 'buyer_bob')
        await self.assert_ignored(bob, request)
        self.assertEqual(self.gateway.equipment_service.snapshot('buyer_alice').equipped_by_pos, {})
        self.assertEqual(self.gateway.equipment_service.snapshot('buyer_bob').equipped_by_pos, {})


class EquipmentScriptImportTests(unittest.TestCase):
    def test_absolute_entrypoint_dependency_can_import_outside_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            code = ('import sys;sys.path.insert(0,'+repr(str(ROOT/'server'))+');'
                    'from myhero_equipment_service import EquipmentService;print("ok")')
            result = subprocess.run([sys.executable,'-B','-c',code],cwd=directory,
                capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), 'ok')


if __name__ == '__main__':
    unittest.main()
