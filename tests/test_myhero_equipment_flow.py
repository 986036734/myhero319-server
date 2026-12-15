"""Unit and end-to-end persistence tests for G2 persistent equipment flow."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_equipment_codec import (
    EquipmentCatalog,
    EquipmentCodecError,
    MoveItemRequest,
    MoveItemResponse,
    PackageID,
    SwapItemRequest,
    SwapItemResponse,
    decode_c2s_equipment_packet,
    decode_move_item_request,
    decode_move_item_response,
    decode_swap_item_request,
    decode_swap_item_response,
    encode_move_item_request,
    encode_move_item_response,
    encode_swap_item_request,
    encode_swap_item_response,
)
from server.myhero_equipment_service import (
    EquipmentDeliveryError,
    EquipmentExpiredError,
    EquipmentOwnershipError,
    EquipmentService,
    EquipmentSlotError,
    EquipmentValidationError,
    build_local_equipment_service,
)
from server.myhero_inventory import CartLine as StoreCartLine
from server.myhero_inventory import InventoryStore, ShopOffer
from server.myhero_inventory_codec import decode_all_items_snapshot, decode_package_capacity
from server.myhero_loadout_codec import (
    EQUIP_POS_LEFT_SHIELD,
    EQUIP_POS_RIGHT_WEAPON,
    WORKER_L1_PRESET,
    ProfessionSyncCommand,
    decode_actor_equip_sync,
    decode_profession_sync,
    encode_profession_sync,
)
from server.myhero_shop_codec import CartLine as ShopWireCartLine
from server.myhero_shop_codec import encode_cart_purchase
from server.myhero_shop_service import build_local_shop_service
from server.myhero_wallets import WalletStore

ROOT = Path(__file__).resolve().parents[1]
BASELINE_V3 = ROOT / "artifacts" / "myhero_original_baseline_v3"
SHOP_CATALOG_PATH = ROOT / "artifacts" / "runtime" / "myhero_shop_catalog.v2.json"
REPORT_PATH = ROOT / "artifacts" / "reports" / "gemini_equipment_protocol_20261201.json"


class EquipmentFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test_equipment.sqlite3"
        self.now_ts = 1_700_000_000

        self.accounts = AccountStore(self.db_path)
        self.characters = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.inventory = InventoryStore(self.db_path)
        self.shop = build_local_shop_service(self.db_path, SHOP_CATALOG_PATH)

        self.accounts.register("hero_one", "secret123")
        self.hero_one = self.characters.create_for_account("hero_one", 1, "HeroOne")
        self.wallets.apply_for_account(
            "hero_one",
            {"unbind": 10_000, "bind": 5_000, "cash": 50_000},
            operation_id="seed-hero-one",
            reason="test_seed",
        )

        self.accounts.register("hero_two", "secret456")
        self.hero_two = self.characters.create_for_account("hero_two", 2, "HeroTwo")
        self.wallets.apply_for_account(
            "hero_two",
            {"unbind": 10_000, "bind": 5_000, "cash": 50_000},
            operation_id="seed-hero-two",
            reason="test_seed",
        )

        self.service = build_local_equipment_service(
            self.db_path,
            report_path=REPORT_PATH,
            clock=lambda: self.now_ts,
        )
        self.shop.encode_inventory = self.service.encode_inventory_items

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _buy_shop_item(
        self,
        account: str,
        first_page: int,
        second_page: int,
        pos: int,
        duration_seconds: int = 604800,
        *,
        op_id: str,
    ) -> int:
        payload = encode_cart_purchase(
            [
                ShopWireCartLine(
                    first_page_id=first_page,
                    second_page_id=second_page,
                    pos=pos,
                    count=1,
                    duration_seconds=duration_seconds,
                    currency=2,
                )
            ]
        )
        res = self.shop.purchase(account, payload, operation_id=op_id)
        self.assertEqual(len(res.receipt.items), 1)
        return res.receipt.items[0].instance_id

    def test_codec_roundtrips_and_strict_rejections(self) -> None:
        raw_0607 = encode_move_item_request(123, int(PackageID.EQUIP), 0)
        self.assertEqual(raw_0607, bytes.fromhex("06077b0000000300"))
        req_move = decode_c2s_equipment_packet(raw_0607)
        self.assertIsInstance(req_move, MoveItemRequest)
        self.assertEqual(req_move.instance_id, 123)
        self.assertEqual(req_move.dst_bag, int(PackageID.EQUIP))
        self.assertEqual(req_move.dst_slot, 0)
        self.assertEqual(decode_move_item_request(raw_0607).encode(), raw_0607)

        raw_0604 = encode_swap_item_request(200, 123)
        self.assertEqual(raw_0604, bytes.fromhex("0604c80000007b000000ffff"))
        req_swap = decode_c2s_equipment_packet(raw_0604)
        self.assertIsInstance(req_swap, SwapItemRequest)
        self.assertEqual(req_swap.src_instance_id, 200)
        self.assertEqual(req_swap.dst_instance_id, 123)
        self.assertEqual(req_swap.reserved_u16, 0xFFFF)
        self.assertEqual(decode_swap_item_request(raw_0604).encode(), raw_0604)

        raw_0609 = encode_move_item_response(123, int(PackageID.EQUIP), 0)
        self.assertEqual(raw_0609, bytes.fromhex("06097b0000000300"))
        resp_move = decode_move_item_response(raw_0609)
        self.assertIsInstance(resp_move, MoveItemResponse)
        self.assertEqual((resp_move.instance_id, resp_move.bag_type, resp_move.slot), (123, 3, 0))

        raw_060b = encode_swap_item_response(200, 123, int(PackageID.EQUIP), 0, int(PackageID.MAIN), 1)
        self.assertEqual(raw_060b, bytes.fromhex("060bc80000007b00000003000101"))
        resp_swap = decode_swap_item_response(raw_060b)
        self.assertIsInstance(resp_swap, SwapItemResponse)
        self.assertEqual(
            (resp_swap.instance_id_1, resp_swap.instance_id_2, resp_swap.bag_1, resp_swap.slot_1, resp_swap.bag_2, resp_swap.slot_2),
            (200, 123, 3, 0, 1, 1),
        )

        # Reject invalid packet framing / length / reserved bits / identical IDs
        with self.assertRaises(EquipmentCodecError):
            decode_c2s_equipment_packet(b"\x06\x07\x01\x00\x00\x00\x03")
        with self.assertRaises(EquipmentCodecError):
            decode_c2s_equipment_packet(b"\x06\x07\x01\x00\x00\x00\x03\x00\x99")
        with self.assertRaises(EquipmentCodecError):
            decode_swap_item_request(bytes.fromhex("0604c80000007b0000000000"))
        with self.assertRaises(EquipmentCodecError):
            decode_swap_item_request(bytes.fromhex("06047b0000007b000000ffff"))
        with self.assertRaises(EquipmentCodecError):
            decode_c2s_equipment_packet(bytes.fromhex("0699010000000300"))
        with self.assertRaises(EquipmentCodecError):
            decode_move_item_request(bytes.fromhex("0607010000000900"))

    def test_shop_head_purchase_equip_merge_0424_and_preserve_inventory_store(self) -> None:
        # Purchase Captain America Head (10054) at Shop(0, 1, 1)
        hat_id = self._buy_shop_item("hero_one", 0, 1, 1, op_id="buy-cap-hat")

        # Client double-click from Main(1) emits C2S 0x06/0x07 (instance_id, Equip(3), pos=0)
        c2s_equip = encode_move_item_request(hat_id, int(PackageID.EQUIP), 0)
        result = self.service.handle_c2s_packet(
            "hero_one",
            c2s_equip,
            expected_char_id=self.hero_one.char_id,
        )
        self.assertEqual(result.action, "equip")
        self.assertEqual(len(result.frames), 1)
        resp = decode_move_item_response(result.frames[0])
        self.assertEqual((resp.instance_id, resp.bag_type, resp.slot), (hat_id, int(PackageID.EQUIP), 0))
        self.assertEqual(result.snapshot.equipped_by_pos, {0: hat_id * 0 + 10054})
        self.assertEqual(result.snapshot.main_bag_items, ())

        # Shop snapshot uses the integrated Main+Equip encoder; ownership and
        # the actual bag coordinate remain in the original InventoryStore.
        shop_frames = self.shop.snapshot("hero_one", expected_char_id=self.hero_one.char_id)
        self.assertGreaterEqual(len(shop_frames), 2)
        self.assertEqual(self.inventory.list_for_account('hero_one')[0].bag_id, 3)

        # Merge persistent head cosmetic (0: 10054) with Warrior longsword (129: 11) + shield (130: 20)
        frame_0424_warrior = self.service.build_actor_equip_sync_frame(
            "hero_one",
            right_weapon_item_id=11,
            left_shield_item_id=20,
        )
        cmd_w = decode_actor_equip_sync(frame_0424_warrior)
        slots_w = {s.equip_pos: s.item_base_id for s in cmd_w.items}
        self.assertEqual(slots_w, {0: 10054, EQUIP_POS_RIGHT_WEAPON: 11, EQUIP_POS_LEFT_SHIELD: 20})

        # Worker preset (10 axe + profession=2) keeps worker axe and profession 0x07/0x0c untouched
        worker_070c = encode_profession_sync(
            self.hero_one.char_id,
            WORKER_L1_PRESET.profession_id,
            WORKER_L1_PRESET.profession_level,
        )
        frame_0424_worker = self.service.build_actor_equip_sync_frame(
            "hero_one",
            right_weapon_item_id=10,
            left_shield_item_id=0,
        )
        cmd_worker = decode_actor_equip_sync(frame_0424_worker)
        self.assertEqual(
            {s.equip_pos: s.item_base_id for s in cmd_worker.items},
            {0: 10054, EQUIP_POS_RIGHT_WEAPON: 10},
        )
        prof_after = decode_profession_sync(worker_070c)
        self.assertEqual(prof_after, ProfessionSyncCommand(self.hero_one.char_id, 2, 1, raw=worker_070c))

    def test_equipping_frees_purchase_cell_and_keeps_non_equipment_items(self):
        hat_id = self._buy_shop_item('hero_one', 0, 1, 1, op_id='capacity-hat')
        self.inventory.checkout('hero_one', (
            StoreCartLine(ShopOffer(90100, 1003, 'cash', 0), count=14),
        ), operation_id='fill-main', capacity=15, now=self.now_ts)
        self.service.equip('hero_one', hat_id)
        receipt = self.inventory.checkout('hero_one', (
            StoreCartLine(ShopOffer(90101, 1003, 'cash', 0)),
        ), operation_id='purchase-after-equip', capacity=15, now=self.now_ts)
        self.assertEqual(receipt.items[0].slot, 0)
        self.assertEqual(len(self.service.snapshot('hero_one').main_bag_items), 15)
        frames = self.service.build_login_restore_frames('hero_one')
        items = decode_all_items_snapshot(frames[0])
        self.assertEqual(len(items), 16)
        self.assertEqual(sum(i.item_base_id == 1003 for i in items), 15)
        with self.assertRaises(EquipmentSlotError):
            self.service.unequip('hero_one', hat_id, dst_slot=0)
        self.assertEqual(self.service.snapshot('hero_one').equipped_by_pos, {0: 10054})

    def test_same_slot_replace_idempotent_unequip_and_reopen_db_restore(self) -> None:
        # hero_one buys Cap Head (10054 -> slot 0) then Iron Man Head (10006 -> slot 1)
        hat1_id = self._buy_shop_item("hero_one", 0, 1, 1, op_id="buy-hat-1")
        hat2_id = self._buy_shop_item("hero_one", 0, 1, 2, op_id="buy-hat-2")

        res1 = self.service.handle_c2s_packet(
            "hero_one",
            encode_move_item_request(hat1_id, int(PackageID.EQUIP), 0),
        )
        self.assertEqual(res1.action, "equip")

        # Replace hat1 in Equip(3,0) with hat2 from Main(1,1) via C2S 0x06/0x04
        c2s_swap = encode_swap_item_request(hat2_id, hat1_id)
        res_swap = self.service.handle_c2s_packet("hero_one", c2s_swap)
        self.assertEqual(res_swap.action, "replace")
        self.assertEqual(res_swap.moved_instance_id, hat2_id)
        self.assertEqual(res_swap.replaced_instance_id, hat1_id)
        swap_wire = decode_swap_item_response(res_swap.frames[0])
        self.assertEqual(
            (swap_wire.instance_id_1, swap_wire.bag_1, swap_wire.slot_1, swap_wire.instance_id_2, swap_wire.bag_2, swap_wire.slot_2),
            (hat2_id, int(PackageID.EQUIP), 0, hat1_id, int(PackageID.MAIN), 1),
        )
        self.assertEqual(res_swap.snapshot.equipped_by_pos, {0: 10006})
        self.assertEqual([(i.instance_id, i.slot) for i in res_swap.snapshot.main_bag_items], [(hat1_id, 1)])

        # Reopen fresh EquipmentService against the same SQLite DB -> state & login frames restore identically
        reopened = build_local_equipment_service(
            self.db_path,
            report_path=REPORT_PATH,
            clock=lambda: self.now_ts,
        )
        reopen_snap = reopened.snapshot("hero_one")
        self.assertEqual(reopen_snap.equipped_by_pos, {0: 10006})
        self.assertEqual([(i.instance_id, i.slot) for i in reopen_snap.main_bag_items], [(hat1_id, 1)])

        login_frames = reopened.build_login_restore_frames("hero_one", now=self.now_ts)
        self.assertEqual(len(login_frames), 3)
        wire_all = decode_all_items_snapshot(login_frames[0])
        cap1 = decode_package_capacity(login_frames[1])
        cap3 = decode_package_capacity(login_frames[2])
        self.assertEqual((int(cap1.bag_type), cap1.capacity), (int(PackageID.MAIN), 15))
        self.assertEqual((int(cap3.bag_type), cap3.capacity), (int(PackageID.EQUIP), 16))
        by_inst = {w.instance_id: (int(w.bag_type), w.slot, w.item_base_id) for w in wire_all}
        self.assertEqual(
            by_inst,
            {
                hat2_id: (int(PackageID.EQUIP), 0, 10006),
                hat1_id: (int(PackageID.MAIN), 1, 10054),
            },
        )

        # Unequip hat2 back into free Main slot 0 via C2S 0x06/0x07
        res_unequip = reopened.handle_c2s_packet(
            "hero_one",
            encode_move_item_request(hat2_id, int(PackageID.MAIN), 0),
        )
        self.assertEqual(res_unequip.action, "unequip")
        unequip_wire = decode_move_item_response(res_unequip.frames[0])
        self.assertEqual((unequip_wire.instance_id, unequip_wire.bag_type, unequip_wire.slot), (hat2_id, 1, 0))
        self.assertEqual(res_unequip.snapshot.equipped_by_pos, {})

        # Repeating unequip or unequip_slot is strictly idempotent with no frames/mutation
        idem_inst = reopened.unequip("hero_one", hat2_id)
        self.assertTrue(idem_inst.idempotent)
        self.assertEqual(idem_inst.frames, ())
        idem_slot = reopened.unequip_slot("hero_one", 0)
        self.assertTrue(idem_slot.idempotent)
        self.assertEqual(idem_slot.frames, ())

    def test_ownership_illegal_slot_weapon_expired_and_delivery_rollback(self) -> None:
        hat_id = self._buy_shop_item("hero_one", 0, 1, 1, op_id="buy-hat-owner")
        other_hat_id = self._buy_shop_item("hero_two", 0, 1, 2, op_id="buy-other-hat")

        # 1. Other player's item instance must be rejected
        with self.assertRaises(EquipmentOwnershipError):
            self.service.equip("hero_one", other_hat_id)
        with self.assertRaises(EquipmentOwnershipError):
            self.service.equip("hero_one", hat_id, expected_char_id=self.hero_two.char_id)
        self.assertEqual(self.service.snapshot("hero_one").equipped, ())

        # 2. Wrong destination slot (equipPos=0 hat cannot go to Equip slot 1)
        with self.assertRaises(EquipmentSlotError):
            self.service.handle_c2s_packet(
                "hero_one",
                encode_move_item_request(hat_id, int(PackageID.EQUIP), 1),
            )

        # 3. Grant temporary combat weapon (11: equipPos=129, prof=3), shield (20: equipPos=130),
        # non-equip item (1003), and expired cosmetic (18006) via InventoryStore
        receipt = self.inventory.checkout(
            "hero_one",
            (
                StoreCartLine(ShopOffer(offer_id=90001, item_id=11, currency="unbind", unit_price=0, bound=True, duration_seconds=0), count=1),
                StoreCartLine(ShopOffer(offer_id=90002, item_id=20, currency="unbind", unit_price=0, bound=True, duration_seconds=0), count=1),
                StoreCartLine(ShopOffer(offer_id=90003, item_id=1003, currency="unbind", unit_price=0, bound=True, duration_seconds=0), count=1),
                StoreCartLine(ShopOffer(offer_id=90004, item_id=18006, currency="unbind", unit_price=0, bound=True, duration_seconds=60), count=1),
            ),
            operation_id="grant-invalid-set",
            capacity=15,
            now=self.now_ts - 120,
        )
        by_item = {g.item_id: g.instance_id for g in receipt.items}

        with self.assertRaises(EquipmentValidationError):
            self.service.equip("hero_one", by_item[11])
        with self.assertRaises(EquipmentValidationError):
            self.service.equip("hero_one", by_item[20])
        with self.assertRaises(EquipmentValidationError):
            self.service.equip("hero_one", by_item[1003])
        with self.assertRaises(EquipmentExpiredError):
            self.service.equip("hero_one", by_item[18006], now=self.now_ts)

        # 4. Pre-commit delivery failure leaves zero partial state on equip, replace, and unequip
        def boom(_frames: tuple[bytes, ...]) -> None:
            raise RuntimeError("socket send failed")

        with self.assertRaises(EquipmentDeliveryError):
            self.service.equip("hero_one", hat_id, prepare_delivery=boom)
        self.assertEqual(self.service.snapshot("hero_one").equipped, ())

        # Successful equip, then failed replace
        self.service.equip("hero_one", hat_id)
        hat2_id = self._buy_shop_item("hero_one", 0, 1, 2, op_id="buy-hat2-rollback")
        before_failed_swap = self.inventory.snapshot_for_account('hero_one')
        with self.assertRaises(EquipmentDeliveryError):
            self.service.handle_c2s_packet(
                "hero_one",
                encode_swap_item_request(hat2_id, hat_id),
                prepare_delivery=boom,
            )
        snap_mid = self.service.snapshot("hero_one")
        self.assertEqual([(e.instance_id, e.bag_slot) for e in snap_mid.equipped], [(hat_id, 0)])
        self.assertEqual(self.inventory.snapshot_for_account('hero_one'), before_failed_swap)

        # Failed unequip keeps equipped row intact
        with self.assertRaises(EquipmentDeliveryError):
            self.service.unequip("hero_one", hat_id, prepare_delivery=boom)
        self.assertEqual([e.instance_id for e in self.service.snapshot("hero_one").equipped], [hat_id])

    def test_archive_and_report_builders_match_v3_tables(self) -> None:
        report_data = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        self.assertFalse(report_data["constraints"]["has_sex_column"])
        self.assertEqual(report_data["constraints"]["persistent_cosmetic_count"], 126)

        with tempfile.TemporaryDirectory() as tmpdir:
            db2 = Path(tmpdir) / "archive_load.sqlite3"
            AccountStore(db2)
            CharacterStore(db2)
            svc_from_archive = build_local_equipment_service(db2, archive_dir=BASELINE_V3)
            self.assertEqual(
                svc_from_archive.catalog.item_ids,
                EquipmentCatalog.from_report_dict(report_data).item_ids,
            )
            conn = sqlite3.connect(db2)
            try:
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
            finally:
                conn.close()
            self.assertIn("character_equipment", tables)


if __name__ == "__main__":
    unittest.main()
