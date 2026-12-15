"""Unit tests for server.myhero_shop_codec and the real shop protocol anchors."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_shop_codec import (
    CART_LINE_SIZE,
    CMD_CART_PURCHASE,
    Currency,
    HEADER_SIZE,
    SHOP_FAMILY,
    CartLine,
    CartPurchase,
    PriceOption,
    ShopCodecError,
    ShopItemRow,
    ShopItemTable,
    decode_cart_purchase,
    encode_cart_purchase,
    is_client_handled_s2c,
    parse_price_field,
    preserve_unknown_frame,
    quote_cart_purchase,
)

#: Real captures, see artifacts/reports/deepseek_shop_protocol_20261128.json.
CAPTURE_EMPTY = bytes.fromhex("061b010000")
CAPTURE_ONE = bytes.fromhex("061b0101000201030100803a090002")
CAPTURE_FOUR = bytes.fromhex(
    "061b0104000001010100803a0900020002010100803a09000200"
    "04010100803a0900020003010100803a090002"
)

ARCHIVE = ROOT / "artifacts/myhero_experimental_repack_6426_v3"


def sample_row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "ID": 1,
        "firstPageID": 0,
        "secondPageID": 1,
        "pos": 1,
        "itemBaseID": 10054,
        "price": "2-500-604800;2-750-1296000;2-1000-2592000",
        "needBind": 1,
        "strIconCover": "",
    }
    row.update(overrides)
    return row


class CartWireTests(unittest.TestCase):
    def test_real_captures_decode_and_reencode_exactly(self) -> None:
        for raw in (CAPTURE_EMPTY, CAPTURE_ONE, CAPTURE_FOUR):
            with self.subTest(hex=raw.hex()):
                purchase = decode_cart_purchase(raw)
                self.assertEqual(encode_cart_purchase(purchase.lines), raw)
                self.assertEqual(
                    len(raw), HEADER_SIZE + CART_LINE_SIZE * len(purchase.lines)
                )

    def test_four_line_capture_preserves_cart_order(self) -> None:
        purchase = decode_cart_purchase(CAPTURE_FOUR)
        self.assertEqual(
            [line.second_page_id for line in purchase.lines], [1, 2, 4, 3]
        )
        self.assertTrue(all(line.first_page_id == 0 for line in purchase.lines))
        self.assertTrue(all(line.pos == 1 for line in purchase.lines))
        self.assertTrue(all(line.count == 1 for line in purchase.lines))
        self.assertTrue(all(line.currency == Currency.UNBIND for line in purchase.lines))

    def test_single_line_capture_fields(self) -> None:
        line = decode_cart_purchase(CAPTURE_ONE).lines[0]
        self.assertEqual(line.offer_key, (2, 1, 3))
        self.assertEqual(line.count, 1)
        self.assertEqual(line.duration_seconds, 604800)
        self.assertEqual(line.currency, Currency.UNBIND)

    def test_empty_cart_has_no_lines(self) -> None:
        purchase = decode_cart_purchase(CAPTURE_EMPTY)
        self.assertEqual(purchase.operation, 1)
        self.assertEqual(purchase.lines, ())
        self.assertEqual(encode_cart_purchase([]), CAPTURE_EMPTY)

    def test_direct_purchase_operation_02_live_capture(self) -> None:
        raw = bytes.fromhex("061b02010001010501000000000002")
        purchase = decode_cart_purchase(raw)
        self.assertEqual(purchase.operation, 2)
        self.assertEqual(purchase.lines, (CartLine(1, 1, 5, 1, 0, 2),))
        self.assertEqual(encode_cart_purchase(purchase.lines, operation=2), raw)

    def test_decoder_rejects_frame_level_corruption(self) -> None:
        cases = {
            "wrong family": bytes.fromhex("071b010000"),
            "wrong command": bytes.fromhex("061c010000"),
            "unknown operation": bytes.fromhex("061b030000"),
            "truncated header": bytes.fromhex("061b0100"),
            "count exceeds payload": bytes.fromhex("061b0102000201"),
            "extra trailing bytes": CAPTURE_EMPTY + b"\x00",
            "short line": CAPTURE_ONE[:-1],
            "not bytes": "061b010000",
        }
        for label, payload in cases.items():
            with self.subTest(label):
                with self.assertRaises(ShopCodecError):
                    decode_cart_purchase(payload)  # type: ignore[arg-type]

    def test_cart_line_validation(self) -> None:
        with self.assertRaises(ShopCodecError):
            CartLine(0, 1, 1, 0, 604800, 2)
        with self.assertRaises(ShopCodecError):
            CartLine(0, 1, 1, 1, 604800, 0)
        with self.assertRaises(ShopCodecError):
            CartLine(0, 1, 1, 1, 604800, 4)
        with self.assertRaises(ShopCodecError):
            CartLine(256, 1, 1, 1, 604800, 2)
        with self.assertRaises(ShopCodecError):
            CartLine(0, 1, 1, 1, -1, 2)
        with self.assertRaises(ShopCodecError):
            CartLine(0, 1, 1, True, 604800, 2)
        line = CartLine(0, 1, 1, 1, 604800, 2)
        self.assertEqual(line.offer_key, (0, 1, 1))
        self.assertEqual(line.to_dict()["currency_name"], "unbind")
        self.assertEqual(CartLine(0, 1, 1, 1, 604800, 3).to_dict()["currency_name"], "cash")
        self.assertEqual((Currency.BIND, Currency.UNBIND, Currency.CASH), (1, 2, 3))

    def test_purchase_and_codec_constants(self) -> None:
        self.assertEqual(SHOP_FAMILY, 0x06)
        self.assertEqual(CMD_CART_PURCHASE, 0x1B)
        self.assertEqual(HEADER_SIZE, 5)
        self.assertEqual(CART_LINE_SIZE, 10)
        self.assertEqual(
            decode_cart_purchase(CAPTURE_ONE).to_dict()["family"], SHOP_FAMILY
        )

    def test_encode_rejects_non_line_members(self) -> None:
        with self.assertRaises(ShopCodecError):
            encode_cart_purchase([object()])  # type: ignore[list-item]
        with self.assertRaises(ShopCodecError):
            encode_cart_purchase([], operation=0x03)
        with self.assertRaises(ShopCodecError):
            CartPurchase(operation=1, lines=(object(),))  # type: ignore[arg-type]
        with self.assertRaises(ShopCodecError):
            CartPurchase(operation=0x03, lines=())


class ShopTableTests(unittest.TestCase):
    def test_price_field_parses_real_strings(self) -> None:
        options = parse_price_field("2-500-604800;2-750-1296000;2-1000-2592000")
        self.assertEqual(len(options), 3)
        self.assertEqual(options[0], PriceOption(currency=2, price=500, duration_seconds=604800))
        self.assertEqual(options[-1].price, 1000)
        permanent = parse_price_field("2-200-0")
        self.assertEqual(permanent[0].duration_seconds, 0)

    def test_price_field_rejects_garbage(self) -> None:
        for text in ("", "2-500", "2-500-604800-1", "a-b-c", " ; ; "):
            with self.subTest(text=text):
                with self.assertRaises(ShopCodecError):
                    parse_price_field(text)
        with self.assertRaises(ShopCodecError):
            parse_price_field(None)  # type: ignore[arg-type]

    def test_table_scopes_to_one_shop(self) -> None:
        rows = [
            sample_row(ID=1, firstPageID=1, secondPageID=1, pos=1, itemBaseID=2007),
            sample_row(ID=2, firstPageID=1, secondPageID=1, pos=1, itemBaseID=1003),
        ]
        main = ShopItemTable.from_tblx_rows(rows, shop_id=1)
        self.assertEqual(len(main), 1)
        self.assertEqual(main.get(1, 1, 1).item_base_id, 2007)
        self.assertEqual(main.shop_id, 1)
        second = ShopItemTable.from_tblx_rows(rows, shop_id=2)
        self.assertEqual(second.get(1, 1, 1).item_base_id, 1003)

    def test_table_rejects_duplicates_inside_one_shop(self) -> None:
        rows = [sample_row(), sample_row()]
        with self.assertRaises(ShopCodecError):
            ShopItemTable.from_tblx_rows(rows)

    def test_table_rejects_unknown_offer_and_empty_scope(self) -> None:
        table = ShopItemTable.from_tblx_rows([sample_row()])
        with self.assertRaises(ShopCodecError):
            table.get(9, 9, 9)
        with self.assertRaises(ShopCodecError):
            ShopItemTable.from_tblx_rows([sample_row()], shop_id=7)

    def test_row_option_lookup_is_strict(self) -> None:
        row = ShopItemRow.from_table_row(sample_row())
        option = row.option_for(currency=2, duration_seconds=1296000)
        self.assertEqual(option.price, 750)
        with self.assertRaises(ShopCodecError):
            row.option_for(currency=0, duration_seconds=1296000)
        with self.assertRaises(ShopCodecError):
            row.option_for(currency=2, duration_seconds=42)

    def test_row_requires_known_columns(self) -> None:
        row = sample_row()
        row.pop("price")
        with self.assertRaises(ShopCodecError):
            ShopItemRow.from_table_row(row)


class QuoteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.table = ShopItemTable.from_tblx_rows(
            [
                sample_row(),  # (0, 1, 1) item 10054 price 500
                sample_row(secondPageID=2, itemBaseID=10053, price="2-600-604800"),
                sample_row(firstPageID=2, secondPageID=1, pos=3, itemBaseID=18006, price="2-300-604800"),
            ]
        )

    def test_quote_uses_table_price_and_item_id(self) -> None:
        quote = quote_cart_purchase(decode_cart_purchase(CAPTURE_ONE), self.table)
        self.assertEqual(len(quote.lines), 1)
        quoted = quote.lines[0]
        self.assertEqual(quoted.item_id, 18006)
        self.assertEqual(quoted.unit_price, 300)
        self.assertEqual(quoted.total_price, 300)
        self.assertEqual(quoted.currency, Currency.UNBIND)
        self.assertTrue(quoted.row.need_bind == 1)

    def test_quote_totals_per_currency_and_quantity(self) -> None:
        lines = (
            CartLine(0, 1, 1, 2, 604800, 2),
            CartLine(0, 2, 1, 1, 604800, 2),
        )
        quote = quote_cart_purchase(CartPurchase(operation=1, lines=lines), self.table)
        self.assertEqual(quote.total_by_currency, {2: 2 * 500 + 600})
        self.assertEqual(quote.to_dict()["total_by_currency"], {"unbind": 1600})

    def test_quote_rejects_unlisted_duration_and_currency(self) -> None:
        purchase = CartPurchase(operation=1, lines=(CartLine(0, 1, 1, 1, 42, 2),))
        with self.assertRaises(ShopCodecError):
            quote_cart_purchase(purchase, self.table)
        purchase = CartPurchase(operation=1, lines=(CartLine(0, 1, 1, 1, 604800, 3),))
        with self.assertRaises(ShopCodecError):
            quote_cart_purchase(purchase, self.table)

    def test_quote_rejects_duplicate_offer_in_one_cart(self) -> None:
        purchase = CartPurchase(
            operation=1,
            lines=(
                CartLine(0, 1, 1, 1, 604800, 2),
                CartLine(0, 1, 1, 2, 604800, 2),
            ),
        )
        with self.assertRaises(ShopCodecError):
            quote_cart_purchase(purchase, self.table)

    def test_quote_rejects_wrong_types(self) -> None:
        with self.assertRaises(ShopCodecError):
            quote_cart_purchase(None, self.table)  # type: ignore[arg-type]
        with self.assertRaises(ShopCodecError):
            quote_cart_purchase(decode_cart_purchase(CAPTURE_ONE), None)  # type: ignore[arg-type]


class ClientFeedbackTests(unittest.TestCase):
    def test_client_ignores_family6_1b_and_1c(self) -> None:
        self.assertFalse(is_client_handled_s2c(0x1B))
        self.assertFalse(is_client_handled_s2c(0x1C))
        self.assertTrue(is_client_handled_s2c(0x01))
        self.assertTrue(is_client_handled_s2c(0x23))

    def test_unknown_frames_are_preserved_verbatim(self) -> None:
        raw = bytes.fromhex("061e0100deadbeef")
        self.assertEqual(preserve_unknown_frame(raw), raw)
        with self.assertRaises(ShopCodecError):
            preserve_unknown_frame("nope")  # type: ignore[arg-type]


@unittest.skipUnless(ARCHIVE.is_dir(), "v3 resource archive not available")
class RealTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tools.probe_myhero_scene_assets import PairedArchive
        from tools.recover_myhero_level_cap import parse_tblx_rows

        archive = PairedArchive(ARCHIVE / "Resource.data", ARCHIVE / "Data.index.txt")
        try:
            hit = archive.read_by_name("ShopItem.tbl32")
        finally:
            archive.close()
        if hit is None:  # pragma: no cover - archive always ships the table
            raise AssertionError("ShopItem.tbl32 missing")
        cls.rows = parse_tblx_rows(hit[2])["rows"]
        cls.table = ShopItemTable.from_tblx_rows(cls.rows)

    def test_table_shape(self) -> None:
        self.assertEqual(len(self.rows), 158)
        self.assertEqual(len(self.table), 145)
        self.assertEqual(self.table.shop_id, 1)

    def test_captured_offers_resolve_to_real_items(self) -> None:
        quote = quote_cart_purchase(decode_cart_purchase(CAPTURE_FOUR), self.table)
        self.assertEqual(
            [(quoted.line.second_page_id, quoted.item_id, quoted.unit_price) for quoted in quote.lines],
            [(1, 10054, 500), (2, 10053, 600), (4, 10055, 400), (3, 10056, 400)],
        )
        self.assertEqual(quote.total_by_currency, {2: 1900})

    def test_single_capture_is_a_real_seven_day_offer(self) -> None:
        quoted = quote_cart_purchase(decode_cart_purchase(CAPTURE_ONE), self.table).lines[0]
        self.assertEqual(quoted.item_id, 18006)
        self.assertEqual(quoted.unit_price, 300)
        self.assertEqual(quoted.duration_seconds, 604800)
        self.assertEqual(quoted.row.offer_key, (2, 1, 3))

    def test_cross_shop_collision_is_real(self) -> None:
        keys = {(row["firstPageID"], row["secondPageID"], row["pos"]) for row in self.rows}
        self.assertEqual(len(self.rows), 158)
        self.assertEqual(len(keys), 153)  # 5 offers collide between shop 1 and shop 2
        self.assertEqual(len(self.table), 145)
        other = ShopItemTable.from_tblx_rows(self.rows, shop_id=2)
        self.assertEqual(len(other), 13)
        # (1, 1, 1) exists in both shops with different items
        self.assertNotEqual(
            self.table.get(1, 1, 1).item_base_id, other.get(1, 1, 1).item_base_id
        )


if __name__ == "__main__":
    unittest.main()
