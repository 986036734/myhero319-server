"""Tests for the MyHero shop notice codec (family ``0x06`` cmd ``0x2f``)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_shop_notice_codec import (  # noqa: E402
    ANCHOR_CALLEE_RAISE_HEX,
    ANCHOR_HANDLER_HEX,
    ANCHOR_TABLE_NAME,
    COMMAND,
    FAMILY,
    FRAME_LENGTH,
    HANDLED_CHANNELS,
    SHOP_REFUSALS,
    VERIFIED_MESSAGES,
    ShopNoticeCodecError,
    ShopNoticeFrame,
    ShopNoticeUnavailable,
    assert_sendable_text,
    decode_shop_notice,
    encode_shop_notice,
    encode_system_message_notice,
)


class CodecConstantsTest(unittest.TestCase):
    def test_frame_is_five_bytes(self) -> None:
        self.assertEqual(FRAME_LENGTH, 5)
        self.assertEqual(FAMILY, 0x06)
        self.assertEqual(COMMAND, 0x2F)

    def test_handler_anchor_reads_offsets_two_three_four(self) -> None:
        anchor = bytes.fromhex(ANCHOR_HANDLER_HEX)
        self.assertEqual(anchor[:5], bytes.fromhex("e8d450fbff"))
        self.assertIn(bytes.fromhex("0fb74b03"), anchor)  # movzx ecx, word [ebx+3]
        self.assertIn(bytes.fromhex("0fb65302"), anchor)  # movzx edx, byte [ebx+2]
        self.assertEqual(anchor[-5:], bytes.fromhex("e9fe040000"))  # jmp 0x1008352e

    def test_callee_raises_event_0x46a_with_no_payload(self) -> None:
        self.assertEqual(bytes.fromhex(ANCHOR_CALLEE_RAISE_HEX), bytes.fromhex("686a0400008bc8ffd2"))
        self.assertEqual(ANCHOR_TABLE_NAME, "tableItemBase")
        self.assertEqual(len(ANCHOR_TABLE_NAME), 13)  # push 0xd at 0x1003d795

    def test_only_channels_with_a_branch_are_closed(self) -> None:
        self.assertEqual(HANDLED_CHANNELS, (1, 3))


class EncodeTest(unittest.TestCase):
    def test_frame_layout(self) -> None:
        self.assertEqual(encode_shop_notice(1, 10054), bytes.fromhex("062f01" + "4627"))
        self.assertEqual(encode_shop_notice(3, 1), bytes.fromhex("062f03" + "0100"))

    def test_item_base_id_is_little_endian(self) -> None:
        frame = encode_shop_notice(3, 0x1234)
        self.assertEqual(frame, bytes([0x06, 0x2F, 0x03, 0x34, 0x12]))

    def test_unhandled_channel_refused(self) -> None:
        for channel in (0, 2, 4, 0xFF):
            with self.assertRaises(ShopNoticeUnavailable):
                encode_shop_notice(channel, 10054)

    def test_item_base_id_bounds(self) -> None:
        self.assertEqual(len(encode_shop_notice(1, 1)), 5)
        self.assertEqual(len(encode_shop_notice(1, 0xFFFF)), 5)
        for bad in (0, -1, 0x10000):
            with self.assertRaises(ShopNoticeCodecError):
                encode_shop_notice(1, bad)

    def test_non_int_fields_refused(self) -> None:
        with self.assertRaises(ShopNoticeCodecError):
            encode_shop_notice(1, "10054")  # type: ignore[arg-type]
        with self.assertRaises(ShopNoticeCodecError):
            encode_shop_notice(True, 10054)  # type: ignore[arg-type]


class DecodeTest(unittest.TestCase):
    def test_roundtrip(self) -> None:
        for channel in HANDLED_CHANNELS:
            for item_base_id in (1, 2, 10054, 0xFFFF):
                frame = encode_shop_notice(channel, item_base_id)
                decoded = decode_shop_notice(frame)
                self.assertEqual(decoded, ShopNoticeFrame(channel, item_base_id))
                self.assertEqual(decoded.to_bytes(), frame)

    def test_length_is_strict(self) -> None:
        frame = encode_shop_notice(1, 10054)
        for bad in (frame + b"\x00", frame[:-1], b"", frame + frame):
            with self.assertRaises(ShopNoticeCodecError):
                decode_shop_notice(bad)

    def test_wrong_family_or_command(self) -> None:
        with self.assertRaises(ShopNoticeCodecError):
            decode_shop_notice(bytes.fromhex("071b01" + "5603"))
        with self.assertRaises(ShopNoticeCodecError):
            decode_shop_notice(bytes.fromhex("061b015603"))

    def test_unhandled_channel_refused_on_decode(self) -> None:
        with self.assertRaises(ShopNoticeUnavailable):
            decode_shop_notice(bytes.fromhex("062f02" + "5603"))

    def test_null_item_base_id_refused(self) -> None:
        with self.assertRaises(ShopNoticeCodecError):
            decode_shop_notice(bytes.fromhex("062f01" + "0000"))

    def test_non_bytes_refused(self) -> None:
        with self.assertRaises(ShopNoticeCodecError):
            decode_shop_notice("062f015603")  # type: ignore[arg-type]


class MessageTableTest(unittest.TestCase):
    def test_verified_rows_are_param_free(self) -> None:
        for message in VERIFIED_MESSAGES.values():
            self.assertFalse(message.is_parametrized, message.text)
            assert_sendable_text(message.text)

    def test_known_texts(self) -> None:
        self.assertEqual(VERIFIED_MESSAGES[54].text, "您的包裹空间不足，请及时清理。")
        self.assertEqual(VERIFIED_MESSAGES[54].show_position, "2;3")
        self.assertEqual(VERIFIED_MESSAGES[30].show_position, "2;3")
        self.assertEqual(VERIFIED_MESSAGES[198].text.strip(), "购物车已满!")

    def test_success_text_is_never_used_as_a_refusal(self) -> None:
        for refusal in SHOP_REFUSALS.values():
            self.assertNotEqual(refusal["message_id"], 187)
            self.assertNotIn("成功", str(refusal["verified_text"] or ""))

    def test_no_refusal_claims_a_closed_message_id(self) -> None:
        for kind, refusal in SHOP_REFUSALS.items():
            self.assertIsNone(refusal["message_id"], kind)
            self.assertTrue(refusal["reason"])

    def test_parametrized_text_is_refused(self) -> None:
        with self.assertRaises(ShopNoticeCodecError):
            assert_sendable_text("恭喜您获得了<p1>")
        with self.assertRaises(ShopNoticeCodecError):
            assert_sendable_text("我完成了%s任务，获得了%d经验")
        self.assertTrue(VERIFIED_MESSAGES[54].is_parametrized is False)


class MessageChannelTest(unittest.TestCase):
    def test_system_message_ids_are_refused(self) -> None:
        for message_id in (30, 54, 75, 198):
            with self.assertRaises(ShopNoticeUnavailable):
                encode_system_message_notice(message_id)
            with self.assertRaises(ShopNoticeUnavailable):
                encode_system_message_notice(VERIFIED_MESSAGES[message_id])

    def test_refusal_explains_table_mismatch(self) -> None:
        with self.assertRaises(ShopNoticeUnavailable) as ctx:
            encode_system_message_notice(54)
        self.assertIn(ANCHOR_TABLE_NAME, str(ctx.exception))

    def test_no_purchase_acknowledgement_is_produced(self) -> None:
        # 06 1b / 06 1c are the ignored tail; nothing here may look like an ack.
        frame = encode_shop_notice(1, 10054)
        self.assertNotIn(frame[:2], (b"\x06\x1b", b"\x06\x1c"))


if __name__ == "__main__":
    unittest.main()
