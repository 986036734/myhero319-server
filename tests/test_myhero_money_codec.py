"""Unit tests for server.myhero_money_codec and real EngineCore.dll anchors."""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_money_codec import (
    CMD_SET_BIND,
    CMD_SET_CASH,
    CMD_SET_UNBIND,
    CMD_SNAPSHOT,
    MAX_WIRE_U32,
    MONEY_FAMILY,
    MONEY_SNAPSHOT_LENGTH,
    SAFE_DISPLAY_MAX_INT32,
    SINGLE_MONEY_LENGTH,
    MoneyCodecError,
    MoneySnapshot,
    SingleMoneyUpdate,
    decode_money_snapshot,
    decode_single_money,
    encode_money_snapshot,
    encode_single_money,
)
from server.myhero_wallets import WalletBalance
from tools.recover_myhero_money_protocol import (
    EXPECTED_DLL_SHA256,
    build_report,
)
from tools.recover_myhero_prepare_room import DEFAULT_DLL, PeImage


class MoneySnapshotCodecTests(unittest.TestCase):
    def test_snapshot_wire_order_prevents_cash_unbind_swap(self) -> None:
        # Distinct values ensure unbind@+2, bind@+6, cash@+10 cannot be transposed.
        cash = 10_001
        bind = 111_546
        unbind = 120_002

        raw = encode_money_snapshot(cash=cash, bind=bind, unbind=unbind)
        self.assertEqual(len(raw), 14)
        self.assertEqual(len(raw), MONEY_SNAPSHOT_LENGTH)
        self.assertEqual(raw[0], 0x15)
        self.assertEqual(raw[1], 0x03)

        expected = (
            b"\x15\x03"
            + struct.pack("<I", unbind)
            + struct.pack("<I", bind)
            + struct.pack("<I", cash)
        )
        self.assertEqual(raw, expected)
        self.assertEqual(struct.unpack_from("<I", raw, 2)[0], unbind)
        self.assertEqual(struct.unpack_from("<I", raw, 6)[0], bind)
        self.assertEqual(struct.unpack_from("<I", raw, 10)[0], cash)

        decoded = decode_money_snapshot(raw)
        self.assertEqual(decoded, MoneySnapshot(cash=cash, bind=bind, unbind=unbind))
        self.assertEqual(decoded.cash, cash)
        self.assertEqual(decoded.bind, bind)
        self.assertEqual(decoded.unbind, unbind)

    def test_snapshot_wire_order_hex_sentinels(self) -> None:
        raw = encode_money_snapshot(
            cash=0x11223344,
            bind=0x55667788,
            unbind=0x99AABBCC,
        )
        self.assertEqual(
            raw.hex(),
            "1503" "ccbbaa99" "88776655" "44332211",
        )
        decoded = decode_money_snapshot(raw)
        self.assertEqual(decoded.unbind, 0x99AABBCC)
        self.assertEqual(decoded.bind, 0x55667788)
        self.assertEqual(decoded.cash, 0x11223344)

    def test_snapshot_roundtrip_boundaries_including_full_u32(self) -> None:
        cases = [
            (0, 0, 0),
            (1, 2, 3),
            (SAFE_DISPLAY_MAX_INT32, SAFE_DISPLAY_MAX_INT32 - 1, 0),
            (0x80000000, 0x80000001, 0xFFFFFFFF),
            (MAX_WIRE_U32, MAX_WIRE_U32, MAX_WIRE_U32),
        ]
        for cash, bind, unbind in cases:
            raw = encode_money_snapshot(cash=cash, bind=bind, unbind=unbind)
            self.assertEqual(len(raw), 14)
            snap = decode_money_snapshot(raw)
            self.assertEqual(snap, MoneySnapshot(cash=cash, bind=bind, unbind=unbind))

    def test_encode_money_snapshot_requires_keyword_arguments(self) -> None:
        with self.assertRaises(TypeError):
            encode_money_snapshot(1, 2, 3)  # type: ignore[misc]

    def test_snapshot_is_frozen_and_validated(self) -> None:
        snap = MoneySnapshot(cash=10, bind=20, unbind=30)
        with self.assertRaises(FrozenInstanceError):
            snap.cash = 99  # type: ignore[misc]

        self.assertEqual(
            snap.to_dict(),
            {
                "family": MONEY_FAMILY,
                "command": CMD_SNAPSHOT,
                "cash": 10,
                "bind": 20,
                "unbind": 30,
            },
        )

    def test_wallet_balance_compatibility(self) -> None:
        wallet = WalletBalance(char_id=7, cash=500, bind=25, unbind=3)
        raw = encode_money_snapshot(
            cash=wallet.cash,
            bind=wallet.bind,
            unbind=wallet.unbind,
        )
        snap = decode_money_snapshot(raw)
        self.assertEqual((snap.cash, snap.bind, snap.unbind), (500, 25, 3))

    def test_rejects_bool_negative_overflow_and_non_int(self) -> None:
        bad_values: list[object] = [
            True,
            False,
            -1,
            -2147483648,
            0x100000000,
            1 << 64,
            1.5,
            "100",
            None,
        ]
        for bad in bad_values:
            with self.subTest(field="cash", bad=bad):
                with self.assertRaises(MoneyCodecError):
                    encode_money_snapshot(cash=bad, bind=0, unbind=0)  # type: ignore[arg-type]
                with self.assertRaises(MoneyCodecError):
                    MoneySnapshot(cash=bad, bind=0, unbind=0)  # type: ignore[arg-type]
            with self.subTest(field="bind", bad=bad):
                with self.assertRaises(MoneyCodecError):
                    encode_money_snapshot(cash=0, bind=bad, unbind=0)  # type: ignore[arg-type]
                with self.assertRaises(MoneyCodecError):
                    MoneySnapshot(cash=0, bind=bad, unbind=0)  # type: ignore[arg-type]
            with self.subTest(field="unbind", bad=bad):
                with self.assertRaises(MoneyCodecError):
                    encode_money_snapshot(cash=0, bind=0, unbind=bad)  # type: ignore[arg-type]
                with self.assertRaises(MoneyCodecError):
                    MoneySnapshot(cash=0, bind=0, unbind=bad)  # type: ignore[arg-type]

    def test_error_is_value_error_subclass(self) -> None:
        self.assertTrue(issubclass(MoneyCodecError, ValueError))

    def test_decode_snapshot_strict_length_and_header(self) -> None:
        valid = encode_money_snapshot(cash=1, bind=2, unbind=3)

        # Accepts bytearray and memoryview of exact 14B 15 03
        self.assertEqual(
            decode_money_snapshot(bytearray(valid)),
            MoneySnapshot(cash=1, bind=2, unbind=3),
        )
        self.assertEqual(
            decode_money_snapshot(memoryview(valid)),  # type: ignore[arg-type]
            MoneySnapshot(cash=1, bind=2, unbind=3),
        )

        bad_frames: list[object] = [
            b"",
            b"\x15\x03",
            valid[:-1],  # 13B
            valid + b"\x00",  # 15B
            b"\x14\x03" + valid[2:],  # wrong family
            b"\x15\x00" + valid[2:],  # cmd 0 with 14B
            b"\x15\x01" + valid[2:],  # cmd 1 with 14B
            b"\x15\x02" + valid[2:],  # cmd 2 with 14B
            b"\x15\x04" + valid[2:],  # cmd 4
            b"\x15\x05" + valid[2:],  # cmd 5
            b"\x15\x06" + valid[2:],  # cmd 6
            b"\x15\xff" + valid[2:],  # unknown cmd
            "1503000000000000000000000000",  # str not bytes
            None,
            12345,
        ]
        for bad in bad_frames:
            with self.subTest(bad=bad):
                with self.assertRaises(MoneyCodecError):
                    decode_money_snapshot(bad)  # type: ignore[arg-type]


class SingleCurrencyMoneyCodecTests(unittest.TestCase):
    def test_closed_6b_single_currency_roundtrip(self) -> None:
        cases = [
            ("unbind", CMD_SET_UNBIND, 0x12345678),
            ("bind", CMD_SET_BIND, 0x9ABCDEF0),
            ("cash", CMD_SET_CASH, MAX_WIRE_U32),
            ("cash", CMD_SET_CASH, 0),
        ]
        for currency, expected_cmd, amount in cases:
            raw = encode_single_money(currency, amount)
            self.assertEqual(len(raw), SINGLE_MONEY_LENGTH)
            self.assertEqual(raw[0], MONEY_FAMILY)
            self.assertEqual(raw[1], expected_cmd)
            self.assertEqual(struct.unpack_from("<I", raw, 2)[0], amount)
            parsed = decode_single_money(raw)
            self.assertEqual(
                parsed,
                SingleMoneyUpdate(currency=currency, amount=amount, command=expected_cmd),
            )

    def test_single_currency_rejects_unclosed_and_invalid(self) -> None:
        for bad_currency in ("gold", "diamond", "", None, 0):
            with self.assertRaises(MoneyCodecError):
                encode_single_money(bad_currency, 10)  # type: ignore[arg-type]

        for bad_amount in (True, False, -1, 0x100000000, "10"):
            with self.assertRaises(MoneyCodecError):
                encode_single_money("cash", bad_amount)  # type: ignore[arg-type]

        for bad_frame in (
            b"\x15\x00\x00\x00\x00",  # 5B
            b"\x15\x00\x00\x00\x00\x00\x00",  # 7B
            b"\x14\x00\x00\x00\x00\x00",  # wrong family
            b"\x15\x03\x00\x00\x00\x00",  # snapshot cmd in single decoder
            b"\x15\x04\x01\x00\x00\x00",  # cmd 4 not closed
            b"\x15\x05\x01\x00\x00\x00",  # cmd 5 not closed
            b"\x15\x06\x01\x00\x00\x00",  # cmd 6 not closed
        ):
            with self.assertRaises(MoneyCodecError):
                decode_single_money(bad_frame)

        # Mismatched currency/command on dataclass directly
        with self.assertRaises(MoneyCodecError):
            SingleMoneyUpdate(currency="cash", amount=1, command=CMD_SET_UNBIND)


@unittest.skipUnless(DEFAULT_DLL.is_file(), "legacy EngineCore.dll not present")
class RealEngineCoreMoneyAnchorTests(unittest.TestCase):
    def test_dll_sha256_and_full_static_audit(self) -> None:
        actual_sha = hashlib.sha256(DEFAULT_DLL.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, EXPECTED_DLL_SHA256)

        report = build_report(DEFAULT_DLL)
        self.assertTrue(report["all_checks_passed"], msg=report["anchor_summary"])
        self.assertEqual(report["anchor_summary"]["failed"], 0)
        self.assertEqual(report["string_summary"]["failed"], 0)
        self.assertEqual(report["gamepro_vtable_audit"]["count"], 8)
        self.assertTrue(report["gamepro_vtable_audit"]["all_share_0x100835e0"])
        self.assertTrue(report["codec_cross_check"]["ok"])

    def test_codec_matches_dll_cmd3_offsets_and_signed_ui_risk_anchors(self) -> None:
        pe = PeImage(DEFAULT_DLL)

        # cmd 3 handler at 0x100836ac:
        #   0x100836ad: mov edi, [esi+0x02] -> [singleton+0x00] -> push 0x553 (unbind)
        #   0x100836cb: mov edi, [esi+0x06] -> [singleton+0x04] -> push 0x554 (bind)
        #   0x100836ea: mov esi, [esi+0x0a] -> [singleton+0x08] -> push 0x555 (cash)
        self.assertEqual(pe.read(0x100836AD, 3), bytes.fromhex("8b7e02"))
        self.assertEqual(pe.read(0x100836C4, 5), bytes.fromhex("6853050000"))
        self.assertEqual(pe.read(0x100836CB, 3), bytes.fromhex("8b7e06"))
        self.assertEqual(pe.read(0x100836E3, 5), bytes.fromhex("6854050000"))
        self.assertEqual(pe.read(0x100836EA, 3), bytes.fromhex("8b760a"))
        self.assertEqual(pe.read(0x10083702, 5), bytes.fromhex("6855050000"))

        # Verify event names bound to 0x553 / 0x554 / 0x555
        self.assertEqual(pe.cstring(0x10865C20), b"ege_Money_Refresh_Unbind")
        self.assertEqual(pe.cstring(0x10865C3C), b"ege_Money_Refresh_Bind")
        self.assertEqual(pe.cstring(0x10865C54), b"ege_Money_Refresh_Cash")

        # Verify both signed-32-bit UI risks: UTF-16LE "%d" and GetMoney "fild"
        self.assertEqual(pe.wstring(0x1086DDD0), "EventParm = { m_nIntValue=%d; };")
        self.assertEqual(pe.read(0x10084E11, 4), bytes.fromhex("db442404"))

        # Confirm wire offsets from the DLL bytes directly match encode_money_snapshot
        unbind_off = pe.read(0x100836AD, 3)[2]
        bind_off = pe.read(0x100836CB, 3)[2]
        cash_off = pe.read(0x100836EA, 3)[2]
        payload = encode_money_snapshot(cash=333, bind=222, unbind=111)
        self.assertEqual(struct.unpack_from("<I", payload, unbind_off)[0], 111)
        self.assertEqual(struct.unpack_from("<I", payload, bind_off)[0], 222)
        self.assertEqual(struct.unpack_from("<I", payload, cash_off)[0], 333)


if __name__ == "__main__":
    unittest.main()
