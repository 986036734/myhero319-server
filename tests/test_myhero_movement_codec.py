"""Unit tests for server/myhero_movement_codec.py and static movement protocol verification."""

from __future__ import annotations

import struct
import unittest
from pathlib import Path

from server.myhero_movement_codec import (
    C2S_JUMP_MOVE_LENGTH,
    C2S_MOVE_LENGTH,
    CMD_C2S_JUMP_MOVE,
    CMD_C2S_MOVE,
    CMD_S2C_JUMP_MOVE,
    CMD_S2C_MOVE,
    MOVEMENT_FAMILY,
    S2C_JUMP_MOVE_LENGTH,
    S2C_MOVE_LENGTH,
    MovementCodecError,
    MovementRequest,
    decode_fixed24,
    decode_movement_request,
    decode_movement_response,
    decode_yaw_radians,
    encode_fixed24_client,
    encode_movement_response,
    encode_yaw_u8_client,
)

ROOT = Path(__file__).resolve().parent.parent
DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.floor_spawn.stderr.log"

# Three real 29B C2S 04/03 frames captured on conn 6 in myhero_gateway.floor_spawn.stderr.log:
SAMPLE_MOVE_INITIAL_HEX = "04030700001300c21400000700001300c218007f80224b3722a2010000"
SAMPLE_MOVE_PROMPT_HEX = "04030800331300c21800cc0800331300c21d004c800cba3722a2010000"
SAMPLE_STOP_HEX = "04030600191300c21400000600191300c214000040f14b3722a2010000"


class TestFixed24AndYawSemantics(unittest.TestCase):
    def test_fixed24_positive_values(self) -> None:
        self.assertEqual(decode_fixed24(bytes.fromhex("070000")), 7.0)
        self.assertEqual(decode_fixed24(bytes.fromhex("1300c2")), 19.0 + 0xC2 / 256.0)
        self.assertEqual(encode_fixed24_client(7.0), bytes.fromhex("070000"))
        self.assertEqual(encode_fixed24_client(19.7578125), bytes.fromhex("1300c2"))

    def test_fixed24_negative_sign_magnitude_fraction_not_twos_complement(self) -> None:
        # Proven from 0x10046740 (test ax,ax; jle -> i16 - frac/256) and
        # 0x100467f2 (remainder * -256.0 -> u8):
        # -6.796875 = (-6) - 204/256 -> bytes fa ff cc.
        # A naive i16 + u8/256 decoder would wrongly yield -5.203125.
        raw_neg = bytes.fromhex("faffcc")
        self.assertEqual(encode_fixed24_client(-6.796875), raw_neg)
        self.assertEqual(decode_fixed24(raw_neg), -6.796875)
        self.assertNotAlmostEqual(decode_fixed24(raw_neg), -6.0 + 204 / 256.0)

        # -1.5 = (-1) - 128/256 -> ff ff 80
        self.assertEqual(encode_fixed24_client(-1.5), bytes.fromhex("ffff80"))
        self.assertEqual(decode_fixed24(bytes.fromhex("ffff80")), -1.5)

        # -0.5 = (0) - 128/256 -> 00 00 80
        self.assertEqual(encode_fixed24_client(-0.5), bytes.fromhex("000080"))
        self.assertEqual(decode_fixed24(bytes.fromhex("000080")), -0.5)

        # Exact zero
        self.assertEqual(encode_fixed24_client(0.0), bytes.fromhex("000000"))
        self.assertEqual(decode_fixed24(bytes.fromhex("000000")), 0.0)

    def test_fixed24_sub_unit_positive_client_quirk(self) -> None:
        # Client writer 0x100467a0 encodes +0.5 as (0, 0x80), while reader 0x10046740
        # branches on i16 <= 0 (jle) and reads (0, 0x80) as -0.5.
        encoded = encode_fixed24_client(0.5)
        self.assertEqual(encoded, bytes.fromhex("000080"))
        self.assertEqual(decode_fixed24(encoded), -0.5)

    def test_fixed24_validation(self) -> None:
        with self.assertRaises(MovementCodecError):
            decode_fixed24(b"\x01\x02")
        with self.assertRaises(MovementCodecError):
            encode_fixed24_client(float("nan"))
        with self.assertRaises(MovementCodecError):
            encode_fixed24_client(True)  # type: ignore[arg-type]
        with self.assertRaises(MovementCodecError):
            encode_fixed24_client(40000.0)

    def test_yaw_roundtrip(self) -> None:
        self.assertAlmostEqual(decode_yaw_radians(0x80), 0.0, places=6)
        self.assertAlmostEqual(decode_yaw_radians(0x00), -3.1415927410125732, places=6)
        self.assertEqual(encode_yaw_u8_client(0.0), 0x80)
        with self.assertRaises(MovementCodecError):
            decode_yaw_radians(256)
        with self.assertRaises(MovementCodecError):
            decode_yaw_radians(True)  # type: ignore[arg-type]


class TestRealFixture0403To0404(unittest.TestCase):
    def test_prompt_reference_move_fixture_and_s2c_char_id_insertion(self) -> None:
        c2s = bytes.fromhex(SAMPLE_MOVE_PROMPT_HEX)
        self.assertEqual(len(c2s), C2S_MOVE_LENGTH)

        req = decode_movement_request(c2s)
        self.assertEqual(req.command, CMD_C2S_MOVE)
        self.assertEqual(req.start_position, (8.0 + 0x33 / 256.0, 19.0 + 0xC2 / 256.0, 24.0 + 0xCC / 256.0))
        self.assertEqual(req.target_position, (8.0 + 0x33 / 256.0, 19.0 + 0xC2 / 256.0, 29.0 + 0x4C / 256.0))
        self.assertEqual(req.yaw, 0x80)
        self.assertEqual(req.timestamp_ms, 1795870407180)
        self.assertIsNone(req.vertical_velocity)
        self.assertEqual(req.raw_payload, c2s)
        self.assertFalse(req.is_stop)
        self.assertFalse(req.is_jump)

        # Insert non-trivial little-endian char_id to verify byte order explicitly.
        char_id = 0x12345678
        s2c = encode_movement_response(req, char_id=char_id)
        self.assertEqual(len(s2c), S2C_MOVE_LENGTH)
        self.assertEqual(s2c[0:2], b"\x04\x04")
        self.assertEqual(s2c[2:6], bytes.fromhex("78563412"))
        # Raw body (coordinates + yaw + u64 timestamp) preserved byte-for-byte.
        self.assertEqual(s2c[6:], c2s[2:])

        resp = decode_movement_response(s2c)
        self.assertEqual(resp.command, CMD_S2C_MOVE)
        self.assertEqual(resp.char_id, char_id)
        self.assertEqual(resp.start_position, req.start_position)
        self.assertEqual(resp.target_position, req.target_position)
        self.assertEqual(resp.yaw, req.yaw)
        self.assertEqual(resp.timestamp_ms, req.timestamp_ms)
        self.assertIsNone(resp.vertical_velocity)

    def test_initial_move_and_stop_fixtures(self) -> None:
        move_raw = bytes.fromhex(SAMPLE_MOVE_INITIAL_HEX)
        move_req = decode_movement_request(move_raw)
        self.assertEqual(move_req.start_position, (7.0, 19.7578125, 20.0))
        self.assertEqual(move_req.target_position, (7.0, 19.7578125, 24.49609375))
        self.assertFalse(move_req.is_stop)

        stop_raw = bytes.fromhex(SAMPLE_STOP_HEX)
        stop_req = decode_movement_request(stop_raw)
        self.assertTrue(stop_req.is_stop)
        self.assertEqual(stop_req.start_position, stop_req.target_position)
        self.assertEqual(stop_req.yaw, 0x40)
        self.assertEqual(stop_req.timestamp_ms, 1795870378993)

        s2c_stop = encode_movement_response(stop_req, char_id=1)
        self.assertEqual(s2c_stop[:6], bytes.fromhex("040401000000"))
        self.assertEqual(s2c_stop[6:], stop_raw[2:])

    def test_raw_body_yaw_and_all_u64_timestamps_preserved_verbatim(self) -> None:
        # Includes (0, 0x80) sub-unit bytes, negative coords, yaw 0xff, and max u64 timestamp.
        body = (
            bytes.fromhex("000080")
            + bytes.fromhex("faffcc")
            + bytes.fromhex("ffff80")
            + bytes.fromhex("000001")
            + bytes.fromhex("fefffe")
            + bytes.fromhex("000000")
            + bytes([0xFF])
            + struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)
        )
        c2s = bytes((MOVEMENT_FAMILY, CMD_C2S_MOVE)) + body
        req = decode_movement_request(c2s)
        self.assertEqual(req.timestamp_ms, 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(req.yaw, 0xFF)
        s2c = encode_movement_response(req, char_id=0xFFFFFFFF)
        self.assertEqual(s2c, b"\x04\x04\xff\xff\xff\xff" + body)

        # Zero u64 timestamp is also preserved by codec without mutation.
        body_zero_ts = body[:-8] + b"\x00" * 8
        req_zero = decode_movement_request(b"\x04\x03" + body_zero_ts)
        self.assertEqual(req_zero.timestamp_ms, 0)
        self.assertEqual(encode_movement_response(req_zero, char_id=42)[6:], body_zero_ts)


class TestJumpMove042cTo042d(unittest.TestCase):
    def test_042c_decode_and_042d_encode_roundtrip(self) -> None:
        start = encode_fixed24_client(7.0) + encode_fixed24_client(19.7578125) + encode_fixed24_client(20.0)
        vy = encode_fixed24_client(12.5)
        target = encode_fixed24_client(-6.796875) + encode_fixed24_client(19.7578125) + encode_fixed24_client(24.5)
        yaw = bytes([0xC0])
        ts_bytes = struct.pack("<Q", 1795870500123)
        c2s = bytes((MOVEMENT_FAMILY, CMD_C2S_JUMP_MOVE)) + start + vy + target + yaw + ts_bytes
        self.assertEqual(len(c2s), C2S_JUMP_MOVE_LENGTH)

        req = decode_movement_request(c2s)
        self.assertEqual(req.command, CMD_C2S_JUMP_MOVE)
        self.assertTrue(req.is_jump)
        self.assertEqual(req.start_position, (7.0, 19.7578125, 20.0))
        self.assertEqual(req.vertical_velocity, 12.5)
        self.assertEqual(req.target_position, (-6.796875, 19.7578125, 24.5))
        self.assertEqual(req.yaw, 0xC0)
        self.assertEqual(req.timestamp_ms, 1795870500123)

        s2c = encode_movement_response(req, char_id=0x01020304)
        self.assertEqual(len(s2c), S2C_JUMP_MOVE_LENGTH)
        self.assertEqual(s2c[:6], bytes.fromhex("042d04030201"))
        self.assertEqual(s2c[6:], c2s[2:])

        resp = decode_movement_response(s2c)
        self.assertEqual(resp.command, CMD_S2C_JUMP_MOVE)
        self.assertTrue(resp.is_jump)
        self.assertEqual(resp.char_id, 0x01020304)
        self.assertEqual(resp.vertical_velocity, 12.5)
        self.assertEqual(resp.target_position, (-6.796875, 19.7578125, 24.5))
        self.assertEqual(resp.yaw, 0xC0)
        self.assertEqual(resp.timestamp_ms, 1795870500123)


class TestBoundaryAndValidationErrors(unittest.TestCase):
    def test_request_length_and_opcode_rejection(self) -> None:
        valid_0403 = bytes.fromhex(SAMPLE_MOVE_PROMPT_HEX)
        valid_042c = b"\x04\x2c" + b"\x00" * 30
        invalid_frames = [
            b"",
            b"\x04",
            b"\x0e\x03" + valid_0403[2:],  # wrong family
            b"\x04\x01" + b"\x00" * 37,  # 04/01 spawn is not a C2S movement request
            b"\x04\x04" + b"\x00" * 31,  # S2C opcode rejected as C2S request
            b"\x04\x2d" + b"\x00" * 34,  # S2C opcode rejected as C2S request
            b"\x04\x99" + b"\x00" * 27,  # unsupported command
            valid_0403[:-1],  # 28B short
            valid_0403 + b"\x00",  # 30B long
            valid_042c[:-1],  # 31B short
            valid_042c + b"\x00",  # 33B long
        ]
        for frame in invalid_frames:
            with self.subTest(hex=frame.hex(), length=len(frame)):
                with self.assertRaises(MovementCodecError):
                    decode_movement_request(frame)

    def test_char_id_strict_validation_and_bool_rejection(self) -> None:
        req = decode_movement_request(bytes.fromhex(SAMPLE_MOVE_PROMPT_HEX))
        for bad_id in (0, -1, 0x1_0000_0000, True, False, "1", 1.0, None):
            with self.subTest(char_id=bad_id):
                with self.assertRaises(MovementCodecError):
                    encode_movement_response(req, char_id=bad_id)  # type: ignore[arg-type]

    def test_encode_rejects_corrupted_or_unclosed_request_objects(self) -> None:
        # Fabricated MovementRequest with unsupported cmd or mismatched raw_payload
        bad_req_cmd = MovementRequest(
            command=0x01,
            start_position=(0.0, 0.0, 0.0),
            target_position=(0.0, 0.0, 0.0),
            yaw=0,
            timestamp_ms=1,
            vertical_velocity=None,
            raw_payload=b"\x04\x01" + b"\x00" * 27,
        )
        with self.assertRaises(MovementCodecError):
            encode_movement_response(bad_req_cmd, char_id=1)

        bad_req_len = MovementRequest(
            command=CMD_C2S_MOVE,
            start_position=(0.0, 0.0, 0.0),
            target_position=(0.0, 0.0, 0.0),
            yaw=0,
            timestamp_ms=1,
            vertical_velocity=None,
            raw_payload=b"\x04\x03" + b"\x00" * 10,
        )
        with self.assertRaises(MovementCodecError):
            encode_movement_response(bad_req_len, char_id=1)

    def test_decode_response_rejects_wrong_length_or_opcode(self) -> None:
        for bad in (b"", b"\x04\x03" + b"\x00" * 31, b"\x04\x04" + b"\x00" * 30, b"\x04\x2d" + b"\x00" * 35):
            with self.subTest(hex=bad.hex(), length=len(bad)):
                with self.assertRaises(MovementCodecError):
                    decode_movement_response(bad)


@unittest.skipUnless(DLL.exists(), "legacy EngineCore.dll not present")
class TestStaticBinaryAndLogVerification(unittest.TestCase):
    def test_static_recovery_report_passes_all_checks(self) -> None:
        from tools.recover_myhero_movement_protocol import build_report

        report = build_report(DLL, LOG)
        self.assertTrue(report["all_checks_passed"], report["dll_verification"])
        dll_v = report["dll_verification"]
        self.assertTrue(dll_v["sha256_matches_expected"])
        self.assertEqual(dll_v["instruction_anchors"]["failed"], 0)
        self.assertEqual(dll_v["constants"]["failed"], 0)
        self.assertEqual(dll_v["vtables"]["failed"], 0)
        self.assertEqual(dll_v["switches"]["failed"], 0)
        self.assertEqual(dll_v["fixed24_semantics_proof"]["failed"], 0)
        if LOG.exists():
            log_v = report["runtime_log_samples"]
            self.assertEqual(log_v["selected_sample_count"], 3)
            self.assertTrue(log_v["all_samples_ok"])


if __name__ == "__main__":
    unittest.main()
