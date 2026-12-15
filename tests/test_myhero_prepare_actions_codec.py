"""Unit tests for server/myhero_prepare_actions_codec.py and its static recovery.

The binary and log tests are skipped when the artifacts are absent so the suite
still runs in a stripped checkout.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from server.myhero_prepare_actions_codec import (
    ACTION_EVENTS,
    CMD_CAREER_PERMISSION,
    CMD_ITEM_PERMISSION,
    CMD_PLAYER_CANCEL_READY,
    CMD_PLAYER_READY,
    CMD_PREPARE_SNAPSHOT,
    CMD_READY_PROGRESS,
    CMD_ROOM_OWNER,
    CMD_ROOM_SIZE,
    CMD_SET_TIME,
    CMD_SET_TIME_SHORT,
    CMD_START_GAME,
    CMD_TEAM_LIFE,
    COMPONENT_IGNORE_EPILOGUE,
    EVENT_PLAYER_CANCEL_READY,
    EVENT_PLAYER_READY,
    EVENT_PREPARE_TIME,
    EVENT_READY_START,
    EVENT_SET_TEAM_LIFE,
    EVENT_START_GAME,
    IGNORED_BY_COMPONENT,
    PLAYER_ID_ACTIONS,
    PREPARE_ACTION_SPECS,
    PREPARE_FAMILY,
    PrepareActionCodecError,
    decode_prepare_action,
    describe_actions,
    encode_career_permission,
    encode_item_permission,
    encode_player_cancel_ready,
    encode_player_ready,
    encode_ready_progress,
    encode_room_owner,
    encode_room_size,
    encode_set_time,
    encode_set_time_short,
    encode_start_game,
    encode_team_life,
    is_action_command,
    spec_for,
    validate_action_for_roster,
    validate_action_order,
)

ROOT = Path(__file__).resolve().parent.parent
DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.rooms.stderr.log"

ENCODERS = {
    CMD_PLAYER_READY: lambda: encode_player_ready(1),
    CMD_PLAYER_CANCEL_READY: lambda: encode_player_cancel_ready(1),
    CMD_READY_PROGRESS: lambda: encode_ready_progress(2, 10),
    CMD_START_GAME: encode_start_game,
    CMD_ROOM_SIZE: lambda: encode_room_size(8),
    CMD_TEAM_LIFE: lambda: encode_team_life(600),
    CMD_SET_TIME: lambda: encode_set_time(1200),
    CMD_ROOM_OWNER: lambda: encode_room_owner(1),
    CMD_CAREER_PERMISSION: encode_career_permission,
    CMD_ITEM_PERMISSION: encode_item_permission,
    CMD_SET_TIME_SHORT: lambda: encode_set_time_short(10),
}

CANONICAL_HEX = {
    CMD_PLAYER_READY: "0e1f01000000",
    CMD_PLAYER_CANCEL_READY: "0e2101000000",
    CMD_READY_PROGRESS: "0e1802000a00",
    CMD_START_GAME: "0e1a",
    CMD_ROOM_SIZE: "0e1408",
    CMD_TEAM_LIFE: "0e165802",
    CMD_SET_TIME: "0e23b0040000",
    CMD_ROOM_OWNER: "0e2f01000000",
    CMD_CAREER_PERMISSION: "0e22",
    CMD_ITEM_PERMISSION: "0e24",
    CMD_SET_TIME_SHORT: "0e500a",
}


class TestPrepareActionEncoding(unittest.TestCase):
    def test_every_modelled_command_is_encoded_and_decoded_exactly(self) -> None:
        self.assertEqual(set(ENCODERS), set(PREPARE_ACTION_SPECS))
        for command, encoder in ENCODERS.items():
            with self.subTest(command=f"0x{command:02x}"):
                raw = encoder()
                self.assertEqual(raw, bytes.fromhex(CANONICAL_HEX[command]))
                self.assertEqual(raw[0], PREPARE_FAMILY)
                self.assertEqual(raw[1], command)
                self.assertEqual(len(raw), spec_for(command).length)
                packet = decode_prepare_action(raw)
                self.assertEqual(packet.command, command)
                self.assertEqual(packet.name, spec_for(command).name)

    def test_ready_and_cancel_ready_carry_a_little_endian_player_id(self) -> None:
        self.assertEqual(encode_player_ready(0x01020304), bytes.fromhex("0e1f04030201"))
        self.assertEqual(
            encode_player_cancel_ready(0x01020304), bytes.fromhex("0e2104030201")
        )
        self.assertEqual(
            decode_prepare_action(bytes.fromhex("0e1f04030201")).player_id, 0x01020304
        )

    def test_ready_progress_field_order(self) -> None:
        # wire[2..3] is the ReadyStart addend, wire[4..5] is the PrepareTime value.
        raw = encode_ready_progress(3, 30)
        self.assertEqual(raw, bytes.fromhex("0e1803001e00"))
        packet = decode_prepare_action(raw)
        self.assertEqual(packet.ready_time, 3)
        self.assertEqual(packet.prepare_seconds, 30)

    def test_uint_bounds_are_enforced(self) -> None:
        self.assertEqual(encode_room_size(255), bytes.fromhex("0e14ff"))
        self.assertEqual(encode_team_life(65535), bytes.fromhex("0e16ffff"))
        self.assertEqual(encode_set_time(0xFFFFFFFF), bytes.fromhex("0e23ffffffff"))
        for call in (
            lambda: encode_room_size(256),
            lambda: encode_team_life(65536),
            lambda: encode_set_time(0x1_0000_0000),
            lambda: encode_player_ready(-1),
            lambda: encode_room_size(-1),
        ):
            with self.subTest(call=call):
                with self.assertRaises(PrepareActionCodecError):
                    call()

    def test_bool_and_non_int_are_rejected(self) -> None:
        for value in (True, False, "1", 1.0, None):
            with self.subTest(value=value):
                with self.assertRaises(PrepareActionCodecError):
                    encode_player_ready(value)  # type: ignore[arg-type]
                with self.assertRaises(PrepareActionCodecError):
                    encode_room_size(value)  # type: ignore[arg-type]


class TestPrepareActionDecoding(unittest.TestCase):
    def test_rejects_other_families(self) -> None:
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0414c90000"))
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0209"))

    def test_rejects_unknown_command_and_short_input(self) -> None:
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e"))
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e99"))
        # 0x2a is modelled elsewhere (the roster snapshot), not here.
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e2a0100"))

    def test_rejects_truncated_payload(self) -> None:
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e1f0100"))  # 4 of 6
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e18"))  # 2 of 6
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(bytes.fromhex("0e14"))  # 2 of 3, room size byte missing

    def test_trailing_bytes_require_opt_in_and_are_preserved(self) -> None:
        longer = bytes.fromhex("0e1f0100000099")
        with self.assertRaises(PrepareActionCodecError):
            decode_prepare_action(longer)
        packet = decode_prepare_action(longer, allow_longer=True)
        self.assertEqual(packet.player_id, 1)
        self.assertEqual(packet.trailing, b"\x99")
        self.assertEqual(packet.raw, longer)
        self.assertEqual(packet.to_dict()["trailing_hex"], "99")

    def test_event_ids_follow_the_dispatched_case(self) -> None:
        self.assertEqual(
            decode_prepare_action(bytes.fromhex("0e1f01000000")).event_ids,
            (EVENT_PLAYER_READY,),
        )
        self.assertEqual(
            decode_prepare_action(bytes.fromhex("0e2101000000")).event_ids,
            (EVENT_PLAYER_CANCEL_READY,),
        )
        # 0x0e/0x18 is the only action that posts two events, PrepareTime first.
        progress = decode_prepare_action(bytes.fromhex("0e1802000a00"))
        self.assertEqual(progress.event_ids, (EVENT_PREPARE_TIME, EVENT_READY_START))
        self.assertEqual(progress.event_id, EVENT_PREPARE_TIME)
        self.assertEqual(
            decode_prepare_action(bytes.fromhex("0e1a")).event_ids, (EVENT_START_GAME,)
        )
        self.assertEqual(
            decode_prepare_action(bytes.fromhex("0e165802")).event_ids,
            (EVENT_SET_TEAM_LIFE,),
        )

    def test_to_dict_is_json_safe(self) -> None:
        payload = decode_prepare_action(bytes.fromhex("0e1802000a00")).to_dict()
        self.assertEqual(payload["command_hex"], "0x18")
        self.assertEqual(payload["event_id_hex"], "0x04e2")
        self.assertEqual(payload["length"], 6)
        self.assertEqual(payload["ready_time"], 2)
        self.assertEqual(payload["prepare_seconds"], 10)
        self.assertNotIn("player_id", payload)


class TestPrepareActionValidation(unittest.TestCase):
    def test_player_scoped_commands_are_declared(self) -> None:
        self.assertEqual(
            PLAYER_ID_ACTIONS,
            {CMD_PLAYER_READY, CMD_PLAYER_CANCEL_READY, CMD_ROOM_OWNER},
        )

    def test_ready_requires_a_prior_snapshot(self) -> None:
        with self.assertRaises(PrepareActionCodecError):
            validate_action_order([CMD_PLAYER_READY])
        self.assertIsNone(
            validate_action_order([CMD_PREPARE_SNAPSHOT, CMD_PLAYER_READY])
        )
        self.assertIsNone(validate_action_order([]))

    def test_ready_actions_for_unknown_players_are_rejected(self) -> None:
        ready = decode_prepare_action(bytes.fromhex("0e1f07000000"))
        with self.assertRaises(PrepareActionCodecError):
            validate_action_for_roster(ready, [1, 2])
        self.assertIsNone(validate_action_for_roster(ready, [7]))
        # A non-player action has nothing to resolve.
        self.assertIsNone(
            validate_action_for_roster(decode_prepare_action(bytes.fromhex("0e1a")), [])
        )

    def test_ignored_bucket_and_unmodelled_commands_are_rejected(self) -> None:
        self.assertIn(0x17, IGNORED_BY_COMPONENT)
        with self.assertRaises(PrepareActionCodecError):
            validate_action_order([0x17])
        with self.assertRaises(PrepareActionCodecError):
            validate_action_order([0x67])

    def test_is_action_command(self) -> None:
        self.assertTrue(is_action_command(CMD_PLAYER_READY))
        self.assertFalse(is_action_command(CMD_PREPARE_SNAPSHOT))
        self.assertFalse(is_action_command(0x17))

    def test_describe_actions_covers_every_spec(self) -> None:
        described = describe_actions()
        self.assertEqual(len(described), len(PREPARE_ACTION_SPECS))
        self.assertEqual(
            [entry["command"] for entry in described], sorted(PREPARE_ACTION_SPECS)
        )
        for entry in described:
            self.assertEqual(
                entry["event_id"], ACTION_EVENTS[entry["command"]][0]
            )


@unittest.skipUnless(DLL.exists(), "legacy EngineCore.dll not present")
class TestBinaryEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tools.recover_myhero_prepare_actions import verify_binary_evidence

        cls.evidence = verify_binary_evidence(DLL)

    def test_every_anchor_still_matches(self) -> None:
        self.assertEqual(self.evidence["failures"], 0)
        self.assertTrue(self.evidence["dll_sha256_matches_expected"])
        for check in self.evidence["checks"]:
            self.assertTrue(check["ok"], check)

    def test_codec_cases_agree_with_the_binary(self) -> None:
        self.assertEqual(self.evidence["codec_vs_binary_mismatches"], [])
        cases = self.evidence["component_table"]["cases"]
        self.assertEqual(cases["0x1f"], "0x100b08ea")
        self.assertEqual(cases["0x21"], "0x100b0906")
        self.assertEqual(cases["0x18"], "0x100b0895")
        self.assertEqual(cases["0x1a"], "0x100b08d0")
        self.assertEqual(cases["0x14"], "0x100b0875")
        self.assertEqual(cases["0x16"], "0x100b1180")

    def test_0e17_has_no_in_room_case(self) -> None:
        cases = self.evidence["component_table"]["cases"]
        self.assertEqual(cases["0x17"], f"0x{COMPONENT_IGNORE_EPILOGUE:08x}")

    def test_event_names_identify_the_ready_actions(self) -> None:
        events = self.evidence["event_names"]
        self.assertEqual(events["0x04d4"], "ege_PrepareRoom_PlayerReady")
        self.assertEqual(events["0x04d5"], "ege_PrepareRoom_PlayerCancelReady")
        self.assertEqual(events["0x04e1"], "ege_PrepareRoom_ReadyStart")
        self.assertEqual(events["0x04e2"], "ege_PrepareRoom_PrepareTime")
        self.assertEqual(events["0x04d6"], "ege_PrepareRoom_StartGame")

    def test_roomlist_layer_ignores_the_action_commands(self) -> None:
        ignored = set(self.evidence["roomlist_table"]["ignored_commands"])
        for command in ("0x14", "0x18", "0x1a", "0x1f", "0x21", "0x23"):
            self.assertIn(command, ignored)

    def test_ignore_bucket_matches_the_binary_exactly(self) -> None:
        cases = self.evidence["component_table"]["cases"]
        epilogue = f"0x{COMPONENT_IGNORE_EPILOGUE:08x}"
        binary_ignored = {int(key, 16) for key, value in cases.items() if value == epilogue}
        self.assertEqual(binary_ignored, set(IGNORED_BY_COMPONENT))


@unittest.skipUnless(LOG.exists(), "gateway capture log not present")
class TestCaptureLog(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tools.recover_myhero_prepare_actions import verify_capture_log

        cls.log = verify_capture_log(LOG)

    def test_server_never_sent_a_ready_or_start_action_yet(self) -> None:
        # Documents the gap this module fills: the deployed server only sends
        # 0e/03, 0e/06 and 0e/2a.
        self.assertEqual(self.log["server_family_0e_commands"], ["0x03", "0x06", "0x2a"])
        self.assertIn("0x1f", self.log["action_commands_never_sent_by_server"])
        self.assertIn("0x21", self.log["action_commands_never_sent_by_server"])
        self.assertIn("0x1a", self.log["action_commands_never_sent_by_server"])

    def test_0e17_is_a_parameterless_client_frame(self) -> None:
        occurrences = self.log["client_0e17_occurrences"]
        self.assertTrue(occurrences)
        for entry in occurrences:
            self.assertEqual(entry["hex"], "0e17")
            self.assertEqual(entry["length"], 2)

    def test_client_parameterless_family_0e_frames(self) -> None:
        sent = {entry["hex"] for entry in self.log["client_parameterless_family_0e"]}
        # The six sender thunks at 0x100304a7..0x1003054e are real and used.
        self.assertTrue({"0e58", "0e5a", "0e60"} & sent)
        self.assertIn("0e17", sent)
        self.assertIn("0e19", sent)


if __name__ == "__main__":
    unittest.main()
