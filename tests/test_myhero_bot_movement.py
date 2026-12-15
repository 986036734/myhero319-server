import unittest

from server.myhero_bot_movement import encode_bot_walk, encode_server_coordinate
from server.myhero_movement_codec import decode_movement_response,decode_fixed24,MovementCodecError


class BotMovementTests(unittest.TestCase):
    def test_command_targets_bot_only_with_native_yaw_time_and_sign(self):
        raw=encode_bot_walk(actor_id=70001,start=(-40,12.25,0),target=(-39.25,12.25,0),yaw=1.5707963,timestamp_ms=1796000000123)
        self.assertEqual(len(raw),33)
        self.assertEqual(raw[:2],b'\x04\x04')
        result=decode_movement_response(raw)
        self.assertEqual(result.char_id,70001)
        self.assertEqual(result.start_position,(-40.,12.25,0.))
        self.assertEqual(result.target_position,(-39.25,12.25,0.))
        self.assertEqual(result.timestamp_ms,1796000000123)

    def test_positive_fraction_gap_rounds_instead_of_mirroring(self):
        for value, expected in [(.25,0),(.5,1),(.75,1),(-.5,-.5),(1.5,1.5)]:
            self.assertEqual(decode_fixed24(encode_server_coordinate(value)),expected)

    def test_zero_length_walk_is_a_stop_without_respawning(self):
        raw=encode_bot_walk(actor_id=70001,start=(3,12,0),target=(3,12,0),yaw=0,timestamp_ms=10)
        result=decode_movement_response(raw)
        self.assertEqual(result.start_position,result.target_position)
        self.assertNotEqual(raw[:2],b'\x04\x01')

    def test_malformed_server_control_does_not_emit_packet(self):
        args=dict(actor_id=70001,start=(3,12,0),target=(4,12,0),yaw=0,timestamp_ms=10)
        for change in [dict(actor_id=True),dict(timestamp_ms=-1),dict(timestamp_ms=True),dict(start=(1,2)),dict(target=(1,float('inf'),0))]:
            with self.assertRaises(MovementCodecError):encode_bot_walk(**(args|change))


if __name__=='__main__':unittest.main()
