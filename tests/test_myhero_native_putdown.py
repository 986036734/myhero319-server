"""Check ordinary put-down bytes against original PE consumers and real C2S."""
import struct
import unittest

from server.myhero_world_resource_codec import (
    CarryPutDownCommand, MaterialPutDownRequest, GroundResourceMotion, MaterialThrowRequest,
    encode_carry_throw, WorldResourceCodecError,
)
from tools.recover_myhero_carry_putdown_protocol import verify_native_contract


class NativePutDownTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = verify_native_contract()

    def test_real_c2s_fixture_and_s2c_native_field_offsets(self):
        captured = bytes.fromhex('043d2ebdbb33000080bf')
        self.assertEqual(captured[1], self.native['c2s_command'])
        self.assertEqual(len(captured), self.native['c2s_length'])
        request = MaterialPutDownRequest.decode(captured)
        self.assertEqual(request.encode(), captured)
        reply = CarryPutDownCommand(0x12345678, request.direction_x, request.direction_z).encode()
        self.assertEqual(reply.hex(), '043f785634122ebdbb33000080bf')
        self.assertEqual(reply[1], self.native['s2c_command'])
        self.assertEqual(len(reply), self.native['s2c_length'])
        self.assertEqual(struct.unpack_from('<I', reply, self.native['s2c_carrier_offset'])[0], 0x12345678)
        for source, target in zip(self.native['c2s_direction_offsets'], self.native['s2c_direction_offsets']):
            self.assertEqual(reply[target:target+4], captured[source:source+4])

    def test_exact_request_length_and_finite_direction(self):
        raw = bytes.fromhex('043d0000803f00000000')
        for malformed in (raw[:-1], raw+b'\x00', b'\x04\x43', b'\x04\x42'+raw[2:]):
            with self.assertRaises(WorldResourceCodecError):
                MaterialPutDownRequest.decode(malformed)
        for x, z in ((float('nan'), 0.), (0., float('inf'))):
            with self.assertRaises(WorldResourceCodecError):
                MaterialPutDownRequest.decode(b'\x04\x3d'+struct.pack('<ff', x, z))

    def test_response_requires_real_actor_and_finite_values(self):
        for actor in (0, -1, 2**32, True):
            with self.assertRaises(WorldResourceCodecError):
                CarryPutDownCommand(actor, 1., 0.)
        with self.assertRaises(WorldResourceCodecError):
            CarryPutDownCommand(1, float('nan'), 0.)

    def test_real_stopped_ore_report_needs_native_cache_confirmation(self):
        # Real final 0451 at line1557; native later snapped back to the 0418
        # point (62.1155624,14.703125), >7m away from this settled position.
        raw = bytes.fromhex('04510000005128828a4218057b410000000000000000000000006ab8d03bc0ae133b693e08bbad1f75bee8bb2a3f2d9428bfaacb81be')
        report = GroundResourceMotion.decode(raw)
        reply = report.confirmation(0x12345678)
        self.assertEqual(reply, b'\x04\x5e'+raw[2:6]+bytes.fromhex('78563412')+raw[6:])
        self.assertEqual(len(reply), self.native['material_confirmation_length'])
        self.assertEqual(reply[1], self.native['material_confirmation_command'])
        self.assertEqual(struct.unpack_from('<I', reply, self.native['material_confirmation_reporter_offset'])[0], 0x12345678)
        # Check the real consumer offsets, including its last read at byte54.
        for source, target in zip((6,10,38,42,46,50),
                self.native['material_confirmation_xz_offsets']+self.native['material_confirmation_quaternion_offsets']):
            self.assertEqual(raw[source:source+4], reply[target:target+4])
        x,z = struct.unpack_from('<ff', reply, 10)
        old_x,old_z = 62.115562438964844,14.703125
        self.assertGreater(((x-old_x)**2+(z-old_z)**2)**.5, self.native['native_snapback_distance'])
        self.assertEqual(struct.unpack_from('<fff',raw,14), (0.,0.,0.))
        for reporter in (0,-1,2**32,True):
            with self.assertRaises(WorldResourceCodecError):
                report.confirmation(reporter)

    def test_real_attack_while_carrying_needs_0412_and_native_target_tail(self):
        raw=bytes.fromhex('0411000080bf2ebd3bb3fcc3804217f14141b178e241')
        self.assertEqual(len(raw),self.native['material_throw_c2s_length'])
        request=MaterialThrowRequest.decode(raw)
        reply=encode_carry_throw(1,(request.direction_x,request.direction_z),
                                (request.origin_x,request.origin_y,request.origin_z))
        self.assertEqual(reply,b'\x04\x12'+(1).to_bytes(4,'little')+raw[2:]+bytes(5))
        self.assertEqual(len(reply),self.native['material_throw_s2c_length'])
        for source,target in zip((2,6,10,14,18),
                self.native['material_throw_s2c_direction_offsets']+self.native['material_throw_s2c_origin_offsets']):
            self.assertEqual(reply[target:target+4],raw[source:source+4])
        self.assertEqual(reply[26],0)
        self.assertEqual(struct.unpack_from('<I',reply,27)[0],0)


if __name__ == '__main__':
    unittest.main()
