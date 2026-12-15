"""Regression for C2S 04/50 X/Z vs opaque physics values and post-roll reach."""
import struct
import unittest

from server.myhero_world_pickup_codec import CarryPickupRequestCommand
from tests.test_myhero_wave32_skill_targeting_multiplayer import _make_world


class PrincessMotionTests(unittest.TestCase):
    def setUp(self):
        (self.owner, self.peer), _, self.world = _make_world(
            [(33101, "Blue", 1), (33102, "Red", 2)], map_id=1)
        self.addCleanup(self.owner.close)
        self.addCleanup(self.peer.close)
        self.runtime = self.world.special
        self.npc = self.runtime.princesses[2].npc
        self.request = CarryPickupRequestCommand(self.npc.instance_id, 2)

    def motion(self, x, z, physics_first):
        return struct.pack("<BBI12f", 4, 80, self.npc.instance_id, x, z, physics_first,
                           0.0, 0.0, 1.0, 0., 0., 0., 0., 0., 0.)

    def test_motion_ground_projection_then_pickup_by_other_peer(self):
        old_x, old_y, old_z = self.npc.position
        x, z = round(old_x + 0.5, 2), round(old_z - 0.4, 2)
        packet = self.motion(x, z, 0.75)
        reply = self.peer.npc_motion(packet)
        self.assertEqual(reply, [b'\x04\x5d' + packet[2:6] + struct.pack('<I',33102) + packet[6:]])
        actual = self.runtime.princesses[2].npc.position
        self.assertAlmostEqual(actual[0], x, places=4)
        self.assertAlmostEqual(actual[2], z, places=4)
        ground_y = self.owner.ground.height_at(x, z, old_y, vertical_window=20)
        self.assertIsNotNone(ground_y)
        self.assertAlmostEqual(actual[1], ground_y, places=4)
        self.owner.main_position = (x, ground_y, z)
        self.owner.main_motion = None
        self.assertTrue(self.owner.pickup(self.request))
        self.assertEqual(self.runtime.carrier_of(2), 33101)
        self.peer.npc_motion(self.motion(old_x, old_z, 1.0))
        self.assertEqual(self.runtime.princesses[2].npc.position, actual)

    def test_off_map_and_nonfinite_motion_cannot_replace_last_position(self):
        self.assertEqual(self.peer.npc_motion(self.motion(50000.0, -50000.0, 0.1)), [])
        self.assertEqual(self.runtime.princesses[2].npc.position, self.npc.position)
        with self.assertRaises(ValueError):
            self.peer.npc_motion(self.motion(1., 2., float('nan')))
        self.assertEqual(self.runtime.princesses[2].npc.position, self.npc.position)
