import unittest

from pathlib import Path
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE


def floor(x1, x2, z1=-5, z2=5, y=0):
    a, b, c, d = (x1,y,z1), (x1,y,z2), (x2,y,z2), (x2,y,z1)
    return [(a,b,c),(a,c,d)]


class BattleGroundTests(unittest.TestCase):
    def ground(self, triangles):
        return BattleGround(triangles, actor_height_offset=1.5)

    def test_walk_uses_authored_floor_height_and_actor_offset(self):
        ground = self.ground(floor(-5,5,y=10))
        self.assertEqual(ground.walk_step((0,11.5,0),1,0),11.5)

    def test_hole_edge_and_long_teleport_are_rejected(self):
        ground = self.ground(floor(-5,-.5)+floor(.5,5))
        self.assertIsNone(ground.walk_step((-1,1.5,0),1,0))
        self.assertIsNone(ground.walk_step((-1,1.5,0),-.6,0))
        self.assertIsNone(ground.walk_step((-4,1.5,0),4,0))

    def test_wall_blocks_same_height_floors(self):
        wall = [((0,0,-2),(0,3,-2),(0,3,2)),((0,0,-2),(0,3,2),(0,0,2))]
        ground = self.ground(floor(-5,5)+wall)
        self.assertIsNone(ground.walk_step((-1,1.5,0),1,0))
        self.assertEqual(ground.walk_step((-1,1.5,3),1,3),1.5)

    def test_different_levels_do_not_teleport_bot_to_roof_or_cliff(self):
        ground = self.ground(floor(-5,0)+floor(0,5,y=3))
        self.assertIsNone(ground.walk_step((-1,1.5,0),1,0))

    def test_invalid_mesh_or_nonfinite_walk_is_rejected(self):
        with self.assertRaises(ValueError): self.ground([[(0,0,0),(1,0,0),(1,float('nan'),1)]])
        ground=self.ground(floor(-5,5))
        with self.assertRaises(ValueError): ground.walk_step((0,1.5,0),float('nan'),0)

    def test_live_native_actor_root_is_above_collision_floor(self):
        path=Path(__file__).resolve().parents[1]/'artifacts/runtime/myhero_battle_map1_collision.json'
        native=(-40.,12.2265625,0.)  # captured original-client 04/03 start
        old=BattleGround.load(path,map_id=1,actor_height_offset=0)
        self.assertIsNone(old.walk_step(native,-39.5,0.))
        aligned=BattleGround.load(path,map_id=1,actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        height=aligned.walk_step(native,-39.5,0.)
        self.assertIsNotNone(height)
        self.assertLess(abs(height-native[1]),.1)


if __name__ == '__main__':
    unittest.main()
