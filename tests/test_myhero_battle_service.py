from pathlib import Path
from types import SimpleNamespace
import unittest

from server.myhero_battle_service import LocalBattleSession
from server.myhero_ground import BattleGround
from server.myhero_postauth_codec import CharacterRecord

ROOT=Path(__file__).resolve().parents[1]


class BattlePositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ground=BattleGround.load(ROOT/'artifacts/runtime/myhero_battle_map1_collision.json',map_id=1,actor_height_offset=0)

    def session(self):
        s=LocalBattleSession(CharacterRecord(1,'LocalHero',1,60),map_id=501,ground=self.ground,move_speed=9)
        s.active=True
        s.now_ms=lambda:1000
        return s

    def test_bot_targets_current_interpolated_player_not_distant_move_destination(self):
        s=self.session()
        s.movement(SimpleNamespace(timestamp_ms=1000,start_position=(-40,11,0),target_position=(-22,11,0)))
        self.assertEqual(s.main_position_at(1000),(-40,11,0))
        self.assertEqual(s.main_position_at(2000),(-31,11,0))
        self.assertEqual(s.main_position_at(4000),(-22,11,0))

    def test_release_key_stop_replaces_previous_prediction(self):
        s=self.session()
        s.movement(SimpleNamespace(timestamp_ms=1000,start_position=(-40,11,0),target_position=(-22,11,0)))
        s.movement(SimpleNamespace(timestamp_ms=1000,start_position=(-35,11,0),target_position=(-35,11,0)))
        self.assertEqual(s.main_position_at(2000),(-35,11,0))

    def test_stale_clock_uses_arrival_and_closed_battle_ignores_moves(self):
        s=self.session()
        s.movement(SimpleNamespace(timestamp_ms=0xffffffffffffffff,start_position=(-40,11,0),target_position=(-22,11,0)))
        self.assertEqual(s.main_position_at(2000),(-31,11,0))
        previous=s.main_motion
        s.close()
        s.movement(SimpleNamespace(timestamp_ms=0,start_position=(100,11,0),target_position=(100,11,0)))
        self.assertEqual(s.main_motion,previous)


if __name__=='__main__':unittest.main()
