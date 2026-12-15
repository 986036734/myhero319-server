"""Keep menu quit separate from the identically short cake-stop request."""
import unittest
from tools.recover_myhero_native_quit import verify
from server.myhero_postauth_codec import EnterHallRequest,EnterSquareRequest
from server.myhero_battle_interact_codec import StopBuildCakeRequest,BattleExitTriggerRequest

class NativeQuitTests(unittest.TestCase):
    def test_original_dispatch_and_packet_builders_match_the_real_menu_path(self):
        evidence=verify()
        self.assertTrue(all(c['ok'] for c in evidence['anchors']))
        self.assertEqual(evidence['event_routes']['0x4aa']['target'],'0x100d24e4')
        self.assertEqual(EnterHallRequest().encode(),b'\x02\x06')
        self.assertEqual(EnterSquareRequest().encode(),b'\x02\x04')
        self.assertIs(BattleExitTriggerRequest,StopBuildCakeRequest)
        self.assertEqual(StopBuildCakeRequest().encode(),b'\x04\x74')

if __name__=='__main__':unittest.main()
