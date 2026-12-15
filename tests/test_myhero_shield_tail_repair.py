"""Targeted regression for the observed Shield.lua EOF at UI startup 5/9."""
import unittest
from pathlib import Path
from tools.extract_myhero_resources import parse_archive_index,read_and_inspect_record
from tools.repack_myhero_resources import prepare_logical_payload,repair_known_lua_tail,PAD_STRATEGY_LUA_SHIELD


class ShieldTailTests(unittest.TestCase):
    def test_known_shipped_prefix_only(self):
        source=Path(__file__).resolve().parents[1]/'artifacts/myhero_official_sina_extracted/app/Resource.data'
        if not source.is_file(): self.skipTest('Sina archive unavailable')
        with source.open('rb') as fh:
            info,records,_=parse_archive_index(fh,source)
            rec=records[2898]
            self.assertEqual((rec.c0_key_hi,rec.c1_key_lo),(0x753c851b,0xde91371a))
            _,prefix,disk=read_and_inspect_record(fh,rec,info.index_offset)
        self.assertTrue(prefix.endswith(b'this:SetLayoutWidgetModal(tru'))
        result=prepare_logical_payload(rec,disk)
        self.assertEqual(result.data,prefix+b'e)\r\n\t\tend\r\n\tend\r\nend\r\n')
        self.assertEqual(len(result.data),rec.c3_uncompressed_size)
        self.assertEqual(result.pad_strategy,PAD_STRATEGY_LUA_SHIELD)
        self.assertIsNone(repair_known_lua_tail(prefix[:-1]+b'x',473))
        self.assertIsNone(repair_known_lua_tail(prefix,474))


if __name__=='__main__': unittest.main()
