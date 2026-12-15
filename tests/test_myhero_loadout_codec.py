"""Unit tests for server/myhero_loadout_codec.py and static loadout anchors."""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server import myhero_loadout_codec as lc  # noqa: E402


class TestProfessionSyncCodec(unittest.TestCase):
    def test_round_trip_warrior_l1(self) -> None:
        raw = lc.encode_profession_sync(1, 3, 1)
        self.assertEqual(raw, bytes.fromhex("070c010000000301"))
        self.assertEqual(len(raw), lc.LEN_S2C_PROFESSION_SYNC)
        dec = lc.decode_profession_sync(raw)
        self.assertEqual(dec.char_id, 1)
        self.assertEqual(dec.profession_id, 3)
        self.assertEqual(dec.profession_level, 1)
        self.assertEqual(dec.trailing, b"")
        self.assertEqual(dec.encode(), raw)

    def test_bot_u32_char_id_and_allow_longer(self) -> None:
        raw = lc.encode_profession_sync(0x70000001, 2, 1)
        self.assertEqual(raw, struct.pack("<BBIBB", 0x07, 0x0C, 0x70000001, 2, 1))
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_profession_sync(raw + b"\x99")
        dec = lc.decode_profession_sync(raw + b"\x99\xaa", allow_longer=True)
        self.assertEqual(dec.char_id, 0x70000001)
        self.assertEqual(dec.trailing, b"\x99\xaa")

    def test_strict_bounds_and_bool_rejection(self) -> None:
        for bad in (-1, 0x100000000, True, False, "1", 1.0):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.encode_profession_sync(bad, 3, 1)  # type: ignore[arg-type]
        for bad_u8 in (-1, 256, True, False, "3"):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.encode_profession_sync(1, bad_u8, 1)  # type: ignore[arg-type]
            with self.assertRaises(lc.LoadoutCodecError):
                lc.encode_profession_sync(1, 3, bad_u8)  # type: ignore[arg-type]

    def test_decode_rejects_bad_header_or_truncated(self) -> None:
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_profession_sync(b"\x07\x0c\x01\x00\x00\x00\x03")
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_profession_sync(b"\x07\x0d\x01\x00\x00\x00\x03\x01")
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_profession_sync("not-bytes")  # type: ignore[arg-type]


class TestActorEquipSyncCodec(unittest.TestCase):
    def test_round_trip_weapon_and_shield(self) -> None:
        raw = lc.encode_actor_equip_sync(1, [(lc.EQUIP_POS_RIGHT_WEAPON, 11), (lc.EQUIP_POS_LEFT_SHIELD, 20)])
        self.assertEqual(raw, bytes.fromhex("04240100000002810b00821400"))
        self.assertEqual(len(raw), 7 + 2 * 3)
        dec = lc.decode_actor_equip_sync(raw)
        self.assertEqual(dec.char_id, 1)
        self.assertEqual(
            dec.items,
            (lc.EquipSlotItem(129, 11), lc.EquipSlotItem(130, 20)),
        )
        self.assertEqual(dec.encode(), raw)

    def test_empty_snapshot_valid(self) -> None:
        raw = lc.encode_actor_equip_sync(42, [])
        self.assertEqual(raw, struct.pack("<BBIB", 0x04, 0x24, 42, 0))
        dec = lc.decode_actor_equip_sync(raw)
        self.assertEqual(dec.items, ())

    def test_all_11_valid_positions_accepted_and_invalid_rejected(self) -> None:
        all_items = [(pos, 100 + idx) for idx, pos in enumerate(sorted(lc.VALID_EQUIP_POSITIONS))]
        raw = lc.encode_actor_equip_sync(7, all_items)
        dec = lc.decode_actor_equip_sync(raw)
        self.assertEqual(len(dec.items), 11)

        for bad_pos in (9, 10, 128, 131, 255):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.encode_actor_equip_sync(7, [(bad_pos, 11)])
            raw_unknown = lc.encode_actor_equip_sync(
                7, [(bad_pos, 11)], allow_unknown_equip_pos=True
            )
            with self.assertRaises(lc.LoadoutCodecError):
                lc.decode_actor_equip_sync(raw_unknown)
            dec_unknown = lc.decode_actor_equip_sync(raw_unknown, allow_unknown_equip_pos=True)
            self.assertEqual(dec_unknown.items, (lc.EquipSlotItem(bad_pos, 11),))

    def test_duplicate_equip_pos_rejected_by_default(self) -> None:
        with self.assertRaises(lc.LoadoutCodecError):
            lc.encode_actor_equip_sync(1, [(129, 10), (129, 11)])
        raw_dup = lc.encode_actor_equip_sync(
            1, [(129, 10), (129, 11)], allow_duplicate_equip_pos=True
        )
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_actor_equip_sync(raw_dup)
        dec = lc.decode_actor_equip_sync(raw_dup, allow_duplicate_equip_pos=True)
        self.assertEqual(len(dec.items), 2)

    def test_strict_u16_item_id_and_count_truncation(self) -> None:
        for bad_u16 in (-1, 0x10000, True, False):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.EquipSlotItem(129, bad_u16)  # type: ignore[arg-type]
        raw = lc.encode_actor_equip_sync(1, [(129, 11)])
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_actor_equip_sync(raw[:-1])
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_actor_equip_sync(raw + b"\x00")
        dec = lc.decode_actor_equip_sync(raw + b"\xaa", allow_longer=True)
        self.assertEqual(dec.trailing, b"\xaa")


class TestSkillListAndRemoveCodec(unittest.TestCase):
    def test_skill_list_round_trip_stride_7(self) -> None:
        raw = lc.encode_skill_list_sync([(3, 1), (4, 1, 0x12345678)])
        self.assertEqual(len(raw), 4 + 2 * 7)
        self.assertEqual(
            raw,
            struct.pack("<BBH", 0x08, 0x03, 2)
            + struct.pack("<HBI", 3, 1, 0)
            + struct.pack("<HBI", 4, 1, 0x12345678),
        )
        dec = lc.decode_skill_list_sync(raw)
        self.assertEqual(
            dec.skills,
            (lc.SkillListEntry(3, 1, 0), lc.SkillListEntry(4, 1, 0x12345678)),
        )
        self.assertEqual(dec.encode(), raw)

    def test_skill_list_strict_validation(self) -> None:
        for bad_id in (-1, 0x10000, True):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.SkillListEntry(bad_id, 1)  # type: ignore[arg-type]
        for bad_lvl in (-1, 256, False):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.SkillListEntry(3, bad_lvl)  # type: ignore[arg-type]
        for bad_tail in (-1, 0x100000000, True):
            with self.assertRaises(lc.LoadoutCodecError):
                lc.SkillListEntry(3, 1, bad_tail)  # type: ignore[arg-type]
        raw = lc.encode_skill_list_sync([(3, 1)])
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_skill_list_sync(raw[:-1])
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_skill_list_sync(raw + b"\x00")
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_skill_list_sync(b"\x08\x02\x00\x00")

    def test_skill_remove_round_trip_and_validation(self) -> None:
        raw = lc.encode_skill_remove(3)
        self.assertEqual(raw, bytes.fromhex("08040300"))
        dec = lc.decode_skill_remove(raw)
        self.assertEqual(dec.skill_id, 3)
        self.assertEqual(dec.encode(), raw)
        with self.assertRaises(lc.LoadoutCodecError):
            lc.encode_skill_remove(True)  # type: ignore[arg-type]
        with self.assertRaises(lc.LoadoutCodecError):
            lc.decode_skill_remove(raw + b"\x00")
        dec_long = lc.decode_skill_remove(raw + b"\xff", allow_longer=True)
        self.assertEqual(dec_long.trailing, b"\xff")


class TestLoadoutPresetBuilder(unittest.TestCase):
    def test_build_warrior_main_and_bot(self) -> None:
        main_frames = lc.build_actor_loadout_frames(
            1, lc.WARRIOR_L1_PRESET, is_main_player=True, include_shield=True
        )
        self.assertEqual(len(main_frames), 3)
        self.assertEqual(lc.decode_profession_sync(main_frames[0]).profession_id, 3)
        self.assertEqual(
            lc.decode_actor_equip_sync(main_frames[1]).items,
            (lc.EquipSlotItem(129, 11), lc.EquipSlotItem(130, 20)),
        )
        self.assertEqual(
            [(e.skill_id, e.skill_level) for e in lc.decode_skill_list_sync(main_frames[2]).skills],
            [(3, 1), (4, 1)],
        )

        bot_frames = lc.build_actor_loadout_frames(
            0x70000001, lc.WARRIOR_L1_PRESET, is_main_player=False, include_shield=False
        )
        self.assertEqual(len(bot_frames), 2)
        self.assertEqual(lc.decode_profession_sync(bot_frames[0]).char_id, 0x70000001)
        self.assertEqual(
            lc.decode_actor_equip_sync(bot_frames[1]).items,
            (lc.EquipSlotItem(129, 11),),
        )

    def test_build_villager_omits_04_24_when_no_weapon_item_id(self) -> None:
        frames = lc.build_actor_loadout_frames(
            1, lc.VILLAGER_L1_PRESET, is_main_player=True
        )
        self.assertEqual(len(frames), 2)
        self.assertEqual(lc.decode_profession_sync(frames[0]).profession_id, 1)
        self.assertEqual(
            [(e.skill_id, e.skill_level) for e in lc.decode_skill_list_sync(frames[1]).skills],
            [(2, 1)],
        )

    def test_build_worker_l1(self) -> None:
        frames = lc.build_actor_loadout_frames(
            1, lc.WORKER_L1_PRESET, is_main_player=True
        )
        self.assertEqual(len(frames), 3)
        self.assertEqual(lc.decode_profession_sync(frames[0]).profession_id, 2)
        self.assertEqual(
            lc.decode_actor_equip_sync(frames[1]).items,
            (lc.EquipSlotItem(129, 10),),
        )
        self.assertEqual(
            [e.skill_id for e in lc.decode_skill_list_sync(frames[2]).skills],
            [13, 14, 15],
        )


class TestStaticAnchorsReproducible(unittest.TestCase):
    def test_recover_script_passes_on_shipped_assets(self) -> None:
        from tools import recover_myhero_loadout_protocol as rec

        if not (rec.DEFAULT_DLL.is_file() and rec.DEFAULT_CATALOG.is_file() and rec.DEFAULT_V3_DIR.is_dir()):
            self.skipTest("shipped DLL/catalog/v3 archive not present")
        report = rec.build_report(rec.DEFAULT_DLL, rec.DEFAULT_CATALOG, rec.DEFAULT_V3_DIR)
        self.assertTrue(report["all_checks_passed"])
        self.assertEqual(report["dll_verification"]["instruction_anchors"]["failed"], 0)
        self.assertEqual(report["dll_verification"]["string_anchors"]["failed"], 0)
        self.assertEqual(report["dll_verification"]["vtable_checks"]["failed"], 0)
        self.assertEqual(report["dll_verification"]["equip_pos_switch_04_24"]["failed"], 0)
        self.assertEqual(report["catalog_and_asset_verification"]["failed"], 0)
        self.assertTrue(report["codec_self_test"]["ok"])


if __name__ == "__main__":
    unittest.main()
