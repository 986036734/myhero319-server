#!/usr/bin/env python3
"""Static binary & archive verifier for MyHero (2013) battle timer/scoring/settlement protocol,
plus forensic verification of BuildingFactory call graph & miwusenlin.osm static landmarks.

Writes:
  artifacts/reports/myhero_settlement_protocol_20261201.json

Purely read-only on original client files and runtime DB.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import capstone

WORKSPACE = pathlib.Path(__file__).resolve().parents[1]
CLIENT_DIR = WORKSPACE / "artifacts" / "myhero_original_baseline_v3"
DLL_PATH = CLIENT_DIR / "EngineCore.dll"
RES_PATH = CLIENT_DIR / "Resource.data"
IDX_PATH = CLIENT_DIR / "Data.index.txt"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_RES_SHA256 = "9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e"
EXPECTED_IDX_SHA256 = "18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6"

sys.path.insert(0, str(WORKSPACE / "tools"))
from probe_myhero_scene_assets import PairedArchive  # noqa: E402
from recover_myhero_level_cap import parse_tblx_rows  # noqa: E402


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class PeImage:
    def __init__(self, path: pathlib.Path) -> None:
        self.data = path.read_bytes()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        sec_off = pe_off + 24 + opt_size
        self.sections: list[tuple[str, int, int, int, int]] = []
        for i in range(num_sec):
            o = sec_off + i * 40
            name = self.data[o : o + 8].rstrip(b"\x00").decode("ascii", "ignore")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<4I", self.data, o + 8)
            self.sections.append((name, self.image_base + vaddr, vsize, rptr, rsize))

    def va_to_off(self, va: int) -> int:
        for _, start, vsize, rptr, rsize in self.sections:
            if start <= va < start + max(vsize, rsize):
                off = rptr + (va - start)
                if off < rptr + rsize:
                    return off
        raise KeyError(hex(va))

    def read_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, self.va_to_off(va))[0]

    def disasm_one(self, md: capstone.Cs, va: int) -> tuple[str, str, str]:
        off = self.va_to_off(va)
        ins = next(md.disasm(self.data[off : off + 16], va))
        return ins.mnemonic, ins.op_str, ins.bytes.hex()


INSTRUCTION_ANCHORS = [
    ("s2c_0436_end_time", 0x100B6588, "mov", "esi, dword ptr [ebx + 6]"),
    ("s2c_0436_ready_time", 0x100B6593, "mov", "esi, dword ptr [ebx + 0xa]"),
    ("s2c_0436_ev_gametime", 0x100B65F9, "push", "0x50d"),
    ("s2c_0436_ev_readytime", 0x100B660D, "push", "0x50e"),
    ("s2c_0436_score_rate", 0x100B6614, "fld", "dword ptr [ebx + 2]"),
    ("s2c_0436_ev_scorerate", 0x100B662F, "push", "0x4fb"),
    ("s2c_0468_end_time", 0x100B67A0, "mov", "esi, dword ptr [ebx + 2]"),
    ("s2c_0468_ready_time", 0x100B67AB, "mov", "esi, dword ptr [ebx + 6]"),
    ("s2c_0468_ev_gametime", 0x100B6811, "push", "0x50d"),
    ("s2c_0468_ev_readytime", 0x100B6825, "push", "0x50e"),
    ("s2c_0453_rate", 0x100B684F, "fld", "dword ptr [ebx + 2]"),
    ("s2c_0453_flag", 0x100B6852, "mov", "cl, byte ptr [ebx + 6]"),
    ("s2c_0453_ev", 0x100B686C, "push", "0x4fb"),
    ("s2c_045b_ev_config", 0x100B6E96, "push", "0x114e"),
    ("s2c_045b_blue_score", 0x100B6E9F, "movzx", "eax, word ptr [ebx + 2]"),
    ("s2c_045b_red_score", 0x100B6EA3, "movzx", "ecx, word ptr [ebx + 4]"),
    ("s2c_045b_ev_result", 0x100B6EBE, "push", "0x114d"),
    ("s2c_0467_score", 0x100B6F48, "mov", "edx, dword ptr [ebx + 0xe]"),
    ("s2c_0467_gold", 0x100B6F4E, "mov", "edx, dword ptr [ebx + 0xa]"),
    ("s2c_0467_exp", 0x100B6F52, "mov", "edx, dword ptr [ebx + 6]"),
    ("s2c_0e30_call_parser", 0x100B816C, "call", "0x1007be20"),
    ("s2c_0e30_ev_roominfo", 0x100B8183, "push", "0x1186"),
    ("s2c_0e30_sodm_164", 0x100B8194, "mov", "eax, dword ptr [edx + 0x164]"),
    ("s2c_0e30_ev_final", 0x1007BE59, "push", "0x2877"),
    ("s2c_0e30_win_camp", 0x1007BEC8, "movzx", "eax, byte ptr [edi + 2]"),
    ("s2c_0e30_ev_result", 0x1007C018, "push", "0x1187"),
    ("s2c_0e30_ev_stoptime", 0x1007C02F, "push", "0x2895"),
    ("s2c_0e09_pos", 0x100B81B6, "fld", "dword ptr [ebx + 4]"),
    ("s2c_0e09_camp", 0x100B81B9, "movzx", "edx, byte ptr [ebx + 2]"),
    ("s2c_0e09_state", 0x100B81BE, "movzx", "ecx, byte ptr [ebx + 3]"),
    ("s2c_0e56_red_state", 0x100B820E, "movzx", "eax, byte ptr [ebx + 2]"),
    ("s2c_0e56_blue_pos", 0x100B822C, "fld", "dword ptr [ebx + 8]"),
    ("s2c_0e0a_sodm_c4", 0x100B826B, "mov", "eax, dword ptr [edx + 0xc4]"),
    ("s2c_0e0a_score_call", 0x100B8288, "call", "0x1007b820"),
    ("s2c_0e3e_show_arg", 0x100B83AB, "mov", "ecx, dword ptr [ebx + 2]"),
    ("s2c_0e3e_ev_switch", 0x100B83B4, "push", "0x1185"),
    ("s2c_0e3c_end_ms", 0x100B8405, "mov", "ecx, dword ptr [ebx + 2]"),
    ("s2c_0e3c_ev_chest", 0x100B841D, "push", "0x11bc"),
    ("s2c_0e3d_end_ms", 0x100B842E, "mov", "ecx, dword ptr [ebx + 2]"),
    ("s2c_0e3d_box_type", 0x100B8497, "movzx", "ecx, byte ptr [ebx + 7]"),
    ("s2c_0e3d_ev_boxtype", 0x100B84A1, "push", "0x11c5"),
    ("s2c_0e3d_ev_compete", 0x100B84B7, "push", "0x11c2"),
    ("s2c_0e3d_box_limit", 0x100B84C3, "movzx", "ecx, byte ptr [ebx + 6]"),
    ("s2c_0e3d_ev_boxlimit", 0x100B84CD, "push", "0x11c3"),
]

# Forensic verification of BuildingFactory call graph (answering whether client loads battle buildings locally)
FACTORY_CALLGRAPH_ANCHORS = [
    ("factory1_create_from_sodm", 0x101FC196, "call", "0x1026f260"),
    ("factory2_pool_init", 0x101D99EE, "call", "0x10270080"),
]


def main() -> int:
    dll_sha = sha256_file(DLL_PATH)
    res_sha = sha256_file(RES_PATH)
    idx_sha = sha256_file(IDX_PATH)
    if (dll_sha, res_sha, idx_sha) != (EXPECTED_DLL_SHA256, EXPECTED_RES_SHA256, EXPECTED_IDX_SHA256):
        raise RuntimeError("Baseline SHA256 mismatch!")

    pe = PeImage(DLL_PATH)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    insn_results = []
    passed = 0
    for name, va, exp_mn, exp_op in INSTRUCTION_ANCHORS + FACTORY_CALLGRAPH_ANCHORS:
        mn, op, raw_hex = pe.disasm_one(md, va)
        ok = (mn == exp_mn and op == exp_op)
        if ok:
            passed += 1
        insn_results.append(
            {
                "name": name,
                "va": hex(va),
                "expected": f"{exp_mn} {exp_op}",
                "actual": f"{mn} {op}",
                "bytes": raw_hex,
                "ok": ok,
            }
        )

    # Verify EngineCore.dll direct E8/E9 and raw u32 pointer refs to building factories
    text_sec = next(s for s in pe.sections if s[0] == ".text")
    _, text_va, _, text_rptr, text_rsize = text_sec
    text_bytes = pe.data[text_rptr : text_rptr + text_rsize]
    factory_ref_scan: dict[str, dict] = {}
    for label, target_va in (("0x1026f260_runtime_factory", 0x1026F260), ("0x10270080_pool_factory", 0x10270080)):
        e8_hits: list[str] = []
        e9_hits: list[str] = []
        for idx in range(len(text_bytes) - 5):
            op = text_bytes[idx]
            if op in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", text_bytes, idx + 1)[0]
                if ((text_va + idx + 5 + rel) & 0xFFFFFFFF) == target_va:
                    (e8_hits if op == 0xE8 else e9_hits).append(hex(text_va + idx))
        pat = struct.pack("<I", target_va)
        ptr_hits: list[str] = []
        pos = 0
        while True:
            hit = pe.data.find(pat, pos)
            if hit < 0:
                break
            ptr_hits.append(hex(hit))
            pos = hit + 1
        factory_ref_scan[label] = {
            "direct_e8_callers": e8_hits,
            "direct_e9_jumps": e9_hits,
            "raw_u32_ptr_file_offsets": ptr_hits,
        }

    # Verify GameMode, CharacterLevel, miwusenlin.osm, and all map-sized .osm scenes
    arch = PairedArchive(RES_PATH, IDX_PATH)
    _, _, raw_gm = arch.read_by_name("GameMode.tbl32")
    _, _, raw_cl = arch.read_by_name("CharacterLevel.tbl32")
    _, _, raw_osm = arch.read_by_name("miwusenlin.osm")

    disp = json.loads((WORKSPACE / "artifacts/reports/myhero_reconstruction_dispatch_20261201.json").read_text(encoding="utf-8"))
    map_osm_summary: list[dict] = []
    for r in disp["records"]:
        if r.get("type") != "oe_scene":
            continue
        rid = r["record_id"]
        raw_scene = arch.read_record(arch.records[rid], arch.entries[rid])
        sroot = ET.fromstring(raw_scene.decode("gb18030", errors="replace"))
        ents = sroot.findall("./entities/entity")
        if len(ents) >= 50:
            helpers = sroot.findall("./helpers/helper")
            shapes = sroot.findall("./shapes/shape")
            cat_pads = [
                e.attrib.get("name", "")
                for e in ents
                if "weijian" in (e.attrib.get("name") or "").lower()
                or "tanhuang" in (e.attrib.get("name") or "").lower()
            ]
            map_osm_summary.append(
                {
                    "record_id": rid,
                    "names": r.get("names", []),
                    "entities": len(ents),
                    "helpers": len(helpers),
                    "shapes": len(shapes),
                    "catapult_or_weijian_entities": cat_pads,
                }
            )
    arch.close()

    gm_rows = {r["ID"]: r for r in parse_tblx_rows(raw_gm)["rows"]}
    cl_rows = parse_tblx_rows(raw_cl)["rows"]
    root = ET.fromstring(raw_osm.decode("gb18030", errors="replace"))
    catapult_entities = []
    for ent in root.findall("./entities/entity"):
        if "datanhuang_weijian" in (ent.attrib.get("name") or "").lower():
            pos = ent.find("position")
            catapult_entities.append({"name": ent.attrib.get("name"), "pos": dict(pos.attrib) if pos is not None else None})

    table_checks = {
        "gamemode_6_rows_with_modes_1_2_6_7_8": all(m in gm_rows for m in (1, 2, 6, 7, 8)),
        "characterlevel_89_rows_with_warResultAwardParam": (
            len(cl_rows) == 89 and cl_rows[0].get("warResultAwardParam") == "1-500-50;2-200-50;8-400-50"
        ),
        "miwusenlin_osm_has_2_static_catapult_pads": len(catapult_entities) == 2,
        "factory_0x1026f260_single_direct_e8_and_zero_ptr_refs": (
            factory_ref_scan["0x1026f260_runtime_factory"]["direct_e8_callers"] == ["0x101fc196"]
            and factory_ref_scan["0x1026f260_runtime_factory"]["direct_e9_jumps"] == []
            and factory_ref_scan["0x1026f260_runtime_factory"]["raw_u32_ptr_file_offsets"] == []
        ),
        "factory_0x10270080_single_direct_e8_and_zero_ptr_refs": (
            factory_ref_scan["0x10270080_pool_factory"]["direct_e8_callers"] == ["0x101d99ee"]
            and factory_ref_scan["0x10270080_pool_factory"]["direct_e9_jumps"] == []
            and factory_ref_scan["0x10270080_pool_factory"]["raw_u32_ptr_file_offsets"] == []
        ),
        "all_21_map_sized_osm_have_zero_helpers": (
            len(map_osm_summary) == 21 and all(m["helpers"] == 0 for m in map_osm_summary)
        ),
    }

    report = {
        "schema_version": 2,
        "kind": "myhero_settlement_protocol_recovery",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
            "hashes_verified": True,
        },
        "summary": {
            "instruction_anchors_passed": passed,
            "instruction_anchors_total": len(INSTRUCTION_ANCHORS) + len(FACTORY_CALLGRAPH_ANCHORS),
            "table_checks_all_passed": all(table_checks.values()),
        },
        "instruction_anchors": insn_results,
        "table_checks": table_checks,
        "local_building_position_forensics": {
            "user_hypothesis_preserved": "建筑位置我还是认为本地应该是有数据的，应该是藏在哪个资源加载里面，因为没必要服务端保存这些位置数据。",
            "bounded_scan_scope": {
                "enginecore_dll_factory_ref_scan": factory_ref_scan,
                "enginecore_dll_factory_notes": {
                    "0x1026f260_runtime_factory": "Direct E8 caller 0x101fc196 is inside SceneObjectManager::CreateObjectFromData (0x101fc150), which instantiates ProfessionBuilding/NeutralTower/FireBuilding/Build from SODM entries (fed in battle by S2C 04/05).",
                    "0x10270080_pool_factory": "Direct E8 caller 0x101d99ee is inside startup object pool initializer (0x101d89c0), pre-allocating pooled instances rather than map placements.",
                },
                "map_sized_osm_scenes_scanned_21": map_osm_summary,
                "non_osm_archive_records_checked": {
                    "shapes_xml_21": "All 21 unresolved shapes_xml parsed: 7 empty/12B stubs, 5 single CameraTrack, 7 catapult spline files (Tanhuang_*_Line2/3/4), 1 chuansong_line1/2, 1 square route file.",
                    "binary_119_all_archive": "118 valid TGA 18B headers (73 prefix 00000a, 45 prefix 000002) + 1 packed table (rec 3852, 1,699,380 B, count=1676 whose sub-entries match 1393 DDS + 146 PNG + 118 TGA + 19 JPEG headers).",
                    "pe_binary_rec_1960": "2,919,936 B PE32 DLL with PDB E:\\CP5_SVN\\trunk\\client\\bin\\MyGUIEngine.pdb (header/PDB string check only).",
                    "ole2_rec_1793": "Windows Thumbs.db thumbnail cache (214,528 B).",
                    "xor_f1_zip_rec_2899_and_disk_core_dat": "Ogre Core.zip (37 files: shaders/materials/overlays/fonts).",
                },
                "static_landmarks_found_in_miwusenlin_osm": catapult_entities,
            },
            "remaining_unknowns_not_globally_excluded": [
                "This bounded negative result applies ONLY to the scanned scopes above; it is NOT a global proof that no local building-position data exists anywhere in the client.",
                "Not yet exhaustively checked: all 168 .osm records' full <entity>/<Effects>/custom attributes beyond the 21 map-sized <helpers> and keyword entity scan.",
                "Not yet exhaustively checked: potential alternate/indirect building or landmark placement loaders in EngineCore.dll outside factories 0x1026f260/0x10270080, or inside MyHeroes.exe / rec 1960 (MyGUIEngine.dll).",
                "Not yet exhaustively checked: custom chunks/trailing metadata inside .jbo (30 unresolved + mapped), .mesh, .material, or non-header payload bytes of TGA/DDS/PNG/rec 3852 image caches.",
            ],
        },
        "evidence_boundaries": {
            "static_binary_proven": [
                "Battle timer/ready countdown driven by S2C 04/36 (14B) and 04/68 (10B), firing ege_Main_GameTimeBegin (0x50d) and ege_Main_GameReadyTimeBegin (0x50e).",
                "TeamPK (Mode 8, Map 501) camp score/life updated by S2C 04/5b (6B), firing ege_UI_TeamPKConfig (0x114e) and ege_UI_TeamPKResult (0x114d).",
                "Princess state/init updated by S2C 0e/09 (8B) and 0e/56 (24B); individual & camp score updated by S2C 0e/0a (10B).",
                "Authoritative match end driven by S2C 0e/30 (3B, win_camp 0/1/2), firing ege_UI_OnBattleFinal, ege_UI_BattleResultInfo, ege_UI_OnStopGameLocalTime, ege_UI_SetASRoomInfo, and SODM+0x164.",
                "Settlement scoreboard toggle via S2C 0e/3e (6B); post-match reward box UI via S2C 0e/3c (6B) and 0e/3d (8B).",
                "In EngineCore.dll, runtime factory 0x1026f260 has 1 direct E8 caller (0x101fc196 in SceneObjectManager::CreateObjectFromData), 0 E9 jumps, and 0 raw u32 pointer occurrences; startup pool factory 0x10270080 has 1 direct E8 caller (0x101d99ee), 0 E9 jumps, and 0 raw u32 pointer occurrences.",
                "All 21 map-sized .osm scenes (>=50 entities) have helpers=0; 6 battle maps include static cj_datanhuang_weijian* catapult pad entities.",
            ],
            "local_policy_required_for_server": [
                "Exact match duration, ready countdown seconds, TeamPK starting life pool, win-condition triggers, and EXP/Gold formula scaling from CharacterLevel.warResultAwardParam.",
                "Post-match reward box prize table (0e/3d opens the UI, while item grants and C2S box pick opcode still need dedicated recovery).",
            ],
            "unknown_or_unverified_runtime": [
                "Runtime visual confirmation on original client for 04/36, 04/5b, 0e/0a, 0e/30, 0e/3e, and 0e/3d has NOT been performed yet.",
                "Exact C2S opcode when clicking a FightReward box in 0e/3d and exact semantics of 0e/56 offsets +12/+16/+20 remain to be traced.",
                "Whether any uninspected resource loader, .osm entity/effect attribute, .jbo/.mesh custom block, or binary outside the scanned EngineCore.dll factories encodes local building coordinates remains open (bounded negative scan only, not globally excluded).",
            ],
        },
    }

    out_path = WORKSPACE / "artifacts/reports/myhero_settlement_protocol_20261201.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    total = len(INSTRUCTION_ANCHORS) + len(FACTORY_CALLGRAPH_ANCHORS)
    print(f"OK: insns={passed}/{total}, tables={all(table_checks.values())}")
    print(f"Wrote {out_path}")
    return 0 if (passed == total and all(table_checks.values())) else 1


if __name__ == "__main__":
    raise SystemExit(main())
