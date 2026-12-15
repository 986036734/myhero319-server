"""Static recovery and anchor verification tool for MyHero daily sign-in protocol.

Read-only static analysis against legacy ``EngineCore.dll`` and v3 TBL32/asset
archives:
- Verifies SHA256 (``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``)
  and ``ImageBase = 0x10000000`` on both ``EngineCore.dll`` copies.
- Verifies byte-exact x86 instruction anchors, switch dispatch targets, vtable
  slots, and ASCII string literals via ``PeImage`` + ``Capstone``.
- Reads v3 ``LoginSignReward.tbl32``, ``UserReward.tbl32``, ``ItemBase.tbl32``,
  and cross-checks ``EveryDaySign.lua``, ``EveryDaySign_Btn.lua``,
  ``EveryDaySign.layout``, and ``MainOption.lua`` via ``PairedArchive`` +
  ``parse_tblx_rows``.
- Distinguishes static UI placeholders (``EveryDaySign.layout`` skins) from
  authoritative ``LoginSignReward.tbl32`` rows and documents earliest unknown
  protocol points honestly.
- Exercises pure-data round-trips on ``server/myhero_signin_codec.py``.
- Writes ``artifacts/reports/gemini_signin_protocol_20261201.json`` when
  ``--write-report`` is passed.

Does NOT execute any PE/Lua/Flash binary, start/stop services, or access network/DB.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Dict, List, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_money_codec import decode_money_snapshot  # noqa: E402
from server.myhero_postauth_codec import (  # noqa: E402
    DailySignStateResponse,
    QueryDailySignRequest,
)
from server.myhero_signin_codec import (  # noqa: E402
    DailySignRequest,
    ExpRewardEffectNotice,
    GetWeekSignRewardRequest,
    ItemRewardEffectNotice,
    MoneyRewardEffectNotice,
    SignInCatalog,
    SignInCodecError,
    build_signin_reward_frames,
    decode_c2s_signin_packet,
    encode_daily_sign_state_packet,
)
from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

EXPECTED_DLL_SHA256 = (
    "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
)
EXPECTED_IMAGE_BASE = 0x10000000

DLL_PATHS: Tuple[Path, ...] = (
    REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll",
    REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll",
)
V3_DIR = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT_PATH = (
    REPO_ROOT / "artifacts" / "reports" / "gemini_signin_protocol_20261201.json"
)

INSTRUCTION_ANCHORS: Tuple[Tuple[int, str, str], ...] = (
    (
        0x100AE54E,
        "be98bc9c10e838020000",
        "GamePro_Square::Enter passes 0x109cbc98 to 0x100ae790",
    ),
    (
        0x100AE790,
        "83ec0c803e00",
        "0x100ae790 checks [esi] (has_queried) before sending C2S 07/60",
    ),
    (
        0x100AE798,
        "8d0424c6042407c64424016089442404c744240802",
        "0x100ae790 builds 2B C2S 07/60",
    ),
    (
        0x100AE7B0,
        "e8eb5c28008b108b521c8d4c24045168680c00008bc8ffd2c60601",
        "0x100ae790 sends C2S 07/60 via event 0xc68 and sets [esi]=1",
    ),
    (
        0x100C0649,
        "891d9cbc9c10881da0bc9c10881da1bc9c10881d98bc9c10",
        "ReturnToLogin clears DailySign singleton 0x109cbc98..0x109cbca1",
    ),
    (
        0x100808A6,
        "c7442410007408106a048d542414526a006a006a0068a0652f10684c0586108d4c2430e8",
        "Lua registers DailySign -> 0x10087400",
    ),
    (
        0x100808CE,
        "6a048d442414506a006a006a0068a0652f1068580586108d4c2430c744242c60740810e8ea962700",
        "Lua registers GetWeekSignReward -> 0x10087460",
    ),
    (
        0x1008091E,
        "6a048d542414526a006a006a0068a0652f1068840586108d4c2430c744242c507a0810e89a962700",
        "Lua registers RequestOpenDailySignWindow -> 0x10087a50",
    ),
    (
        0x10087420,
        "8d0424c6042407c64424016489442404c744240802000000e863d02a008b108b521c8d4c24045168680c00008bc8ffd2",
        "DailySign() builds and sends 2B C2S 07/64 via event 0xc68",
    ),
    (
        0x10087480,
        "8d0424c6042407c64424016589442404c744240802000000e803d02a008b108b521c8d4c24045168680c00008bc8ffd2",
        "GetWeekSignReward() builds and sends 2B C2S 07/65 via event 0xc68",
    ),
    (
        0x10087A74,
        "6a018bc88b421c68292d0000ffd06898bc9c10e804",
        "RequestOpenDailySignWindow fires 0x2d29 and calls 0x100aeb90(0x109cbc98)",
    ),
    (
        0x100811F9,
        "0fb646014883f8680f87bb0d00000fb680cc200810ff2485ec1f0810",
        "GamePro_Base::fam07 dispatches cmd 0x01..0x69 via 0x100820cc / 0x10081fec",
    ),
    (
        0x10081F5F,
        "0fb67e02e8f8c7020050897804e81fcc02008a5e03e8e7c7020050885808e80ecc02008a5e04e8d6c7020050885809e8fdcb0200",
        "GamePro_Base::fam07 07/62 stores sign_days(+4), signed_today(+8), week_reward(+9)",
    ),
    (
        0x100AEC14,
        "8b442418",
        "0x100aeb90 loops day 1..7 querying tableLoginSignReward",
    ),
    (
        0x100AEC8C,
        "3bc872107505385a087509889c24ac000000eb08c68424ac000000013bc80f96c0",
        "0x100aeb90 computes m_nSighed and m_nCanSign (day <= sign_days)",
    ),
    (
        0x100AF146,
        "8b44241c4083c40483f807894424180f8eb5faffff",
        "0x100aeb90 loop upper bound day <= 7",
    ),
    (
        0x100AF169,
        "33c9385e080f94c15168302d00008bc8ffd2e8205328000fb64e098b108b521c51682b2d00008bc8ffd2",
        "0x100aeb90 fires 0x2d30 (Btn_ShowEffect) and 0x2d2b (SetWeedRewardCanGet)",
    ),
    (
        0x10083017,
        "e8d450fbff0fb74b030fb653025152e8f5a6fbff",
        "GameProcedure::fam06 06/2f -> 0x1003d720(notice_type, item_base_id)",
    ),
    (
        0x1003D7F5,
        "0fb644246483e801742083e802753de8976c2f008b4c2438397c244c73048d4c243851682c",
        "0x1003d720 emits 0x2d2c (RewardEffect) when notice_type == 3",
    ),
    (
        0x10081215,
        "e8d66efbff0fb64e0251e85cc6fbff",
        "GamePro_Base::fam07 07/5e -> 0x1003d880(notice_type)",
    ),
    (
        0x1003D8A6,
        "0fb644245883e8010f848900000083e8020f85",
        "0x1003d880 dispatches notice_type == 3 -> 0x2d2c (Program_Num_Exp)",
    ),
    (
        0x100835F9,
        "e8f24afbff0fb646026a0350e8d6a3fbff",
        "GameProcedure::fam15 15/04 -> 0x1003d9e0(notice_type, 3) (Stars/cash)",
    ),
    (
        0x10083610,
        "e8db4afbff0fb64e026a0151e8bfa3fbff",
        "GameProcedure::fam15 15/05 -> 0x1003d9e0(notice_type, 1) (Sapphire/bind)",
    ),
    (
        0x10083627,
        "e8c44afbff0fb656026a0252e8a8a3fbff",
        "GameProcedure::fam15 15/06 -> 0x1003d9e0(notice_type, 2) (Diamond/unbind)",
    ),
    (
        0x1003DA4F,
        "0fb644243c83e80189742434be08000000742083e802753de8346a2f008b4c24103974242473048d4c241051682c",
        "0x1003d9e0 emits 0x2d2c (RewardEffect) when notice_type == 3",
    ),
    (
        0x100B6052,
        "8b450c8b4c24145056e850b1fcff",
        "GamePro_Main::fam07 default delegates to GamePro_Base::fam07 (0x100811b0)",
    ),
)

STRING_ANCHORS: Tuple[Tuple[int, bytes, str], ...] = (
    (0x1086054C, b"DailySign", "Lua function name DailySign"),
    (0x10860558, b"GetWeekSignReward", "Lua function name GetWeekSignReward"),
    (0x10860584, b"RequestOpenDailySignWindow", "Lua function name RequestOpenDailySignWindow"),
    (0x10861508, b"tableLoginSignReward", "LoginSignReward table lookup string"),
    (0x1087DD08, b"LoginSignReward.tbl32", "LoginSignReward table filename"),
    (0x1085D624, b"tableUserReward", "UserReward table lookup string (separate feature)"),
    (0x1085D634, b"Program_Num_Exp", "EXP fly-icon key"),
    (0x1085D644, b"Program_Num_Diamond", "Diamond fly-icon key"),
    (0x1085D658, b"Program_Num_Stars", "Stars fly-icon key"),
    (0x1085D66C, b"Program_Num_Sapphire", "Sapphire fly-icon key"),
    (0x10869420, b"ege_SignReward_EveryDaySign_SwitchWindow", "Event 0x2d29"),
    (0x1086944C, b"ege_SignReward_EveryDaySign_SetRewardInfo", "Event 0x2d2a"),
    (0x10869478, b"ege_SignReward_EveryDaySign_SetWeedRewardCanGet", "Event 0x2d2b"),
    (0x108694A8, b"ege_SignReward_EveryDaySign_RewardEffect", "Event 0x2d2c"),
    (0x10869534, b"ege_SignReward_EveryDaySignBtn_SwitchWindow", "Event 0x2d2f"),
    (0x10869560, b"ege_SignReward_EveryDaySignBtn_ShowEffect", "Event 0x2d30"),
)

VTABLE_FAM07_EXPECTED: Tuple[Tuple[str, int, int], ...] = (
    ("GamePro_Login", 0x108621FC, 0x100BACF0),
    ("GamePro_CharSelect", 0x10861DC4, 0x100BACF0),
    ("GamePro_CharCreate", 0x1085DE2C, 0x100BACF0),
    ("GamePro_Square", 0x108614B4, 0x100BACF0),
    ("GamePro_Hall", 0x108624F4, 0x100BACF0),
    ("GamePro_PrepareRoom", 0x10861994, 0x100B0790),
    ("GamePro_Main", 0x10861CCC, 0x100B5BF0),
)


def _find_direct_e8_callers(pe: PeImage, target_va: int) -> List[int]:
    t_va, t_sz = pe.span(".text")
    code = pe.read(t_va, t_sz)
    callers: List[int] = []
    for off in range(len(code) - 5):
        if code[off] == 0xE8:
            rel = struct.unpack_from("<i", code, off + 1)[0]
            if t_va + off + 5 + rel == target_va:
                callers.append(t_va + off)
    return callers


def verify_static_anchors() -> Dict[str, Any]:
    """Run all read-only DLL, TBL32, archive asset, and codec verifications."""
    dll_hashes: Dict[str, Any] = {}
    pe_objs: List[PeImage] = []
    for dll_path in DLL_PATHS:
        if not dll_path.exists():
            raise FileNotFoundError(f"Missing required EngineCore.dll: {dll_path}")
        raw_bytes = dll_path.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        if sha != EXPECTED_DLL_SHA256:
            raise RuntimeError(f"Unexpected SHA256 on {dll_path}: {sha}")
        pe = PeImage(dll_path)
        if pe.image_base != EXPECTED_IMAGE_BASE:
            raise RuntimeError(
                f"Unexpected ImageBase on {dll_path}: 0x{pe.image_base:08x}"
            )
        rel = dll_path.relative_to(REPO_ROOT).as_posix()
        dll_hashes[rel] = {
            "sha256": sha,
            "image_base": f"0x{pe.image_base:08x}",
            "size_bytes": len(raw_bytes),
        }
        pe_objs.append(pe)

    pe = pe_objs[0]
    other_pe = pe_objs[1]
    cs = Cs(CS_ARCH_X86, CS_MODE_32)

    anchor_results: List[Dict[str, Any]] = []
    for va, expected_hex, label in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read(va, len(expected))
        actual_other = other_pe.read(va, len(expected))
        if actual != expected or actual_other != expected:
            raise RuntimeError(
                f"Anchor mismatch at 0x{va:08x} ({label}): "
                f"expected={expected_hex} actual={actual.hex()}"
            )
        disasm = [
            f"0x{insn.address:08x}: {insn.mnemonic} {insn.op_str}".rstrip()
            for insn in cs.disasm(actual, va)
        ]
        anchor_results.append(
            {
                "va": f"0x{va:08x}",
                "bytes_hex": expected_hex,
                "label": label,
                "disasm": disasm,
                "matched": True,
            }
        )

    string_results: List[Dict[str, Any]] = []
    for va, expected_bytes, label in STRING_ANCHORS:
        actual_bytes = pe.cstring(va)
        if actual_bytes != expected_bytes or other_pe.cstring(va) != expected_bytes:
            raise RuntimeError(
                f"String anchor mismatch at 0x{va:08x}: expected={expected_bytes!r}, got={actual_bytes!r}"
            )
        string_results.append(
            {
                "va": f"0x{va:08x}",
                "text": expected_bytes.decode("ascii"),
                "label": label,
                "matched": True,
            }
        )

    # Family 0x07 switch table verification (GamePro_Base 0x100811b0)
    idx_tbl = pe.read(0x100820CC, 0x69)
    jmp_tbl = [
        struct.unpack_from("<I", pe.read(0x10081FEC + i * 4, 4))[0]
        for i in range(max(idx_tbl) + 1)
    ]
    fam07_cases = {
        f"07/{cmd:02x}": f"0x{jmp_tbl[idx_tbl[cmd - 1]]:08x}"
        for cmd in (0x5E, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x69)
    }
    expected_fam07 = {
        "07/5e": "0x10081215",
        "07/60": "0x10081fc2",
        "07/61": "0x10081f50",
        "07/62": "0x10081f5f",
        "07/63": "0x10081d61",
        "07/64": "0x10081fc2",
        "07/65": "0x10081fc2",
        "07/66": "0x10081f95",
        "07/69": "0x10081fb3",
    }
    if fam07_cases != expected_fam07:
        raise RuntimeError(f"Unexpected fam07 cases: {fam07_cases}")

    # Vtable slot +0x18 verification
    vtable_checks: List[Dict[str, Any]] = []
    for name, vt_va, expected_fn in VTABLE_FAM07_EXPECTED:
        actual_fn = pe.dword(vt_va + 0x18)
        if actual_fn != expected_fn:
            raise RuntimeError(
                f"{name} vtable+0x18 mismatch: expected 0x{expected_fn:08x}, got 0x{actual_fn:08x}"
            )
        vtable_checks.append(
            {
                "class": name,
                "vtable_va": f"0x{vt_va:08x}",
                "slot_0x18_va": f"0x{actual_fn:08x}",
                "matched": True,
            }
        )

    # Direct E8 callers of key DailySign helpers
    callers = {
        "0x100ae790 (C2S 07/60 Square::Enter sender)": [
            f"0x{va:08x}" for va in _find_direct_e8_callers(pe, 0x100AE790)
        ],
        "0x100ae760 (DailySign singleton getter)": [
            f"0x{va:08x}" for va in _find_direct_e8_callers(pe, 0x100AE760)
        ],
        "0x100aeb90 (EveryDaySign UI updater)": [
            f"0x{va:08x}" for va in _find_direct_e8_callers(pe, 0x100AEB90)
        ],
        "0x1003d880 (07/5e EXP reward effect)": [
            f"0x{va:08x}" for va in _find_direct_e8_callers(pe, 0x1003D880)
        ],
        "0x1003d9e0 (15/04..06 money reward effect)": [
            f"0x{va:08x}" for va in _find_direct_e8_callers(pe, 0x1003D9E0)
        ],
    }

    # Read-only v3 PairedArchive table & asset inspection
    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        sign_rec, _, sign_raw = archive.read_by_name("LoginSignReward.tbl32")
        user_reward_rec, _, user_reward_raw = archive.read_by_name("UserReward.tbl32")
        item_rec, _, item_raw = archive.read_by_name("ItemBase.tbl32")
        sign_parsed = parse_tblx_rows(sign_raw)
        user_reward_parsed = parse_tblx_rows(user_reward_raw)
        item_parsed = parse_tblx_rows(item_raw)

        catalog = SignInCatalog.from_tblx_rows(
            sign_parsed["rows"], item_parsed["rows"]
        )

        lua_signin_bytes = archive.read_record(archive.records[115], archive.entries[115])
        lua_btn_bytes = archive.read_record(archive.records[1070], archive.entries[1070])
        lua_mainopt_bytes = archive.read_record(archive.records[5595], archive.entries[5595])
        layout_signin_bytes = archive.read_record(archive.records[4704], archive.entries[4704])

        if b"DailySign()" not in lua_signin_bytes or b"GetWeekSignReward()" not in lua_signin_bytes:
            raise RuntimeError("EveryDaySign Lua missing DailySign()/GetWeekSignReward()")
        if b"RequestOpenDailySignWindow()" not in lua_btn_bytes:
            raise RuntimeError("EveryDaySign_Btn Lua missing RequestOpenDailySignWindow()")
        if b"ege_SignReward_EveryDaySign_RewardEffect" not in lua_mainopt_bytes:
            raise RuntimeError("MainOption Lua missing RewardEffect handler")
        if b"EveryDaySign_BagRewardBtn" not in layout_signin_bytes:
            raise RuntimeError("EveryDaySign.layout missing EveryDaySign_BagRewardBtn")
    finally:
        archive.close()

    # Pure-data codec round-trip self-checks
    assert decode_c2s_signin_packet(QueryDailySignRequest().encode()) == QueryDailySignRequest()
    assert decode_c2s_signin_packet(DailySignRequest().encode()) == DailySignRequest()
    assert decode_c2s_signin_packet(GetWeekSignRewardRequest().encode()) == GetWeekSignRewardRequest()
    assert DailySignRequest().encode() == b"\x07\x64"
    assert GetWeekSignRewardRequest().encode() == b"\x07\x65"
    state_bytes = encode_daily_sign_state_packet(
        sign_days=3, signed_today=1, week_reward_can_get=0
    )
    assert DailySignStateResponse.decode(state_bytes) == DailySignStateResponse(
        sign_days=3, signed_today=1, u8_at_04=0
    )
    assert ItemRewardEffectNotice.decode(
        ItemRewardEffectNotice(item_base_id=9994, notice_type=3).encode()
    ) == ItemRewardEffectNotice(item_base_id=9994, notice_type=3)
    assert ExpRewardEffectNotice.decode(
        ExpRewardEffectNotice(notice_type=3).encode()
    ) == ExpRewardEffectNotice(notice_type=3)
    for cur in ("cash", "bind", "unbind"):
        pkt = MoneyRewardEffectNotice(currency=cur, notice_type=3)
        assert MoneyRewardEffectNotice.decode(pkt.encode()) == pkt
    sample_frames = build_signin_reward_frames(
        sign_days=2,
        signed_today=1,
        week_reward_can_get=0,
        reward=catalog.day_reward(2),
        cash=800,
        bind=0,
        unbind=10,
    )
    assert [f[:2] for f in sample_frames] == [
        b"\x07\x62",
        b"\x15\x03",
        b"\x15\x04",
        b"\x15\x06",
    ]
    assert decode_money_snapshot(sample_frames[1]).unbind == 10
    try:
        decode_c2s_signin_packet(b"\x07\x64\xff\x00\x00\x00")
        raise AssertionError("tampered 07/64 with extra bytes should be rejected")
    except SignInCodecError:
        pass

    active_rows_summary = [
        {
            "ID": e.reward_id,
            "exp": e.exp,
            "diamond": e.diamond,
            "star": e.star,
            "blue_stone": e.blue_stone,
            "items": [
                {
                    "item_id": it.item_id,
                    "quantity": it.quantity,
                    "bound": it.bound,
                    "duration_seconds": it.duration_seconds,
                    "max_stack": it.max_stack,
                }
                for it in e.items
            ],
        }
        for e in (catalog.week_reward(), *(catalog.day_reward(d) for d in range(1, 8)))
    ]

    return {
        "schema_version": "1.0",
        "workline": "G3-phase1",
        "scope_note": (
            "Static EngineCore.dll, v3 PairedArchive TBL32/Lua/layout evidence, "
            "and pure-data codec validation; NOT live original client acceptance."
        ),
        "dll_verification": dll_hashes,
        "protocol_packets": [
            {
                "direction": "C2S",
                "family": "0x07",
                "command": "0x60",
                "length_bytes": 2,
                "layout": "07 60",
                "caller": "GamePro_Square::Enter (0x100ae553 -> 0x100ae790), gated by [0x109cbc98]==0",
                "codec": "server/myhero_postauth_codec.py::QueryDailySignRequest",
            },
            {
                "direction": "S2C",
                "family": "0x07",
                "command": "0x62",
                "length_bytes": 5,
                "layout": "07 62 <u8 sign_days> <u8 signed_today> <u8 week_reward_can_get>",
                "dispatch": "GamePro_Base::fam07 (0x10081f5f) -> 0x109cbc98(+4,+8,+9) -> 0x100aeb90",
                "day_indexing_invariant": (
                    "1-based day index (1..7). Client checks day <= sign_days for m_nCanSign; "
                    "sign_days=0 disables all 7 Sign buttons."
                ),
                "codec": "server/myhero_postauth_codec.py::DailySignStateResponse",
            },
            {
                "direction": "C2S",
                "family": "0x07",
                "command": "0x64",
                "length_bytes": 2,
                "layout": "07 64",
                "caller": "Lua DailySign() (0x100808a6 -> 0x10087400 -> event 0xc68)",
                "codec": "server/myhero_signin_codec.py::DailySignRequest",
            },
            {
                "direction": "C2S",
                "family": "0x07",
                "command": "0x65",
                "length_bytes": 2,
                "layout": "07 65",
                "caller": "Lua GetWeekSignReward() (0x100808ce -> 0x10087460 -> event 0xc68)",
                "codec": "server/myhero_signin_codec.py::GetWeekSignRewardRequest",
            },
            {
                "direction": "S2C",
                "family": "0x06",
                "command": "0x2f",
                "length_bytes": 5,
                "layout": "06 2f <u8 notice_type=3> <u16_le item_base_id>",
                "dispatch": "GameProcedure::fam06 (0x10083017 -> 0x1003d720) -> event 0x2d2c",
                "codec": "server/myhero_signin_codec.py::ItemRewardEffectNotice",
            },
            {
                "direction": "S2C",
                "family": "0x07",
                "command": "0x5e",
                "length_bytes": 3,
                "layout": "07 5e <u8 notice_type=3>",
                "dispatch": "GamePro_Base::fam07 (0x10081215 -> 0x1003d880) -> event 0x2d2c (Program_Num_Exp)",
                "codec": "server/myhero_signin_codec.py::ExpRewardEffectNotice",
            },
            {
                "direction": "S2C",
                "family": "0x15",
                "command": "0x04 / 0x05 / 0x06",
                "length_bytes": 3,
                "layout": "15 <04|05|06> <u8 notice_type=3>",
                "dispatch": "GameProcedure::fam15 (0x100835f9..0x1008363b -> 0x1003d9e0) -> event 0x2d2c",
                "mapping": {
                    "15/04": "money_type=3 -> Program_Num_Stars (cash)",
                    "15/05": "money_type=1 -> Program_Num_Sapphire (bind)",
                    "15/06": "money_type=2 -> Program_Num_Diamond (unbind)",
                },
                "codec": "server/myhero_signin_codec.py::MoneyRewardEffectNotice",
            },
        ],
        "tables": {
            "LoginSignReward.tbl32": {
                "record_id": sign_rec.record_id,
                "row_count": len(sign_parsed["rows"]),
                "row_size": sign_parsed["row_size"],
                "fields": sign_parsed["fields"],
                "active_rows_0_to_7": active_rows_summary,
                "duplicate_decade_groups_note": (
                    "Rows 10..17, 20..27, 30..37 duplicate 0..7 and have no reader "
                    "in EngineCore.dll (0x100aeb90 queries IDs 1..7 only; ID=0 is 7-day gift bag 9994)."
                ),
            },
            "UserReward.tbl32": {
                "record_id": user_reward_rec.record_id,
                "row_count": len(user_reward_parsed["rows"]),
                "row_size": user_reward_parsed["row_size"],
                "client_consumer_va": "0x100262b0",
                "disposition": "separate_level_reward_feature_deferred_from_phase1",
            },
            "ItemBase.tbl32": {
                "record_id": item_rec.record_id,
                "allowed_signin_item_ids": sorted(catalog.allowed_item_ids),
            },
        },
        "ui_placeholder_separation": {
            "EveryDaySign.layout_record_id": 4704,
            "EveryDaySign.lua_record_id": 115,
            "EveryDaySign_Btn.lua_record_id": 1070,
            "MainOption.lua_record_id": 5595,
            "note": (
                "Static skins in EveryDaySign.layout (e.g. New_img_POP_02, New_img_POP_01, "
                "New_img_Quest_Reward_*) are editor placeholders; runtime display and amounts "
                "come from S2C 07/62 + LoginSignReward.tbl32 via 0x100aeb90."
            ),
        },
        "unclosed_items_and_earliest_unknown": [
            {
                "item": "No dedicated DailySign rejection/error S2C opcode in GamePro_Base::fam07",
                "earliest_unknown": "0x100811b0 switch maps S2C 07/64 and 07/65 to default 0x10081fc2 (no-op)",
                "handling": (
                    "Server returns authoritative S2C 07/62 on idempotent same-day retry without granting, "
                    "and raises explicit service error / rolls back tx on invalid or full-bag claim."
                ),
            },
            {
                "item": "LoginSignReward rows 10..17, 20..27, 30..37 purpose",
                "earliest_unknown": "EngineCore.dll 0x100aeb90 loop is hardcoded 1..7",
                "handling": "Parsed in catalog.all_rows for auditability; active UI/service uses IDs 0..7.",
            },
            {
                "item": "Opening item 9994 (7天礼包) & UserReward/Quest/Ranking/MagicBox",
                "earliest_unknown": "Out of G3 Phase 1 scope (item-use belongs to G2; quests/rank/magicbox to later phases)",
                "handling": "9994 is persisted into Main bag on GetWeekSignReward; item opening is left to G2.",
            },
        ],
        "anchor_verification": {
            "instruction_anchors_checked": len(anchor_results),
            "instruction_anchors": anchor_results,
            "string_anchors_checked": len(string_results),
            "string_anchors": string_results,
            "fam07_switch_targets": fam07_cases,
            "vtable_fam07_slots": vtable_checks,
            "direct_callers": callers,
        },
        "codec_roundtrip_passed": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-report",
        action="store_true",
        help=f"Write JSON report to {DEFAULT_REPORT_PATH}",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help="Override output JSON report path",
    )
    args = parser.parse_args()

    report = verify_static_anchors()
    if args.write_report:
        args.report_path.parent.mkdir(parents=True, exist_ok=True)
        args.report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    summary = {
        "dll_count": len(report["dll_verification"]),
        "instruction_anchors_checked": report["anchor_verification"]["instruction_anchors_checked"],
        "string_anchors_checked": report["anchor_verification"]["string_anchors_checked"],
        "fam07_switch_targets": report["anchor_verification"]["fam07_switch_targets"],
        "allowed_signin_item_ids": report["tables"]["ItemBase.tbl32"]["allowed_signin_item_ids"],
        "codec_roundtrip_passed": report["codec_roundtrip_passed"],
        "report_written": str(args.report_path) if args.write_report else None,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
