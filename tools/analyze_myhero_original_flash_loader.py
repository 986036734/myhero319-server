"""Static read-only analyzer for MyHeroes.exe original Flash loader chain.

Reuses PeImage, disassemble, and _va_of_offset from
tools/recover_myhero_prepare_room.py. Never executes any PE or SWF, never
touches the network, registry, services, or any live process.

Commands:
    python tools/analyze_myhero_original_flash_loader.py verify
    python tools/analyze_myhero_original_flash_loader.py emit-report
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.recover_myhero_prepare_room import (  # noqa: E402
    PeImage,
    _va_of_offset,
    describe,
    disassemble,
)

DEFAULT_EXE = ROOT / "artifacts" / "myhero_original_baseline_v3" / "MyHeroes.exe"
DEFAULT_LAUNCH_SWF = ROOT / "artifacts" / "myhero_original_baseline_v3" / "launch.swf"
DEFAULT_LOADING_SWF = ROOT / "artifacts" / "myhero_original_baseline_v3" / "loading.swf"
DEFAULT_OCX = Path(r"C:\Windows\SysWOW64\Macromed\Flash\Flash32_34_0_0_384.ocx")
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_original_flash_loader_20261128.json"

EXPECTED_EXE_SHA256 = "e15a08e25cc30f85abc047d1b92f9179ba57affd7e85fe64a196faaffafb0eef"
EXPECTED_LAUNCH_SWF_SHA256 = "65b1de4ff9af4c86f93fc399776ce8676c0a908b7254a182ce103a1763868c70"

# (va, expected_hex_bytes, claim) for MyHeroes.exe (ImageBase 0x00400000)
EXE_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # ---- Global singleton & startup ----
    (0x0040DC4E, "b820334600", "FUN_0040dc00 returns global launcher singleton 0x00463320"),
    (0x00401969, "b8283b4500", "WinMain extracts embedded SWF resource #106 to loading.swf via FUN_00402340"),
    (0x00401998, "e863c20000", "WinMain acquires singleton 0x00463320 before FUN_0040dfe0"),
    (0x004019A8, "e833c60000", "WinMain calls LauncherInit (FUN_0040dfe0)"),
    (0x0040E048, "e843180000", "LauncherInit loads ./config.ini [launch] and ./user.ini via FUN_0040f890"),
    (0x0040E05B, "ff1504e24400", "LauncherInit calls GetModuleFileNameA to build absolute exe dir prefix in singleton+0x04"),
    (0x0040E272, "b9283b4500", "LauncherInit loads loading.swf via FUN_0040f6e0 before ServerList.txt download"),
    (0x0040E351, "c700b0e34000", "ServerList.txt completion callback installed as 0x0040e3b0"),
    (0x0040E3D2, "e8c9000000", "0x0040e3b0 invokes ShowLaunch (FUN_0040e4a0) after parsing ServerList.txt"),
    # ---- ShowLaunch vs ad_swf branch ----
    (0x0040E4AD, "837e3c00", "ShowLaunch checks singleton+0x3c (m_bGameStarted); 0 -> launch.swf, !=0 -> FUN_0040f430 (ad_swf)"),
    (0x0040E4E3, "b968474500", "ShowLaunch passes 'launch.swf' (0x00454768) to FUN_0040f6e0"),
    (0x0040E520, "6800030000", "ShowLaunch MoveWindow height = 0x300 (768)"),
    (0x0040E525, "6800040000", "ShowLaunch MoveWindow width = 0x400 (1024)"),
    (0x0040E5B3, "e828110000", "FUN_0040e590 loads [launch] ad_swf (singleton+0xcc) only when m_bGameStarted != 0"),
    (0x0040E624, "ffd6", "FUN_0040e590 hides Trident /news HWND (singleton+0x34) when showing ad_swf"),
    # ---- CFlashWnd creation & COM activation ----
    (0x0040F4BB, "68b0000000", "FUN_0040f4b0 allocates 0xb0-byte CFlashWnd object"),
    (0x0040F4E5, "6800000a84", "CFlashWnd dwStyle = 0x840a0000 (WS_POPUP|WS_CLIPSIBLINGS|WS_MINIMIZEBOX|WS_SYSMENU)"),
    (0x0040F4EA, "6800000c00", "CFlashWnd dwExStyle = 0x000c0000 (WS_EX_LAYERED|WS_EX_APPWINDOW)"),
    (0x0040F50E, "894728", "CFlashWnd* stored at singleton+0x28 (0x00463348)"),
    (0x0040F520, "c7808c000000a0e64000", "CFlashWnd+0x8c FlashCall callback set to FUN_0040e6a0"),
    (0x0040F52D, "c78190000000a0f34000", "CFlashWnd+0x90 OnMove callback set to FUN_0040f3a0"),
    (0x0040F53A, "c7829400000050f84000", "CFlashWnd+0x94 OnSysCommand callback set to FUN_0040f850"),
    (0x00403BA5, "c706443f4500", "CFlashWnd primary vtable = 0x00453f44"),
    (0x00403BD4, "c705542f460001000000", "g_bFlashWndAlive (0x00462f54) set to 1 in CFlashWnd ctor"),
    (0x004043D2, "894858", "COleContainerWnd ctor zeroes m_bFixTransparency (+0x58 = 0)"),
    (0x00404607, "894340", "CreateWindowExA HWND stored at CFlashWnd+0x40"),
    (0x0040461D, "ff15b8e44400", "COleContainerWnd::Create calls ole32!OleCreate with CLSID_ShockwaveFlash (0x00453bac)"),
    (0x00404664, "683c424500", "QI(IID_IShockwaveFlash 0x0045423c) stored at CFlashWnd+0x20"),
    (0x0040467C, "6860124500", "QI(IID_IViewObjectEx 0x00451260) stored at CFlashWnd+0x2c"),
    (0x004046B2, "6830124500", "QI(IID_IOleInPlaceObjectWindowless 0x00451230) stored at CFlashWnd+0x34"),
    (0x00404713, "8b917c010000", "Calls IShockwaveFlash::DisableLocalSecurity (vtable +0x17c)"),
    (0x0040473C, "bf603e4500", "Calls IShockwaveFlash::put_AllowScriptAccess(L'always') via 0x004039f0 (+0x13c)"),
    (0x00404753, "8b512c", "Calls IOleObject::DoVerb(OLEIVERB_SHOW = -1)"),
    # ---- OnBeforeShowingContent: version check, events, wmode, scale ----
    (0x00403E7E, "8b909c000000", "Calls IShockwaveFlash::FlashVersion (vtable +0x9c)"),
    (0x00403EA8, "81ff00000900", "Checks FlashVersion >= 0x90000 (stored at CFlashWnd+0xa4)"),
    (0x00403F81, "bf2c3e4500", "Calls IShockwaveFlash::put_WMode(L'transparent') via 0x004037c0 (+0xa4)"),
    (0x00403F9B, "bf443e4500", "Calls IShockwaveFlash::put_Scale(L'showAll') via 0x00403870 (+0xc4)"),
    # ---- LoadMovie & Play ----
    (0x0040F74A, "68a84a4500", "FUN_0040f6e0 checks for 'http'; if absent prepends singleton+0x04 exe dir"),
    (0x0040F7E7, "8b5248", "FUN_0040f6e0 calls CFlashWnd::vtable+0x48 (0x00403fd0)"),
    (0x00403FDA, "8b88d4000000", "0x00403fd0 calls IShockwaveFlash::put_EmbedMovie(1) (+0xd4)"),
    (0x0040397C, "8b91e8000000", "0x00403940 calls IShockwaveFlash::LoadMovie(0, bstrUrl) (+0xe8)"),
    (0x00404018, "8b4870", "0x00403fd0 calls IShockwaveFlash::Play() (+0x70)"),
    # ---- Events / ExternalInterface / ShowWeb proof ----
    (0x00404176, "3dc5000000", "_IShockwaveFlashEvents::Invoke checks DISPID 0xc5 (FlashCall)"),
    (0x00404192, "3d96000000", "_IShockwaveFlashEvents::Invoke checks DISPID 0x96 (FSCommand -> no-op 0x00403cd0)"),
    (0x00404187, "3d9ffdffff", "_IShockwaveFlashEvents::Invoke ignores DISPID -609 (OnReadyStateChange -> E_NOTIMPL)"),
    (0x00403AF5, "8b8174010000", "0x00403aa0 calls IShockwaveFlash::CallFunction (+0x174)"),
    (0x0040DB2C, "8b9178010000", "0x0040daf0 calls IShockwaveFlash::SetReturnValue (+0x178)"),
    (0x0040EFAE, "b98c484500", "FUN_0040e6a0 FlashCall checks 'ShowWeb'"),
    (0x0040EFC7, "e894050000", "SOLE caller of FUN_0040f560 (creates Trident /news HWND at singleton+0x34)"),
    # ---- Layered transparent window drawing ----
    (0x004049FC, "837f5800", "COleContainerWnd::Draw branches on m_bFixTransparency (+0x58); 0 -> single-pass DIB"),
    (0x00404B8A, "6a20", "Single-pass Draw calls ole32!OleDraw with DVASPECT_TRANSPARENT (0x20)"),
    (0x00404BD8, "ff1518e34400", "COleContainerWnd::Draw commits DIB via USER32!UpdateLayeredWindow (ULW_ALPHA=2)"),
)

# (rva, expected_hex_bytes, claim) for Flash32_34_0_0_384.ocx (Preferred ImageBase 0x10000000)
OCX_ANCHORS: tuple[tuple[int, str, str], ...] = (
    (0x0007D3E2, "b938048410", "ParseAuthResp (RVA 0x7d0a0) compares 'error_geo' -> [auth+0x10088]=8, code 0x0a"),
    (0x0007D43E, "b944048410", "ParseAuthResp compares 'error_ent' -> [auth+0x10088]=9, code 0x0b"),
    (0x0007D481, "b950048410", "ParseAuthResp compares 'error_fc' -> [auth+0x10088]=10, code 0x0c"),
    (0x0007D4C4, "b95c048410", "ParseAuthResp compares 'error_cnt' -> [auth+0x10088]=11, code 0x0d"),
    (0x0007D509, "b968048410", "ParseAuthResp compares 'error_eol' -> [auth+0x10088]=12, code 0x0e"),
    (0x0007D549, "b874048410", "ParseAuthResp compares 'error_ood' -> [auth+0x10088]=13, code 0x0f"),
    (0x00081C72, "6848008410", "Content block path passes 'http://www.adobe.com/go/getFlashContentError' to ShowBlockWithUrl"),
    (0x00082396, "68a0ff8310", "Geo block path (code 0x0a) passes 'http://www.adobe.com/go/getflashGeoError' to ShowBlockWithUrl"),
    (0x000825A5, "6874ff8310", "Flash Center repair block path (code 0x0c) passes 'http://www.adobe.com/go/getflashRepairFC0'"),
    (0x00082740, "686c018410", "EOL block path (code 0x0e) passes 'http://www.adobe.com/go/getEOLError' to ShowBlockWithUrl"),
    (0x00138677, "83f812", "AlertMgrTick (RVA 0x1381c0) handles alert type 0x12 (100x100 exclamation/KillHand SWF 0x1088bfd0)"),
    (0x0013868B, "83f80f", "AlertMgrTick handles alert type 0x0f (332x142 DisplayFatalWarning SWF 0x10886f38)"),
    (0x00162D60, "c745f8188a8910", "LoadBlockSwf (RVA 0x162d00) blockType=1 selects AS3 332x142 block SWF 0x10898a18 (#ffffff + #ffd800 triangle)"),
    (0x00162D6B, "c745f8f8758910", "LoadBlockSwf blockType=1 selects AS2 332x142 block SWF 0x108975f8 (#ffffff + #ffd800 triangle)"),
)

ISHOCKWAVEFLASH_SLOTS: tuple[dict[str, Any], ...] = (
    {"slot": 7, "vtable_offset": "0x01c", "dispid": "0xfffffdf3", "name": "get_ReadyState", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long *pVal)", "readonly_safe": True, "notes": "0=Loading,1=Uninitialized,2=Loaded,3=Interactive,4=Complete"},
    {"slot": 8, "vtable_offset": "0x020", "dispid": "0x7c", "name": "get_TotalFrames", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long *pVal)", "readonly_safe": True, "notes": "Total timeline frames in loaded SWF (launch.swf = 1)"},
    {"slot": 9, "vtable_offset": "0x024", "dispid": "0x7d", "name": "get_Playing", "signature": "HRESULT __stdcall (IShockwaveFlash *this, VARIANT_BOOL *pVal)", "readonly_safe": True, "notes": "VARIANT_TRUE (-1) if playing"},
    {"slot": 21, "vtable_offset": "0x054", "dispid": "0x66", "name": "get_Movie", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR *pVal)", "readonly_safe": True, "notes": "Returns loaded movie URL/path BSTR (caller must SysFreeString)"},
    {"slot": 28, "vtable_offset": "0x070", "dispid": "0x70", "name": "Play", "signature": "HRESULT __stdcall (IShockwaveFlash *this)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x00404018"},
    {"slot": 35, "vtable_offset": "0x08c", "dispid": "0x80", "name": "CurrentFrame", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long *pVal)", "readonly_safe": True, "notes": "0-based current frame index"},
    {"slot": 36, "vtable_offset": "0x090", "dispid": "0x81", "name": "IsPlaying", "signature": "HRESULT __stdcall (IShockwaveFlash *this, VARIANT_BOOL *pVal)", "readonly_safe": True, "notes": "Active playback state"},
    {"slot": 37, "vtable_offset": "0x094", "dispid": "0x82", "name": "PercentLoaded", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long *pVal)", "readonly_safe": True, "notes": "0..100; Flash ActiveX exposes PercentLoaded + FrameLoaded(n), not a FramesLoaded property"},
    {"slot": 38, "vtable_offset": "0x098", "dispid": "0x83", "name": "FrameLoaded", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long FrameNum, VARIANT_BOOL *pVal)", "readonly_safe": True, "notes": "Check FrameNum=0 for single-frame launch.swf"},
    {"slot": 39, "vtable_offset": "0x09c", "dispid": "0x84", "name": "FlashVersion", "signature": "HRESULT __stdcall (IShockwaveFlash *this, long *pVal)", "readonly_safe": True, "notes": "Called by MyHeroes.exe @ 0x00403e7e; cached at CFlashWnd+0xa4"},
    {"slot": 40, "vtable_offset": "0x0a0", "dispid": "0x85", "name": "get_WMode", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR *pVal)", "readonly_safe": True, "notes": "Expected 'transparent' (caller must SysFreeString)"},
    {"slot": 41, "vtable_offset": "0x0a4", "dispid": "0x85", "name": "put_WMode", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR newVal)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x004037fb with L'transparent'"},
    {"slot": 48, "vtable_offset": "0x0c0", "dispid": "0x89", "name": "get_Scale", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR *pVal)", "readonly_safe": True, "notes": "Expected 'showAll'"},
    {"slot": 49, "vtable_offset": "0x0c4", "dispid": "0x89", "name": "put_Scale", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR newVal)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x004038ab with L'showAll'"},
    {"slot": 53, "vtable_offset": "0x0d4", "dispid": "0x8b", "name": "put_EmbedMovie", "signature": "HRESULT __stdcall (IShockwaveFlash *this, VARIANT_BOOL newVal)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x00403922 and 0x00403fda with 1"},
    {"slot": 58, "vtable_offset": "0x0e8", "dispid": "0x8e", "name": "LoadMovie", "signature": "HRESULT __stdcall (IShockwaveFlash *this, int layer, BSTR url)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x0040397c with layer=0"},
    {"slot": 66, "vtable_offset": "0x108", "dispid": "0x98", "name": "GetVariable", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR name, BSTR *pVal)", "readonly_safe": True, "notes": "Not called by MyHeroes.exe; useful to probe _root/block SWF variables"},
    {"slot": 79, "vtable_offset": "0x13c", "dispid": "0xab", "name": "put_AllowScriptAccess", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR newVal)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x00403a2b with L'always'"},
    {"slot": 93, "vtable_offset": "0x174", "dispid": "0xc6", "name": "CallFunction", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR request, BSTR *response)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x00403af5"},
    {"slot": 94, "vtable_offset": "0x178", "dispid": "0xc7", "name": "SetReturnValue", "signature": "HRESULT __stdcall (IShockwaveFlash *this, BSTR returnValue)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x0040db2c"},
    {"slot": 95, "vtable_offset": "0x17c", "dispid": "0xc8", "name": "DisableLocalSecurity", "signature": "HRESULT __stdcall (IShockwaveFlash *this)", "readonly_safe": False, "notes": "Called by MyHeroes.exe @ 0x00404713"},
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_anchors(img: PeImage, anchors: tuple[tuple[int, str, str], ...], base_override: int = 0) -> list[dict[str, Any]]:
    results = []
    for addr, expected_hex, claim in anchors:
        va = addr if base_override == 0 else base_override + addr
        expected = bytes.fromhex(expected_hex)
        actual = img.read(va, len(expected))
        insns = disassemble(img, va, max(len(expected), 8))
        disasm = describe(insns[0]) if insns else ""
        ok = actual == expected
        results.append({
            "va": f"0x{va:08x}",
            "rva": f"0x{va - img.image_base:08x}",
            "expected_bytes": expected_hex,
            "actual_bytes": actual.hex(),
            "disasm": disasm,
            "verified": ok,
            "claim": claim,
        })
    return results


def find_direct_callers(img: PeImage, target_va: int) -> list[str]:
    tstart, tsize = img.span(".text")
    text = img.read(tstart, tsize)
    callers: list[str] = []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if tstart + i + 5 + rel == target_va:
                callers.append(f"0x{tstart + i:08x}")
    return callers


def parse_swf_header(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    sig = raw[:3].decode("ascii", "replace")
    ver = raw[3]
    decl_len = struct.unpack_from("<I", raw, 4)[0]
    body = zlib.decompress(raw[8:]) if sig == "CWS" else raw[8:]
    nbits = body[0] >> 3
    rect_bytes = (5 + nbits * 4 + 7) // 8
    fps_fixed, frame_count = struct.unpack_from("<HH", body, rect_bytes)
    return {
        "path": str(path),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "signature": sig,
        "version": ver,
        "declared_uncompressed_length": decl_len,
        "actual_uncompressed_length": len(body) + 8,
        "length_matches": (len(body) + 8 == decl_len),
        "fps": fps_fixed / 256.0,
        "frame_count": frame_count,
    }


def verify_ocx_typelib_slots(ocx_path: Path) -> dict[str, Any]:
    data = ocx_path.read_bytes()
    off = data.find(b"MSFT\x02\x00\x01\x00")
    if off < 0:
        return {"found": False, "verified_slots": 0}
    segs = [struct.unpack_from("<IIII", data, off + 0x7C + i * 16) for i in range(15)]
    name_off = segs[7][0]

    def read_name(noff: int) -> str:
        p = off + name_off + noff
        ln = data[p + 8]
        return data[p + 12 : p + 12 + ln].decode("ascii", "replace")

    ti = off + segs[0][0]
    memoffset = struct.unpack_from("<I", data, ti + 4)[0]
    mb = off + memoffset
    rec_len_total = struct.unpack_from("<I", data, mb)[0]
    fpos = mb + 4
    end_pos = mb + 4 + rec_len_total
    recs = []
    while fpos < end_pos:
        rec_sz = struct.unpack_from("<H", data, fpos)[0]
        if rec_sz == 0:
            break
        recs.append(fpos)
        fpos += rec_sz
    memids_off = end_pos
    names_off = memids_off + len(recs) * 4
    found_map: dict[int, tuple[str, int]] = {}
    for idx, rpos in enumerate(recs):
        oVft = struct.unpack_from("<H", data, rpos + 12)[0]
        memid = struct.unpack_from("<i", data, memids_off + idx * 4)[0]
        fname = read_name(struct.unpack_from("<I", data, names_off + idx * 4)[0])
        found_map[oVft] = (fname, memid & 0xFFFFFFFF)

    mismatches = []
    for entry in ISHOCKWAVEFLASH_SLOTS:
        ovft = int(entry["vtable_offset"], 16)
        tl = found_map.get(ovft)
        expected_base_name = entry["name"].replace("get_", "").replace("put_", "")
        if not tl or tl[0] != expected_base_name or tl[1] != int(entry["dispid"], 16):
            mismatches.append({"entry": entry["name"], "expected": (expected_base_name, entry["dispid"]), "actual": tl})
    return {
        "found": True,
        "typelib_file_offset": f"0x{off:x}",
        "total_ishockwaveflash_funcs": len(recs),
        "checked_slots": len(ISHOCKWAVEFLASH_SLOTS),
        "mismatches": mismatches,
        "all_verified": len(mismatches) == 0,
    }


def build_report(exe_path: Path, ocx_path: Path) -> dict[str, Any]:
    exe_img = PeImage(exe_path)
    exe_anchors = verify_anchors(exe_img, EXE_ANCHORS)
    exe_all_ok = all(a["verified"] for a in exe_anchors)

    create_web_callers = find_direct_callers(exe_img, 0x0040F560)
    load_swf_callers = find_direct_callers(exe_img, 0x0040F6E0)

    ocx_section: dict[str, Any] = {"present": ocx_path.exists(), "path": str(ocx_path)}
    if ocx_path.exists():
        ocx_img = PeImage(ocx_path)
        ocx_anchors = verify_anchors(ocx_img, OCX_ANCHORS, base_override=ocx_img.image_base)
        ocx_section.update({
            "size_bytes": ocx_path.stat().st_size,
            "preferred_image_base": f"0x{ocx_img.image_base:08x}",
            "runtime_base_reported_by_root": "0x687d0000",
            "anchors_verified": all(a["verified"] for a in ocx_anchors),
            "typelib_verification": verify_ocx_typelib_slots(ocx_path),
            "anchors": ocx_anchors,
        })

    return {
        "report_id": "gemini_original_flash_loader_20261128",
        "scope": "Static read-only analysis of MyHeroes.exe Flash loader/drawing chain and Flash32_34_0_0_384.ocx warning/block overlay. No PE/SWF executed, no network, no registry/system writes, no Frida attach.",
        "inputs": {
            "myheroes_exe": {
                "path": str(exe_path),
                "size_bytes": exe_path.stat().st_size,
                "sha256": sha256_file(exe_path),
                "matches_expected_sha256": sha256_file(exe_path) == EXPECTED_EXE_SHA256,
                "image_base": f"0x{exe_img.image_base:08x}",
            },
            "launch_swf": parse_swf_header(DEFAULT_LAUNCH_SWF),
            "loading_swf": parse_swf_header(DEFAULT_LOADING_SWF),
        },
        "executive_summary": {
            "primary_finding": "The white rectangle + #ffd800 yellow exclamation triangle shown in the launcher screenshot is NOT a MyHeroes.exe path/ad_swf/file-lock bug. It is Flash32_34_0_0_384.ocx's built-in 332x142 (330x140 white box + 31.1x29.1 #ffd800 triangle) block/error SWF (RVA 0x898a18 AS3 / 0x8975f8 AS2 or 0x886f38 DisplayFatalWarning) rendered centered inside the 1024x768 transparent CFlashWnd.",
            "proof_launch_swf_loaded_and_executed": "FUN_0040f560 (which creates the Trident /news HWND at 0x00463354 and navigates to config.ini [launch] url) has exactly ONE caller in MyHeroes.exe: 0x0040efc7 inside FUN_0040e6a0's ExternalInterface FlashCall 'ShowWeb' handler. Because GET /news succeeded and the Trident /news window is visible in the screenshot, launch.swf successfully loaded and executed AS3 frame 1 before Flash32_34_0_0_384.ocx replaced/overlaid the stage with its 332x142 block SWF.",
            "why_block_text_is_invisible": "COleContainerWnd ctor (0x004043d2) sets m_bFixTransparency (+0x58) = 0. COleContainerWnd::Draw (0x00404790) therefore zeroes a single 32-bit DIB, calls OleDraw(DVASPECT_TRANSPARENT = 0x20), and commits via UpdateLayeredWindow(ULW_ALPHA). Vector fills (#ffffff background rect, #ffd800 triangle) retain alpha=255, while GDI device-font TextFields (Tahoma/Microsoft YaHei in 0x10898a18) write alpha=0 on GDI 32bpp DIBs and vanish into transparent/white.",
            "why_launcher_skin_disappeared": "When Flash32_34_0_0_384.ocx enters ShowBlockWithUrl (RVA 0x165b10) -> LoadBlockSwf (RVA 0x162d00), it replaces/stops the user SWF stage with the 332x142 block SWF centered on the 1024x768 transparent stage, leaving the outer 1024x768 region fully transparent (alpha=0 -> desktop wallpaper visible) and only the centered 330x140 white box (412px at 125% DPI) + yellow triangle opaque.",
        },
        "confirmed": [
            {
                "id": "C1",
                "topic": "Global singleton and COM pointer chain in MyHeroes.exe (base 0x00400000)",
                "detail": "FUN_0040dc00 returns static singleton 0x00463320. CFlashWnd* is at [0x00463320 + 0x28] = [0x00463348]. Inside CFlashWnd (vtable 0x00453f44, size 0xb0): +0x20 = IShockwaveFlash*, +0x24 = IOleObject*, +0x28 = IViewObject*, +0x2c = IViewObjectEx*, +0x30 = IOleInPlaceObject*, +0x34 = IOleInPlaceObjectWindowless*, +0x38 = IConnectionPointContainer*, +0x3c = IConnectionPoint*, +0x40 = HWND m_hWnd (1024x768), +0x54 = m_bTransparent (0x80000), +0x58 = m_bFixTransparency (0), +0x60 = HDC m_hdcBack, +0x78 = DIB32 pixels, +0x8c = FlashCall callback (0x0040e6a0), +0x90 = OnMove (0x0040f3a0), +0x94 = OnSysCommand (0x0040f850), +0xa4 = cached FlashVersion.",
            },
            {
                "id": "C2",
                "topic": "LoadMovie path resolution and SWF selection (no relative-path or ad_swf bug on fresh launch)",
                "detail": "FUN_0040f6e0 has exactly 3 callers: 0x0040e277 ('loading.swf'), 0x0040e4e8 ('launch.swf'), and 0x0040e5b3 (ad_swf). When the input lacks 'http', FUN_0040f6e0 prepends singleton+0x04 (full exe directory built via GetModuleFileNameA in FUN_0040dfe0), converts to UTF-16LE (CP_ACP), and calls CFlashWnd::vtable+0x48 (0x00403fd0 -> put_EmbedMovie(1), LoadMovie(0, wide_path), Play()). ad_swf (FUN_0040e590) is ONLY reachable when [0x00463320+0x3c] (m_bGameStarted) != 0, and FUN_0040e590 explicitly hides the Trident /news HWND ([0x00463354]) via ShowWindow(..., SW_HIDE) at 0x0040e624 and starts an exit timer of ad_time ms.",
                "callers_of_0x0040f6e0": load_swf_callers,
            },
            {
                "id": "C3",
                "topic": "launch.swf definitely loaded and executed ShowWeb before the block appeared",
                "detail": "FUN_0040f560 (creates Trident WebBrowser HWND at 0x00463354 and navigates to config.ini [launch] url = http://127.0.0.1:18081/news) has ONLY ONE caller in the entire binary: 0x0040efc7 inside FUN_0040e6a0's 'ShowWeb' FlashCall handler. Thus the visible /news window and HTTP GET /news logs prove launch.swf loaded, parsed, and ran AS3 frame 1.",
                "callers_of_0x0040f560": create_web_callers,
            },
            {
                "id": "C4",
                "topic": "FSCommand / ExternalInterface / ReadyState handling in MyHeroes.exe",
                "detail": "_IShockwaveFlashEvents::Invoke (0x00404140) routes DISPID 0xc5 (FlashCall) to 0x00403d60 -> FUN_0040e6a0, makes DISPID 0x96 (FSCommand) a no-op (0x00403cd0), makes DISPID 0x7a6 (OnProgress) a no-op returning S_OK, and returns E_NOTIMPL for DISPID 0xfffffd9f (OnReadyStateChange). MyHeroes.exe never calls GetVariable or SetVariable; all host->SWF calls use CallFunction (+0x174) or SetReturnValue (+0x178). FlashVersion check at 0x00403ea8 is signed >= 0x90000, which passes for Flash 34 (0x220000).",
            },
            {
                "id": "C5",
                "topic": "Screenshot geometry and RGB pixel match against Flash32_34_0_0_384.ocx 332x142 block SWF",
                "detail": "In config.ini [launch], web_left=251, web_top=387, web_w=425, web_h=148. In the screenshot, the /news box width is 532 px -> 532/425 = 1.2518 (125% Windows DPI scaling). The upper white box spans x=[220..631] (width 412 px / 1.25 = 329.6 px ~= 330 px) with top y=173. Given /news at (100,263), the 1024x768 CFlashWnd center is (426.25, 259.25); a centered 330x140 box at 125% DPI (412.5x175 px) lands at x=[220.0..632.5], y=171.75 — matching measured x=[220..631], y=173 to 1 pixel. The yellow exclamation triangle measures 38x38 px (/1.25 = 30.4x30.4 px) with dominant RGB #ffd800 (568 px), matching the 31.1x29.1 #ffd800 DefineShape4 triangle inside Flash32_34_0_0_384.ocx's 332x142 block SWF (0x10898a18 / 0x108975f8 / 0x10886f38).",
            },
            {
                "id": "C6",
                "topic": "Flash32_34_0_0_384.ocx authorization/block code paths",
                "detail": "ParseAuthResp (RVA 0x7d0a0) maps signed service responses into [AuthManager+0x10088]: 8=error_geo (code 0x0a -> getflashGeoError), 9=error_ent (code 0x0b -> getFlashEnterprise), 10=error_fc (code 0x0c -> getflashRepairFC0?proc=...), 11=error_cnt (code 0x0d -> getFlashContentError), 12=error_eol (code 0x0e -> getEOLError), 13=error_ood (code 0x0f -> oodAlert). OCX_ApplyBlockUI (RVA 0x82190) calls ShowBlockWithUrl (RVA 0x165b10) -> LoadBlockSwf (RVA 0x162d00, blockType=1 -> 0x10898a18 AS3 / 0x108975f8 AS2).",
            },
            {
                "id": "C7",
                "topic": "No local mms.cfg override present",
                "detail": "Read-only check of C:\\Windows\\SysWOW64\\Macromed\\Flash showed no mms.cfg; flashupdater.cfg (modified 2026-11-28 20:43:33) lists UpdaterFCSvcPort=21446 and UpdaterServicePort=21441.",
            },
        ],
        "hypotheses": [
            {
                "id": "H1",
                "likelihood": "very_high",
                "statement": "During the 20:28 -> 20:30 window, FlashHelperService / FlashCenterSvc or Flash32_34_0_0_384.ocx's periodic/session authorization check transitioned to one of the 332x142 block states (most likely error_fc / getflashRepairFC0, error_geo / getflashGeoError, error_eol / getEOLError, or error_cnt / getFlashContentError), causing LoadBlockSwf(blockType=1) to replace launch.swf shortly after launch.swf called ShowWeb.",
                "how_root_confirms_readonly": "Read-only Frida hook on Flash32_34_0_0_384.ocx base+0x165b10 (ShowBlockWithUrl) or base+0x162d00 (LoadBlockSwf) or base+0x082190 (OCX_ApplyBlockUI) and base+0x07d0a0 (ParseAuthResp) to log the exact error code, blockMessage, blockBtnCaption, and blockGoUrl.",
            },
            {
                "id": "H2",
                "likelihood": "medium",
                "statement": "Because flashupdater.cfg was rewritten at 20:43:33 while the Flash services were running, FlashCenterSvc/FlashHelperService may have rejected the local unsigned/modified process or expired its cached auth token, triggering error_fc (code 0x0c, getflashRepairFC0?proc=...) or error_geo (code 0x0a) or error_eol (code 0x0e).",
                "how_root_confirms_readonly": "Check the exact blockGoUrl passed to ShowBlockWithUrl (RVA 0x165b10) and [AuthManager+0x10088] in Frida.",
            },
        ],
        "unknowns": [
            "Which exact OCX block reason code (error_geo=8, error_ent=9, error_fc=10, error_cnt=11, error_eol=12, error_ood=13, or DisplayFatalWarning alert 0x0f) fired in PID 29044 — requires root's runtime read-only Frida read.",
            "Exact live return values of IShockwaveFlash::get_Movie, get_ReadyState, get_TotalFrames, PercentLoaded, FrameLoaded(0), and CurrentFrame in PID 29044 after the block appears (whether get_Movie still reports launch.swf while CorePlayer replaced the root display tree with the embedded block SWF).",
            "Why the trigger started specifically around 20:30 after working for hours earlier on 2026-11-28 (e.g., FlashCenterSvc periodic token/network/geo refresh, service restart, or proxy/IP change).",
        ],
        "runtime_readonly_inspection_map": {
            "myheroes_exe": {
                "module": "MyHeroes.exe.bin",
                "base": "0x00400000",
                "globals": {
                    "launcher_singleton": "0x00463320",
                    "exe_dir_std_string": "0x00463324",
                    "main_game_hwnd": "0x00463340",
                    "cflashwnd_ptr": "0x00463348",
                    "webbrowser_hwnd": "0x00463354",
                    "flash_hidden_flag": "0x00463358",
                    "game_started_flag": "0x0046335c",
                    "flashwnd_alive_flag": "0x00462f54",
                },
                "cflashwnd_offsets": {
                    "vtable": "+0x00 (expected 0x00453f44)",
                    "IShockwaveFlash_ptr": "+0x20",
                    "IOleObject_ptr": "+0x24",
                    "IViewObject_ptr": "+0x28",
                    "IViewObjectEx_ptr": "+0x2c",
                    "IOleInPlaceObject_ptr": "+0x30",
                    "IOleInPlaceObjectWindowless_ptr": "+0x34",
                    "IConnectionPointContainer_ptr": "+0x38",
                    "IConnectionPoint_ptr": "+0x3c",
                    "HWND_m_hWnd": "+0x40",
                    "m_bTransparent": "+0x54",
                    "m_bFixTransparency": "+0x58",
                    "m_hdcBack": "+0x60",
                    "m_lpBitsOnly": "+0x78",
                    "m_iBPP": "+0x7c",
                    "FlashCall_cb": "+0x8c (0x0040e6a0)",
                    "OnMove_cb": "+0x90 (0x0040f3a0)",
                    "OnSysCommand_cb": "+0x94 (0x0040f850)",
                    "m_lVersion": "+0xa4",
                },
                "ishockwaveflash_vtable_slots": list(ISHOCKWAVEFLASH_SLOTS),
                "readonly_hook_points": [
                    {"va": "0x0040f6e0", "name": "LoadSwf(ecx=const char* path_or_url)", "reads": "Exact SWF path passed before wide conversion"},
                    {"va": "0x00403fd0", "name": "CFlashWnd::LoadMovieAndPlay(wchar_t* wide_url)", "reads": "Exact UTF-16LE URL passed to IShockwaveFlash::LoadMovie(0, url) and HRESULT"},
                    {"va": "0x0040e6a0", "name": "FlashCallHandler(const char* xml)", "reads": "All ExternalInterface.call XML from SWF (including ShowWeb)"},
                    {"va": "0x00404140", "name": "_IShockwaveFlashEvents::Invoke", "reads": "DISPIDs delivered by Flash (0xc5=FlashCall, 0x96=FSCommand, -609=ReadyStateChange, 0x7a6=OnProgress)"},
                ],
            },
            "flash_ocx": {
                "module": "Flash32_34_0_0_384.ocx",
                "preferred_base": "0x10000000",
                "runtime_base_reported": "0x687d0000",
                "readonly_hook_points": [
                    {"rva": "0x0007d0a0", "runtime_va_at_687d0000": "0x6884d0a0", "name": "ParseAuthResp", "reads": "Auth/error string ('error_geo','error_ent','error_fc','error_cnt','error_eol','error_ood','warning_*') and writes [ecx+0x10088]"},
                    {"rva": "0x00082190", "runtime_va_at_687d0000": "0x68852190", "name": "OCX_ApplyBlockUI", "reads": "ecx=AuthManager ([ecx+0x10084], [ecx+0x10088]), dispatches 0x0a..0x0f block UI"},
                    {"rva": "0x00165b10", "runtime_va_at_687d0000": "0x68935b10", "name": "ShowBlockWithUrl", "reads": "Exact blockMessage, blockBtnCaption, blockGoUrl (getflashGeoError / getflashRepairFC0 / getEOLError / getFlashContentError)"},
                    {"rva": "0x00162d00", "runtime_va_at_687d0000": "0x68932d00", "name": "LoadBlockSwf", "reads": "blockType (0=OOD, 1=332x142 block SWF 0x10898a18/0x108975f8, 2=220x220, 4=280x216)"},
                    {"rva": "0x001381c0", "runtime_va_at_687d0000": "0x689081c0", "name": "AlertMgrTick", "reads": "Alert overlay type (0x0f=DisplayFatalWarning 332x142, 0x12=100x100 exclamation/KillHand, 0x13=380x180 EOL dialog, 0x14=InfoBar)"},
                ],
                "auth_status_code_table_at_plus_0x10088": {
                    "8": "error_geo (ui code 0x0a -> getflashGeoError)",
                    "9": "error_ent (ui code 0x0b -> getFlashEnterprise)",
                    "10": "error_fc (ui code 0x0c -> getflashRepairFC0?proc=...)",
                    "11": "error_cnt (ui code 0x0d -> getFlashContentError)",
                    "12": "error_eol (ui code 0x0e -> getEOLError)",
                    "13": "error_ood (ui code 0x0f -> oodAlert)",
                },
            },
        },
        "reproducible_byte_anchors": {
            "myheroes_exe_all_verified": exe_all_ok,
            "myheroes_exe_anchor_count": len(exe_anchors),
            "myheroes_exe": exe_anchors,
            "flash32_ocx": ocx_section,
        },
        "minimal_next_steps_for_root": [
            "Do NOT reinstall Flash or touch launch.swf/MyHeroes.exe paths yet.",
            "In root's existing Frida session on PID 29044, first read CFlashWnd*=[0x00463348] -> IShockwaveFlash*=[CFlashWnd+0x20] and call read-only vtable slots +0x01c (ReadyState), +0x020 (TotalFrames), +0x054 (Movie), +0x08c (CurrentFrame), +0x094 (PercentLoaded), +0x098 (FrameLoaded(0)), +0x09c (FlashVersion), +0x0a0 (WMode).",
            "On a fresh launch under Frida, attach read-only logging hooks at Flash32_34_0_0_384.ocx RVA 0x165b10 (ShowBlockWithUrl), RVA 0x162d00 (LoadBlockSwf), RVA 0x082190 (OCX_ApplyBlockUI), and RVA 0x07d0a0 (ParseAuthResp) to capture the exact blockGoUrl and [AuthManager+0x10088] error code.",
            "Only once the exact OCX block reason code (error_geo vs error_fc vs error_eol vs error_cnt vs error_ood) is confirmed should root choose the minimal fix (e.g., resolving the specific FlashCenterSvc/network/proxy/config condition that triggered that exact code).",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Static read-only analyzer for MyHeroes.exe Flash loader.")
    parser.add_argument("command", choices=["verify", "emit-report"], default="verify", nargs="?")
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE)
    parser.add_argument("--ocx", type=Path, default=DEFAULT_OCX)
    parser.add_argument("--out", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()

    report = build_report(args.exe, args.ocx)
    exe_ok = report["reproducible_byte_anchors"]["myheroes_exe_all_verified"]
    ocx_info = report["reproducible_byte_anchors"]["flash32_ocx"]
    ocx_ok = (not ocx_info["present"]) or (
        ocx_info["anchors_verified"] and ocx_info["typelib_verification"]["all_verified"]
    )

    if args.command == "emit-report":
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote {args.out}")

    print(
        f"MyHeroes.exe SHA256 ok={report['inputs']['myheroes_exe']['matches_expected_sha256']} "
        f"anchors={report['reproducible_byte_anchors']['myheroes_exe_anchor_count']} all_verified={exe_ok}"
    )
    if ocx_info["present"]:
        print(
            f"Flash32 OCX anchors_verified={ocx_info['anchors_verified']} "
            f"typelib_verified={ocx_info['typelib_verification']['all_verified']} "
            f"(checked {ocx_info['typelib_verification']['checked_slots']}/{ocx_info['typelib_verification']['total_ishockwaveflash_funcs']} slots)"
        )
    if not (exe_ok and ocx_ok):
        for a in report["reproducible_byte_anchors"]["myheroes_exe"]:
            if not a["verified"]:
                print("EXE MISMATCH:", a)
        if ocx_info["present"]:
            for a in ocx_info["anchors"]:
                if not a["verified"]:
                    print("OCX MISMATCH:", a)
            if ocx_info["typelib_verification"]["mismatches"]:
                print("TYPELIB MISMATCH:", ocx_info["typelib_verification"]["mismatches"])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
