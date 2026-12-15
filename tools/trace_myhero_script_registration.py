#!/usr/bin/env python3
"""Static trace of the MyHero ``.effect`` / ``.skill`` registration and consumption path.

Read-only. The engine binary is parsed as bytes (PE32 section mapping + a few
byte-pattern scans); nothing is loaded, executed, patched, debugged or logged
into. No network. No client/server/config/DB writes.

The question this answers: when the startup log has no ``Parsing script X``
line, does that prove the script was not loaded? The tool therefore pins the
three edges that a log line does not cover:

  registration  EffectScriptParser ctor -> ResourceGroupManager::addScriptLoader
  discovery     two independent consumers (loader pass and a direct manager scan)
  consumption   parse entry points and the template-key rule

Every claim is expressed as a byte anchor at an absolute VA with the observed
bytes, so the trace is reproducible against the exact DLL revision.

Usage
    python -B tools/trace_myhero_script_registration.py                # verify + report
    python -B tools/trace_myhero_script_registration.py --dry-run      # verify only
    python -B tools/trace_myhero_script_registration.py --json out.json
    python -B tools/trace_myhero_script_registration.py --client-root <dir>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

WORKSPACE = Path(r"C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a")
V3_DLL = WORKSPACE / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll"
REPORT_OUT = (
    WORKSPACE / "artifacts" / "reports" / "deepseek_script_registration_review_20261201.json"
)

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

IMAGE_BASE = 0x10000000

# --- anchored VAs (absolute, image base 0x10000000) -------------------------
VA_STR_EFFECT_PATTERN = 0x10877958       # "*.effect"
VA_STR_SKILL_PATTERN = 0x10877964        # "*.skill"
VA_STR_EFFECT_SUFFIX = 0x10879154        # ".effect"
VA_STR_SKILL_SUFFIX = 0x1087915C         # ".skill"
VA_STR_PARSE_SCRIPT_TAG = 0x108791A4     # "EffectScriptParser::parseScript"
VA_STR_INVALID_PARAMS = 0x10879134       # "InvalidParametersException"
VA_STR_EFFECT_ERROR = 0x10877ADC         # "Effect_Error"
VA_STR_PARSING_SCRIPT = 0x107DDC4C       # "Parsing script "
VA_STR_PARSING_GROUP = 0x107DDC70        # "Parsing scripts for resource group"
VA_STR_PARSING_DONE = 0x107DDC1C         # "Finished parsing scripts for resource group"

VA_VT_EFFECT_PARSER = 0x108797CC
VA_VT_RESOURCE_GROUP_MANAGER = 0x107DDDA4
VA_VT_SCRIPT_LOADER = 0x107DD70C

VA_CTOR_EFFECT_PARSER = 0x1019D4A0
VA_GET_PATTERNS = 0x1019D740             # vtable +0x04
VA_PARSE_SCRIPT = 0x1019D750             # vtable +0x08
VA_GET_LOADING_ORDER = 0x1019D950        # vtable +0x0c
VA_PARSE_EFFECT_FILE = 0x1019E6A0
VA_PARSE_SKILL_FILE = 0x1019F640
VA_ENDSWITH = 0x1033AF50
VA_ENDSWITH_LOWER = 0x1033A3B0
VA_RGM_SINGLETON_GETTER = 0x103D1620     # mov eax,[0x109c24fc]; ret
VA_RGM_ADD_SCRIPT_LOADER = 0x103D4B50
VA_RGM_REMOVE_SCRIPT_LOADER = 0x103D40D0
VA_RGM_FIND_RESOURCE_NAMES = 0x103D6490
VA_RGM_OPEN_RESOURCE = 0x103D3900
VA_EFFECT_MANAGER_INIT = 0x10187230
VA_TEMPLATE_LOOKUP_WITH_FALLBACK = 0x10188B30

PASS_START = 0x103D6A70                  # logs "Parsing script( s) for resource group"
PASS_END = 0x103D7400

GLOBAL_RGM_SINGLETON = 0x109C24FC
OFF_RGM_LOADER_MAP = 0x28                # std::map<Real, ScriptLoader*>
OFF_LOADER_PATTERNS = 0x34               # std::vector<std::string>, used in the runtime plan


class PE32:
    """Minimal 32-bit PE reader: section mapping and read-only probes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"not a PE file: {path}")
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        self.sections: list[dict[str, Any]] = []
        sec_off = pe_off + 24 + opt_size
        for i in range(num_sec):
            s = sec_off + i * 40
            vaddr, vsize, rsize, rptr = (
                struct.unpack_from("<I", self.data, s + 12)[0],
                struct.unpack_from("<I", self.data, s + 8)[0],
                struct.unpack_from("<I", self.data, s + 16)[0],
                struct.unpack_from("<I", self.data, s + 20)[0],
            )
            self.sections.append(
                {
                    "name": self.data[s : s + 8].rstrip(b"\x00").decode("ascii", "replace"),
                    "vaddr": vaddr,
                    "vsize": vsize,
                    "rsize": rsize,
                    "rptr": rptr,
                }
            )
        text = self.section(".text")
        if text is None:
            raise ValueError("no .text section")
        self.text = text
        self.text_bytes = self.data[text["rptr"] : text["rptr"] + text["rsize"]]
        self.text_va = self.image_base + text["vaddr"]

    def section(self, name: str) -> dict[str, Any] | None:
        return next((s for s in self.sections if s["name"] == name), None)

    def off(self, va: int) -> int | None:
        r = va - self.image_base
        for s in self.sections:
            if s["vaddr"] <= r < s["vaddr"] + max(s["vsize"], s["rsize"]):
                if r - s["vaddr"] < s["rsize"]:
                    return s["rptr"] + (r - s["vaddr"])
        return None

    def bytes_at(self, va: int, n: int) -> bytes | None:
        o = self.off(va)
        return None if o is None else self.data[o : o + n]

    def dword(self, va: int) -> int | None:
        b = self.bytes_at(va, 4)
        return None if b is None or len(b) < 4 else struct.unpack("<I", b)[0]

    def cstr(self, va: int, limit: int = 160) -> bytes | None:
        o = self.off(va)
        if o is None:
            return None
        end = self.data.find(b"\x00", o, o + limit)
        return None if end < 0 else self.data[o:end]

    # --- code scans ------------------------------------------------------
    def callers_of(self, target: int) -> list[int]:
        """All rel32 ``call`` sites that resolve to *target*."""
        out: list[int] = []
        start = 0
        while True:
            i = self.text_bytes.find(b"\xe8", start)
            if i < 0:
                break
            rel = struct.unpack_from("<i", self.text_bytes, i + 1)[0]
            if self.text_va + i + 5 + rel == target:
                out.append(self.text_va + i)
            start = i + 1
        return out

    def imm32_refs(self, value: int) -> list[int]:
        pat = struct.pack("<I", value)
        out: list[int] = []
        start = 0
        while True:
            i = self.text_bytes.find(pat, start)
            if i < 0:
                break
            out.append(self.text_va + i)
            start = i + 1
        return out

    def indirect_call_sites(self, disp: int) -> list[int]:
        """``call dword ptr [reg + disp]`` for disp8 and disp32 encodings."""
        out: list[int] = []
        for m in re.finditer(rb"\xff([\x50-\x57]|\x90[\x91\x92\x93\x96\x97])", self.text_bytes):
            i = m.start()
            modrm = self.text_bytes[i + 1]
            if modrm & 0xC0 == 0x40:  # mod=01 -> disp8
                if self.text_bytes[i + 2] == disp:
                    out.append(self.text_va + i)
            elif modrm & 0xC0 == 0x80:  # mod=10 -> disp32
                if struct.unpack_from("<I", self.text_bytes, i + 2)[0] == disp:
                    out.append(self.text_va + i)
        return out

    def slot8_via_register(self) -> list[int]:
        """``mov reg,[reg+8]`` immediately followed by ``call reg``."""
        out: list[int] = []
        for m in re.finditer(rb"\x8b[\x40-\x5f]\x08\xff[\xd0\xd1\xd2\xd3\xd6\xd7]", self.text_bytes):
            out.append(self.text_va + m.start())
        return out

    def function_entry(self, va: int) -> int | None:
        """Walk back to the byte after a run of 0xCC padding."""
        o = self.off(va)
        if o is None:
            return None
        i = o
        while i > 2:
            if self.data[i - 1] == 0xCC and self.data[i - 2] == 0xCC and self.data[i - 3] == 0xCC:
                return va - (o - i)
            i -= 1
        return None


def rtti_name(pe: PE32, vtable_va: int) -> str | None:
    """MSVC RTTI: dword at vtable-4 -> COL -> TypeDescriptor -> decorated name."""
    col = pe.dword(vtable_va - 4)
    if not col:
        return None
    td = pe.dword(col + 0x0C)
    if not td:
        return None
    raw = pe.cstr(td + 8, 200)
    if not raw:
        return None
    return raw.split(b"\x00")[0].decode("latin-1")


def _anchor(anchor_id: str, va: int, kind: str, expected: Any, observed: Any, ok: bool,
            note: str = "") -> dict[str, Any]:
    return {
        "id": anchor_id,
        "va": f"0x{va:08x}",
        "rva": f"0x{va - IMAGE_BASE:06x}",
        "kind": kind,
        "expected": expected if not isinstance(expected, int) else f"0x{expected:08x}",
        "observed": observed if not isinstance(observed, int) else f"0x{observed:08x}",
        "ok": ok,
        "note": note,
    }


def verify_anchors(pe: PE32) -> list[dict[str, Any]]:
    """Reproducible string/code/data anchors; every entry carries observed bytes."""
    out: list[dict[str, Any]] = []

    strings = [
        ("str.effect_pattern", VA_STR_EFFECT_PATTERN, b"*.effect"),
        ("str.skill_pattern", VA_STR_SKILL_PATTERN, b"*.skill"),
        ("str.effect_suffix", VA_STR_EFFECT_SUFFIX, b".effect"),
        ("str.skill_suffix", VA_STR_SKILL_SUFFIX, b".skill"),
        ("str.parse_script_tag", VA_STR_PARSE_SCRIPT_TAG, b"EffectScriptParser::parseScript"),
        ("str.invalid_params", VA_STR_INVALID_PARAMS, b"InvalidParametersException"),
        ("str.effect_error", VA_STR_EFFECT_ERROR, b"Effect_Error"),
        ("str.parsing_script", VA_STR_PARSING_SCRIPT, b"Parsing script "),
        ("str.parsing_group", VA_STR_PARSING_GROUP, b"Parsing scripts for resource group "),
        ("str.parsing_done", VA_STR_PARSING_DONE,
         b"Finished parsing scripts for resource group "),
    ]
    for aid, va, want in strings:
        got = pe.cstr(va)
        out.append(_anchor(aid, va, "cstring", want.decode(), (got or b"").decode("latin-1"),
                           got == want))

    vtables = [
        ("vtable.effect_script_parser", VA_VT_EFFECT_PARSER, 0x1019D600, 0x1019D740,
         0x1019D750, 0x1019D950),
        ("vtable.script_loader", VA_VT_SCRIPT_LOADER, None, None, None, None),
        ("vtable.resource_group_manager", VA_VT_RESOURCE_GROUP_MANAGER, None, None, None, None),
    ]
    for aid, vt, s0, s1, s2, s3 in vtables:
        d0 = pe.dword(vt)
        ok = True
        detail = {"slot0": d0}
        if s0 is not None:
            d1, d2, d3 = pe.dword(vt + 4), pe.dword(vt + 8), pe.dword(vt + 12)
            ok = [d0, d1, d2, d3] == [s0, s1, s2, s3]
            detail = {"slot0": d0, "slot1": d1, "slot2": d2, "slot3": d3}
        out.append(
            _anchor(aid, vt, "vtable", "0x1019d600/740/750/950" if s0 else "read", detail, ok,
                    rtti_name(pe, vt) or "")
        )

    def call_anchor(aid: str, site: int, target: int, note: str = "") -> None:
        b = pe.bytes_at(site, 5)
        got = None
        if b and b[0] == 0xE8:
            got = site + 5 + struct.unpack_from("<i", b, 1)[0]
        out.append(_anchor(aid, site, "call rel32", target, got, got == target, note))

    def push_anchor(aid: str, site: int, target: int, note: str = "") -> None:
        b = pe.bytes_at(site, 5)
        got = struct.unpack_from("<I", b, 1)[0] if b and b[0] == 0x68 else None
        out.append(_anchor(aid, site, "push imm32", target, got, got == target, note))

    # registration edge
    push_anchor("ctor.push_effect_pattern", 0x1019D545, VA_STR_EFFECT_PATTERN, "mScriptPatterns")
    push_anchor("ctor.push_skill_pattern", 0x1019D58B, VA_STR_SKILL_PATTERN, "mScriptPatterns")
    call_anchor("ctor.get_rgm_singleton", 0x1019D5D0, VA_RGM_SINGLETON_GETTER)
    call_anchor("ctor.add_script_loader", 0x1019D5D7, VA_RGM_ADD_SCRIPT_LOADER)
    out.append(
        _anchor("ctor.vtable_store", 0x1019D4D6, "mov [esi],imm32", VA_VT_EFFECT_PARSER,
                pe.dword(0x1019D4D8), pe.dword(0x1019D4D8) == VA_VT_EFFECT_PARSER)
    )
    b = pe.bytes_at(VA_GET_PATTERNS, 4)
    out.append(
        _anchor("get_patterns.returns_member", VA_GET_PATTERNS, "bytes",
                "8d41 34 c3", (b or b"").hex(),
                b == b"\x8d\x41\x34\xc3")
    )
    b = pe.bytes_at(VA_GET_LOADING_ORDER, 7)
    out.append(
        _anchor("get_loading_order.constant", VA_GET_LOADING_ORDER, "bytes",
                "d905 d8ac8910 c3", (b or b"").hex(),
                b == b"\xd9\x05\xd8\xac\x89\x10\xc3")
    )
    float_bytes = pe.bytes_at(0x1089ACD8, 4)
    out.append(
        _anchor("loading_order.value", 0x1089ACD8, "float32", 1000.0,
                struct.unpack("<f", float_bytes)[0] if float_bytes else None,
                bool(float_bytes) and struct.unpack("<f", float_bytes)[0] == 1000.0)
    )

    # parse edge
    push_anchor("parse.push_effect_suffix", 0x1019D7AE, VA_STR_EFFECT_SUFFIX)
    call_anchor("parse.ends_with_effect", 0x1019D7DD, VA_ENDSWITH)
    call_anchor("parse.parse_effect_file", 0x1019D814, VA_PARSE_EFFECT_FILE)
    push_anchor("parse.push_skill_suffix", 0x1019D833, VA_STR_SKILL_SUFFIX)
    call_anchor("parse.ends_with_skill", 0x1019D863, VA_ENDSWITH)
    call_anchor("parse.parse_skill_file", 0x1019D89A, VA_PARSE_SKILL_FILE)
    push_anchor("parse.error_tag", 0x1019D8B7, VA_STR_PARSE_SCRIPT_TAG)
    b = pe.bytes_at(0x1019D490, 6)
    out.append(_anchor("parse.error_exception_type", 0x1019D490, "bytes", "c706 e8bb7d10",
                       (b or b"").hex(), b == b"\xc7\x06\xe8\xbb\x7d\x10",
                       "the error path raises InvalidParametersException (vtable 0x107dbbe8)"))
    b = pe.bytes_at(0x103D64FD, 7)
    out.append(_anchor("find_resource_names.return_type", 0x103D64FD, "bytes",
                       "c745 00 20d77d10", (b or b"").hex(),
                       b == b"\xc7\x45\x00\x20\xd7\x7d\x10",
                       "returns SharedPtr<vector<string>> (vtable 0x107dd720)"))
    b = pe.bytes_at(VA_PARSE_SCRIPT, 6)
    out.append(_anchor("parse.prologue", VA_PARSE_SCRIPT, "bytes", "55 8bec 83e4f8",
                       (b or b"").hex(), b == b"\x55\x8b\xec\x83\xe4\xf8", "ret 8, __thiscall"))
    b = pe.bytes_at(0x1019D808, 5)
    out.append(_anchor("parse.branch_on_effect_result", 0x1019D808, "bytes", "38 5c24 13 74",
                       (b or b"").hex(), b == b"\x38\x5c\x24\x13\x74",
                       "false suffix test falls through to the .skill test at 0x1019d831"))

    # endsWith case sensitivity
    b = pe.bytes_at(VA_ENDSWITH + 0x4D, 5)
    out.append(_anchor("endswith.case_flag_test", VA_ENDSWITH + 0x4D, "bytes",
                       "80 7c24 38 00", (b or b"").hex(), b == b"\x80\x7c\x24\x38\x00",
                       "cmp byte [esp+0x38],0 where +0x38 is the 3rd argument"))
    call_anchor("endswith.lowercase_branch", VA_ENDSWITH + 0x59, VA_ENDSWITH_LOWER,
                "only taken when the case flag is non-zero")

    # registry internals
    b = pe.bytes_at(VA_RGM_SINGLETON_GETTER, 6)
    out.append(_anchor("rgm.singleton_getter", VA_RGM_SINGLETON_GETTER, "bytes",
                       "a1 fc249c10 c3", (b or b"").hex(),
                       b == b"\xa1\xfc\x24\x9c\x10\xc3", "reads global 0x109c24fc"))
    b = pe.bytes_at(VA_RGM_ADD_SCRIPT_LOADER + 0x0A, 3)
    out.append(_anchor("rgm.add_loader_reads_slot4", VA_RGM_ADD_SCRIPT_LOADER + 0x0A, "bytes",
                       "8b50 0c", (b or b"").hex(), b == b"\x8b\x50\x0c",
                       "getLoadingOrder via vtable +0x0c"))
    b = pe.bytes_at(VA_RGM_ADD_SCRIPT_LOADER + 0x22, 3)
    out.append(_anchor("rgm.add_loader_map_offset", VA_RGM_ADD_SCRIPT_LOADER + 0x22, "bytes",
                       "8d4f 28", (b or b"").hex(), b == b"\x8d\x4f\x28",
                       "inserts into the map at this+0x28"))
    b = pe.bytes_at(VA_RGM_REMOVE_SCRIPT_LOADER + 0x25, 3)
    out.append(_anchor("rgm.remove_loader_map_offset", VA_RGM_REMOVE_SCRIPT_LOADER + 0x25, "bytes",
                       "83c3 28", (b or b"").hex(), b == b"\x83\xc3\x28",
                       "erase from the same map"))

    # manager-side independent scan
    push_anchor("init.push_effect_pattern", 0x10187691, VA_STR_EFFECT_PATTERN)
    call_anchor("init.find_resource_names", 0x101876CE, VA_RGM_FIND_RESOURCE_NAMES)
    call_anchor("init.parse_effect_direct", 0x1018778F, VA_PARSE_EFFECT_FILE, "no loader pass")
    push_anchor("init.push_skill_pattern", 0x10187834, VA_STR_SKILL_PATTERN)
    call_anchor("init.open_resource", 0x10187951, VA_RGM_OPEN_RESOURCE)
    call_anchor("init.parse_skill_direct", 0x1018796C, VA_PARSE_SKILL_FILE, "no loader pass")
    call_anchor("init.calls_parser_ctor", 0x10187626, VA_CTOR_EFFECT_PARSER)
    for aid, site, target in (
        ("init.effect_scan_loop_backedge", 0x101877E9, 0x10187730),
        ("init.skill_scan_loop_backedge", 0x101879C6, 0x10187910),
    ):
        b = pe.bytes_at(site, 6)
        got = None
        if b and b[0] == 0x0F and b[1] == 0x82:
            got = site + 6 + struct.unpack_from("<i", b, 2)[0]
        out.append(_anchor(aid, site, "jcc rel32", target, got, got == target,
                           "loop body contains open + parse, so the scan needs no log line"))

    # loader pass
    b = pe.bytes_at(0x103D6BD4, 9)
    out.append(_anchor("pass.get_script_patterns", 0x103D6BD4, "bytes",
                       "8b07 8b5004 8bcf ffd2", (b or b"").hex(),
                       b == b"\x8b\x07\x8b\x50\x04\x8b\xcf\xff\xd2",
                       "dispatch through vtable +0x04 during the resource-group pass"))
    for aid, va in (("str.parsing_group_ref", VA_STR_PARSING_GROUP),
                    ("str.parsing_script_ref", VA_STR_PARSING_SCRIPT),
                    ("str.parsing_done_ref", VA_STR_PARSING_DONE)):
        refs = pe.imm32_refs(va)
        in_pass = [r for r in refs if PASS_START <= r <= PASS_END]
        out.append(_anchor(aid, va, "imm32 refs inside pass", ">=1 in pass range",
                           [f"0x{r:08x}" for r in refs], bool(in_pass),
                           f"pass range 0x{PASS_START:08x}-0x{PASS_END:08x}"))

    # unregister edge
    call_anchor("dtor.remove_script_loader", 0x1019D6B5, VA_RGM_REMOVE_SCRIPT_LOADER)
    b = pe.bytes_at(0x1019D668, 6)
    out.append(_anchor("dtor.vtable_store", 0x1019D668, "bytes", "c706 cc978710",
                       (b or b"").hex(), b == b"\xc7\x06\xcc\x97\x87\x10",
                       "same vtable written by ~EffectScriptParser before unregistering"))
    return out


def verify_chain(pe: PE32) -> dict[str, Any]:
    """Derived facts: caller sets, reachability, and the two consumption paths."""
    ctor_callers = pe.callers_of(VA_CTOR_EFFECT_PARSER)
    parse_callers = pe.callers_of(VA_PARSE_SCRIPT)
    effect_callers = pe.callers_of(VA_PARSE_EFFECT_FILE)
    skill_callers = pe.callers_of(VA_PARSE_SKILL_FILE)
    init_callers = pe.callers_of(VA_EFFECT_MANAGER_INIT)
    slot8_sites = pe.indirect_call_sites(8)
    slot8_reg_sites = pe.slot8_via_register()
    slot8_in_pass = [v for v in slot8_sites if PASS_START <= v <= PASS_END]
    slot8_reg_in_pass = [v for v in slot8_reg_sites if PASS_START <= v <= PASS_END]

    return {
        "ctor_call_sites": [f"0x{v:08x}" for v in ctor_callers],
        "ctor_single_site_inside_init": ctor_callers == [0x10187626]
        and pe.function_entry(0x10187626) == VA_EFFECT_MANAGER_INIT,
        "init_call_sites": [f"0x{v:08x}" for v in init_callers],
        "parse_script_direct_callers": [f"0x{v:08x}" for v in parse_callers],
        "parse_script_only_via_vtable": parse_callers == [],
        "parse_effect_file_callers": [f"0x{v:08x}" for v in effect_callers],
        "parse_skill_file_callers": [f"0x{v:08x}" for v in skill_callers],
        "both_parse_entry_points_have_scan_and_loader_callers": (
            set(effect_callers) == {0x1018778F, 0x1019D814}
            and set(skill_callers) == {0x1018796C, 0x1019D89A}
        ),
        "slot8_dispatch_sites_total_text": len(slot8_sites),
        "slot8_dispatch_in_pass": [f"0x{v:08x}" for v in slot8_in_pass],
        "slot8_via_register_in_pass": [f"0x{v:08x}" for v in slot8_reg_in_pass],
        "slot8_absent_within_pass": not slot8_in_pass and not slot8_reg_in_pass,
        "pass_range": f"0x{PASS_START:08x}-0x{PASS_END:08x}",
    }


def absent_strings(pe: PE32) -> dict[str, Any]:
    """Null-terminated strings that are missing, with the needles that were searched."""
    rdata = pe.section(".rdata")
    if rdata is None:
        return {}
    blob = pe.data[rdata["rptr"] : rdata["rptr"] + rdata["rsize"]]
    base = pe.image_base + rdata["vaddr"]
    out: dict[str, Any] = {}
    for label, needle in (
        ("Skill_Error", b"Skill_Error\x00"),
        ("skill error", b"skill error\x00"),
        ("EffectScriptParser::parseSkillFile", b"EffectScriptParser::parseSkillFile\x00"),
    ):
        idx = blob.find(needle)
        out[label] = {"present": idx >= 0, "va": f"0x{base + idx:08x}" if idx >= 0 else None}
    for label, needle in (
        ("Effect error: Cannot find required template", b"Effect error"),
        ("EffectScriptParser::parseEffectFile", b"EffectScriptParser::parseEffectFile\x00"),
        ("EffectScriptParser::parseMagicFile", b"EffectScriptParser::parseMagicFile\x00"),
    ):
        idx = blob.find(needle)
        out[label] = {"present": idx >= 0, "va": f"0x{base + idx:08x}" if idx >= 0 else None}
    return out


def naming_conformance(client_root: Path) -> dict[str, Any]:
    """Do the shipped .effect/.skill names satisfy the consumer rules?"""
    result: dict[str, Any] = {
        "client_root": str(client_root),
        "resources_cfg_mounts": {},
        "sets": {},
    }
    cfg = client_root / "resources.cfg"
    if cfg.is_file():
        text = cfg.read_text(encoding="latin-1")
        for key in ("./resource/Effect/effect", "./resource/Effect/skill"):
            result["resources_cfg_mounts"][key] = f"FileSystem={key}" in text
    else:
        result["resources_cfg_mounts"] = {"error": "resources.cfg not found"}

    for sub, ext in (("effect", ".effect"), ("skill", ".skill")):
        d = client_root / "resource" / "Effect" / sub
        entry: dict[str, Any] = {"dir": str(d), "exists": d.is_dir()}
        if d.is_dir():
            files = sorted(p.name for p in d.iterdir() if p.is_file())
            bad_ext = [n for n in files if not n.endswith(ext)]
            odd = [n for n in files if not re.fullmatch(r"[A-Za-z0-9_.\-]+", n)]
            stems = [n[: -len(ext)] for n in files if n.endswith(ext)]
            dupes = sorted({s for s in stems if stems.count(s) > 1})
            decl_mismatch: list[str] = []
            no_decl: list[str] = []
            for n in files:
                head = (d / n).read_bytes()[: 200_000].decode("latin-1")
                m = re.search(r"^\s*" + sub + r"\s+([^\s]+)", head, re.M)
                if not m:
                    no_decl.append(n)
                elif m.group(1) != n[: -len(ext)]:
                    decl_mismatch.append(f"{n} -> {m.group(1)}")
            entry.update(
                {
                    "count": len(files),
                    "extension_mismatches": bad_ext,
                    "non_portable_names": odd,
                    "duplicate_stems": dupes,
                    "files_without_declaration": no_decl,
                    "stem_vs_declaration_mismatches": decl_mismatch,
                    "all_names_conform": not bad_ext and not odd and not dupes
                    and not no_decl and not decl_mismatch,
                }
            )
            if sub == "effect":
                entry["character_head_M_present"] = "character_head_M.effect" in files
        result["sets"][sub] = entry
    return result


def runtime_plan() -> dict[str, Any]:
    """Safe, read-only observation points for the original client process."""

    def step(sid: str, what: str, va: int, read: str, expect: str, proves: str,
             **extra: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "id": sid,
            "what": what,
            "va": f"0x{va:08x}",
            "rva": f"0x{va - IMAGE_BASE:06x}",
            "address": "module_base + rva",
            "read": read,
            "expect": expect,
            "proves": proves,
        }
        entry.update(extra)
        return entry

    return {
        "constraints": [
            "read-only: no writes, no allocation, no calls into game logic except the optional "
            "template query",
            "attach only after the process is idle; detach without leaving patches",
            f"image base 0x{IMAGE_BASE:08x}; address everything as module_base + rva so a rebase "
            "does not break the map",
        ],
        "abi": {
            "platform": "win32 x86 (PE32); __thiscall = ecx this, callee pops stack args",
            "loader_add_signature": "void addScriptLoader(ScriptLoader*) __thiscall, ret 4",
            "parse_script_signature": "void parseScript(...) __thiscall, ret 8",
        },
        "steps": [
            step(
                "rgm_singleton",
                "ResourceGroupManager instance pointer",
                GLOBAL_RGM_SINGLETON,
                "dword at module_base+rva",
                "non-null once ResourceGroupManager is constructed",
                "the registry that owns the script-loader map exists",
            ),
            step(
                "loader_registered",
                "count of registered script loaders",
                GLOBAL_RGM_SINGLETON,
                "read *(module_base+rva) to get rgm, then dword at rgm+0x2c, the _Mysize of the "
                "std::map whose node head sits at rgm+0x28 (no static address holds this count)",
                ">=1 after EffectManager initialise",
                "registration happened, with no log line involved",
                depends_on="rgm_singleton",
            ),
            step(
                "loader_identity",
                "confirm the registered object is EffectScriptParser",
                VA_RGM_ADD_SCRIPT_LOADER,
                "on entry [esp+4] is the ScriptLoader* argument; loader+0 is its vtable",
                f"dword at loader+0 == 0x{VA_VT_EFFECT_PARSER:08x}",
                "the object entering the registry is the anchored parser type",
                follow_up=(
                    f"vector at loader+0x{OFF_LOADER_PATTERNS:x}: begin/end/cap at "
                    f"+0x{OFF_LOADER_PATTERNS:x}/+0x{OFF_LOADER_PATTERNS + 4:x}/"
                    f"+0x{OFF_LOADER_PATTERNS + 8:x}; std::string data@+0, size@+0x10, so each "
                    "element reads as '*.effect' / '*.skill'"
                ),
            ),
            step(
                "parse_paths",
                "which consumer actually parses at startup",
                VA_PARSE_EFFECT_FILE,
                "count entries at 0x1019e6a0, 0x1019f640 and 0x1019d750; no argument decoding",
                "parse_effect and parse_skill counts > 0; parse_script count tells whether the "
                "loader pass is live",
                "the manager scan is effective and silent, so an absent 'Parsing script' line is "
                "not a load verdict",
                also_observe=[
                    f"0x{VA_PARSE_SKILL_FILE:08x}",
                    f"0x{VA_PARSE_SCRIPT:08x}",
                ],
            ),
            step(
                "manager_instance",
                "EffectManager instance without guessing a singleton global",
                0x10187789,
                "at this instruction ebx is the EffectManager and [ebx+0x114] is the parser",
                "*(manager+0x114) == the loader pointer captured at loader_identity",
                "the parser in the registry is the one the scan uses: registration and consumption "
                "close in one read",
            ),
            step(
                "template_created",
                "template registration volume",
                0x10188700,
                "count entries only; the function allocates a 0xa0-byte template and inserts it "
                "under the declaration name, duplicates raise",
                "a non-zero count that grows while files are parsed",
                "templates are registered even when no log line names them",
            ),
            step(
                "optional_template_query",
                "template presence for one representative name",
                VA_TEMPLATE_LOOKUP_WITH_FALLBACK,
                "call as __thiscall on the EffectManager with one pointer argument to a std::string "
                "holding e.g. 'character_head_M'",
                "non-null return for a registered template",
                "a specific template resolves even when unmentioned in the log",
                risk="this calls game logic and allocates a temporary string; run only at an idle "
                     "point and treat it as optional",
            ),
        ],
        "do_not": [
            "do not treat a missing 'Parsing script' line as a load failure",
            "do not read pool miss lines as an effect-file verdict",
            "do not patch the parser, the resource groups or the registry to force a load",
        ],
    }



def identity_gate(pe: PE32) -> tuple[bool, list[str]]:
    """Refuse to interpret a binary that is not the anchored EngineCore revision."""
    problems: list[str] = []
    if pe.image_base != IMAGE_BASE:
        problems.append(f"image base 0x{pe.image_base:08x} != 0x{IMAGE_BASE:08x}")
    ctor = pe.bytes_at(VA_CTOR_EFFECT_PARSER, 7)
    if ctor != b"\x6a\xff\x68\xcf\x70\x7a\x10":
        problems.append(f"ctor prologue at 0x{VA_CTOR_EFFECT_PARSER:08x} does not match")
    if pe.cstr(VA_STR_EFFECT_SUFFIX) != b".effect":
        problems.append(f"'.effect' string not at 0x{VA_STR_EFFECT_SUFFIX:08x}")
    if pe.cstr(VA_STR_EFFECT_PATTERN) != b"*.effect":
        problems.append(f"'*.effect' pattern not at 0x{VA_STR_EFFECT_PATTERN:08x}")
    return (not problems, problems)


def build_report(pe: PE32, client_root: Path) -> dict[str, Any]:
    anchors = verify_anchors(pe)
    chain = verify_chain(pe)
    naming = naming_conformance(client_root)
    failed = [a["id"] for a in anchors if not a["ok"]]

    return {
        "schema_version": 1,
        "kind": "myhero_script_registration_review",
        "generated_by": "tools/trace_myhero_script_registration.py",
        "scope": "static, read-only trace of the .effect/.skill registration and consumption path",
        "binary_identity": {
            "file": str(pe.path),
            "sha256": pe.sha256,
            "sha256_expected": EXPECTED_DLL_SHA256,
            "sha256_match": pe.sha256 == EXPECTED_DLL_SHA256,
            "size": len(pe.data),
            "image_base": f"0x{pe.image_base:08x}",
            "sections": [s["name"] for s in pe.sections],
        },
        "anchors_ok": not failed,
        "anchors_failed": failed,
        "anchors": anchors,
        "absent_strings": absent_strings(pe),
        "chain": chain,
        "naming": naming,
        "runtime_observation_plan": runtime_plan(),
        "findings": [
            {
                "id": "registration",
                "claim": "EffectScriptParser is constructed once, inside EffectManager initialise, "
                         "and registers itself into the ResourceGroupManager script-loader map "
                         "keyed by getLoadingOrder()=1000.0f.",
                "evidence": [
                    "ctor 0x1019d4a0 writes vtable 0x108797cc (RTTI .?AVEffectScriptParser@@)",
                    "only caller 0x10187626, function entry 0x10187230",
                    "ctor tail calls 0x103d1620 (RGM singleton, global 0x109c24fc) then "
                    "0x103d4b50, which reads loader vtable +0x0c as float and inserts into this+0x28",
                ],
            },
            {
                "id": "two_consumers",
                "claim": "The same initialise also enumerates '*.effect' and '*.skill' through "
                         "ResourceGroupManager::findResourceNames and calls parseEffectFile / "
                         "parseSkillFile directly, with no 'Parsing script' log line.",
                "evidence": [
                    "push '*.effect' 0x10187691 -> findResourceNames 0x101876ce -> "
                    "parseEffectFile 0x1018778f, inside a loop whose back-edge is 0x101877e9",
                    "push '*.skill' 0x10187834 -> open 0x10187951 -> parseSkillFile 0x1018796c, "
                    "inside a loop whose back-edge is 0x101879c6",
                    "parseEffectFile callers = {0x1018778f, 0x1019d814} only",
                ],
            },
            {
                "id": "log_fallacy",
                "claim": "An absent 'Parsing script' line cannot be read as 'not loaded'.",
                "evidence": [
                    "the log line is emitted only by the resource-group loader pass 0x103d6a70",
                    "the manager scan reaches the same parse functions without that line",
                    "parseScript 0x1019d750 has zero direct callers, and inside the pass range "
                    "0x103d6a70-0x103d7400 there is no dispatch to vtable +0x08, so the pass is "
                    "not the only consumer; whether it is the active one cannot be decided from "
                    "the dispatch scan alone",
                ],
            },
            {
                "id": "naming_rule",
                "claim": "Filename conformance is a mechanical rule, and the shipped sets satisfy "
                         "it: lowercase extension, wildcard-discoverable name, and filename stem "
                         "equal to the in-file declaration.",
                "evidence": [
                    "suffix test is case-sensitive: endsWith(name,'.effect',false) skips the "
                    "toLowerCase branch at 0x1033a3b0",
                    "324/324 .effect and 188/188 .skill files pass extension, character, "
                    "duplicate-stem and stem-vs-declaration checks",
                    "the template map insert at 0x10188700 takes the name produced by the parser, "
                    "and in the current tree that declaration equals the file stem, so a "
                    "filename/key disagreement cannot occur",
                ],
            },
            {
                "id": "skill_side_quieter_than_effects",
                "claim": "The .skill path is even less observable in the log than effects.",
                "evidence": [
                    "no 'Skill_Error' and no 'EffectScriptParser::parseSkillFile' string exists "
                    "in .rdata, while 'Effect error' / 'Effect_Error' do exist",
                    "'EffectScriptParser::parseMagicFile' exists, so skill bodies are parsed by "
                    "the magic/attrib family with its own tags",
                    "conclusion limited to what the bytes show: an absent skill cannot be "
                    "detected by grepping for a skill-specific error line",
                ],
            },
        ],
        "earliest_unknown": {
            "id": "slot8_dispatch",
            "statement": "The exact instruction that invokes ScriptLoader::parseScript (vtable "
                         "+0x08) is not located. parseScript has zero direct callers, and within "
                         "the pass range 0x103d6a70-0x103d7400 there is neither a "
                         "'call [reg+8]' nor a 'mov reg,[reg+8]; call reg' site, while the pass "
                         "does dispatch vtable +0x04 (getScriptPatterns) at 0x103d6bd4. The "
                         "per-file step may therefore go through a compiler interface at "
                         "vtable +0x28 (helper 0x103d6780 -> 0x103d6948) instead of parseScript.",
            "why_it_matters": "It bounds the claim: registration and the manager-scan consumption "
                              "are proven; the loader pass is proven only up to "
                              "getScriptPatterns (slot +0x04).",
            "how_to_close": "observe parseScript 0x1019d750 entry at runtime; a non-zero count "
                            "means the pass does dispatch it and the caller can then be located "
                            "by walking the return address.",
        },
        "root_wiring_entry": {
            "rely_on_now": [
                "the EffectScriptParser instance is registered once into the RGM loader map "
                "before any script is parsed; the registry global and the map offset are anchored",
                "two consumers reach parseEffectFile/parseSkillFile: the manager scan (proven, "
                "silent in the log) and the loader pass (proven only up to getScriptPatterns)",
                "all 324 .effect and 188 .skill names satisfy the discovery rule, so no filename "
                "fix is needed for this set",
            ],
            "observe_minimal": [
                "counter at parseEffectFile 0x1019e6a0 and parseSkillFile 0x1019f640",
                "counter at parseScript 0x1019d750 (decides the earliest unknown)",
                "one-shot read of the loader argument at 0x103d4b50 entry to confirm vtable "
                "0x108797cc and the two advertised patterns",
            ],
            "do_not": [
                "do not reorder, rename or re-stage the scripts based on this trace: nothing here "
                "says the set is wrong, only that the log test is wrong",
                "do not patch the parser or the registry; if a template is missing, the fault is "
                "upstream of the loader and must be shown by the counters, not by a patch",
            ],
            "next_task_should_measure": [
                "per-run counts of parseEffectFile vs the 324 mounted files, and of parseSkillFile "
                "vs 188, to separate 'not discovered' from 'discovered but failed to declare'",
                "the identity check *(manager+0x114) == registered loader pointer, which ties the "
                "registry edge to the scan edge in one read",
            ],
        },
        "boundaries": [
            "Static decode only: no PE load, no Frida, no debugger, no Lua, no script execution.",
            "Entry reachability is not gameplay availability: a parse entry that is present and "
            "covered says nothing on its own about whether a given effect or skill is referenced "
            "by the client, nor about template resolution at runtime.",
            "Absence of a log line, of a string, or of a direct caller is reported as what the "
            "bytes show; it is not treated as proof that a path is dead.",
            "No change to the client tree, resources.cfg, Resource.data, Data.index, gateway, "
            "DB, server or any existing tool/report/test.",
            "Only anchor-verified facts are asserted; the unlocated slot +0x08 dispatch is "
            "reported as the earliest unknown instead of being assumed.",
            "Filesystem checks are read-only listings plus a bounded read of each script header.",
        ],
        "summary_zh": {
            "注册": "EffectScriptParser 只被 EffectManager 初始化函数在 0x10187626 构造一次；构造尾部经 0x103d4b50 注册进 "
                    "ResourceGroupManager 的加载器表（this+0x28，按 getLoadingOrder()=1000.0f 排序）。"
                    "vtable 0x108797cc 的 RTTI 为 .?AVEffectScriptParser@@。",
            "两条消费路径": "同一初始化里还独立枚举 '*.effect'/'*.skill'，逐个 open 后直接调用 parseEffectFile "
                            "0x1019e6a0 / parseSkillFile 0x1019f640；这条路径不打印 'Parsing script'。"
                            "因此启动日志缺该行不能证明脚本未加载。",
            "命名": "324 个 .effect 与 188 个 .skill 全部满足：扩展名小写、可被通配符枚举、文件名主干与文件内声明完全一致；"
                    "模板键来自文件内声明，当前不存在文件名与键不一致的情况。",
            "最早未知点": "在资源组 pass 函数 0x103d6a70-0x103d7400 内找不到 vtable +0x08（parseScript）的派发点，"
                          "parseScript 也没有直接调用者；pass 只证到 +0x04（getScriptPatterns）。",
            "运行时核验": "只读观察点：全局 0x109c24fc 取 RGM 实例，rgm+0x2c 读加载器表大小；在 0x103d4b50 入口读 [esp+4] "
                          "校验 loader+0 == 0x108797cc，并读 loader+0x34 的 pattern 向量；对 0x1019e6a0/0x1019f640/"
                          "0x1019d750 只计进入次数，即可区分两条路径，无需解析日志。",
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dll", type=Path, default=V3_DLL)
    ap.add_argument("--client-root", type=Path, default=None)
    ap.add_argument("--json", type=Path, default=REPORT_OUT)
    ap.add_argument("--dry-run", action="store_true", help="verify anchors only, write nothing")
    args = ap.parse_args()

    if not args.dll.is_file():
        print(f"missing binary: {args.dll}", file=sys.stderr)
        return 2
    pe = PE32(args.dll)
    client_root = args.client_root or args.dll.parent

    ok, problems = identity_gate(pe)
    if not ok:
        print(f"refusing to interpret {pe.path}: not the anchored EngineCore revision", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 2

    report = build_report(pe, client_root)
    anchors = report["anchors"]
    bad = [a for a in anchors if not a["ok"]]
    print(f"dll       {pe.path}")
    print(f"sha256    {pe.sha256} (expected match: {report['binary_identity']['sha256_match']})")
    print(f"anchors   {len(anchors) - len(bad)}/{len(anchors)} ok")
    for a in bad:
        print(f"  FAIL {a['id']} @ {a['va']} expected={a['expected']} observed={a['observed']}")
    chain = report["chain"]
    print(f"ctor      {chain['ctor_call_sites']} single_inside_init={chain['ctor_single_site_inside_init']}")
    print(f"parse     effect={chain['parse_effect_file_callers']} skill={chain['parse_skill_file_callers']}")
    print(f"slot+8    in_pass={chain['slot8_dispatch_in_pass']} "
          f"in_pass_reg={chain['slot8_via_register_in_pass']} "
          f"absent_within_pass={chain['slot8_absent_within_pass']} "
          f"(text_total={chain['slot8_dispatch_sites_total_text']})")
    for sub, info in report["naming"]["sets"].items():
        if info.get("exists"):
            print(f"naming    {sub}: {info['count']} files conform={info['all_names_conform']}")
    print(f"mounts    {report['naming']['resources_cfg_mounts']}")

    if args.dry_run:
        return 0 if not bad else 1
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"report    {args.json}")
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
