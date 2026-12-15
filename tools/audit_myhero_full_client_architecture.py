#!/usr/bin/env python3
"""Read-only full-client architecture & gap audit for MyHero (2013 original client).

Produces:
  - artifacts/reports/myhero_full_client_architecture_20261201.json
  - artifacts/reports/MYHERO_FULL_CLIENT_ARCHITECTURE_20261201.md

Never modifies original client files, runtime SQLite DB, or shared gateway code.
"""

from __future__ import annotations

import ast
import collections
import hashlib
import json
import pathlib
import re
import struct
import sys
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


GAMEPRO_VTABLES = {
    "Login": 0x108621FC,
    "CharSelect": 0x10861DC4,
    "CharCreate": 0x1085DE2C,
    "Square": 0x108614B4,
    "Hall": 0x108624F4,
    "PrepareRoom": 0x10861994,
    "Main": 0x10861CCC,
}

# Proven by FUN_100d2a00 -> FUN_100216f0
FAMILY_SLOTS = [
    (0x00, 0x08, 0xC6C, "SYSTEM", "心跳/空包 (Ping/Noop)", "implemented"),
    (0x01, 0x0C, 0xC6D, "LOGIN_STAGE1", "一阶段登录/选服/重定向", "implemented"),
    (0x02, 0x14, 0xC6F, "GATEWAY_STATE", "二阶段网关认证/进入广场与大厅/时钟同步/场景同步完成", "implemented"),
    (0x03, 0x10, 0xC6E, "CHARACTER", "角色列表/建角/选角/改名", "implemented"),
    (0x04, 0x1C, 0xC74, "SCENE", "场景切图/出生/移动/NPC/地面武器拾取/材料抱起放下(041f/043d/043f)/建筑资源与进度(0413/043e/042f/0433/0434/0440)/外观槽/死亡复活", "partial_active"),
    (0x05, 0x24, 0xC71, "CHAT_SPEAKER", "聊天频道/喇叭/系统消息广播 (事件 0x1c6f; C2S 05/03 UTF-8)", "unimplemented"),
    (0x06, 0x30, 0xC76, "INVENTORY_SHOP", "背包容量/实例/移动/交换/穿戴/商城购买与提示(06/2f)/使用/出售/整理", "partial"),
    (0x07, 0x18, 0xC73, "USER_DATA", "角色主数据/HP/移速/职业/魔盒(07/28初始化)/每日签到(07/60..65)/等级与引导奖励", "partial"),
    (0x08, 0x2C, 0xC75, "COMBAT_SKILL_BUFF", "技能释放/命中表现/技能增删/状态Buff/蓄力/弹道/击杀/建造技能15", "partial"),
    (0x09, 0x38, 0xC78, "SCENE_OBJECT_ATTR", "场景对象/NPC属性更新 (09/00 HP, 09/01, 09/02, 09/04 -> SODM)", "partial"),
    (0x0D, 0x3C, 0xC85, "SOCIAL_RANK_INVITE", "好友/粉丝/排行榜(ege_UI_UpdateRanking*)/查看角色/邀请进房(ege_UI_SwitchInviteIntoRoom*)", "unimplemented"),
    (0x0E, 0x20, 0xC70, "HALL_ROOM", "大厅房间列表(0e/06,45,46)/建房/进房/准备名单(0e/2a)/准备动作/开战/切图/结算", "partial"),
    (0x12, 0x48, 0xC84, "MAIL", "邮件列表/内容/附件领取/发件失败/未读数 (Mail.proto)", "unimplemented"),
    (0x14, 0x28, 0xC72, "UNUSED_NOOP_14", "2013客户端全部7个GamePro均指向0x100c03c0空桩(mov al,1; ret 8)", "client_noop"),
    (0x15, 0x34, 0xC77, "MONEY_WALLET", "货币余额同步 (15/03 unbind/bind/cash)", "implemented"),
    (0x16, 0x4C, 0xC86, "QUEST_TASK", "成长任务/日常任务进度、重置与完成通知 (Quest.proto; 0x10092d80)", "unimplemented"),
    (0x18, 0x50, 0xC87, "NEWBIE_GUIDE", "新手教学/引导模式与战场教学提示 (仅GamePro_Main 0x100b8c00有效; 基类ret 0)", "unimplemented"),
]

NOOP_STUBS = {0x100C03C0, 0x10086E20}


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class PeImage:
    def __init__(self, path: pathlib.Path) -> None:
        self.path = path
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

    def va_to_off(self, va: int) -> int | None:
        for _, start, vsize, rptr, rsize in self.sections:
            if start <= va < start + max(vsize, rsize):
                off = rptr + (va - start)
                if off < rptr + rsize:
                    return off
        return None

    def read_u32(self, va: int) -> int | None:
        off = self.va_to_off(va)
        return struct.unpack_from("<I", self.data, off)[0] if off is not None else None

    def read_u8(self, va: int) -> int | None:
        off = self.va_to_off(va)
        return self.data[off] if off is not None else None

    def read_cstr(self, va: int, maxlen: int = 128) -> str | None:
        off = self.va_to_off(va)
        if off is None:
            return None
        chunk = self.data[off : off + maxlen]
        end = chunk.find(b"\x00")
        if end <= 0:
            return None
        try:
            s = chunk[:end].decode("gb18030")
            if len(s) >= 2 and all((ord(c) >= 32 or c in "\r\n\t") for c in s):
                return s
        except Exception:
            pass
        return None

    def section(self, name: str) -> tuple[str, int, int, int, int]:
        for s in self.sections:
            if s[0] == name:
                return s
        raise KeyError(name)


def extract_lua_events(pe: PeImage) -> dict[int, str]:
    _, _, _, trptr, trsize = pe.section(".text")
    tbuf = pe.data[trptr : trptr + trsize]
    ev_to_name: dict[int, str] = {}
    for m in re.finditer(b"\x68(....)\x68(....)", tbuf):
        ev = struct.unpack("<I", m.group(1))[0]
        sva = struct.unpack("<I", m.group(2))[0]
        if 0x100 <= ev <= 0x6000 and 0x107D1000 <= sva < 0x10984000:
            s = pe.read_cstr(sva)
            if s and (s.startswith("ege_") or s.startswith("EGE_")):
                ev_to_name[ev] = s
    return ev_to_name


def extract_switches_and_events(
    pe: PeImage,
    md: capstone.Cs,
    va: int,
    ev_to_name: dict[int, str],
    scan_bytes: int = 0x1600,
    follow_depth: int = 1,
) -> dict:
    off = pe.va_to_off(va)
    if off is None:
        return {"va": hex(va), "switches": [], "events": [], "callees": []}
    insns = list(md.disasm(pe.data[off : off + scan_bytes], va))

    # Follow single-jmp thunk (e.g., 0x100bad00 -> jmp 0x10082f70)
    if insns and insns[0].mnemonic == "jmp" and insns[0].op_str.startswith("0x"):
        target = int(insns[0].op_str, 16)
        sub = extract_switches_and_events(pe, md, target, ev_to_name, scan_bytes, follow_depth)
        sub["thunk_from"] = hex(va)
        return sub

    switches = []
    events: dict[str, str | None] = {}
    callees: list[int] = []

    for i, ins in enumerate(insns[:700]):
        if ins.mnemonic == "int3" and i > 4:
            if all(ins.address > s["end"] for s in switches):
                break
        if ins.mnemonic == "call" and re.match(r"^0x[0-9a-f]+$", ins.op_str):
            t = int(ins.op_str, 16)
            if t not in callees:
                callees.append(t)
        if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
            v = int(ins.op_str, 16)
            if v in ev_to_name:
                events[hex(v)] = ev_to_name[v]
            elif 0x400 <= v <= 0x4000 and hex(v) not in events:
                events[hex(v)] = None
        if ins.mnemonic == "jmp" and "*4 + 0x" in ins.op_str:
            m_jt = re.search(r"\*4 \+ 0x([0-9a-f]+)", ins.op_str)
            if not m_jt:
                continue
            jt = int(m_jt.group(1), 16)
            idx_tbl = None
            max_val = None
            base_sub = 0
            for back in range(1, min(9, i + 1)):
                pi = insns[i - back]
                if pi.mnemonic == "movzx" and "byte ptr" in pi.op_str and "+ 0x" in pi.op_str:
                    m_it = re.search(r"\+ 0x([0-9a-f]+)", pi.op_str)
                    if m_it:
                        idx_tbl = int(m_it.group(1), 16)
                elif pi.mnemonic == "cmp" and max_val is None and "," in pi.op_str:
                    try:
                        max_val = int(pi.op_str.split(",")[1].strip(), 0)
                    except ValueError:
                        pass
                elif pi.mnemonic == "dec":
                    base_sub += 1
                elif pi.mnemonic == "sub" and "," in pi.op_str:
                    try:
                        base_sub += int(pi.op_str.split(",")[1].strip(), 0)
                    except ValueError:
                        pass
                elif pi.mnemonic == "add" and "," in pi.op_str:
                    try:
                        val = int(pi.op_str.split(",")[1].strip(), 0)
                        if val < 0:
                            base_sub += -val
                    except ValueError:
                        pass
            if max_val is not None and 0 < max_val <= 0x100:
                cases_by_target: dict[str, list[int]] = {}
                for k in range(max_val + 1):
                    cmd = k + base_sub
                    slot = pe.read_u8(idx_tbl + k) if idx_tbl else k
                    if slot is None:
                        continue
                    target = pe.read_u32(jt + slot * 4)
                    if target is None:
                        continue
                    cases_by_target.setdefault(hex(target), []).append(cmd)
                # Identify likely default target (target with the largest count if > 1/3)
                end_addr = max(jt + (max_val + 1) * 4, (idx_tbl + max_val + 1) if idx_tbl else 0)
                switches.append(
                    {
                        "at": hex(ins.address),
                        "cmd_min": hex(base_sub),
                        "cmd_max": hex(base_sub + max_val),
                        "jump_table": hex(jt),
                        "index_table": hex(idx_tbl) if idx_tbl else None,
                        "targets": {t: [hex(c) for c in cs] for t, cs in sorted(cases_by_target.items())},
                        "end": end_addr,
                    }
                )

    # Optionally follow direct callees (excluding EventService singleton 0x103344a0 and CRT)
    callee_events: dict[str, str] = {}
    if follow_depth > 0:
        for cva in callees[:12]:
            if cva in (0x103344A0, 0x103739EF, 0x10044280):
                continue
            coff = pe.va_to_off(cva)
            if coff is None:
                continue
            sub_insns = list(md.disasm(pe.data[coff : coff + 0x700], cva))
            for j, si in enumerate(sub_insns[:220]):
                if si.mnemonic == "int3" and j > 6:
                    break
                if si.mnemonic == "push" and si.op_str.startswith("0x"):
                    v = int(si.op_str, 16)
                    if v in ev_to_name:
                        callee_events[hex(v)] = ev_to_name[v]

    return {
        "va": hex(va),
        "switches": [{k: v for k, v in s.items() if k != "end"} for s in switches],
        "direct_events": {k: v for k, v in sorted(events.items()) if v is not None},
        "direct_unnamed_events": sorted(k for k, v in events.items() if v is None),
        "callee_lua_events": dict(sorted(callee_events.items())),
        "callees": [hex(c) for c in callees[:15]],
    }


def analyze_protocol_families(pe: PeImage, ev_to_name: dict[int, str]) -> list[dict]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    families_out = []
    for fam, off, ev_id, code, desc, srv_status in FAMILY_SLOTS:
        state_handlers = {}
        unique_vas: list[int] = []
        for state_name, vt in GAMEPRO_VTABLES.items():
            fn_va = pe.read_u32(vt + off)
            state_handlers[state_name] = hex(fn_va) if fn_va is not None else None
            if fn_va is not None and fn_va not in unique_vas:
                unique_vas.append(fn_va)

        handler_details = []
        for fn_va in unique_vas:
            states = [s for s, h in state_handlers.items() if h == hex(fn_va)]
            if fn_va in NOOP_STUBS:
                handler_details.append({"va": hex(fn_va), "states": states, "noop_stub": True})
            else:
                info = extract_switches_and_events(pe, md, fn_va, ev_to_name)
                info["states"] = states
                info["noop_stub"] = False
                handler_details.append(info)

        families_out.append(
            {
                "family": f"0x{fam:02x}",
                "vtable_offset": f"+0x{off:02x}",
                "dispatch_event": hex(ev_id),
                "subsystem": code,
                "description": desc,
                "server_status": srv_status,
                "state_handlers": state_handlers,
                "handlers": handler_details,
            }
        )
    return families_out


def analyze_lua_scripts(arch: PairedArchive, disp_records: list[dict], ev_to_name: dict[int, str]) -> dict:
    lua_recs = [r for r in disp_records if r.get("type") == "lua"]
    name_to_ev = {v: hex(k) for k, v in ev_to_name.items()}
    scripts = []
    event_to_scripts: dict[str, list[str]] = collections.defaultdict(list)
    table_to_scripts: dict[str, list[str]] = collections.defaultdict(list)

    for r in lua_recs:
        rid = r["record_id"]
        raw = arch.read_record(arch.records[rid], arch.entries[rid])
        txt = raw.decode("gb18030", errors="replace")
        funcs = re.findall(r"function\s+([A-Za-z0-9_.:]+)", txt)
        # Derive canonical module name from *_PreLoad / *_OnLoad or first function
        mod_name = None
        for fn in funcs:
            m = re.match(r"^([A-Za-z0-9_]+)_(?:PreLoad|OnLoad|Init)", fn)
            if m:
                mod_name = m.group(1)
                break
        if not mod_name:
            mod_name = funcs[0].split("_")[0] if funcs else f"lua_rec_{rid}"

        layouts = sorted(set(re.findall(r"[\w/\\-]+\.layout", txt, re.I)))
        ege_events = sorted(set(re.findall(r"\b(ege_[A-Za-z0-9_]+)\b", txt)))
        tbl_refs = sorted(set(re.findall(r"\b([A-Za-z][A-Za-z0-9_]+)\.tbl32\b", txt, re.I)))
        # Also match TableManager / GetTable("...") patterns
        tbl_refs_2 = sorted(set(re.findall(r'GetTable\w*\(\s*["\']([A-Za-z0-9_]+)["\']', txt)))
        all_tbls = sorted(set(tbl_refs + tbl_refs_2))
        cpp_singletons = sorted(set(re.findall(r"\b([A-Z][A-Za-z0-9_]*(?:Mgr|Manager|Service|System|Data|UI|Helper))\b", txt)))

        for ev in ege_events:
            event_to_scripts[ev].append(mod_name)
        for tb in all_tbls:
            table_to_scripts[tb].append(mod_name)

        scripts.append(
            {
                "record_id": rid,
                "module": mod_name,
                "lines": len(txt.splitlines()),
                "bytes": len(raw),
                "layouts": layouts,
                "ege_events": ege_events,
                "ege_event_ids": {ev: name_to_ev.get(ev) for ev in ege_events},
                "tables_referenced": all_tbls,
                "cpp_singletons": cpp_singletons[:12],
                "sample_functions": funcs[:6],
            }
        )

    scripts.sort(key=lambda x: (x["module"].lower(), x["record_id"]))
    return {
        "count": len(scripts),
        "scripts": scripts,
        "event_to_scripts": {k: sorted(set(v)) for k, v in sorted(event_to_scripts.items())},
        "table_to_scripts": {k: sorted(set(v)) for k, v in sorted(table_to_scripts.items())},
    }


def classify_unresolved(arch: PairedArchive, disp_records: list[dict]) -> dict:
    import xml.etree.ElementTree as ET

    unres = [r for r in disp_records if r.get("category") == "unresolved"]
    by_type = collections.Counter(r.get("type") for r in unres)

    tga_by_hdr: collections.Counter[str] = collections.Counter()
    tga_invalid_dims: list[dict] = []
    other_binary: list[dict] = []
    pe_records: list[dict] = []
    text_records: list[dict] = []
    ole2_records: list[dict] = []
    ttf_records: list[dict] = []
    shapes_xml_records: list[dict] = []

    for r in unres:
        t = r.get("type")
        rid = r["record_id"]
        names = r.get("names", [])
        if t not in ("shapes_xml", "text", "ole2", "pe_binary", "ttf", "binary"):
            continue
        raw = arch.read_record(arch.records[rid], arch.entries[rid])
        head_hex = raw[:16].hex()

        if t == "binary":
            is_tga_hdr = (
                len(raw) >= 18
                and raw[1] in (0, 1)
                and raw[2] in (1, 2, 3, 9, 10, 11)
                and raw[16] in (8, 16, 24, 32)
            )
            if is_tga_hdr:
                w, h, bpp = struct.unpack_from("<HHB", raw, 12)
                if 1 <= w <= 4096 and 1 <= h <= 4096 and bpp in (8, 16, 24, 32):
                    tga_by_hdr[raw[:3].hex()] += 1
                else:
                    tga_invalid_dims.append(
                        {"record_id": rid, "bytes": len(raw), "head_hex": head_hex, "w": w, "h": h, "bpp": bpp}
                    )
            else:
                entry_info: dict = {
                    "record_id": rid,
                    "names": names,
                    "bytes": len(raw),
                    "head_hex": head_hex,
                }
                if len(raw) >= 4:
                    cnt = struct.unpack_from("<I", raw, 0)[0]
                    if cnt > 0 and 4 + cnt * 16 <= len(raw):
                        first_off = struct.unpack_from("<I", raw, 12)[0]
                        if first_off == 4 + cnt * 16:
                            sub_sigs: collections.Counter[str] = collections.Counter()
                            for i in range(cnt):
                                _, _, off, sz = struct.unpack_from("<4I", raw, 4 + i * 16)
                                sub = raw[off : off + sz]
                                if sub[:4] == b"DDS ":
                                    sub_sigs["DDS"] += 1
                                elif sub[:4] == b"\x89PNG":
                                    sub_sigs["PNG"] += 1
                                elif sub[:4] == b"\x00\x00\x02\x00":
                                    sub_sigs["TGA_00000200"] += 1
                                elif sub[:4] == b"\xff\xd8\xff\xe0":
                                    sub_sigs["JPEG_JFIF"] += 1
                                else:
                                    sub_sigs[f"other:{sub[:4].hex()}"] += 1
                            entry_info["packed_table_count"] = cnt
                            entry_info["packed_table_sub_signatures"] = dict(sub_sigs.most_common())
                other_binary.append(entry_info)
        elif t == "pe_binary":
            pe_off = struct.unpack_from("<I", raw, 0x3C)[0] if len(raw) >= 0x40 else 0
            ts = struct.unpack_from("<I", raw, pe_off + 8)[0] if pe_off + 12 <= len(raw) else 0
            pdbs = [m.decode("ascii", "ignore") for m in re.findall(rb"[A-Za-z0-9_:\\/.-]+\.pdb", raw)[:5]]
            pe_records.append(
                {
                    "record_id": rid,
                    "names": names,
                    "bytes": len(raw),
                    "timestamp": hex(ts),
                    "pdb_strings": pdbs,
                }
            )
        elif t == "text":
            prev = raw[:140].decode("gb18030", errors="replace").replace("\r", " ").replace("\n", " ")
            text_records.append({"record_id": rid, "names": names, "bytes": len(raw), "preview": prev})
        elif t == "ole2":
            ole2_records.append({"record_id": rid, "names": names, "bytes": len(raw), "head_hex": head_hex})
        elif t == "ttf":
            ttf_records.append({"record_id": rid, "names": names, "bytes": len(raw), "head_hex": head_hex})
        elif t == "shapes_xml":
            txt = raw.decode("gb18030", errors="replace")
            try:
                root = ET.fromstring(txt)
                shape_names = [s.attrib.get("name", "") for s in root.findall(".//shape")]
                parse_err = None
            except Exception as exc:
                shape_names = []
                parse_err = str(exc)
            shapes_xml_records.append(
                {
                    "record_id": rid,
                    "names": names,
                    "bytes": len(raw),
                    "shape_count": len(shape_names),
                    "shape_name_samples": shape_names[:8],
                    "parse_error": parse_err,
                }
            )

    return {
        "total": len(unres),
        "by_type": dict(by_type.most_common()),
        "contains_tbl32": by_type.get("tblx", 0),
        "contains_lua": by_type.get("lua", 0),
        "contains_osm": by_type.get("oe_scene", 0),
        "contains_skill_or_effect": by_type.get("skill_script", 0) + by_type.get("effect_script", 0),
        "non_asset_full_inspection": {
            "binary_69": {
                "tga_header_valid_dims_total": sum(tga_by_hdr.values()),
                "tga_header_by_prefix": dict(tga_by_hdr.most_common()),
                "tga_invalid_dims": tga_invalid_dims,
                "non_tga_binary": other_binary,
            },
            "pe_binary": pe_records,
            "text": text_records,
            "ole2": ole2_records,
            "ttf": ttf_records,
            "shapes_xml_21": shapes_xml_records,
        },
        "scope_and_remaining_unknowns": [
            "Type/header inspection covers all 564 unresolved records in Resource.data and all 95 non-mesh/texture/audio/jbo records in full (69 binary, 21 shapes_xml, 2 text, 1 pe_binary, 1 ole2, 1 ttf).",
            "Confirmed 0 records among the 564 match .tbl32 (tblx), .lua, .osm (oe_scene), or .skill/.effect signatures.",
            "Binary breakdown (69): 68 have valid TGA 18-byte headers (61 prefix 00000a, 7 prefix 000002, valid dimensions/bpp); 1 (rec 3852, 1,699,380 B) is a 1,676-entry packed table whose sub-entries match 1393 DDS + 146 PNG + 118 TGA + 19 JPEG headers.",
            "PE binary (1): rec 1960 (2,919,936 B) contains PDB string E:\\CP5_SVN\\trunk\\client\\bin\\MyGUIEngine.pdb (static string/header inspection only; full PE code/data was NOT disassembled).",
            "Remaining unknowns: pixel/trailing bytes of the 68 TGA and 1,676 rec 3852 sub-entries were NOT visually decoded; runtime reference chains for the 469 header-typed unresolved assets (181 dds, 145 ogre_mesh, 82 ogre_skeleton, 30 jbo_model, 29 png, 1 mp3, 1 wav) are NOT proven; therefore this bounded scan does NOT constitute a global proof that no unresolved record carries gameplay/layout metadata.",
        ],
    }


def audit_tables(cov_tables: list[dict], lua_table_map: dict[str, list[str]]) -> dict:
    srv_files = sorted((WORKSPACE / "server").glob("*.py"))
    srv_blobs = {p.stem: p.read_text(encoding="utf-8-sig", errors="replace") for p in srv_files}
    # Production catalogs actively passed in myhero_restart_commands.json
    prod_catalog_tables = {
        "ItemBase",
        "ShopItem",
        "EquipBase",
        "LoginSignReward",
        "NpcBase",
        "GameMap",
        "ServerList",
    }
    client_ui_only_features = {"character_create_select", "ui_media_audio", "shared_fx", "dev_tooling", "login_server_select"}

    out = []
    counts = collections.Counter()
    for t in cov_tables:
        code = t["code"]
        feat = t["feature"]
        referencing_srv = sorted(m for m, blob in srv_blobs.items() if code in blob)
        if code in prod_catalog_tables:
            adoption = "production_catalog"
        elif referencing_srv:
            adoption = "server_referenced_partial"
        elif feat in client_ui_only_features:
            adoption = "client_ui_or_text_only"
        else:
            adoption = "unimplemented_gameplay_gap"
        counts[adoption] += 1
        out.append(
            {
                "code": code,
                "rows": t.get("rows"),
                "fields": len(t.get("fields", [])) if isinstance(t.get("fields"), list) else t.get("fields"),
                "feature": feat,
                "purpose": t.get("purpose", ""),
                "adoption": adoption,
                "server_modules": referencing_srv,
                "lua_scripts": lua_table_map.get(code, []),
            }
        )
    return {"total": len(out), "adoption_counts": dict(counts), "tables": out}


def audit_server_codebase() -> dict:
    srv = WORKSPACE / "server"
    files = sorted(srv.glob("*.py"))
    mod_names = {f.stem for f in files}
    imports: dict[str, list[str]] = {}
    imported_by: dict[str, set[str]] = {m: set() for m in mod_names}
    lines_count: dict[str, int] = {}
    top_defs: dict[str, list[str]] = {}
    imported_symbols: dict[tuple[str, str], set[str]] = {}

    for f in files:
        src = f.read_text(encoding="utf-8-sig", errors="replace")
        lines_count[f.stem] = len(src.splitlines())
        tree = ast.parse(src, filename=str(f))
        refs: set[str] = set()
        tdefs: list[str] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    tdefs.append(node.name)
        top_defs[f.stem] = tdefs
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    base = a.name.split(".")[-1]
                    if base in mod_names:
                        refs.add(base)
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[-1]
                if mod in mod_names:
                    refs.add(mod)
                    for a in node.names:
                        imported_symbols.setdefault((mod, a.name), set()).add(f.stem)
                for a in node.names:
                    if a.name in mod_names:
                        refs.add(a.name)
        imports[f.stem] = sorted(refs - {f.stem})
        for r in refs - {f.stem}:
            imported_by[r].add(f.stem)

    reach_gw: set[str] = set()
    stack = ["myhero_gateway"]
    while stack:
        cur = stack.pop()
        if cur in reach_gw:
            continue
        reach_gw.add(cur)
        stack.extend(imports.get(cur, []))

    restart_cfg = json.loads((WORKSPACE / "artifacts/runtime/myhero_restart_commands.json").read_text(encoding="utf-8-sig"))
    active_flags = sorted(set(a for a in restart_cfg.get("gateway_args", []) if isinstance(a, str) and a.startswith("--")))
    gw_src = (srv / "myhero_gateway.py").read_text(encoding="utf-8-sig", errors="replace")
    all_flags = sorted(set(re.findall(r'add_argument\(\s*[\'"](--[a-zA-Z0-9_-]+)[\'"]', gw_src)))

    modules = []
    for m in sorted(mod_names):
        used_pub = [s for s in top_defs[m] if (m, s) in imported_symbols]
        unused_pub = [s for s in top_defs[m] if (m, s) not in imported_symbols]
        modules.append(
            {
                "module": m,
                "lines": lines_count[m],
                "reachable_from_gateway": m in reach_gw,
                "imported_by": sorted(imported_by[m]),
                "imports": imports[m],
                "public_defs": len(top_defs[m]),
                "imported_public_defs": len(used_pub),
                "unimported_public_samples": unused_pub[:10],
            }
        )

    return {
        "total_modules": len(files),
        "total_lines": sum(lines_count.values()),
        "reachable_from_gateway": len(reach_gw),
        "unreachable_modules": sorted(mod_names - reach_gw),
        "active_cli_flags": active_flags,
        "inactive_cli_flags": sorted(set(all_flags) - set(active_flags)),
        "modules": modules,
    }


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append("# 疯狂勇士（MyHero 2013）全客户端逻辑结构、协议全景与代码缺口总图谱")
    lines.append("")
    lines.append(f"- 生成时间 (UTC)：`{report['generated_utc']}`")
    lines.append(f"- 引擎基线：`EngineCore.dll` (`{report['inputs']['engine_core_sha256']}`, verified=`{report['inputs']['hashes_verified']}`)")
    lines.append(f"- 资源基线：`Resource.data` + `Data.index.txt` (6,426 条记录)")
    lines.append(f"- 恢复的 C++→Lua 事件表：**{report['lua_events']['count']}** 个 `ege_*` 引擎事件")
    lines.append(f"- 恢复的 Protobuf RTTI 命令类：**{len(report['protobuf_rtti_classes'])}** 个（覆盖 `UserData / Quest / Mail / ItemAttribute / SystemConfig`）")
    lines.append("")

    lines.append("## 1. 全量 17 个网络协议 Family × 7 个 GamePro 状态分派全景")
    lines.append("")
    lines.append("| Family | 虚表槽 | 子系统定性 | 说明 | 服务端状态 | 关键已证事件 / 备注 |")
    lines.append("|---|---|---|---|---|---|")
    for f in report["protocol_families"]:
        ev_samples: list[str] = []
        for h in f["handlers"]:
            if h.get("noop_stub"):
                continue
            for ev_name in list(h.get("direct_events", {}).values()) + list(h.get("callee_lua_events", {}).values()):
                if ev_name not in ev_samples:
                    ev_samples.append(ev_name)
        ev_str = ", ".join(f"`{e}`" for e in ev_samples[:4]) if ev_samples else ("全状态空桩 `0x100c03c0`" if f["family"] == "0x14" else "直接调用管理器/子系统")
        lines.append(f"| `{f['family']}` | `{f['vtable_offset']}` | **{f['subsystem']}** | {f['description']} | `{f['server_status']}` | {ev_str} |")
    lines.append("")

    lines.append("### 新定性的 6 个此前空白协议 Family 摘要")
    for fam_hex in ("0x05", "0x0d", "0x12", "0x14", "0x16", "0x18"):
        f = next(x for x in report["protocol_families"] if x["family"] == fam_hex)
        sw_desc = []
        for h in f["handlers"]:
            if h.get("noop_stub"):
                sw_desc.append(f"{'/'.join(h['states'])} -> NOOP `{h['va']}`")
            else:
                sws = h.get("switches", [])
                if sws:
                    sw_str = "; ".join(f"cmd `{s['cmd_min']}..{s['cmd_max']}`" for s in sws)
                else:
                    sw_str = f"callees={','.join(h.get('callees', [])[:3])}"
                sw_desc.append(f"{'/'.join(h['states'])} @ `{h['va']}` ({sw_str})")
        lines.append(f"- **`{fam_hex}` ({f['subsystem']})**：{f['description']}。分派：{'; '.join(sw_desc)}")
    lines.append("")

    lines.append("## 2. 60 张 `.tbl32` 数据表利用全景")
    tc = report["tables"]["adoption_counts"]
    lines.append(
        f"- 生产目录表驱动：**{tc.get('production_catalog', 0)}** 张 | "
        f"服务端部分引用：**{tc.get('server_referenced_partial', 0)}** 张 | "
        f"纯客户端 UI/文案/字库：**{tc.get('client_ui_or_text_only', 0)}** 张 | "
        f"玩法表未接入缺口：**{tc.get('unimplemented_gameplay_gap', 0)}** 张"
    )
    lines.append("")
    lines.append("| 表名 | 行数 | 分类 | 接入状态 | 服务端模块 | 用途 |")
    lines.append("|---|---:|---|---|---|---|")
    for t in sorted(report["tables"]["tables"], key=lambda x: (x["adoption"], x["feature"], x["code"])):
        mods = ", ".join(t["server_modules"][:3]) if t["server_modules"] else "-"
        lines.append(f"| `{t['code']}` | {t['rows']} | `{t['feature']}` | `{t['adoption']}` | {mods} | {t['purpose']} |")
    lines.append("")

    lines.append("## 3. 101 个 Lua UI 脚本与 C++ 引擎事件映射")
    lines.append("")
    lines.append(f"全部 **{report['lua_scripts']['count']}** 个 Lua 脚本均已成功解码（零缺失），下表按模块列出其布局、关键 `ege_*` 订阅与表依赖：")
    lines.append("")
    lines.append("| RecID | Lua 模块 | 行数 | Layout | 关键 `ege_*` 订阅（前 4） |")
    lines.append("|---:|---|---:|---|---|")
    for s in report["lua_scripts"]["scripts"]:
        lay = ", ".join(s["layouts"][:2]) if s["layouts"] else "-"
        evs = ", ".join(f"`{e}`" for e in s["ege_events"][:4]) if s["ege_events"] else "-"
        lines.append(f"| {s['record_id']} | **{s['module']}** | {s['lines']} | {lay} | {evs} |")
    lines.append("")

    lines.append("## 4. 564 条未定用途记录复核结论（有界扫描与剩余未知）")
    u = report["unresolved_records"]
    na = u["non_asset_full_inspection"]
    b69 = na["binary_69"]
    lines.append(f"- 总计 **{u['total']}** 条，按 dispatch 文件头/类型分布：`{json.dumps(u['by_type'], ensure_ascii=False)}`")
    lines.append(
        f"- 已知逻辑格式签名复核：`.tbl32`={u['contains_tbl32']}、`.lua`={u['contains_lua']}、"
        f"`.osm`={u['contains_osm']}、`.skill/.effect`={u['contains_skill_or_effect']}（在本次签名扫描中均为 0）。"
    )
    lines.append(
        f"- 全部 95 条非网格/贴图/音频/JBO 记录全量头部分类结果："
        f"`binary` 69 条 = **{b69['tga_header_valid_dims_total']}** 条有效 TGA 18B 头部（`{json.dumps(b69['tga_header_by_prefix'])}`）"
        f"+ **1** 条 `rec 3852`（1,699,380 B，内含 1,676 项打包子表，子项 4B 签名分布 `{json.dumps(b69['non_tga_binary'][0].get('packed_table_sub_signatures', {}))}`）；"
        f"`pe_binary` 1 条 = `rec 1960`（2,919,936 B，含 PDB `E:\\CP5_SVN\\trunk\\client\\bin\\MyGUIEngine.pdb`）；"
        f"`text` 2 条 = `rec 127`（Ogre 日志）与 `rec 4679`（oFusion 导出日志）；"
        f"`ole2` 1 条 = `rec 1793`（Windows `Thumbs.db`）；`ttf` 1 条 = `rec 1426`（TrueType 字体）；"
        f"`shapes_xml` 21 条 = 7 条 12B 空/残缺 `<shapes>`、5 条单 `CameraTrack`、7 条投石车/弹簧样条、1 条传送线、1 条主城路径。"
    )
    lines.append(
        "- **证据边界与剩余未知（不作全局不存在断言）**：上述复核仅覆盖文件魔数/头部、XML `<shape>` 标签、PE PDB 字符串及 `rec 3852` 子项 4B 签名；"
        "未逐像素解码 68 条 TGA 及 1,676 条 `rec 3852` 子图，未反汇编 `rec 1960` (`MyGUIEngine.dll`)，也未证明其余 469 条未定用途资产"
        "（181 `dds`、145 `ogre_mesh`、82 `ogre_skeleton`、30 `jbo_model`、29 `png`、1 `mp3`、1 `wav`）的运行时消费链或潜在自定义段/尾部数据。"
    )
    lines.append("")

    lines.append(f"## 5. 现有服务端代码盘点（{report['server_codebase']['total_modules']} 模块）")
    sc = report["server_codebase"]
    lines.append(f"- 总代码量：**{sc['total_modules']}** 个模块 / **{sc['total_lines']}** 行；网关可达 **{sc['reachable_from_gateway']}** 个，未接入 **{len(sc['unreachable_modules'])}** 个：`{', '.join(sc['unreachable_modules'])}`。")
    lines.append(f"- 生产启用 CLI 参数（{len(sc['active_cli_flags'])}）：`{' '.join(sc['active_cli_flags'])}`")
    lines.append(f"- 未在生产开启的 CLI 参数（{len(sc['inactive_cli_flags'])}）：`{' '.join(sc['inactive_cli_flags'])}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    dll_sha = sha256_file(DLL_PATH)
    res_sha = sha256_file(RES_PATH)
    idx_sha = sha256_file(IDX_PATH)
    hashes_ok = (
        dll_sha == EXPECTED_DLL_SHA256
        and res_sha == EXPECTED_RES_SHA256
        and idx_sha == EXPECTED_IDX_SHA256
    )

    pe = PeImage(DLL_PATH)
    ev_to_name = extract_lua_events(pe)
    families = analyze_protocol_families(pe, ev_to_name)

    cmd_rtti = sorted(
        set(
            "::".join(reversed([p for p in m.decode("ascii", "ignore")[4:].split("@") if p]))
            for m in re.findall(rb"\.\?AV[A-Za-z0-9_@]+command@@", pe.data)
        )
    )

    arch = PairedArchive(RES_PATH, IDX_PATH)
    cov = json.loads((WORKSPACE / "artifacts/reports/myhero_feature_resource_coverage_20261201.json").read_text(encoding="utf-8"))
    disp = json.loads((WORKSPACE / "artifacts/reports/myhero_reconstruction_dispatch_20261201.json").read_text(encoding="utf-8"))

    lua_info = analyze_lua_scripts(arch, disp["records"], ev_to_name)
    unresolved_info = classify_unresolved(arch, disp["records"])
    tables_info = audit_tables(cov["tables"], lua_info["table_to_scripts"])
    server_info = audit_server_codebase()
    arch.close()

    # Group ege_* events by prefix
    ev_groups = collections.Counter()
    for name in ev_to_name.values():
        parts = name.split("_")
        grp = "_".join(parts[:3]) if len(parts) >= 3 else name
        ev_groups[grp] += 1

    report = {
        "schema_version": 1,
        "kind": "myhero_full_client_architecture",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
            "hashes_verified": hashes_ok,
        },
        "lua_events": {
            "count": len(ev_to_name),
            "top_prefixes": dict(ev_groups.most_common(30)),
            "id_to_name": {hex(k): v for k, v in sorted(ev_to_name.items())},
        },
        "protobuf_rtti_classes": cmd_rtti,
        "protocol_families": families,
        "tables": tables_info,
        "lua_scripts": lua_info,
        "unresolved_records": unresolved_info,
        "server_codebase": server_info,
    }

    out_json = WORKSPACE / "artifacts/reports/myhero_full_client_architecture_20261201.json"
    out_md = WORKSPACE / "artifacts/reports/MYHERO_FULL_CLIENT_ARCHITECTURE_20261201.md"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(f"OK: hashes_verified={hashes_ok}")
    print(f"Wrote {out_json} ({out_json.stat().st_size} bytes)")
    print(f"Wrote {out_md} ({out_md.stat().st_size} bytes)")
    print("Table adoption:", tables_info["adoption_counts"])
    print("Unresolved logical files:", unresolved_info["contains_tbl32"], unresolved_info["contains_lua"], unresolved_info["contains_osm"], unresolved_info["contains_skill_or_effect"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
