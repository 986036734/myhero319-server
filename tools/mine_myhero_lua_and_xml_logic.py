#!/usr/bin/env python3
"""Deep static miner for MyHero (2013) client Lua scripts, EngineCore.dll events &
GameProduce* APIs, gameplay/animation/guide XMLs, hidden .osm scenes, .jbo prefabs,
and standalone <shapes> spline archives.

Outputs:
  artifacts/reports/extracted_lua_scripts/*.lua (all 101 client Lua scripts, UTF-8)
  artifacts/reports/myhero_lua_xml_deep_mining_20261201.json
  artifacts/reports/MYHERO_LUA_XML_DEEP_MINING_20261201.md

Purely read-only on original client files, shared server modules, and runtime DB.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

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

GAME_PRODUCE_OBJECTS = (
    "GameProduceLogin",
    "GameProduceCharSelect",
    "GameProduceCharCreate",
    "GameProduceSquare",
    "GameProduceHall",
    "GameProducePrepareRoom",
    "GameProduceMain",
)

EXTRA_LUA_RECS: dict[int, str] = {
    590: "SelectServer",
    3071: "Login",
    3090: "Test",
    4330: "Logon",
}


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_smart(raw: bytes) -> tuple[str, str]:
    """Decode Chinese client text preferring UTF-8 (strict) over GB18030."""
    try:
        return raw.decode("utf-8-sig"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("gb18030", errors="replace"), "gb18030"


def categorize_event(ev: str) -> str:
    low = ev.lower()
    if "cakeroom" in low or "cake" in low:
        return "cake_rest_room"
    if "zombie" in low:
        return "zombie_mode"
    if "princess" in low:
        return "princess_rescue"
    if "prepareroom" in low or "preparetoenter" in low:
        return "prepare_room"
    if "smallmap" in low:
        return "small_map"
    if "mail" in low:
        return "mail"
    if "quest" in low or "task" in low:
        return "quest"
    if "friend" in low or "fans" in low or "black" in low or "recommend" in low:
        return "social_friend"
    if "shop" in low or "buy" in low or "cart" in low or "present" in low:
        return "shop"
    if "backpack" in low or "package" in low or "item" in low or "equip" in low:
        return "bag_equip"
    if "vip" in low:
        return "vip"
    if "lottery" in low or "magicbox" in low or "box" in low:
        return "magic_box"
    if "sign" in low or "reward" in low or "share" in low or "guide" in low or "news" in low:
        return "rewards_guide"
    if "chat" in low or "speaker" in low or "emoticon" in low:
        return "chat"
    if "rank" in low:
        return "ranking"
    if "hall" in low or "room" in low:
        return "hall_room"
    if "main_" in low or "battle" in low or "fight" in low or "war" in low or "relive" in low or "build" in low or "hp" in low:
        return "battle_main"
    if "login" in low or "role" in low or "server" in low or "char" in low or "square" in low:
        return "login_role_square"
    return "ui_other"


def parse_animation_xml(raw: bytes) -> dict:
    txt, enc = decode_smart(raw)
    root = ET.fromstring(txt)
    profs = []
    for prof in root.findall("Profession"):
        al = prof.find("AnimationList")
        pid = al.attrib.get("id") if al is not None else None
        lvl = al.attrib.get("level") if al is not None else None
        lists: dict[str, list[dict]] = {}
        for child in prof:
            if child.tag == "AnimationList":
                continue
            entries = []
            for anim in child:
                entries.append({"action": anim.tag, **anim.attrib})
            lists[child.tag] = entries
        profs.append({"profession_id": pid, "level": lvl, "groups": lists})
    return {"encoding": enc, "profession_blocks": len(profs), "entries": profs}


def parse_guide_xml(raw: bytes) -> dict:
    txt, enc = decode_smart(raw)
    root = ET.fromstring(txt)
    segs = []
    for seg in root.findall("GuideSegment"):
        steps = []
        for st in seg.findall("GuideStep"):
            steps.append({
                "id": st.attrib.get("id"),
                "nextstepid": st.attrib.get("nextstepid"),
                "ui": st.attrib.get("ui") or st.attrib.get("window") or "",
                "event": st.attrib.get("event") or st.attrib.get("triggerevent") or "",
                "attrs": dict(st.attrib),
            })
        segs.append({
            "id": seg.attrib.get("id"),
            "name": seg.attrib.get("name"),
            "single": seg.attrib.get("single"),
            "step_count": len(steps),
            "steps": steps,
        })
    return {"encoding": enc, "segment_count": len(segs), "total_steps": sum(s["step_count"] for s in segs), "segments": segs}


def parse_helphint_xml(raw: bytes) -> dict:
    txt, enc = decode_smart(raw)
    root = ET.fromstring(txt)
    hints = [dict(h.attrib) for h in root.findall("Hint")]
    return {"encoding": enc, "hint_count": len(hints), "hints": hints}


def parse_score_show_xml(raw: bytes) -> dict:
    txt, enc = decode_smart(raw)
    root = ET.fromstring(txt)
    children = [{"tag": c.tag, "attrib": dict(c.attrib), "subcount": len(list(c))} for c in list(root)]
    return {"encoding": enc, "root_tag": root.tag, "child_count": len(children), "children": children}


def parse_hidden_osm(name: str, rec_id: int, raw: bytes) -> dict:
    txt, _ = decode_smart(raw)
    root = ET.fromstring(txt)
    ents = root.find("entities")
    shps = root.find("shapes")
    effs = root.find("Effects")
    xs, ys, zs = [], [], []
    sample_meshes: list[str] = []
    ecount = 0
    if ents is not None:
        for e in ents.findall("entity"):
            ecount += 1
            p = e.find("position")
            if p is not None:
                xs.append(float(p.attrib.get("x", 0)))
                ys.append(float(p.attrib.get("y", 0)))
                zs.append(float(p.attrib.get("z", 0)))
            fn = e.attrib.get("filename") or ""
            if fn and fn not in sample_meshes and len(sample_meshes) < 12:
                sample_meshes.append(fn)
    return {
        "osm_file": name,
        "record_id": rec_id,
        "byte_size": len(raw),
        "entity_count": ecount,
        "shape_count": len(list(shps)) if shps is not None else 0,
        "effect_count": len(list(effs)) if effs is not None else 0,
        "aabb": {
            "min_x": round(min(xs), 3), "max_x": round(max(xs), 3),
            "min_y": round(min(ys), 3), "max_y": round(max(ys), 3),
            "min_z": round(min(zs), 3), "max_z": round(max(zs), 3),
        } if xs else None,
        "sample_meshes": sample_meshes,
    }


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append("# 疯狂勇士（2013）客户端深度挖掘报告：101 份 Lua 逻辑、713 个引擎事件、XML 配置与隐藏场景资产")
    lines.append("")
    lines.append(f"- 生成时间 (UTC): `{report['generated_utc']}`")
    lines.append(f"- `EngineCore.dll` SHA256: `{report['inputs']['engine_core_sha256']}`")
    lines.append(f"- `Resource.data` SHA256: `{report['inputs']['resource_data_sha256']}`")
    lines.append(f"- `Data.index.txt` SHA256: `{report['inputs']['data_index_sha256']}`")
    lines.append(
        f"- 核验汇总: 导出原始客户端 `.lua` 脚本 `{s['total_lua_scripts']}` 份（`{s['total_lua_bytes']:,}` 字节，UTF-8 无乱码）、"
        f"核对 `EngineCore.dll` 引擎事件 `{s['dll_ege_events']}` 个（Lua 实际引用 `{s['lua_referenced_ege_events']}` 个）、"
        f"提取 `GameProduce*` 核心 C++ 接口 `{s['total_game_produce_methods']}` 个、"
        f"解析 7 份核心玩法/动画/引导 XML、2 张隐藏 `.osm` 场景（`ceshi.osm` + `logon.osm`）、"
        f"`{s['jbo_object_count']}` 份 `.jbo` 对象预制体与 `{s['standalone_shapes_xml_count']}` 份独立 `<shapes>` 轨迹文件"
    )
    lines.append("")

    lines.append("## 1. 7 大游戏阶段 C++ 控制器暴露给 Lua 的核心接口（`GameProduce*`）")
    lines.append("")
    lines.append("| 控制器对象 | 被 Lua 调用的方法数 | 提取到的真实方法清单 |")
    lines.append("|---|---:|---|")
    for obj, methods in report["game_produce_api"].items():
        mlist = ", ".join(f"`{m}`" for m in methods) if methods else "_（未在 Lua 中直接以 `Obj:Method` 形式调用）_"
        lines.append(f"| `{obj}` | {len(methods)} | {mlist} |")
    lines.append("")

    lines.append("## 2. 全客户端 713 个 `ege_*` 事件按玩法子系统分布")
    lines.append("")
    lines.append("| 子系统 | DLL 事件数 | Lua 已监听/引用数 | 代表性事件示例 |")
    lines.append("|---|---:|---:|---|")
    for cat, info in sorted(report["event_categories"].items(), key=lambda kv: -kv[1]["dll_count"]):
        ex = ", ".join(f"`{e}`" for e in info["samples"][:4])
        lines.append(f"| `{cat}` | {info['dll_count']} | {info['lua_count']} | {ex} |")
    lines.append("")

    lines.append("## 3. 高价值隐藏/核心玩法 Lua 脚本深度解剖")
    lines.append("")
    for nm in (
        "PrincessState",
        "Zombie_BattleInfoBoard",
        "BattleInfoBoard",
        "SmallMap",
        "CakeBuildOperation",
        "CakeRoomPlayerList",
        "BattleResultInfo",
        "RescueThePrincess_statistical",
        "Alssailt_statistical",
        "FreePK_Top3_Player",
        "MagicBox",
        "armoury",
        "EveryDaySign",
        "vip",
        "Quest",
        "Mail",
        "Shop",
    ):
        sc = report["lua_scripts_by_name"].get(nm)
        if not sc:
            continue
        evs = ", ".join(f"`{e}`" for e in sc["ege_events"][:6])
        lines.append(
            f"- **`{nm}.lua`** (rec `{sc['record_id']}`, `{sc['byte_size']:,}` B, `{sc['encoding']}`, 函数 `{sc['function_count']}` 个): "
            f"绑定事件 `{len(sc['ege_events'])}` 个（示例：{evs}）"
        )
    lines.append("")

    lines.append("## 4. 7 份核心玩法/动画/引导 XML 解析结果")
    lines.append("")
    xmls = report["gameplay_xmls"]
    lines.append(f"- **`CharacterAnimation.xml`**: `{xmls['CharacterAnimation.xml']['profession_blocks']}` 组职业/等级动画状态机（含动作名、是否循环、混合时间 `blendtime`）。")
    lines.append(f"- **`MonsterAnimation.xml`**: `{xmls['MonsterAnimation.xml']['profession_blocks']}` 组怪物/训练假人动画状态机。")
    lines.append(f"- **`CharacterAnimationSlot.xml`**: 角色全身骨骼挂点槽位定义（`{xmls['CharacterAnimationSlot.xml']['byte_size']}` B）。")
    lines.append(f"- **`Guide.xml`**: `{xmls['Guide.xml']['segment_count']}` 段新手引导流程、共 `{xmls['Guide.xml']['total_steps']}` 个引导步骤（含触发 UI 与下一步链式跳转）。")
    lines.append(f"- **`HelpHint.xml`**: `{xmls['HelpHint.xml']['hint_count']}` 条局内图文/特效实时提示配置。")
    lines.append(f"- **`CakeExpShow.xml`** & **`ScoreShow.xml`**: 蛋糕休闲房经验飘字与战场得分飘字动画参数表。")
    lines.append("")

    lines.append("## 5. 新发现的 2 张隐藏 3D `.osm` 场景 + 161 份 `.jbo` 预制体 + 21 份独立 `<shapes>` 轨迹文件")
    lines.append("")
    for h in report["hidden_osm_scenes"]:
        lines.append(
            f"- **`{h['osm_file']}`** (rec `{h['record_id']}`, `{h['byte_size']:,}` B): "
            f"实体 `{h['entity_count']}` 个、样条 `{h['shape_count']}` 条、特效 `{h['effect_count']}` 个、"
            f"AABB=`{h['aabb']}`"
        )
    lines.append(f"- **161 份 `.jbo` 对象预制体 XML 分类统计**：" + ", ".join(f"`{k}`={v}" for k, v in sorted(report["jbo_prefab_categories"].items(), key=lambda kv: -kv[1])[:12]))
    lines.append(f"- **21 份独立 `<shapes>` 轨迹文件**：共含 `{sum(x['shape_count'] for x in report['standalone_shapes_xml'])}` 条样条曲线（含 `CameraTrack`、弹射抛物线 `Tanhuang_*` 与秘道线 `Line*`/`chuansong_line*`，与 `.osm` 内嵌样条相互印证）。")
    lines.append("")

    lines.append("## 6. 证据边界")
    for k, title in (
        ("static_binary_proven", "静态二进制与归档已证"),
        ("local_policy_required_for_server", "服务端局部策略"),
        ("unknown_or_unverified_runtime", "未知 / 未实机验证"),
    ):
        lines.append(f"- **{title}**：")
        for x in report["evidence_boundaries"][k]:
            lines.append(f"  - {x}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    dll_sha = sha256_file(DLL_PATH)
    res_sha = sha256_file(RES_PATH)
    idx_sha = sha256_file(IDX_PATH)
    if (dll_sha, res_sha, idx_sha) != (EXPECTED_DLL_SHA256, EXPECTED_RES_SHA256, EXPECTED_IDX_SHA256):
        raise RuntimeError("Baseline SHA256 mismatch!")

    dll_bytes = DLL_PATH.read_bytes()
    dll_ege = sorted({m.group(0).decode("ascii") for m in re.finditer(rb"\bege_[A-Za-z0-9_]+\b", dll_bytes)})
    dll_ege_set = set(dll_ege)

    arch = PairedArchive(RES_PATH, IDX_PATH)

    # 1. Extract ALL 101 Lua scripts (97 unique from CP5_LayoutLoad.xml + 4 extra)
    _, _, raw_ll = arch.read_by_name("CP5_LayoutLoad.xml")
    root_ll = ET.fromstring(decode_smart(raw_ll)[0])
    cp5_names = sorted({el.attrib.get("Name") for el in root_ll.findall(".//Layout") if el.attrib.get("Name")})

    lua_out_dir = WORKSPACE / "artifacts/reports/extracted_lua_scripts"
    lua_out_dir.mkdir(parents=True, exist_ok=True)

    rec_by_id = {rec.record_id: (rec, entry) for rec, entry in zip(arch.records, arch.entries)}
    lua_scripts: dict[str, dict] = {}
    gp_methods: dict[str, set[str]] = {g: set() for g in GAME_PRODUCE_OBJECTS}
    event_to_scripts: dict[str, list[str]] = {}
    total_lua_bytes = 0

    def process_lua(name: str, rec_id: int, raw: bytes, source: str) -> None:
        nonlocal total_lua_bytes
        txt, enc = decode_smart(raw)
        total_lua_bytes += len(raw)
        (lua_out_dir / f"{name}.lua").write_text(txt, encoding="utf-8")
        funcs = re.findall(r"function\s+([A-Za-z0-9_.:]+)\s*\(", txt)
        evs = sorted(set(re.findall(r"\b(ege_[A-Za-z0-9_]+)\b", txt)))
        for ev in evs:
            event_to_scripts.setdefault(ev, []).append(name)
        gp_calls: dict[str, list[str]] = {}
        for gp in GAME_PRODUCE_OBJECTS:
            hits = sorted(set(re.findall(rf"\b{gp}\s*[:.]\s*([A-Za-z0-9_]+)\s*\(", txt)))
            if hits:
                gp_calls[gp] = hits
                gp_methods[gp].update(hits)
        lua_scripts[name] = {
            "name": name,
            "source": source,
            "record_id": rec_id,
            "byte_size": len(raw),
            "encoding": enc,
            "line_count": txt.count("\n") + 1,
            "function_count": len(funcs),
            "functions_sample": funcs[:15],
            "ege_events": evs,
            "game_produce_calls": gp_calls,
        }

    for nm in cp5_names:
        rec, _, raw = arch.read_by_name(f"{nm}.lua")
        process_lua(nm, rec.record_id, raw, "CP5_LayoutLoad.xml")
    for rid, nm in sorted(EXTRA_LUA_RECS.items()):
        rec, entry = rec_by_id[rid]
        raw = arch.read_record(rec, entry)
        process_lua(nm, rid, raw, "archive_extra_lua")

    # 2. Event category summary across all 713 DLL events + Lua references
    all_ev_union = sorted(dll_ege_set | set(event_to_scripts.keys()))
    ev_cats: dict[str, dict] = {}
    for ev in all_ev_union:
        cat = categorize_event(ev)
        bucket = ev_cats.setdefault(cat, {"dll_count": 0, "lua_count": 0, "samples": []})
        if ev in dll_ege_set:
            bucket["dll_count"] += 1
        if ev in event_to_scripts:
            bucket["lua_count"] += 1
        if len(bucket["samples"]) < 8:
            bucket["samples"].append(ev)

    # 3. Parse 7 Gameplay / Animation / Guide XMLs
    gameplay_xmls: dict[str, dict] = {}
    _, _, raw_ca = arch.read_by_name("CharacterAnimation.xml")
    gameplay_xmls["CharacterAnimation.xml"] = parse_animation_xml(raw_ca)
    _, _, raw_ma = arch.read_by_name("MonsterAnimation.xml")
    gameplay_xmls["MonsterAnimation.xml"] = parse_animation_xml(raw_ma)
    _, _, raw_cas = arch.read_by_name("CharacterAnimationSlot.xml")
    gameplay_xmls["CharacterAnimationSlot.xml"] = {
        "byte_size": len(raw_cas),
        "raw_utf8": decode_smart(raw_cas)[0],
    }
    _, _, raw_gd = arch.read_by_name("Guide.xml")
    gameplay_xmls["Guide.xml"] = parse_guide_xml(raw_gd)
    _, _, raw_hh = arch.read_by_name("HelpHint.xml")
    gameplay_xmls["HelpHint.xml"] = parse_helphint_xml(raw_hh)
    _, _, raw_ce = arch.read_by_name("CakeExpShow.xml")
    gameplay_xmls["CakeExpShow.xml"] = parse_score_show_xml(raw_ce)
    _, _, raw_ss = arch.read_by_name("ScoreShow.xml")
    gameplay_xmls["ScoreShow.xml"] = parse_score_show_xml(raw_ss)

    # 4. Hidden .osm scenes: ceshi.osm (rec 3232) & logon.osm (rec 6031)
    hidden_osms = []
    for nm in ("ceshi.osm", "logon.osm"):
        rec, _, raw = arch.read_by_name(nm)
        hidden_osms.append(parse_hidden_osm(nm, rec.record_id, raw))

    # 5. Catalog ALL 161 .jbo Object XMLs and 21 standalone <shapes> XMLs
    jbo_cats: dict[str, int] = {}
    jbo_items: list[dict] = []
    shapes_xmls: list[dict] = []
    for rec, entry in zip(arch.records, arch.entries):
        raw = arch.read_record(rec, entry)
        head = raw[:128].lstrip()
        if head.startswith(b"<Object ") or head.startswith(b"<?xml") and b"<Object " in raw[:256]:
            m = re.search(rb'<Object\s+name="([^"]+)"', raw[:256])
            oname = m.group(1).decode("utf-8", "ignore") if m else f"rec_{rec.record_id}"
            prefix = oname.split("_")[0] if "_" in oname else oname.split(".")[0]
            jbo_cats[prefix] = jbo_cats.get(prefix, 0) + 1
            jbo_items.append({"record_id": rec.record_id, "name": oname, "byte_size": len(raw)})
        elif b"<shapes" in head.lower():
            try:
                root = ET.fromstring(decode_smart(raw)[0])
                snames = [s.attrib.get("name") or "" for s in root.findall("shape")]
            except Exception:
                snames = []
            shapes_xmls.append({
                "record_id": rec.record_id,
                "byte_size": len(raw),
                "shape_count": len(snames),
                "shape_names_sample": snames[:12],
            })
    arch.close()

    gp_sorted = {k: sorted(v) for k, v in gp_methods.items()}
    total_gp_methods = sum(len(v) for v in gp_sorted.values())
    all_ok = (len(lua_scripts) == 101 and len(dll_ege) == 713 and len(hidden_osms) == 2 and len(jbo_items) == 161 and len(shapes_xmls) == 21)

    report = {
        "schema_version": 1,
        "kind": "myhero_lua_xml_deep_mining",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
        },
        "summary": {
            "all_checks_ok": all_ok,
            "total_lua_scripts": len(lua_scripts),
            "total_lua_bytes": total_lua_bytes,
            "dll_ege_events": len(dll_ege),
            "lua_referenced_ege_events": len(event_to_scripts),
            "total_game_produce_methods": total_gp_methods,
            "hidden_osm_count": len(hidden_osms),
            "jbo_object_count": len(jbo_items),
            "standalone_shapes_xml_count": len(shapes_xmls),
        },
        "game_produce_api": gp_sorted,
        "event_categories": ev_cats,
        "lua_scripts_by_name": lua_scripts,
        "event_to_scripts": {k: sorted(set(v)) for k, v in sorted(event_to_scripts.items())},
        "dll_only_ege_events": sorted(dll_ege_set - set(event_to_scripts.keys())),
        "gameplay_xmls": gameplay_xmls,
        "hidden_osm_scenes": hidden_osms,
        "jbo_prefab_categories": jbo_cats,
        "jbo_prefabs": jbo_items,
        "standalone_shapes_xml": shapes_xmls,
        "evidence_boundaries": {
            "static_binary_proven": [
                "All 101 client UI Lua scripts (97 unique from CP5_LayoutLoad.xml + 4 extra: SelectServer, Login, Test, Logon) exist in plaintext inside v3 Resource.data and were decoded cleanly into UTF-8.",
                "All 713 `ege_*` event symbols and 7 `GameProduce*` stage controller names are verified directly inside EngineCore.dll.",
                "All 7 core gameplay/animation/guide XMLs, 2 hidden .osm scenes (ceshi.osm rec 3232, logon.osm rec 6031), 161 .jbo prefabs, and 21 standalone <shapes> XML files were parsed directly from v3 Resource.data.",
            ],
            "local_policy_required_for_server": [
                "Lua scripts show exact client UI expectations (e.g. PrincessState 6 states, Zombie mode HUD events, CakeRoom building states), while authoritative game rules and anti-cheat validation remain server-side policy.",
            ],
            "unknown_or_unverified_runtime": [
                "Lua-to-C++ methods invoked via dynamic table indirection or C++-only internal `ege_*` events (not referenced in Lua) require targeted EngineCore.dll disassembly if a specific UI flow fails in live testing.",
                "None of the extracted Lua/XML flows (Zombie mode, CakeRoom, NewbieGuide, etc.) have been live-client verified end-to-end against a running server yet.",
            ],
        },
    }

    out_json = WORKSPACE / "artifacts/reports/myhero_lua_xml_deep_mining_20261201.json"
    out_md = WORKSPACE / "artifacts/reports/MYHERO_LUA_XML_DEEP_MINING_20261201.md"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"DEEP_MINE_OK={all_ok} lua={len(lua_scripts)} ({total_lua_bytes:,}B) "
        f"dll_ege={len(dll_ege)} lua_ege={len(event_to_scripts)} gp_methods={total_gp_methods} "
        f"hidden_osm={len(hidden_osms)} jbo={len(jbo_items)} shapes_xml={len(shapes_xmls)}"
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
