#!/usr/bin/env python3
"""Freeze baseline hashes, classify the 28 uncategorized opcodes, and separate Indexed vs Semantically Verified."""

import csv
import hashlib
import importlib.util
import json
import os
from datetime import datetime, timezone

ROOT = r"C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a"
AUDIT = os.path.join(ROOT, r"artifacts\reports\myhero_baseline_audit_20261215")

def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

# 1. Compute exact 28 uncategorized opcodes
spec_mod = importlib.util.spec_from_file_location("fm", os.path.join(AUDIT, r"scripts\03_build_feature_matrix.py"))
fm = importlib.util.module_from_spec(spec_mod)
spec_mod.loader.exec_module(fm)

proto_spec_path = os.path.join(ROOT, r"artifacts\reports\myhero_319_protocol_spec.json")
proto_spec = json.loads(open(proto_spec_path, encoding="utf-8").read())
by_op = {c["opcode"]: c for c in proto_spec["commands"]}
covered = {o for f in fm.FEATURES for o in f["opcodes"] if o in by_op}
uncovered = sorted(set(by_op.keys()) - covered)
assert len(uncovered) == 28, f"Expected 28 uncovered opcodes, got {len(uncovered)}"

DEEP_NOTES = {
    "01/0c": ("P1可选(登录选服)", "已查结构体", "LoginServer大区列表下发(lastSelectZoneID+变长区服数据)；当前本地单区由ServerList.html+01/09满足，P1多区扩展时按需补查Handler"),
    "01/0d": ("P1可选(登录排队)", "已查结构体", "LoginServer开始排队通知；本机及<100人怀旧服无排队场景，P0/P1不阻塞"),
    "01/0e": ("P1可选(登录排队)", "已查结构体", "LoginServer排队进度刷新；同01/0d，P0/P1不阻塞"),
    "04/8b": ("P4/P5(战斗指引)", "仅建索引", "场景方向指引箭头提示(posX/posZ/facing/type)，不影响P0/P1"),
    "06/15": ("P2/P4(道具冷却)", "仅建索引", "物品冷却时间刷新(RefreshItemCold)，不影响P0/P1"),
    "07/0b": ("P4(战斗HP同步)", "已查MAP符号", "EngineCore.map实证绑定SceneObjectDataManager::HandleHpData(1033d8c0)，实为战斗HP同步，非P0/P1大厅阻塞"),
    "07/3f": ("P5/P6(职业挑战)", "仅建索引", "请求职业挑战模式(professionID/Level)，不影响P0/P1"),
    "07/40": ("P5/P6(职业挑战)", "仅建索引", "职业挑战通关通知，不影响P0/P1"),
    "07/42": ("P5(蛋糕模式)", "仅建索引", "奶油数量同步(creamNum)，属蛋糕模式，不影响P0/P1"),
    "07/44": ("P1关注(用户解锁图)", "已查结构体", "S2C_SendUserMapListCommand(uint8 num + uint16[] mapList)；若客户端依此过滤建房可选图，P1需核验是否必须下发"),
    "07/6f": ("P5/P6(职业挑战)", "仅建索引", "职业挑战列表与次数同步，不影响P0/P1"),
    "07/70": ("P5/P6(职业挑战)", "仅建索引", "职业挑战剩余次数同步，不影响P0/P1"),
    "07/7d": ("P5/P6(目标奖励)", "仅建索引", "用户目标星级奖励通知，不影响P0/P1"),
    "07/83": ("P5/P6(怪物挑战)", "仅建索引", "怪物挑战次数与难度数据同步，不影响P0/P1"),
    "07/84": ("P5/P6(怪物挑战)", "仅建索引", "怪物挑战难度同步，不影响P0/P1"),
    "07/85": ("P5/P6(怪物挑战)", "仅建索引", "怪物挑战剩余次数同步，不影响P0/P1"),
    "07/8d": ("P5/P6(休息室)", "仅建索引", "休息室经验结算(restExpSum)，不影响P0/P1"),
    "07/a5": ("P5/P6(首胜奖励)", "仅建索引", "首次挑战玩家胜利领奖标志，不影响P0/P1"),
    "0e/1e": ("P1可选(房间设置)", "已查结构体", "C2S_RequestSetItemCommand(2B)；准备房切换道具开关选项，P1核对房主改设置链路时一并检查"),
    "0e/58": ("P1可选(准备房背包)", "已查结构体", "C2S_RequestOpenPackageCommand(2B)；准备房内打开背包状态上报，P1可回发0e/59广播"),
    "0e/59": ("P1可选(准备房背包)", "已查结构体", "S2C_SendUserOpenPackageCommand(charID)；与0e/58配对"),
    "0e/5e": ("P1可选(准备房背包)", "已查结构体", "C2S_RequestClosePackageCommand(2B)；准备房内关闭背包状态上报，P1可回发0e/5f广播"),
    "0e/5f": ("P1可选(准备房背包)", "已查结构体", "S2C_SendUserClosePackageCommand(charID)；与0e/5e配对"),
    "0e/67": ("P5(蛋糕房状态)", "已查MAP符号", "EngineCore.map实证绑定CakeRoomManager::HandlePlayerData(100c1640)，属Mode 4蛋糕房，非P0/P1阻塞"),
    "0e/75": ("P5/P6(挑战进房)", "仅建索引", "挑战指令进入指定房间(roomID)，不影响P0/P1"),
    "18/25": ("永久禁用(真钱充值)", "已查结构体", "S2C_NotifyChargeStepCommand(step)；真实充值引导步骤，免费怀旧服永久禁用"),
    "1a/01": ("永久禁用(真钱充值)", "已查结构体", "C2S_RequestChargeCommand(money)；真实充值请求，服务端P0协议层永久拦截丢弃"),
    "1a/02": ("永久禁用(真钱充值)", "已查结构体", "S2C_SendBuyGoodsDataCommand(QQ Pay)；对应QQ.proto，服务端永久禁用"),
}

rows = []
for op in uncovered:
    c = by_op[op]
    scope, depth, note = DEEP_NOTES[op]
    fields_str = "; ".join(f"{f['name']}:{f['type']}@{f['offset']}" for f in c.get("fields", []))
    rows.append({
        "opcode": op,
        "family_hex": f"0x{int(c['family']):02x}",
        "subcmd_hex": f"0x{int(c['subcmd']):02x}",
        "direction": c.get("direction", "UNKNOWN"),
        "base_size": c.get("size", 0),
        "name": c["name"],
        "p0_p1_relevance": scope,
        "audit_depth": depth,
        "fields": fields_str,
        "notes": note,
    })

csv_28 = os.path.join(AUDIT, r"02_feature_matrix\uncategorized_28_opcodes.csv")
with open(csv_28, "w", encoding="utf-8-sig", newline="") as fp:
    w = csv.DictWriter(fp, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

md_28_lines = [
    "# 剩余 28 条未归类 3.19 指令清单与 P0/P1 相关性深查",
    "",
    "> 说明：交付物 ② 将 697 / 725 条指令归入 36 个功能单元，本清单补全剩余 **28 条**（`697 + 28 = 725`，100% 闭环）。按指示**仅深查可能影响 P0/P1 的 11 条 + 永久禁用的 3 条真钱充值指令**，其余 14 条仅留作索引待 P2/P4/P5/P6 处理。",
    "",
    "| 指令 | 方向 | 基础长度 | 协议名 | P0/P1 相关性 | 核查深度 | 结论与处理原则 |",
    "|---|---|---:|---|---|---|---|",
]
for r in rows:
    md_28_lines.append(
        f"| `{r['opcode']}` | {r['direction']} | {r['base_size']} | `{r['name']}` | {r['p0_p1_relevance']} | {r['audit_depth']} | {r['notes']} |"
    )
md_28 = os.path.join(AUDIT, r"02_feature_matrix\uncategorized_28_opcodes.md")
with open(md_28, "w", encoding="utf-8", newline="\n") as fp:
    fp.write("\n".join(md_28_lines) + "\n")

# 2. Freeze baseline hashes (client originals + audit artifacts + protocol spec + 11 protos)
freeze_targets = {
    "client_319_originals": [
        r"artifacts\myhero_319_baseline\MyHeroes.exe",
        r"artifacts\myhero_319_baseline\EngineCore.dll",
        r"artifacts\myhero_319_baseline\launch.swf",
        r"artifacts\myhero_319_baseline\config.ini",
        r"artifacts\myhero_319_baseline\core.ini",
        r"artifacts\myhero_319_baseline\weiduan.ini",
        r"artifacts\myhero_319_baseline\ServerList.html",
        r"artifacts\myhero_319_baseline\myhero.ini",
        r"artifacts\myhero_319_baseline\resource\core.dat",
        r"artifacts\myhero_319_baseline\resource\table\tbl32.7z",
        r"artifacts\myhero_319_baseline\exe_220307155609230.log",
    ],
    "protocol_and_protos": [
        r"artifacts\reports\myhero_319_protocol_spec.json",
        r"artifacts\reports\myhero_319_protocol_summary.md",
    ] + sorted(
        os.path.relpath(os.path.join(ROOT, r"artifacts\reports\myhero_319_protos", fn), ROOT)
        for fn in os.listdir(os.path.join(ROOT, r"artifacts\reports\myhero_319_protos"))
        if fn.endswith(".proto")
    ),
    "audit_deliverables": [
        r"artifacts\reports\myhero_baseline_audit_20261215\README.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\01_file_inventory\01_inventory_summary.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\01_file_inventory\file_inventory_all_versions.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\01_file_inventory\archive_members_expanded.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\01_file_inventory\cross_version_dedup_summary.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\01_file_inventory\unobtained_sources.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\02_feature_matrix\02_feature_matrix_and_deps.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\02_feature_matrix\feature_matrix.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\02_feature_matrix\uncategorized_28_opcodes.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\02_feature_matrix\uncategorized_28_opcodes.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\table_field_dictionary.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\table_records_index.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\ini_config_line_by_line.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\lua_code_blocks_index.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\native_binary_symbols_index.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\developer_comments_audit.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\03_data_and_code\03_developer_comments_and_notes.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\04_chains_and_evidence\04_sample_chains.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\04_chains_and_evidence\04_all_chains_catalog.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\04_chains_and_evidence\04_evidence_ledger.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\04_chains_and_evidence\evidence_ledger.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\05_fault_baseline_and_gaps\05_fault_samples_and_triage.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\05_fault_baseline_and_gaps\05_gaps_summary.md",
        r"artifacts\reports\myhero_baseline_audit_20261215\05_fault_baseline_and_gaps\gaps_and_unknowns.csv",
        r"artifacts\reports\myhero_baseline_audit_20261215\06_roadmap\06_refactor_and_acceptance_roadmap.md",
    ],
}

manifest = {
    "frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "primary_client": "319_baseline",
    "indexed_vs_semantic_boundary": {
        "tbl32_tables": {
            "indexed": "76 tables / 579 fields / 8,639 records (100% parsed)",
            "semantically_verified_for_p0_p1": "GameMap, GameMode, CharacterLevel, KeyCharacter, LoginSignReward(ID 0=9401), ItemBase, ShopItemBase, ItemSuiteBase, SkillBase, StatusBase (core FK & schema verified); remaining tables indexed only",
        },
        "lua_scripts": {
            "indexed": "150 files / 55,132 lines / 2,779 blocks (100% line partition indexed)",
            "semantically_verified_for_p0_p1": "Login/CreateRole/RoomList/PrepareRoom/Mall/VIP/Social/Maya sample chains traced; 100% line indexing DOES NOT equal 100% runtime behavioral verification",
        },
        "protocol_commands": {
            "indexed": "725/725 unique (family, subcmd) commands (697 in feature_matrix + 28 in uncategorized_28_opcodes)",
            "semantically_verified_for_p0_p1": "P0/P1 core auth/char/square/hall/room/move opcodes verified against EngineCore.dll & existing Gateway319 tests; non-P0/P1 opcodes indexed only",
        },
        "protobuf_schemas": {
            "indexed": "11/11 .proto files / 66 messages extracted verbatim from EngineCore.dll",
            "semantically_verified_for_p0_p1": "Wire round-trip verified in P0; per-field business rules verified only in corresponding phases (P1..P6)",
        },
        "osm_maps": {
            "indexed": "34/34 3.19 .osm maps parsed for SceneCollision, water, static entities",
            "semantically_verified_for_p0_p1": "Static collision geometry & static building origins (e.g. huangjincheng thrones/prisons) verified; dynamic NPC/building spawns remain UNOB-02 / GAP-0001 (NOT fabricated)",
        },
    },
    "groups": {},
}

total_files = 0
for group, rels in freeze_targets.items():
    entries = []
    for rel in rels:
        full = os.path.join(ROOT, rel)
        assert os.path.exists(full), f"Missing freeze target: {rel}"
        entries.append({
            "path": rel.replace("\\", "/"),
            "size": os.path.getsize(full),
            "sha256": sha256(full),
        })
        total_files += 1
    manifest["groups"][group] = entries

freeze_json = os.path.join(AUDIT, "BASELINE_FREEZE.json")
with open(freeze_json, "w", encoding="utf-8", newline="\n") as fp:
    json.dump(manifest, fp, ensure_ascii=False, indent=2)

freeze_md_lines = [
    "# 3.19 审计基线与客户端哈希冻结清单（BASELINE FREEZE）",
    "",
    f"- **冻结时间（UTC）**：`{manifest['frozen_at_utc']}`",
    f"- **唯一重构主线**：`319_baseline`",
    f"- **冻结文件总数**：`{total_files}`（3.19 客户端原件 `11` + 协议与 `.proto` `13` + 六大交付物与 28 指令清单 `25`）",
    f"- **机读校验清单**：[`BASELINE_FREEZE.json`](BASELINE_FREEZE.json)",
    "",
    "## 一、「已建索引」与「已理解语义 / 行为验证」显式分离声明",
    "",
    "> **核心纪律**：100% 行覆盖或 100% 文件解析只代表「**已建索引（可按行/偏移回查）**」，**绝不等于「已理解全部业务语义」或「已通过真实客户端行为验证」**。",
    "",
    "| 资产维度 | 已建索引（Indexed） | 已理解语义 / 行为验证边界（Semantically Verified） |",
    "|---|---|---|",
    "| `.tbl32` 数值表 | 76 张表 / 579 字段 / 8,639 记录（100% 结构化解析） | P0/P1 已核验 `GameMap`/`GameMode`/`CharacterLevel`/`KeyCharacter`/`LoginSignReward`/`ItemBase` 等核心表及外键；其余表仅建索引，按 P2～P6 逐表实证 |",
    "| Lua 客户端脚本 | 150 文件 / 55,132 行 / 2,779 逻辑块（100% 行归属） | 仅样板链与 P0/P1 创角/房间列表/准备房脚本完成语义核对；其余脚本仅建索引，不以行覆盖代替行为验证 |",
    "| 3.19 协议指令 | 725 / 725 条（697 已归口 + [28 未归类清单](02_feature_matrix/uncategorized_28_opcodes.md)） | P0/P1 仅深查登录/选角/广场/大厅/房间及 28 条中相关项，并永久禁用 `1a/01`、`1a/02`、`18/25` 真钱充值；其余指令仅建索引 |",
    "| 内嵌 `.proto` | 11 份 `.proto` / 66 个 Message（原样提取） | P0 验证全量 66 Message 线格式编解码往返；业务语义按 P1～P6 逐阶段验证 |",
    "| 3.19 OSM 地图 | 34 / 34 张 OSM 碰撞/水体/静态实体全量索引 | 静态碰撞面与王座/牢房原点为文件实测；动态建筑/哨塔/刷怪坐标仍属 `UNOB-02`/`GAP-0001`，**严禁伪造为原版数据** |",
    "",
    "## 二、关键原件冻结哈希摘要（详见 `BASELINE_FREEZE.json`）",
    "",
    "| 组别 | 相对路径 | 大小 | SHA-256 |",
    "|---|---|---:|---|",
]
for grp in ("client_319_originals", "protocol_and_protos"):
    for e in manifest["groups"][grp]:
        freeze_md_lines.append(f"| `{grp}` | `{e['path']}` | {e['size']} | `{e['sha256']}` |")

freeze_md = os.path.join(AUDIT, "BASELINE_FREEZE.md")
with open(freeze_md, "w", encoding="utf-8", newline="\n") as fp:
    fp.write("\n".join(freeze_md_lines) + "\n")

print(f"DONE: froze {total_files} files in BASELINE_FREEZE.json and classified 28 uncategorized opcodes.")
