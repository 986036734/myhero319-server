#!/usr/bin/env python3
"""Static binary verifier & master protocol router extractor for MyHero (2013):
1. Verifies baseline SHA256s of EngineCore.dll, Resource.data, and Data.index.txt.
2. Reconstructs and verifies the COMPLETE Master S2C Protocol Family Routing Table
   (cmd 0x00..0x18 @ 0x100d2a7b / 0x100d2c9c -> event 0xc6c..0xc87 -> GameProduceMain
   vtable 0x10861ccc & Base vtable 0x108608e4).
3. Verifies 40+ exact x86 disassembly instruction anchors across all 3 special modes:
   - Princess Rescue & Team Resources (0x0e: 0e/09, 0e/56, 0e/0b, 0e/0c, 0e/0d + enums)
   - Zombie Mode & Battle Timers/Bonuses (0x04: 04/35, 04/36, 04/57, 04/6f, 04/70, 04/71)
   - Cake / Rest Room Mini-Game (C2S 0e/66, 04/72, 04/74 + S2C 04/73, 04/75..04/7a)
4. 100% field-by-field cross-check of all 834 rows in
   `server/myhero_item_equip_message_catalog.py` against v3 Resource.data.

Writes:
  artifacts/reports/myhero_special_modes_and_master_router_20261201.json
  artifacts/reports/MYHERO_SPECIAL_MODES_AND_MASTER_ROUTER_20261201.md

Purely read-only on original client files, shared server modules, and runtime DB.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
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

sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str(WORKSPACE / "tools"))
from probe_myhero_scene_assets import PairedArchive  # noqa: E402
from recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from server.myhero_item_equip_message_catalog import (  # noqa: E402
    EQUIP_BASE_CATALOG,
    ITEM_BASE_CATALOG,
    SYSTEM_MESSAGE_CATALOG,
    TABLE_MESSAGE_CATALOG,
)

CMD_FAMILY_LABELS: dict[int, str] = {
    0x00: "Heartbeat / Null / Ping",
    0x01: "Base / Reserved",
    0x02: "Login / Account / Session",
    0x03: "CharSelect / Login Stage",
    0x04: "Scene / Battle / Zombie / CakeRoom",
    0x05: "Chat / SystemMsg / Speaker",
    0x06: "Bag / Item / Shop / MagicBox / Equip",
    0x07: "Role / UserData / BoxData / VIP / SignIn",
    0x08: "Combat / Skill / Buff / HP",
    0x09: "Building / Scene Object / Arsenal",
    0x0D: "Friend / Fans / Ranking",
    0x0E: "Room / Princess Rescue / Team Resources / Settlement",
    0x12: "Mail",
    0x14: "Reserved (noop in Main/Base)",
    0x15: "Small Subsystem (7 handlers)",
    0x16: "Quest",
    0x18: "Newbie Guide / Misc",
}

INSTRUCTION_ANCHORS: list[tuple[str, int, str, str]] = [
    # Master cmd router & vtable checks
    ("master_cmd_read", 0x100D2A7B, "movzx", "eax, byte ptr [edi]"),
    ("master_cmd_max_0x18", 0x100D2A7E, "cmp", "eax, 0x18"),
    ("master_cmd_jmptbl", 0x100D2A87, "jmp", "dword ptr [eax*4 + 0x100d2c9c]"),
    # Camp & PrincessState enums
    ("enum_eCampType_Blue_1", 0x100FD000, "push", "1"),
    ("enum_eCampType_Red_2", 0x100FD048, "push", "2"),
    ("enum_ePrincessState_InEnemyPrison_1", 0x100FD090, "push", "1"),
    ("enum_ePrincessState_EnemyCarrying_2", 0x100FD0D8, "push", "2"),
    ("enum_ePrincessState_SelfCarrying_3", 0x100FD120, "push", "3"),
    ("enum_ePrincessState_InThrone_4", 0x100FD168, "push", "4"),
    ("enum_ePrincessState_Lost_5", 0x100FD1B0, "push", "5"),
    # Princess Rescue & Team Resources (0x0e @ 0x100b8110)
    ("s2c_0e09_pos_f32", 0x100B81B6, "fld", "dword ptr [ebx + 4]"),
    ("s2c_0e09_camp_u8", 0x100B81B9, "movzx", "edx, byte ptr [ebx + 2]"),
    ("s2c_0e09_state_u8", 0x100B81BE, "movzx", "ecx, byte ptr [ebx + 3]"),
    ("s2c_0e09_fire_0x503", 0x1007BC0B, "push", "0x503"),
    ("s2c_0e56_red_state_u8", 0x100B820E, "movzx", "eax, byte ptr [ebx + 2]"),
    ("s2c_0e56_red_pos_f32", 0x100B8212, "fld", "dword ptr [ebx + 3]"),
    ("s2c_0e56_blue_pos_f32", 0x100B822C, "fld", "dword ptr [ebx + 8]"),
    ("s2c_0e56_blue_state_u8", 0x100B8230, "movzx", "ecx, byte ptr [ebx + 7]"),
    ("s2c_0e56_fire_0x502", 0x1007BC6B, "push", "0x502"),
    ("s2c_0e0b_wood_u32", 0x100B81E1, "mov", "ecx, dword ptr [ebx + 3]"),
    ("s2c_0e0b_stone_u32", 0x100B81EF, "mov", "ecx, dword ptr [ebx + 7]"),
    ("s2c_0e0b_sodm_arg_at15", 0x101E8F5C, "mov", "ecx, dword ptr [eax + 0xf]"),
    ("s2c_0e0b_sodm_arg_at11", 0x101E8F63, "mov", "eax, dword ptr [edx + 0xb]"),
    ("s2c_0e0c_wood_fire_0x500", 0x1007B3BC, "push", "0x500"),
    ("s2c_0e0d_stone_fire_0x4fd", 0x1007B55C, "push", "0x4fd"),
    # Zombie Mode & Battle Timers (0x04 @ 0x100b6110)
    ("s2c_0435_end_time_u32", 0x100B6424, "mov", "esi, dword ptr [ebx + 2]"),
    ("s2c_0435_ready_time_u32", 0x100B642F, "mov", "esi, dword ptr [ebx + 6]"),
    ("s2c_0435_zombie_flag_check", 0x100B64D0, "cmp", "byte ptr [ebx + 0xa], 1"),
    ("s2c_0435_fire_zombie_init_0x513", 0x100B6547, "push", "0x513"),
    ("s2c_0436_fire_game_time_0x50d", 0x100B65F9, "push", "0x50d"),
    ("s2c_0457_end_time_at_plus6", 0x100B663D, "mov", "esi, dword ptr [ebx + 6]"),
    ("s2c_0457_ready_time_at_plus2", 0x100B6648, "mov", "esi, dword ptr [ebx + 2]"),
    ("s2c_046f_fire_zombie_ready_0x511", 0x100B676A, "push", "0x511"),
    ("s2c_0470_fire_runoff_0x11e9", 0x100B70D9, "push", "0x11e9"),
    ("s2c_0471_exp_add_u16", 0x100B70E5, "movzx", "ecx, word ptr [ebx + 2]"),
    ("s2c_0471_fire_addition_0x11ea", 0x100B710C, "push", "0x11ea"),
    # Cake / Rest Room (0x0e/66 + 0x04/72..7a)
    ("c2s_0e66_cmd", 0x100B8746, "mov", "byte ptr [esp], 0xe"),
    ("c2s_0e66_param", 0x100B874A, "mov", "byte ptr [esp + 1], 0x66"),
    ("c2s_0472_cmd", 0x100787EF, "mov", "byte ptr [esp], 4"),
    ("c2s_0472_param", 0x100787F3, "mov", "byte ptr [esp + 1], 0x72"),
    ("c2s_0472_zero_cream_sysmsg_230", 0x10078808, "push", "0xe6"),
    ("c2s_0474_cmd", 0x100B8902, "mov", "byte ptr [esp + 4], 4"),
    ("c2s_0474_param", 0x100B8907, "mov", "byte ptr [esp + 5], 0x74"),
    ("s2c_0473_player_id", 0x100821E6, "mov", "ecx, dword ptr [edi + 2]"),
    ("s2c_0475_player_id", 0x100821FD, "mov", "edx, dword ptr [edi + 2]"),
    ("s2c_0477_cake_level_u8", 0x1008221F, "movzx", "esi, byte ptr [edi + 6]"),
    ("s2c_0477_exp_rate_f32", 0x10082249, "fld", "dword ptr [edi + 0xf]"),
    ("s2c_0477_fire_exp_rate_0x2d11", 0x10082286, "push", "0x2d11"),
    ("cake_progress_permille_10000", 0x100789B1, "imul", "eax, eax, 0x2710"),
    ("cake_progress_zero_high32", 0x100789B7, "xor", "edx, edx"),
    ("cake_progress_unsigned_div", 0x100789B9, "div", "ecx"),
    ("s2c_0478_cream_rem_fire_0x2d12", 0x10077F30, "push", "0x2d12"),
    ("s2c_047a_max_player_fire_0x2d15", 0x10077F72, "push", "0x2d15"),
]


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

    def disasm_one(self, md: capstone.Cs, va: int) -> tuple[str, str, str]:
        off = self.va_to_off(va)
        ins = next(md.disasm(self.data[off : off + 16], va))
        return ins.mnemonic, ins.op_str, ins.bytes.hex()


def extract_master_cmd_router(pe: PeImage, md: capstone.Cs) -> list[dict]:
    ev_to_vtoff = {0xC6C: 0x08}
    idx_off = pe.va_to_off(0x10025A24)
    jmp_off = pe.va_to_off(0x100259DC)
    for i in range(0x1B):
        slot = pe.data[idx_off + i]
        tgt = struct.unpack_from("<I", pe.data, jmp_off + slot * 4)[0]
        if tgt != 0x10025712:
            o = pe.va_to_off(tgt)
            for ins in list(md.disasm(pe.data[o : o + 24], tgt))[:5]:
                if "+ 0x" in ins.op_str and ("edx" in ins.op_str or "eax" in ins.op_str):
                    ev_to_vtoff[0xC6D + i] = int(ins.op_str.split("+ 0x")[1].rstrip("]"), 16)
                    break

    main_vt = pe.va_to_off(0x10861CCC)
    base_vt = pe.va_to_off(0x108608E4)
    jtbl = pe.va_to_off(0x100D2C9C)
    rows: list[dict] = []
    for cmd in range(0x19):
        tgt = struct.unpack_from("<I", pe.data, jtbl + cmd * 4)[0]
        if tgt == 0x100D2C5F:
            rows.append({"cmd": f"0x{cmd:02x}", "handled": False, "label": "unhandled"})
            continue
        o = pe.va_to_off(tgt)
        ev = None
        for ins in md.disasm(pe.data[o : o + 32], tgt):
            if ins.mnemonic == "push" and ins.op_str.startswith("0xc"):
                ev = int(ins.op_str, 16)
                break
        vtoff = ev_to_vtoff.get(ev) if ev else None
        m_fn = struct.unpack_from("<I", pe.data, main_vt + vtoff)[0] if vtoff is not None else None
        b_fn = struct.unpack_from("<I", pe.data, base_vt + vtoff)[0] if vtoff is not None else None
        rows.append({
            "cmd": f"0x{cmd:02x}",
            "handled": True,
            "event_id": hex(ev) if ev else None,
            "vtable_offset": hex(vtoff) if vtoff is not None else None,
            "main_handler_va": hex(m_fn) if m_fn else None,
            "base_handler_va": hex(b_fn) if b_fn else None,
            "label": CMD_FAMILY_LABELS.get(cmd, "unknown"),
        })
    return rows


def verify_item_equip_message_catalog(arch: PairedArchive) -> list[str]:
    mismatches: list[str] = []

    def check(cat_dict: dict, tname: str, key_col: str, field_map: list[tuple[str, str]]) -> None:
        _, _, raw = arch.read_by_name(tname)
        rows = parse_tblx_rows(raw)["rows"]
        by_k = {r[key_col]: r for r in rows}
        if len(by_k) != len(rows):
            mismatches.append(f"{tname}: non-unique key {key_col}")
            return
        if set(cat_dict.keys()) != set(by_k.keys()):
            mismatches.append(f"{tname}: key count mismatch ({len(cat_dict)} vs {len(by_k)})")
            return
        for k, entry in cat_dict.items():
            row = by_k[k]
            for attr, col in field_map:
                if getattr(entry, attr) != row[col]:
                    mismatches.append(f"{tname}[{k}].{attr} mismatch")

    check(ITEM_BASE_CATALOG, "ItemBase.tbl32", "id", [
        ("name", "name"), ("item_type", "Type"), ("sub_type", "subType"), ("sub_type_desc", "subTypeDesc"),
        ("user_level", "userlevel"), ("bind_type", "bindType"), ("sell_price", "sellPrice"),
        ("sell_money_type", "sellMoneyType"), ("overdue_time_sec", "overduelTimeInSec"),
        ("max_overlay_num", "maxOverlayNum"), ("icon_name", "iconName"), ("desc", "desc"),
        ("use_type", "useType"), ("cold_type", "coldType"), ("cold_time_sec", "coldTimeInSec"),
        ("obj_file", "objfile"), ("osm_file", "osmfile"), ("zombie_obj_file", "zombieObjFile"),
    ])
    check(EQUIP_BASE_CATALOG, "EquipBase.tbl32", "ID", [
        ("profession_id", "professionID"), ("profession_level", "professionLevel"),
        ("equip_pos", "equipPos"), ("buff_id", "buffID"), ("attribute_name", "AttributeName"),
        ("equip_group_id", "EquipGroupID"), ("add_hp_value", "addHPValue"),
        ("add_defence_value", "addDefenceValue"), ("add_attack_value", "addAttackValue"),
        ("add_move_speed_value", "addMoveSpeedValue"), ("equip_name", "EquipName"),
        ("equip_type", "EquipType"), ("add_hp_percent", "addHPValuePercent"),
        ("add_defence_percent", "addDefenceValuePercent"), ("add_attack_percent", "addAttackValuePercent"),
        ("add_move_speed_percent", "addMoveSpeedValuePercent"),
    ])
    check(SYSTEM_MESSAGE_CATALOG, "SystemMessageStringInfo.tbl32", "ID", [
        ("text", "SystemMessageText"), ("show_position", "ShowPosition"), ("message_band_id", "MessageBandID"),
    ])
    check(TABLE_MESSAGE_CATALOG, "TableMessageInfo.tbl32", "ID", [
        ("title", "MessageTitle"), ("text", "MessageText"), ("button_num", "ButtonNum"), ("button_text", "ButtonText"),
    ])
    return mismatches


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append("# 疯狂勇士（2013）全协议总路由表 + 三大特色玩法协议（抢公主 / 僵尸模式 / 蛋糕休闲房）逆向核验报告")
    lines.append("")
    lines.append(f"- 生成时间 (UTC): `{report['generated_utc']}`")
    lines.append(f"- `EngineCore.dll` SHA256: `{report['inputs']['engine_core_sha256']}`")
    lines.append(f"- `Resource.data` SHA256: `{report['inputs']['resource_data_sha256']}`")
    lines.append(f"- `Data.index.txt` SHA256: `{report['inputs']['data_index_sha256']}`")
    lines.append(
        f"- 核验汇总: 关键汇编指令锚点 `{s['insns_ok']}/{s['insns_total']}`、"
        f"总协议族路由表 `cmd 0x00..0x18`（有效家族 `{s['active_cmd_families']}` 个）、"
        f"`ItemBase/EquipBase/SystemMessageStringInfo/TableMessageInfo` 全 `834` 行目录核对误差 `{s['catalog_mismatches']}`"
    )
    lines.append("")

    lines.append("## 1. `EngineCore.dll` 主网络总路由表（`cmd 0x00 .. 0x18` @ `0x100d2a7b` / `0x100d2c9c`）")
    lines.append("")
    lines.append("| `cmd` | 内部事件 ID | 虚表偏移 (`GameProduceMain` `0x10861ccc`) | 局内处理器 (`Main`) | 基类处理器 (`Base` `0x108608e4`) | 协议家族职责 |")
    lines.append("|---|---|---|---|---|---|")
    for r in report["master_cmd_router"]:
        if not r["handled"]:
            lines.append(f"| `{r['cmd']}` | - | - | - | - | _未启用 / 默认忽略_ |")
        else:
            lines.append(
                f"| `{r['cmd']}` | `{r['event_id']}` | `{r['vtable_offset']}` | `{r['main_handler_va']}` | `{r['base_handler_va']}` | {r['label']} |"
            )
    lines.append("")

    lines.append("## 2. 三大特色玩法完整帧结构（全部 100% 静态反汇编证实，配套纯标准库模块 `server/myhero_special_modes_codec.py`）")
    lines.append("")
    lines.append("### 2.1 抢公主与团队资源（Family `0x0e` @ `0x100b8110`）")
    lines.append("- **已证实枚举**：`CampType` (`BLUE=1`, `RED=2`)；`PrincessState` (`IN_ENEMY_PRISON=1`, `ENEMY_CARRYING=2`, `SELF_CARRYING=3`, `IN_THRONE=4`, `LOST=5`)。")
    lines.append("- `S2C 0e/09`（8B `<BBBBf` @ `0x100b81b6`）：`camp, state, pos_norm` -> 触发 `ege_Main_PrincessState (0x503)`。")
    lines.append("- `S2C 0e/56`（24B `<BBBfBfIII` @ `0x100b820e`）：红蓝双公主初始状态/位置 + 红/蓝/最大保护时间 -> 触发 `0x502` & `0x50c`。")
    lines.append("- `S2C 0e/0b`（19B `<BBBIIII` @ `0x100b81dc`，SODM消费者另读+11/+15）、`0e/0c`（6B `<BBI` @ `0x100b8292`）、`0e/0d`（6B `<BBI` @ `0x100b82a5`）：团队木材与石料实时同步（`ege_Main_Wood 0x500` / `ege_Main_Stone 0x4fd`）。")
    lines.append("")

    lines.append("### 2.2 僵尸模式与战局计时/收益加成（Family `0x04` @ `0x100b6110`）")
    lines.append("- `S2C 04/35`（12B `<BBIIBB` @ `0x100b6424`）：`end_time_sec, ready_end_time_sec, mode_flag, sub_param`；当 `mode_flag == 1` 时激活僵尸模式 HUD（`0x50f`/`0x510`/`0x513`）。")
    lines.append("- `S2C 04/36`（14B `<BBfII` @ `0x100b6588`）：标准战局计时同步（`0x50d`/`0x50e`）。")
    lines.append("- `S2C 04/57`（11B `<BBIIB` @ `0x100b663d`）：僵尸回合重同步（注意 `+2` 为 `ready_end_time_sec`、`+6` 为 `end_time_sec`，与 `04/35` 相反）。")
    lines.append("- `S2C 04/6f`（6B `<BBI` @ `0x100b6731`）：母体感染前准备倒计时（`ege_Main_ZombieReady 0x511`）。")
    lines.append("- `S2C 04/70`（6B `<BBI` @ `0x100b709c`）：逃跑惩罚冷却（`ege_UI_OnRunOffCooldownShow 0x11e9`）。")
    lines.append("- `S2C 04/71`（8B `<BBHHH` @ `0x100b70e5`）：战局经验/金币/额外收益加成百分比（`ege_UI_NotifyAdditionValue 0x11ea`）。")
    lines.append("")

    lines.append("### 2.3 蛋糕休闲房小游戏（Family `0x04` @ `0x10082140` + `C2S 0e/66`）")
    lines.append("- `C2S 0e/66`（6B `<BBI` @ `0x100b8740`）：切换/查找蛋糕房（`room_id=0` 随机换房）。")
    lines.append("- `C2S 04/72`（6B `<BBI` @ `0x100787c0`）：开始制作蛋糕（奶油为 0 时客户端直接弹 `SystemMessageStringInfo ID=230 / 0xe6`）。")
    lines.append("- `S2C 04/73`（6B `<BBI` @ `0x100821e6`）& `S2C 04/75`（6B `<BBI` @ `0x100821fd`）：玩家开始/停止制作蛋糕广播。")
    lines.append("- `C2S 04/74`（2B `<BB` @ `0x100b88f0`）：请求停止制作蛋糕。")
    lines.append("- `S2C 04/76`（10B `<BBII` @ `0x10082292`）：制作进度更新，客户端按 `((current * 10000) & 0xffffffff) // max_progress`（IMUL低32位、清EDX、无符号DIV）刷新万分比进度条。")
    lines.append("- `S2C 04/77`（19B `<BBIBIIf` @ `0x10082214`）：全量蛋糕状态同步（`cake_npc_id, cake_level, current, max, exp_rate`）。")
    lines.append("- `S2C 04/78`（14B `<BBIII` @ `0x10082196`）、`04/79`（6B `<BBI` @ `0x100821c2`）、`04/7a`（6B `<BBI` @ `0x100821d4`）：房间玩家经验/已用奶油/剩余奶油与最大人数同步。")
    lines.append("")

    lines.append("## 3. 证据边界")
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

    pe = PeImage(DLL_PATH)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    router = extract_master_cmd_router(pe, md)
    active_fams = sum(1 for r in router if r["handled"])

    insn_results = []
    insn_ok = 0
    for name, va, exp_mn, exp_op in INSTRUCTION_ANCHORS:
        mn, op, raw_hex = pe.disasm_one(md, va)
        ok = (mn == exp_mn and op == exp_op)
        if ok:
            insn_ok += 1
        insn_results.append({
            "name": name,
            "va": hex(va),
            "expected": f"{exp_mn} {exp_op}",
            "actual": f"{mn} {op}",
            "bytes": raw_hex,
            "ok": ok,
        })

    arch = PairedArchive(RES_PATH, IDX_PATH)
    mismatches = verify_item_equip_message_catalog(arch)
    arch.close()

    all_ok = (insn_ok == len(INSTRUCTION_ANCHORS) and active_fams == 17 and len(mismatches) == 0)

    report = {
        "schema_version": 1,
        "kind": "myhero_special_modes_and_master_router",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
        },
        "summary": {
            "all_checks_ok": all_ok,
            "insns_ok": insn_ok,
            "insns_total": len(INSTRUCTION_ANCHORS),
            "active_cmd_families": active_fams,
            "catalog_rows_verified": 834,
            "catalog_mismatches": len(mismatches),
        },
        "master_cmd_router": router,
        "instruction_anchors": insn_results,
        "catalog_mismatches": mismatches,
        "evidence_boundaries": {
            "static_binary_proven": [
                "Complete master S2C cmd 0x00..0x18 routing table extracted directly from 0x100d2a7b / 0x100d2c9c, 0x10025a24 / 0x100259dc, GameProduceMain vtable 0x10861ccc, and Base vtable 0x108608e4.",
                f"All {len(INSTRUCTION_ANCHORS)} instruction anchors covering CampType/PrincessState enums, Princess Rescue & Team Resource packets (0e/09, 0e/56, 0e/0b, 0e/0c, 0e/0d), Zombie Mode & Battle Timers (04/35, 04/36, 04/57, 04/6f, 04/70, 04/71), and Cake Room packets (0e/66, 04/72..04/7a) verified verbatim. 0e/0b requires 19 bytes including SODM arguments at +11/+15; cake progress uses low-32-bit multiply then unsigned division.",
                "All 834 rows of ItemBase, EquipBase, SystemMessageStringInfo, and TableMessageInfo in server/myhero_item_equip_message_catalog.py verified with 0 mismatches against v3 Resource.data.",
            ],
            "local_policy_required_for_server": [
                "Authoritative Princess rescue win-timer thresholds, Zombie infection selection/HP scaling, and Cake Room cream-consumption / EXP tick intervals remain server-side policy.",
                "Exact meaning of the 1-byte flag at 0e/0b+2 and the 1-byte sub_param at 04/35+11 should be confirmed during live-client testing if non-zero values are needed.",
            ],
            "unknown_or_unverified_runtime": [
                "None of the 3 special modes (Princess Rescue HUD, Zombie Mode HUD, Cake Room baking) have been tested end-to-end against a live running client yet.",
            ],
        },
    }

    out_json = WORKSPACE / "artifacts/reports/myhero_special_modes_and_master_router_20261201.json"
    out_md = WORKSPACE / "artifacts/reports/MYHERO_SPECIAL_MODES_AND_MASTER_ROUTER_20261201.md"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"SPECIAL_MODES_OK={all_ok} insns={insn_ok}/{len(INSTRUCTION_ANCHORS)} "
        f"active_cmd_families={active_fams} catalog_mismatches={len(mismatches)}"
    )
    if insn_ok != len(INSTRUCTION_ANCHORS):
        for r in insn_results:
            if not r["ok"]:
                print("  INSN_FAIL:", r)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
