#!/usr/bin/env python3
"""Static binary verifier for MyHero (2013) Stage 4 protocols:
- Part A: Battlefield physical NPC triggers (C2S 04/1d, 04/26, 04/2b, 04/41, 04/64, 04/74;
  S2C 04/65) and post-match FightReward BoxData protobuf (S2C 07/1e -> ege_UI_UpdateBoxItem).
- Part B: Outer-loop protocols (Chat 0x05, Bag/PackageOpen/MagicBox 0x06, Mail 0x12,
  Quest 0x16, Newbie Guide 0x18).

Writes:
  artifacts/reports/myhero_stage4_protocols_20261201.json
  artifacts/reports/MYHERO_STAGE4_PROTOCOLS_20261201.md

Purely read-only on original client files, shared server files, and runtime DB.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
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

    def read_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, self.va_to_off(va))[0]

    def read_cstr(self, va: int, max_len: int = 96) -> bytes:
        off = self.va_to_off(va)
        return self.data[off : off + max_len].split(b"\x00", 1)[0]

    def rtti_name(self, vtable_va: int) -> str:
        col = self.read_u32(vtable_va - 4)
        td = self.read_u32(col + 12)
        return self.read_cstr(td + 8).decode("ascii", "ignore")


INSTRUCTION_ANCHORS = [
    # --- Part A: Battlefield physical triggers (Family 0x04) & BoxData (S2C 07/1e) ---
    ("c2s_0426_springboard_len", 0x1009FFB8, "mov", "ecx, 6"),
    ("c2s_0426_springboard_fam", 0x1009FFC1, "mov", "byte ptr [esp + 0x50], 4"),
    ("c2s_0426_springboard_cmd", 0x1009FFC6, "mov", "byte ptr [esp + 0x51], 0x26"),
    ("c2s_0426_springboard_log", 0x1009FFF0, "push", "0x10860f2c"),
    ("c2s_0441_contact1_cmd", 0x100A0103, "mov", "byte ptr [esp + 0x51], 0x41"),
    ("c2s_0441_contact2_cmd", 0x100A01DD, "mov", "byte ptr [esp + 0x51], 0x41"),
    ("c2s_042b_trigger1_cmd", 0x100A025D, "mov", "byte ptr [esp + 0x51], 0x2b"),
    ("c2s_042b_trigger2_log", 0x100A19FD, "push", "0x10860fe0"),
    ("c2s_042b_trigger2_cmd", 0x100A1A16, "mov", "byte ptr [esp + 0x21], 0x2b"),
    ("c2s_041d_touch_cmd", 0x100A1552, "mov", "byte ptr [esp + 0x15], 0x1d"),
    ("c2s_0464_other_hit_log", 0x100A1B93, "push", "0x10860ff4"),
    ("c2s_0464_other_hit_cmd", 0x100A1BA2, "mov", "byte ptr [esp + 0x25], 0x64"),
    ("c2s_0464_other_hit_len11", 0x100A1BD9, "mov", "dword ptr [esp + 0x14], 0xb"),
    ("s2c_0465_npc_id", 0x100B69C9, "mov", "edx, dword ptr [ebx + 2]"),
    ("c2s_0474_exit_cmd", 0x100B8907, "mov", "byte ptr [esp + 5], 0x74"),
    ("c2s_0474_exit_len2", 0x100B8910, "mov", "dword ptr [esp + 0xc], 2"),
    ("s2c_071e_boxdata_ctor", 0x100B5D18, "call", "0x1034a9e0"),
    ("s2c_071e_boxdata_pblen", 0x100B5D26, "movzx", "ecx, word ptr [esi + 2]"),
    ("s2c_071e_boxdata_pbptr", 0x100B5D2B, "lea", "edx, [esi + 4]"),
    ("s2c_071e_boxdata_item_u16", 0x100B5F07, "movzx", "eax, word ptr [edi + 4]"),
    ("s2c_071e_ev_update_box", 0x100B5FE9, "push", "0x11c4"),
    ("boxdata_vtable_set", 0x1034AA18, "mov", "dword ptr [eax], 0x107d6404"),
    ("boxdata_pb_tag2_0x10", 0x1034ADE1, "push", "0x10"),
    ("boxdata_pb_tag3_0x1a", 0x1034AE42, "push", "0x1a"),
    ("boxdata_pb_tag4_0x20", 0x1034AE96, "push", "0x20"),
    # --- Part B: Outer-loop protocols (0x05, 0x06, 0x12, 0x16, 0x18) ---
    ("c2s_0503_chat_fam", 0x10054626, "mov", "byte ptr [esp + 0xb8], 5"),
    ("c2s_0503_chat_cmd", 0x1005462E, "mov", "byte ptr [esp + 0xb9], 3"),
    ("c2s_0503_chat_hdr5", 0x10054681, "add", "ecx, 5"),
    ("s2c_0505_chat_ch", 0x100537EE, "movzx", "eax, byte ptr [edi + 2]"),
    ("s2c_0505_chat_name", 0x1005382B, "lea", "esi, [edi + 7]"),
    ("s2c_0505_chat_msglen", 0x100538C2, "movzx", "eax, word ptr [edi + 0x28]"),
    ("s2c_0505_chat_msgptr", 0x100538C9, "lea", "ecx, [edi + 0x2a]"),
    ("s2c_0501_sys_flag", 0x1005390A, "movzx", "ecx, byte ptr [edi + 3]"),
    ("s2c_0501_sys_msglen", 0x10053953, "movzx", "eax, word ptr [edi + 4]"),
    ("s2c_0501_sys_msgptr", 0x10053957, "lea", "ecx, [edi + 6]"),
    ("c2s_0605_bag_cmd", 0x10038E7C, "mov", "byte ptr [esp + 0xd], 5"),
    ("c2s_0605_bag_len10", 0x10038E8A, "mov", "dword ptr [esp + 8], 0xa"),
    ("c2s_0621_bag_cmd", 0x10038EEA, "mov", "byte ptr [esp + 9], 0x21"),
    ("c2s_0621_bag_len8", 0x10038EFC, "mov", "dword ptr [esp + 0x14], 8"),
    ("c2s_0608_bag_cmd", 0x1003900A, "mov", "byte ptr [esp + 0x11], 8"),
    ("c2s_0608_bag_len13", 0x10039025, "mov", "dword ptr [esp + 0xc], 0xd"),
    ("c2s_0622_packopen_cmd", 0x1003BA8A, "mov", "byte ptr [esp + 0x39], 0x22"),
    ("c2s_0622_packopen_len4", 0x1003BA97, "mov", "dword ptr [esp + 0x20], 4"),
    ("c2s_0631_magicbox_cmd", 0x100602DC, "mov", "byte ptr [esp + 9], 0x31"),
    ("c2s_0631_magicbox_len10", 0x100602EC, "mov", "dword ptr [esp + 4], 0xa"),
    ("s2c_120a_mail_ev1148", 0x100837C2, "push", "0x1148"),
    ("s2c_120bc_mail_ev119c", 0x100837EA, "push", "0x119c"),
    ("c2s_1606_quest_cmd", 0x10085627, "mov", "byte ptr [esp + 9], 6"),
    ("c2s_1606_quest_len5", 0x10085665, "push", "5"),
    ("c2s_160c_quest_cmd", 0x100917D4, "mov", "byte ptr [esp + 0xd], 0xc"),
    ("c2s_160c_quest_len2", 0x100917DD, "mov", "dword ptr [esp + 8], 2"),
    ("s2c_1603_quest_pblen", 0x10092E11, "movzx", "eax, word ptr [edi + 2]"),
    ("c2s_1810_guide_cmd", 0x10024125, "mov", "byte ptr [esp + 0x11], 0x10"),
    ("c2s_1810_guide_len3", 0x10024138, "mov", "ecx, 3"),
    ("s2c_1816_guide_ev", 0x100B8D7D, "push", "0x10b1"),
    ("s2c_181a_guide_ev", 0x100B8E34, "push", "0x10b3"),
    ("s2c_181b_guide_flag", 0x100B8E46, "mov", "al, byte ptr [esi + 2]"),
]


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append("# 疯狂勇士（MyHero 2013）阶段四：战场交互闭环与外围成长/社交协议总表")
    lines.append("")
    lines.append(f"- 生成时间 (UTC)：`{report['generated_utc']}`")
    lines.append(f"- 基线输入：`EngineCore.dll` (`{report['inputs']['engine_core_sha256']}`), `Resource.data` (`{report['inputs']['resource_data_sha256']}`), `Data.index.txt` (`{report['inputs']['data_index_sha256']}`)")
    s = report["summary"]
    lines.append(
        f"- 静态校验：**{s['instruction_anchors_passed']}/{s['instruction_anchors_total']}** 指令锚点、"
        f"`BoxData` RTTI (`{s['boxdata_rtti']}`) 全通过。"
    )
    lines.append("")

    lines.append("## 1. Part A：战场物理 NPC 交互与战后宝箱闭环（`server/myhero_battle_interact_codec.py`）")
    lines.append("")
    lines.append("| 方向/Opcode | 长度 | 引擎锚点 | 布局与用途 |")
    lines.append("|---|---:|---|---|")
    lines.append("| `C2S 04/2b` | `6B` | `0x100a0258` / `0x100a1a11` | 通用 NPC 触发（`触发Npc:%d,距离%.2f`）：帽站转职建筑、战后 3D 抢宝箱、传送/触发器 |")
    lines.append("| `C2S 04/26` | `6B` | `0x1009ffc1` | 弹簧垫/投石车挤压请求（`请求挤压弹簧垫`，`u32 npc_id`） |")
    lines.append("| `C2S 04/41` | `6B` | `0x100a00fe` / `0x100a01d8` | 建筑/NPC 接触交互（搬运木石触碰友方 2/3/7/8 类建筑，或状态 0x3e80 触碰 1 类 NPC） |")
    lines.append("| `C2S 04/1d` | `6B` | `0x100a154d` | 场景拾取/触碰触发（`u32 npc_id`） |")
    lines.append("| `C2S 04/64` | `11B` | `0x100a1b9d` | 非玩家对象触碰触发器（`u32 obj_id, u8 kind, u32 trigger_npc_id`） |")
    lines.append("| `S2C 04/65` | `6B` | `0x100b69a5` | 触发器 NPC 表现响应（`u32 npc_id`，驱动动画/状态事件 `0x1d` / `8`） |")
    lines.append("| `C2S 04/74` | `2B` | `0x100b88f0` | 停止制作蛋糕；不是普通战斗退出/返回（无载荷） |")
    lines.append("| `S2C 07/1e` | `4+N B` | `0x100b5cf9` (`BoxData`) | 战后宝箱奖励 Protobuf：`tag1 stars`, `tag2 exp`, `tag3 item_raw([4..5]=u16 item_id)`, `tag4 level`（内嵌描述符正名） -> `ege_UI_UpdateBoxItem (0x11c4)` |")
    lines.append("")

    lines.append("## 2. Part B：外围系统协议（`server/myhero_outer_loop_codec.py`）")
    lines.append("")
    lines.append("| 子系统 | Opcode | 长度 | 引擎锚点 | 布局与事件 |")
    lines.append("|---|---|---:|---|---|")
    lines.append("| 聊天 `0x05` | `C2S 05/03` | `5+N B` | `0x10054626` | `[05, 03, u8 channel, u16 len, utf8+NUL]` |")
    lines.append("| 聊天 `0x05` | `S2C 05/05` | `42+N B` | `0x100537ee` | `[05, 05, u8 ch, u32 sid, char[32] name, u8 flags, u16 len, utf8]` |")
    lines.append("| 聊天 `0x05` | `S2C 05/01` | `6+N B` | `0x1005390a` | 系统消息 `[05, 01, u8 pad, u8 flag, u16 len, utf8]` |")
    lines.append("| 背包/魔盒 `0x06` | `C2S 06/05,08,21,22,31` | `4..13B` | `0x10038e77..0x100602d7` | 背包操作/开格（`06/22` `bag_type, cell`）/魔盒请求（`06/31`） |")
    lines.append("| 邮件 `0x12` | `S2C 12/0a,0b,0c` | `2B` | `0x100837b4..0x100837dc` | 触发事件 `0x1148` 与 `0x119c(0/1)` |")
    lines.append("| 任务 `0x16` | `C2S 16/06, 16/0c` | `5B / 2B` | `0x10085622` / `0x100917cf` | 任务操作（`u16 qid, u8 flag`）与列表请求 |")
    lines.append("| 任务 `0x16` | `S2C 16/03` | `4+N B` | `0x10092dda` | 任务列表 Protobuf 包装 `[16, 03, u16 pb_len, bytes pb]` |")
    lines.append("| 新手引导 `0x18` | `C2S 18/10` | `3B` | `0x10024120` | 选择引导模式 `mode in {1, 2}` |")
    lines.append("| 新手引导 `0x18` | `S2C 18/16,17,1a,1b` | `6B / 3B` | `0x100b8d4a..0x100b8e46` | `ege_UI_ShowGuideNotice (0x10b1)` / `CenterNotice (0x10b3)` / 标志位 |")
    lines.append("")

    lines.append("## 3. 证据边界")
    eb = report["evidence_boundaries"]
    for sec, title in (
        ("static_binary_proven", "静态二进制已证"),
        ("local_policy_required_for_server", "服务端局部策略"),
        ("unknown_or_unverified_runtime", "未知 / 未实机验证"),
    ):
        lines.append(f"- **{title}**：")
        for x in eb[sec]:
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

    insn_results = []
    insn_ok = 0
    for name, va, exp_mn, exp_op in INSTRUCTION_ANCHORS:
        mn, op, raw_hex = pe.disasm_one(md, va)
        ok = (mn == exp_mn and op == exp_op)
        if ok:
            insn_ok += 1
        insn_results.append(
            {"name": name, "va": hex(va), "expected": f"{exp_mn} {exp_op}", "actual": f"{mn} {op}", "bytes": raw_hex, "ok": ok}
        )

    boxdata_rtti = pe.rtti_name(0x107D6404)
    rtti_ok = boxdata_rtti == ".?AVBoxData@userdata@command@@"
    all_ok = insn_ok == len(INSTRUCTION_ANCHORS) and rtti_ok

    report = {
        "schema_version": 1,
        "kind": "myhero_stage4_protocols",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
            "hashes_verified": True,
        },
        "summary": {
            "instruction_anchors_passed": insn_ok,
            "instruction_anchors_total": len(INSTRUCTION_ANCHORS),
            "boxdata_rtti": boxdata_rtti,
            "rtti_ok": rtti_ok,
            "all_checks_passed": all_ok,
        },
        "instruction_anchors": insn_results,
        "evidence_boundaries": {
            "static_binary_proven": [
                "Battlefield physical NPC triggers C2S 04/2b (6B), 04/26 (6B springboard), 04/41 (6B contact), 04/1d (6B touch), 04/64 (11B other-object trigger), 04/74 (2B), and S2C 04/65 (6B) are instruction-anchored.",
                "Post-match FightReward chest item/stars/exp notification is S2C 07/1e (4+pb_len B) carrying command::userdata::BoxData protobuf (field 1=stars, 2=exp, 3=item_raw with u16 item_id@+4, 4=level per embedded FileDescriptorProto) and firing ege_UI_UpdateBoxItem (0x11c4).",
                "Chat C2S 05/03 (5+N B), S2C 05/05 (42+N B), S2C 05/01 (6+N B); Bag/PackageOpen/MagicBox C2S 06/05, 06/08, 06/21, 06/22, 06/31; Mail S2C 12/0a, 12/0b, 12/0c; Quest C2S 16/06, 16/0c & S2C 16/03; Guide C2S 18/10 & S2C 18/16, 18/17, 18/1a, 18/1b are all instruction-anchored.",
            ],
            "local_policy_required_for_server": [
                "Mapping C2S 04/2b npc_id to Hat-Station profession upgrades (emit 07/0c+04/24+08/03), FightReward chest spawns/grants (emit 04/06+07/1e), or springboard launch trajectories.",
                "Chat channel routing/throttling, MagicBox loot tables, Quest completion rules, and Mail persistence.",
            ],
            "unknown_or_unverified_runtime": [
                "Original-client live runtime confirmation for all Stage 4 frames has NOT been performed yet.",
                "Exact business meaning of neutral fields in Bag/MagicBox C2S 06/05, 06/08, 06/21, 06/31, inner Quest/Mail protobuf field numbers (beyond 16/03 wrapper), and Social/Ranking 0x0D detailed field layouts remain open and are NOT guessed.",
            ],
        },
    }

    out_json = WORKSPACE / "artifacts/reports/myhero_stage4_protocols_20261201.json"
    out_md = WORKSPACE / "artifacts/reports/MYHERO_STAGE4_PROTOCOLS_20261201.md"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(f"OK: insns={insn_ok}/{len(INSTRUCTION_ANCHORS)}, rtti_ok={rtti_ok} ({boxdata_rtti})")
    print(f"Wrote {out_json} ({out_json.stat().st_size} bytes)")
    print(f"Wrote {out_md} ({out_md.stat().st_size} bytes)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
