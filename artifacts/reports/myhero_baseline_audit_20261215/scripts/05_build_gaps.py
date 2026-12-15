#!/usr/bin/env python3
"""Generate Deliverable 5 gap & unknown ledger (CSV + Markdown summary) in read-only audit dir."""

import csv
import os
from collections import Counter

AUDIT_DIR = r"C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a\artifacts\reports\myhero_baseline_audit_20261215"
OUT_DIR = os.path.join(AUDIT_DIR, "05_fault_baseline_and_gaps")
os.makedirs(OUT_DIR, exist_ok=True)

GAPS = [
    {
        "gap_id": "GAP-0001",
        "severity": "P0",
        "blocked_phase": "P5 交互世界与多模式",
        "category": "缺少原版数据(UNOB-02)",
        "subsystem": "战斗与地图布点",
        "summary": "34张3.19 OSM地图不含职业建筑/哨塔/树木/矿脉/炸弹/刷怪点动态坐标（仅有王座/牢房等静态建筑与square 8节点）",
        "related_ids": "UNOB-02; EV-0031; EV-0032; EV-0033",
        "custom_fallback_policy": "允许[重构版自定]：以OSM静态建筑原点为锚点，提供独立地图布点配置与内置地图编辑器，显式标注为重构版自定",
        "next_lookup": "复核319全部34张OSM静态实体锚点 + 历史玩家录屏/回忆录校准 + 构建3.19地图布点JSON",
    },
    {
        "gap_id": "GAP-0002",
        "severity": "P0",
        "blocked_phase": "P4 3.19战斗核心",
        "category": "缺少原版数据(UNOB-01)",
        "subsystem": "战斗与数值公式",
        "summary": "原版服务端权威伤害/防御/暴击/减伤公式及纯服务端Buff参数缺失（如StatusBase中378/379/380盾墙1-3特效与时长均为0）",
        "related_ids": "UNOB-01; EV-0038; EV-0039; EV-0043",
        "custom_fallback_policy": "允许[重构版自定]：凡SkillBase/ItemBase/StatusBase已给出数值严格按原表，缺失的服务端系数与减伤倍率显式标[重构版自定]",
        "next_lookup": "核对03_data_and_code/table_records_index.csv中SkillBase/StatusBase/ItemBase + 实机测试反馈微调",
    },
    {
        "gap_id": "GAP-0003",
        "severity": "P0",
        "blocked_phase": "P5 战斗结算与奖励",
        "category": "缺少原版数据(UNOB-01/03)",
        "subsystem": "战斗与结算",
        "summary": "原版胜负积分算法、MVP判定、经验/金币结算公式、FightBox掉率及天梯排位规则未取得",
        "related_ids": "UNOB-01; UNOB-03; EV-0040; EV-0042",
        "custom_fallback_policy": "允许[重构版自定]：0e/3b与FightBoxBase报文格式严格遵守原版3.19协议，掉落权重与结算曲线显式标[重构版自定]",
        "next_lookup": "核对EngineCore.dll中S2C_FightResultCommand与FightBoxBase.tbl32字段映射",
    },
    {
        "gap_id": "GAP-0004",
        "severity": "P0",
        "blocked_phase": "P5 玛雅黄金城与模式规则",
        "category": "缺少原版数据(UNOB-01/02)",
        "subsystem": "玛雅黄金城/救公主/哨塔",
        "summary": "玛雅黄金城(ID 3)与死斗(ID 503)服务端剧本SavePrincessConfigTable.xml未取得，哨塔占领时间/加分节奏、公主喂食增重阈值与牢房交互半径待定界",
        "related_ids": "UNOB-01; UNOB-02; EV-0030; EV-0032; EV-0033",
        "custom_fallback_policy": "允许[重构版自定]：严格区分ID 3与ID 503，myhero.ini仅作特效引导参考不作交互中心，未证实阈值标[重构版自定]",
        "next_lookup": "反查EngineCore.dll与3.19 Lua中SavePrincess/WatchTower/PrincessWeight相关引用",
    },
    {
        "gap_id": "GAP-0005",
        "severity": "P0",
        "blocked_phase": "P0 协议底座 / P4 战斗核心",
        "category": "缺少抓包与协议细节待实测(UNOB-03)",
        "subsystem": "战斗核心协议",
        "summary": "3.19独有或改版战斗包（18B 08/01、14B 04/14、30B/33B 04/03与04/2c、举盾08/29..2c、大树08/26..27、跌落08/24）缺少真实官服PCAP校验边界异常分支",
        "related_ids": "UNOB-03; EV-0035; EV-0036; EV-0037; EV-0038",
        "custom_fallback_policy": "严禁瞎猜：必须以EngineCore.dll反编译与myhero_319_protocol_spec.json为准，通过双真实3.19客户端联机实测确认",
        "next_lookup": "artifacts/reports/myhero_319_protocol_spec.json + EngineCore.dll对应Receive/Send反编译核对",
    },
    {
        "gap_id": "GAP-0006",
        "severity": "P0",
        "blocked_phase": "P1 广场与大厅",
        "category": "字段枚举未全量确认(UNOB-03)",
        "subsystem": "大厅与广场加载",
        "summary": "S2C 02/0d在2024-10-25真实日志中5/5次为loadDataType=0，与其余枚举值的触发分支和客户端状态变化尚未全部实机核验",
        "related_ids": "UNOB-03; EV-0010; EV-0011",
        "custom_fallback_policy": "严禁瞎猜：先反查EngineCore.dll中02/0d处理器，优先沿用历史实证值loadDataType=0并用真客户端验证",
        "next_lookup": "03_data_and_code/native_binary_symbols_index.csv + EngineCore.dll 02/0d分支",
    },
    {
        "gap_id": "GAP-0007",
        "severity": "P1",
        "blocked_phase": "P2 经济/背包/商城",
        "category": "有代码链未实机验证(UNOB-01/03)",
        "subsystem": "商城与货币",
        "summary": "商城06/*/15/*多币种扣款校验、VIP折扣、限时限购、失败错误码枚举及异常回滚未取得真实交易抓包",
        "related_ids": "UNOB-01; UNOB-03; EV-0020; EV-0021",
        "custom_fallback_policy": "免费怀旧服彻底禁绝真钱充值；虚拟币价格/币种严格按ShopItemBase.tbl32，错误码按3.19 Lua弹窗文本逐一核对",
        "next_lookup": "04_chains_and_evidence/04_sample_chains.md(商城5段拆解) + ShopItemBase.tbl32 + 3.19 Shop Lua",
    },
    {
        "gap_id": "GAP-0008",
        "severity": "P1",
        "blocked_phase": "P3 社交/公会/匹配",
        "category": "有代码链未实机验证(UNOB-03)",
        "subsystem": "好友/聊天/组队/公会",
        "summary": "公会(0a/01..31 + Club.proto)、好友/推荐好友(0d/* + RelationData.proto)、组队与聊天(05/*)仅有客户端代码链，缺乏原版运行日志与抓包",
        "related_ids": "UNOB-03; EV-0025; EV-0026; EV-0027; FLT-02",
        "custom_fallback_policy": "报文严格遵守Club.proto/RelationData.proto与myhero_319_protocol_spec.json；建会费用/人数上限若表内无值则标[重构版自定]",
        "next_lookup": "artifacts/reports/myhero_319_protos/Club.proto & RelationData.proto + 3.19对应Lua脚本",
    },
    {
        "gap_id": "GAP-0009",
        "severity": "P1",
        "blocked_phase": "P2 VIP系统",
        "category": "缺少原版数据(UNOB-01)",
        "subsystem": "VIP",
        "summary": "VIP成长值增减曲线、到期被动降级(07/4c)精确触发时机、每日礼包内容与各项特权实效的服务端判定未取得",
        "related_ids": "UNOB-01; EV-0023",
        "custom_fallback_policy": "拆分为展示/成长值/有效期/实效四层；免费私服下VIP获取途径与成长参数显式标[重构版自定]，协议包字段严格兼容客户端",
        "next_lookup": "04_chains_and_evidence/04_sample_chains.md(VIP四维拆解) + VipBase.tbl32 + 3.19 VIP Lua",
    },
    {
        "gap_id": "GAP-0010",
        "severity": "P1",
        "blocked_phase": "P2 邮件与签到",
        "category": "跨版本差异与时序未验证(UNOB-03)",
        "subsystem": "邮件与奖励",
        "summary": "邮件被动到账(12/08)、批量提取附件、过期清理策略缺少真实抓包；且LoginSignReward 3.19 ID 0为9401而2013为9994(3.19不存在)",
        "related_ids": "UNOB-03; EV-0024; EV-0028; EV-0029",
        "custom_fallback_policy": "强约束：全部奖励ID必须只读3.19 tbl32权威表，严禁混入2013奖励ID；邮件保留天数若无客户端硬约束标[重构版自定]",
        "next_lookup": "artifacts/reports/myhero_319_protos/Mail.proto + LoginSignReward.tbl32 + 04_all_chains_catalog.md",
    },
    {
        "gap_id": "GAP-0011",
        "severity": "P1",
        "blocked_phase": "P4 断线重连",
        "category": "原版状态机超时未知(UNOB-01/03)",
        "subsystem": "断线保护与重连",
        "summary": "2022-03-07日志实证了10060断线后通过S2C_LoadRoomCommand Reverse:0/1重连回huangjincheng，但掉线保护超时时长与快照同步完整顺序未抓包",
        "related_ids": "UNOB-01; UNOB-03; EV-0041; FLT-04",
        "custom_fallback_policy": "重连协议流程严格对齐FLT-04日志与02/14+0e/39..3a；掉线托管保留秒数显式标[重构版自定]",
        "next_lookup": "artifacts/myhero_319_baseline/exe_220307155609230.log L18914-19019 + EngineCore.dll ReConnect逻辑",
    },
    {
        "gap_id": "GAP-0012",
        "severity": "P1",
        "blocked_phase": "P0 资产与碰撞底座",
        "category": "跨版本资产冲突(文件实测)",
        "subsystem": "地图碰撞与高度场",
        "summary": "12张共享地图中有11张在2013与3.19间SceneCollision三角面数量变化（如huangjincheng由1680增至3076面），旧版2013碰撞网格不可复用",
        "related_ids": "EV-0034",
        "custom_fallback_policy": "零妥协：P0阶段必须直接从319_baseline全量34张OSM提取碰撞与高度场，严禁混用2013碰撞缓存",
        "next_lookup": "319_baseline/resource/Map/*/*.osm 批量碰撞提取脚本",
    },
    {
        "gap_id": "GAP-0013",
        "severity": "P1",
        "blocked_phase": "P1～P4 协议补齐",
        "category": "原型服务端未映射指令(实机日志)",
        "subsystem": "房间/移动/引导/社交路由",
        "summary": "3.19本地原型实机日志已暴露15+个未映射高频指令（04/47、0e/11、0e/47、0e/77、08/24、02/15、07/64、12/09、0a/01、0a/09、0d/27等）及随机图9000..9002",
        "related_ids": "FLT-01; FLT-02; EV-0012",
        "custom_fallback_policy": "全部在myhero_319_protocol_spec.json有明确结构定义，按P1～P4路线图逐一实现并纳入回归测试",
        "next_lookup": "05_fault_baseline_and_gaps/05_fault_samples_and_triage.md FLT-02清单 + myhero_319_protocol_spec.json",
    },
    {
        "gap_id": "GAP-0014",
        "severity": "P1",
        "blocked_phase": "P2 套装 / P4 战斗Buff",
        "category": "部分Buff联动未全量实证(UNOB-01)",
        "subsystem": "时装套装与职业Buff",
        "summary": "已实证暗黑牧师吸血为Buff 345(施法者)+505(目标)，但全量套装技能（如水免疫、变大树、美国队长套装触发条件与属性加成）缺乏全量原版实机日志",
        "related_ids": "UNOB-01; EV-0022; EV-0039; EV-0044",
        "custom_fallback_policy": "先按ItemSuiteBase/ItemBase/StatusBase提取所有客户端已定义ID并核对穿戴槽位，无原版说明的服务端联动系数标[重构版自定]",
        "next_lookup": "03_data_and_code/table_records_index.csv(ItemSuiteBase/StatusBase) + 3.19装备/角色Lua",
    },
    {
        "gap_id": "GAP-0015",
        "severity": "P2",
        "blocked_phase": "P5 扩展游戏模式",
        "category": "缺少原版数据与日志(UNOB-01/02/05)",
        "subsystem": "僵尸/蛋糕/跑酷/远征/婴之谷",
        "summary": "僵尸模式(Mode 6)、蛋糕房(Mode 4)、跑酷(Mode 14)、远征PVE(Mode 7/15/16)及婴之谷等地图的专属波次、感染、积分与门禁规则缺少原版服务端逻辑",
        "related_ids": "UNOB-01; UNOB-02; UNOB-05; EV-0030",
        "custom_fallback_policy": "分批上线：先验收救公主(ID 3)与死斗(ID 503)，再逐模式依据客户端Lua与表数据还原并显式标注[重构版自定]机制",
        "next_lookup": "MapBase.tbl32 + 3.19各模式UI/HUD Lua脚本 + 04_all_chains_catalog.md",
    },
    {
        "gap_id": "GAP-0016",
        "severity": "P2",
        "blocked_phase": "P6 任务/活动/引导",
        "category": "缺少原版数据(UNOB-01)",
        "subsystem": "任务与活动",
        "summary": "任务进度触发器(16/*)、活跃度宝箱(0f/*)、运营活动排期(18/*)与新手引导状态位持久化规则缺少原版服务端配置",
        "related_ids": "UNOB-01; EV-0045",
        "custom_fallback_policy": "数据结构严格对齐Quest.proto/Activity.proto与tbl32任务表，日常刷新周期与活动排期标[重构版自定]",
        "next_lookup": "artifacts/reports/myhero_319_protos/Quest.proto & Activity.proto + QuestBase/ActivityBase.tbl32",
    },
    {
        "gap_id": "GAP-0017",
        "severity": "P2",
        "blocked_phase": "不阻塞主线（保持隔离停用）",
        "category": "仅有界面/协议壳或废案(UNOB-01/04)",
        "subsystem": "拍卖行与废案表项",
        "summary": "拍卖行(11020/AuctionCommandBase)与部分仅在tbl32有定义而Lua/DLL未引用的表项（含早期树枝等废案）无法证实原版曾正式开放",
        "related_ids": "UNOB-01; UNOB-04; EV-0045",
        "custom_fallback_policy": "默认保持停用与不开放入口，防止客户端进入未完成界面报错；绝不把按钮/定义存在当作原版已上线功能",
        "next_lookup": "02_feature_matrix/feature_matrix.csv(仅有界面或资源项) + 03_data_and_code/table_records_index.csv",
    },
    {
        "gap_id": "GAP-0018",
        "severity": "P2",
        "blocked_phase": "不阻塞3.19主线",
        "category": "未取得历史源(UNOB-04/05/07/08)",
        "subsystem": "历史外部档案与2013匿名记录",
        "summary": "原玩家电脑AppData/下载缓存、历史录像、2013残缺分卷rar.part及2013 Resource.data中564条缺文件名CRC记录未取得",
        "related_ids": "UNOB-04; UNOB-05; UNOB-07; UNOB-08",
        "custom_fallback_policy": "严格单列为「未取得」，不计作「已检查无数据」；若后续取得新资料再按独立来源归档补充",
        "next_lookup": "01_file_inventory/unobtained_sources.md",
    },
]

csv_path = os.path.join(OUT_DIR, "gaps_and_unknowns.csv")
fieldnames = [
    "gap_id",
    "severity",
    "blocked_phase",
    "category",
    "subsystem",
    "summary",
    "related_ids",
    "custom_fallback_policy",
    "next_lookup",
]
with open(csv_path, "w", encoding="utf-8-sig", newline="") as fp:
    writer = csv.DictWriter(fp, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(GAPS)

sev_counts = Counter(g["severity"] for g in GAPS)
md_lines = [
    "# ⑤ 缺口、未知项与跨版本风险汇总（GAP-0001 ～ GAP-0018）",
    "",
    "> 完整结构化台账见 [`gaps_and_unknowns.csv`](gaps_and_unknowns.csv)。本清单严格区分「缺少原版数据（`UNOB-*`）」「代码链未实机验证」「跨版本冲突」与「仅界面/废案」，绝不将未找到引用的内容断言为原版从未启用。",
    "",
    "## 1. 缺口严重度统计",
    "",
    "| 严重度 | 数量 | 含义与处置原则 |",
    "|---|---:|---|",
    f"| **P0（主线阻塞）** | {sev_counts['P0']} | 直接阻塞 3.19 协议底座、大厅/战斗核心闭环或地图正确性，必须在 P0/P4/P5 前定界 |",
    f"| **P1（核心功能缺口）** | {sev_counts['P1']} | 影响商城/VIP/邮件/社交/重连/高频指令与碰撞一致性，按 P1～P4 阶段逐一补齐验证 |",
    f"| **P2（扩展与隔离项）** | {sev_counts['P2']} | 扩展模式、任务活动、未开放壳功能及非主线未取得历史档案，不阻塞首轮核心可玩闭环 |",
    f"| **合计** | **{len(GAPS)}** | — |",
    "",
    "## 2. 全量缺口清单",
    "",
    "| 编号 | 级别 | 阻塞阶段 | 缺口分类 | 摘要 | 关联证据/未取得源 | 替代实现政策与下一步排查入口 |",
    "|---|---|---|---|---|---|---|",
]

for g in GAPS:
    md_lines.append(
        f"| `{g['gap_id']}` | **{g['severity']}** | {g['blocked_phase']} | {g['category']} | "
        f"{g['summary']} | `{g['related_ids']}` | {g['custom_fallback_policy']}；**下一步**：{g['next_lookup']} |"
    )

md_lines.extend([
    "",
    "## 3. 「原版已验证」与「重构版自定」边界红线",
    "",
    "1. **不可妥协（必须原版兼容）**：3.19 报文长度/偏移/坐标定点数编码（`GAP-0005`）、11 份 `.proto` 结构、76 张 `.tbl32` 权威物品/技能/地图 ID（`GAP-0010`）、3.19 自身 34 张 OSM 碰撞三角面（`GAP-0012`）、断线重连协议顺序（`GAP-0011`）。",
    "2. **允许显式标注 `[重构版自定]` 的范围**：原版服务端未取得的数据与公式（`GAP-0001` 地图动态布点、`GAP-0002` 纯服务端减伤/数值系数、`GAP-0003` 结算与掉率、`GAP-0004` 救公主缺失剧本参数、`GAP-0009` 免费服 VIP 成长与获取、`GAP-0015/0016` 扩展模式与活动排期）。任何自定规则必须在代码注释、配置文件头与玩家说明中同时标注 `[重构版自定]`。",
    "3. **严禁上线或混用的内容**：真实人民币充值与外链支付、2013 旧版协议偏移与 2013 物品/碰撞表、拍卖行 `11020` 等仅有壳代码的未上线功能（`GAP-0017`）。",
])

md_path = os.path.join(OUT_DIR, "05_gaps_summary.md")
with open(md_path, "w", encoding="utf-8", newline="\n") as fp:
    fp.write("\n".join(md_lines) + "\n")

print(f"Wrote {len(GAPS)} gaps to {csv_path} and {md_path}")
