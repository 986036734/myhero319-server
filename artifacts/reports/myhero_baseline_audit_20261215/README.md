# 《疯狂勇士》PC 版全游戏原版只读基线审计总目录（2026-12-15）

> **边界与定位声明**：
> - 本目录为 **100% 只读基线取证产物**：未启动任何游戏客户端、未连接任何游戏服务器、未修改任何客户端原件、未改动现有服务端源码。
> - **版本隔离原则**：以 `319_baseline` 为唯一重构主线；`2013_v3_runtime_baseline`、`2013_extracted`、`2013_sina_extracted`、`319_friend2_diff`（2024-10-25 日志）与 `319_local_runtime`（本地原型日志）严格分源登记，**不混用结论**。
> - **重要提醒**：**摸清原版基线 ≠ 私服可玩完成**；**自定义测试客户端通过 ≠ 真实 `MyHeroes.exe` 兼容**。所有未取得原版服务端数据/公式处均已显式标为 `未知` / `未取得` / 后续如需替代必须标为 `[重构版自定]`。

---

## 六大交付物导航

| 编号 | 交付物 | 核心文件 | 关键量化指标 |
|---|---|---|---|
| **①** | **全量文件清册与覆盖统计** | [`01_inventory_summary.md`](01_file_inventory/01_inventory_summary.md) / [`file_inventory_all_versions.csv`](01_file_inventory/file_inventory_all_versions.csv) / [`archive_members_expanded.csv`](01_file_inventory/archive_members_expanded.csv) / [`cross_version_dedup_summary.csv`](01_file_inventory/cross_version_dedup_summary.csv) / [`unobtained_sources.md`](01_file_inventory/unobtained_sources.md) | 磁盘文件 **11,696**（已解析 11,634 / 部分解析 62 / 未知 **0** / 失败 **0**）；展开包成员 **6,577**；跨版本去重 **125** 组；单列未取得源 **8** 类（`UNOB-01..08`） |
| **②** | **全游戏功能矩阵与依赖图** | [`02_feature_matrix_and_deps.md`](02_feature_matrix/02_feature_matrix_and_deps.md) / [`feature_matrix.csv`](02_feature_matrix/feature_matrix.csv) | **36** 项功能单元（有历史运行证据 **20** / 有代码链但未验证 **14** / 仅有界面或资源 **2**），覆盖 **697 / 725** 条 3.19 指令，含被动无按钮流程反查与 Mermaid 依赖图 |
| **③** | **逐项数据字典、代码使用点索引与开发者注释核对** | [`table_field_dictionary.csv`](03_data_and_code/table_field_dictionary.csv) / [`table_records_index.csv`](03_data_and_code/table_records_index.csv) / [`ini_config_line_by_line.csv`](03_data_and_code/ini_config_line_by_line.csv) / [`lua_code_blocks_index.csv`](03_data_and_code/lua_code_blocks_index.csv) / [`native_binary_symbols_index.csv`](03_data_and_code/native_binary_symbols_index.csv) / [`developer_comments_audit.csv`](03_data_and_code/developer_comments_audit.csv) / [`03_developer_comments_and_notes.md`](03_data_and_code/03_developer_comments_and_notes.md) | **76** 张 3.19 `.tbl32` 表 / **579** 字段 / **8,639** 全记录；**2,056** 行 INI/CFG；**150** 份 Lua（**55,132 / 55,132 行 = 100.0%**，2,779 逻辑块）；**1,085** 条原始 MAP 符号；**2,668** 条开发者原文注释 |
| **④** | **端到端样板链、全游戏链路与原版证据台账** | [`04_sample_chains.md`](04_chains_and_evidence/04_sample_chains.md) / [`04_all_chains_catalog.md`](04_chains_and_evidence/04_all_chains_catalog.md) / [`04_evidence_ledger.md`](04_chains_and_evidence/04_evidence_ledger.md) / [`evidence_ledger.csv`](04_chains_and_evidence/evidence_ledger.csv) | 4 条旗舰样板链（进大厅、商城 5 段拆解、社交/公会 4 段拆解、玛雅黄金城 ID 3 进图到结算）+ VIP 四维拆解 + 4 条被动无按钮链 + 全游戏剩余 10 域 + **39** 条编号证据（`EV-0001..EV-0045`） |
| **⑤** | **对照测试、故障基线与缺口清单** | [`05_fault_samples_and_triage.md`](05_fault_baseline_and_gaps/05_fault_samples_and_triage.md) / [`05_gaps_summary.md`](05_fault_baseline_and_gaps/05_gaps_summary.md) / [`gaps_and_unknowns.csv`](05_fault_baseline_and_gaps/gaps_and_unknowns.csv) | 锁定 3.19 & 2013 客户端/配置 SHA-256、**4** 组真实故障/重连样本（`FLT-01..04`）、G1～G6 客观通过门禁、「最后一个一致步骤→第一处差异」排查规程与 **18** 项分级缺口（`GAP-0001..0018`：P0×6 / P1×8 / P2×4） |
| **⑥** | **按依赖排序的重构与验收路线** | [`06_refactor_and_acceptance_roadmap.md`](06_roadmap/06_refactor_and_acceptance_roadmap.md) | 依依赖排定 **P0 ～ P7** 八阶段路线、明确 `原版已验证` vs `[重构版自定]` 红线、本地多开真机验收 → 面向 `<100` 位受邀老玩家免费试玩上线门禁 |

---

## 关联只读前置协议参考产物（本目录外，未改动）

- 3.19 全量 725 条指令协议规格：`artifacts/reports/myhero_319_protocol_spec.json` & `artifacts/reports/myhero_319_protocol_summary.md`
- 3.19 `EngineCore.dll` 内嵌 11 份 `.proto`（66 个 Message）原样提取：`artifacts/reports/myhero_319_protos/*.proto`

## 可复现构建与核验脚本（`scripts/`）

- `scripts/01_build_inventory.py`：生成交付物 ① 全量磁盘与压缩包清册
- `scripts/02_build_data_and_code_index.py`：生成交付物 ③ 表/配置/Lua/符号/注释全量索引
- `scripts/03_build_feature_matrix.py`：生成交付物 ② 功能矩阵与依赖图
- `scripts/04_build_evidence_ledger.py`：生成交付物 ④ 编号原版证据台账
- `scripts/05_build_gaps.py`：生成交付物 ⑤ 缺口清单 CSV 与汇总
- `scripts/06_verify_audit_completeness.py`：一键复核 6 大交付物完整性、CSV 字段/计数、Lua 100% 覆盖、零未知文件及只读合规性
