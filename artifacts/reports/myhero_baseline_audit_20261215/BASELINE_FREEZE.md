# 3.19 审计基线与客户端哈希冻结清单（BASELINE FREEZE）

- **冻结时间（UTC）**：`2026-12-15T03:06:42Z`
- **唯一重构主线**：`319_baseline`
- **冻结文件总数**：`49`（3.19 客户端原件 `11` + 协议与 `.proto` `13` + 六大交付物与 28 指令清单 `25`）
- **机读校验清单**：[`BASELINE_FREEZE.json`](BASELINE_FREEZE.json)

## 一、「已建索引」与「已理解语义 / 行为验证」显式分离声明

> **核心纪律**：100% 行覆盖或 100% 文件解析只代表「**已建索引（可按行/偏移回查）**」，**绝不等于「已理解全部业务语义」或「已通过真实客户端行为验证」**。

| 资产维度 | 已建索引（Indexed） | 已理解语义 / 行为验证边界（Semantically Verified） |
|---|---|---|
| `.tbl32` 数值表 | 76 张表 / 579 字段 / 8,639 记录（100% 结构化解析） | P0/P1 已核验 `GameMap`/`GameMode`/`CharacterLevel`/`KeyCharacter`/`LoginSignReward`/`ItemBase` 等核心表及外键；其余表仅建索引，按 P2～P6 逐表实证 |
| Lua 客户端脚本 | 150 文件 / 55,132 行 / 2,779 逻辑块（100% 行归属） | 仅样板链与 P0/P1 创角/房间列表/准备房脚本完成语义核对；其余脚本仅建索引，不以行覆盖代替行为验证 |
| 3.19 协议指令 | 725 / 725 条（697 已归口 + [28 未归类清单](02_feature_matrix/uncategorized_28_opcodes.md)） | P0/P1 仅深查登录/选角/广场/大厅/房间及 28 条中相关项，并永久禁用 `1a/01`、`1a/02`、`18/25` 真钱充值；其余指令仅建索引 |
| 内嵌 `.proto` | 11 份 `.proto` / 66 个 Message（原样提取） | P0 验证全量 66 Message 线格式编解码往返；业务语义按 P1～P6 逐阶段验证 |
| 3.19 OSM 地图 | 34 / 34 张 OSM 碰撞/水体/静态实体全量索引 | 静态碰撞面与王座/牢房原点为文件实测；动态建筑/哨塔/刷怪坐标仍属 `UNOB-02`/`GAP-0001`，**严禁伪造为原版数据** |

## 二、关键原件冻结哈希摘要（详见 `BASELINE_FREEZE.json`）

| 组别 | 相对路径 | 大小 | SHA-256 |
|---|---|---:|---|
| `client_319_originals` | `artifacts/myhero_319_baseline/MyHeroes.exe` | 2143232 | `6150d1fa556aeff7dc1046fe8dbd8258241bbe2557b9e378a282fd44b8ee600e` |
| `client_319_originals` | `artifacts/myhero_319_baseline/EngineCore.dll` | 12020736 | `1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac` |
| `client_319_originals` | `artifacts/myhero_319_baseline/launch.swf` | 755101 | `ac39989fcab4a53be081928b3a95d8d5c0def3c6b1c1b3bb86242ac1622a58a5` |
| `client_319_originals` | `artifacts/myhero_319_baseline/config.ini` | 548 | `ee1c064188efdc29e7aeb64cc3f6bbe3bdba30b6bf4499f249529fe8227e7b1f` |
| `client_319_originals` | `artifacts/myhero_319_baseline/core.ini` | 307 | `672f10e4e2306cdf17deba3e97df6ff80b13377301ec599f1f6f14676079cbfd` |
| `client_319_originals` | `artifacts/myhero_319_baseline/weiduan.ini` | 657 | `12b1729cd38a8416663a7f856abcf696533136449744212f4d524e49f02e5996` |
| `client_319_originals` | `artifacts/myhero_319_baseline/ServerList.html` | 429 | `a662d984a6f7159c1edddef4782883fdf6f2f1225b064cca31e76ceab152a649` |
| `client_319_originals` | `artifacts/myhero_319_baseline/myhero.ini` | 37462 | `432b46ee345d6c7bfc393fdef75c689633cd244c7a303d64ca1c95e550913e73` |
| `client_319_originals` | `artifacts/myhero_319_baseline/resource/core.dat` | 157058 | `55e68a5e6a404f52c6949755ac11f92e5649df911468a21d2af0417a48aaf403` |
| `client_319_originals` | `artifacts/myhero_319_baseline/resource/table/tbl32.7z` | 103470 | `8090964fe1d6df7b0c1042713e3ecb92928ba90b77a4274e76b73f266fdca683` |
| `client_319_originals` | `artifacts/myhero_319_baseline/exe_220307155609230.log` | 2688895 | `b9e7746b3fbc178a6a26b2749ccbcb6d3d5a583224e0068546e667b238c5fe91` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protocol_spec.json` | 806473 | `dba7883a5a7858128d80979f904c476b5a69960a7044ed907d5774c6434d629e` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protocol_summary.md` | 84537 | `744872d860fbb36fe61d2ac2ffb3170e4ec96a152add585bb90157f8a2fbc772` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/Activity.proto` | 1801 | `5e0d19426dbb3fd958b7ec037fa3c394674b47c7cbc971654033523c9f744d21` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/Club.proto` | 915 | `4dbc5d6ef3c85d870311ae831f89bb2b3bfd0393227847a93066ce02c3ce234b` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/Item.proto` | 532 | `0f87b48550ba6782824ae79610094f2967cbe93a7da370b472e2172b6b96a174` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/ItemAttribute.proto` | 665 | `9490ad69b25b1a585389d7a1182d84cf624bbaef82a34abcfd7f5883b38ad86d` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/LoginData.proto` | 303 | `daab3bc499eb04c8b7e2febf0a27b71e4d116737fab1492cc4658c062a282ae6` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/Mail.proto` | 928 | `ad3e1bebebf141de00a86db2ac0bc28cd786a036f622d56d74870aa72fca14ef` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/QQ.proto` | 206 | `73e849c426339225555f2087d4cfb65f5c7af30c1f933132b2f50c1b7c95e4b2` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/Quest.proto` | 2891 | `5416d679603c433a6a782360a82baf496852ea8fd897dc575414abe4659f73d0` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/RelationData.proto` | 308 | `25319cc8a1b672105054a6538a3ae8eb7d0f1dd2d063a72276955fae2e294e2a` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/SystemConfig.proto` | 2552 | `e1799c6879d842beea30573307f32509dae4bfe1a17705a58515e32634cf36eb` |
| `protocol_and_protos` | `artifacts/reports/myhero_319_protos/UserData.proto` | 5768 | `cb7210655f39a01bda67071036bddcbb0bb7de4aeabb4ab3a645cd9b5602e847` |
