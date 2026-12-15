# 交付物 ④-A：核心端到端样板链与无按钮被动流程（3.19 主基准）

> **统一链格式**：`触发条件 → 客户端入口 → 本地数据 → 需要的外部输入（服务端）→ 状态变化 → 界面或日志结果`；每条链明确标注状态提供方、刷新时机、重登保留性、失败/重复行为，以及「有数据无使用点」「有读取无数据来源」两类缺口。

---

## 样板链 1：进大厅（广场 → 自由对战大厅 + 频道与房间列表）

- **链路状态**：`有历史运行证据`（2022-03-07、2024-10-25 历史日志及 3.19 本地实机日志均走通）
- **关联证据**：`EV-0010`, `EV-0011`, `EV-0012`, `EV-0013`
- **完整链路**：
  1. **触发条件**：玩家在主城广场（`square.osm`）点击自由对战/大厅入口，或从准备房/战场点击返回大厅。
  2. **客户端入口**：
     - Lua：`RoomList.lua:27`（默认 `eGameChannelType_Newer = 2`）、`Square.lua` 大厅入口按钮。
     - 原生：`GamePro_Square` / `GamePro_PrepareRoom` 发送 **`C2S 02/06 RequestIntoHallCommand`**（2B）；`EngineCore.dll 0x10040e76` 处理频道 `2/3` 校验；`GameProcedure::ParseLoginCommand (0x1005ff40)` 接收 `02/07`；`ParseRoomCommand (0x10063030)` 接收 `0e/06, 0e/45, 0e/46, 0e/4b, 0e/4c, 0e/52, 0e/53`。
  3. **本地数据**：
     - `GameMap.tbl32`（52 行，用于将 `mapID` 映射为地图名/缩略图/单局时长 `TimeOfOneBoutInSec`）；
     - `GameMode.tbl32`（10 行，映射模式图标与 `CreateRoomIndex` 解锁条件）；
     - `RoomRandomName.tbl32`（建房随机房名候选）。
  4. **需要的外部输入（服务端）**：
     - `S2C 02/07 IntoHallCommand(needIntoRoomList=1)`（3B，切换客户端到 `GamePro_Hall`）；
     - `S2C 0e/06 S2C_SendRoomListCommand(gameChannel=2, seq, num, RoomData[51B * num])`（全量房间列表；3.19 房间状态为 `1=等待, 3=加载中, 4=战斗中`，区别于 2013 的 `1/2/3`）；
     - `S2C 02/0d S2C_NotifyCompleteLoadSceneDataCommand(loadDataType=0)`（3B，关闭加载遮罩）；
     - 可选实时增量：`0e/45` 增房、`0e/46` 删房、`0e/4b` 改人数、`0e/4c` 改状态、`0d/1b/1e/1f` 大厅在线玩家列表。
  5. **状态变化**：
     - 客户端状态机 `GamePro_Square → GamePro_Hall`；若原在房间则先触发服务端离房广播 `0e/2e` 与房主移交 `0e/2f`。
     - **谁提供**：服务端内存 `RoomRegistry` 与大厅在线集合。
     - **何时刷新**：进大厅首次全量 `0e/06`，后续按房变增量推 `0e/45..53` 或重发全量 `0e/06`。
     - **重登后是否保留**：大厅所在状态**不保留**（重登回到广场 `02/05`）；未解散的房间由其他在线成员维持。
     - **失败/重复操作**：重复发 `02/06` 幂等返回当前列表；频道非法（非 `2/3`）时客户端 `0x10040e76` 不更新频道。
  6. **界面或日志结果**：`RoomList` 窗口显示当前频道房间与人数；实机 `local319_*.err.log` 记录 `SQUARE -> 0206 -> HALL`，随后客户端发送 `0d/23`（请求大厅玩家列表）与 `07/73`。
- **双端缺口**：
  - `[有读取无数据来源]` 3.19 房间列表项 `+0x2b` 5 字节扩展字段（`bouts/seconds`）在原版多频道切换（新手频道 `2` / 进阶频道 `3` / 精英频道）的准入等级阈值未在客户端表内写明，属**原版行为未确认**（`GAP-0008`）。

---

## 样板链 2：商城购买（按价格/币种、扣款、发放、背包刷新、失败结果五段拆解）

- **链路状态**：`有代码链但未验证`（3.19 `EngineCore.dll` / `Item.proto` / `Shop.lua` / `ShopItem.tbl32` 完整；两份历史日志中未录到购买明细，离线测试仅用虚拟货币，**绝不接真实支付**）
- **关联证据**：`EV-0020`, `EV-0021`, `EV-0022`, `EV-0023`, `EV-0024`
- **完整链路（五段拆分）**：
  1. **价格与币种（展示与校验）**：
     - **触发**：打开商城（`0e/5a` 房间内标记打开商城；客户端展示页签）。
     - **入口**：`Shop.lua:38-58`、`ShopTab.tbl32`（一级页签 `2=服装, 3=装饰, 4=战斗, 5=套装, 6=宝石商城, 7=功能`）、`ShopItem.tbl32`（字段 `firstPageID, secondPageID, pos, itemBaseID, price, needBind, canSend`）。
     - **币种约定（`Shop.lua:57-59` + `15/03 S2C_SendMoneyCommand`）**：`diamond`（钻石，非绑定代币）、`blueStone`（蓝宝石，绑定代币）、`star`（星星，游戏币）；`ShopItem.price` 为字符串格式如 `"2-200-0"`（需按 `ShopItem` 全量值与服务端 `06/1a S2C_SendShopCommand` 核对单价与有效期档位）。
     - **外部输入**：登录或打开商城时服务端可下发 `06/1a S2C_SendShopCommand(shopType, num, data)` 覆盖/同步在售清单，以及 `15/03 S2C_SendMoneyCommand(diamond, blueStone, star)`。
  2. **发起购买与扣款**：
     - **触发**：点击单件购买（`Lua_ShopBuyOneItem` @ `0x10066440`）、购物车结算或赠送（`Lua_ShopPresentOneItem` @ `0x10066110`）。
     - **入口**：客户端发送 **`C2S 06/1b C2S_BuyShopItemCommand(itemOperType, num, BuyItemData_pb)`**（赠送发 `06/2d`）；其中 `BuyItemData`（`Item.proto`）包含 `repeated ShopItemData(firstPage, secondPage, pos, num, overdueTimeInSec, moneyType, shopType)`。
     - **服务端校验**：服务端不得信任客户端价格，必须按 `(shopType, firstPage, secondPage, pos, overdueTimeInSec, moneyType)` 回查服务端商品表、校验余额与背包空位，在**单事务**内扣减对应货币并写入流水，下发 `15/00`（钻石）/`15/01`（蓝宝石）/`15/02`（星星）或 `15/03` 刷新客户端钱包。
  3. **物品发放与背包刷新**：
     - 服务端分配全局唯一 `serialID`，构造 `ItemAttribute.proto`（`num, bind, overdueTimeInSec, initTimeInDay`），下发 **`S2C 06/01 S2C_AddItemUserCommand`**（单件，12B 头 + `ItemAttribute` Protobuf）或 **`S2C 06/02 S2C_BatchAddItemUserCommand`**（批量），并可附发 `06/2f S2C_NotifyGetItemCommand(sourceType, itemBaseID)` 弹出获得提示。
     - 若主背包已满，原版客户端存在临时背包（`06/1f timePackageCapacity` + `06/24 C2S_FetchTempPackageAllItemsCommand`），具体溢出发放策略（进临时包还是拒绝购买）属**原版行为未确认**（`GAP-0011`）。
  4. **持久化与重登保留**：
     - 货币余额与背包物品条目必须落盘 SQLite，重登通过 `15/03` + `06/1f` + `06/01/06/02` 全量恢复。
  5. **失败与重复操作**：
     - 余额不足 / 商品下架 / 背包满 / VIP 等级不足：事务回滚（零扣款、零发物），通过 `05/09 S2C_SystemMessageUserCommand` 或系统提示码通知（`SystemMessageStringInfo.tbl32`）；重复点击因服务端余额/事务锁保证不会重复免费发放，但需防止双倍误扣。
- **双端缺口**：
  - `[有读取无数据来源]` 3.19 客户端另含 `1a/* QQCommand`（`QQ.proto BuyGoodsData(token, urlParams)`）用于腾讯 Q 币/蓝钻支付跳转；**私服严禁接入真实支付**，仅保留虚拟货币（星星/测试钻石/蓝宝石）路径。
  - `[有数据无使用点]` `ShopItem.tbl32` 部分字段（如限时折扣/推荐排序）在客户端仅为展示，实际折扣公式与限购次数由原服控制（`GAP-0012`）。

---

## 样板链 3：好友、聊天、组队与公会（关系 / 在线状态 / 消息 / 权限四段拆解）

- **链路状态**：好友/聊天/公会均有完整 3.19 协议链（45 条 `0a/*` + 63 条 `0d/*` + 11 条 `05/*` + 27 条 `17/*`）；其中 `0d/27`（好友推荐）、`0a/01`（建公会）、`0a/09`（公会列表）已在 3.19 本地实机操作中直接捕获发包；两份历史日志对好友/公会详情覆盖有限，故核心交互标注 `有代码链但未验证`（聊天/排行榜/人气部分 `有历史运行证据`）。
- **关联证据**：`EV-0025`, `EV-0026`, `EV-0027`, `EV-0028`, `EV-0029`
- **四段拆解**：
  1. **关系管理（好友 / 粉丝 / 黑名单 / 最近联系 / 战友）**：
     - **触发与入口**：打开好友面板 `Friend.lua` → `0d/00` 查好友、`0d/06` 查粉丝、`0d/09` 查黑名单、`0d/0f` 查最近、`0d/14` 查战友、`0d/27` 查推荐好友；加/删分别走 `0d/02` (`charID+userName[32]`) / `0d/04`。
     - **数据结构**：统一复用 114B `command::relation::CommonListData`（`FriendUserData = 115B` 末尾多 1B `isInter` 双向互粉标记），重登后从关系表持久化恢复。
     - **上限**：基础好友/黑名单上限 + `VipLevel.tbl32` 的 `addMaxFriendNum`（5..50）与 `addMaxBlackNum`（5..50）。
  2. **在线状态与所在位置同步（含无按钮被动链）**：
     - `CommonListData` 内含 `commandListUserDataState`、`placeType`（广场/大厅/房间/战斗）、`roomID`、`mapID`。
     - 好友登录或下线时，服务端主动向其好友/粉丝推送 **`S2C 0d/25 S2C_NotifyFriendOnlineCommand(charID, isOnline)`**，客户端 `ParseRelationCommand (0x100646a0)` 即时变亮/变灰头像，无需点击刷新。
  3. **消息传递（多频道广播 + 好友私聊）**：
     - 公共/房间/队伍/公会/喇叭发言：`C2S 05/03 RequestBroadcastChatUserCommand(channel, size, chatInfo)` → 服务端过滤敏感词（`KeyCharacter.tbl32`）并按 `ChatChannel`（`1=喇叭, 2=公会, 3=房间, 4=队伍, 5=当前场景, 6=小喇叭, 7=GM`）路由，回发 **`S2C 05/05 BroadcastChatUserCommand`**（44B 头含发送者 `state/vipLevel/blueLevel`）。
     - 私聊：`C2S 05/04 RequestUserChatUserCommand(destUserName[32], size, chatInfo)` → 服务端分别向接收者发 `S2C 05/06`、向发送者回显 `S2C 05/0b`（若在对方黑名单则拦截）。
  4. **组队与公会权限**：
     - **房间邀请**：房间内发 `C2S 0e/25(userIDList)` → 目标收到 `S2C 0e/4e S2C_InviteCommand(roomMode, roomID, charID, startInviteUserName)`。
     - **匹配组队**：发 `C2S 17/10` 邀请入队 → 目标收 `17/20` → 同意发 `17/12` → 全队收 `17/11 S2C_SendTeamDataCommand` / `17/13`；仅队长（`ownerID`）可改匹配模式（`17/15`）、踢队友（`17/21`）、发开排（`17/0b`）。
     - **公会（`ClubManager::OnClubS2CMessage @ 0x100a9e60`）**：建会 `0a/01 (70B + notice)` → `0a/02` 结果 + `0a/0e SelfClubData (Club.proto)`；列表 `0a/09 → 0a/0a`；审批 `0a/04`、踢人 `0a/07`、设职位 `0a/08`、改公告 `0a/14`、开关招募 `0a/17` 仅限会长/副会长权限；技能升级 `0a/2f → 0a/30` 读 `ClubSkill.tbl32`（78 行），个人购买公会技能走 `07/97 → 07/98`。
- **双端缺口**：
  - `[有读取无数据来源]` 建会所需等级/星星费用、离会冷却时间（`eRequestJoinClubResult_InCold = 2`）、公会升级经验曲线未在客户端 `.tbl32` 中明文定义（`GAP-0015`）。

---

## 样板链 4：玛雅黄金城 ID 3（拯救公主模式）进图 → 战斗 → 结算 → 回准备房

> **严格区分原则**：
> 1. **地图 ID 3 与 ID 503 不可混推**：虽然两者共用 `resource/Map/huangjincheng/huangjincheng.osm`，但 `GameMap.tbl32` 实测证明：
>    - **ID 3**：`ModeType=1`（抢公主），`unlockLevel=11`，`SkinName="LDPricess"`，**无 `TeamLifeList`**，使用 `0e/2c RoomSavePrincessUserData` + `0e/0b PKCampData` + `0e/09`/`0e/56` 公主状态；
>    - **ID 503**：`ModeType=8`（团队乱斗），`unlockLevel=1`，`SkinName="LDTeamPK"`，`TeamLifeList="50;100;150"`，使用 `04/5b TeamPKSceneData` 扣团队生命；
>    - **ID 808/809**：`ModeType=10`（新手引导），`timeLimitList="7200"`，完全独立流程。
> 2. **三类编号命名空间严格分列**（严禁混用数字）：
>    - **`SceneObj.id`**（`SceneObj.tbl32`）：场景内静态/路径触发对象表（如 `60004`）；
>    - **`NpcBase.ID`（`baseNpcID`）**（`NpcBase.tbl32`）：动态 NPC/建筑/资源/公主原型（如 `11000..11009` 职业建筑、`12000..12002` 哨塔、`13000..13003` 1~4 阶公主、`20000..20009` 树/矿）；
>    - **`ItemBase.ID`（资源/装备/武器原型 ID）**（`ItemBase.tbl32`）：地上可拾取的武器/木材/矿石/蛋糕（`04/18 S2C_AddSceneItemCommand` 携带 `baseID`）。
> 3. **四类空间坐标严格分列**（严禁把模型原点或特效引导点直接等同于交互中心）：

| 空间对象 | `huangjincheng.osm` 模型原点（已文件实测） | 特效引导点（`myhero.ini` / `.shapes`） | 碰撞区（`SceneCollision`） | 服务端交互中心（权威判定） |
|---|---|---|---|---|
| 蓝方王座 | `dx_003_wangzuoB`: `(-65.006, 16.053, -43.531)` | `myhero.ini:28-29` `scene_daluandou_yindao_08`（视觉特效，非交互中心） | `huangjincheng.osm` 3076 三角网格（与 2013 1680 三角不同） | **原服坐标未取得**（客户端通过 `0e/0b thronePosX/Z` 接收服务端下发值） |
| 红方王座 | `dx_003_wangzuoR`: `(66.122, 19.452, -43.564)` | `scene_daluandou_yindao_07`（仅特效） | 同上 | **原服坐标未取得**（由 `0e/0b` 下发） |
| 蓝方牢房 | `cj_003_dilao`: `(-34.465, 7.949, -9.028)` | `scene_daluandou_yindao_05`（红公主在蓝牢） | 同上 | **原服坐标未取得**（由 `0e/0b prisonPosX/Z` 下发） |
| 红方牢房 | `cj_003_dilao_R`: `(36.784, 7.949, -8.652)` | `scene_daluandou_yindao_06`（蓝公主在红牢） | 同上 | **原服坐标未取得**（由 `0e/0b` 下发） |
| 密道 1~4 号线 | `dx_003_chuansong*` 静态洞口实体（8 个） | `huangjincheng.shapes` `chuansong_line1..4` | — | 2022 日志实证 2 号线终点 `(21.549454, 10.646045, 43.259460)` 误差 `<1e-6`；2024 日志实证 3 号线进道前含状态 `508` |
| 哨塔 / 职业建筑 / 树与矿堆 | **OSM 中无任何对应实体或模型**（仅有静态装饰楼梯 `dx_003_tashaolouti`） | 无 | — | **未取得（不可编入原版基准）**；客户端全部通过服务端 `04/05 S2C_AddScenePKNpcCommand` 动态生成 |

- **完整端到端时序链（2022/2024 历史日志 + 3.19 PDB 交叉验证）**：
  1. **开局加载**：准备房（`201 ready_leyuan.osm` 或 `202 ready2_leyuan.osm`）房主发 `C2S 0e/17 RequestStartPK` → 服务端校验全员准备并广播 `S2C 0e/33 S2C_LoadRoomCommand(mapID=3, allUserNum, maxUserNum, loadingUserNum, canCancel)`（客户端一次处理打印 `Reverse:0` 与 `Reverse:1` 两条日志）+ `0e/35 AddRoomLoadUser` → 客户端加载 `huangjincheng.osm` 后回发 `C2S 0e/37 LoadRoomComplete(mapID=3)`。
  2. **进图与场景同步**：全员完成加载后，服务端下发：
     - `04/14 S2C_IntoSceneCommand(mapID=3, sceneType, initTimeInMsec, pkMode=1)`（14B）；
     - `0e/2c S2C_AddRoomSavePrincessUserCommand`（135B/人，填入红/蓝阵营、职业、击杀/死亡/积分）；
     - `04/01 S2C_AddScenePKUserCommand`（39B/人，注意引擎 `+0x1e6` 会对线上传入的 `posY` 加 `1.5`）；
     - `04/24 S2C_SendUserSceneEquipDataCommand`（各玩家穿戴时装外观）；
     - `04/05 S2C_AddScenePKNpcCommand`（34B/个，生成红蓝公主 `13000` 及职业建筑/哨塔/树矿，含 `curHP/maxHP`）；
     - `0e/0b S2C_SendPKCampDataUserCommand`（35B：本方 `campType`、木/矿、红蓝积分、王座与牢房 X/Z）；
     - `0e/56 S2C_SendPrincessDataCommand`（24B：双公主状态/进度/保护倒计时）；
     - `04/70 S2C_SendRunningSceneUserDataCommand`（逃跑保护结束时间戳，4 份历史日志均显示剩余 19 秒）+ `04/35 S2C_SendWarSceneDataCommand(endWarTimeInSec, waitStartPKTimeInSec)`；
     - `02/0d S2C_NotifyCompleteLoadSceneDataCommand(1)` → 客户端回发 `C2S 04/1a CompleteIntoScene`。
  3. **战中核心闭环**：
     - 移动/跳跃/转向：`04/03 (30B) → 04/04 (33B)`、`04/2c (33B) → 04/2d (36B)`、`04/08 (22B) → 04/09 (26B)`、`04/47 (3B) → 04/48 (7B)`（3.19 坐标编码为 `int16 + uint8/255`）。
     - 攻击与技能：`C2S 08/01`（**18B 头，含 `userPosY`**）→ 服务端判定命中/护盾/伤害/状态 → `08/02`/`08/22` + `07/02`/`09/00` 血量 + `08/12` Buff（如 2024 日志实证黑暗祭祀吸血配对 `345`/`505`）+ `08/29..2c` 战士举盾。
     - 搬运公主与建筑资源：`04/10` 抱起 → `04/1f` 挂接 → `0e/09` 公主 HUD 更新 → `04/3d/3e` 放下或 `04/11/13` 抛掷；资源交纳更新 `0e/0c`/`0e/0d`；击杀触发 `04/15` + `04/4d` + `08/0c` 复活选项。
  4. **结算与返房**：
     - 达成胜利条件（救回己方公主守王座倒计时完成，或到达 `endWarTimeInSec`）→ 服务端广播 `0e/30 S2C_NotifyWarResultCommand(winCamp)` + 每人 `0e/3b S2C_NotifyWarAwardCommand(68B: baseExp/extraExp/baseMoney/extraMoney/kill/killed/curExp/oldLevel/newLevel/elo/blueStone)` + `0e/3c..3e` 战后抢宝箱（玩家开启发 `04/52`）→ 写入 SQLite 经验/等级/星星/战绩/ELO → 发送 `0e/2a` + `04/14 (201/202)` + `0e/55 NotifyReturnPrepareScene` 返回准备房（2024 日志 L13822→L14751、L20561→L21293 完整印证）。

---

## 补充专题 A：VIP 四维完整拆分（展示 / 等级成长 / 有效期 / 实际特权）

| 维度 | 客户端文件与表依据 | 网络协议 | 重登保留 | 缺口/未确认项 |
|---|---|---|---|---|
| **1. 展示** | `vip.lua:304-346`、`VipLevel.tbl32`（`showVipInChat`, `colorfulChat`, `OnLineSound`, `vipDefaultPaopao`）、`RoomUserData` (+67 `vipLevel`, +68 `vipType`) | `07/49`（全量VIP数据）、`07/4d`（VIP类型）、聊天 `05/05` 携带 `vipLevel` | 是（SQLite） | 蓝钻 `07/7b` 与站内 VIP 独立展示 |
| **2. 等级与成长值** | `VipLevel.tbl32` 5 档阈值：`Lv1=3000, Lv2=13000, Lv3=36000, Lv4=50000, Lv5=200000`；`VipType.tbl32` 每日成长值：`Type1=+10/天, Type2=+15/天` | `07/4a S2C_SendVipLevelCommand(grow, level, isVip, growType)`、`07/63` | 是（每日按在线/有效期累加） | 过期后每日掉成长值速率在表中未明文标注（`GAP-0014`） |
| **3. 有效期** | `vip.lua:306` 解析 `m_VipEndTimeStr`；`EngineCore.dll 0x1005d210 OnVipOverTimeMessageBox` | `07/48` 开通、`07/4b` 下发到期秒级时间戳、`07/4c` **被动到期提醒** | 是 | 过期零点实时失效还是重登失效需服务端统一按 UTC+8 定时检测 |
| **4. 实际特权** | `VipLevel.tbl32` 实测字段：`vipPackageGridNum=25`、战后经验 `+10%~+50%`、`noRunOffPunish=1`、`superRoom=1`、战后多开宝箱 `+1~+2`、蛋糕房挂机经验加成 `1000~5000`、额外天赋点 `+0~+2`、好友/黑名单上限 `+5~+50`、每日礼包 `2008;2018` | `06/1f` (`vipPackageCapacity`)、`07/a1`（每日VIP领奖状态）、`0e/3b` (`isVip`)、`0e/3d` (`boxNumLimit`) | 是 | `superRoom=1` 在大厅排序与房标特权具体权重未见原服实现（`GAP-0014`） |

---

## 补充专题 B：4 条无按钮被动/定时流程链

1. **邮件到账红点**：外部触发（玩家寄信/系统发奖/商城赠送）→ 服务端写邮件库并向在线收件人推送 `12/08 S2C_NotifyNewMailCommand(newMailNum)` → `ParaseMailCommand (0x100645b0)` 更新未读红点 → 玩家点击打开才发 `12/09` 拉取 `12/06 MailTitleList`。重登后登录态需主动推一次 `12/08`。
2. **好友状态变化**：好友登录/断线/进房 → 服务端遍历在线好友推送 `0d/25 S2C_NotifyFriendOnlineCommand(charID, isOnline)` → `ParseRelationCommand (0x100646a0)` 刷新好友栏在线态并触发上限/上线音效（VIP `OnLineSound`）。
3. **VIP 与道具到期**：服务端定时器巡检 `vipEndTimeInSec` 与背包 `overdueTimeInSec` → 到期推送 `07/4c S2C_NotifyVipOverdueCommand(leftDays)`（弹 `OnVipOverTimeMessageBox`）与 `06/2a S2C_SetOverdueCommand(serialID[])`（背包标红禁用）。
4. **掉线重连与离线保护**：客户端网络断开（2022 日志 `16:33:44 10060`）→ 服务端若处于战局且在保护窗口内向同房广播 `0e/39 S2C_NotifyUserOfflineProtectCommand(charID)` 并保留席位；客户端重连完成 `01/01→02/01→03/06` 后服务端下发 `02/14` + `0e/3a` 并直接走 `0e/33` 重新加载当前战局（2022 日志 `16:33:59` 实证重进黄金城并正常进入 `16:34:17` 结算）。
