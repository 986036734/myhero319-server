# 剩余 28 条未归类 3.19 指令清单与 P0/P1 相关性深查

> 说明：交付物 ② 将 697 / 725 条指令归入 36 个功能单元，本清单补全剩余 **28 条**（`697 + 28 = 725`，100% 闭环）。按指示**仅深查可能影响 P0/P1 的 11 条 + 永久禁用的 3 条真钱充值指令**，其余 14 条仅留作索引待 P2/P4/P5/P6 处理。

| 指令 | 方向 | 基础长度 | 协议名 | P0/P1 相关性 | 核查深度 | 结论与处理原则 |
|---|---|---:|---|---|---|---|
| `01/0c` | S2C | 8 | `S2C_SendZoneListDataCommand` | P1可选(登录选服) | 已查结构体 | LoginServer大区列表下发(lastSelectZoneID+变长区服数据)；当前本地单区由ServerList.html+01/09满足，P1多区扩展时按需补查Handler |
| `01/0d` | S2C | 6 | `S2C_StartLoginWaitCommand` | P1可选(登录排队) | 已查结构体 | LoginServer开始排队通知；本机及<100人怀旧服无排队场景，P0/P1不阻塞 |
| `01/0e` | S2C | 6 | `S2C_FreshLoginQueueDataCommand` | P1可选(登录排队) | 已查结构体 | LoginServer排队进度刷新；同01/0d，P0/P1不阻塞 |
| `04/8b` | S2C | 12 | `S2C_NotifyShowDirectSignCommand` | P4/P5(战斗指引) | 仅建索引 | 场景方向指引箭头提示(posX/posZ/facing/type)，不影响P0/P1 |
| `06/15` | S2C | 4 | `RefreshItemCold` | P2/P4(道具冷却) | 仅建索引 | 物品冷却时间刷新(RefreshItemCold)，不影响P0/P1 |
| `07/0b` | S2C | 2 | `S2C_SendPKStateDataCommand` | P4(战斗HP同步) | 已查MAP符号 | EngineCore.map实证绑定SceneObjectDataManager::HandleHpData(1033d8c0)，实为战斗HP同步，非P0/P1大厅阻塞 |
| `07/3f` | C2S | 4 | `C2S_RequestChallengeProfessionCommand` | P5/P6(职业挑战) | 仅建索引 | 请求职业挑战模式(professionID/Level)，不影响P0/P1 |
| `07/40` | S2C | 9 | `S2C_ChallengeProfessionSuccessCommand` | P5/P6(职业挑战) | 仅建索引 | 职业挑战通关通知，不影响P0/P1 |
| `07/42` | S2C | 6 | `S2C_SendCreamNumCommand` | P5(蛋糕模式) | 仅建索引 | 奶油数量同步(creamNum)，属蛋糕模式，不影响P0/P1 |
| `07/44` | S2C | 3 | `S2C_SendUserMapListCommand` | P1关注(用户解锁图) | 已查结构体 | S2C_SendUserMapListCommand(uint8 num + uint16[] mapList)；若客户端依此过滤建房可选图，P1需核验是否必须下发 |
| `07/6f` | S2C | 5 | `S2C_SendProfessionChallengeDataCommand` | P5/P6(职业挑战) | 仅建索引 | 职业挑战列表与次数同步，不影响P0/P1 |
| `07/70` | S2C | 4 | `S2C_SendLeftProfessionChallengeTimesCommand` | P5/P6(职业挑战) | 仅建索引 | 职业挑战剩余次数同步，不影响P0/P1 |
| `07/7d` | S2C | 16 | `S2C_NotifyUserTargetResultCommand` | P5/P6(目标奖励) | 仅建索引 | 用户目标星级奖励通知，不影响P0/P1 |
| `07/83` | S2C | 11 | `S2C_SendMonsterChallengeDataCommand` | P5/P6(怪物挑战) | 仅建索引 | 怪物挑战次数与难度数据同步，不影响P0/P1 |
| `07/84` | S2C | 4 | `S2C_SendMonsterChallengeDifficultyCommand` | P5/P6(怪物挑战) | 仅建索引 | 怪物挑战难度同步，不影响P0/P1 |
| `07/85` | S2C | 10 | `S2C_SendLeftMonsterChallengeTimesCommand` | P5/P6(怪物挑战) | 仅建索引 | 怪物挑战剩余次数同步，不影响P0/P1 |
| `07/8d` | S2C | 6 | `S2C_CompleteRestCommand` | P5/P6(休息室) | 仅建索引 | 休息室经验结算(restExpSum)，不影响P0/P1 |
| `07/a5` | S2C | 3 | `S2C_SendFirstChallengeUserWinCommand` | P5/P6(首胜奖励) | 仅建索引 | 首次挑战玩家胜利领奖标志，不影响P0/P1 |
| `0e/1e` | C2S | 2 | `C2S_RequestSetItemCommand` | P1可选(房间设置) | 已查结构体 | C2S_RequestSetItemCommand(2B)；准备房切换道具开关选项，P1核对房主改设置链路时一并检查 |
| `0e/58` | C2S | 2 | `C2S_RequestOpenPackageCommand` | P1可选(准备房背包) | 已查结构体 | C2S_RequestOpenPackageCommand(2B)；准备房内打开背包状态上报，P1可回发0e/59广播 |
| `0e/59` | S2C | 6 | `S2C_SendUserOpenPackageCommand` | P1可选(准备房背包) | 已查结构体 | S2C_SendUserOpenPackageCommand(charID)；与0e/58配对 |
| `0e/5e` | C2S | 2 | `C2S_RequestClosePackageCommand` | P1可选(准备房背包) | 已查结构体 | C2S_RequestClosePackageCommand(2B)；准备房内关闭背包状态上报，P1可回发0e/5f广播 |
| `0e/5f` | S2C | 6 | `S2C_SendUserClosePackageCommand` | P1可选(准备房背包) | 已查结构体 | S2C_SendUserClosePackageCommand(charID)；与0e/5e配对 |
| `0e/67` | S2C | 8 | `S2C_SendRoomUserStateDataCommand` | P5(蛋糕房状态) | 已查MAP符号 | EngineCore.map实证绑定CakeRoomManager::HandlePlayerData(100c1640)，属Mode 4蛋糕房，非P0/P1阻塞 |
| `0e/75` | S2C | 6 | `S2C_ChallengeOrderInToRoomCommand` | P5/P6(挑战进房) | 仅建索引 | 挑战指令进入指定房间(roomID)，不影响P0/P1 |
| `18/25` | S2C | 3 | `S2C_NotifyChargeStepCommand` | 永久禁用(真钱充值) | 已查结构体 | S2C_NotifyChargeStepCommand(step)；真实充值引导步骤，免费怀旧服永久禁用 |
| `1a/01` | C2S | 6 | `C2S_RequestChargeCommand` | 永久禁用(真钱充值) | 已查结构体 | C2S_RequestChargeCommand(money)；真实充值请求，服务端P0协议层永久拦截丢弃 |
| `1a/02` | S2C | 5 | `S2C_SendBuyGoodsDataCommand` | 永久禁用(真钱充值) | 已查结构体 | S2C_SendBuyGoodsDataCommand(QQ Pay)；对应QQ.proto，服务端永久禁用 |
