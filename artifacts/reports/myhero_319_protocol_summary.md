# 疯狂勇士 3.19 全量协议字典（EngineCore.pdb + EngineCore.dll 逆向提取）

- 共提取指令结构体：**725**（已精确定位 `(family/subcmd)`：**725**）
- 共提取内嵌 Protobuf 定义：**11** 份（保存于 `artifacts/reports/myhero_319_protos/`）

## 1. 内嵌 Protobuf 定义清单

| 文件 | 包名 | 消息列表 |
|---|---|---|
| `NetCommand/Proto/ItemAttribute.proto` | `command.item` | `ItemAttribute, UseItemData` |
| `NetCommand/Proto/Activity.proto` | `command.activity` | `RewardItem, ActivityReward, ActivityListBaseData, ActivityListData, AllActivtyData, ChargeSumRewardData, ChargeOneTimeRewardData, ActivityBaseData, ActivityDetailData` |
| `NetCommand/Proto/UserData.proto` | `command.userdata` | `SkillData, AllSkillBinaryData, AllItemData, ItemData, BoxData, LotteryGridData, LotteryAllGridData, PassiveSkillSeriaData, PassiveSkillPlan, PassiveSkillBinary, EquipPackageData, WatchedUserData, FirstSequenceWatchData, RoomBaseUserData, DailyItemData, UserDailyData, ClientSysInfo, FuctionUsedFlag, FuctionUseData, CommonEloGroupData, CommonMatchUserData, RankMatchUserData, SignRewardDayList` |
| `NetCommand/Proto/RelationData.proto` | `command.relation` | `RequestReportUserData` |
| `NetCommand/Proto/Mail.proto` | `command.mail` | `MailTitle, MailTitleList, AllItemData, MailDetail, Suggestion` |
| `NetCommand/Proto/QQ.proto` | `command.qq` | `BuyGoodsData` |
| `NetCommand/Proto/Item.proto` | `command.item` | `BuyItemData, ShopItemData` |
| `NetCommand/Proto/SystemConfig.proto` | `command.userdata` | `SystemConfig_Audio, SystemConfig_Video, SystemConfig_Function, SystemCustomKeySettingData, SystemCustomKeySetting, ChatMotionAccelKeySetting, SystemConfig` |
| `NetCommand/Proto/Club.proto` | `command.club` | `ClubDetailData, SelfClubData, ClubSkillData, ClubSkillDataList` |
| `NetCommand/Proto/Quest.proto` | `command.quest` | `LevelRewardData, ElementBaseData, RewardItem, RewardData, QuestPriceData, QuestBaseData, ElementData, QuestData, AllQuestData, WeekQuestData` |
| `NetCommand/Proto/LoginData.proto` | `command.login` | `CharacterData, AccountData` |

## 2. 全量 `(family/subcmd)` 指令总表

### Family `0x00` (NetTickCommand) — 3 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `00/01` | S2C | `ServerTick` | 2 | 否 |  |
| `00/02` | C2S | `ClientTick` | 2 | 否 |  |
| `00/03` | S2C | `SyncTimeCommand` | 14 | 否 | +2:currTimeInMsec(uint64), +10:pingTimeInMsec(uint32) |

### Family `0x01` (PlatformCommand) — 10 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `01/01` | C2S | `C2S_RequestLoginCommand` | 90 | 否 | +2:loginData(command::platform::LoginData) |
| `01/02` | S2C | `S2C_NotifyLoginErrorCommand` | 3 | 否 | +2:returnCode(uint8) |
| `01/03` | S2C | `S2C_NotifyConnectGateway` | 116 | 否 | +2:gatewayPort(uint16), +4:gatewayIP(char[64]), +68:accountName(char[48]) |
| `01/04` | C2S | `C2S_RequestStartLoginCommand` | 12 | 是 | +2:platformVersion(uint32), +6:game(uint16), +8:zone(uint16), +10:num(uint16), +12:data(char[0]) |
| `01/0a` | S2C | `S2C_SendZoneListCommand` | 4 | 是 | +2:num(uint16), +4:zoneList(command::platform::ZoneStateData[0]) |
| `01/0b` | C2S | `C2S_RequestLoginPlatformCommand` | 10 | 是 | +2:platformVersion(uint32), +6:num(uint32), +10:data(char[0]) |
| `01/0c` | S2C | `S2C_SendZoneListDataCommand` | 8 | 是 | +2:lastSelectZoneID(uint16), +4:num(uint32), +8:data(char[0]) |
| `01/0d` | S2C | `S2C_StartLoginWaitCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `01/0e` | S2C | `S2C_FreshLoginQueueDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `01/0f` | S2C | `S2C_SendZoneClientResourceDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |

### Family `0x02` (LoginCommand) — 18 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `02/01` | C2S | `RequstGatewayLogin` | 54 | 否 | +2:versionDataArray(uint8[3]), +5:versionType(uint8), +2:versionNum(uint32), +6:accountName(char[48]) |
| `02/02` | S2C | `ReturnGatewayLoginError` | 3 | 否 | +2:errorCode(uint8) |
| `02/03` | S2C | `ReturnGatewayLoginOK` | 10 | 否 | +2:currTimeInMsec(uint64) |
| `02/04` | C2S | `RequestIntoSquareCommand` | 2 | 否 |  |
| `02/05` | S2C | `IntoSquareCommand` | 3 | 否 | +2:needLoadSquare(bool) |
| `02/06` | C2S | `RequestIntoHallCommand` | 2 | 否 |  |
| `02/07` | S2C | `IntoHallCommand` | 3 | 否 | +2:needIntoRoomList(bool) |
| `02/08` | C2S | `C2S_RequestLogoutCommand` | 2 | 否 |  |
| `02/09` | C2S | `C2S_RequestTimeCommand` | 2 | 否 |  |
| `02/0a` | S2C | `S2C_SendTimeCommand` | 14 | 否 | +2:currTimeInMsec(uint64), +10:pingTimeInMsec(uint32) |
| `02/0d` | S2C | `S2C_NotifyCompleteLoadSceneDataCommand` | 3 | 否 | +2:loadDataType(uint8) |
| `02/0e` | C2S | `C2S_NotifyClientTickTimeoutCommand` | 2 | 否 |  |
| `02/0f` | S2C | `S2C_NotifyUserLogoutCommand` | 3 | 否 | +2:logoutSourceType(uint8) |
| `02/10` | S2C | `S2C_SendAccountDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `02/13` | C2S | `C2S_NotifyOutGuideStepCommand` | 3 | 否 | +2:outGuideType(uint8) |
| `02/14` | S2C | `S2C_SetNeedOfflineProtectCommand` | 3 | 否 | +2:needOfflineProtect(bool) |
| `02/15` | C2S | `C2S_RequestIntoCommonMatchCommand` | 2 | 否 |  |
| `02/17` | S2C | `S2C_IntoCommonMatchCommand` | 2 | 否 |  |

### Family `0x03` (CharacterCommand) — 9 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `03/01` | S2C | `ReturnCharacterList` | 3 | 是 | +2:num(uint8), +3:data(command::character::CharacterInfo[0]) |
| `03/02` | C2S | `RequestCreateCharacter` | 3 | 否 | +2:sex(uint8) |
| `03/03` | S2C | `ReturnCreateCharacter` | 3 | 否 | +2:code(uint8) |
| `03/04` | C2S | `RequestDeleteCharacter` | 6 | 否 | +2:charID(uint32) |
| `03/05` | S2C | `ReturnDeleteCharacterError` | 3 | 否 | +2:errorCode(uint8) |
| `03/06` | C2S | `SelectCharacter` | 6 | 否 | +2:charID(uint32) |
| `03/07` | S2C | `ServerLoginStep` | 3 | 否 | +2:step(uint8) |
| `03/0a` | C2S | `RequesetCharacterList` | 2 | 否 |  |
| `03/0b` | S2C | `S2C_ReturnCharacterListCommand` | 3 | 是 | +2:num(uint8), +3:data(command::character::CharacterInfo[0]) |

### Family `0x04` (SceneCommand) — 150 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `04/01` | S2C | `S2C_AddScenePKUserCommand` | 39 | 否 | +2:baseData(command::scene::PKUserSceneBaseData) |
| `04/02` | S2C | `S2C_RemoveSceneUserCommand` | 7 | 否 | +2:charID(uint32), +6:removeType(uint8) |
| `04/03` | C2S | `C2S_RequestMoveUserCommand` | 30 | 否 | +2:srcPosX(command::scene::Coordinate), +5:srcPosY(command::scene::Coordinate), +8:srcPosZ(command::scene::Coordinate), +11:x(command::scene::Coordinate), +14:y(command::scene::Coordinate), +17:z(command::scene::Coordinate), +20:facing(command::scene::ObjAngle), +21:requestTimeInMsec(uint64) ... (+1) |
| `04/04` | S2C | `S2C_NotifyUserMoveCommand` | 33 | 否 | +2:charID(uint32), +6:srcPosX(command::scene::Coordinate), +9:srcPosY(command::scene::Coordinate), +12:srcPosZ(command::scene::Coordinate), +15:x(command::scene::Coordinate), +18:y(command::scene::Coordinate), +21:z(command::scene::Coordinate), +24:facing(command::scene::ObjAngle) ... (+1) |
| `04/05` | S2C | `S2C_AddScenePKNpcCommand` | 34 | 否 | +2:baseData(command::scene::PKNpcSceneBaseData) |
| `04/06` | S2C | `S2C_RemoveNpcCommand` | 7 | 否 | +2:npcID(uint32), +6:removeType(uint8) |
| `04/07` | S2C | `S2C_NotifyNpcMoveCommand` | 32 | 否 | +2:npcID(uint32), +6:srcPosX(command::scene::Coordinate), +9:srcPosY(command::scene::Coordinate), +12:srcPosZ(command::scene::Coordinate), +15:x(command::scene::Coordinate), +18:y(command::scene::Coordinate), +21:z(command::scene::Coordinate), +24:requestTimeInMsec(uint64) |
| `04/08` | C2S | `C2S_RequestUserJumpCommand` | 22 | 否 | +2:posX(float32), +6:posZ(float32), +10:posY(float32), +14:requestTimeInMsec(uint64) |
| `04/09` | S2C | `S2C_NotifyUserJumpCommand` | 26 | 否 | +2:charID(uint32), +6:posX(float32), +10:posZ(float32), +14:posY(float32), +18:requestTimeInMsec(uint64) |
| `04/0b` | S2C | `S2C_NotifyEndUserJumpCommand` | 22 | 否 | +2:charID(uint32), +6:posX(float32), +10:posZ(float32), +14:requestTimeInMsec(uint64) |
| `04/0c` | S2C | `S2C_NotifyEndUserLockUserCommand` | 14 | 否 | +2:charID(uint32), +6:targetType(uint32), +10:targetID(uint32) |
| `04/0d` | C2S | `C2S_RequestUserLockUserCommand` | 10 | 否 | +2:targetType(uint32), +6:targetID(uint32) |
| `04/0e` | C2S | `C2S_RequestUserUnLockUserCommand` | 2 | 否 |  |
| `04/0f` | S2C | `S2C_NotifyUserUnLockUserCommand` | 6 | 否 | +2:charID(uint32) |
| `04/10` | C2S | `C2S_RequestCarryObjUserCommand` | 7 | 否 | +2:targetID(uint32), +6:targetType(uint8) |
| `04/11` | C2S | `C2S_RequestStartThrowObjCommand` | 22 | 否 | +2:dirPosX(float32), +6:dirPosZ(float32), +10:userPosX(float32), +14:userPosY(float32), +18:userPosZ(float32) |
| `04/12` | S2C | `S2C_NotifyThrowObjCommand` | 31 | 否 | +2:charID(uint32), +6:dirPosX(float32), +10:dirPosZ(float32), +14:userPosX(float32), +18:userPosY(float32), +22:userPosZ(float32), +26:destObjType(uint8), +27:destObjID(uint32) |
| `04/13` | C2S | `C2S_RequestThrowObjEndCommand` | 20 | 否 | +2:objType(uint8), +3:objID(uint32), +7:destPosX(float32), +11:destPosZ(float32), +15:destObjType(uint8), +16:destObjID(uint32) |
| `04/14` | S2C | `S2C_IntoSceneCommand` | 14 | 否 | +2:mapID(uint16), +4:sceneType(uint8), +5:initTimeInMsec(uint64), +13:pkMode(uint8) |
| `04/15` | S2C | `S2C_NotifyUserDieCommand` | 8 | 否 | +2:charID(uint32), +6:autoReliveTimeInSec(uint16) |
| `04/17` | S2C | `S2C_RequestMoveFailCommand` | 10 | 否 | +2:x(float32), +6:z(float32) |
| `04/18` | S2C | `S2C_AddSceneItemCommand` | 19 | 否 | +2:baseData(command::scene::SceneItemCommonData) |
| `04/19` | S2C | `S2C_RemoveSceneItemCommand` | 7 | 否 | +2:itemID(uint32), +6:removeType(uint8) |
| `04/1a` | C2S | `C2S_CompleteIntoSceneCommand` | 2 | 否 |  |
| `04/1c` | S2C | `S2C_NotifyUserReliveCommand` | 6 | 否 | +2:charID(uint32) |
| `04/1d` | C2S | `C2S_RequestIntoTowerCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/1f` | S2C | `S2C_SetCarryObjCommand` | 14 | 否 | +2:charID(uint32), +6:carryObjData(command::scene::CarryObjData) |
| `04/20` | S2C | `S2C_ClearCarryObjCommand` | 6 | 否 | +2:charID(uint32) |
| `04/21` | S2C | `S2C_NotifyFreshUserPosCommand` | 14 | 否 | +2:charID(uint32), +6:posX(float32), +10:posZ(float32) |
| `04/22` | S2C | `S2C_NotifyFreshNpcPosCommand` | 14 | 否 | +2:npcID(uint32), +6:posX(float32), +10:posZ(float32) |
| `04/23` | S2C | `S2C_NotifyFreshSceneItemPosCommand` | 14 | 否 | +2:itemID(uint32), +6:posX(float32), +10:posZ(float32) |
| `04/24` | S2C | `S2C_SendUserSceneEquipDataCommand` | 7 | 否 | +2:charID(uint32), +6:sceneEquipData(command::scene::UserSceneEquipData) |
| `04/25` | C2S | `C2S_RequestJumpFromSmallSpringCommand` | 6 | 否 | +2:smallSpringNpcID(uint32) |
| `04/26` | C2S | `C2S_RequestCompressBigSpringCommand` | 6 | 否 | +2:bigSpringNpcID(uint32) |
| `04/28` | S2C | `S2C_NotifyUserJumpWithHeightCommand` | 18 | 否 | +2:charID(uint32), +6:height(float32), +10:posX(float32), +14:posZ(float32) |
| `04/29` | S2C | `S2C_NotifyIntoSecretPassageCommand` | 9 | 是 | +2:secretPassageTimeInSec(uint32), +6:showPlayerInPassage(uint8), +7:num(uint16), +9:secretPassageLineName(char[0]) |
| `04/2a` | S2C | `S2C_NotifyLeaveSecretPassageCommand` | 9 | 否 | +2:objType(uint8), +3:objID(uint32), +7:leaveSecretPassageEffectID(uint16) |
| `04/2b` | C2S | `C2S_RequestTriggerNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/2c` | C2S | `C2S_RequestJumpMoveCommand` | 33 | 否 | +2:srcPosX(command::scene::Coordinate), +5:srcPosY(command::scene::Coordinate), +8:srcPosZ(command::scene::Coordinate), +11:srcVerticalSpeed(command::scene::Coordinate), +14:dstPosX(command::scene::Coordinate), +17:dstPosY(command::scene::Coordinate), +20:dstPosZ(command::scene::Coordinate), +23:facing(command::scene::ObjAngle) ... (+2) |
| `04/2d` | S2C | `S2C_NotifyJumpMoveCommand` | 36 | 否 | +2:charID(uint32), +6:srcPosX(command::scene::Coordinate), +9:srcPosY(command::scene::Coordinate), +12:srcPosZ(command::scene::Coordinate), +15:srcVerticalSpeed(command::scene::Coordinate), +18:dstPosX(command::scene::Coordinate), +21:dstPosY(command::scene::Coordinate), +24:dstPosZ(command::scene::Coordinate) ... (+2) |
| `04/2e` | S2C | `S2C_FailCarryObjUserCommand` | 7 | 否 | +2:targetID(uint32), +6:targetType(uint8) |
| `04/2f` | S2C | `S2C_FreshConstructDegreeCommand` | 10 | 否 | +2:npcID(uint32), +6:currConstructDegree(uint16), +8:fullConstructDegree(uint16) |
| `04/30` | S2C | `S2C_NotifyNpcDieCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/31` | S2C | `S2C_NotifyItemCreateCommand` | 12 | 否 | +2:sceneItemID(uint32), +6:srcID(uint32), +10:srcType(uint8), +11:createType(uint8) |
| `04/32` | S2C | `S2C_FreshBuildingOccupyStateCommand` | 16 | 否 | +2:npcID(uint32), +6:curCamp(uint8), +7:buildingOccupyState(uint8), +8:currOccupyTimePercent(float32), +12:occupyTimeChangeSpeed(float32) |
| `04/33` | S2C | `S2C_SendAssistBuildingDataCommand` | 10 | 否 | +2:npcID(uint32), +6:needWoodsNum(uint16), +8:needMineralNum(uint16) |
| `04/34` | S2C | `S2C_SendProfessionBuildingDataCommand` | 10 | 否 | +2:npcID(uint32), +6:needWoodsNum(uint16), +8:needMineralNum(uint16) |
| `04/35` | S2C | `S2C_SendWarSceneDataCommand` | 10 | 否 | +2:endWarTimeInSec(uint32), +6:waitStartPKTimeInSec(uint32) |
| `04/36` | S2C | `S2C_SendFreePKSceneDataCommand` | 14 | 否 | +2:scoreRate(float32), +6:endWarTimeInSec(uint32), +10:waitStartPKTimeInSec(uint32) |
| `04/38` | S2C | `S2C_SetChargeSkillStateData` | 16 | 否 | +2:objID(uint32), +6:objType(uint32), +10:data(command::scene::ChargeSkillStateData) |
| `04/39` | S2C | `S2C_SetNpcRotationData` | 16 | 否 | +2:npcID(uint32), +6:data(command::scene::RotationData) |
| `04/3a` | S2C | `S2C_NotifyBigSpringCompressCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/3c` | S2C | `S2C_StartShootFromBigSpringCommand` | 28 | 是 | +2:bigSpringNpcID(uint32), +6:objID(uint32), +10:objType(uint32), +14:flyTimeInMsec(uint32), +18:movePosX(float32), +22:movePosZ(float32), +26:num(uint16), +28:lineName(char[0]) |
| `04/3d` | C2S | `C2S_RequestStartPutDownObjCommand` | 10 | 否 | +2:dirPosX(float32), +6:dirPosZ(float32) |
| `04/3e` | C2S | `C2S_RequestPutDownObjEndCommand` | 19 | 否 | +2:objType(uint8), +3:objID(uint32), +7:destPosX(float32), +11:destPosZ(float32), +15:destNpcID(uint32) |
| `04/3f` | S2C | `S2C_NotifyPutDownObjCommand` | 14 | 否 | +2:charID(uint32), +6:dirPosX(float32), +10:dirPosZ(float32) |
| `04/40` | S2C | `S2C_SetIsBuiltCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/41` | C2S | `C2S_CollideNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/42` | C2S | `C2S_RequestStartHelpCarryCommand` | 6 | 否 | +2:userID(uint32) |
| `04/43` | C2S | `C2S_RequestEndHelpCarryCommand` | 2 | 否 |  |
| `04/45` | S2C | `S2C_EndShootFromBigSpringCommand` | 9 | 是 | +2:objType(uint8), +3:objID(uint32), +7:num(uint16), +9:lineName(char[0]) |
| `04/47` | C2S | `C2S_RequestUserTurnCommand` | 3 | 否 | +2:angle(command::scene::ObjAngle) |
| `04/48` | S2C | `S2C_NotifyUserTurnCommand` | 7 | 否 | +2:charID(uint32), +6:angle(command::scene::ObjAngle) |
| `04/4b` | S2C | `S2C_NotifyFirstBloodCommand` | 6 | 否 | +2:userID(uint32) |
| `04/4c` | S2C | `S2C_FreshKillDataCommand` | 4 | 否 | +2:killNum(uint16) |
| `04/4d` | S2C | `S2C_FreshKillDataToAllCommand` | 15 | 否 | +2:attackerID(uint32), +6:defencerID(uint32), +10:killType(uint8), +11:skillID(uint32) |
| `04/50` | C2S | `C2S_RequestNpcPosCommand` | 54 | 否 | +2:npcID(uint32), +6:posX(float32), +10:posZ(float32), +14:objData(command::scene::ObjMoveData) |
| `04/51` | C2S | `C2S_RequestSceneItemPosCommand` | 54 | 否 | +2:itemID(uint32), +6:posX(float32), +10:posZ(float32), +14:objData(command::scene::ObjMoveData) |
| `04/52` | S2C | `S2C_NotifyUserOpenWarEndBox` | 6 | 否 | +2:charID(uint32) |
| `04/53` | S2C | `S2C_SendFreePKScoreRateCommand` | 7 | 否 | +2:scoreRate(float32), +6:changeScoreRateTimes(uint8) |
| `04/55` | S2C | `S2C_NotifyUserZombieLevelCommand` | 8 | 否 | +2:charID(uint32), +6:zombieLevel(uint8), +7:oldZombieLevel(uint8) |
| `04/56` | S2C | `S2C_NotifyZombieModeBoutResultCommand` | 7 | 否 | +2:winCamp(uint8), +3:humanCampWinTimes(uint16), +5:zombieCampWinTimes(uint16) |
| `04/57` | S2C | `S2C_NotifyZombieModeBoutStartCommand` | 11 | 否 | +2:startBoutTimeInSec(uint32), +6:endBoutTimeInSec(uint32), +10:nowBoutTimes(uint8) |
| `04/5b` | S2C | `S2C_SendTeamPKSceneDataCommand` | 8 | 否 | +2:redCampLeftLife(uint16), +4:blueCampLeftLife(uint16), +6:maxCampLife(uint16) |
| `04/5d` | S2C | `S2C_NotifyMoveNpcCommand` | 58 | 否 | +2:npcID(uint32), +6:userID(uint32), +10:posX(float32), +14:posZ(float32), +18:objData(command::scene::ObjMoveData) |
| `04/5e` | S2C | `S2C_NotifyMoveSceneItemCommand` | 58 | 否 | +2:itemID(uint32), +6:userID(uint32), +10:posX(float32), +14:posZ(float32), +18:objData(command::scene::ObjMoveData) |
| `04/5f` | C2S | `C2S_RequestTriggerTelescopicBridgeCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/60` | S2C | `S2C_NeedHelpOperationThrowPosCommand` | 11 | 否 | +2:objType(uint8), +3:objID(uint32), +7:operationID(uint32) |
| `04/61` | C2S | `C2S_HelpOperationThrowPosResultCommand` | 19 | 否 | +2:operationID(uint32), +6:destPosX(float32), +10:destPosZ(float32), +14:destObjType(uint8), +15:destObjID(uint32) |
| `04/62` | S2C | `S2C_SendOpenTelescopicBridgeCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/63` | S2C | `S2C_SendCloseTelescopicBridgeCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/64` | C2S | `C2S_RequestObjTriggerNpcCommand` | 11 | 否 | +2:objID(uint32), +6:objType(uint8), +7:npcID(uint32) |
| `04/65` | S2C | `S2C_NotifyBuildingAcceptObjCommand` | 6 | 否 | +2:destNpcID(uint32) |
| `04/66` | S2C | `S2C_NotifyAcceptNpcSuccessCommand` | 10 | 否 | +2:userID(uint32), +6:npcID(uint32) |
| `04/67` | S2C | `S2C_FreshUserGetNpcDataCommand` | 18 | 否 | +2:userID(uint32), +6:exp(uint32), +10:npcNum(uint32), +14:score(uint32) |
| `04/68` | S2C | `S2C_SendGrabGoldSceneDataCommand` | 10 | 否 | +2:endWarTimeInSec(uint32), +6:waitStartPKTimeInSec(uint32) |
| `04/69` | S2C | `S2C_SendChallUserLeftReliveTimesCommand` | 4 | 否 | +2:reliveTimes(uint16) |
| `04/6a` | S2C | `S2C_SendChickenKillNumCommand` | 6 | 否 | +2:killNum(uint16), +4:needNum(uint16) |
| `04/6b` | S2C | `S2C_SendChallengeResultCommand` | 15 | 否 | +2:challengeLevel(uint8), +3:rewardStar(uint32), +7:rewardExp(uint32), +11:rewardBlueStone(uint32) |
| `04/6c` | C2S | `C2S_RequestUserDriftCommand` | 29 | 否 | +2:data(command::scene::UserDriftData) |
| `04/6d` | S2C | `S2C_NotifyUserDriftCommand` | 33 | 否 | +2:charID(uint32), +6:data(command::scene::UserDriftData) |
| `04/6e` | S2C | `S2C_NotifyIntoGhostMode` | 6 | 否 | +2:charID(uint32) |
| `04/6f` | S2C | `S2C_SendFreshMotherZombieCommand` | 6 | 否 | +2:startFreshMotherZombieTimeInSec(uint32) |
| `04/70` | S2C | `S2C_SendRunningSceneUserDataCommand` | 6 | 否 | +2:runOffProtectEndTimeInSec(uint32) |
| `04/71` | S2C | `S2C_SendSceneWinnerParamCommand` | 8 | 否 | +2:winnerParamPercent(uint16), +4:secondParamPercent(uint16), +6:thirdParamPercent(uint16) |
| `04/72` | C2S | `C2S_RequestStartConstructCakeCommand` | 6 | 否 | +2:cakeNpcID(uint32) |
| `04/73` | S2C | `S2C_NotifyInConstructCakeCommand` | 6 | 否 | +2:userID(uint32) |
| `04/74` | C2S | `C2S_RequestEndConstructCakeCommand` | 2 | 否 |  |
| `04/75` | S2C | `S2C_NotifyEndConstructCakeCommand` | 6 | 否 | +2:userID(uint32) |
| `04/76` | S2C | `S2C_FreshBuildingCakeConstructDegreeCommand` | 10 | 否 | +2:npcID(uint32), +6:constructDegree(uint32) |
| `04/77` | S2C | `S2C_SendBuildingCakeDataCommand` | 19 | 否 | +2:npcID(uint32), +6:level(uint8), +7:constructDegree(uint32), +11:updateNeedConstructDegree(uint32), +15:constructExpParam(float32) |
| `04/78` | S2C | `S2C_NotifyConstructBuildingCakeCommand` | 14 | 否 | +2:constructExpSum(uint32), +6:constructCreamSum(uint32), +10:creamNum(uint32) |
| `04/79` | S2C | `S2C_AddUpdateBuildingCakeExpCommand` | 6 | 否 | +2:constructExpSum(uint32) |
| `04/7a` | S2C | `S2C_SendRestSceneDataCommand` | 6 | 否 | +2:maxUserNum(uint32) |
| `04/7b` | S2C | `S2C_SendMoveStoneParamCommand` | 39 | 否 | +2:npcID(uint32), +6:startStillTimeInMsec(uint32), +10:moveTimeInMsec(uint32), +14:endStillTimeInMsec(uint32), +18:moveHigh(float32), +22:lastNotifyTimeInSec(uint32), +26:moveType(uint8), +27:posX(float32) ... (+2) |
| `04/7c` | C2S | `C2S_RequestChangeWatchUserCommand` | 3 | 否 | +2:isPositive(bool) |
| `04/7d` | S2C | `S2C_SendWatchUserDataCommand` | 6 | 否 | +2:otherUserID(uint32) |
| `04/7e` | S2C | `S2C_NotifyOutGhostModeCommand` | 6 | 否 | +2:charID(uint32) |
| `04/7f` | C2S | `C2S_RequestChangeWatchCampCommand` | 3 | 否 | +2:campType(uint8) |
| `04/81` | C2S | `C2S_RequestJumpFromOccupationSpringCommand` | 6 | 否 | +2:npcID(uint32) |
| `04/83` | S2C | `S2C_SendIntoGhostUserListCommand` | 3 | 是 | +2:num(uint8), +3:userIDList(uint32[0]) |
| `04/84` | S2C | `S2C_NotifyChallengeTargetCommand` | 5 | 否 | +2:professionID(uint8), +3:professionLevel(uint8), +4:isFirstTimeChallenge(bool) |
| `04/85` | C2S | `C2S_RequestStartChallengeCommand` | 2 | 否 |  |
| `04/86` | S2C | `S2C_SendChallengeSceneDataCommand` | 26 | 否 | +2:professionBaseID(uint8), +3:professionLevel(uint8), +4:startChallengeTimeInSec(uint32), +8:endChallengeTimeInSec(uint32), +12:killNum(uint32), +16:killedNum(uint32), +20:currChallengeLevel(uint8), +21:maxChallengeLevel(uint8) ... (+1) |
| `04/87` | S2C | `S2C_SendChallengeLevelCommand` | 6 | 否 | +2:challengeLevel(uint32) |
| `04/88` | S2C | `S2C_SendZombieModeSceneDataCommand` | 14 | 否 | +2:endWarTimeInSec(uint32), +6:waitStartPKTimeInSec(uint32), +10:nowBoutTimes(uint8), +11:totalBoutTimes(uint8), +12:humanCampWinTimes(uint8), +13:zombieCampWinTimes(uint8) |
| `04/89` | S2C | `S2C_FreshHelperNumCommand` | 4 | 否 | +2:num(uint16) |
| `04/8a` | S2C | `S2C_SendOpenInWarBoxCommand` | 10 | 否 | +2:npcBaseID(uint32), +6:userID(uint32) |
| `04/8b` | S2C | `S2C_NotifyShowDirectSignCommand` | 12 | 否 | +2:posX(float32), +6:posZ(float32), +10:facing(command::scene::ObjAngle), +11:type(uint8) |
| `04/8d` | S2C | `S2C_FreshMaxHelperNumCommand` | 4 | 否 | +2:num(uint16) |
| `04/8e` | S2C | `S2C_SendBlastTimeCommand` | 18 | 否 | +2:npcID(uint32), +6:userID(uint32), +10:blastTimeInMsec(uint64) |
| `04/8f` | S2C | `S2C_NotifyPauseBlastCountDownCommand` | 10 | 否 | +2:npcID(uint32), +6:userID(uint32) |
| `04/92` | S2C | `S2C_NotifyCampTargetResultCommand` | 13 | 否 | +2:campType(uint8), +3:starLevel(uint8), +4:moneyType(uint8), +5:value(uint32), +9:itemID(uint32) |
| `04/93` | S2C | `S2C_NotifyUserTargetChangeCommand` | 7 | 否 | +2:userID(uint32), +6:newStarLevel(uint8) |
| `04/94` | S2C | `S2C_NotifyFreePKUserAchieveFirstRankCommand` | 6 | 否 | +2:userID(uint32) |
| `04/95` | S2C | `S2C_NotifyRaceModeBoutStartCommand` | 11 | 否 | +2:boutTimes(uint8), +3:startBoutTimeInSec(uint32), +7:endBoutTimeInSec(uint32) |
| `04/96` | S2C | `S2C_NotifyRaceModeBoutEndCommand` | 3 | 否 | +2:boutTimes(uint8) |
| `04/99` | S2C | `S2C_SendRaceSceneDataCommand` | 12 | 否 | +2:endWarTimeInSec(uint32), +6:waitStartPKTimeInSec(uint32), +10:nowBoutTimes(uint8), +11:totalBoutTimes(uint8) |
| `04/9a` | S2C | `S2C_SendAddTeamLifeCommand` | 5 | 否 | +2:campType(uint8), +3:addTeamLifeNum(uint16) |
| `04/9b` | S2C | `S2C_SendRaceModeUserRankCommand` | 3 | 是 | +2:num(uint8), +3:UserRankList(command::scene::UserRankData[0]) |
| `04/9c` | S2C | `S2C_NotifyRaceModeCountDownCommand` | 4 | 否 | +2:countDownTimeInSec(uint16) |
| `04/9e` | S2C | `S2C_NotifyMonstersCommingCommand` | 3 | 否 | +2:wave(uint8) |
| `04/9f` | S2C | `S2C_NotifyBossCommingCommand` | 4 | 否 | +2:bossCommingMessageID(uint16) |
| `04/a0` | S2C | `S2C_SendHaiZeiSceneDataCommand` | 22 | 否 | +2:finishedSneakWaveNum(uint8), +3:sneakWaveNum(uint8), +4:killedBossNum(uint8), +5:bossNum(uint8), +6:currentWave(uint8), +7:waveNum(uint8), +8:waitStartPKTimeInSec(uint32), +12:endWarTimeInSec(uint32) ... (+2) |
| `04/a1` | S2C | `S2C_SendMonsterChallengeResultCommand` | 16 | 否 | +2:succ(bool), +3:score(uint32), +7:addDiamond(uint32), +11:addExp(uint32), +15:timeOver(bool) |
| `04/a2` | S2C | `S2C_FreshHaiZeiSceneDataCommand` | 11 | 否 | +2:finishedSneakWaveNum(uint8), +3:killedBossNum(uint8), +4:currentWave(uint8), +5:nextWaveTimeInSec(uint32), +9:monsterNum(uint16) |
| `04/a3` | S2C | `S2C_FreshZombieUserNumCommand` | 4 | 否 | +2:humanCampUserNum(uint8), +3:zombieCampUserNum(uint8) |
| `04/a4` | S2C | `S2C_NotifyNpcTurnCommand` | 7 | 否 | +2:npcID(uint32), +6:angle(command::scene::ObjAngle) |
| `04/a5` | S2C | `S2C_NotifyTreeIDCommand` | 6 | 否 | +2:npcBaseID(uint32) |
| `04/a6` | S2C | `S2C_NotifyRaceModeCompleteRaceTimesCommand` | 4 | 否 | +2:completeTimes(uint16) |
| `04/a7` | S2C | `S2C_NotifyTrapSwitchOn` | 6 | 否 | +2:npcID(uint32) |
| `04/a8` | S2C | `S2C_NotifyTrapSwitchOff` | 6 | 否 | +2:npcID(uint32) |
| `04/a9` | S2C | `S2C_NotifyLimitSerialKillCommand` | 9 | 否 | +2:userID(uint32), +6:killNum(uint16), +8:ShowKillType(uint8) |
| `04/aa` | S2C | `S2C_StartFlyObjCommand` | 44 | 否 | +2:proxyUserID(uint32), +6:operationID(uint32), +10:skillID(uint16), +12:flySpeed(float32), +16:gravityAccelerationSpeed(float32), +20:startPosX(float32), +24:startPosY(float32), +28:startPosZ(float32) ... (+3) |
| `04/ab` | C2S | `C2S_EndFlyObjProxyCommand` | 23 | 否 | +2:operationID(uint32), +6:collidePosX(float32), +10:collidePosY(float32), +14:collidePosZ(float32), +18:collideSceneObjType(uint8), +19:collideSceneObjID(uint32) |
| `04/ac` | C2S | `C2S_RequestPlayFacialActionCommand` | 4 | 否 | +2:actionID(uint16) |
| `04/ad` | S2C | `S2C_PlayFacialActionCommand` | 8 | 否 | +2:userID(uint32), +6:actionID(uint16) |
| `04/af` | S2C | `S2C_SendGiftModeDataCommand` | 10 | 否 | +2:endWarTimeInSec(uint32), +6:waitStartPKTimeInSec(uint32) |
| `04/b1` | S2C | `S2C_SendPrepareSceneAutoStartTimeCommand` | 6 | 否 | +2:autoStartTimeStamp(uint32) |
| `04/b2` | S2C | `S2C_SendPrepareSceneAutoKickUserTimeCommand` | 6 | 否 | +2:autoKickTimeStamp(uint32) |

### Family `0x05` (ChatCommand) — 11 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `05/01` | S2C | `SystemMessageChatUserCommand` | 6 | 是 | +2:chatColor(uint8), +3:chatPos(uint8), +4:size(uint16), +6:chatInfo(char[0]) |
| `05/02` | S2C | `GMChatUserCommand` | 37 | 否 | +2:channel(uint8), +3:tag(command::chat::GMCommandData) |
| `05/03` | C2S | `RequestBroadcastChatUserCommand` | 5 | 是 | +2:channel(uint8), +3:size(uint16), +5:chatInfo(char[0]) |
| `05/04` | C2S | `RequestUserChatUserCommand` | 36 | 是 | +2:destUserName(char[32]), +34:size(uint16), +36:chatInfo(char[0]) |
| `05/05` | S2C | `BroadcastChatUserCommand` | 44 | 是 | +2:channel(uint8), +3:charID(uint32), +7:senderUserName(char[32]), +39:state(uint8), +40:vipLevel(uint8), +41:blueLevel(uint8), +42:size(uint16), +44:chatInfo(char[0]) |
| `05/06` | S2C | `UserChatToDestUserCommand` | 43 | 是 | +2:charID(uint32), +6:senderUserName(char[32]), +38:state(uint8), +39:vipLevel(uint8), +40:blueLevel(uint8), +41:size(uint16), +43:chatInfo(char[0]) |
| `05/07` | S2C | `SendAllGMUserCommand` | 4 | 是 | +2:size(uint16), +4:data(char[0]) |
| `05/08` | S2C | `S2C_SendSysMessageOnTopCommand` | 10 | 是 | +2:times(uint8), +3:priority(uint8), +4:overdueTimeInSec(uint32), +8:num(uint16), +10:msgInfo(char[0]) |
| `05/09` | S2C | `S2C_SystemMessageUserCommand` | 5 | 是 | +2:channel(uint8), +3:size(uint16), +5:msgInfo(char[0]) |
| `05/0b` | S2C | `UserChatToSenderUserCommand` | 43 | 是 | +2:charID(uint32), +6:destUserName(char[32]), +38:state(uint8), +39:vipLevel(uint8), +40:blueLevel(uint8), +41:size(uint16), +43:chatInfo(char[0]) |
| `05/0d` | S2C | `S2C_SceneObjSystemMessageUserCommand` | 9 | 是 | +2:objType(uint8), +3:objID(uint32), +7:size(uint16), +9:msgInfo(char[0]) |

### Family `0x06` (ItemCommand) — 41 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `06/01` | S2C | `S2C_AddItemUserCommand` | 12 | 否 | +2:data(command::item::ItemSerialize) |
| `06/02` | S2C | `S2C_BatchAddItemUserCommand` | 4 | 是 | +2:num(uint16), +4:data(uint8[0]) |
| `06/03` | S2C | `S2C_RemoveItemUserCommand` | 6 | 否 | +2:serialID(uint32) |
| `06/04` | C2S | `C2S_RequestSwapItemUserCommand` | 12 | 否 | +2:srcID(uint32), +6:destID(uint32), +10:destLoc(command::item::ItemLocation) |
| `06/05` | C2S | `C2S_RequestSplitItemUserCommand` | 10 | 否 | +2:itemID(uint32), +6:num(uint16), +8:destLoc(command::item::ItemLocation) |
| `06/06` | C2S | `C2S_RequestUnionItemUserCommand` | 10 | 否 | +2:srcID(uint32), +6:destID(uint32) |
| `06/07` | C2S | `C2S_RequestMoveItemUserCommand` | 8 | 否 | +2:serialID(uint32), +6:loc(command::item::ItemLocation) |
| `06/08` | C2S | `C2S_RequestUseItemUserCommand` | 12 | 是 | +2:itemID(uint32), +6:useType(uint32), +10:num(uint16), +12:data(char[0]) |
| `06/09` | S2C | `S2C_RefreshItemLocationUserCommand` | 8 | 否 | +2:serialID(uint32), +6:loc(command::item::ItemLocation) |
| `06/0a` | S2C | `S2C_RefreshItemNumberUserCommand` | 8 | 否 | +2:serialID(uint32), +6:num(uint16) |
| `06/0b` | S2C | `S2C_ResponseSwapItemUserCommand` | 14 | 否 | +2:srcID(uint32), +6:destID(uint32), +10:srcLoc(command::item::ItemLocation), +12:destLoc(command::item::ItemLocation) |
| `06/0f` | S2C | `RefreshItemDurable` | 10 | 否 | +2:serialID(uint32), +6:durable(uint32) |
| `06/10` | S2C | `RefreshItemMaxDurable` | 10 | 否 | +2:serialID(uint32), +6:maxDurable(uint32) |
| `06/11` | S2C | `RefreshItemBind` | 7 | 否 | +2:serialID(uint32), +6:bind(uint8) |
| `06/12` | C2S | `RequestBindItem` | 10 | 否 | +2:serialID(uint32), +6:material(uint32) |
| `06/14` | S2C | `BatchRefreshItemLocation` | 4 | 是 | +2:num(uint16), +4:data(command::item::BatchRefreshItemLocation::itemLocationData[0]) |
| `06/15` | S2C | `RefreshItemCold` | 4 | 是 | +2:num(uint16), +4:data(command::item::RefreshItemCold::<unnamed-type-data>[0]) |
| `06/16` | S2C | `S2C_ItemUseFailUserCommand` | 6 | 否 | +2:serialID(uint32) |
| `06/18` | S2C | `S2C_ResponseItemDataUserCommand` | 16 | 否 | +2:itemOwnerID(uint32), +6:data(command::item::ItemSerialize) |
| `06/1a` | S2C | `S2C_SendShopCommand` | 7 | 是 | +2:shopType(uint8), +3:num(uint32), +7:data(char[0]) |
| `06/1b` | C2S | `C2S_BuyShopItemCommand` | 5 | 是 | +2:itemOperType(uint8), +3:num(uint16), +5:data(char[0]) |
| `06/1c` | C2S | `C2S_RequestItemUserCommand` | 6 | 否 | +2:serialID(uint32) |
| `06/1d` | S2C | `S2C_SendOverdueTimeCommand` | 11 | 否 | +2:serialID(uint32), +6:overdueTimeInSec(uint32), +10:used(bool) |
| `06/1e` | C2S | `C2S_RequestSortItemsInPack` | 3 | 否 | +2:packageID(uint8) |
| `06/1f` | S2C | `S2C_SendPackageDataCommand` | 10 | 否 | +2:mainPackageCapacity(uint8), +3:timePackageCapacity(uint8), +4:timePackageOverdueTimeInSec(uint32), +8:vipPackageCapacity(uint8), +9:mainPackageCapacity2(uint8) |
| `06/20` | S2C | `S2C_FreshPackageItemPosCommand` | 5 | 是 | +2:packageID(uint8), +3:num(uint16), +5:itemList(uint32[0]) |
| `06/21` | C2S | `C2S_SellPackageItemCommand` | 8 | 否 | +2:serialID(uint32), +6:num(uint16) |
| `06/22` | C2S | `C2S_OpenPackageCapacityCommand` | 4 | 否 | +2:packageID(uint8), +3:index(uint8) |
| `06/23` | S2C | `S2C_NotifyPackageCapacityCommand` | 4 | 否 | +2:packageID(uint8), +3:capacity(uint8) |
| `06/24` | C2S | `C2S_FetchTempPackageAllItemsCommand` | 2 | 否 |  |
| `06/26` | S2C | `S2C_SendItemColdDataCommand` | 4 | 是 | +2:num(uint16), +4:data(command::item::ItemColdData[0]) |
| `06/27` | C2S | `C2S_SyncOpenPackageCommand` | 3 | 否 | +2:packageID(uint8) |
| `06/28` | S2C | `S2C_SendValidTimesCommand` | 10 | 否 | +2:serialID(uint32), +6:validTimes(uint32) |
| `06/2a` | S2C | `S2C_SetOverdueCommand` | 4 | 是 | +2:num(uint16), +4:data(uint32[0]) |
| `06/2c` | C2S | `C2S_RequestItemDataUserCommand` | 10 | 否 | +2:itemOwnerID(uint32), +6:serialID(uint32) |
| `06/2d` | C2S | `C2S_BuyShopItemAndSendCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `06/2f` | S2C | `S2C_NotifyGetItemCommand` | 5 | 否 | +2:sourceType(uint8), +3:itemBaseID(uint16) |
| `06/31` | C2S | `C2S_AddItemOverdueTimeCommand` | 10 | 否 | +2:itemID(uint32), +6:overdueTimeInSec(uint32) |
| `06/32` | S2C | `S2C_SendInitTimeInDayCommand` | 10 | 否 | +2:serialID(uint32), +6:initTimeInDay(uint32) |
| `06/33` | S2C | `S2C_UseItemSuccCommand` | 6 | 否 | +2:serialID(uint32) |
| `06/34` | C2S | `C2S_RequestExchangeEquipCommand` | 10 | 否 | +2:itemID(uint32), +6:overDueTimeInDay(uint32) |

### Family `0x07` (UserDataCommand) — 129 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `07/01` | S2C | `S2C_SendMainCharDataCommand` | 112 | 否 | +2:mainCharData(command::userdata::MainCharData) |
| `07/02` | S2C | `S2C_SendHPCommand` | 14 | 否 | +2:charID(uint32), +6:maxHP(uint32), +10:curHP(uint32) |
| `07/03` | S2C | `S2C_SendUserFightDataCommand` | 38 | 否 | +2:data(command::userdata::UserFightData) |
| `07/05` | S2C | `S2C_SendUserLevelCommand` | 8 | 否 | +2:userID(uint32), +6:curLevel(uint16) |
| `07/06` | S2C | `S2C_SendCompletedGuideModeListCommand` | 3 | 是 | +2:num(uint8), +3:modeIDList(uint8[0]) |
| `07/08` | S2C | `S2C_SendMoveSpeedCommand` | 10 | 否 | +2:charID(uint32), +6:value(float32) |
| `07/09` | S2C | `S2C_SendAttackSpeedCommand` | 10 | 否 | +2:charID(uint32), +6:value(uint32) |
| `07/0a` | BOTH | `S2C2S_UserConfigDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `07/0b` | S2C | `S2C_SendPKStateDataCommand` | 2 | 否 |  |
| `07/0c` | S2C | `S2C_SendProfessionCommand` | 8 | 否 | +2:charID(uint32), +6:professionID(uint8), +7:professionLevel(uint8) |
| `07/0d` | S2C | `S2C_SendJumpHeightCommand` | 10 | 否 | +2:charID(uint32), +6:value(float32) |
| `07/0e` | S2C | `S2C_SendExpCommand` | 10 | 否 | +2:curExp(uint32), +6:totalExp(uint32) |
| `07/0f` | S2C | `S2C_NotifyUserLevelUpCommand` | 10 | 否 | +2:level(uint32), +6:levelUpNeedExp(uint32) |
| `07/10` | C2S | `C2S_BuyLabelCommand` | 4 | 否 | +2:labelID(uint16) |
| `07/11` | C2S | `C2S_SelectLabelCommand` | 4 | 否 | +2:labelID(uint16) |
| `07/12` | S2C | `S2C_SendSelectedLabelCommand` | 4 | 否 | +2:labelID(uint16) |
| `07/13` | S2C | `S2C_SendLabelDataCommand` | 6 | 是 | +2:labelID(uint16), +4:num(uint16), +6:labelList(uint16[0]) |
| `07/14` | S2C | `S2C_AddLabelCommand` | 4 | 否 | +2:labelID(uint16) |
| `07/15` | S2C | `S2C_SendNewCharRewardDataCommand` | 7 | 否 | +2:level(uint8), +3:rewardTimeInSec(uint32) |
| `07/16` | S2C | `S2C_SendDayOnlineTimeRewardCommand` | 7 | 否 | +2:level(uint8), +3:rewardTimeInSec(uint32) |
| `07/1e` | S2C | `S2C_OpenBoxCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `07/1f` | S2C | `S2C_AddKillNumCommand` | 6 | 否 | +2:charID(uint32) |
| `07/20` | S2C | `S2C_AddKilledNumCommand` | 6 | 否 | +2:charID(uint32) |
| `07/21` | S2C | `S2C_SendUserDataCommand` | 131 | 否 | +2:baseRoleInfoData(command::userdata::BaseRoleInfoData), +115:watchedData(command::relation::WatchedData) |
| `07/22` | C2S | `C2S_ChangeUserNameCommand` | 39 | 否 | +2:type(uint8), +3:itemID(uint32), +7:name(char[32]) |
| `07/23` | S2C | `S2C_ChangeUserNameResultCommand` | 4 | 否 | +2:type(uint8), +3:retCode(uint8) |
| `07/24` | S2C | `S2C_SendFreeFreshLotteryTimesCommand` | 4 | 否 | +2:freeFreshLotteryTimes(uint16) |
| `07/25` | C2S | `C2S_FreshLotteryCommand` | 4 | 否 | +2:costItemBaseID(uint16) |
| `07/26` | C2S | `C2S_OpenLotteryGridCommand` | 3 | 否 | +2:gridIndex(uint8) |
| `07/27` | S2C | `S2C_OpenLotteryGridResultCommand` | 8 | 是 | +2:openGridCost(uint32), +6:num(uint16), +8:data(char[0]) |
| `07/28` | S2C | `S2C_SendLotteryGridDataCommand` | 5 | 是 | +2:freshType(uint8), +3:num(uint16), +5:data(char[0]) |
| `07/29` | S2C | `S2C_NotifyRunOffSuccessCommand` | 6 | 否 | +2:runOffSubStar(uint32) |
| `07/2a` | S2C | `S2C_SendTimeEndEffectCommand` | 4 | 是 | +2:num(uint16), +4:data(command::userdata::TimeEndEffectData[0]) |
| `07/2b` | S2C | `S2C_SendUseTimesEffectCommand` | 4 | 是 | +2:num(uint16), +4:data(command::userdata::UseTimesEffectData[0]) |
| `07/2c` | S2C | `S2C_FreshTimeEndEffectCommand` | 8 | 否 | +2:data(command::userdata::TimeEndEffectData) |
| `07/2d` | S2C | `S2C_RemoveTimeEndEffectCommand` | 3 | 否 | +2:effectType(uint8) |
| `07/2e` | S2C | `S2C_FreshUseTimesEffectCommand` | 8 | 否 | +2:data(command::userdata::UseTimesEffectData) |
| `07/2f` | S2C | `S2C_RemoveUseTimesEffectCommand` | 3 | 否 | +2:effectType(uint8) |
| `07/30` | C2S | `C2S_OpenWindowCommand` | 3 | 否 | +2:windowType(uint8) |
| `07/31` | C2S | `C2S_CloseWindowCommand` | 3 | 否 | +2:windowType(uint8) |
| `07/33` | S2C | `S2C_ChangeUserNameCommand` | 34 | 否 | +2:name(char[32]) |
| `07/34` | S2C | `S2C_SendRunOffTimesCommand` | 6 | 否 | +2:runOffTimes(uint32) |
| `07/35` | S2C | `S2C_SendPassiveSkillDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `07/37` | C2S | `C2S_RequestSavePassiveSkillPlanCommand` | 6 | 是 | +2:planIndex(uint16), +4:num(uint16), +6:skillData(command::userdata::PassiveSkillData[0]) |
| `07/3f` | C2S | `C2S_RequestChallengeProfessionCommand` | 4 | 否 | +2:professionID(uint8), +3:professionLevel(uint8) |
| `07/40` | S2C | `S2C_ChallengeProfessionSuccessCommand` | 9 | 否 | +2:professionID(uint8), +3:professionLevel(uint8), +4:star(uint8), +5:leftChallengeProfessionTimes(uint32) |
| `07/42` | S2C | `S2C_SendCreamNumCommand` | 6 | 否 | +2:creamNum(uint32) |
| `07/44` | S2C | `S2C_SendUserMapListCommand` | 3 | 是 | +2:num(uint8), +3:mapList(uint16[0]) |
| `07/46` | S2C | `S2C_SendPingTimeInMsecCommand` | 10 | 否 | +2:charID(uint32), +6:pingTimeInMsec(uint32) |
| `07/47` | S2C | `S2C_SendSequenceRankCommand` | 7 | 否 | +2:sequenceType(uint8), +3:rank(uint32) |
| `07/48` | C2S | `C2S_RequestOpenVipCommand` | 4 | 否 | +2:effectTimeInDay(uint16) |
| `07/49` | S2C | `S2C_SendVipDataCommand` | 14 | 否 | +2:vipType(uint8), +3:vipLevel(uint16), +5:vipGrowValue(uint32), +9:vipEndTimeInSec(uint32), +13:isVip(bool) |
| `07/4a` | S2C | `S2C_SendVipLevelCommand` | 10 | 否 | +2:vipGrowValue(uint32), +6:vipLevel(uint16), +8:isVip(bool), +9:growType(uint8) |
| `07/4b` | S2C | `S2C_SendVipEndTimeInSecCommand` | 6 | 否 | +2:vipEndTimeInSec(uint32) |
| `07/4c` | S2C | `S2C_NotifyVipOverdueCommand` | 3 | 否 | +2:leftTimeInDay(uint8) |
| `07/4d` | S2C | `S2C_SendVipTypeCommand` | 3 | 否 | +2:vipType(uint8) |
| `07/4e` | S2C | `S2C_SendAddictionTypeCommand` | 3 | 否 | +2:addictionType(uint8) |
| `07/4f` | C2S | `C2S_RequestPlayWithAddictionTypeCommand` | 3 | 否 | +2:isSure(bool) |
| `07/50` | S2C | `S2C_SendUserOfflineTimeOfAddictionCommand` | 5 | 是 | +2:isOpenDialogBox(bool), +3:size(uint16), +5:msgInfo(char[0]) |
| `07/51` | C2S | `C2S_RequestUserRewardCommand` | 3 | 否 | +2:type(uint8) |
| `07/52` | S2C | `S2C_ReturnUserRewardSuccessCommand` | 3 | 否 | +2:type(uint8) |
| `07/53` | S2C | `S2C_SendPVPTimesCommand` | 6 | 否 | +2:pvpTimes(uint32) |
| `07/54` | S2C | `S2C_SendGameChannelListCommand` | 3 | 是 | +2:num(uint8), +3:channelList(uint8[0]) |
| `07/55` | S2C | `S2C_NotifyGuideHelpCommand` | 12 | 否 | +2:sceneObjType(uint8), +3:sceneObjID(uint32), +7:notifyType(uint8), +8:notifyID(uint32) |
| `07/56` | S2C | `S2C_SendHeroGiftBoxNumCommand` | 6 | 否 | +2:num(uint32) |
| `07/58` | C2S | `C2S_RequestOpenHeroGiftBoxCommand` | 2 | 否 |  |
| `07/5a` | S2C | `S2C_SendGameShareRewardCommand` | 3 | 是 | +2:num(uint8), +3:typeList(uint8[0]) |
| `07/5b` | S2C | `S2C_NotifyGameShareCommand` | 7 | 是 | +2:type(uint8), +3:subType(uint16), +5:size(uint16), +7:data(char[0]) |
| `07/5c` | C2S | `C2S_GameShareSuccessCommand` | 5 | 否 | +2:type(uint8), +3:subType(uint16) |
| `07/5d` | S2C | `S2C_AddGameShareRewardCommand` | 3 | 否 | +2:type(uint8) |
| `07/5e` | S2C | `S2C_NotifyGetExpCommand` | 3 | 否 | +2:sourceType(uint8) |
| `07/5f` | S2C | `S2C_BroadcastUserLotteryItemCommand` | 46 | 否 | +2:userID(uint32), +6:userName(char[32]), +38:itemBaseID(uint32), +42:itemSerialID(uint32) |
| `07/60` | C2S | `C2S_RequestDailyDataCommmand` | 2 | 否 |  |
| `07/61` | S2C | `S2C_SendDailyDataCommand` | 4 | 是 | +2:size(uint16), +4:data(char[0]) |
| `07/62` | S2C | `S2C_SendLoginSignRewardDataCommand` | 8 | 是 | +2:continueDayNum(uint8), +3:isTodaySign(bool), +4:isHaveWeekReward(bool), +5:maxRepairNum(uint8), +6:num(uint16), +8:data(char[0]) |
| `07/63` | S2C | `S2C_SendVipGrowValueCommand` | 7 | 否 | +2:vipGrowValue(uint32), +6:vipType(uint8) |
| `07/64` | C2S | `C2S_RequestLoginSignRewardCommand` | 2 | 否 |  |
| `07/65` | C2S | `C2S_RequestLoginSignWeeklyRewardCommand` | 2 | 否 |  |
| `07/66` | S2C | `S2C_SendOutGuideDataCommand` | 4 | 是 | +2:num(uint16), +4:needCompleteOutGuideStageList(uint8[0]) |
| `07/67` | C2S | `C2S_RequestCompleteGuideStageCommand` | 3 | 否 | +2:outGuideStage(uint8) |
| `07/68` | S2C | `S2C_CompleteGuideStageCommand` | 5 | 是 | +2:outGuideStage(uint8), +3:num(uint16), +5:data(char[0]) |
| `07/6a` | C2S | `C2S_SendClientSysDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `07/6b` | S2C | `S2C_SendPopularityDataCommand` | 10 | 否 | +2:flowerNum(uint32), +6:eggNum(uint32) |
| `07/6f` | S2C | `S2C_SendProfessionChallengeDataCommand` | 5 | 是 | +2:leftChallengeProfessionTimes(uint8), +3:maxChallengeProfessionTimes(uint8), +4:num(uint8), +5:professionList(command::userdata::ProfessionChallengeData[0]) |
| `07/70` | S2C | `S2C_SendLeftProfessionChallengeTimesCommand` | 4 | 否 | +2:leftChallengeProfessionTimes(uint8), +3:maxChallengeProfessionTimes(uint8) |
| `07/73` | C2S | `C2S_SetFuctionUsedCommand` | 6 | 否 | +2:type(uint16), +4:id(uint16) |
| `07/74` | S2C | `S2C_SendAllFuctionUsedFlagCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `07/75` | C2S | `C2S_RequestBlueDayRewardCommand` | 2 | 否 |  |
| `07/76` | S2C | `S2C_SendRequestBlueDayRewardResultCommand` | 3 | 否 | +2:result(uint8) |
| `07/77` | C2S | `C2S_RequestBlueLevelRewardCommand` | 2 | 否 |  |
| `07/78` | S2C | `S2C_SendRequestBlueLevelRewardResultCommand` | 4 | 否 | +2:result(uint8), +3:nextIndex(uint8) |
| `07/79` | C2S | `C2S_RequestBlueNewRewardCommand` | 2 | 否 |  |
| `07/7a` | S2C | `S2C_SendRequestBlueNewRewardResultCommand` | 3 | 否 | +2:result(uint8) |
| `07/7b` | S2C | `S2C_SendBlueBaseDataCommand` | 6 | 否 | +2:isBlueYearVip(bool), +3:isBlueVip(bool), +4:blueVipLevel(uint8), +5:isHighVip(bool) |
| `07/7c` | S2C | `S2C_SendBlueRewardDataCommand` | 7 | 否 | +2:newReward(bool), +3:dateReward(bool), +4:dateHighReward(bool), +5:nextIndex(uint16) |
| `07/7d` | S2C | `S2C_NotifyUserTargetResultCommand` | 16 | 否 | +2:userID(uint32), +6:starLevel(uint8), +7:moneyType(uint8), +8:value(uint32), +12:itemID(uint32) |
| `07/7f` | S2C | `S2C_NotifyAudienceStateCommand` | 3 | 否 | +2:isAudience(bool) |
| `07/80` | S2C | `S2C_SendActiveValueCommand` | 10 | 否 | +2:value(uint32), +6:maxValue(uint32) |
| `07/81` | S2C | `S2C_SendActiveValueBoxCommand` | 4 | 是 | +2:num(uint16), +4:openBoxList(uint16[0]) |
| `07/82` | C2S | `C2S_RequestOpenActiveValueBoxCommand` | 3 | 否 | +2:id(uint8) |
| `07/83` | S2C | `S2C_SendMonsterChallengeDataCommand` | 11 | 是 | +2:leftMonsterChallengeTimes(uint32), +6:maxMonsterChallengeTimes(uint32), +10:num(uint8), +11:data(command::userdata::MonsterChallengeDifficultyData[0]) |
| `07/84` | S2C | `S2C_SendMonsterChallengeDifficultyCommand` | 4 | 否 | +2:mode(uint8), +3:difficulty(uint8) |
| `07/85` | S2C | `S2C_SendLeftMonsterChallengeTimesCommand` | 10 | 否 | +2:times(uint32), +6:maxTimes(uint32) |
| `07/87` | S2C | `S2C_SendCommonEloValueCommand` | 5 | 否 | +2:commonEloValue(uint16), +4:commonEloGroup(uint8) |
| `07/89` | S2C | `S2C_NotifyRunOffCommonEloMatchCommand` | 8 | 否 | +2:subCommonEloValue(uint16), +4:runOffSubStar(uint32) |
| `07/8b` | S2C | `S2C_SendRequestHighBlueDayRewardResultCommand` | 3 | 否 | +2:result(uint8) |
| `07/8c` | C2S | `C2S_RequestHighBlueDayRewardCommand` | 2 | 否 |  |
| `07/8d` | S2C | `S2C_CompleteRestCommand` | 6 | 否 | +2:restExpSum(uint32) |
| `07/8e` | C2S | `C2S_SendOutGuideStepCommand` | 8 | 否 | +2:segment(uint16), +4:step(int32) |
| `07/8f` | S2C | `S2C_FreshOnlineTimeEndEffectCommand` | 8 | 否 | +2:data(command::userdata::OnlineTimeEndEffectData) |
| `07/90` | S2C | `S2C_OnlineRemoveTimeEndEffectCommand` | 3 | 否 | +2:effectType(uint8) |
| `07/92` | S2C | `S2C_SendOnlineTimeEndEffectCommand` | 4 | 是 | +2:num(uint16), +4:data(command::userdata::OnlineTimeEndEffectData[0]) |
| `07/93` | S2C | `S2C_SendWeightlessCommand` | 14 | 否 | +2:charID(uint32), +6:jumpHeight(float32), +10:gravityPercent(uint32) |
| `07/94` | S2C | `S2C_SetContributeValueCommand` | 6 | 否 | +2:contributeValue(uint32) |
| `07/95` | C2S | `C2S_RequestBuyFacialActionCommand` | 4 | 否 | +2:actionID(uint16) |
| `07/96` | S2C | `S2C_AddFacialActionCommand` | 4 | 是 | +2:num(uint16), +4:actionIDList(uint16[0]) |
| `07/97` | C2S | `C2S_BuyUserClubSkillCommand` | 6 | 否 | +2:skillID(uint16), +4:skillLevel(uint16) |
| `07/98` | S2C | `S2C_BuyUserClubSkillSuccessCommand` | 6 | 否 | +2:skillID(uint16), +4:skillLevel(uint16) |
| `07/9b` | S2C | `S2C_SendExistEffectCommand` | 4 | 是 | +2:num(uint16), +4:data(command::userdata::ExistEffectData[0]) |
| `07/9c` | C2S | `C2S_RequestSignDayRewardCommand` | 7 | 否 | +2:dayNum(uint32), +6:isVip(bool) |
| `07/9d` | C2S | `C2S_RepairSignDayCommand` | 6 | 否 | +2:day(uint32) |
| `07/9e` | C2S | `C2S_CheckOpenWindowCommand` | 3 | 否 | +2:windowType(uint8) |
| `07/9f` | S2C | `S2C_CheckOpenWindowCommand` | 3 | 否 | +2:windowType(uint8) |
| `07/a0` | S2C | `S2C_BuyFacialActionSuccCommand` | 4 | 否 | +2:actionID(uint16) |
| `07/a1` | S2C | `S2C_SendVipDailyRewardCommand` | 3 | 否 | +2:isReward(bool) |
| `07/a2` | C2S | `C2S_RequestLoginDayRewardCommand` | 4 | 否 | +2:day(uint16) |
| `07/a3` | S2C | `S2C_SendLoginDayRewardDataCommand` | 8 | 是 | +2:num(uint16), +4:createTimeInSec(uint32), +8:data(command::userdata::LoginRewardDay[0]) |
| `07/a4` | S2C | `S2C_SendKillMeTimeCommand` | 6 | 否 | +2:timeInSec(uint32) |
| `07/a5` | S2C | `S2C_SendFirstChallengeUserWinCommand` | 3 | 否 | +2:isCanReward(bool) |

### Family `0x08` (MagicCommand) — 30 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `08/01` | C2S | `C2S_AttackSkillUpUserCommand` | 18 | 是 | +2:skillID(uint16), +4:skillLevel(uint8), +5:destPosX(float32), +9:destPosZ(float32), +13:userPosY(float32), +17:defencerNum(uint8), +18:defencerList(command::magic::Defencer[0]) |
| `08/02` | S2C | `S2C_AttackSkillDownUserCommand` | 20 | 是 | +2:attackerID(uint32), +6:attackerType(uint8), +7:skillID(uint16), +9:skillLevel(uint8), +10:destPosX(float32), +14:destPosZ(float32), +18:direct(uint8), +19:defencerNum(uint8) ... (+1) |
| `08/03` | S2C | `S2C_AddSkillUserCommand` | 4 | 是 | +2:num(uint16), +4:skillDataList(command::magic::SkillData[0]) |
| `08/04` | S2C | `S2C_RemoveSkillUserCommand` | 4 | 否 | +2:skillID(uint16) |
| `08/05` | C2S | `C2S_RequestUserReliveUserCommand` | 3 | 否 | +2:reliveType(uint8) |
| `08/08` | S2C | `S2C_RemoveStatusBatchCommand` | 10 | 是 | +2:entityID(uint32), +6:entityType(uint8), +7:removeStatusType(uint8), +8:statusNum(uint16), +10:statusList(uint16[0]) |
| `08/09` | S2C | `S2C_RemoveStatusCommand` | 10 | 否 | +2:entityID(uint32), +6:entityType(uint8), +7:statusID(uint16), +9:removeStatusType(uint8) |
| `08/0c` | S2C | `S2C_SendUserReliveOptionsCommand` | 3 | 是 | +2:num(uint8), +3:options(command::magic::ReliveOption[0]) |
| `08/11` | S2C | `S2C_AddStatusBatchCommand` | 9 | 是 | +2:entityID(uint32), +6:entityType(uint8), +7:num(uint16), +9:data(command::magic::StatusData[0]) |
| `08/12` | S2C | `S2C_AddStatusCommand` | 18 | 否 | +2:entityID(uint32), +6:entityType(uint8), +7:data(command::magic::StatusData) |
| `08/13` | S2C | `S2C_UseSkillFailCommand` | 5 | 否 | +2:skillID(uint16), +4:errorCode(uint8) |
| `08/16` | C2S | `C2S_StartChargeSkillCommand` | 4 | 否 | +2:skillID(uint16) |
| `08/17` | S2C | `S2C_NotifyStartChargeSkillCommand` | 10 | 否 | +2:attackerID(uint32), +6:attackerType(uint8), +7:skillID(uint16), +9:skillLevel(uint8) |
| `08/18` | C2S | `C2S_RequestStartFlyEffectSkillCommand` | 19 | 是 | +2:skillID(uint16), +4:skillLevel(uint8), +5:bHaveTarget(bool), +6:num(uint8), +7:srcPos(command::magic::DestPos), +19:destPos(command::magic::DestPos[0]) |
| `08/19` | S2C | `S2C_NotifyStartFlyEffectSkillCommand` | 24 | 是 | +2:attackerID(uint32), +6:attackerType(uint8), +7:skillID(uint16), +9:skillLevel(uint8), +10:bHaveTarget(bool), +11:num(uint8), +12:srcPos(command::magic::DestPos), +24:destPos(command::magic::DestPos[0]) |
| `08/1b` | C2S | `C2S_EndLockSkillCommand` | 2 | 否 |  |
| `08/1c` | C2S | `C2S_RequestChangeProfessionLevelCommand` | 2 | 否 |  |
| `08/1d` | C2S | `C2S_RequestRestCommand` | 2 | 否 |  |
| `08/1e` | C2S | `C2S_EndRestCommand` | 2 | 否 |  |
| `08/22` | S2C | `S2C_AttackWithDirSkillDownUserCommand` | 11 | 是 | +2:attackerID(uint32), +6:attackerType(uint8), +7:skillID(uint16), +9:skillLevel(uint8), +10:defencerNum(uint8), +11:defencerList(command::magic::DefencerWithAttackPosResult[0]) |
| `08/24` | C2S | `C2S_RequestOffCliffCommand` | 2 | 否 |  |
| `08/25` | S2C | `S2C_NotifyUserClearChargeSkillCommand` | 10 | 否 | +2:charID(uint32), +6:skillID(uint32) |
| `08/26` | C2S | `C2S_RequestTreeCommand` | 2 | 否 |  |
| `08/27` | C2S | `C2S_EndTreeCommand` | 2 | 否 |  |
| `08/29` | C2S | `C2S_PrepareToShieldUp` | 2 | 否 |  |
| `08/2a` | C2S | `C2S_ShieldDown` | 2 | 否 |  |
| `08/2b` | S2C | `S2C_NotifyShieldUp` | 6 | 否 | +2:charID(uint32) |
| `08/2c` | S2C | `S2C_NotifyShieldDown` | 6 | 否 | +2:charID(uint32) |
| `08/2e` | S2C | `S2C_NotifyStartFlyEffectSkillWithDestObjCommand` | 15 | 否 | +2:skillID(uint16), +4:skillLevel(uint8), +5:attackerType(uint8), +6:attackerID(uint32), +10:destObjType(uint8), +11:destObjID(uint32) |
| `08/2f` | S2C | `S2C_InquireUserSkillColdDownCommand` | 12 | 否 | +2:skillID(uint16), +4:skillCDTime(uint64) |

### Family `0x09` (NpcCommand) — 5 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `09/00` | S2C | `S2C_SendHPCommand` | 10 | 否 | +2:npcID(uint32), +6:curHP(uint32) |
| `09/01` | S2C | `S2C_SendAttackSpeedCommand` | 8 | 否 | +2:npcID(uint32), +6:value(uint16) |
| `09/02` | S2C | `S2C_SendMoveSpeedCommand` | 10 | 否 | +2:npcID(uint32), +6:moveSpeed(float32) |
| `09/03` | C2S | `C2S_ControlPetActionCommand` | 3 | 否 | +2:petAction(uint8) |
| `09/04` | S2C | `S2C_SetCampCommand` | 7 | 否 | +2:npcID(uint32), +6:campType(uint8) |

### Family `0x0a` (ClubCommand) — 46 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `0a/01` | C2S | `C2S_RequestCreateClubCommand` | 70 | 否 | +2:data(command::club::RequestCreateClubData) |
| `0a/02` | S2C | `S2C_SendRequestCreateClubResultCommand` | 3 | 否 | +2:result(uint8) |
| `0a/03` | C2S | `C2S_RequestJoinClubCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/04` | C2S | `C2S_RequestApproveCommand` | 7 | 否 | +2:userID(uint32), +6:permit(bool) |
| `0a/05` | C2S | `C2S_RequestLeaveClubCommand` | 2 | 否 |  |
| `0a/06` | C2S | `C2S_RequestDestroyClubCommand` | 2 | 否 |  |
| `0a/07` | C2S | `C2S_RequestKickOutCommand` | 6 | 否 | +2:userID(uint32) |
| `0a/08` | C2S | `C2S_RequestSetTitleCommand` | 7 | 否 | +2:userID(uint32), +6:title(uint8) |
| `0a/09` | C2S | `C2S_RequestClubListCommand` | 2 | 否 |  |
| `0a/0a` | S2C | `S2C_SendClubListCommand` | 6 | 是 | +2:index(uint16), +4:num(uint16), +6:data(command::club::ClubListData[0]) |
| `0a/0b` | C2S | `C2S_RequestClubDetailDataCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/0c` | S2C | `S2C_SendClubDetailDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0a/0d` | C2S | `C2S_RequestClubMemberListCommand` | 2 | 否 |  |
| `0a/0e` | S2C | `S2C_SendSelfClubDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0a/0f` | S2C | `S2C_SendClubMemberListCommand` | 18 | 是 | +2:onlineNum(uint32), +6:curNum(uint32), +10:maxNum(uint32), +14:num(uint32), +18:data(command::club::ClubMemberListData[0]) |
| `0a/10` | S2C | `S2C_SendClubWaitJoinUserListCommand` | 6 | 是 | +2:num(uint32), +6:data(command::relation::CommonListData[0]) |
| `0a/11` | S2C | `S2C_RemoveClubCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/12` | S2C | `S2C_LeaveClubCommand` | 11 | 否 | +2:clubID(uint32), +6:userID(uint32), +10:isKick(bool) |
| `0a/13` | S2C | `S2C_SetClubTitleCommand` | 7 | 否 | +2:clubTitle(uint8), +3:charID(uint32) |
| `0a/14` | C2S | `C2S_RequestUpdateClubDataCommand` | 36 | 否 | +2:data(command::club::UpdateClubData) |
| `0a/15` | S2C | `S2C_SendUpdateClubDataCommand` | 36 | 否 | +2:data(command::club::UpdateClubData) |
| `0a/16` | S2C | `S2C_FreshClubLevelCommand` | 4 | 否 | +2:level(uint16) |
| `0a/17` | C2S | `C2S_RequestSetOpenStateClubCommand` | 3 | 否 | +2:isOpen(bool) |
| `0a/18` | S2C | `S2C_SetOpenStateCommand` | 3 | 否 | +2:isOpen(bool) |
| `0a/19` | C2S | `C2S_RequestInviteUserCommand` | 6 | 否 | +2:userID(uint32) |
| `0a/1a` | S2C | `S2C_InviteJoinClubCommand` | 74 | 否 | +2:clubID(uint32), +6:requestUserID(uint32), +10:clubName(char[32]), +42:requestUserName(char[32]) |
| `0a/1b` | C2S | `C2S_AcceptInviteUserCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/1c` | S2C | `S2C_RemoveClubWaitJoinUserListCommand` | 6 | 否 | +2:userID(uint32) |
| `0a/1d` | S2C | `S2C_NotifyNewRequestJoinCommand` | 2 | 否 |  |
| `0a/1e` | C2S | `C2S_RequestJoinDestUserClubCommand` | 6 | 否 | +2:destUserID(uint32) |
| `0a/1f` | S2C | `S2C_SendRequestJoinClubResultCommand` | 7 | 否 | +2:result(uint8), +3:clubID(uint32) |
| `0a/20` | C2S | `C2S_RequestChangeClubNameCommand` | 39 | 否 | +2:changeType(uint8), +3:name(char[32]), +35:itemID(uint32) |
| `0a/21` | S2C | `S2C_SendChangeClubNameResultCommand` | 3 | 否 | +2:result(uint8) |
| `0a/22` | C2S | `C2S_RequestContributeMaterialCommand` | 3 | 是 | +2:num(uint8), +3:data(command::club::ContributeMaterialData[0]) |
| `0a/23` | S2C | `SendClubAssetCommand` | 6 | 否 | +2:asset(uint32) |
| `0a/26` | C2S | `C2S_RequestClubWaitJionListCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/27` | S2C | `S2C_NoticeJoinClubCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/28` | C2S | `C2S_RequestCancelJoinClubCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/29` | S2C | `S2C_UserLeaveClubCommand` | 6 | 否 | +2:userID(uint32) |
| `0a/2b` | S2C | `S2C_UserWaitJionClubListCommand` | 6 | 是 | +2:num(uint32), +6:clubID(uint32[0]) |
| `0a/2c` | S2C | `S2C_RemoveUserClubWaitJoinListCommand` | 6 | 否 | +2:clubID(uint32) |
| `0a/2d` | S2C | `S2C_SetChangeClubNameCommand` | 34 | 否 | +2:name(char[32]) |
| `0a/2e` | S2C | `S2C_SendContributeMaterialNumCommand` | 3 | 是 | +2:num(uint8), +3:data(command::club::ContributeMaterialData[0]) |
| `0a/2f` | C2S | `C2S_RequestClubSkillLevelUpCommand` | 6 | 否 | +2:skillID(uint16), +4:skillLevel(uint16) |
| `0a/30` | S2C | `S2C_AddClubSkillCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0a/31` | S2C | `S2C_SendClubSequenceCommand` | 5 | 是 | +2:sequenceType(uint8), +3:num(uint16), +5:data(command::club::SequenceClubData[0]) |

### Family `0x0d` (RelationCommand) — 63 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `0d/00` | C2S | `C2S_RequestFriendListCommand` | 2 | 否 |  |
| `0d/01` | S2C | `S2C_SendFriendListCommand` | 4 | 是 | +2:num(uint16), +4:dataList(command::relation::FriendUserData[0]) |
| `0d/02` | C2S | `C2S_RequestAddFriendCommand` | 38 | 否 | +2:charID(uint32), +6:userName(char[32]) |
| `0d/03` | S2C | `S2C_NotifyAddFriendCommand` | 117 | 否 | +2:friendData(command::relation::FriendUserData) |
| `0d/04` | C2S | `C2S_RequestRemoveFriendCommand` | 6 | 否 | +2:friendID(uint32) |
| `0d/05` | S2C | `S2C_NotifyRemoveFriendCommand` | 6 | 否 | +2:friendID(uint32) |
| `0d/06` | C2S | `C2S_RequestFollwerListCommand` | 2 | 否 |  |
| `0d/07` | S2C | `S2C_SendFollowerUserListCommand` | 7 | 是 | +2:isOver(bool), +3:num(uint32), +7:dataList(command::relation::FriendUserData[0]) |
| `0d/08` | S2C | `S2C_NotifyRemoveFollowerCommand` | 6 | 否 | +2:followerID(uint32) |
| `0d/09` | C2S | `C2S_RequestBlackCommand` | 2 | 否 |  |
| `0d/0a` | S2C | `S2C_SendBlackCommand` | 4 | 是 | +2:num(uint16), +4:dataList(command::relation::BlackData[0]) |
| `0d/0b` | C2S | `C2S_RequestAddBlackCommand` | 38 | 否 | +2:charID(uint32), +6:userName(char[32]) |
| `0d/0c` | S2C | `S2C_NotifyAddBlackCommand` | 116 | 否 | +2:blackData(command::relation::BlackData) |
| `0d/0d` | C2S | `C2S_RequestRemoveBlackCommand` | 6 | 否 | +2:blackID(uint32) |
| `0d/0e` | S2C | `S2C_NotifyRemoveBlackCommand` | 6 | 否 | +2:blackID(uint32) |
| `0d/0f` | C2S | `C2S_RequestRecentListCommand` | 2 | 否 |  |
| `0d/10` | S2C | `S2C_SendRecentListCommand` | 4 | 是 | +2:num(uint16), +4:dataList(command::relation::RecentListData[0]) |
| `0d/11` | S2C | `S2C_NotifyAddRecentCommand` | 120 | 否 | +2:recentData(command::relation::RecentListData) |
| `0d/12` | C2S | `C2S_RequestRemoveRecentCommand` | 6 | 否 | +2:recentID(uint32) |
| `0d/13` | S2C | `S2C_NotifyRemoveRecentCommand` | 6 | 否 | +2:recentID(uint32) |
| `0d/14` | C2S | `C2S_RequestFighterListCommand` | 2 | 否 |  |
| `0d/15` | S2C | `S2C_SendFighterListCommand` | 4 | 是 | +2:num(uint16), +4:dataList(command::relation::FighterListData[0]) |
| `0d/16` | S2C | `S2C_NotifyAddFighterCommand` | 120 | 否 | +2:fighterData(command::relation::FighterListData) |
| `0d/17` | C2S | `C2S_RequestRemoveFighterCommand` | 6 | 否 | +2:fighterID(uint32) |
| `0d/18` | S2C | `S2C_NotifyRemoveFighterCommand` | 6 | 否 | +2:fighterID(uint32) |
| `0d/19` | C2S | `C2S_RequestUserNameCommand` | 4 | 是 | +2:num(uint16), +4:id(uint32[0]) |
| `0d/1a` | S2C | `S2C_SendUserNameCommand` | 5 | 是 | +2:type(uint8), +3:num(uint16), +5:data(command::relation::NamePair[0]) |
| `0d/1b` | S2C | `S2C_SendHallUserListCommand` | 6 | 是 | +2:seq(uint16), +4:num(uint16), +6:data(command::relation::HallUserListData[0]) |
| `0d/1c` | C2S | `C2S_RequestSequenceCommand` | 3 | 否 | +2:sequenceType(uint8) |
| `0d/1d` | S2C | `S2C_SendSequenceCommand` | 5 | 是 | +2:sequenceType(uint8), +3:num(uint16), +5:data(command::relation::SequenceUserData[0]) |
| `0d/1e` | S2C | `S2C_AddHallUserListUserCommand` | 116 | 否 | +2:data(command::relation::HallUserListData) |
| `0d/1f` | S2C | `S2C_SubHallUserListUserCommand` | 6 | 否 | +2:userID(uint32) |
| `0d/20` | C2S | `C2S_RequestWatchedUserDataCommand` | 6 | 否 | +2:charID(uint32) |
| `0d/21` | S2C | `S2C_SendWatchedUserDataCommand` | 19 | 否 | +2:watchType(uint8), +3:watchedData(command::relation::WatchedData) |
| `0d/22` | C2S | `C2S_RequestOpenVipForOtherCommand` | 40 | 否 | +2:effectTimeInDay(uint16), +4:otherUserID(uint32), +8:otherUserName(char[32]) |
| `0d/23` | C2S | `C2S_RequestHallUserListCommand` | 2 | 否 |  |
| `0d/24` | C2S | `C2S_RequestRoleInfo` | 6 | 否 | +2:dwPlayerID(uint32) |
| `0d/25` | S2C | `S2C_NotifyFriendOnlineCommand` | 7 | 否 | +2:charID(uint32), +6:isOnline(bool) |
| `0d/26` | S2C | `S2C_SendNewFollowerNumCommand` | 4 | 否 | +2:num(uint16) |
| `0d/27` | C2S | `C2S_RequestRecommandUserListCommand` | 2 | 否 |  |
| `0d/28` | S2C | `S2C_SendRecommendUserListCommand` | 3 | 是 | +2:num(uint8), +3:data(command::relation::RecommendUserData[0]) |
| `0d/29` | C2S | `C2S_RequestAddRecommendFriendCommand` | 3 | 是 | +2:num(uint8), +3:userList(uint32[0]) |
| `0d/2a` | S2C | `S2C_SendLastRecommendLevelCommand` | 4 | 否 | +2:level(uint16) |
| `0d/2b` | S2C | `S2C_AddFlowerSuccCommand` | 12 | 否 | +2:destUserID(uint32), +6:flowerNum(uint32), +10:itemBaseID(uint16) |
| `0d/2c` | S2C | `S2C_AddEggSuccCommand` | 12 | 否 | +2:destUserID(uint32), +6:eggNum(uint32), +10:itemBaseID(uint16) |
| `0d/2d` | S2C | `S2C_AddEggFailCommand` | 8 | 否 | +2:destUserID(uint32), +6:itemBaseID(uint16) |
| `0d/2f` | S2C | `S2C_SendSequenceFirstWatchDataCommand` | 46 | 是 | +2:num(uint32), +6:charID(uint32), +10:saveTime(uint32), +14:name(char[32]), +46:data(char[0]) |
| `0d/30` | C2S | `C2S_RequestRemoveFollowerCommand` | 6 | 否 | +2:followerID(uint32) |
| `0d/31` | C2S | `C2S_RequestMonsterChallengeSequenceDataCommand` | 3 | 否 | +2:mode(uint8) |
| `0d/32` | S2C | `S2C_SendMonsterChallengeSequenceDataCommand` | 8 | 是 | +2:scoreSum(uint32), +6:num(uint16), +8:data(command::relation::CommonListData[0]) |
| `0d/33` | C2S | `C2S_RequestCommonMatchUserDataCommand` | 7 | 否 | +2:charID(uint32), +6:openType(uint8) |
| `0d/34` | S2C | `S2C_SendCommonMatchDataCommand` | 5 | 是 | +2:num(uint16), +4:openType(uint8), +5:data(char[0]) |
| `0d/36` | S2C | `S2C_SendRankMatchDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `0d/37` | C2S | `C2S_RequestReportUserCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `0d/38` | S2C | `S2C_SendReportUserResultCommand` | 3 | 否 | +2:result(uint8) |
| `0d/39` | C2S | `C2S_RequestUpdatePopularitySequenceIDCommand` | 3 | 否 | +2:id(uint8) |
| `0d/3a` | S2C | `S2C_SendPopularitySequenceIDCommand` | 3 | 否 | +2:id(uint8) |
| `0d/3b` | C2S | `C2S_RequestChallengeUserCommand` | 36 | 否 | +2:name(char[32]), +34:mapID(uint16) |
| `0d/3c` | S2C | `S2C_RequestChallengeUserCommand` | 118 | 否 | +2:data(command::relation::CommonListData), +116:mapID(uint16) |
| `0d/3d` | C2S | `C2S_ReplyChallengeUserCommand` | 35 | 否 | +2:name(char[32]), +34:isApprove(bool) |
| `0d/3e` | S2C | `S2C_ReplyChallengeUserCommand` | 35 | 否 | +2:name(char[32]), +34:isApprove(bool) |
| `0d/3f` | S2C | `S2C_RequestChallengeUserResultCommand` | 37 | 是 | +2:name(char[32]), +34:type(uint8), +35:num(uint16), +37:data(command::relation::CommonListData[0]) |
| `0d/40` | C2S | `C2S_ChannelChallengeUserCommand` | 2 | 否 |  |

### Family `0x0e` (RoomCommand) — 103 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `0e/00` | C2S | `C2S_RequestCreateRoomCommand` | 82 | 否 | +2:gameChannel(uint8), +3:baseData(command::room::RoomBaseData) |
| `0e/01` | S2C | `S2C_CreateRoomFailCommand` | 3 | 否 | +2:errorCode(uint8) |
| `0e/02` | C2S | `C2S_RequestIntoRoomCommand` | 7 | 是 | +2:roomID(uint32), +6:num(uint8), +7:password(char[0]) |
| `0e/03` | S2C | `S2C_IntoRoomUserCommand` | 43 | 否 | +2:roomID(uint32), +6:ownerCharID(uint32), +10:roomName(char[32]), +42:roomType(uint8) |
| `0e/04` | S2C | `S2C_IntoRoomFailCommand` | 7 | 否 | +2:roomID(uint32), +6:errCode(uint8) |
| `0e/05` | C2S | `C2S_RequestCreateGuidePKRoomCommand` | 3 | 否 | +2:modeID(uint8) |
| `0e/06` | S2C | `S2C_SendRoomListCommand` | 6 | 是 | +2:gameChannel(uint8), +3:seq(uint8), +4:num(uint16), +6:roomList(command::room::RoomData[0]) |
| `0e/07` | C2S | `C2S_RequestSkipGuidePKRoomCommand` | 3 | 否 | +2:modeID(uint8) |
| `0e/08` | S2C | `S2C_AddRoomGuideUserCommand` | 117 | 否 | +2:data(command::room::RoomGuideUserData) |
| `0e/09` | S2C | `S2C_FreshPrincessStateUserCommand` | 8 | 否 | +2:campType(uint8), +3:princessState(uint8), +4:pos(float32) |
| `0e/0a` | S2C | `S2C_SendScoreUserCommand` | 14 | 否 | +2:charID(uint32), +6:score(uint32), +10:addScoreType(uint32) |
| `0e/0b` | S2C | `S2C_SendPKCampDataUserCommand` | 35 | 否 | +2:campType(uint8), +3:woodResourceNum(uint32), +7:mineralResourceNum(uint32), +11:blueCampScore(uint32), +15:redCampScore(uint32), +19:thronePosX(float32), +23:thronePosZ(float32), +27:prisonPosX(float32) ... (+1) |
| `0e/0c` | S2C | `S2C_FreshWoodResourceNumUserCommand` | 6 | 否 | +2:num(uint32) |
| `0e/0d` | S2C | `S2C_FreshMineralResourceNumUserCommand` | 6 | 否 | +2:num(uint32) |
| `0e/0e` | C2S | `C2S_RequestFastSelectRoomUserCommand` | 2 | 否 |  |
| `0e/0f` | C2S | `C2S_RequestSpecificRoomUserCommand` | 7 | 否 | +2:pkMode(uint8), +3:mapID(uint16), +5:roomState(uint8), +6:maxPlayerNum(uint8) |
| `0e/10` | C2S | `C2S_RequestIntoGuidePKRoomCommand` | 2 | 否 |  |
| `0e/11` | C2S | `C2S_RequestSetMapCommand` | 17 | 否 | +2:data(command::room::RoomMapData) |
| `0e/12` | S2C | `S2C_NotifySetMapCommand` | 17 | 否 | +2:data(command::room::RoomMapData) |
| `0e/13` | C2S | `C2S_RequestSetMaxPlayerNumCommand` | 3 | 否 | +2:maxPlayerNum(uint8) |
| `0e/14` | S2C | `S2C_NotifySetMaxPlayerNumCommand` | 3 | 否 | +2:maxPlayerNum(uint8) |
| `0e/15` | C2S | `C2S_RequestSetInitCampLifeCommand` | 4 | 否 | +2:initCampLife(uint16) |
| `0e/16` | S2C | `S2C_SendInitCampLifeCommand` | 4 | 否 | +2:initCampLife(uint16) |
| `0e/17` | C2S | `C2S_RequestStartPKCommand` | 2 | 否 |  |
| `0e/18` | S2C | `S2C_NotifyStartPKCommand` | 6 | 否 | +2:waitStartPrepareTimeInSec(uint16), +4:waitStartPKTimeInSec(uint16) |
| `0e/19` | C2S | `C2S_RequestCancelStartPKCommand` | 2 | 否 |  |
| `0e/1b` | C2S | `C2S_RequestStartPrepareCommand` | 2 | 否 |  |
| `0e/1c` | C2S | `C2S_RequestSetTimeLimitCommand` | 6 | 否 | +2:maxTimeInSec(uint32) |
| `0e/1e` | C2S | `C2S_RequestSetItemCommand` | 2 | 否 |  |
| `0e/1f` | S2C | `S2C_NotifyStartPrepareCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/20` | C2S | `C2S_RequestCancelPrepareCommand` | 2 | 否 |  |
| `0e/21` | S2C | `S2C_NotifyCancelPrepareCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/23` | S2C | `S2C_NotifySetTimeInSecLimitCommand` | 6 | 否 | +2:maxTimeInSec(uint32) |
| `0e/25` | C2S | `C2S_RequestInviteUserCommand` | 4 | 是 | +2:num(uint16), +4:userIDList(uint32[0]) |
| `0e/26` | C2S | `C2S_RequestKickUserCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/27` | C2S | `C2S_RequestSetCampCommand` | 3 | 否 | +2:campType(uint8) |
| `0e/28` | S2C | `S2C_NotifySetCampCommand` | 7 | 否 | +2:charID(uint32), +6:campType(uint8) |
| `0e/29` | S2C | `S2C_AddRoomPrepareUserCommand` | 120 | 否 | +2:data(command::room::RoomPrepareUserData) |
| `0e/2a` | S2C | `S2C_SendRoomPrepareDataCommand` | 20 | 是 | +2:baseData(command::room::RoomMapData), +17:selfCampType(uint8), +18:hasPassword(bool), +19:num(uint8), +20:dataList(command::room::RoomPrepareUserData[0]) |
| `0e/2c` | S2C | `S2C_AddRoomSavePrincessUserCommand` | 135 | 否 | +2:data(command::room::RoomSavePrincessUserData) |
| `0e/2e` | S2C | `S2C_RemoveRoomUserCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/2f` | S2C | `S2C_ChangeRoomOwnerCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/30` | S2C | `S2C_NotifyWarResultCommand` | 3 | 否 | +2:winCamp(uint8) |
| `0e/33` | S2C | `S2C_LoadRoomCommand` | 11 | 否 | +2:data(command::room::RoomLoadData), +10:canCancel(bool) |
| `0e/34` | S2C | `S2C_LoadRoomFailCommand` | 3 | 否 | +2:errorCode(uint8) |
| `0e/35` | S2C | `S2C_AddRoomLoadUserCommand` | 4 | 是 | +2:num(uint16), +4:userDataList(command::room::RoomUserData[0]) |
| `0e/37` | C2S | `C2S_LoadRoomCompleteCommand` | 4 | 否 | +2:mapID(uint16) |
| `0e/38` | S2C | `S2C_AddRoomFreePKUserCommand` | 133 | 否 | +2:data(command::room::RoomFreePKUserData) |
| `0e/39` | S2C | `S2C_NotifyUserOfflineProtectCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/3a` | S2C | `S2C_NotifyUserOnlineProtectCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/3b` | S2C | `S2C_NotifyWarAwardCommand` | 68 | 否 | +2:charID(uint32), +6:baseExp(uint32), +10:extraExp(uint32), +14:baseMoney(uint32), +18:extraMoney(uint32), +22:killNum(uint32), +26:killedNum(uint32), +30:additionalWarAwardType(uint8) ... (+18) |
| `0e/3c` | S2C | `S2C_StartWaitCompeteBoxCommand` | 6 | 否 | +2:startTimeInSec(uint32) |
| `0e/3d` | S2C | `S2C_StartCompeteBoxCommand` | 8 | 否 | +2:endCompeteBoxTimeInSec(uint32), +6:boxNumLimit(uint8), +7:noBoxReasonType(uint8) |
| `0e/3e` | S2C | `S2C_EndCompeteBoxCommand` | 6 | 否 | +2:closeWarTimeInSec(uint32) |
| `0e/3f` | C2S | `C2S_CancelLoadRoomCommand` | 2 | 否 |  |
| `0e/40` | S2C | `S2C_SendCompeleteLoadUserNumCommand` | 4 | 否 | +2:completedLoadUserNum(uint16) |
| `0e/43` | C2S | `C2S_SyncDownloadProgessCommand` | 3 | 否 | +2:downloadPercent(uint8) |
| `0e/44` | S2C | `S2C_SyncDownloadProgessCommand` | 7 | 否 | +2:userID(uint32), +6:downloadPercent(uint8) |
| `0e/45` | S2C | `S2C_AddRoomToRoomListCommand` | 54 | 否 | +2:gameChannel(uint8), +3:data(command::room::RoomData) |
| `0e/46` | S2C | `S2C_SubRoomFromRoomListCommand` | 6 | 否 | +2:roomID(uint32) |
| `0e/47` | C2S | `C2S_RequestIntoRestRoomCommand` | 2 | 否 |  |
| `0e/48` | S2C | `S2C_AddRoomRestUserCommand` | 117 | 否 | +2:data(command::room::RoomRestUserData) |
| `0e/4b` | S2C | `S2C_SyncRoomUserNumCommand` | 7 | 否 | +2:roomID(uint32), +6:roomUserNum(uint8) |
| `0e/4c` | S2C | `S2C_SyncRoomStateCommand` | 7 | 否 | +2:roomID(uint32), +6:roomState(uint8) |
| `0e/4d` | S2C | `S2C_AddRoomZombieModeUserCommand` | 134 | 否 | +2:data(command::room::RoomZombieModeUserData) |
| `0e/4e` | S2C | `S2C_InviteCommand` | 43 | 否 | +2:roomMode(uint8), +3:roomID(uint32), +7:charID(uint32), +11:startInviteUserName(char[32]) |
| `0e/4f` | C2S | `C2S_RequestSetBoutTimesCommand` | 3 | 否 | +2:boutTimes(uint8) |
| `0e/50` | S2C | `S2C_NotifySetBoutTimesCommand` | 3 | 否 | +2:boutTimes(uint8) |
| `0e/52` | S2C | `S2C_SyncRoomMaxUserNumCommand` | 7 | 否 | +2:roomID(uint32), +6:roomMaxUserNum(uint8) |
| `0e/53` | S2C | `S2C_SyncRoomMapIDCommand` | 8 | 否 | +2:roomID(uint32), +6:mapID(uint16) |
| `0e/54` | S2C | `S2C_AddRoomGrabGoldUserCommand` | 143 | 否 | +2:data(command::room::RoomGrabGoldUserData) |
| `0e/56` | S2C | `S2C_SendPrincessDataCommand` | 24 | 否 | +2:redPrincessState(uint8), +3:redPrincessPos(float32), +7:bluePrincessState(uint8), +8:bluePrincessPos(float32), +12:redProtectPrincessTimeInSec(uint32), +16:blueProtectPrincessTimeInSec(uint32), +20:maxProtectPrincessTimeInSec(uint32) |
| `0e/57` | S2C | `S2C_AddRoomChallengeUserCommand` | 120 | 否 | +2:data(command::room::RoomChallengeUserData) |
| `0e/58` | C2S | `C2S_RequestOpenPackageCommand` | 2 | 否 |  |
| `0e/59` | S2C | `S2C_SendUserOpenPackageCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/5a` | C2S | `C2S_RequestOpenShopCommand` | 2 | 否 |  |
| `0e/5b` | S2C | `S2C_SendUserOpenShopCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/5c` | C2S | `C2S_RequestFetchMailCommand` | 2 | 否 |  |
| `0e/5d` | S2C | `S2C_SendUserFetchMailCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/5e` | C2S | `C2S_RequestClosePackageCommand` | 2 | 否 |  |
| `0e/5f` | S2C | `S2C_SendUserClosePackageCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/60` | C2S | `C2S_RequestCloseShopCommand` | 2 | 否 |  |
| `0e/61` | S2C | `S2C_SendUserCloseShopCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/62` | C2S | `C2S_RequestCloseMailCommand` | 2 | 否 |  |
| `0e/63` | S2C | `S2C_SendUserCloseMailCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/64` | C2S | `C2S_RequestRoomOwnerDataCommand` | 6 | 否 | +2:roomID(uint32) |
| `0e/65` | S2C | `S2C_SendRoomOwnerDataCommand` | 120 | 否 | +2:roomID(uint32), +6:data(command::relation::RoomOwnerData) |
| `0e/66` | C2S | `C2S_ChangeRestRoomCommand` | 6 | 否 | +2:roomID(uint32) |
| `0e/67` | S2C | `S2C_SendRoomUserStateDataCommand` | 8 | 是 | +2:charID(uint32), +6:num(uint16), +8:data(char[0]) |
| `0e/6a` | S2C | `S2C_SyncRoomLabelCommand` | 8 | 否 | +2:roomID(uint32), +6:roomLabel(uint16) |
| `0e/6c` | S2C | `S2C_AddRoomGuidePKUserCommand` | 123 | 否 | +2:data(command::room::RoomGuidePKUserData) |
| `0e/6d` | C2S | `C2S_RequestIntoFriendRestRoomCommand` | 6 | 否 | +2:roomID(uint32) |
| `0e/6e` | S2C | `S2C_AddRoomRaceUserCommand` | 131 | 否 | +2:data(command::room::RoomRaceUserData) |
| `0e/6f` | S2C | `S2C_AddRoomMonsterUserCommand` | 132 | 否 | +2:data(command::room::RoomMonsterUserData) |
| `0e/70` | S2C | `S2C_SendMatchRoomDataCommand` | 11 | 否 | +2:matchType(uint8), +3:blueCampElo(uint32), +7:redCampElo(uint32) |
| `0e/71` | C2S | `C2S_RequestBroadcastMonsterMissionCooperation` | 6 | 否 | +2:mapID(uint32) |
| `0e/72` | S2C | `S2C_NotifyUserBeKickCommand` | 2 | 否 |  |
| `0e/73` | C2S | `C2S_RequestFastSelectMonsterRoomUserCommand` | 3 | 否 | +2:pkMode(uint8) |
| `0e/74` | S2C | `S2C_SendZombieModeUserHumanWinTimesCommand` | 4 | 否 | +2:humanCampWinTimes(uint16) |
| `0e/75` | S2C | `S2C_ChallengeOrderInToRoomCommand` | 6 | 否 | +2:roomID(uint32) |
| `0e/76` | S2C | `S2C_NotifyFirstPopularityUserComeInCommand` | 6 | 否 | +2:charID(uint32) |
| `0e/77` | C2S | `C2S_RequestKillMeCommand` | 2 | 否 |  |
| `0e/78` | S2C | `S2C_AddRoomGiftModeUserCommand` | 139 | 否 | +2:data(command::room::RoomGiftModeUserData) |

### Family `0x0f` (ActivityCommand) — 10 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `0f/01` | S2C | `S2C_SendAllActivityCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0f/02` | S2C | `S2C_AddActivityCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0f/03` | S2C | `S2C_RemoveActivityCommand` | 4 | 否 | +2:activityID(uint16) |
| `0f/04` | S2C | `S2C_StartActivityCommand` | 4 | 否 | +2:activityID(uint16) |
| `0f/05` | S2C | `S2C_EndActivityCommand` | 4 | 否 | +2:activityID(uint16) |
| `0f/06` | C2S | `C2S_RequestJoinActivityCommand` | 4 | 否 | +2:activityID(uint16) |
| `0f/07` | C2S | `C2S_RequestActivityDetailDataCommand` | 4 | 否 | +2:activityID(uint16) |
| `0f/08` | S2C | `S2C_SendActivityDetailDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `0f/09` | S2C | `S2C_NotifyEffectCommand` | 8 | 否 | +2:activityID(uint16), +4:animationID(uint32) |
| `0f/0a` | S2C | `S2C_NotifyEffectTimesCommand` | 6 | 是 | +2:num(uint32), +6:data(command::activity::ActivityEffectTimes[0]) |

### Family `0x12` (MailCommand) — 10 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `12/01` | C2S | `C2S_CreateMailCommand` | 68 | 是 | +2:destName(char[32]), +34:title(char[32]), +66:num(uint16), +68:mainText(char[0]) |
| `12/02` | C2S | `C2S_FetchMailCommand` | 6 | 否 | +2:mailID(uint32) |
| `12/03` | C2S | `C2S_FetchMailAttachmentCommand` | 6 | 否 | +2:mailID(uint32) |
| `12/04` | C2S | `C2S_DeleteMailCommand` | 6 | 否 | +2:mailID(uint32) |
| `12/05` | C2S | `C2S_DeleteAllMailCommand` | 2 | 否 |  |
| `12/06` | S2C | `S2C_ReturnMailListCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `12/07` | S2C | `S2C_ReturnMailDetailCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `12/08` | S2C | `S2C_NotifyNewMailCommand` | 6 | 否 | +2:newMailNum(uint32) |
| `12/09` | C2S | `C2S_RequestNewMailListCommand` | 2 | 否 |  |
| `12/0d` | C2S | `C2S_SubmitSuggestCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |

### Family `0x15` (MoneyCommand) — 7 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `15/00` | S2C | `S2C_FreshDiamondCommand` | 6 | 否 | +2:diamond(uint32) |
| `15/01` | S2C | `S2C_FreshBlueStoneCommand` | 6 | 否 | +2:blueStone(uint32) |
| `15/02` | S2C | `S2C_FreshStarCommand` | 6 | 否 | +2:star(uint32) |
| `15/03` | S2C | `S2C_SendMoneyCommand` | 14 | 否 | +2:diamond(uint32), +6:blueStone(uint32), +10:star(uint32) |
| `15/04` | S2C | `S2C_NotifyGetStarCommand` | 3 | 否 | +2:sourceType(uint8) |
| `15/05` | S2C | `S2C_NotifyGetBlueStoneCommand` | 3 | 否 | +2:sourceType(uint8) |
| `15/06` | S2C | `S2C_NotifyGetDiamondCommand` | 3 | 否 | +2:sourceType(uint8) |

### Family `0x16` (TaskCommand) — 18 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `16/01` | S2C | `S2C_AddAcceptedQuestCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `16/03` | S2C | `S2C_SendQuestDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |
| `16/04` | S2C | `S2C_SetQuestElementCompletedNumCommand` | 9 | 否 | +2:questID(uint16), +4:elementID(uint8), +5:completedNum(uint32) |
| `16/05` | S2C | `S2C_SendQuestStateCommand` | 5 | 否 | +2:questID(uint16), +4:questState(uint8) |
| `16/06` | C2S | `C2S_HandOverQuestCommand` | 5 | 否 | +2:questID(uint16), +4:selectedOptionAward(uint8) |
| `16/07` | S2C | `S2C_RemoveQuestCommand` | 4 | 否 | +2:questID(uint16) |
| `16/0b` | S2C | `S2C_CompleteQuestCommand` | 4 | 否 | +2:questID(uint16) |
| `16/0d` | C2S | `C2S_RequestStartRoomQuestCommand` | 4 | 否 | +2:questID(uint16) |
| `16/0e` | S2C | `S2C_AskStartRoomQuestCommand` | 4 | 否 | +2:questID(uint16) |
| `16/0f` | C2S | `C2S_ConfirmStartRoomQuestCommand` | 4 | 否 | +2:questID(uint16) |
| `16/10` | S2C | `S2C_SendSceneQuestListCommand` | 6 | 是 | +2:traceQuestID(uint16), +4:num(uint16), +6:questList(uint16[0]) |
| `16/11` | C2S | `C2S_RequestAcceptNextDailyQuestCommand` | 2 | 否 |  |
| `16/12` | C2S | `C2S_RequestDailyRewardCommand` | 2 | 否 |  |
| `16/13` | S2C | `S2C_QuestFailOperateCommand` | 4 | 否 | +2:failType(uint16) |
| `16/14` | C2S | `C2S_RequestFreshQuestHardCommand` | 2 | 否 |  |
| `16/15` | C2S | `C2S_RequestResetWeekPveQuestCommand` | 2 | 否 |  |
| `16/16` | C2S | `C2S_RequestResetWeekPvpQuestCommand` | 2 | 否 |  |
| `16/17` | S2C | `S2C_SendWeekQuestDataCommand` | 4 | 是 | +2:num(uint16), +4:data(char[0]) |

### Family `0x17` (MatchCommand) — 27 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `17/08` | S2C | `S2C_SendMatchListCommand` | 4 | 是 | +2:num(uint16), +4:dataList(command::match::MatchData[0]) |
| `17/0b` | C2S | `C2S_RequestIntoMatchQueueCommand` | 2 | 否 |  |
| `17/0c` | C2S | `C2S_RequestLeaveMatchQueueCommand` | 2 | 否 |  |
| `17/0d` | S2C | `S2C_StartWaitInMatchQueueCommand` | 2 | 否 |  |
| `17/10` | C2S | `C2S_RequestInviteIntoTeamCommand` | 4 | 是 | +2:num(uint16), +4:userList(uint32[0]) |
| `17/11` | S2C | `S2C_SendTeamDataCommand` | 18 | 是 | +2:teamID(uint32), +6:ownerID(uint32), +10:modeNum(uint8), +11:modeList(uint8[3]), +14:userNum(uint16), +16:num(uint16), +18:data(command::match::MatchTeamUserData[0]) |
| `17/12` | C2S | `C2S_RequestIntoTeamCommand` | 10 | 否 | +2:teamID(uint32), +6:requestUserID(uint32) |
| `17/13` | S2C | `S2C_AddTeamUserCommand` | 123 | 否 | +2:teamID(uint32), +6:data(command::match::MatchTeamUserData) |
| `17/14` | S2C | `S2C_RemoveTeamUserCommand` | 6 | 否 | +2:userID(uint32) |
| `17/15` | C2S | `C2S_SetMatchQueueDataCommand` | 5 | 是 | +2:userNum(uint16), +4:modeNum(uint8), +5:modeList(uint8[0]) |
| `17/16` | S2C | `S2C_SendMatchQueueDataCommand` | 5 | 是 | +2:userNum(uint16), +4:modeNum(uint8), +5:modeList(uint8[0]) |
| `17/17` | S2C | `S2C_SetTeamOwnerCommand` | 6 | 否 | +2:ownerID(uint32) |
| `17/1a` | C2S | `C2S_RequestIntoTeamGroupRoomCommand` | 2 | 否 |  |
| `17/1b` | S2C | `S2C_InviteIntoTeamGroupRoomCommand` | 6 | 否 | +2:waitResponseTimeInSec(uint32) |
| `17/1d` | S2C | `S2C_InviteSupplementMatchCommand` | 10 | 否 | +2:teamGroupID(uint32), +6:maxAcceptSupplementTimeInSec(uint32) |
| `17/1e` | C2S | `C2S_AcceptSupplementMatchCommand` | 6 | 否 | +2:teamGroupID(uint32) |
| `17/1f` | C2S | `C2S_DeclineSupplementMatchCommand` | 6 | 否 | +2:teamGroupID(uint32) |
| `17/20` | S2C | `S2C_InviteIntoTeamCommand` | 42 | 否 | +2:teamID(uint32), +6:requestUserID(uint32), +10:requestUserName(char[32]) |
| `17/21` | C2S | `C2S_RequestKickUserFromTeamCommand` | 6 | 否 | +2:userID(uint32) |
| `17/22` | S2C | `S2C_NotifyWaitReturnMatchQueueFromPrepareRoomCommand` | 6 | 否 | +2:waitReturnMatchQueueTimeInSec(uint32) |
| `17/26` | C2S | `C2S_RequestSetQueueMatchExpertProfessionTypeCommand` | 3 | 否 | +2:expertProfessionType(uint8) |
| `17/27` | S2C | `S2C_SendQueueMatchExpertProfessionTypeCommand` | 7 | 否 | +2:userID(uint32), +6:expertProfessionType(uint8) |
| `17/29` | C2S | `C2S_RequestInviteIntoLeagueTeamCommand` | 3 | 是 | +2:num(uint8), +3:userList(uint32[0]) |
| `17/33` | S2C | `S2C_FreshLeagueTeamPositionCommand` | 3 | 是 | +2:num(uint8), +3:data(command::match::LeagueTeamUserPositionData[0]) |
| `17/34` | S2C | `S2C_SendLeagueTeamDataCommand` | 39 | 是 | +2:leagueTeamID(uint32), +6:leagueTeamName(char[32]), +38:num(uint8), +39:data(command::match::LeagueTeamUserData[0]) |
| `17/37` | S2C | `S2C_SendCurrLeagueMatchDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |
| `17/3d` | S2C | `S2C_SendLeagueMatchHistoryDataCommand` | 6 | 是 | +2:num(uint32), +6:data(char[0]) |

### Family `0x18` (GuideCommand) — 33 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `18/01` | S2C | `S2C_StartGuideToMoveToPosCommand` | 14 | 否 | +2:posX(float32), +6:posZ(float32), +10:range(float32) |
| `18/03` | S2C | `S2C_StartGuideToCarrySceneItemCommand` | 6 | 否 | +2:sceneItemID(uint32) |
| `18/04` | S2C | `S2C_StartGuideToKillNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/05` | S2C | `S2C_StartGuideToCarryNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/06` | S2C | `S2C_ClearGuideToCarrySceneItemCommand` | 6 | 否 | +2:sceneItemID(uint32) |
| `18/07` | S2C | `S2C_ClearGuideToKillNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/08` | S2C | `S2C_ClearGuideToCarryNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/0a` | S2C | `S2C_NotifyShowNoticeCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/0b` | S2C | `S2C_NotifyNotShowNoticeCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/0c` | S2C | `S2C_NotifyShowEfficiencyCommand` | 10 | 否 | +2:posX(float32), +6:posZ(float32) |
| `18/0e` | S2C | `S2C_NotifyShowCenterNoticeCommand` | 6 | 否 | +2:timeInSec(uint32) |
| `18/0f` | S2C | `S2C_SendGuideModeCommand` | 3 | 否 | +2:guideMode(uint8) |
| `18/10` | C2S | `C2S_SelectGuideModeCommand` | 3 | 否 | +2:guideMode(uint8) |
| `18/11` | S2C | `S2C_NotifySightPosCommand` | 10 | 否 | +2:posX(float32), +6:posZ(float32) |
| `18/12` | S2C | `S2C_NotifyUIAnimationCommand` | 6 | 否 | +2:animationID(uint32) |
| `18/13` | S2C | `S2C_NotifySightUserCommand` | 6 | 否 | +2:charID(uint32) |
| `18/15` | S2C | `S2C_StartGuideToLockAttackNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/16` | S2C | `S2C_ClearGuideToLockAttackNpcCommand` | 6 | 否 | +2:npcID(uint32) |
| `18/17` | S2C | `S2C_StartGuideToLockAttackUserCommand` | 6 | 否 | +2:userID(uint32) |
| `18/18` | S2C | `S2C_ClearGuideToLockAttackUserCommand` | 6 | 否 | +2:userID(uint32) |
| `18/19` | S2C | `S2C_CloseUIAnimationCommand` | 6 | 否 | +2:animationID(uint32) |
| `18/1a` | C2S | `C2S_NotifyOpenSmallMapCommand` | 2 | 否 |  |
| `18/1b` | C2S | `C2S_NotifyCloseSmallMapCommand` | 2 | 否 |  |
| `18/1c` | S2C | `S2C_CloseClientFunctionCommand` | 3 | 否 | +2:funcType(uint8) |
| `18/1d` | S2C | `S2C_OpenClientFunctionCommand` | 3 | 否 | +2:funcType(uint8) |
| `18/1e` | S2C | `S2C_SendCampLifeDataCommand` | 6 | 否 | +2:redCampLeftLife(uint16), +4:blueCampLeftLife(uint16) |
| `18/1f` | S2C | `S2C_NotifyGuideModeCommand` | 3 | 否 | +2:pkMode(uint8) |
| `18/20` | S2C | `S2C_NotifySightWanderCommand` | 34 | 否 | +2:lineName(char[32]) |
| `18/21` | C2S | `C2S_NotifyOpenHelpCommand` | 2 | 否 |  |
| `18/22` | C2S | `C2S_NotifyCloseHelpCommand` | 2 | 否 |  |
| `18/23` | S2C | `S2C_SetKeyboardOrMouseEventCommand` | 3 | 否 | +2:need(bool) |
| `18/24` | C2S | `C2S_NotifyMoveKeyboardOrMouseCommand` | 2 | 否 |  |
| `18/25` | S2C | `S2C_NotifyChargeStepCommand` | 3 | 否 | +2:step(uint8) |

### Family `0x1a` (QQCommand) — 2 条

| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |
|---|---|---|---:|---|---|
| `1a/01` | C2S | `C2S_RequestChargeCommand` | 6 | 否 | +2:money(uint32) |
| `1a/02` | S2C | `S2C_SendBuyGoodsDataCommand` | 5 | 是 | +2:result(bool), +3:num(uint16), +5:data(char[0]) |
