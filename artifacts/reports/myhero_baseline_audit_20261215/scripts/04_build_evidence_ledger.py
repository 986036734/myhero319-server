#!/usr/bin/env python3
"""Stage D — Build Numbered Original Evidence Ledger (EV-0001..EV-00xx).

Strictly distinguishes: 文件实测 / 代码静态推断 / 历史日志观察 / 测试假设 / 未知.
Lists cross-version conflicts (319 vs 2013 vs 2022/2024 logs) side-by-side without merging!
"""
from __future__ import annotations

import collections
import csv
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[1]
OUT_DIR = AUDIT_DIR / "04_chains_and_evidence"

EVIDENCE_ROWS = [
    # --- 1. 版本身份与资源基线 ---
    ("EV-0001", "启动与资源加载", "319_baseline",
     "3.19 主基线含 11,028 个文件、704,845,167 字节，附带完整 EngineCore.pdb(110.7MB)/EngineCore.map(30.0MB)/MyHeroes.pdb，核心资源为散装(IsUsePack=0)",
     "artifacts/myhero_319_baseline/weiduan.ini + 01_file_inventory/file_inventory_all_versions.csv",
     "EngineCore.dll SHA256=1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac; IsUsePack=0",
     "文件实测", "已核实", "重新运行 01_build_inventory.py 核对文件数、字节数与 SHA-256", "manifest.csv"),
    ("EV-0002", "启动与资源加载", "319_friend2_diff",
     "第二份玩家 3.19 客户端与 319_baseline 主程序/表/Lua/OSM 完全一致(11,024/11,028 同哈希)，仅 ServerList.html IP 及 2024-10-25 根目录日志不同",
     "artifacts/reports/myhero_friend2_20261214/comparison.csv + exe_241025185712125.log",
     "same=11024; diff=ServerList.html; logs=2024-10-25 18:57:12~19:35:41",
     "文件实测", "已核实", "运行 myhero_friend2_20261214/compare.py 复验哈希", "myhero_friend2_20261214"),
    ("EV-0003", "启动与资源加载", "2013_v3_runtime_baseline",
     "2013 旧版采用单包 Resource.data(6,426 成员) + LZMA 压缩二进制 Data.index.txt(扩展名 .txt 实为二进制且无文件名表，564 条未命名)，与 3.19 散装体系不同",
     "artifacts/myhero_original_baseline_v3/Data.index.txt + Resource.data",
     "Data.index.txt head=00000000128a03004d3f02005d000001; Resource.data SHA256=9e7216bf...",
     "文件实测", "已核实（跨版本差异）", "PairedArchive 展开 6,426 条记录并校验魔数", "test_myhero_feature_coverage"),
    ("EV-0004", "启动与资源加载", "319_baseline",
     "3.19 resource/core.dat 为字节异或 0xF1 的标准 ZIP（38 成员 CRC 全通过）；resource/table/tbl32.7z 含全部 76 张 .tbl32 与散装一致",
     "artifacts/myhero_319_baseline/resource/core.dat & resource/table/tbl32.7z",
     "core.dat head=a1baf2f5 (XOR 0xF1 -> PK\\x03\\x04); tbl32.7z=76 entries",
     "文件实测", "已核实", "01_build_inventory.py 展开验证 archive_members_expanded.csv", "01_file_inventory"),

    # --- 2. 协议总表与登录握手（含 319 vs 2013 冲突并列） ---
    ("EV-0005", "账号与角色", "319_baseline",
     "EngineCore.dll command::ParseCommand 跳转表(0x1012b310) + PDB eGameEvent(0x0c6c..0x0c8c) 精确证明 3.19 有 21 个有效指令大类与 725 个具名指令结构体",
     "artifacts/myhero_319_baseline/EngineCore.dll @ 0x1012b310 + EngineCore.pdb TPI",
     "family 0x00..0x1a -> 725 commands (100% resolved) + 11 embedded .proto (66 messages)",
     "文件实测", "已核实", "重新运行 tools/extract_myhero_319_protocol.py", "myhero_319_protocol_spec.json"),
    ("EV-0006", "账号与角色", "319_baseline",
     "3.19 平台版本号 0x77FCE3D5，网关版本号 0x00C7EAE9；01/03 重定向包长 116B（IP 在 +4，ticket/accountName 在 +68）",
     "MyHeroes.exe @ 0x00408D4B; EngineCore.dll @ 0x10032680 & 0x1012AA12; EngineCore.pdb S2C_NotifyConnectGateway",
     "PLATFORM_VERSION=0x77FCE3D5; GATEWAY_VERSION=0x00C7EAE9; +4:gatewayIP[64], +68:accountName[48]",
     "代码静态推断", "已核实（实机验证）", "核对 PDB 结构体偏移与 test_myhero_319_gateway.py", "test_myhero_319_gateway"),
    ("EV-0007", "账号与角色", "2013_v3_runtime_baseline",
     "【版本差异并列】2013 旧版 01/03 accountName 在 +20 而非 +68，版本号与 3.19 不同，两版登录包不可混用",
     "server/myhero_319_gateway.py:43 vs server/myhero_gateway.py",
     "2013 offset=+20 vs 3.19 offset=+68",
     "代码静态推断", "已核实（跨版本冲突并列）", "比对两版 EngineCore.dll 重定向解析", "test_myhero_319_gateway"),
    ("EV-0008", "账号与角色", "319_baseline",
     "3.19 启动器与 EngineCore!Relogin(0x103DB2B6) 用 strncpy_s(...,32,_TRUNCATE) 将 32 字符 MD5 截断为 31 字符+NUL",
     "MyHeroes.exe @ 0x00408DCB; EngineCore.dll @ 0x103DB2B6..103DB2C0",
     "slot regex=[0-9a-f]{31}\\0",
     "代码静态推断", "已核实（实机验证）", "反汇编 0x103DB2B6 及 3.19 实机登录日志", "Accounts319.verify_native"),
    ("EV-0009", "账号与角色", "319_baseline",
     "3.19 创角分开发性别(03/02, 3B)与命名(07/22, 39B)；名字须满足 UTF-8<=24B、本地长度 4..18(GBK) 且过 KeyCharacter；改名成功回 07/23 + 07/33(34B)",
     "EngineCore.dll @ 0x100B8179, 0x1007E8A5, 0x1007E970, 0x100615EC",
     "03/02 +2:sex(u8); 07/22 +2:type(u8), +3:itemID(u32), +7:name[32]; 07/33 +2:name[32]",
     "代码静态推断", "已核实（实机验证）", "3.19 实机创角与重登复查", "test_myhero_319_gateway"),

    # --- 3. 广场与大厅 ---
    ("EV-0010", "大厅", "319_baseline",
     "3.19 广场 square.osm 含 8 个建筑节点（公会 11015 为 3.19 新增，其余 7 座坐标全部相对 2013 变化）；家园 11020 配置 IsLoad=0 且无场景节点",
     "artifacts/myhero_319_baseline/resource/table/SquareNpcInfo.tbl32 + square.osm + map_notes.md",
     "8 nodes Type=Removed IsLoad=1; ID=11015 Club(new); ID=11020 Home IsLoad=0",
     "文件实测", "已核实", "读取 SquareNpcInfo.tbl32 与 square_buildings.csv", "03_data_and_code"),
    ("EV-0011", "大厅", "319_friend2_diff",
     "2024-10-25 历史日志 5 次加载 square.osm 后记录的 02/0d 同步结束类型均为 0（非 1），当前 3.19 原型发 1 需双路径实机对照",
     "artifacts/reports/myhero_friend2_20261214/copy/exe_241025185712125.log:146,12420,14881,44825,45095",
     "5/5 square loads logged loadDataType=0",
     "历史日志观察", "待实机双路径复核", "对比停留广场与立即进大厅两种路径的 02/0d 行为", "GAP-0006"),
    ("EV-0012", "大厅", "319_baseline",
     "3.19 进大厅走 02/06 -> 02/07(needIntoRoomList=1) + 0e/06(RoomList)；RoomList.lua 默认频道 2(eGameChannelType_Newer)，房间状态码为 1=等待/3=加载/4=战斗",
     "resource/Interface/RoomList.lua:27; EngineCore.dll @ 0x10040E76, 0x10145675..10145743",
     "eGameChannelType_Newer=2; RoomData=51B; state: 1=wait, 3=loading, 4=fighting",
     "代码静态推断", "已核实（实机验证）", "对比 RoomList.lua 与 3.19 实机进大厅日志", "test_myhero_319_gateway"),
    ("EV-0013", "大厅", "2013_v3_runtime_baseline",
     "【版本差异并列】2013 旧版房间列表状态码为 1/2/3，而 3.19 为 1/3/4（跳过 2）",
     "server/myhero_319_rooms.py:99 vs server/myhero_room_list_codec.py",
     "2013 states=(1,2,3) vs 3.19 states=(1,3,4)",
     "代码静态推断", "已核实（跨版本冲突并列）", "核对 3.19 EngineCore.dll 0x10145675..10145743", "Rooms319.listing"),

    # --- 4. 背包、商城、货币、VIP ---
    ("EV-0020", "商城与货币", "319_baseline",
     "3.19 三货币由 15/03 S2C_SendMoneyCommand(14B) 下发：+2 diamond(钻石/非绑定), +6 blueStone(蓝宝石/绑定), +10 star(星星/游戏币)",
     "EngineCore.pdb S2C_SendMoneyCommand; EngineCore.dll @ 0x10064539; resource/Interface/Shop.lua:57-59",
     "struct<BBIII>(15,3,diamond,blueStone,star); Shop.lua:57 蓝宝石, :58 钻石, :59 星星(游戏币)",
     "文件实测", "已核实（实机验证）", "已通过 3.19 实机账号 986036734 发放 30,000 星星验证", "myhero_319_battle_20261214"),
    ("EV-0021", "商城与货币", "319_baseline",
     "3.19 商城购买 06/1b(C2S_BuyShopItemCommand) 与赠送 06/2d 承载 Item.proto BuyItemData(destUserName, text, repeated ShopItemData)",
     "EngineCore.dll @ 0x108fd070 (Item.proto); EngineCore.pdb C2S_BuyShopItemCommand; 0x10066440 Lua_ShopBuyOneItem",
     "06/1b: +2 itemOperType(u8), +3 num(u16), +5 BuyItemData_pb",
     "文件实测", "已核实（未实机验收）", "比对 Item.proto 与 ParseItemCommand(0x10063d20)", "GAP-0011"),
    ("EV-0022", "背包与道具", "319_baseline",
     "3.19 背包道具下发 06/01(S2C_AddItemUserCommand) 含 10B ItemSerialize 头(serialID, baseID, ItemLocation, size) + ItemAttribute.proto 变长负载",
     "EngineCore.pdb S2C_AddItemUserCommand; EngineCore.dll @ 0x108f9290 (ItemAttribute.proto)",
     "ItemAttribute: 1:num, 2:bind, 3:overdueTimeInSec, 4:overdue, 6:used, 8:validtimes, 10:initTimeInDay",
     "文件实测", "已核实（未实机验收）", "用 3.19 客户端验收 06/01/06/02 下发与背包显示", "GAP-0011"),
    ("EV-0023", "VIP", "319_baseline",
     "VipLevel.tbl32 与 VipType.tbl32 定义 5 级 VIP 成长阈值(3000..200000)、每日成长(+10/+15)及 11 项具体特权字段；到期提醒走 07/4c -> OnVipOverTimeMessageBox",
     "resource/table/VipLevel.tbl32 & VipType.tbl32; resource/Interface/vip.lua:304-346; EngineCore.dll @ 0x1005d210",
     "maxGrowValue=3000/13000/36000/50000/200000; vipPackageGridNum=25; addWarAwardExpPercent=0.1..0.5",
     "文件实测", "已核实（未实机验收）", "核对 VipLevel.tbl32 全表与 07/49..4c 结构", "GAP-0014"),
    ("EV-0024", "邮件与奖励", "319_baseline",
     "【版本差异并列】3.19 LoginSignReward ID 0 改为 9401（2013 为 9994，3.19 ItemBase 无 9994）；SignDayReward 7/14/21/28 天为 9401/9410/9411/9412；07/62 携带 SignRewardDayList Protobuf",
     "resource/table/LoginSignReward.tbl32 & SignDayReward.tbl32; UserData.proto SignRewardDayList; EngineCore.pdb 07/62",
     "07/62: +2 continueDayNum(u8), +3 isTodaySign(bool), +4 isHaveWeekReward(bool), +5 maxRepairNum(u8), +6 num(u16), +8 pb",
     "文件实测", "已核实（跨版本冲突并列）", "对比 2013 与 3.19 两版 LoginSignReward 表", "myhero_319_intake_20261214"),

    # --- 5. 好友、聊天、公会、邮件 ---
    ("EV-0025", "好友与聊天", "319_baseline",
     "好友/黑名单/推荐/大厅玩家/公会成员统一复用 114B CommonListData(FriendUserData=115B 末尾多 isInter)；好友上下线被动推送为 0d/25",
     "EngineCore.pdb 0d/01, 0d/03, 0d/1b, 0d/25, 0d/28; resource/Interface/Friend.lua",
     "0d/25: +2 charID(u32), +6 isOnline(bool); CommonListData=114B",
     "文件实测", "已核实（未实机验收）", "比对 ParseRelationCommand(0x100646a0)", "04_sample_chains"),
    ("EV-0026", "好友与聊天", "319_baseline",
     "3.19 聊天广播 05/03 -> 05/05(44B 头含 state/vipLevel/blueLevel) 支持 7 个频道(1喇叭/2公会/3房间/4队伍/5当前/6小喇叭/7GM)；私聊 05/04 -> 05/06 & 05/0b",
     "EngineCore.pdb command::chat::ChatChannel & 05/03..05/0b; ChatManager",
     "05/05: +2 channel, +3 charID, +7 sender[32], +39 state, +40 vipLv, +41 blueLv, +42 size, +44 text",
     "文件实测", "已核实（未实机验收）", "核对 ParseChatCommand(0x10063cd0)", "04_sample_chains"),
    ("EV-0027", "组队与公会", "319_baseline",
     "3.19 新增完整公会系统：45 条 0a/* 指令 + Club.proto(ClubDetailData/SelfClubData/ClubSkillDataList) + ClubSkill.tbl32(78 行)；实机已捕获 0a/01(建会) 与 0a/09(列表)",
     "EngineCore.dll @ 0x100a9e60 ClubManager::OnClubS2CMessage; Club.proto; local319_20261214_232744_486991.err.log",
     "0a/01=70B+notice; 0a/09=2B; ClubSkill.tbl32=78 rows",
     "文件实测", "已核实（实机发包已捕获）", "在本地 3.19 客户端点击公会入口复现 0a/01 & 0a/09", "GAP-0015"),
    ("EV-0028", "邮件与奖励", "319_baseline",
     "3.19 邮件列表 12/09 -> 12/06(MailTitleList.proto)、详情 12/02 -> 12/07(MailDetail.proto)、被动新邮件推送 12/08(newMailNum)",
     "EngineCore.dll @ 0x100645b0 ParaseMailCommand; Mail.proto; local319_20261214_232744_486991.err.log",
     "12/08: +2 newMailNum(u32); 12/09=2B (captured live)",
     "文件实测", "已核实（实机发包已捕获）", "核对 Mail.proto 与 Mail.lua", "04_sample_chains"),
    ("EV-0029", "邮件与奖励", "319_friend2_diff",
     "2022 与 2024 两份历史玩家日志均出现 MagicBox 界面回调与 img_dajiang4 空对象日志提示，证实魔盒功能在历史运行期活跃",
     "exe_220307155609230.log:13262,18967; exe_241025185712125.log:48-50",
     "MagicBox img_dajiang4 nil object warning",
     "历史日志观察", "已核实（现象原因待实机排查）", "核对 Lottery/MagicBox 槽位数量与 07/28 下发", "myhero_friend2_20261214"),

    # --- 6. 玛雅黄金城 ID 3 vs ID 503、场景坐标与机关 ---
    ("EV-0030", "战斗与结算", "319_baseline",
     "玛雅黄金城 ID 3(ModeType=1 抢公主, unlockLv=11, Skin=LDPricess, 无 TeamLifeList) 与 ID 503(ModeType=8 团队乱斗, unlockLv=1, Skin=LDTeamPK, TeamLifeList=50;100;150) 共用 huangjincheng.osm 但玩法与协议完全不同",
     "artifacts/myhero_319_baseline/resource/table/GameMap.tbl32 (ID=3, 503, 808, 809)",
     "ID 3: Mode=1 Skin=LDPricess; ID 503: Mode=8 Skin=LDTeamPK TeamLife=50;100;150; ID 808/809: Mode=10",
     "文件实测", "已核实（严禁混推）", "直接解析 GameMap.tbl32 核对字段", "04_sample_chains"),
    ("EV-0031", "战斗与结算", "319_baseline",
     "huangjincheng.osm 中已文件实测王座与牢房静态模型原点坐标，但未包含任何职业建筑(11000..11009)、哨塔(12000..12002)或树矿(20000..20009)实体",
     "artifacts/myhero_319_baseline/resource/Map/huangjincheng/huangjincheng.osm",
     "wangzuoB=(-65.006,16.053,-43.531); wangzuoR=(66.122,19.452,-43.564); dilao=(-34.465,7.949,-9.028); dilao_R=(36.784,7.949,-8.652)",
     "文件实测", "已核实（仅模型原点，非交互中心）", "解析 huangjincheng.osm 全部 entity 节点", "GAP-0001"),
    ("EV-0032", "战斗与结算", "319_baseline",
     "myhero.ini:28-29 公主特效注释仅定义引导特效名称(05蓝牢红公主/08蓝座蓝公主/07红座红公主/06红牢蓝公主)；myhero.ini:51 注释显式提及原服配置文件 SavePrincessConfigTable.xml",
     "artifacts/myhero_319_baseline/myhero.ini:21-29,51",
     "PrincessEffName=...05;...08;...07;...06; L51: 需要将此参数数值同步到SavePrincessConfigTable.xml服务器文件中",
     "文件实测", "已核实（特效引导≠交互中心）", "直读 myhero.ini 原文核对", "03_developer_comments_and_notes"),
    ("EV-0033", "战斗与结算", "319_baseline",
     "2022 日志实证黄金城密道 2 号线终点为 (21.549454, 10.646045, 43.259460)，与 3.19 huangjincheng.osm 变换后曲线终点误差 <0.000001；2024 日志补证 3 号线进道前含状态 508",
     "exe_220307155609230.log (806 条); exe_241025185712125.log:13933-14150 (137 条); portal_tracks.csv",
     "Line2 end=(21.549454, 10.646045, 43.259460); Line3 status=508",
     "历史日志观察", "已核实", "核对 myhero_friend2_20261214/portal_tracks.csv", "portal_endpoints.csv"),
    ("EV-0034", "战斗与结算", "319_baseline",
     "【版本差异并列】3.19 与 2013 同名 12 张场景地图中 11 张碰撞网格三角形不同（黄金城 1680->3076，新手图 982->618，仅冰雪竞技场完全相同），3.19 服务端必须使用 3.19 自身 OSM 碰撞网格",
     "artifacts/reports/myhero_friend2_20261214/collision_diff.csv",
     "huangjincheng 1680->3076 tris; xinshou 982->618 tris; bingxuejingjichang identical",
     "文件实测", "已核实（跨版本冲突并列）", "运行 myhero_friend2_20261214/extract.py 复核", "collision_diff.csv"),

    # --- 7. 3.19 战斗协议核心变化（含 319 vs 2013 冲突并列） ---
    ("EV-0035", "战斗与结算", "319_baseline",
     "3.19 移动包 04/03=30B、跳移 04/2c=33B、跳跃 04/08=22B、转向 04/47=3B；坐标为 int16 + uint8/255（负坐标亦用加法）；角色出生 04/01 引擎内部对 posY 加 1.5",
     "EngineCore.pdb 04/03, 04/2c, 04/08, 04/47; EngineCore.dll @ 0x10080490, 0x10083ab4, HandleAddCharacter+0x1e6",
     "Coordinate=(i16 + u8/255.0); 04/03->04/04(33B); 04/47->04/48(7B)",
     "代码静态推断", "已核实（实机验证）", "test_myhero_319_gateway 双会话移动与转向测试", "test_myhero_319_gateway"),
    ("EV-0036", "战斗与结算", "319_baseline",
     "【版本差异并列】3.19 技能攻击请求 C2S 08/01 头为 18B（+13 新增 float userPosY，+17 为 defencerNum），而 2013 旧版为 14B 头（无 userPosY）；不可直接复用 2013 解码器",
     "EngineCore.pdb C2S_AttackSkillUpUserCommand (sz=18) vs server/myhero_combat_codec.py (2013, 14B)",
     "3.19: +2 skillID(u16), +4 lv(u8), +5 destX(f32), +9 destZ(f32), +13 userPosY(f32), +17 num(u8), +18 Defencer[6B]",
     "文件实测", "已核实（跨版本冲突并列）", "核对 myhero_319_protocol_spec.json 08/01", "GAP-0002"),
    ("EV-0037", "战斗与结算", "319_baseline",
     "【版本差异并列】3.19 场景切换 S2C 04/14 扩展为 14B(+2 mapID, +4 sceneType, +5 initTimeInMsec[u64], +13 pkMode)，而 2013 旧版为 5B",
     "EngineCore.pdb S2C_IntoSceneCommand (sz=14); server/myhero_319_scene.py:43",
     "struct<BBHBQB>(4, 0x14, map_id, 0, now_ms, mode)",
     "文件实测", "已核实（实机验证，跨版本冲突并列）", "3.19 实机加载 401/601 验证通过", "test_myhero_319_gateway"),
    ("EV-0038", "战斗与结算", "319_baseline",
     "【版本差异并列】3.19 原生新增战士举盾格挡指令 08/29(PrepareToShieldUp)、08/2a(ShieldDown)、08/2b(NotifyShieldUp)、08/2c(NotifyShieldDown) 及变树 08/26..27，2013 旧版客户端无此四条指令",
     "EngineCore.pdb 08/26..08/2c; EngineCore.map CharacterService.obj @ 0x102685a0, 0x102cb950",
     "08/29(2B), 08/2a(2B), 08/2b(6B: charID), 08/2c(6B: charID)",
     "文件实测", "已核实（未实机验收）", "核对 CharacterService 构造函数 0x102cb950/970", "04_all_chains_catalog"),
    ("EV-0039", "战斗与结算", "319_friend2_diff",
     "2024-10-25 历史日志实证首局岩浆竞技场 100 次 AddBuff 345(heianjisi_xixuelian) 均在同一秒紧跟另一对象的 505(heianjisi_shengmingxishou_done)，而旧 2013 服务端对双方均发 345",
     "artifacts/reports/myhero_friend2_20261214/lifesteal_pairs.csv + exe_241025185712125.log",
     "100/100 paired: buff 345 (caster) <-> buff 505 (target), Time=0",
     "历史日志观察", "已核实（需实机复验归属）", "比对 StatusBase.tbl32 345/505 与施法者对象ID", "myhero_friend2_20261214"),
    ("EV-0040", "战斗与结算", "319_friend2_diff",
     "2024 历史日志四局实战均呈现完整战局序列：LoadRoom(Reverse 0->1) -> 加载OSM -> LoadRoomComplete -> SendRunningSceneUserData(Time:19) -> SyncFinish(1) -> 结算(0e/3b) -> 准备房(201/202) -> NotifyReturnPrepareScene(0e/55)",
     "artifacts/reports/myhero_friend2_20261214/timeline.csv + exe_241025185712125.log",
     "4 matches: 岩浆竞技场(101), 玛雅黄金城x2(202/201), 龙墓群岛(505)",
     "历史日志观察", "已核实", "核对 timeline.csv 与 0e/3b(68B) 结构体", "04_sample_chains"),
    ("EV-0041", "被动通知与底层系统", "319_baseline",
     "2022-03-07 历史日志实证 16:33:44 断线(10060) -> 16:33:52 GatewayLoginError:1 -> 16:33:59 自动重进黄金城 -> 16:34:17 正常结算；PDB 对应 02/14 & 0e/39..3a 离线保护机制",
     "artifacts/myhero_319_baseline/exe_220307155609230.log; EngineCore.pdb 02/14, 0e/39, 0e/3a",
     "16:33:44 10060 -> 16:33:59 reload huangjincheng -> 16:34:17 settle",
     "历史日志观察", "已核实", "核对 myhero_319_intake_20261214/history.csv", "04_sample_chains"),

    # --- 8. 明确标为「测试假设」与「未知」的边界项 ---
    ("EV-0042", "战斗与结算", "319_local_runtime",
     "【测试假设，非原版】artifacts/runtime_319/scene_starts.json 的 15 场景 252 个出生点由碰撞网格本地推算生成，尚无原服坐标证据",
     "tools/build_myhero_319_spawns.py + artifacts/runtime_319/scene_starts.json",
     "15 scenes, 252 collision-checked candidate spawns (provisional)",
     "测试假设", "仅本地占位（严禁当作原版坐标）", "须标明 [重构版自定] 并待后续录像/记忆校准", "GAP-0001"),
    ("EV-0043", "战斗与结算", "319_baseline",
     "【未知】全部战斗地图中职业建筑(11000..11009)、哨塔(12000..12002)、树/矿(20000..20009)、弹簧/宝箱/刷怪波次原服权威坐标与刷新间隔均未取得",
     "01_file_inventory/unobtained_sources.md (UNOB-01, UNOB-02)",
     "SavePrincessConfigTable.xml 及全图服务端布点配置未取得",
     "未知", "原版行为未确认", "须通过地图编辑器/录像对照建立 [重构版自定] 配置文件", "GAP-0001"),
    ("EV-0044", "战斗与结算", "319_baseline",
     "【未知】原服真实伤害/暴击/减伤公式、魔盒/战后宝箱/福袋概率权重、ELO 增减算法、公会升级与退会冷却规则均未取得",
     "01_file_inventory/unobtained_sources.md (UNOB-01, UNOB-03)",
     "客户端仅持有表现表(SkillBase/StatusBase/FightBox/FuDai)与协议结构，无原服裁定源码",
     "未知", "原版行为未确认", "重构实现时必须统一以 [COMPAT-POLICY] 注释与配置表显式隔离", "GAP-0003"),
    ("EV-0045", "被动通知与底层系统", "319_baseline",
     "【未上线残留实证】广场家园 11020(SquareNpcInfo IsLoad=0, square.osm 无节点) 与拍卖行(AuctionCommandBase 无子指令)在 3.19 客户端无完整可执行链路",
     "resource/table/SquareNpcInfo.tbl32 (ID=11020); EngineCore.pdb command::base::AuctionCommandBase",
     "IsLoad=0; 0 derived commands under AuctionCommandBase",
     "文件实测", "已核实（不纳入首期重构）", "核对 PDB TPI 继承链与 square.osm", "F36"),
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fields = [
        "evidence_id", "subsystem", "client_version", "conclusion", "file_and_location",
        "raw_value_or_code", "evidence_type", "trust_status", "verification_method", "related_test_or_bug",
    ]
    with (OUT_DIR / "evidence_ledger.csv").open("w", encoding="utf-8-sig", newline="") as fp:
        w = csv.writer(fp)
        w.writerow(fields)
        for row in EVIDENCE_ROWS:
            w.writerow(row)

    by_type = collections.Counter(r[6] for r in EVIDENCE_ROWS)
    by_ver = collections.Counter(r[2] for r in EVIDENCE_ROWS)
    md = [
        "# 交付物 ④-C：带唯一编号的原版证据总表（`EV-0001..EV-0045`）",
        "",
        "> **证据纪律**：严格区分 `文件实测` / `代码静态推断` / `历史日志观察` / `测试假设` / `未知`；跨版本冲突（`319_baseline` vs `2013_v3_runtime_baseline` vs `319_friend2_diff` vs `319_local_runtime`）全部并列登记，绝不强行合并。",
        "",
        "## 1. 证据分布统计",
        "",
        "- **按证据类型**：" + "、".join(f"`{k}`: {v} 条" for k, v in by_type.items()),
        "- **按客户端版本来源**：" + "、".join(f"`{k}`: {v} 条" for k, v in by_ver.items()),
        "",
        "## 2. 证据总表（完整机读版见 `evidence_ledger.csv`）",
        "",
        "| 编号 | 所属功能 | 版本来源 | 证据类型 | 可信状态 | 结论摘要 | 定位 | 关联项 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in EVIDENCE_ROWS:
        md.append(f"| `{r[0]}` | {r[1]} | `{r[2]}` | **{r[6]}** | {r[7]} | {r[3]} | `{r[4]}` | `{r[9]}` |")
    (OUT_DIR / "04_evidence_ledger.md").write_text("\n".join(md), encoding="utf-8")
    print(f"DONE Stage D evidence ledger: {len(EVIDENCE_ROWS)} items, types={dict(by_type)}")


if __name__ == "__main__":
    main()
