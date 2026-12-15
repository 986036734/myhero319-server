#!/usr/bin/env python3
"""Read-only feature-coverage audit of every MyHero archive record.

What this tool answers
----------------------
1. Which *function* each of the 6426 ``Resource.data`` records serves, with the
   shipped consumer that proves it (TBLX cell, ``oe_scene`` node, ``.jbo`` model
   document, effect/skill script reference, material-library declaration, or an
   ``EngineCore.dll`` string literal).  Every record gets exactly one primary
   category, so ``sum(category counts) == 6426`` and no record is skipped.
2. Which of the 60 TBLX tables the legacy ``EngineCore.dll`` actually names, and
   which table fields link tables to assets or to other tables.
3. Where the local-exists -> discoverable -> registered -> server-message ->
   runtime-accepted chain breaks, per feature.
4. Which server state/reply is still missing, with an executable next step.

What this tool does not do
--------------------------
No writes outside ``--output``; no service or client start/stop; no database,
client, config or PE modification; no network; no PE/Lua execution.  It never
repacks resources.  Binary Ogre meshes are only walked for material and skeleton
name chunks; geometry is never decoded, so a truncated mesh is reported as
"light parser stopped", never as corruption.

Name policy
-----------
``Data.index.txt`` carries no name table, so a record name is only accepted when
both filename CRC32 keys match the archive key (shared rule with the existing
inventory).  Names are evidence of *identity*, not of *use*; use requires a
consumer edge.  Tokens that resolve in another namespace (MyGUI skin, JBO
locator, material block, effect/skill template) are recorded with that
namespace instead of being called missing files.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.build_myhero_data_index import parse_data_index
from tools.myhero_ui_image_links import index_entries, mygui_links, tga_info
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc
from tools.preview_myhero_square_scene import chunks

SCHEMA_VERSION = 1
KIND = "myhero_feature_resource_coverage"

DEFAULT_CLIENT = ROOT / "artifacts/myhero_original_baseline_v3"
DEFAULT_INVENTORY = ROOT / "artifacts/reports/myhero_battle_map_inventory_20261130_v2.json"
DEFAULT_HINTS = ROOT / "artifacts/recovered_resource_names_sina/manifest.csv"
DEFAULT_MAPS_REPORT = ROOT / "artifacts/reports/myhero_all_maps_resource_audit_after_skill_20261201.json"
DEFAULT_TERRAIN_REPORT = ROOT / "artifacts/reports/myhero_terrain_speed_review_20261201.json"
DEFAULT_RUNTIME_STATE = ROOT / "artifacts/runtime/myhero_gateway_state.json"
DEFAULT_EFFECT_CANDIDATES = ROOT / "artifacts/myhero_battle_script_candidates_20261130_v2"
DEFAULT_OUTPUT = ROOT / "artifacts/reports/myhero_feature_resource_coverage_20261201.json"

EXPECTED_SHA256 = {
    "Resource.data": "9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e",
    "Data.index.txt": "18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6",
    "EngineCore.dll": "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00",
}

# Functional taxonomy.  The order is also the tie-break when one record is
# referenced from several features; 'shared_fx' is deliberately late because a
# shared template is the least specific claim we can make.
CATEGORIES: dict[str, str] = {
    "bootstrap_runtime": "启动引导与资源索引（core.dat、配置、压缩外壳）",
    "login_server_select": "登录、选服、公告/网站入口",
    "character_create_select": "建角、选角、随机名/称号字库",
    "lobby_square": "广场大厅、广场 NPC 与建筑",
    "prepare_room": "准备房间与房间展示",
    "battle_map_environment": "战斗地图、地形、天空/水面与场景模板",
    "scene_template": "未被 GameMap/DLL 引用的场景模板（用途待证）",
    "battle_combat": "职业、武器、技能、状态、命中与死亡表现",
    "inventory_equip": "背包、装备、套装、开孔与物品效果",
    "shop_mall": "商城、分页、VIP 与名牌价格",
    "magicbox": "魔盒窗口与抽奖格",
    "quest_task": "任务/日常任务（本地无数据表，待证）",
    "ranking": "排行榜（本地无数据表，待证）",
    "reward_signin": "签到、新手与在线奖励、引导奖励",
    "gather_build": "采集物、建筑与建造",
    "ui_media_audio": "界面布局/皮肤、光标、字体、表情与音效",
    "shared_fx": "跨功能共用的特效模板、材质库与贴图",
    "dev_tooling": "开发期工具产物（3ds Max 脚本与导出日志）",
    "unresolved": "未能归属：无名称且无消费证据",
}

TYPE_ALIASES = {
    "ogre_scene_xml": "oe_scene",
    "ogre_mesh_xml": "jbo_model",
    "ogre_material": "material_library",
}

TEXT_TYPES = frozenset({
    "xml", "oe_scene", "jbo_model", "shapes_xml", "tblx", "lua", "text",
    "effect_script", "skill_script", "material_library", "maxscript",
})
MESH_TYPE = "ogre_mesh"

# File-suffix namespaces.  A table cell such as "caijizhe" is only a file when a
# shipped document shows the suffix; every rule is checked against archive keys
# at run time, never assumed.
FILE_SUFFIXES = (
    "", ".jbo", ".mesh", ".skeleton", ".material", ".dds", ".tga", ".png",
    ".jpg", ".effect", ".skill", ".osm", ".ogg", ".xml", ".lua", ".ttf",
)

REFERENCE_SUFFIX = re.compile(
    r"\.(?:tbl32|jbo|osm|mesh|skeleton|material|effect|skill|dds|tga|png|jpe?g|"
    r"ogg|wav|xml|layout|lua|program|comp|ttf|cg|hlsl|fx)$", re.I)

SKIN_DECL = re.compile(r'<Resource\b[^>]*\btype="ResourceSkin"[^>]*>', re.I)
SKIN_NAME = re.compile(r'\bname="([^"]+)"')
SKIN_TEXTURE = re.compile(r'\btexture="([^"]+)"')

# Table -> function.  'feature' is the primary functional category; 'purpose'
# is the runtime responsibility derived from the shipped row schema.
TABLE_PURPOSE: dict[str, tuple[str, str]] = {
    "GameUpdateInfo": ("login_server_select", "登录后公告/更新要点文本，客户端按 ID 顺序展示"),
    "TestItem": ("dev_tooling", "测试用道具名表（9 行），无引擎静态引用"),
    "ShortMark": ("character_create_select", "单字符名字符号库（196 行）"),
    "SceneObjectBase": ("gather_build", "场景物件基类（蛋糕），obj/osm 与质量"),
    "WebSiteTable": ("login_server_select", "登录界面/公告跳转的官网 URL"),
    "HeroNews": ("login_server_select", "大厅新闻位：皮肤、图片、链接类型、跳转"),
    "SuitTab": ("inventory_equip", "套装页：套装名到 EquipBase ID 组合"),
    "VipOpen": ("shop_mall", "VIP 开通：时效、价格、折扣率与折扣窗口"),
    "ItemBase": ("inventory_equip", "物品主表：堆叠、价格、图标、使用效果与模型"),
    "ItemBuffEffect": ("inventory_equip", "物品附带 Buff 的文案与图标"),
    "ArsenalData": ("gather_build", "建筑/采集者武器与建造按钮（名称、图标、技能名）"),
    "LongMark": ("character_create_select", "双字符名字符号库（91 行）"),
    "ArtNameX": ("character_create_select", "名字首字候选（439 行）"),
    "KeyCharacter": ("character_create_select", "角色名敏感词过滤"),
    "FriendRecommend": ("lobby_square", "好友推荐：等级段、人数、经验与推荐地图"),
    "SkillBase": ("battle_combat", "技能主表：CD、伤害类型、范围、目标数与七类特效槽"),
    "PackageOpen": ("inventory_equip", "背包/包裹分阶段解锁：等级与花费"),
    "PopMenuConfig": ("ui_media_audio", "右键/弹出菜单按钮集合与禁用集合"),
    "CharacterLevel": ("reward_signin", "等级曲线、战场结算奖励参数、抽奖格开启花费"),
    "ShopTab": ("shop_mall", "商城一级/二级分页标题"),
    "ToughNameY": ("character_create_select", "名字尾字候选（353 行）"),
    "LoginSignReward": ("reward_signin", "每日签到第 N 天奖励（经验/钻/星/蓝钻/物品）"),
    "RoomRandomName": ("prepare_room", "房间随机名（4 条）"),
    "Label": ("shop_mall", "名牌/称号：解锁等级、价格、界面资源"),
    "UserReward": ("reward_signin", "按类型和阶段发放的新手与在线奖励（经验/钻/星/蓝钻/物品）"),
    "Continent": ("battle_map_environment", "大陆分组名（8 条），无引擎静态引用"),
    "MaterialEffectInfo": ("shared_fx", "模型材质切换：有/无特效两套材质与播放次数"),
    "Twinkling": ("ui_media_audio", "界面闪烁图与 alpha 节奏"),
    "EquipBase": ("inventory_equip", "装备主表：职业、部位、绑定、属性与装备特效"),
    "VipLevel": ("shop_mall", "VIP 等级权益：包裹格、结算加成、折扣、额外次数"),
    "GameMode": ("battle_map_environment", "模式到地图集合、胜利条件、按钮皮肤"),
    "TableMessageInfo": ("ui_media_audio", "通用弹窗标题/正文/按钮文案（100 行）"),
    "ArtNameY": ("character_create_select", "名字次字候选（424 行）"),
    "SquareNpcInfo": ("lobby_square", "广场 NPC：NpcID、名字偏移、可点击与禁用图"),
    "SceneObj": ("lobby_square", "场景对象映射：baseNpcID/baseItemID 到场景实例"),
    "ShopItem": ("shop_mall", "商城货架：分页、位置、物品 ID、阶梯价、绑定"),
    "StatusBase": ("battle_combat", "状态/Buff：起止循环特效、类型、时长、变怪与音效"),
    "SystemMessageStringInfo": ("ui_media_audio", "系统频道消息文本与显示位置（354 行）"),
    "Guide": ("reward_signin", "新手引导奖励：货币、经验、物品列表"),
    "SceneBuildBase": ("gather_build", "可建造建筑：模型、等级、帮助文本"),
    "NpcBase": ("lobby_square", "NPC/建筑模型定义：obj/osm、材质列表、可攻击"),
    "ServerList": ("login_server_select", "服务器列表：名称、状态、IP、端口"),
    "SimpleTip": ("ui_media_audio", "加载/切换场景提示语"),
    "SkillTarget": ("battle_combat", "技能目标规则：位置集合、类型、阵营关系"),
    "Suite": ("inventory_equip", "套装组：成员物品 ID 与套装 Buff 列表"),
    "ActionRule": ("battle_combat", "动作状态机：动作名、可切换/互斥集合"),
    "ToughNameX": ("character_create_select", "名字首字扩展库（341 行）"),
    "EventSound": ("ui_media_audio", "事件到音效文件（击杀等 27 条）"),
    "RandomName": ("character_create_select", "随机名男女字库（1007 行）"),
    "DoubleMark": ("character_create_select", "双列符号对（110 行）"),
    "EnglishName": ("character_create_select", "英文名候选（776 行）"),
    "GameMap": ("battle_map_environment", "地图表：osm 文件、模式、人数/时长、小地图、BGM"),
    "ProfessionLevel": ("battle_combat", "职业等级：技能解锁、锁定目标、图标与特殊技能"),
    "UILinkFunction": ("ui_media_audio", "界面跳转：UIType 到物品/其它 ID"),
    "ActionSound": ("ui_media_audio", "动作到音效文件、延迟、距离与播放概率"),
    "EffectLoctor": ("shared_fx", "特效挂点：type 到 effect 名 + 挂点名列表"),
    "EmoticonInfo": ("ui_media_audio", "表情符号、图标与资源名（50 行）"),
    "SoundVolumeInfo": ("ui_media_audio", "音效/音乐音量与预加载（121 行）"),
    "RandomSurname": ("character_create_select", "随机姓氏库（360 行）"),
    "ShareBase": ("shop_mall", "分享位：条件、URL、标题与分享图"),
}

# Table fields that name an asset, with the namespace the shipped documents use.
TABLE_ASSET_FIELDS: dict[str, list[tuple[str, str]]] = {
    "NpcBase": [("objfile", "file"), ("OSMfile", "file"), ("MatList", "material")],
    "ItemBase": [("iconName", "skin"), ("objfile", "file"), ("osmfile", "file"),
                 ("zombieObjFile", "file"), ("useEffect", "effect")],
    "EquipBase": [("EquipEffectName", "effect"), ("EquipEffectLocatorName", "locator")],
    "StatusBase": [("BuffStartEffect", "effect"), ("BuffLoopEffect", "effect"),
                   ("BuffReleaseEffect", "effect"), ("BuffIcon", "skin"),
                   ("BuffSound", "file")],
    "SkillBase": [("XuliLoopEffect", "effect"), ("AttackAreaEffect", "effect"),
                  ("ReleaseEffect", "effect"), ("Flyeffect", "effect"),
                  ("Targetffect", "effect"), ("HitEffect", "effect"),
                  ("KillEffect", "effect")],
    "GameMap": [("strFileName", "file"), ("SmallMapRes", "skin"),
                ("BackgroundMusic", "file"), ("MapImgBtn", "skin"),
                ("MapBtnIcon", "skin")],
    "GameMode": [("strBtnSkin", "skin"), ("ModeBtnSkinList", "skin"),
                 ("RoomListModeIcon", "skin")],
    "ArsenalData": [("WeaponRes", "skin"), ("BuildIcon", "skin"),
                    ("Skill1Icon", "skin"), ("Skill2Icon", "skin")],
    "MaterialEffectInfo": [("ModelName", "file"), ("MaterialNameByEffect", "material"),
                           ("MaterialNameByNone", "material")],
    "EffectLoctor": [("effectList", "effect")],
    "ItemBuffEffect": [("BuffIcon", "skin"), ("BuffAvtiveIcon", "skin")],
    "Twinkling": [("ImageName", "skin")],
    "SoundVolumeInfo": [("SoundName", "file")],
    "EventSound": [("EventSoundName", "file")],
    "ActionSound": [("SoundEffectName", "file")],
    "EmoticonInfo": [("IconRes", "skin")],
    "Label": [("res", "skin")],
    "HeroNews": [("skinName", "skin"), ("imgName", "skin")],
    "SceneObjectBase": [("objfile", "file"), ("OSMfile", "file")],
    "SceneBuildBase": [("objfile", "file"), ("OSMfile", "file")],
    "VipLevel": [("OnLineSound", "file")],
    "ProfessionLevel": [("ProfessionIcon", "skin"), ("ProfessionPendant", "skin")],
}

# Table field -> table reference (numeric or listed IDs).  Only shipped columns.
# Table field -> table reference.  'parser' says how the shipped cell encodes the
# id: 'ids' is a plain id list, 'listed' is "itemId-count-...-duration" groups.
TABLE_REFS: list[tuple[str, str, str, str, str]] = [
    ("ShopItem", "itemBaseID", "ItemBase", "id", "ids"),
    ("SquareNpcInfo", "NpcID", "NpcBase", "ID", "ids"),
    ("SceneObj", "baseNpcID", "NpcBase", "ID", "ids"),
    ("SceneObj", "baseItemID", "ItemBase", "id", "ids"),
    ("SkillTarget", "baseID", "SkillBase", "ID", "ids"),
    ("ProfessionLevel", "SpecialSkillID", "SkillBase", "ID", "ids"),
    ("EquipBase", "buffID", "StatusBase", "ID", "ids"),
    ("GameMode", "MapID", "GameMap", "ID", "ids"),
    ("FriendRecommend", "mapID", "GameMap", "ID", "ids"),
    ("SuitTab", "SuitList", "EquipBase", "ID", "unproven"),
    ("Suite", "groupList", "ItemBase", "id", "ids"),
    ("Suite", "buffIDList", "StatusBase", "ID", "ids"),
    ("LoginSignReward", "itemList", "ItemBase", "id", "listed"),
    ("UserReward", "Item", "ItemBase", "id", "listed"),
    ("Guide", "itemList", "ItemBase", "id", "listed"),
]

# Scene files the legacy engine hard-codes instead of reading GameMap.
DLL_SCENE_FEATURES = {
    "square.osm": "lobby_square",
    "renwuxuanze.osm": "character_create_select",
}

SERVER_FEATURE_SYMBOLS: dict[str, list[str]] = {
    "login": ["def _handle_login_request", "def _handle_select_server",
              "def build_select_server_response"],
    "character": ["class CharListRequest", "class CreateCharRequest",
                  "class SelectCharRequest", "def _load_owned_character"],
    "room": ["def _handle_room_entry", "class LocalRoomEntryService"],
    "battle": ["def _handle_battle_control", "class LocalBattleSession"],
    "movement": ["def _handle_movement"],
    "combat": ["def _handle_combat", "class SkillAttackResultFrame"],
    "shop": ["def _handle_shop_purchase", "class LocalShopService"],
    "magicbox": ["def _handle_magicbox_window"],
    "inventory": ["class InventoryStore", "class ShopCatalog"],
    "money": ["class WalletStore", "def _wallet_snapshot"],
    "level": ["class LevelStore"],
    "signin": ["class QueryDailySignRequest", "class DailySignStateResponse",
               "def _handle_signin(", "def apply_daily_claim_in_tx(", "def apply_week_claim_in_tx("],
    "user_reward": ["def claim_online_award(", "def complete_guide_step(", "def get_online_award_frame("],
}

ABSENT_FEATURE_TOKENS: dict[str, list[str]] = {
    "quest": ["QuestManager", "QuestInfo", "RenWu", "QuestBase"],
    "ranking": ["RankManager", "RankInfo", "RankingBase", "ScoreRank"],
    "mail": ["MailManager", "MailInfo"],
    "guild": ["GuildManager", "GuildInfo"],
    "friend": ["FriendManager", "FriendInfo"],
    "gather": ["GatherManager", "MineInfo", "BuildInfo"],
    "settlement": ["WarAward", "BattleAward", "SettlementInfo"],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def normalise(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return text.replace("\r\r\n", "\n").replace("\r", "\n")


def tokens_from_cell(value: Any, separator: str | None = None) -> list[str]:
    if value is None:
        return []
    text = str(value).strip()
    if not text or text.lower() == "null":
        return []
    parts = re.split(separator or r"[;|]", text)
    result: list[str] = []
    for part in parts:
        part = part.strip().strip('"')
        if not part or part.lower() == "null":
            continue
        if re.fullmatch(r"-?\d+(?:\.\d+)?", part):
            continue
        # Packed parameter strings such as "1-3-86400-0" are numbers, not names.
        if re.fullmatch(r"[-\d.:]+", part):
            continue
        result.append(part)
    return result


def effect_tokens(value: Any) -> list[str]:
    """EffectLoctor stores "id|name|slot;..." so keep the name segment."""
    result: list[str] = []
    for part in tokens_from_cell(value, r"[;]"):
        segments = [segment.strip() for segment in part.split("|")]
        names = [segment for segment in segments
                 if segment and not re.fullmatch(r"-?\d+(?:\.\d+)?", segment)]
        if not names:
            continue
        candidate = names[0]
        if REFERENCE_SUFFIX.search(candidate) is None:
            candidate = candidate + ".effect"
        result.append(candidate)
    return result


def numeric_ids(value: Any) -> list[int]:
    result: list[int] = []
    for part in re.split(r"[;|]", str(value if value is not None else "")):
        part = part.strip()
        if re.fullmatch(r"\d+", part):
            identifier = int(part)
            # These schemas use 0 for "none"; it is not a dangling reference.
            if identifier:
                result.append(identifier)
    return result


def listed_item_ids(value: Any) -> list[int]:
    """Parse "itemId-count-something-duration" groups used by reward tables."""
    result: list[int] = []
    for group in re.split(r"[;|]", str(value if value is not None else "")):
        group = group.strip()
        if not group:
            continue
        match = re.match(r"(\d+)(?:-\d+)*$", group)
        if match:
            identifier = int(match.group(1))
            if identifier:
                result.append(identifier)
    return result


class Resolver:
    """Resolve a token in the namespace the shipped documents actually use."""

    def __init__(self, archive: PairedArchive, skins: dict[str, dict[str, Any]],
                 materials: dict[str, dict[str, Any]],
                 effect_templates: dict[str, int], skill_templates: dict[str, int],
                 locators: dict[str, list[int]]) -> None:
        self.archive = archive
        self.skins = skins
        self.materials = materials
        self.effect_templates = effect_templates
        self.skill_templates = skill_templates
        self.locators = locators

    def by_key(self, token: str) -> int | None:
        hit = self.archive.by_key.get(dual_crc(token))
        return None if hit is None else hit[0].record_id

    def file(self, token: str) -> tuple[int | None, str]:
        token = token.strip().replace("\\", "/")
        if not token:
            return None, "empty"
        candidates = [token]
        base = token.rsplit("/", 1)[-1]
        if base != token:
            candidates.append(base)
        for candidate in candidates:
            for suffix in FILE_SUFFIXES:
                if suffix and candidate.lower().endswith(suffix):
                    probe = candidate
                else:
                    probe = candidate + suffix
                rid = self.by_key(probe)
                if rid is not None:
                    if probe == token:
                        basis = "exact_dual_crc"
                    elif probe == base:
                        basis = "basename_dual_crc"
                    else:
                        basis = f"suffix{suffix}_dual_crc"
                    return rid, basis
        return None, "no_dual_crc_match"

    def skin(self, token: str) -> tuple[int | None, str]:
        entry = self.skins.get(token)
        if entry is None:
            lowered = token.lower()
            entry = next((value for key, value in self.skins.items()
                          if key.lower() == lowered), None)
        if entry is None:
            return None, "not_a_declared_skin"
        return entry.get("record_id"), entry.get("basis", "layout_resource_skin")

    def material(self, token: str) -> tuple[int | None, str]:
        hit = self.materials.get(token)
        if hit is not None:
            return hit.get("record_id"), "material_library"
        return None, "not_in_material_library"

    def effect(self, token: str) -> tuple[int | None, str]:
        for candidate in (token, token + ".effect"):
            rid = self.effect_templates.get(candidate)
            if rid is not None:
                return rid, "effect_template_decl"
        for part in re.split(r"[-\u2013]", token):
            rid = self.effect_templates.get(part) or self.effect_templates.get(part + ".effect")
            if rid is not None:
                return rid, "effect_template_compound_part"
        return None, "no_effect_template"

    def skill(self, token: str) -> tuple[int | None, str]:
        for candidate in (token, token + ".skill"):
            rid = self.skill_templates.get(candidate)
            if rid is not None:
                return rid, "skill_template_decl"
        return None, "no_skill_template"

    def locator_names(self, token: str) -> tuple[int | None, str]:
        rids = self.locators.get(token)
        if rids:
            return rids[0], "jbo_locator"
        return None, "not_a_jbo_locator"

    def resolve(self, token: str, namespace: str) -> tuple[int | None, str]:
        token = str(token).strip()
        if not token or token.lower() == "null":
            return None, "empty"
        order = {
            "file": (self.file,),
            "effect": (self.effect, self.skill, self.file),
            "skill": (self.skill, self.file),
            "material": (self.material, self.file),
            "skin": (self.skin, self.file),
            "locator": (self.locator_names,),
        }.get(namespace, (self.file,))
        for method in order:
            rid, basis = method(token)
            if rid is not None:
                return rid, basis
        return None, "unresolved_in_namespace"


def load_hints(path: Path) -> dict[int, dict[str, Any]]:
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        internal = row.get("internal_ids") or ""
        templates: dict[str, list[str]] = collections.defaultdict(list)
        for part in internal.split(";"):
            if ":" not in part:
                continue
            kind, value = part.split(":", 1)
            templates[kind].append(value)
        result[int(row["index"])] = {
            "content_type": row["content_type"],
            "internal_ids": internal,
            "effect_names": templates.get("effect", []),
            "skill_names": templates.get("skill", []),
            "material_name": templates.get("material", []),
            "name_status": row.get("name_status"),
            "missing_tail_bytes": int(row.get("missing_tail_bytes") or 0),
            "encoding": row.get("encoding"),
        }
    return result


def _is_float(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def parse_material_library(path: Path) -> dict[str, Any]:
    # A minimal archive copy may omit the loose material file. Keep the
    # same counter/edge schema for consumers, but do not claim a file hash.
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        present, data = False, b""
    else:
        present = True
    text = normalise(data)
    blocks: list[dict[str, Any]] = []
    for match in re.finditer(r"(?m)^\s*material\s+(\S+)\s*(?::\s*\S+)?\s*\{", text):
        start = match.end()
        level = 1
        position = start
        while position < len(text) and level:
            if text[position] == "{":
                level += 1
            elif text[position] == "}":
                level -= 1
            position += 1
        body = text[start:position]
        textures = re.findall(r'(?m)^\s*texture\s+(?:"([^"]+)"|(\S+))', body)
        aliases = re.findall(r"(?m)^\s*texture_alias\s+(.*)$", body)
        specular = re.findall(r"(?m)^\s*specular\s+(.*)$", body)
        blocks.append({
            "name": match.group(1),
            "textures": [(a or b).strip() for a, b in textures],
            "alias_arity": [len(alias.split()) for alias in aliases],
            "specular_ok": all(
                # Ogre 1.6 accepts 4 or 5 numeric specular arguments; the shipped
                # defect is one line whose last token is "20\" instead of a number.
                4 <= len(parts.split()) <= 5
                and all(_is_float(x) for x in parts.split())
                for parts in specular),
            "line": text.count("\n", 0, match.start()) + 1,
        })
    materials = {block["name"]: {"textures": block["textures"], "line": block["line"]}
                 for block in blocks}
    bad_alias = [block for block in blocks if any(arity > 1 for arity in block["alias_arity"])]
    bad_specular = [block for block in blocks if not block["specular_ok"]]
    no_texture = [block for block in blocks if not block["textures"]]
    return {
        "present": present,
        "path": str(path),
        "size": len(data),
        "sha256": sha256_bytes(data) if present else None,
        "crlf_doubling": data.count(b"\r\r"),
        "blocks": len(blocks),
        "texture_lines": sum(len(block["textures"]) for block in blocks),
        "alias_lines": sum(len(block["alias_arity"]) for block in blocks),
        "compiler_error_blocks": len({id(block) for block in bad_alias}
                                     | {id(block) for block in bad_specular}),
        "alias_arity_error_blocks": len(bad_alias),
        "specular_error_blocks": len(bad_specular),
        "blocks_without_texture": len(no_texture),
        "defect_examples": [
            {"material": block["name"], "line": block["line"],
             "alias_arity": block["alias_arity"]}
            for block in bad_alias[:5]
        ],
        "materials": materials,
        # Every texture line of every block, duplicates preserved: two blocks may
        # share a material name yet bind different textures.
        "texture_refs": [texture for block in blocks for texture in block["textures"]],
    }


def dll_strings(path: Path) -> frozenset[str]:
    data = path.read_bytes()
    return frozenset(match.group().decode("ascii")
                     for match in re.finditer(rb"[\x20-\x7e]{4,200}", data))


def skeleton_trailer(raw: bytes) -> tuple[str, int] | None:
    """This exporter sometimes overstates the size of the preceding submesh.
    Only accept a complete 6000 name chunk immediately before 9000 bounds.
    """
    if not raw.startswith(b"\x00\x10[MeshSerializer_"):
        return None
    bounds = raw.rfind(b"\x00\x90\x22\x00\x00\x00")
    if bounds < 6 or bounds + 34 > len(raw):
        return None
    pos = raw.rfind(b"\x00\x60", 0, bounds)
    if pos < 0 or pos + 6 > bounds:
        return None
    if int.from_bytes(raw[pos+2:pos+6], "little") != bounds - pos:
        return None
    name = raw[pos+6:bounds]
    if not re.fullmatch(rb"[-a-zA-Z_0-9.]+\.skeleton\n", name):
        return None
    return name[:-1].decode("ascii"), pos


def scan_mesh(raw: bytes) -> dict[str, Any]:
    """Walk only the Ogre mesh chunk stream; never decode geometry."""
    result: dict[str, Any] = {"materials": [], "skeleton": None,
                              "walk": "complete", "shortfall": 0, "unknown_chunks": 0}
    if raw[:2] != b"\x00\x10":
        result["walk"] = "not_an_ogre_mesh"
        return result
    try:
        version_end = raw.index(b"\n", 2) + 1
    except ValueError:
        result["walk"] = "no_version_line"
        result["shortfall"] = max(0, 4 - len(raw))
        return result
    try:
        for tag, start, end in chunks(raw, version_end, len(raw)):
            if tag != 0x3000:
                if tag not in (0x9000, 0x6000):
                    result["unknown_chunks"] += 1
                if tag == 0x6000:
                    try:
                        stop = raw.index(b"\n", start, end)
                    except ValueError:
                        result["walk"] = "skeleton_name_unterminated"
                        continue
                    result["skeleton"] = raw[start:stop].decode(
                        "utf-8", errors="replace").strip()
                continue
            for inner_tag, inner_start, inner_end in chunks(raw, start + 1, end):
                if inner_tag == 0x4000:
                    try:
                        stop = raw.index(b"\n", inner_start, inner_end)
                    except ValueError:
                        result["walk"] = "submesh_name_unterminated"
                        continue
                    name = raw[inner_start:stop].decode("utf-8", errors="replace").strip()
                    if name:
                        result["materials"].append(name)
                elif inner_tag == 0x6000:
                    try:
                        stop = raw.index(b"\n", inner_start, inner_end)
                    except ValueError:
                        continue
                    result["skeleton"] = raw[inner_start:stop].decode(
                        "utf-8", errors="replace").strip()
    except (ValueError, IndexError) as error:
        result["walk"] = f"light_parser_stopped:{type(error).__name__}"
    trailer = skeleton_trailer(raw)
    if trailer and result["skeleton"] in (None, trailer[0]):
        result["skeleton"], result["skeleton_offset"] = trailer
    result["materials"] = sorted(set(result["materials"]))
    return result


def verify_sources(client_dir: Path) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    for name, expected in EXPECTED_SHA256.items():
        path = client_dir / name
        if not path.exists():
            checks[name] = {"path": str(path), "present": False, "ok": False}
            continue
        actual = sha256_file(path)
        checks[name] = {
            "path": str(path),
            "present": True,
            "size": path.stat().st_size,
            "sha256": actual,
            "expected": expected,
            "ok": actual == expected,
        }
    return checks


def evidence_ref(relative: str, symbol: str) -> dict[str, Any]:
    path = ROOT / relative
    if not path.exists():
        return {"path": relative, "symbol": symbol, "found": False, "line": None}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for index, line in enumerate(lines):
        if symbol in line:
            return {"path": relative, "symbol": symbol, "found": True,
                    "line": index + 1, "snippet": line.strip()[:160]}
    return {"path": relative, "symbol": symbol, "found": False, "line": None}


def server_scan() -> dict[str, Any]:
    server_dir = ROOT / "server"
    sources = {path.name: path.read_text(encoding="utf-8", errors="replace")
               for path in sorted(server_dir.glob("*.py"))}
    handlers: dict[str, list[dict[str, Any]]] = {}
    for group, symbols in SERVER_FEATURE_SYMBOLS.items():
        resolved: list[dict[str, Any]] = []
        for symbol in symbols:
            hit = None
            for name, text in sources.items():
                if symbol in text:
                    hit = evidence_ref(f"server/{name}", symbol)
                    break
            resolved.append(hit or {"path": None, "symbol": symbol,
                                    "found": False, "line": None})
        handlers[group] = resolved
    corpus = "\n".join(sources.values())
    present = {group: [needle for needle in needles if needle in corpus]
               for group, needles in ABSENT_FEATURE_TOKENS.items()}
    return {
        "handlers": handlers,
        "absent_probe": {
            "tokens_checked": ABSENT_FEATURE_TOKENS,
            "tokens_present": present,
            "note": ("tokens_present lists symbols that DO appear in server/*.py; an empty "
                     "list means no symbol of that subsystem was found by this text probe. "
                     "It is a text probe, not a proof of absence elsewhere."),
        },
        "module_count": len(sources),
    }


def scan_client_log(client_dir: Path, resolver: "Resolver") -> dict[str, Any]:
    """Cross-check the newest exe log's failed name lookups against the archive.

    The Create-one-Entity line can be a reusable-entity pool miss followed by
    successful creation. Resolve its names without declaring a resource failure.
    """
    logs = sorted(client_dir.glob("exe_*.log"))
    if not logs:
        return {"exe_log": None, "note": "no exe log found"}
    text = logs[-1].read_text(encoding="gb18030", errors="replace")
    requested: collections.Counter[str] = collections.Counter(
        re.findall(r"not find Create one Entity! Name:(\S+)", text))
    present, absent = [], []
    for name, count in requested.most_common():
        rid, basis = resolver.file(name)
        if rid is None:
            absent.append({"name": name, "occurrences": count})
        else:
            present.append({"name": name, "occurrences": count,
                            "record_id": rid, "basis": basis})
    skill_releases = re.findall(
        r"MainPlayerReleaseSkill\(\) -- GetCurSkillIdFromList -- skillId : (\d+)", text)
    return {
        "exe_log": str(logs[-1]),
        "log_mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                   time.gmtime(logs[-1].stat().st_mtime)),
        "entity_lookup_failures": sum(requested.values()),
        "distinct_entity_lookup_failures": len(requested),
        "resolved_by_dual_crc": present,
        "truly_absent_from_archive": absent,
        "skill_release_log_lines": len(skill_releases),
        "skill_ids_seen": sorted({int(value) for value in skill_releases})[:20],
        "note": ("Create-one-Entity messages may report pool misses before successful "
                 "creation. Matching names exist in this archive; unmatched names are "
                 "unresolved here, not proof of failed rendering or missing bytes. "
                 "Log activity is not user acceptance."),
    }


def registration_checks(client_dir: Path, effect_candidates: Path) -> dict[str, Any]:
    index_path = client_dir / "Data.index.txt"
    index = parse_data_index(index_path.read_bytes())
    names_blob = getattr(index.document, "names", b"") or b""
    cfg_path = client_dir / "resources.cfg"
    sections: dict[str, list[str]] = collections.defaultdict(list)
    current = None
    cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace") if cfg_path.is_file() else ""
    for line in cfg_text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line.strip("[]")
        elif line.lower().startswith("filesystem=") and current:
            sections[current].append(line.split("=", 1)[1].strip())
    locations = sections.get("General", []) + sections.get("Building", [])
    missing_dirs = [loc for loc in locations
                    if not (client_dir / loc.replace("./", "", 1)).exists()]
    loose: dict[str, Any] = {}
    for key, relative in (("effect", "resource/Effect/effect"),
                          ("skill", "resource/Effect/skill"),
                          ("material", "resource"),
                          ("cursor", "resource/Cursor")):
        path = client_dir / relative
        files = sorted(item.name for item in path.glob("*")) if path.exists() else []
        if key == "material":
            files = [name for name in files if name.endswith(".material")]
        loose[key] = {
            "path": str(path),
            "exists": path.exists(),
            "file_count": len(files),
            "sample": files[:5],
        }
    logs = sorted(client_dir.glob("core_*.log"))
    log_facts: dict[str, Any] = {"log": str(logs[-1]) if logs else None}
    if logs:
        text = logs[-1].read_text(encoding="gb18030", errors="replace")
        log_facts.update({
            "resource_locations_added": len(re.findall(r"Added resource location", text)),
            "scripts_parsed": len(re.findall(r"Parsing script", text)),
            "effect_scripts_parsed": len(re.findall(r"Parsing script .*\.effect", text)),
            "skill_scripts_parsed": len(re.findall(r"Parsing script .*\.skill", text)),
            "material_script_discovered": "myhero_recovered_scene.material" in text,
            "compiler_errors": len(re.findall(r"Compiler error", text)),
            "texture_alias_errors": len(re.findall(r"texture_alias must have at most", text)),
            "specular_errors": len(re.findall(r"specular fourth argument", text)),
            "resource_not_found": len(re.findall(r"FileNotFoundException", text)),
        })
    candidates: dict[str, Any] = {}
    for suffix in (".effect", ".skill"):
        files = ([item for item in effect_candidates.rglob(f"*{suffix}")]
                 if effect_candidates.exists() else [])
        candidates[suffix] = {
            "count": len(files),
            "sample": [item.name for item in sorted(files)[:3]],
            "root": str(effect_candidates),
        }
    return {
        "data_index": {
            "path": str(index_path),
            "entries": len(index.document.entries),
            "name_blob_bytes": len(names_blob),
            "name_table_empty": len(names_blob) == 0,
            "file_crc32": index.file_crc32,
            "decoded_size": index.decoded_size,
            "note": ("No suffix/name table is shipped, so Ogre cannot name archive members "
                     "for the General group; names below are CRC reconstructions."),
        },
        "resources_cfg": {
            "present": cfg_path.is_file(),
            "path": str(cfg_path),
            "general": len(sections.get("General", [])),
            "building": len(sections.get("Building", [])),
            "bootstrap": len(sections.get("Bootstrap", [])),
            "directories_declared": len(locations),
            "directories_present_on_disk": len(locations) - len(missing_dirs),
            "directories_archive_only": len(missing_dirs),
            "archive_only_note": ("a declared location that is absent on disk is normal here: "
                                  "most content lives inside Resource.data, and only staged "
                                  "loose files need a real directory"),
            "has_effect_skill": "./resource/Effect/skill" in sections.get("General", []),
            "has_effect_script": "./resource/Effect/effect" in sections.get("General", []),
            "has_cursor_dir": any("Cursor" in loc for loc in locations),
        },
        "loose": loose,
        "startup_log": log_facts,
        "candidates_on_disk": candidates,
        "parsing_not_observed_in_startup_log": {
            "effect": (loose["effect"]["file_count"] > 0
                       and not log_facts.get("effect_scripts_parsed")),
            "skill": (loose["skill"]["file_count"] > 0
                      and not log_facts.get("skill_scripts_parsed")),
            "note": ("files present in a registered directory while the newest startup log "
                     "shows no 'Parsing script *.effect/*.skill' line. A separate or "
                     "on-demand loader may not emit that line; registration remains "
                     "unverified by this observation, not disproved."),
        },
    }


def compare_shapes(embedded: ET.Element, text: str) -> dict[str, Any]:
    """Keep point order and duplicates. Only whole top-level tracks can move."""
    if text == "<shapes     " and not len(embedded) and not embedded.attrib:
        return {"comparison": "empty_scene_and_incomplete_stub", "tracks": 0}
    try:
        side = ET.fromstring(text)
    except ET.ParseError:
        return {"comparison": "parse_error"}
    if side.tag != "shapes" or side.attrib != embedded.attrib:
        return {"comparison": "root_mismatch"}

    def signature(element):
        return (element.tag, tuple(sorted(element.items())), (element.text or "").strip(),
                tuple((signature(child), (child.tail or "").strip()) for child in element))

    left, right = [list(map(signature, root)) for root in (embedded, side)]
    if left == right:
        return {"comparison": "equal", "tracks": len(left)}
    diff = collections.Counter(left) - collections.Counter(right)
    extra = collections.Counter(right) - collections.Counter(left)
    if not diff and not extra:
        return {"comparison": "reordered_tracks", "tracks": len(left)}

    def changed(root, remaining):
        rows = []
        for track in root:
            key = signature(track)
            if remaining[key]:
                remaining[key] -= 1
                rows.append({"name": track.get("name"),
                             "points": [p.attrib for p in track.findall("./points/point")]})
        return rows

    return {"comparison": "different", "embedded_only": changed(embedded, diff),
            "sidecar_only": changed(side, extra)}


def exporter_evidence(text: str) -> str | None:
    if all(token in text for token in ("Creating resource group General",
                                       "Registering ResourceManager for type Mesh",
                                       "Exporting bones", "Bones exported")):
        return "ogre_export_log"
    if all(token in text for token in ("== Exporting Objects ==", "Exporting Helper:",
                                       "Exporting Object:", "material(s) exported to")):
        return "object_export_log"
    return None


def build_report(client_dir: Path, inventory_path: Path, hints_path: Path,
                 maps_report: Path, terrain_report: Path, runtime_state: Path,
                 effect_candidates: Path, mesh_scan: bool = True) -> dict[str, Any]:
    started = time.time()
    sources = verify_sources(client_dir)
    if not all(item.get("ok") for item in sources.values()):
        raise SystemExit("source SHA-256 mismatch; refusing to reuse the baseline: "
                         + json.dumps(sources, ensure_ascii=False))

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    if inventory.get("record_count") != 6426:
        raise SystemExit("unexpected inventory record count")
    if inventory.get("resource_sha256") != sources["Resource.data"]["sha256"]:
        raise SystemExit("inventory Resource.data hash does not match the current client")
    if inventory.get("data_index_sha256") != sources["Data.index.txt"]["sha256"]:
        raise SystemExit("inventory Data.index hash does not match the current client")
    tables = {table["code"]: table for table in inventory["tables"]}
    names_by_rid = {int(rid): list(names)
                    for rid, names in inventory["verified_resource_names"].items()}
    hints = load_hints(hints_path)

    archive = PairedArchive(client_dir / "Resource.data", client_dir / "Data.index.txt")
    try:
        records = list(archive.records)
        if len(records) != 6426:
            raise SystemExit(f"archive record count {len(records)} != 6426")

        # Pass 1: independent CRC proof over the bytes currently on disk.
        for record in records:
            archive.fh.seek(record.c5_payload_offset)
            stored = archive.fh.read(record.c4_logical_stored_size - 4)
            if (len(stored) != record.c4_logical_stored_size - 4
                    or zlib.crc32(stored) & 0xFFFFFFFF != record.c2_crc32):
                raise SystemExit(f"current payload CRC failed at record {record.record_id}")

        effect_templates: dict[str, int] = {}
        skill_templates: dict[str, int] = {}
        for rid, hint in hints.items():
            for name in hint["effect_names"]:
                effect_templates.setdefault(name, rid)
                effect_templates.setdefault(name + ".effect", rid)
            for name in hint["skill_names"]:
                skill_templates.setdefault(name, rid)
                skill_templates.setdefault(name + ".skill", rid)

        # Pass 2: decode the text-bearing records once.
        documents: dict[int, str] = {}
        record_type: dict[int, str] = {}
        record_entry: dict[int, Any] = {}
        for record, entry in zip(records, archive.entries):
            rid = record.record_id
            hint = hints.get(rid, {})
            kind = TYPE_ALIASES.get(hint.get("content_type", ""),
                                    hint.get("content_type", "unclassified"))
            record_type[rid] = kind
            record_entry[rid] = entry
            if kind in TEXT_TYPES:
                documents[rid] = normalise(archive.read_record(record, entry))

        material_library = parse_material_library(
            client_dir / "resource" / "myhero_recovered_scene.material")
        material_record = next((rid for rid, hint in hints.items()
                                if hint["content_type"] == "ogre_material"), None)
        material_names = {name: {"record_id": material_record,
                                 "textures": value["textures"]}
                          for name, value in material_library["materials"].items()}

        # MyGUI ResourceSkin declarations are a name namespace for table columns
        # such as ItemBase.iconName and ArsenalData.WeaponRes.
        skins: dict[str, dict[str, Any]] = {}
        for rid, text in documents.items():
            if record_type.get(rid) != "xml":
                continue
            for declaration in SKIN_DECL.findall(text):
                name_match = SKIN_NAME.search(declaration)
                if not name_match:
                    continue
                texture = SKIN_TEXTURE.search(declaration)
                skins[name_match.group(1)] = {
                    "record_id": rid,
                    "basis": "layout_resource_skin",
                    "texture": texture.group(1) if texture else None,
                }

        # JBO locators are a name namespace, not files.
        locators: dict[str, list[int]] = collections.defaultdict(list)
        for rid, text in documents.items():
            if record_type.get(rid) != "jbo_model":
                continue
            for match in re.finditer(r'<Locator\b[^>]*\bname="([^"]+)"', text):
                locators[match.group(1)].append(rid)

        strings = dll_strings(client_dir / "EngineCore.dll")
        resolver = Resolver(archive, skins, material_names, effect_templates,
                            skill_templates, locators)

        edges: list[dict[str, Any]] = []
        misses: collections.Counter[str] = collections.Counter()
        miss_samples: dict[str, list[str]] = collections.defaultdict(list)

        def add_edge(rid: int | None, src_kind: str, src_id: Any, feature: str | None,
                     token: str, namespace: str, basis: str) -> None:
            if rid is None:
                key = f"{src_kind}:{namespace}"
                misses[key] += 1
                if len(miss_samples[key]) < 8 and token not in miss_samples[key]:
                    miss_samples[key].append(token)
                return
            edges.append({"record_id": rid, "src_kind": src_kind, "src": src_id,
                          "feature": feature, "token": token,
                          "namespace": namespace, "basis": basis})

        ui_refs, emotes = mygui_links(documents, record_type, resolver, tables["EmoticonInfo"]["rows"])
        ui_links = collections.defaultdict(list)
        missing_ui = []
        for source, resource, component, namespace, token, target in ui_refs:
            if target is None:
                missing_ui.append(dict(source=source, resource=resource, component=component, token=token))
            else:
                ui_links[target].append({"source": source, "resource": resource, "component": component})
                names_by_rid.setdefault(target, [token])
            add_edge(target, "mygui", source, "ui_media_audio", token, namespace, "exact_dual_crc")
        for entry in emotes:
            if entry["animation"]:
                add_edge(entry["animation"]["record_id"], "table", "EmoticonInfo", "ui_media_audio",
                         entry["EmoticonRes"], "image_set", "group_and_index")

        # This client build is hash-pinned above. The image index is a companion
        # of many originals, not proof that those originals are used in gameplay.
        def raw_record(rid):
            return archive.read_record(records[rid], record_entry[rid])

        index_id = 3852
        indexed = index_entries(raw_record(index_id), archive.by_key)
        tgas = {}
        for image_id, fmt, offset, length in indexed:
            if fmt == "tga":
                tgas[image_id] = tga_info(raw_record(image_id))
                record_type[image_id] = "tga"
            elif record_type[image_id] != fmt:
                raise ValueError(f"indexed format mismatch for {image_id}")
        image_index = {"record_id": index_id, "entries": indexed,
                       "fields": ["outer_record_id", "format", "offset", "size"],
                       "formats": dict(collections.Counter(row[1] for row in indexed)),
                       "outer_tga": tgas}
        # A dimension declaration is evidence of UI identity, not a draw call.
        texture_sizes = {}
        size_record = resolver.by_key("CP5_TextureSize.xml")
        if size_record is not None and record_type.get(size_record) == "xml":
            for node in ET.fromstring(documents[size_record]).findall("Texture"):
                name = node.attrib["name"]
                target = resolver.by_key(name)
                if target is None:
                    continue
                entry = dict(source=size_record, name=name,
                             width=int(node.attrib["w"]), height=int(node.attrib["h"]))
                if record_type[target] == "dds":
                    data = raw_record(target)
                    entry["matches_header"] = (data.startswith(b"DDS ") and
                        int.from_bytes(data[12:16], "little") == entry["height"] and
                        int.from_bytes(data[16:20], "little") == entry["width"])
                texture_sizes[target] = entry
        embedded_names = {}
        for token, kind in (("Thumbs.db", "ole2"), ("MyGUIEngine.dll", "pe_binary")):
            rid = resolver.by_key(token)
            if rid is None or record_type[rid] != kind:
                continue
            data = raw_record(rid)
            if kind == "ole2" and b"C\x00a\x00t\x00a\x00l\x00o\x00g\x00" in data:
                embedded_names[rid] = ("dev_tooling", "shell_thumbnail_catalog")
            elif kind == "pe_binary" and b"MyGUIEngine.dll" in data:
                embedded_names[rid] = ("ui_media_audio", "embedded_ui_library")
            if rid in embedded_names:
                names_by_rid.setdefault(rid, [token])

        # --- table consumers -------------------------------------------------
        table_links: dict[str, dict[str, Any]] = {}
        for code, table in tables.items():
            feature, _purpose = TABLE_PURPOSE.get(code, ("unresolved", ""))
            stats: collections.Counter[str] = collections.Counter()
            unresolved: collections.Counter[str] = collections.Counter()
            for field, namespace in TABLE_ASSET_FIELDS.get(code, []):
                for row in table["rows"]:
                    if field not in row:
                        continue
                    raw_tokens = (effect_tokens(row[field]) if field == "effectList"
                                  else tokens_from_cell(row[field]))
                    for token in raw_tokens:
                        if namespace == "skin":
                            rid, basis = resolver.skin(token)
                            if rid is None:
                                rid, basis = resolver.file(token)
                        elif namespace == "locator":
                            rid, basis = resolver.locator_names(token)
                        else:
                            rid, basis = resolver.resolve(token, namespace)
                        if rid is None:
                            stats[f"{namespace}:unresolved"] += 1
                            unresolved[token] += 1
                        else:
                            stats[f"{namespace}:{basis}"] += 1
                            add_edge(rid, "table", code, feature, token, namespace, basis)
            if code == "EmoticonInfo":
                for entry in emotes:
                    if entry["animation"]:
                        stats["image_set:group_and_index"] += 1
                    elif entry["EmoticonRes"]:
                        stats["image_set:unresolved"] += 1
                        unresolved[entry["EmoticonRes"]] += 1
            table_links[code] = {"feature": feature, "asset_links": dict(stats),
                                 "unresolved_tokens": dict(unresolved.most_common(8))}

        # --- table-to-table references --------------------------------------
        def id_set(table_code: str, field: str) -> set[int]:
            table = tables.get(table_code)
            if not table:
                return set()
            return {row.get(field) for row in table["rows"]
                    if isinstance(row.get(field), int)}

        table_refs: list[dict[str, Any]] = []
        for source_code, field, target_code, target_field, parser in TABLE_REFS:
            table = tables.get(source_code)
            if not table:
                continue
            valid = id_set(target_code, target_field)
            matched = missing = 0
            for row in table["rows"]:
                if field not in row:
                    continue
                if parser == "unproven":
                    continue
                values = (listed_item_ids(row[field]) if parser == "listed"
                          else numeric_ids(row[field]))
                for value in values:
                    if value in valid:
                        matched += 1
                    else:
                        missing += 1
            entry = {"source": source_code, "field": field,
                     "target": target_code, "target_field": target_field,
                     "parser": parser, "matched_ids": matched,
                     "unmatched_ids": missing,
                     "target_rows": len(tables[target_code]["rows"]),
                     "target_distinct_keys": len(valid)}
            if parser == "unproven":
                entry["note"] = ("the shipped cell is a positional composite whose first "
                                 "token is not the target id, so no edge is claimed")
            table_refs.append(entry)

        # --- scene consumers -------------------------------------------------
        map_by_file: dict[str, list[int]] = collections.defaultdict(list)
        for row in tables["GameMap"]["rows"]:
            file_name = str(row.get("strFileName") or "")
            if file_name:
                map_by_file[file_name.lower()].append(int(row["ID"]))
        scene_docs: dict[int, dict[str, Any]] = {}
        for rid, text in documents.items():
            if record_type.get(rid) != "oe_scene":
                continue
            detail: dict[str, Any] = {"meshes": [], "effects": [],
                                      "properties": collections.Counter()}
            try:
                tree = ET.fromstring(text)
                for entity in tree.findall(".//entity"):
                    name = entity.get("filename")
                    if name:
                        detail["meshes"].append(name)
                    for prop in entity.findall("./properties/property"):
                        for key in prop.attrib:
                            detail["properties"][key] += 1
                for effect in tree.findall(".//Effects/Effect"):
                    name = effect.get("name") or effect.get("file")
                    if name:
                        detail["effects"].append(name)
                detail["parse"] = "strict_ok"
            except ET.ParseError as error:
                detail["parse"] = f"strict_parse_error:{error}"
                detail["meshes"] = re.findall(r'filename="([^"]+)"', text)
                detail["effects"] = re.findall(r'<Effect\b[^>]*\bname="([^"]+)"', text)
            scene_docs[rid] = detail
        recovered_scenes = {}
        for rid, detail in scene_docs.items():
            if names_by_rid.get(rid):
                continue
            # Exporters often prefix mesh names with the OSM stem. Accept the
            # candidate only if both CRCs point back to this exact scene.
            for mesh in detail["meshes"]:
                stem = mesh.rsplit("/", 1)[-1].rsplit(".", 1)[0]
                for length in range(len(stem), 1, -1):
                    name = stem[:length] + ".osm"
                    if resolver.by_key(name) == rid:
                        recovered_scenes[rid] = {"name": name, "mesh": mesh}
                        names_by_rid[rid] = [name]
                        break
                if rid in recovered_scenes:
                    break

        shape_pairs = []
        scene_file_by_rid: dict[int, str] = {}
        for rid in scene_docs:
            for name in names_by_rid.get(rid, []):
                base = name.rsplit("/", 1)[-1].lower()
                if base.endswith(".osm"):
                    scene_file_by_rid[rid] = base
                    break
        for rid, detail in scene_docs.items():
            base = scene_file_by_rid.get(rid)
            features = set()
            if base and base in map_by_file:
                features.add("battle_map_environment")
                if any(map_id in (201, 202) for map_id in map_by_file[base]):
                    features.add("prepare_room")
            if base and base in DLL_SCENE_FEATURES:
                features.add(DLL_SCENE_FEATURES[base])
            # A scene no GameMap row and no engine literal names is a template of
            # unknown purpose; calling it a battle map would be a name guess.
            feature = _pick_feature(features) or "scene_template"
            detail["feature"] = feature
            detail["game_map_ids"] = map_by_file.get(base or "", [])
            detail["file"] = base
            if base and detail["parse"] == "strict_ok":
                name = base[:-4] + ".shapes"
                sid = resolver.by_key(name)
                if sid is not None and record_type.get(sid) == "shapes_xml":
                    embedded = ET.fromstring(documents[rid]).find("./shapes")
                    if embedded is not None:
                        names_by_rid.setdefault(sid, [name])
                        shape_pairs.append({"scene_id": rid, "scene": base, "record_id": sid,
                                            "name": name, "feature": feature,
                                            **compare_shapes(embedded, documents[sid])})
            for name in detail["meshes"]:
                target, basis = resolver.file(name)
                if target is None:
                    target, basis = resolver.material(name)
                add_edge(target, "scene", rid, feature, name, "file", basis)
            for name in detail["effects"]:
                target, basis = resolver.effect(name)
                add_edge(target, "scene", rid, feature, name, "effect", basis)

        # Embedded tutorial models are display instructions, not world placements.
        model_links = collections.defaultdict(list)

        def link_model(source, name, owner, feature, kind, expected, **extra):
            target = resolver.by_key(name)
            if record_type.get(target) != expected:
                target = None
            if target is not None:
                names_by_rid.setdefault(target, [name])
            model_links[kind].append(dict(source=source, name=name, target=target, **extra))
            add_edge(target, owner, source, feature, name, "file", "exact_dual_crc")

        # This report already requires an exact DLL SHA-256 match. Only count
        # reviewed call sites, never arbitrary literal hits or comparisons.
        # The two sections below use the raw offsets of the pinned PE32 image.
        dll = (client_dir / "EngineCore.dll").read_bytes()
        def checked_string(code_offset):
            if dll[code_offset] != 0x68:  # push imm32
                raise ValueError("expected native model argument")
            address = int.from_bytes(dll[code_offset+1:code_offset+5], "little")
            offset = address - 0x107D1000 + 0x7D0200
            if not 0x7D0200 <= offset < 0x982600:
                raise ValueError("expected .rdata reference")
            return dll[offset:dll.index(b"\x00", offset)].decode("ascii")

        for va, call, use, category in (
            (0x102278B2, 0x102278D0, "RightWeaponObj", "battle_combat"),
            (0x102282DF, 0x102282F7, "RightWeaponObj", "battle_combat"),
            (0x1018AA9C, 0x1018AAC7, "event_0x48f", "shared_fx"),
        ):
            offset = va - 0x10001000 + 0x400
            name = checked_string(offset)
            instructions = dll[offset:offset + call - va + 2]
            if use == "RightWeaponObj":
                valid = checked_string(offset+5) == use and b"\xd8\x05\x00\x00" in instructions
            else:
                valid = b"\x68\x8f\x04\x00\x00" in instructions
            if not valid or instructions[-2:] not in (b"\xff\xd2", b"\xff\xd0"):
                raise ValueError(f"unexpected native model call at {call:#x}")
            link_model(hex(va), name, "native_model", category,
                       "native_load", "jbo_model", call=hex(call), usage=use)

        # NpcBase.ObjList is an ordered list of stage models, e.g.
        # 66-zuodamenB.jbo;33-zuodamenC.jbo. Keep each prefix verbatim.
        # Table references do not imply that an NPC spawns on a particular map.
        npc_table = tables["NpcBase"]
        for row in npc_table["rows"]:
            for part in tokens_from_cell(row.get("ObjList"), ";"):
                stage = re.fullmatch(r"(\d+)-([-\w.]+\.jbo)", part, re.I)
                if not stage:
                    raise ValueError(f"unknown NpcBase.ObjList entry {part!r}")
                prefix, token = stage.groups()
                target = resolver.by_key(token)
                if target is not None:
                    obj = re.search(r'<Object\b[^>]*\bname="([^"]+)"', documents.get(target, ""))
                    if not obj or obj.group(1).casefold() != token.casefold():
                        raise ValueError(f"NpcBase model identity mismatch at {target}: {token}")
                link_model(npc_table["record_id"], token, "table", "battle_map_environment",
                           "npc_stage", "jbo_model", npc_id=row["ID"], prefix=prefix)

        messages = tables["SystemMessageStringInfo"]
        for row in messages["rows"]:
            for token in re.findall(r"\$1\$([-\w.]+\.jbo)(?=\$|$)", row["SystemMessageText"]):
                link_model(messages["record_id"], token, "table", "reward_signin",
                           "guide_preview", "jbo_model", message_id=row["ID"])

        # --- JBO model documents --------------------------------------------
        jbo_docs: dict[int, dict[str, Any]] = {}
        for rid, text in documents.items():
            if record_type.get(rid) != "jbo_model":
                continue
            detail = {
                "object_name": None,
                "meshes": re.findall(r'<Entity\b[^>]*\bfile="([^"]+)"', text),
                "materials": re.findall(r'<Attribute\b[^>]*\bhints="Material"[^>]*\bvalue="([^"]+)"', text)
                + re.findall(r'<Material\b[^>]*\bmaterial="([^"]+)"', text),
                "skeletons": re.findall(r'<Skeleton\b[^>]*\bskeleton="([^"]+)"', text),
                "animations": [token for token in re.findall(
                    r'<Skeleton\b[^>]*\banimations="([^"]+)"', text) if token],
                "effects": re.findall(r'<Effects>\s*<Effect\b[^>]*\bname="([^"]+)"', text),
                "locators": re.findall(r'<Locator\b[^>]*\bname="([^"]+)"', text),
            }
            name_match = re.search(r'<Object\b[^>]*\bname="([^"]+)"', text)
            if name_match:
                detail["object_name"] = name_match.group(1)
            jbo_docs[rid] = detail
            feature = _jbo_feature(detail["object_name"] or "")
            for slot in re.findall(r'<Slot\b[^>]*\bobject="[^"]+\.jbo"[^>]*/>', text):
                obj = ET.fromstring(slot)
                link_model(rid, obj.get("object"), "jbo", "battle_combat",
                           "slot", "jbo_model", slot=obj.get("name"))
            for name in detail["meshes"]:
                target, basis = resolver.file(name)
                add_edge(target, "jbo", rid, feature, name, "file", basis)
            for name in detail["materials"]:
                target, basis = resolver.material(name)
                if target is None:
                    target, basis = resolver.file(name)
                add_edge(target, "jbo", rid, feature, name, "material", basis)
            for name in detail["skeletons"]:
                target, basis = resolver.file(name)
                add_edge(target, "jbo", rid, feature, name, "file", basis)
            for name in detail["effects"]:
                target, basis = resolver.effect(name)
                add_edge(target, "jbo", rid, feature, name, "effect", basis)

        # --- effect and skill scripts ---------------------------------------
        effect_docs: dict[int, dict[str, Any]] = {}
        for rid, text in documents.items():
            if record_type.get(rid) != "effect_script":
                continue
            effect_docs[rid] = {
                "declarations": re.findall(r"(?m)^\s*effect\s+(\S+)", text),
                "particles": re.findall(r"(?m)^\s*ParticleSystem\s+(\S+)", text),
                "materials": re.findall(r"(?m)^\s*material\s+(\S+)", text),
                "meshes": re.findall(r"(?m)^\s*(?:mesh|MeshName)\s+(\S+)", text),
                "textures": re.findall(r"(?m)^\s*(?:texture|TextureName)\s+(\S+)", text),
                "sounds": re.findall(r"(?m)^\s*sound\s+(\S+)", text),
            }
        skill_docs: dict[int, dict[str, Any]] = {}
        for rid, text in documents.items():
            if record_type.get(rid) != "skill_script":
                continue
            detail = {
                "declarations": re.findall(r"(?m)^\s*skill\s+(\S+)", text),
                "effect_templates": re.findall(r"(?m)^\s*EffectTemplateName\s+(\S+)", text),
                "animations": re.findall(r"(?m)^\s*Animation\s+(\S+)", text),
                "sounds": re.findall(r"(?m)^\s*sound\s+(\S+)", text),
            }
            skill_docs[rid] = detail
            for name in detail["effect_templates"]:
                target, basis = resolver.effect(name)
                add_edge(target, "skill_script", rid, "battle_combat", name, "effect", basis)

        effect_referrers: collections.Counter[int] = collections.Counter(
            edge["record_id"] for edge in edges
            if edge["src_kind"] in ("skill_script", "table", "scene", "jbo")
            and edge["namespace"] == "effect")
        for rid, detail in effect_docs.items():
            feature = "shared_fx"
            for edge in edges:
                if edge["record_id"] == rid and edge["feature"] in CATEGORIES:
                    feature = edge["feature"]
                    break
            for name in detail["materials"]:
                target, basis = resolver.material(name)
                add_edge(target, "effect_script", rid, feature, name, "material", basis)
            for name in detail["meshes"]:
                target, basis = resolver.file(name)
                add_edge(target, "effect_script", rid, feature, name, "file", basis)
            for name in re.findall(r"(?m)^[ \t]*mesh_name[ \t]+(\S+)", documents[rid]):
                link_model(rid, name, "effect_script", feature, "mesh_name", "ogre_mesh")
            for name in detail["textures"]:
                target, basis = resolver.file(name)
                add_edge(target, "effect_script", rid, feature, name, "file", basis)
            for name in detail["sounds"]:
                target, basis = resolver.file(name)
                add_edge(target, "effect_script", rid, feature, name, "file", basis)

        # --- material library -> textures -----------------------------------
        for texture in material_library["texture_refs"]:
            target, basis = resolver.file(texture)
            add_edge(target, "material_library", material_record, "shared_fx",
                     texture, "file", basis)

        # Read the original material record for animation order, not a loose override.
        animations = []
        material_name = None
        for line_no, line in enumerate(raw_record(material_record).decode("utf8", "replace").splitlines(), 1):
            fields = line.partition("//")[0].split()
            if not fields:
                continue
            if fields[0] == "material" and len(fields) >= 2:
                material_name = fields[1]
            if fields[0] != "anim_texture" or len(fields) < 3:
                continue
            frames = fields[1:-1]
            if not all(n.lower().endswith(".dds") for n in frames) or not _is_float(fields[-1]):
                continue
            animation = dict(material=material_name, source=material_record, line=line_no,
                             duration=float(fields[-1]), frames=frames)
            animations.append(animation)
            for idx, name in enumerate(frames):
                link_model(material_record, name, "material_animation", "shared_fx",
                           "anim_texture", "dds", animation=len(animations)-1, frame=idx)

        # --- binary mesh material/skeleton references -----------------------
        mesh_docs: dict[int, dict[str, Any]] = {}
        mesh_parse_notes: collections.Counter[str] = collections.Counter()
        if mesh_scan:
            for record in records:
                rid = record.record_id
                if record_type.get(rid) != MESH_TYPE:
                    continue
                detail = scan_mesh(archive.read_record(record, record_entry[rid]))
                mesh_docs[rid] = detail
                mesh_parse_notes[detail["walk"]] += 1
                for name in detail["materials"]:
                    target, basis = resolver.material(name)
                    if target is None:
                        target, basis = resolver.file(name)
                    add_edge(target, "mesh", rid, None, name, "material", basis)
                if detail["skeleton"]:
                    link_model(rid, detail["skeleton"], "mesh", None, "skeleton", "ogre_skeleton",
                               offset=detail.get("skeleton_offset"))
                archive._cache.pop(rid, None)

        # --- DLL literal consumers ------------------------------------------
        log_id = resolver.by_key("ogre.log")
        if log_id is not None and exporter_evidence(documents.get(log_id, "")) == "ogre_export_log":
            names_by_rid.setdefault(log_id, ["ogre.log"])
        literal_hits: dict[int, list[str]] = collections.defaultdict(list)
        for rid, names in names_by_rid.items():
            for name in names:
                base = name.rsplit("/", 1)[-1]
                if name in strings or base in strings:
                    literal_hits[rid].append(name)
                    break

        # --- attribute every record -----------------------------------------
        by_record: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
        for edge in edges:
            by_record[edge["record_id"]].append(edge)
        core_dat = next((rid for rid, hint in hints.items()
                         if hint["content_type"] == "xor_f1_zip"), None)

        ledger: dict[str, list[int]] = {category: [] for category in CATEGORIES}
        states: collections.Counter[str] = collections.Counter()
        state_by_rid: dict[int, str] = {}
        multi_feature = 0
        per_record: list[dict[str, Any]] = []

        # Roots that are loaded for their own sake: the table definition, the
        # script template the loader registers, or the UI document itself.  These
        # are only used when no other shipped document references the record.
        self_category: dict[int, tuple[str, str]] = dict(embedded_names)
        for rid, metadata in texture_sizes.items():
            if metadata.get("matches_header"):
                self_category[rid] = ("ui_media_audio", "texture_size_declaration")
        self_category[index_id] = ("shared_fx", "indexed_image_companion")
        for code, table in tables.items():
            feature = TABLE_PURPOSE.get(code, ("unresolved", ""))[0]
            if feature != "unresolved":
                self_category[table["record_id"]] = (feature, "table_definition")
        for rid in skill_docs:
            self_category[rid] = ("battle_combat", "skill_template_root")
        for rid in effect_docs:
            self_category[rid] = ("shared_fx", "effect_template_root")
        for rid, detail in scene_docs.items():
            self_category[rid] = (detail["feature"], "scene_document")
        # Record a file pairing, never an inferred runtime consumer.
        for pair in shape_pairs:
            if pair["comparison"] in ("equal", "reordered_tracks", "different",
                                       "empty_scene_and_incomplete_stub"):
                self_category[pair["record_id"]] = (pair["feature"], "scene_shapes_" + pair["comparison"])
        for rid, kind in record_type.items():
            if kind == "text":
                evidence = exporter_evidence(documents[rid])
                if evidence:
                    self_category[rid] = ("dev_tooling", evidence)
            elif kind == "lua":
                self_category[rid] = ("ui_media_audio", "ui_script_root")
            elif kind == "xml":
                self_category[rid] = ("ui_media_audio", "layout_document")
            elif kind == "maxscript":
                self_category[rid] = ("dev_tooling", "developer_artifact")
            elif kind in ("ani_cursor", "cur"):
                self_category[rid] = ("ui_media_audio", "cursor_asset")

        for record in records:
            rid = record.record_id
            kind = record_type.get(rid, "unclassified")
            hint = hints.get(rid, {})
            consumers = by_record.get(rid, [])
            features = [edge["feature"] for edge in consumers
                        if edge["feature"] in CATEGORIES]
            specific = [feature for feature in features if feature != "shared_fx"]
            if len({feature for feature in specific}) > 1:
                multi_feature += 1
            state = "unresolved"
            feature = "unresolved"
            if consumers:
                pool = specific or features
                if pool:
                    counts = collections.Counter(pool)
                    best = max(counts.values())
                    candidates = {name for name, count in counts.items() if count == best}
                    feature = _pick_feature(candidates) or candidates.pop()
                else:
                    feature = "shared_fx"
                for candidate in ("table", "scene", "jbo", "skill_script",
                                  "effect_script", "material_library", "material_animation", "mesh", "mygui", "native_model"):
                    if any(edge["src_kind"] == candidate for edge in consumers):
                        state = f"{candidate}_consumer"
                        break
            elif rid == core_dat:
                feature, state = "bootstrap_runtime", "bootstrap_reference"
            elif rid in self_category:
                feature, state = self_category[rid]
            elif names_by_rid.get(rid):
                state = "named_no_consumer"
            if feature == "unresolved" and rid in literal_hits:
                state = "dll_literal_only"
            ledger[feature].append(rid)
            states[state] += 1
            state_by_rid[rid] = state
            per_record.append({
                "record_id": rid,
                "type": kind,
                "category": feature,
                "state": state,
                "names": names_by_rid.get(rid, [])[:3],
                "consumer_kinds": sorted({edge["src_kind"] for edge in consumers}),
                "consumer_count": len(consumers),
                "features": sorted({feature for feature in specific}),
                "dll_literal": rid in literal_hits,
                "historical_naive_prefix_shortfall_bytes": hint.get("missing_tail_bytes", 0),
            })

        if sum(len(value) for value in ledger.values()) != len(records):
            raise AssertionError("category partition does not cover every record")
        if len({rid for value in ledger.values() for rid in value}) != len(records):
            raise AssertionError("category partition is not disjoint")

        type_category: dict[str, dict[str, int]] = {}
        for item in per_record:
            bucket = type_category.setdefault(item["type"], {})
            bucket[item["category"]] = bucket.get(item["category"], 0) + 1

        table_dll = {}
        for code in tables:
            # Whole-token match: 'SceneObj' must not match 'SceneObject'.
            boundary = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(code)}(?![A-Za-z0-9_])")
            hits = sorted(text for text in strings if boundary.search(text))
            samples = [text for text in hits
                       if text != f"{code}.tbl32"
                       and f"table{code}" not in text
                       and f"TableBase@U{code}" not in text][:3]
            table_dll[code] = {
                "tbl32_literal": f"{code}.tbl32" in strings,
                "typed_table_symbol": any(f"table{code}" in text
                                          or f"TableBase@U{code}" in text for text in strings),
                "dll_string_hits": len(hits),
                "dll_samples": samples,
            }

        coverage = {
            "total_records": len(records),
            "disk_crc_verified": len(records),
            "assigned_to_a_category": len(records),
            "unresolved_records": len(ledger["unresolved"]),
            "unresolved_named": sum(1 for rid in ledger["unresolved"]
                                    if names_by_rid.get(rid)),
            "unresolved_unnamed": sum(1 for rid in ledger["unresolved"]
                                      if not names_by_rid.get(rid)),
            "named_without_consumer": states.get("named_no_consumer", 0),
            "dll_literal_only": states.get("dll_literal_only", 0),
            "multi_feature_records": multi_feature,
            "by_category": {name: len(ids) for name, ids in ledger.items()},
            "by_state": dict(states),
            "by_type": dict(collections.Counter(item["type"] for item in per_record)),
            "by_type_category": type_category,
            "tables_with_tbl32_literal": sum(1 for value in table_dll.values()
                                             if value["tbl32_literal"]),
            "tables_without_engine_literal": [code for code, value in table_dll.items()
                                              if not value["tbl32_literal"]],
            "text_records_decoded": len(documents),
            "mesh_records_scanned": len(mesh_docs),
        }

        ledger_payload: dict[str, Any] = {}
        for name, ids in ledger.items():
            samples = [(names_by_rid.get(rid) or [None])[0] for rid in ids[:3]]
            ledger_payload[name] = {
                "label": CATEGORIES[name],
                "count": len(ids),
                "record_ids": ids,
                "type_counts": dict(collections.Counter(record_type.get(rid, "unclassified")
                                                        for rid in ids)),
                "state_counts": dict(collections.Counter(state_by_rid[rid] for rid in ids)),
                "sample_names": [sample for sample in samples if sample],
            }

        relationships = {
            "mygui": {"resources": ui_links, "missing": missing_ui, "emotes": emotes},
            "image_index": image_index,
            "texture_sizes": texture_sizes,
            "model_links": dict(model_links),
            "material_animations": animations,
            "scene_shapes": shape_pairs,
            "mesh_prefix_scene_names": recovered_scenes,
            "mesh_to_material": {
                "binary_meshes_scanned": len(mesh_docs),
                "meshes_with_material_name": sum(1 for detail in mesh_docs.values()
                                                 if detail["materials"]),
                "distinct_material_names": len({name for detail in mesh_docs.values()
                                                for name in detail["materials"]}),
                "meshes_with_skeleton_link": sum(1 for detail in mesh_docs.values()
                                                 if detail["skeleton"]),
                "parse_notes": dict(mesh_parse_notes),
                "note": ("A 'light_parser_stopped' note means the chunk walk ended early: a "
                         "parser limitation, not missing bytes. shortfall stays 0 unless the "
                         "version line itself is absent."),
            },
            "jbo_models": {
                "count": len(jbo_docs),
                "with_mesh": sum(1 for detail in jbo_docs.values() if detail["meshes"]),
                "with_material": sum(1 for detail in jbo_docs.values() if detail["materials"]),
                "with_skeleton": sum(1 for detail in jbo_docs.values() if detail["skeletons"]),
                "with_effect": sum(1 for detail in jbo_docs.values() if detail["effects"]),
                "with_animation": sum(1 for detail in jbo_docs.values() if detail["animations"]),
            },
            "skill_to_effect": {
                "skill_scripts": len(skill_docs),
                "effect_template_refs": sum(len(detail["effect_templates"])
                                            for detail in skill_docs.values()),
                "skills_without_effect_ref": sum(1 for detail in skill_docs.values()
                                                 if not detail["effect_templates"]),
            },
            "effect_templates": {
                "effect_scripts": len(effect_docs),
                "referenced_elsewhere": sum(1 for rid in effect_docs if effect_referrers.get(rid)),
                "declarations": sum(len(detail["declarations"])
                                    for detail in effect_docs.values()),
            },
            "material_library": {
                "present": material_library["present"],
                "blocks": material_library["blocks"],
                "texture_lines": material_library["texture_lines"],
                "textures_resolved": sum(1 for edge in edges
                                         if edge["src_kind"] == "material_library"),
                "alias_arity_error_blocks": material_library["alias_arity_error_blocks"],
                "specular_error_blocks": material_library["specular_error_blocks"],
                "blocks_without_texture": material_library["blocks_without_texture"],
                "crlf_doubling": material_library["crlf_doubling"],
                "defect_examples": material_library["defect_examples"],
            },
            "mesh_material_names": {
                "names": len({name for detail in mesh_docs.values()
                              for name in detail["materials"]}),
                "present_in_material_library": len({
                    name for detail in mesh_docs.values() for name in detail["materials"]
                    if name in material_library["materials"]}),
                "missing_from_material_library": len({
                    name for detail in mesh_docs.values() for name in detail["materials"]
                    if name not in material_library["materials"]}),
                "note": ("A mesh material name absent from the library keeps Ogre's default "
                         "material; it is a data gap, not a mesh parse failure."),
            },
            "unresolved_reference_tokens": dict(misses),
            "unresolved_reference_samples": {key: value
                                             for key, value in miss_samples.items()},
            "table_to_table": table_refs,
        }

        table_payload = []
        for code, table in tables.items():
            feature, purpose = TABLE_PURPOSE.get(code, ("unresolved", ""))
            table_payload.append({
                "code": code,
                "record_id": table["record_id"],
                "rows": len(table["rows"]),
                "fields": table["fields"],
                "feature": feature,
                "purpose": purpose,
                "engine": table_dll[code],
                "asset_links": table_links[code]["asset_links"],
                "unresolved_tokens": table_links[code]["unresolved_tokens"],
                "references": [ref for ref in table_refs if ref["source"] == code],
            })

        registration = registration_checks(client_dir, effect_candidates)
        registration["log_name_resolution"] = scan_client_log(client_dir, resolver)
        log_resolution = registration["log_name_resolution"]
        log_resolution["resolved_record_types"] = {
            item["name"]: record_type.get(item["record_id"])
            for item in log_resolution.get("resolved_by_dual_crc", [])}
        log_resolution["resolved_type_counts"] = dict(collections.Counter(
            value for value in log_resolution["resolved_record_types"].values() if value))
        log_resolution["verdict"] = (
            "no executable log available" if not log_resolution.get("exe_log") else
            "all reported names resolve to records of the requested type"
            if log_resolution.get("resolved_by_dual_crc")
            and not log_resolution.get("truly_absent_from_archive")
            else "some reported names are genuinely absent or unresolved")
        server = server_scan()
        runtime = (json.loads(runtime_state.read_text(encoding="utf-8"))
                   if runtime_state.exists() else {})
        maps_summary: dict[str, Any] = {}
        if maps_report.exists():
            maps_doc = json.loads(maps_report.read_text(encoding="utf-8"))
            maps_summary = {
                "path": str(maps_report),
                "kind": maps_doc.get("kind"),
                "coverage": {key: value for key, value in maps_doc.get("coverage", {}).items()
                             if key in ("archive_records_total", "disk_crc_verified",
                                        "records_with_dual_crc_name", "records_without_any_name",
                                        "records_statically_referenced", "game_map_rows",
                                        "oe_scene_used_by_game_map",
                                        "oe_scene_templates_not_in_game_map")},
                "registration_layers": maps_doc.get("registration_layers"),
                "division": ("Map ids, per-map dependencies, scene templates and registrar "
                             "layers belong to that report; this report cites them and does "
                             "not recompute per-map placement."),
            }
        terrain_summary: dict[str, Any] = {}
        if terrain_report.exists():
            terrain_doc = json.loads(terrain_report.read_text(encoding="utf-8"))
            terrain_summary = {
                "path": str(terrain_report),
                "authoritative": True,
                "note": ("Speed-packet behaviour must be cited from this review; the older "
                         "deepseek_terrain_speed claim that combat drops the 0708 speed packet "
                         "is superseded."),
                "status_rows": terrain_doc.get("status_rows"),
            }

        matrix = build_feature_matrix(ledger, tables, registration, server, runtime)
        gaps = build_gaps(ledger, tables, registration, server, runtime,
                          material_library, effect_docs, skill_docs, jbo_docs)
        priorities = build_priorities(gaps)

        return {
            "schema_version": SCHEMA_VERSION,
            "kind": KIND,
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": {
                "client_dir": str(client_dir),
                "resource_data_sha256": sources["Resource.data"]["sha256"],
                "data_index_sha256": sources["Data.index.txt"]["sha256"],
                "engine_core_sha256": sources["EngineCore.dll"]["sha256"],
                "sha_verified": True,
                "record_count": len(records),
            },
            "scope_and_division": {
                "owned_here": [
                    "全 6426 条记录的功能类别归属（互斥分区）",
                    "60 张 TBLX 表的功能、引擎静态引用与资产/表间引用解析率",
                    "模型->材质->贴图、skill->effect->particle、JBO 组合模型的按格式依赖",
                    "本地存在->可发现->已注册->服务端消息->运行时验收 的功能矩阵",
                    "发现/注册链断点与按证据的接通优先级",
                ],
                "not_owned_here": [
                    "29 张地图各自的依赖、场景模板与 NPC 摆放（myhero_all_maps_resource_audit_20261201.json）",
                    "family 09 NPCHP 通道闭环（另一 worker）",
                    "地形速度包语义（myhero_terrain_speed_review_20261201.json）",
                    "NPC 原始摆放坐标（未找到，不重建）",
                ],
            },
            "category_taxonomy": CATEGORIES,
            "attribution_rules": {
                "partition": ("one primary category per record; ties resolved by the declared "
                              "category order; every record appears exactly once"),
                "evidence_order": ["table consumer", "scene consumer", "jbo consumer",
                                   "skill script consumer", "effect script consumer",
                                   "material library consumer", "mesh consumer",
                                   "dll literal only", "named without consumer", "unresolved"],
                "name_basis": "dual CRC32 of the filename against the archive key",
                "namespace_rule": ("a token is only a file when a dual-CRC file match exists; "
                                   "MyGUI ResourceSkin, JBO locator, material block and "
                                   "effect/skill template are separate namespaces"),
                "shared_fx": ("assets reachable only through the material library or an effect "
                              "template nothing else references are recorded as shared_fx, "
                              "not as proof of a feature"),
            },
            "coverage": coverage,
            "ledger": ledger_payload,
            "tables": table_payload,
            "relationships": relationships,
            "registration": registration,
            "server": server,
            "runtime_state": {
                "path": str(runtime_state),
                "gateway_pid": runtime.get("pid"),
                "started_at": runtime.get("started_at"),
                "client_dir": runtime.get("client_dir"),
                "accepted_flags": {key: runtime.get(key) for key in sorted(
                    {
                        "client_room_entry_verified", "roster_visual_verified",
                        "prepare_actor_movement_verified", "battle_native_verified",
                        "bot_movement_native_verified", "battle_combat_native_verified",
                        "battle_respawn_native_verified", "battle_loadout_native_verified",
                        "magicbox_window_visual_verified", "magicbox_draws_enabled",
                        "shop_native_visual_verified", "shop_relogin_verified",
                        "wallet_visual_verified", "character_level_visual_verified",
                        "client_main_scene_colours_verified", "loadout_initialized",
                    } | {row["runtime_flag"] for row in matrix if row.get("runtime_flag")})},
            },
            "reused_inputs": {
                "inventory": {"path": str(inventory_path),
                              "sha_verified_here": {
                                  "Resource.data": inventory.get("resource_sha256"),
                                  "Data.index.txt": inventory.get("data_index_sha256")}},
                "hints": {"path": str(hints_path),
                          "role": "content-type hint only, never a usage proof"},
                "maps_report": maps_summary,
                "terrain_report": terrain_summary,
            },
            "feature_matrix": matrix,
            "gaps": gaps,
            "priorities": priorities,
            "boundaries": _boundaries(),
            "records": per_record,
            "reproduce": {
                "command": ("python tools/audit_myhero_feature_coverage.py "
                            "--output artifacts/reports/"
                            "myhero_feature_resource_coverage_20261201.json"),
                "runtime_seconds": round(time.time() - started, 2),
                "read_only": True,
            },
        }
    finally:
        archive.close()


def _pick_feature(features: Iterable[str]) -> str | None:
    ranked = [feature for feature in CATEGORIES if feature in set(features)]
    return ranked[0] if ranked else None


def _jbo_feature(object_name: str) -> str:
    lowered = object_name.lower()
    if any(token in lowered for token in ("newbit", "_body", "_head", "_glove",
                                          "_boots", "wepon", "weapon", "face")):
        return "battle_combat"
    return "shared_fx"


def build_feature_matrix(ledger: dict[str, list[int]], tables: dict[str, dict[str, Any]],
                         registration: dict[str, Any], server: dict[str, Any],
                         runtime: dict[str, Any]) -> list[dict[str, Any]]:
    def refs(group: str) -> list[dict[str, Any]]:
        return [ref for ref in server["handlers"].get(group, []) if ref.get("found")]

    def absence(group: str) -> list[str]:
        return server["absent_probe"]["tokens_present"].get(group, [])

    def registered(flag: str) -> str:
        value = runtime.get(flag)
        return "true" if value is True else ("false" if value is False else "unknown")

    rows: list[dict[str, Any]] = []

    rows.append({
        "feature": "login_server_select",
        "label": "登录 / 选服 / 公告",
        "local_records": len(ledger["login_server_select"]),
        "local_tables": ["ServerList", "WebSiteTable", "HeroNews", "GameUpdateInfo"],
        "discoverable": ("ServerList.tbl32 and WebSiteTable.tbl32 literals exist in "
                         "EngineCore.dll; rows are archive records behind the unnamed index"),
        "registered": "engine literal + typed table accessor present; the runtime path is the launcher host",
        "server": {
            "status": "implemented",
            "modules": ["server/myhero_gateway.py"],
            "evidence": refs("login"),
            "state_needed": ("a ServerList row pointing at 127.0.0.1 plus the [Version] CRC of "
                             "Data.index.txt; local config, not protocol work"),
        },
        "runtime": "user_accepted (account login and server selection confirmed earlier)",
        "runtime_flag": None,
        "gaps": ["G-LOGIN-CFG"],
        "next_step": "只读核对 ServerList.txt 的 [Version] CRC 与 ServerList 表 IP 行是否一致，再让用户重登一次。",
        "acceptance": "客户端登录->选服->进广场，日志出现 0x01/0x05->06 与 0x01/0x07->08。",
    })

    rows.append({
        "feature": "character_create_select",
        "label": "建角 / 选角",
        "local_records": len(ledger["character_create_select"]),
        "local_tables": ["RandomName", "RandomSurname", "ArtNameX", "ArtNameY", "ToughNameX",
                         "ToughNameY", "EnglishName", "DoubleMark", "ShortMark", "LongMark",
                         "KeyCharacter"],
        "discoverable": "renwuxuanze.osm is a hard-coded EngineCore.dll literal plus 10 name tables",
        "registered": "engine literal + typed table accessors",
        "server": {
            "status": "implemented",
            "modules": ["server/myhero_gateway.py", "server/myhero_postauth_codec.py",
                        "server/myhero_characters.py"],
            "evidence": refs("character"),
            "state_needed": ("character rows in SQLite; name uniqueness and the 1..31 byte GBK "
                             "name limit are enforced server-side"),
        },
        "runtime": "partially_verified (reaching the square implies list/select worked; no separate acceptance)",
        "runtime_flag": None,
        "gaps": ["G-CHAR-NAME"],
        "next_step": "用现有账号建第二个角色并重登，确认建角/选角两条路径都回包而不是沿用默认角色。",
        "acceptance": "新角色出现在列表、选中后进广场、重登后仍在。",
    })

    rows.append({
        "feature": "lobby_square",
        "label": "广场 / 大厅",
        "local_records": len(ledger["lobby_square"]),
        "local_tables": ["SquareNpcInfo", "SceneObj", "SceneBuildBase", "NpcBase"],
        "discoverable": ("square.osm is a hard-coded EngineCore.dll literal; SquareNpcInfo has 8 "
                         "rows and SceneObj 186 rows"),
        "registered": "scene loads; NPC presence still depends on server scene-NPC frames",
        "server": {
            "status": "partially_implemented",
            "modules": ["server/myhero_gateway.py", "server/myhero_scene_npc_codec.py"],
            "evidence": refs("room"),
            "state_needed": ("per-instance scene NPC list; SquareNpcInfo has no coordinates, so "
                             "positions are a server decision, not a restored layout"),
        },
        "runtime": "user_accepted (square scene, prepare room and avatar movement confirmed)",
        "runtime_flag": "client_room_entry_verified",
        "gaps": ["G-NPC-PLACEMENT", "G-SCENEOBJ", "G-NAME-RESOLUTION"],
        "next_step": "先用 SquareNpcInfo 的 8 个 NpcID 逐一对 NpcBase 行做存在性校验，再决定下发哪些。",
        "acceptance": "广场出现可点击 NPC 且点击有服务端回包；不要求还原原始坐标。",
    })

    rows.append({
        "feature": "prepare_room",
        "label": "准备房间",
        "local_records": len(ledger["prepare_room"]),
        "local_tables": ["RoomRandomName", "GameMap(201/202)"],
        "discoverable": "ready_leyuan.osm is GameMap 201; resources.cfg registers both ready_* dirs",
        "registered": "map 201 loads and actors spawn",
        "server": {
            "status": "implemented",
            "modules": ["server/myhero_room_service.py", "server/myhero_prepare_room_codec.py"],
            "evidence": refs("room"),
            "state_needed": "room roster, camp and the spawn file (currently provisional local values)",
        },
        "runtime": "user_accepted (roster colours, actor spawn, normal movement)",
        "runtime_flag": "prepare_actor_movement_verified",
        "gaps": ["G-ROOM-PROVISIONAL"],
        "next_step": "把 room_entry_profile 从 provisional_local_values 收敛到表驱动（GameMap 201 的时限/人数）。",
        "acceptance": "房间人数上限与时间限制来自 GameMap 201 而不是硬编码。",
    })

    rows.append({
        "feature": "battle_map_environment",
        "label": "战斗地图 / 地形",
        "local_records": len(ledger["battle_map_environment"]),
        "local_tables": ["GameMap", "GameMode", "Continent"],
        "discoverable": "19 distinct .osm files, 18 present; miwusenlinceshi.osm is missing",
        "registered": "only map 501 was entered at runtime",
        "server": {
            "status": "implemented_for_one_map",
            "modules": ["server/myhero_gateway.py", "server/myhero_scene_transition_codec.py",
                        "server/myhero_terrain_codec.py"],
            "evidence": refs("battle"),
            "state_needed": "per-map collision/water data and a room entry profile",
        },
        "runtime": "user_accepted for map 501 only",
        "runtime_flag": "battle_native_verified",
        "gaps": ["G-MAP-ONE"],
        "next_step": "选一张未验收地图（如 502/503）走同一进图路径，先只验证进图与移动。",
        "acceptance": "第二张地图能进能移动；失败时给出缺失资源名。",
    })

    rows.append({
        "feature": "battle_combat",
        "label": "职业 / 武器 / 技能",
        "local_records": len(ledger["battle_combat"]),
        "local_tables": ["SkillBase", "SkillTarget", "StatusBase", "ProfessionLevel",
                         "EquipBase", "ActionRule"],
        "discoverable": ("112 SkillBase rows reference 254 skill templates and 71 effect "
                         "templates; 188 .skill and 325 .effect scripts are packaged, "
                         f"{registration['loose']['effect']['file_count']} .effect and "
                         f"{registration['loose']['skill']['file_count']} .skill are on disk"),
        "registered": ("both script directories are declared in resources.cfg, yet the newest "
                       "startup log parsed "
                       f"{registration['startup_log'].get('effect_scripts_parsed')} .effect and "
                       f"{registration['startup_log'].get('skill_scripts_parsed')} .skill "
                       "scripts - presence did not produce discovery"),
        "server": {
            "status": "codec_and_service_present_native_unverified",
            "modules": ["server/myhero_loadout_codec.py", "server/myhero_combat_codec.py",
                        "server/myhero_battle_service.py"],
            "evidence": refs("combat") + refs("battle"),
            "state_needed": ("learned skills, weapon item binding and per-skill cooldown state; "
                             "loadout_initialized is " + registered("loadout_initialized")),
        },
        "runtime": "not_verified (battle_loadout_native_verified=false, battle_combat_native_verified=false)",
        "runtime_flag": "battle_combat_native_verified",
        "gaps": ["G-SCRIPT-NOT-PARSED", "G-EFFECT-ONE", "G-MATERIAL-COMPILE",
                 "G-NAME-RESOLUTION"],
        "next_step": ("文件已经在位，下一步不是再拷贝一次，而是只读定位脚本解析的触发点；"
                      "同时核对技能 3 释放时是否取到模板。"),
        "acceptance": "日志出现 .skill 解析、技能 3 有客户端表现、服务端 0x08 命中回包被接受。",
    })

    rows.append({
        "feature": "inventory_equip",
        "label": "背包 / 装备",
        "local_records": len(ledger["inventory_equip"]),
        "local_tables": ["ItemBase", "EquipBase", "SuitTab", "Suite", "PackageOpen",
                         "ItemBuffEffect"],
        "discoverable": ("237 ItemBase rows and 143 EquipBase rows; 431 ItemBase.iconName tokens "
                         "are MyGUI skin names, not files, and are not declared in the 189 "
                         "shipped layouts"),
        "registered": "shop grant path only; equip/use/sell/move/sort have no adapter",
        "server": {
            "status": "partially_implemented",
            "modules": ["server/myhero_inventory.py", "server/myhero_inventory_codec.py"],
            "evidence": refs("inventory"),
            "state_needed": ("equipped slot per character, stack split/merge, item use effects "
                             "and durability; none are in InventoryStore"),
        },
        "runtime": "partially_verified (purchase lands in the bag and survives relogin; equip not accepted)",
        "runtime_flag": "shop_relogin_verified",
        "gaps": ["G-ITEM-ACTIONS", "G-ICON-SKINS"],
        "next_step": ("按 EquipBase.professionID/equipPos 建 143 行静态装备目录，先实现一次"
                      "装备/卸下与重登持久化，不碰套装加成。"),
        "acceptance": "装备武器后角色模型变化、重登仍装备；未实现前不得声称装备系统可用。",
    })

    rows.append({
        "feature": "shop_mall",
        "label": "商城 / VIP / 名牌",
        "local_records": len(ledger["shop_mall"]),
        "local_tables": ["ShopItem", "ShopTab", "VipOpen", "VipLevel", "Label", "ShareBase"],
        "discoverable": ("all 158 ShopItem rows are in myhero_shop_catalog.v2.json; VipOpen 3, "
                         "VipLevel 7 and Label 14 rows are not in the catalog"),
        "registered": "catalog v2 covers shop 1 only; VIP and nameplate windows untouched",
        "server": {
            "status": "implemented_for_shop_1",
            "modules": ["server/myhero_shop_codec.py", "server/myhero_shop_service.py",
                        "server/myhero_shop_catalog.py"],
            "evidence": refs("shop"),
            "state_needed": ("VIP purchase/expiry state and nameplate ownership; shop 1 carries "
                             "no VIP or nameplate rows"),
        },
        "runtime": "user_accepted for purchase/debit/bag/relogin; wallet display unverified",
        "runtime_flag": "shop_native_visual_verified",
        "gaps": ["G-VIP", "G-WALLET-VISUAL"],
        "next_step": "先核对 HUD 金额是否随 0x15 快照刷新（wallet_visual_verified=false）。",
        "acceptance": "买卖后 HUD 金额变化且重登一致；VIP/名牌另立验收。",
    })

    rows.append({
        "feature": "magicbox",
        "label": "魔盒 / 抽奖",
        "local_records": len(ledger["magicbox"]),
        "local_tables": ["CharacterLevel.openLotteryGridCostParam"],
        "discoverable": "no dedicated magic-box table exists among the 60 shipped tables",
        "registered": "window open/close only; draws stay disabled",
        "server": {
            "status": "window_only",
            "modules": ["server/myhero_magicbox_codec.py"],
            "evidence": refs("magicbox"),
            "state_needed": ("prize pool, per-grid cost and pity state; the local data has no "
                             "prize table, so draws cannot be table-driven yet"),
        },
        "runtime": "partially_verified (window opens at level 60; magicbox_draws_enabled=false)",
        "runtime_flag": "magicbox_window_visual_verified",
        "gaps": ["G-MAGICBOX-DATA"],
        "next_step": "从客户端 Lua/DLL 找抽奖请求与奖品来源；找不到就以开启花费为唯一已证成本。",
        "acceptance": "抽一次扣费、发奖、重登后格子状态保持；否则只保留窗口。",
    })

    rows.append({
        "feature": "quest_task",
        "label": "任务 / 日常",
        "local_records": len(ledger["quest_task"]),
        "local_tables": [],
        "discoverable": ("no quest table among the 60; only the ItemBase 日常任务卷 item and "
                         "system message strings, plus 3 Lua scripts mentioning 任务"),
        "registered": "nothing to register - the data is absent from this baseline",
        "server": {
            "status": "absent",
            "modules": [],
            "evidence": [],
            "absence_probe": absence("quest"),
            "state_needed": "quest definitions, per-character progress, accept/complete replies",
        },
        "runtime": "not_verified",
        "runtime_flag": None,
        "gaps": ["G-QUEST-DATA"],
        "next_step": "最小调查点：在 101 个 Lua 里定位任务窗口的 ege_ 事件与 C2S 请求，确认任务是否全由服务端下发。",
        "acceptance": "任一任务可接可交且奖励入包；在此之前任务列表为空是数据缺口而非渲染 bug。",
    })

    rows.append({
        "feature": "ranking",
        "label": "排行榜",
        "local_records": len(ledger["ranking"]),
        "local_tables": [],
        "discoverable": "ScoreShow XML root (1 record) plus 3 Lua scripts mentioning 排行; no rank table",
        "registered": "UI shell only",
        "server": {
            "status": "absent",
            "modules": [],
            "evidence": [],
            "absence_probe": absence("ranking"),
            "state_needed": "ranking metric, snapshot time and page payload",
        },
        "runtime": "not_verified",
        "runtime_flag": None,
        "gaps": ["G-RANK-DATA"],
        "next_step": "最小调查点：读 ScoreShow 布局的列绑定，确定要哪些字段（等级/战力/击杀）。",
        "acceptance": "榜单能显示至少一项排序且与服务端快照一致。",
    })

    rows.append({
        "feature": "reward_signin",
        "label": "签到 / 新手与在线奖励",
        "local_records": len(ledger["reward_signin"]),
        "local_tables": ["LoginSignReward", "UserReward", "Guide", "CharacterLevel"],
        "discoverable": ("LoginSignReward 32 rows, UserReward 18 rows, Guide 6 rows; itemList "
                         "columns resolve to ItemBase ids"),
        "registered": "UserReward 类型 1 和 2 的客户端事件已定位，类型 3 的触发条件待证。",
        "server": {
            "status": "partially_implemented",
            "modules": ["server/myhero_gateway.py", "server/myhero_signin_service.py",
                        "server/myhero_outer_growth_service.py"],
            "evidence": refs("signin") + refs("user_reward"),
            "state_needed": ("持久化签到日期、周期和领奖流水。在线奖励按角色保存已下发的类型、"
                             "阶段与截止时间。类型切换和计时策略缺少官方服务端证据。"),
        },
        "runtime": ("signin_native_scope: " + str(runtime.get("signin_native_scope") or "unspecified")
                    if runtime.get("signin_native_verified") else "not_verified"),
        "runtime_flag": "signin_native_verified",
        "gaps": ["G-SIGNIN-STUB", "G-USERREWARD"],
        "next_step": "复核跨周签到、重登后奖励按钮和第六阶段物品。核实类型 3 的真实消费者。",
        "acceptance": "签到与在线奖励分别按表发放，重复请求和重登均不重复发奖或播放领取特效。",
    })

    rows.append({
        "feature": "gather_build",
        "label": "采集 / 建造",
        "local_records": len(ledger["gather_build"]),
        "local_tables": ["SceneObjectBase", "SceneBuildBase", "ArsenalData"],
        "discoverable": ("SceneObjectBase has 1 row and SceneBuildBase 3 rows, neither named by "
                         "EngineCore.dll; ArsenalData.WeaponRes resolves to MyGUI skins"),
        "registered": "building meshes are in the archive; no build/gather protocol is implemented",
        "server": {
            "status": "absent",
            "modules": [],
            "evidence": [],
            "absence_probe": absence("gather"),
            "state_needed": "harvest node HP/respawn, build placement and ownership",
        },
        "runtime": "not_verified",
        "runtime_flag": None,
        "gaps": ["G-GATHER", "G-SCENEOBJ"],
        "next_step": "先在广场/战斗场景确认 SceneObj 的 baseItemID 与采集物模型的对应，再谈协议。",
        "acceptance": "采集一次有产出与冷却；不要求原始刷新点。",
    })

    rows.append({
        "feature": "combat_settlement",
        "label": "战斗结算 / 复活",
        "local_records": len(ledger["battle_combat"]),
        "local_tables": ["CharacterLevel.warResultAwardParam", "GameMode.VictoryConditions"],
        "discoverable": "reward parameters and victory conditions are in shipped tables",
        "registered": "combat frames exist; settlement frames have no producer",
        "server": {
            "status": "combat_only",
            "modules": ["server/myhero_combat_codec.py", "server/myhero_respawn_codec.py"],
            "evidence": refs("combat"),
            "state_needed": ("end-of-battle award computation, win/lose determination and the "
                             "result payload; damage policy is still provisional"),
        },
        "runtime": "not_verified (mutual damage, death and native respawn pending)",
        "runtime_flag": "battle_combat_native_verified",
        "gaps": ["G-SETTLEMENT", "G-COMBAT-PROVISIONAL"],
        "next_step": "先让 501 一局出现互相掉血与一次死亡/复活，再谈结算奖励。",
        "acceptance": "一局结束有胜负与奖励入包；在此之前结算字段只是本地数据。",
    })

    rows.append({
        "feature": "ui_media_audio",
        "label": "界面 / 音频 / 光标",
        "local_records": len(ledger["ui_media_audio"]),
        "local_tables": ["TableMessageInfo", "SystemMessageStringInfo", "SimpleTip",
                         "EmoticonInfo", "SoundVolumeInfo", "EventSound", "ActionSound",
                         "Twinkling", "PopMenuConfig", "UILinkFunction"],
        "discoverable": ("189 layout XMLs, 121 ogg files and 10 cursor files named by "
                         "EngineCore.dll literals; resources.cfg has no ./resource/Cursor entry"),
        "registered": "layouts and audio load through the General group; cursors rely on ./resource",
        "server": {
            "status": "not_applicable",
            "modules": [],
            "evidence": [],
            "state_needed": "server only supplies message ids; the text comes from these tables",
        },
        "runtime": "partially_verified (square and prepare scenes render with colours)",
        "runtime_flag": None,
        "gaps": ["G-UI-SKIN-COVERAGE"],
        "next_step": "核对缺失 skin 时是否有 fallback，避免把缺图当成布局损坏。",
        "acceptance": "主要面板无空白贴图；缺失项以资源名清单交付。",
    })

    rows.append({
        "feature": "shared_fx",
        "label": "共用特效 / 材质库",
        "local_records": len(ledger["shared_fx"]),
        "local_tables": ["EffectLoctor", "MaterialEffectInfo"],
        "discoverable": ("myhero_recovered_scene.material is one 2.35 MB record mounted loose at "
                         "resource/, holding 4453 material blocks"),
        "registered": ("parsed at startup with 301 compiler errors (300 texture_alias arity, 1 "
                       "specular), so ~300 blocks never register"),
        "server": {
            "status": "not_applicable",
            "modules": [],
            "evidence": [],
            "state_needed": "none - client-side only",
        },
        "runtime": "user_accepted for material-library colours in square/prepare",
        "runtime_flag": "client_main_scene_colours_verified",
        "gaps": ["G-MATERIAL-COMPILE"],
        "next_step": "只读统计 300 个 texture_alias 双参数块的来源，确认是导出拼接而不是数据缺失。",
        "acceptance": "重导材质脚本后启动日志 compiler error 为 0，且广场 NPC 贴图正常。",
    })

    for row in rows:
        row["runtime_flag_value"] = (runtime.get(row["runtime_flag"])
                                     if row.get("runtime_flag") else None)
    return rows


def build_gaps(ledger: dict[str, list[int]], tables: dict[str, dict[str, Any]],
               registration: dict[str, Any], server: dict[str, Any], runtime: dict[str, Any],
               material_library: dict[str, Any], effect_docs: dict[int, dict[str, Any]],
               skill_docs: dict[int, dict[str, Any]],
               jbo_docs: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []

    def add(identifier: str, title: str, kind: str, feature: str, priority: str,
            evidence: list[str], why: str, missing: str, next_step: str,
            acceptance: str) -> None:
        gaps.append({"id": identifier, "title": title, "kind": kind, "feature": feature,
                     "priority": priority, "evidence": evidence,
                     "why_it_stays_unused": why, "server_missing": missing,
                     "next_step": next_step, "acceptance": acceptance})

    index = registration["data_index"]
    log = registration["startup_log"]
    loose = registration["loose"]

    add("G-LOGIN-CFG", "登录链依赖两个本地配置项而不是代码",
        "discovery", "login_server_select", "P1",
        [f"ServerList.txt [Version] CRC gates Data.index.txt validation",
         f"ServerList table rows still carry 10.1.101.6"],
        ("引擎在打开索引前比对 ServerList.txt 的 CRC；不一致会走下载分支，"
         "离线环境下这不是“能登录”的路径。"),
        "无（本地配置）",
        "只读比对 ServerList.txt 的 CRC 与 Data.index.txt 实际 CRC32，并核对 IP 行。",
        "重登不触发下载分支，日志无 FileNotFoundException。")

    add("G-INDEX-NONAMES", "Data.index.txt 没有名字表，发现链在第一步就断了",
        "discovery", "shared_fx", "P0",
        [f"Data.index.txt entries={index['entries']}, name_blob_bytes={index['name_blob_bytes']}",
         f"startup log scripts_parsed={log.get('scripts_parsed')}, "
         f".effect parsed={log.get('effect_scripts_parsed')}, "
         f".skill parsed={log.get('skill_scripts_parsed')}",
         "871 records carry no dual-CRC name at all (maps report coverage)"],
        ("Ogre 的 ScriptLoader 只能按资源名匹配 *.effect/*.skill/*.material；archive 成员没有"
         "名字时，包内脚本永远不会进入解析阶段，与字节是否完整无关。"),
        "不需要服务端；需要客户端资源发现层（松散脚本目录或可命名索引）",
        "保持松散挂载策略，但 effect/skill/material 三类目录都要纳入并核对解析计数。",
        "启动日志出现 .effect 与 .skill 的 Parsing script，且模板注册数等于包内脚本数。")

    add("G-EFFECT-ONE", "325 个 effect 脚本里有 1 个无法按内部名派生文件名",
        "discovery", "battle_combat", "P1",
        [f"effect scripts mounted={loose['effect']['file_count']} / 325",
         "candidate manifest quarantine record_id=817 reason=ambiguous_internal_name",
         "declaration 'effect Tussle_zhuangzhi _hit' carries two name-like tokens"],
        ("派生器拒绝猜测文件名，因此该模板即使被打包也不会被引用命中；"
         "这是命名歧义，不是字节缺失。"),
        "无（客户端资源）",
        "按脚本内 declaration 重命名候选并单独回归：确认引用 Tussle_zhuangzhi 的技能能取到模板。",
        "该模板可被 EffectManager 注册；否则报告里保留 324/325 的计数。")

    add("G-SCRIPT-NOT-PARSED", "脚本文件已就位且目录已登记，启动日志仍没有任何 .effect/.skill 解析行",
        "registration", "battle_combat", "P0",
        [f"v3 resource/Effect/skill exists={loose['skill']['exists']} "
         f"files={loose['skill']['file_count']}",
         f"v3 resource/Effect/effect files={loose['effect']['file_count']}",
         f"resources.cfg lists both Effect/skill and Effect/effect="
         f"{registration['resources_cfg']['has_effect_skill']}/"
         f"{registration['resources_cfg']['has_effect_script']}",
         f"newest startup log {log.get('log')}: scripts_parsed={log.get('scripts_parsed')}, "
         f".effect parsed={log.get('effect_scripts_parsed')}, "
         f".skill parsed={log.get('skill_scripts_parsed')}"],
        ("188 个 .skill 与 324 个 .effect 已在登记目录中，最新启动日志未观察到其 Parsing script 行。"
         "不能据此排除独立或按需加载器；模板注册状态仍需调用点或运行时查询核实。"),
        "服务端需要按 SkillBase 下发已学技能；客户端需要先真正注册模板",
        ("只读定位 EffectScriptParser 的调用点（vtable 0x108797cc / endsWith .effect @0x1019d7dd）"
         "与组解析顺序，确认它是按需 parseScript 还是随组扫描；再决定是否需要显式触发。"),
        "日志出现 .effect/.skill 解析行，或技能 3 释放后能取到模板而不是 Effect_Error。")

    add("G-NAME-RESOLUTION", "客户端按名字要的网格全部在包里，却仍报 not find",
        "discovery", "lobby_square", "P0",
        [f"exe log {registration['log_name_resolution'].get('exe_log')}: "
         f"entity_lookup_failures="
         f"{registration['log_name_resolution'].get('entity_lookup_failures')}, "
         f"distinct={registration['log_name_resolution'].get('distinct_entity_lookup_failures')}",
         "all reported names resolve to archive records by dual CRC: "
         + ", ".join(f"{item['name']}->{item['record_id']}"
                     for item in registration["log_name_resolution"].get(
                         "resolved_by_dual_crc", [])[:6]),
         f"truly absent names="
         f"{[item['name'] for item in registration['log_name_resolution'].get('truly_absent_from_archive', [])]}"],
        ("Data.index.txt 没有名字表，引擎按 'cj_use_mogushu_A.mesh' 这类名字取资源时无法把名字"
         "映射到 6426 条记录；同一批名字在 CRC 意义上明明存在。因此空白模型/建筑不是“资源缺失”，"
         "而是名字到记录的发现链断了。"),
        "不需要服务端；需要在客户端建立可命名索引或按需注册这些名字",
        ("先用同一份日志名清单做一次只读映射表（名字->record_id），"
         "再决定是补索引还是给引擎预注册；不要重打包。"),
        "重登后广场建筑与角色部件不再报 not find，且这些名字能在日志里被成功加载。")

    add("G-MATERIAL-COMPILE", "材质库 4453 块里有 300 块因 texture_alias 参数过多而不注册",
        "client_data_defect", "shared_fx", "P0",
        [f"blocks={material_library['blocks']}, "
         f"alias_arity_error_blocks={material_library['alias_arity_error_blocks']}, "
         f"specular_error_blocks={material_library['specular_error_blocks']}",
         f"startup log compiler_errors={log.get('compiler_errors')}, "
         f"texture_alias_errors={log.get('texture_alias_errors')}",
         f"doubled line endings: crlf_doubling={material_library['crlf_doubling']}"],
        ("Ogre 1.6 的 texture_alias 只接受 1 个参数；这些块写成 'texture_alias Map #3'，"
         "整块编译失败，引用它的网格只能落到默认材质。"),
        "无（客户端资源）",
        "只读定位这 300 块的导出来源，确认是拼接而非数据缺失；修好后重新解析。",
        "启动日志 compiler error 归零，且广场 NPC 贴图不再发白。")

    add("G-SCENEOBJ", "5 张表在 EngineCore.dll 里既无 .tbl32 字面量也无类型符号",
        "discovery", "lobby_square", "P1",
        ["tables_without_engine_literal: TestItem, SceneObjectBase, Continent, SceneObj, "
         "SceneBuildBase",
         "SceneObj / SquareNpcInfo / SceneBuildBase 属于广场与建造，但引擎静态引用缺失"],
        ("这 5 张表要么由 Lua/宿主读取，要么是死数据；当前证据既不足以说被使用，"
         "也不足以说没被使用。"),
        "广场 NPC/建筑的下发需要 SceneObj 与 SquareNpcInfo 的映射",
        "最小调查点：在 101 个 Lua 与 MyHeroes.exe 字符串里搜这 5 个表名。",
        "找到消费点则升级为已用；找不到则保持 unresolved，不得当已接入。")

    add("G-QUEST-DATA", "任务系统在本地没有数据表，也没有服务端模块",
        "server_state", "quest_task", "P1",
        ["60 张 TBLX 里没有 Quest/Task 表",
         "ItemBase 存在 日常任务卷 道具，SystemMessage 有任务类文案",
         f"server absence probe quest={server['absent_probe']['tokens_present'].get('quest')}"],
        ("任务定义、进度与奖励都不在这份基线里；客户端只有 UI 与文案，"
         "所以任务列表为空是数据缺口，不是渲染 bug。"),
        "任务定义表（服务端）、每角色进度、接取/交付/放弃回复",
        "最小调查点：在 Lua 里定位任务窗口的 ege_ 事件与请求族，确认是否全由服务端下发。",
        "任一任务可接可交且奖励入包；在此之前不做任务 UI 验收。")

    add("G-RANK-DATA", "排行榜只有客户端 UI 外壳",
        "server_state", "ranking", "P2",
        ["ScoreShow XML root 1 条；Lua 提到 排行 3 次",
         f"server absence probe ranking={server['absent_probe']['tokens_present'].get('ranking')}"],
        "没有榜单数据源，也没有排序口径；客户端只能显示空列表。",
        "榜单口径、快照时间、分页回复",
        "最小调查点：读 ScoreShow 布局的列绑定，确定要哪些字段。",
        "榜单能显示至少一项排序且与服务端快照一致。")

    # Preserve stable IDs used by build_myhero_reconstruction_worklist.
    add("G-SIGNIN-STUB", "连续签到与周礼包仍需完整的客户端验收",
        "server_state", "reward_signin", "P2",
        ["myhero_gateway._handle_signin -> apply_daily_claim_in_tx / apply_week_claim_in_tx",
         "LoginSignReward 的 0..7、10..17、20..27、30..37 各组奖励内容相同",
         "signin_native_scope=" + str(runtime.get("signin_native_scope"))],
        "服务端实现了 7 天循环与周礼包。运行记录中的原生验收范围有限。",
        "跨周、补领和重登的原生界面验证",
        "核对第七天领取、周礼包、次日重登的按钮与实际库存。",
        "同一周期的周礼包只发一次，重登可见已发物品。")

    add("G-USERREWARD", "新手与在线奖励的切换规则、类型 3 的用途待证",
        "discovery", "reward_signin", "P1",
        ["UserReward 的三个类型各有 6 个阶段，Guide 由 07/67 独立处理",
         "EngineCore.dll 0x10024bff 和 0x10024c0c 调用 0x10026220，分别传类型 1 和 2",
         "myhero_outer_growth_service.claim_online_award 按 07/51 的类型校验已发进度"],
        "客户端显示服务端下发的截止时间。表内无计时字段，尚未确认类型 3 的入口。",
        "已支持类型 1 与 2。首次选择和等待时长采用本地策略。",
        "查找类型 3 消费者和原始发放规则，不据表行数追加奖励。",
        "有独立的原生触发证据后再验证相应发放路径。")

    add("G-MAGICBOX-DATA", "魔盒没有本地奖品表，抽奖无法表驱动",
        "discovery", "magicbox", "P1",
        ["60 张表里没有魔盒/奖品表；只有 CharacterLevel.openLotteryGridCostParam",
         f"runtime magicbox_draws_enabled={runtime.get('magicbox_draws_enabled')}"],
        "没有奖品池就无法证明抽奖结果；当前只开窗不抽。",
        "奖品池、每格成本、保底状态",
        "最小调查点：在客户端 Lua 里找抽奖请求与奖品来源，找不到就保持窗口-only。",
        "抽一次扣费并发奖；否则维持现状并明确标注未实现。")

    add("G-VIP", "VIP 与名牌（Label）只有数据没有接入",
        "server_state", "shop_mall", "P2",
        ["VipOpen 3 行、VipLevel 7 行、Label 14 行",
         "shop catalog v2 只覆盖 shop 1 的 158 行货架"],
        "这三张表没有被 catalog 或任何 handler 引用，属于典型“数据在、链路断”。",
        "VIP 开通/到期、名牌拥有与装备、折扣计算",
        "先做 Label 的拥有/装备（无到期逻辑），再做 VIP 时效。",
        "名牌可购买可装备且重登保留；VIP 折扣参与结算。")

    add("G-WALLET-VISUAL", "钱包数值在客户端 HUD 未验收",
        "runtime_unverified", "shop_mall", "P1",
        [f"runtime wallet_visual_verified={runtime.get('wallet_visual_verified')}",
         f"shop_native_visual_verified={runtime.get('shop_native_visual_verified')}, "
         f"shop_relogin_verified={runtime.get('shop_relogin_verified')}"],
        "服务端扣款与入包已验，但 HUD 数字是否跟随 0x15 快照没有用户确认。",
        "无（服务端已发快照）",
        "买卖各一次，记录 HUD 前后数值与重登后数值。",
        "HUD 与服务端钱包一致，且重登不变。")

    add("G-ITEM-ACTIONS", "装备/使用/出售/移动/整理没有适配层",
        "server_state", "inventory_equip", "P0",
        ["shop deployment limits: equip/use/sell/move/sort are not wired",
         "EquipBase 143 行、SuitTab/Suite 已解析但无写入方"],
        "只有购买入包一条路径；装备槽、堆叠拆分、使用效果都没有状态。",
        "装备槽、堆叠操作、使用效果与持久化",
        "先实现装备/卸下一条路径，用 EquipBase.professionID/equipPos 校验。",
        "装备后模型变化、重登保留；再谈套装与使用效果。")

    add("G-SETTLEMENT", "战斗结算与奖励没有生产者",
        "server_state", "combat_settlement", "P1",
        ["CharacterLevel.warResultAwardParam、GameMode.VictoryConditions 在表里",
         "gateway 只有 _handle_combat/_handle_battle_control，没有结算 handler",
         f"battle_combat_native_verified={runtime.get('battle_combat_native_verified')}"],
        "胜负判定与奖励计算都不存在；战斗帧只覆盖命中/死亡/复活。",
        "胜负判定、奖励计算、结算界面回包",
        "先在 501 一局里跑出互相掉血与一次死亡复活，再实现结算。",
        "一局结束有胜负与奖励入包。")

    add("G-COMBAT-PROVISIONAL", "战斗数值是本地临时策略",
        "runtime_unverified", "battle_combat", "P1",
        ["gateway_state battle_test_scope: damage/AI are provisional local test policy",
         "max_hp 100 / skill3 10 / skill4 20 are local test rules"],
        "数值不是官方公式；即使能打，也不能当作玩法正确。",
        "按 SkillBase/EquipBase 派生伤害与冷却",
        "最小调查点：从 SkillBase 的冷字段与 AttackPoint 反推官方公式，替换硬编码。",
        "伤害与冷却来自表而不是常量。")

    add("G-ICON-SKINS", "ItemBase 图标是 MyGUI 皮肤名，189 个布局里大半没有声明",
        "discovery", "ui_media_audio", "P2",
        ["431 ItemBase.iconName tokens match no archive file and no ResourceSkin",
         "只有 189 个 xml 布局参与本次解析",
         "对照：img_NewNameplates_5 能在布局里找到 ResourceSkin 声明"],
        "图标不是文件而是皮肤名；布局不全时无法区分缺图还是缺布局。",
        "无（客户端资源）",
        "只读统计 iconName 能命中的皮肤比例，把未命中的列为布局缺口。",
        "主要面板图标不再空白；缺口以名字清单交付。")

    add("G-GATHER", "采集与建造没有任何服务端链路",
        "server_state", "gather_build", "P2",
        ["SceneBuildBase 3 行、SceneObjectBase 1 行、ArsenalData 10 行",
         f"server absence probe gather={server['absent_probe']['tokens_present'].get('gather')}"],
        "没有采集物 HP/刷新、建造放置与归属状态。",
        "采集节点状态、产出、建造放置与归属",
        "最小调查点：确认 SceneObj.baseItemID 与采集物模型的对应，再谈协议。",
        "采集一次有产出与冷却；不要求原始刷新点。")

    add("G-ROOM-PROVISIONAL", "房间入口参数是临时值，不是表驱动",
        "runtime_unverified", "prepare_room", "P2",
        ["gateway_state room_entry_profile=provisional_local_values",
         "GameMap 201/202 有时限与人数上限列"],
        "房间人数/时间没有读 GameMap，重开服可能与表不一致。",
        "按 GameMap 生成房间参数",
        "把 GameMap 201 的 timeLimitList/userNumMaxLimitList 接进 room profile。",
        "房间参数与表一致，且改表能观察到行为变化。")

    add("G-NPC-PLACEMENT", "原始 NPC 摆放坐标未找到，服务端自定位置",
        "unknown", "lobby_square", "P2",
        ["SquareNpcInfo 没有坐标列", "SceneObj 没有坐标列",
         "maps report npc_placement_evidence 未给出原始布局"],
        "没有坐标数据就不能声称还原原布局；只能服务端自定并可复现。",
        "场景 NPC 坐标来源（表或配置）",
        "保持“服务端自定 + 明确标注”，不要从其他地图反推。",
        "NPC 出现位置稳定且可复现；不宣称是原版布局。")

    add("G-CHAR-NAME", "建角名字长度/敏感词只在服务端校验一半",
        "runtime_unverified", "character_create_select", "P2",
        ["KeyCharacter 1 行敏感词表未接入服务端",
         "postauth 限制 GBK 1..31 字节"],
        "客户端字库与敏感词表都在本地，但服务端只做了长度校验。",
        "名字合法性（敏感词、重名）与非法名拒绝码",
        "把 KeyCharacter 行导入服务端校验，保持只读来源。",
        "敏感词被拒绝且有明确错误码；正常名可建。")

    add("G-MAP-ONE", "只有 501 一张地图经过运行时验收",
        "runtime_unverified", "battle_map_environment", "P2",
        ["runtime maps_with_user_accepted_entry=[501]",
         "GameMap 29 行、19 个不同 osm，18 个存在"],
        "其余地图没进过，无法区分“资源缺失”和“没试”。",
        "每张地图的 room profile 与碰撞数据",
        "按 ID 顺序再验 1-2 张（502/503），失败就记录缺失资源名。",
        "第二张地图可进可移动。")

    add("G-UI-SKIN-COVERAGE", "布局数量与界面规模不匹配，缺图与缺布局难以区分",
        "discovery", "ui_media_audio", "P2",
        ["189 个 xml 布局", "启动日志里 MyGUI_BlackOrangeSkins.xml 报 FileNotFoundException"],
        "启动日志已出现缺 skin 文件；这会让部分面板空白但被误判为渲染错误。",
        "无（客户端资源）",
        "把启动日志里的 Cannot locate resource 清单化，逐个判定缺失文件。",
        "缺失清单可核对；不再用“渲染失败”概括。")

    return gaps


def build_priorities(gaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    order = {"P0": 0, "P1": 1, "P2": 2}
    ranked = sorted(gaps, key=lambda gap: (order.get(gap["priority"], 9), gap["id"]))
    return [{
        "rank": position,
        "id": gap["id"],
        "priority": gap["priority"],
        "feature": gap["feature"],
        "title": gap["title"],
        "next_step": gap["next_step"],
        "acceptance": gap["acceptance"],
        "depends_on": _dependencies(gap["id"]),
    } for position, gap in enumerate(ranked, start=1)]


def _dependencies(identifier: str) -> list[str]:
    table = {
        "G-SCRIPT-NOT-PARSED": ["G-INDEX-NONAMES"],
        "G-EFFECT-ONE": ["G-SCRIPT-NOT-PARSED"],
        "G-MATERIAL-COMPILE": ["G-INDEX-NONAMES"],
        "G-ITEM-ACTIONS": ["G-WALLET-VISUAL"],
        "G-SETTLEMENT": ["G-COMBAT-PROVISIONAL"],
        "G-MAGICBOX-DATA": ["G-ITEM-ACTIONS"],
    }
    return table.get(identifier, [])


def _boundaries() -> list[str]:
    return [
        "只读：不改客户端、DB、配置、服务；不启动/停止任何进程；不联网；不执行 PE/Lua。",
        "只写 artifacts/reports/myhero_feature_resource_coverage_20261201.json 一个产物。",
        ("名字只按双 CRC32 认定；Data.index.txt 没有名字表，因此“有名字”不等于“已使用”，"
         "有消费者边才算已用。"),
        ("二进制网格只走材质/骨骼 chunk，不解几何；light_parser_stopped 是解析能力限制，"
         "不是字节缺失。短读只在版本行缺失时才计入 shortfall。"),
        ("未识别/未命名记录保留 unresolved 状态，不按文件名猜测功能；"
         "表里的图标/皮肤名只有在 MyGUI ResourceSkin 命名空间命中时才算解析。"),
        ("地图逐张依赖、场景模板与 NPC 摆放归 myhero_all_maps_resource_audit_20261201.json；"
         "本报告只引用，不重复计算，也不声称恢复原始 NPC 布局。"),
        ("地形速度包以 myhero_terrain_speed_review_20261201.json 为准："
         "GamePro_Main fam07 default100b6052 在 100b605b 走 100811b0 通用 handler，"
         "0708 速度包没有被战斗丢弃；旧 deepseek_terrain_speed 报告该点已作废。"),
        "NPCHP 走 family 09（100d2c9c[9] -> C78 -> 100236fd -> vt38=100b8b90），不在本报告内重复闭环。",
        ("服务端列只写“代码里存在什么”：codec 存在或单测通过都不等于已部署或玩法正常；"
         "运行时列只写用户已确认的项，其余标 not_verified。"),
        "本轮不做全量函数分析，也不推定 opcode；未证明的协议一律写“最小下一调查点”。",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client-dir", type=Path, default=DEFAULT_CLIENT)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--hints", type=Path, default=DEFAULT_HINTS)
    parser.add_argument("--maps-report", type=Path, default=DEFAULT_MAPS_REPORT)
    parser.add_argument("--terrain-report", type=Path, default=DEFAULT_TERRAIN_REPORT)
    parser.add_argument("--runtime-state", type=Path, default=DEFAULT_RUNTIME_STATE)
    parser.add_argument("--effect-candidates", type=Path, default=DEFAULT_EFFECT_CANDIDATES)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--no-mesh-scan", action="store_true",
                        help="skip the binary mesh material/skeleton walk (faster)")
    parser.add_argument("--force", action="store_true", help="overwrite an existing report")
    parser.add_argument("--check-sources", action="store_true",
                        help="only verify the SHA-256 baseline and exit")
    args = parser.parse_args(argv)

    sources = verify_sources(args.client_dir)
    if args.check_sources:
        print(json.dumps(sources, ensure_ascii=False, indent=2))
        return 0 if all(item.get("ok") for item in sources.values()) else 1

    if args.output.exists() and not args.force:
        parser.error(f"refusing to overwrite existing report: {args.output}")
    report = build_report(args.client_dir, args.inventory, args.hints, args.maps_report,
                          args.terrain_report, args.runtime_state, args.effect_candidates,
                          mesh_scan=not args.no_mesh_scan)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as target:
        json.dump(report, target, ensure_ascii=False, indent=1)
        target.write("\n")
    print(json.dumps({
        "output": str(args.output),
        "records": report["coverage"]["total_records"],
        "by_category": report["coverage"]["by_category"],
        "unresolved": report["coverage"]["unresolved_records"],
        "tables_without_engine_literal": report["coverage"]["tables_without_engine_literal"],
        "material_alias_error_blocks":
            report["relationships"]["material_library"]["alias_arity_error_blocks"],
        "gaps": len(report["gaps"]),
        "runtime_seconds": report["reproduce"]["runtime_seconds"],
    }, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
