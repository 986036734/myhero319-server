"""3.19 P5 Per-Map Dynamic Layout Store & Live In-Game Map Editor (`/ed`).

Design & safety boundaries:
- Separates **in-room building editing + per-account drafts** (`allow_all_registered`)
  from **public shared map publishing** (`publish_admins` via `/ed 发布` / `/ed publish`),
  preventing concurrent rooms or ordinary edits from clobbering shared `data/maps_319/*.json`.
- Exports only the clean **static editor blueprint** (`world.editor_blueprint_specs()`),
  never live combat state (moved monsters, captured watchtowers, upgraded Lv2 weapons, or dead HP).
- Isolates undo stacks, last-placed records, and draft autosave strictly per `BattleWorld319`
  instance (`id(world)`), using targeted single-entity inverse undo operations so undoing a
  place/move/delete never wipes carried items or resets live combat progress.
- Validates coordinates (finite, within +/-500m), `NpcBase` IDs (`1..65535` present in 3.19
  `NpcBase.tbl32`), entity budget (`MAX_EDITOR_NPCS = 128`), atomic unique temp files,
  optimistic revision conflict detection, and versioned `.bak` backups on public publish.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, asdict
import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any
import uuid

from server.myhero_319_catalog import default_catalog319

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None
try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

DEFAULT_MAPS_DIR = Path(__file__).resolve().parents[1] / "data" / "maps_319"
DEFAULT_DRAFTS_DIR = Path(__file__).resolve().parents[1] / "data" / "maps_319_drafts"
MAX_EDITOR_NPCS = 128
COORD_BOUND = 500.0
Y_COORD_BOUND = 1000.0
LIST_PAGE_SIZE = 12

# [原版已验证] 3.19 NpcBase.tbl32 IDs & ItemBase.tbl32 weapon pickup IDs
ENTITY_PRESETS: dict[str, dict[str, Any]] = {
    "worker":   {"kind": "weapon_building", "base_id": 11000, "hp": 500, "weapon_item_id": 10},
    "bomb":     {"kind": "weapon_building", "base_id": 11001, "hp": 500, "weapon_item_id": 15},
    "fire":     {"kind": "weapon_building", "base_id": 11002, "hp": 500, "weapon_item_id": 13},
    "ice":      {"kind": "weapon_building", "base_id": 11003, "hp": 500, "weapon_item_id": 18},
    "priest":   {"kind": "weapon_building", "base_id": 11004, "hp": 500, "weapon_item_id": 14},
    "dark":     {"kind": "weapon_building", "base_id": 11005, "hp": 500, "weapon_item_id": 19},
    "archer":   {"kind": "weapon_building", "base_id": 11006, "hp": 500, "weapon_item_id": 12},
    "gunner":   {"kind": "weapon_building", "base_id": 11007, "hp": 500, "weapon_item_id": 17},
    "warrior":  {"kind": "weapon_building", "base_id": 11008, "hp": 500, "weapon_item_id": 11},
    "knight":   {"kind": "weapon_building", "base_id": 11009, "hp": 500, "weapon_item_id": 16},
    "tower":    {"kind": "tower",           "base_id": 12000, "hp": 800},
    "bunker":   {"kind": "bunker",          "base_id": 12001, "hp": 900},
    "tower0":   {"kind": "tower",           "base_id": 12002, "hp": 800},
    "princess": {"kind": "princess",        "base_id": 13000, "hp": 1000},
    "portal":   {"kind": "portal",          "base_id": 17014, "hp": 9999},
    "spring":   {"kind": "spring",          "base_id": 17005, "hp": 9999},
    "sspring":  {"kind": "spring",          "base_id": 17000, "hp": 9999},
    "tree":     {"kind": "tree",            "base_id": 20000, "hp": 60},
    "ore":      {"kind": "ore",             "base_id": 20002, "hp": 80},
    "gold":     {"kind": "gold",            "base_id": 16008, "hp": 100},
    "box":      {"kind": "box",             "base_id": 16007, "hp": 100},
    "monster":  {"kind": "monster",         "base_id": 40106, "hp": 200},
    "parcher":  {"kind": "monster",         "base_id": 40107, "hp": 180},
    "pmage":    {"kind": "monster",         "base_id": 40108, "hp": 180},
    "pboss":    {"kind": "monster",         "base_id": 40114, "hp": 1200},
    "flord":    {"kind": "monster",         "base_id": 40137, "hp": 600},
    "wlord":    {"kind": "monster",         "base_id": 40138, "hp": 600},
    "windlord": {"kind": "monster",         "base_id": 40139, "hp": 700},
    "elord":    {"kind": "monster",         "base_id": 40140, "hp": 700},
    "boss":     {"kind": "monster",         "base_id": 40141, "hp": 1500},
}

BUILDING_KINDS = frozenset({"weapon_building", "tower", "bunker"})
NEUTRAL_DEFAULT_KINDS = frozenset({"tree", "ore", "portal", "spring", "gold", "box"})

PRESET_ALIASES: dict[str, str] = {
    "工": "worker", "工人": "worker", "农民": "worker",
    "炸": "bomb", "炸弹": "bomb", "投弹": "bomb", "爆破": "bomb",
    "火": "fire", "火法": "fire", "烈焰": "fire",
    "冰": "ice", "冰法": "ice", "寒霜": "ice",
    "牧": "priest", "牧师": "priest", "光明": "priest",
    "暗": "dark", "祭": "dark", "祭祀": "dark", "暗牧": "dark", "黑暗": "dark",
    "弓": "archer", "弓箭": "archer", "弓手": "archer", "弓箭手": "archer",
    "枪": "gunner", "火枪": "gunner", "火枪手": "gunner",
    "战": "warrior", "战士": "warrior", "剑士": "warrior", "近卫": "warrior",
    "骑": "knight", "骑士": "knight", "长枪": "knight",
    "塔": "tower", "哨塔": "tower", "塔哨": "tower",
    "堡": "bunker", "碉堡": "bunker",
    "中立塔": "tower0",
    "公": "princess", "公主": "princess",
    "门": "portal", "传送门": "portal",
    "簧": "spring", "弹簧": "spring", "大弹簧": "spring",
    "小弹簧": "sspring",
    "树": "tree", "木头": "tree",
    "矿": "ore", "矿石": "ore",
    "金币": "gold",
    "宝箱": "box",
    "海贼": "monster", "小兵": "monster",
    "海贼弓手": "parcher", "海贼法师": "pmage", "鼠王": "pboss", "海贼鼠王": "pboss",
    "火领主": "flord", "水领主": "wlord", "风领主": "windlord", "土领主": "elord",
    "暴君": "boss", "元素暴君": "boss",
}

SUBCMD_ALIASES: dict[str, str] = {
    "help": "help", "?": "help", "帮助": "help",
    "pos": "pos", "坐标": "pos", "位置": "pos",
    "list": "list", "ls": "list", "列表": "list",
    "place": "place", "p": "place", "add": "place", "放": "place", "放置": "place",
    "mirror": "mirror", "m": "mirror", "对称": "mirror",
    "mirrormode": "mirrormode", "mm": "mirrormode", "镜像": "mirrormode", "镜像模式": "mirrormode",
    "copy": "copy", "cp": "copy", "复制": "copy",
    "nudge": "nudge", "调": "nudge", "微调": "nudge",
    "rot": "rot", "r": "rot", "旋": "rot", "旋转": "rot", "朝向": "rot",
    "camp": "camp", "阵营": "camp", "换阵营": "camp",
    "move": "move", "mv": "move", "移": "move", "移动": "move",
    "del": "del", "d": "del", "rm": "del", "删": "del", "删除": "del",
    "clearb": "clearb", "cb": "clearb", "清建筑": "clearb",
    "clear": "clear", "清空": "clear",
    "undo": "undo", "撤销": "undo", "撤回": "undo",
    "save": "save", "保存": "save",
    "savecollab": "savecollab", "提交": "savecollab", "共享保存": "savecollab", "提交共享": "savecollab",
    "loadcollab": "loadcollab", "加载共享": "loadcollab", "拉取": "loadcollab",
    "merge": "merge", "合并": "merge", "合并草稿": "merge",
    "peace": "peace", "和平": "peace", "和平模式": "peace",
    "tp": "tp", "找": "tp", "集合": "tp",
    "publish": "publish", "发布": "publish",
    "drafts": "drafts", "草稿列表": "drafts", "草稿": "drafts", "共建列表": "drafts",
    "loaddraft": "loaddraft", "加载草稿": "loaddraft", "导入草稿": "loaddraft",
    "reload": "reload", "重载": "reload",
    "autosave": "autosave", "自动保存": "autosave",
    "extend": "extend", "延时": "extend", "加时": "extend",
}

NUDGE_DIRS: dict[str, tuple[float, float]] = {
    "东": (1.0, 0.0), "右": (1.0, 0.0), "+x": (1.0, 0.0), "e": (1.0, 0.0), "east": (1.0, 0.0), "right": (1.0, 0.0),
    "西": (-1.0, 0.0), "左": (-1.0, 0.0), "-x": (-1.0, 0.0), "w": (-1.0, 0.0), "west": (-1.0, 0.0), "left": (-1.0, 0.0),
    "北": (0.0, 1.0), "前": (0.0, 1.0), "+z": (0.0, 1.0), "n": (0.0, 1.0), "north": (0.0, 1.0), "up": (0.0, 1.0),
    "南": (0.0, -1.0), "后": (0.0, -1.0), "-z": (0.0, -1.0), "s": (0.0, -1.0), "south": (0.0, -1.0), "down": (0.0, -1.0),
}

CAMP_ALIASES: dict[str, int] = {
    "0": 0, "中": 0, "中立": 0, "neutral": 0,
    "1": 1, "蓝": 1, "蓝方": 1, "blue": 1,
    "2": 2, "红": 2, "红方": 2, "red": 2,
}

# Only designated administrators may overwrite shared public maps (`data/maps_319/*.json`).
# Shared distribution test accounts (`p1testa`/`p1testb`/`p1testc`) MUST NEVER be in this set.
DEFAULT_PUBLISH_ADMINS = frozenset({"admin"})
DEFAULT_ADMIN_ACCOUNTS = DEFAULT_PUBLISH_ADMINS

# Canonical NpcBase ID -> preset mapping so numeric `/ed 放 12001` resolves kind="bunker", etc.
BASE_ID_TO_PRESET: dict[int, dict[str, Any]] = {
    int(v["base_id"]): v for v in ENTITY_PRESETS.values()
}
VALID_ENTITY_KINDS = frozenset({str(v["kind"]) for v in ENTITY_PRESETS.values()} | {"custom", "passage", "jingkou"})

_FULL_NPC_PALETTE_CACHE: list[dict[str, Any]] | None = None

_PROF_COLORS: dict[int, str] = {
    11000: "#d97706", 11001: "#dc2626", 11002: "#ea580c", 11003: "#0284c7", 11004: "#facc15",
    11005: "#9333ea", 11006: "#16a34a", 11007: "#65a30d", 11008: "#2563eb", 11009: "#4f46e5",
}
_PRESET_KEY_BY_BASE_ID: dict[int, str] = {int(v["base_id"]): k for k, v in ENTITY_PRESETS.items()}


def classify_npc_base_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Classify any real 3.19 `NpcBase.tbl32` row into a canonical editor palette/spec entry."""
    raw_id = row.get("ID")
    if isinstance(raw_id, bool) or not isinstance(raw_id, int) or not (1 <= raw_id <= 65535):
        return None
    obj = str(row.get("objfile") or "").strip()
    if not obj and raw_id not in BASE_ID_TO_PRESET:
        return None
    name = str(row.get("name") or f"NPC_{raw_id}").strip()
    npc_type = int(row.get("Type") or 1)
    sub_type = int(row.get("SubType") or 0)
    canon = BASE_ID_TO_PRESET.get(raw_id)
    key = _PRESET_KEY_BY_BASE_ID.get(raw_id, f"npc_{raw_id}")

    if 11000 <= raw_id <= 11009:
        return {
            "key": key, "label": name, "group": "职业建筑", "kind": "weapon_building",
            "base_id": raw_id, "hp": int((canon or {}).get("hp", 1000)),
            "weapon_item_id": int((canon or {}).get("weapon_item_id", 2000 + (raw_id - 11000))),
            "color": _PROF_COLORS.get(raw_id, "#2563eb"),
        }
    if raw_id in (12000, 12002):
        return {"key": key, "label": name, "group": "防御与地牢", "kind": "tower", "base_id": raw_id, "hp": 1000, "weapon_item_id": 0, "color": "#f59e0b"}
    if raw_id == 12001:
        return {"key": key, "label": name, "group": "防御与地牢", "kind": "bunker", "base_id": raw_id, "hp": 1200, "weapon_item_id": 0, "color": "#78716c"}
    if 14000 <= raw_id <= 14006:
        return {"key": key, "label": name, "group": "防御与地牢", "kind": "custom", "base_id": raw_id, "hp": 1200, "weapon_item_id": 0, "color": "#b45309"}
    if 11011 <= raw_id <= 11025:
        return {"key": key, "label": name, "group": "广场功能建筑", "kind": "custom", "base_id": raw_id, "hp": 1000, "weapon_item_id": 0, "color": "#0d9488"}
    if raw_id == 17014:
        return {"key": key, "label": name, "group": "机关与大门弹簧", "kind": "portal", "base_id": raw_id, "hp": 500, "weapon_item_id": 0, "color": "#a855f7"}
    if sub_type in (8, 9, 37) or raw_id in (17000, 17001, 17004, 17005, 17006, 17018, 17020, 17021, 17022, 18004, 18009, 18012):
        return {"key": key, "label": name, "group": "机关与大门弹簧", "kind": "spring", "base_id": raw_id, "hp": 500, "weapon_item_id": 0, "color": "#06b6d4"}
    if (17000 <= raw_id <= 19999) or (12003 <= raw_id <= 12006):
        return {"key": key, "label": name, "group": "机关与大门弹簧", "kind": "custom", "base_id": raw_id, "hp": 800, "weapon_item_id": 0, "color": "#8b5cf6"}
    if 20000 <= raw_id <= 20018:
        if sub_type == 6 or 20002 <= raw_id <= 20005:
            return {"key": key, "label": name, "group": "树木矿石资源", "kind": "ore", "base_id": raw_id, "hp": 500, "weapon_item_id": 0, "color": "#94a3b8"}
        if sub_type == 5:
            return {"key": key, "label": name, "group": "树木矿石资源", "kind": "tree", "base_id": raw_id, "hp": 500, "weapon_item_id": 0, "color": "#22c55e"}
        return {"key": key, "label": name, "group": "树木矿石资源", "kind": "custom", "base_id": raw_id, "hp": 300, "weapon_item_id": 0, "color": "#15803d"}
    if 13000 <= raw_id <= 13003:
        return {"key": key, "label": name, "group": "公主宝箱与BUFF", "kind": "princess", "base_id": raw_id, "hp": 500, "weapon_item_id": 0, "color": "#ec4899"}
    if npc_type == 2:
        hp = int((canon or {}).get("hp", 1200 if sub_type in (3, 5, 10) else (600 if sub_type in (4, 6, 7, 8, 9) else 200)))
        return {"key": key, "label": name, "group": "怪物与首领", "kind": "monster", "base_id": raw_id, "hp": hp, "weapon_item_id": 0, "color": "#f97316"}
    # Remaining Type=1 scene items / chests / buffs / coins / bombs / animals
    if raw_id == 16008:
        kind = "gold"
    elif raw_id in (16005, 16006, 16007, 16016, 16020, 16021, 16022) or (21001 <= raw_id <= 21017):
        kind = "box"
    else:
        kind = "custom"
    return {"key": key, "label": name, "group": "公主宝箱与BUFF", "kind": kind, "base_id": raw_id, "hp": 200, "weapon_item_id": 0, "color": "#eab308"}


def full_npc_palette_319() -> list[dict[str, Any]]:
    """Return all ~220 renderable 3.19 `NpcBase.tbl32` entries sorted by builder group & ID."""
    global _FULL_NPC_PALETTE_CACHE
    if _FULL_NPC_PALETTE_CACHE is not None:
        return _FULL_NPC_PALETTE_CACHE
    group_order = {
        "职业建筑": 0,
        "防御与地牢": 1,
        "机关与大门弹簧": 2,
        "树木矿石资源": 3,
        "广场功能建筑": 4,
        "公主宝箱与BUFF": 5,
        "怪物与首领": 6,
    }
    items: list[dict[str, Any]] = []
    try:
        rows = default_catalog319().tables.get("NpcBase", {}).get("rows", [])
        for r in rows:
            entry = classify_npc_base_row(r)
            if entry is not None:
                items.append(entry)
    except Exception:
        items = []
    items.sort(key=lambda it: (group_order.get(it["group"], 99), it["base_id"]))
    _FULL_NPC_PALETTE_CACHE = items
    return _FULL_NPC_PALETTE_CACHE


def _strict_int(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError("expected int, not bool/other")
    return val


def _strict_float(val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError("expected finite number, not bool/other")
    try:
        f = float(val)
    except OverflowError as exc:
        raise ValueError("float overflow") from exc
    if not math.isfinite(f):
        raise ValueError("expected finite float")
    return f


def validate_entity_specs(
    raw_entities: Any,
    *,
    valid_base_ids: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Single source of truth for map-editor & world snapshot entity validation.

    Rejects non-lists, >MAX_EDITOR_NPCS, bool-as-int/float, OverflowError (e.g. 10**400),
    non-finite floats, unknown kinds, out-of-range uint32/uint16 protocol bounds, duplicate IDs,
    and out-of-bounds X/Y/Z coordinates BEFORE any live scene mutation occurs.
    """
    if not isinstance(raw_entities, list):
        raise ValueError("格式无效（缺少 entities 列表）")
    if len(raw_entities) > MAX_EDITOR_NPCS:
        raise ValueError(f"实体数 ({len(raw_entities)}) 超过上限 ({MAX_EDITOR_NPCS})")
    validated: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    for idx, ent in enumerate(raw_entities):
        if not isinstance(ent, dict):
            raise ValueError(f"第 {idx + 1} 项不是对象")
        for req_k in ("id", "kind", "base_id", "x", "z"):
            if req_k not in ent or ent[req_k] is None:
                raise ValueError(f"第 {idx + 1} 项缺少必填字段 {req_k}")
        try:
            eid = _strict_int(ent["id"])
            bid = _strict_int(ent["base_id"])
            raw_kind = ent["kind"]
            if not isinstance(raw_kind, str):
                raise TypeError("kind must be str")
            kind = raw_kind.strip()
            ex = _strict_float(ent["x"])
            ey = _strict_float(ent["y"]) if ("y" in ent and ent["y"] is not None) else 10.0
            ez = _strict_float(ent["z"])
            camp_v = _strict_int(ent["camp"]) if ("camp" in ent and ent["camp"] is not None) else 0
            hp_v = _strict_int(ent["hp"]) if ("hp" in ent and ent["hp"] is not None) else 500
            wid_v = _strict_int(ent["weapon_item_id"]) if ("weapon_item_id" in ent and ent["weapon_item_id"] is not None) else 0
            pid_v = _strict_int(ent["pair_id"]) if ("pair_id" in ent and ent["pair_id"] is not None) else 0
            yaw_v = _strict_float(ent["yaw_deg"]) if ("yaw_deg" in ent and ent["yaw_deg"] is not None) else 0.0
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"第 {idx + 1} 项字段类型或数值溢出错误：{exc}") from exc
        if not (1 <= eid <= 0xFFFFFFFF) or eid in seen_ids:
            raise ValueError(f"第 {idx + 1} 项实体 ID 非法或重复 ({eid})")
        if kind not in VALID_ENTITY_KINDS:
            raise ValueError(f"第 {idx + 1} 项实体类型非法 ({kind})")
        if not (1 <= bid <= 0xFFFF) or (valid_base_ids is not None and bid not in valid_base_ids):
            raise ValueError(f"第 {idx + 1} 项 NpcBase ID 非法 ({bid})")
        if camp_v not in (0, 1, 2) or not (1 <= hp_v <= 0xFFFFFFFF):
            raise ValueError(f"第 {idx + 1} 项阵营或血量越界")
        if not (0 <= wid_v <= 0xFFFF) or not (0 <= pid_v <= 0xFFFFFFFF):
            raise ValueError(f"第 {idx + 1} 项扩展字段越界")
        if abs(ex) > COORD_BOUND or abs(ez) > COORD_BOUND or abs(ey) > Y_COORD_BOUND:
            raise ValueError(
                f"第 {idx + 1} 项坐标越界 (x={ex}, y={ey}, z={ez}, 允许 |x|,|z|<={COORD_BOUND}, |y|<={Y_COORD_BOUND})"
            )
        yaw_norm = round(yaw_v % 360.0, 2)
        if abs(yaw_norm - 360.0) < 1e-6 or abs(yaw_norm) < 1e-6:
            yaw_norm = 0.0
        seen_ids.add(eid)
        validated.append({
            "id": eid,
            "kind": kind,
            "base_id": bid,
            "camp": camp_v,
            "x": ex,
            "y": ey,
            "z": ez,
            "hp": hp_v,
            "weapon_item_id": wid_v,
            "pair_id": pid_v,
            "yaw_deg": yaw_norm,
        })
    return validated

_SAFE_ACCOUNT_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


def _safe_account_dir(account: str) -> str:
    cleaned = _SAFE_ACCOUNT_RE.sub("_", str(account or "").strip()).strip(".")
    return cleaned[:48] or "guest"


@dataclass
class MapEntitySpec:
    id: int
    kind: str
    base_id: int
    camp: int
    x: float
    y: float
    z: float
    hp: int = 500
    weapon_item_id: int = 0
    pair_id: int = 0
    yaw_deg: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if not d["weapon_item_id"]:
            d.pop("weapon_item_id")
        if not d["pair_id"]:
            d.pop("pair_id")
        if abs(float(d.get("yaw_deg", 0.0))) < 1e-6:
            d.pop("yaw_deg", None)
        else:
            d["yaw_deg"] = round(float(d["yaw_deg"]) % 360.0, 2)
        return d


class MapLayoutConflictError(RuntimeError):
    """Raised when publishing over a shared public map whose on-disk revision advanced."""


class MapLayoutStore319:
    """Loads and saves per-map JSON dynamic layouts (`data/maps_319/`) and per-account drafts."""

    def __init__(self, directory: Path = DEFAULT_MAPS_DIR, drafts_directory: Path | None = None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.drafts_directory = Path(drafts_directory) if drafts_directory is not None else (
            self.directory.parent / f"{self.directory.name}_drafts"
        )
        self.drafts_directory.mkdir(parents=True, exist_ok=True)

    def path_for(self, map_id: int, osm_file: str) -> Path:
        stem = Path(osm_file).stem or f"map{map_id}"
        return self.directory / f"{stem}_id{map_id}.json"

    def draft_path_for(self, account: str, map_id: int, osm_file: str) -> Path:
        stem = Path(osm_file).stem or f"map{map_id}"
        acct_dir = self.drafts_directory / "users" / _safe_account_dir(account)
        acct_dir.mkdir(parents=True, exist_ok=True)
        return acct_dir / f"{stem}_id{map_id}.json"

    def load(self, map_id: int, osm_file: str) -> dict[str, Any] | None:
        p = self.path_for(map_id, osm_file)
        if not p.is_file():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def load_draft(self, account: str, map_id: int, osm_file: str) -> dict[str, Any] | None:
        p = self.draft_path_for(account, map_id, osm_file)
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
        # Read-only legacy fallback: support pre-v2 personal drafts under `drafts/<acct>/` ONLY when scope == "draft"
        stem = Path(osm_file).stem or f"map{map_id}"
        legacy = self.drafts_directory / _safe_account_dir(account) / f"{stem}_id{map_id}.json"
        if legacy.is_file():
            data = json.loads(legacy.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("scope") == "draft":
                return data
        return None

    @staticmethod
    def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.stem}_", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def save_draft(
        self,
        account: str,
        map_id: int,
        map_name: str,
        osm_file: str,
        mode_type: int,
        entities: list[MapEntitySpec],
        camp_anchors: dict[str, list[float]] | None = None,
    ) -> Path:
        p = self.draft_path_for(account, map_id, osm_file)
        prev_rev = 0
        if p.is_file():
            try:
                prev_rev = int(json.loads(p.read_text(encoding="utf-8")).get("revision", 0))
            except Exception:
                prev_rev = 0
        payload = {
            "schema_version": 2,
            "revision": prev_rev + 1,
            "author": str(account),
            "scope": "draft",
            "map_id": map_id,
            "map_name": map_name,
            "osm_file": osm_file,
            "mode_type": mode_type,
            "provenance": {
                "dynamic_entities": f"[重构版自定] 账号 {account} 局内地图编辑器 (/ed) 个人草稿布局",
            },
            "camp_anchors": camp_anchors or {},
            "entities": [e.to_dict() for e in entities],
        }
        self._atomic_write_json(p, payload)
        return p

    _thread_locks_guard = threading.Lock()
    _thread_locks: dict[str, threading.Lock] = {}

    @classmethod
    @contextmanager
    def _map_file_lock(cls, target: Path):
        lock_path = target.parent / f".{target.stem}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        key = str(lock_path.resolve())
        with cls._thread_locks_guard:
            tlock = cls._thread_locks.setdefault(key, threading.Lock())
        with tlock:
            with lock_path.open("a+b") as lf:
                if _fcntl is not None:
                    _fcntl.flock(lf.fileno(), _fcntl.LOCK_EX)
                elif _msvcrt is not None:
                    lf.seek(0)
                    _msvcrt.locking(lf.fileno(), _msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    if _fcntl is not None:
                        _fcntl.flock(lf.fileno(), _fcntl.LOCK_UN)
                    elif _msvcrt is not None:
                        lf.seek(0)
                        try:
                            _msvcrt.locking(lf.fileno(), _msvcrt.LK_UNLCK, 1)
                        except OSError:
                            pass

    def save(
        self,
        map_id: int,
        map_name: str,
        osm_file: str,
        mode_type: int,
        entities: list[MapEntitySpec],
        camp_anchors: dict[str, list[float]] | None = None,
        *,
        expected_revision: int | None = None,
        expected_existed: bool = False,
        author: str = "admin",
        create_backup: bool = True,
    ) -> Path:
        p = self.path_for(map_id, osm_file)
        with self._map_file_lock(p):
            disk_rev = 0
            if p.is_file():
                try:
                    disk_rev = int(json.loads(p.read_text(encoding="utf-8")).get("revision", 0))
                except Exception:
                    disk_rev = 0
                if expected_revision is not None and disk_rev != expected_revision:
                    raise MapLayoutConflictError(
                        f"公共地图已被更新 (当前磁盘版本 r{disk_rev} != 本房基准版本 r{expected_revision})，请先 /ed 重载 或使用 /ed 发布 force 覆盖"
                    )
                if create_backup:
                    bak_dir = self.directory / ".backups"
                    bak_dir.mkdir(parents=True, exist_ok=True)
                    bak_path = bak_dir / f"{p.stem}_r{disk_rev}_{int(time.time())}_{uuid.uuid4().hex[:8]}.json.bak"
                    bak_path.write_bytes(p.read_bytes())
            elif expected_existed or (expected_revision is not None and expected_revision > 0):
                raise MapLayoutConflictError(
                    f"公共地图文件已丢失或被删除 (预期基准版本 r{expected_revision or 0})，请使用 /ed 发布 force 确认重建"
                )
            payload = {
                "schema_version": 2,
                "revision": disk_rev + 1,
                "author": str(author),
                "scope": "public",
                "map_id": map_id,
                "map_name": map_name,
                "osm_file": osm_file,
                "mode_type": mode_type,
                "provenance": {
                    "dynamic_entities": "[重构版自定] 管理员使用局内地图编辑器 (/ed 发布) 审定并发布的公共坐标",
                },
                "camp_anchors": camp_anchors or {},
                "entities": [e.to_dict() for e in entities],
            }
            self._atomic_write_json(p, payload)
        return p

    def collab_path_for(self, map_id: int, osm_file: str) -> Path:
        """Return isolated dot-prefixed shared collab path (cannot collide with any `[A-Za-z0-9_]` account name)."""
        stem = Path(osm_file).stem or f"map{map_id}"
        cdir = self.drafts_directory / ".shared_collab"
        cdir.mkdir(parents=True, exist_ok=True)
        return cdir / f"{stem}_id{map_id}.json"

    def _maybe_migrate_legacy_collab(self, target: Path, map_id: int, osm_file: str) -> None:
        """One-time safe migration from legacy `drafts/_collab` or `drafts/collab` ONLY when `scope == 'collab'`.

        Collects ALL valid legacy candidates and picks the newest by `(revision, updated_at, mtime)` so
        coexisting legacy directories can never regress to an older revision, while archiving any runner-up.
        """
        if target.is_file():
            return
        stem = Path(osm_file).stem or f"map{map_id}"
        fname = f"{stem}_id{map_id}.json"
        candidates: list[tuple[tuple[int, int, float], Path, dict[str, Any]]] = []
        for legacy_dir in ("_collab", "collab"):
            cand = self.drafts_directory / legacy_dir / fname
            if not cand.is_file():
                continue
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(data, dict) or data.get("scope") != "collab" or not isinstance(data.get("entities"), list):
                continue
            raw_rev = data.get("revision", 0)
            rev = raw_rev if (isinstance(raw_rev, int) and not isinstance(raw_rev, bool)) else 0
            raw_upd = data.get("updated_at", 0)
            upd = raw_upd if (isinstance(raw_upd, int) and not isinstance(raw_upd, bool)) else 0
            try:
                mtime = float(cand.stat().st_mtime)
            except OSError:
                mtime = 0.0
            candidates.append(((rev, upd, mtime), cand, data))
        if not candidates:
            return
        candidates.sort(key=lambda item: item[0], reverse=True)
        _best_key, _best_path, best_data = candidates[0]
        if len(candidates) > 1:
            bak_dir = target.parent / ".backups"
            bak_dir.mkdir(parents=True, exist_ok=True)
            for (rev_o, _u, _m), other_path, _other_data in candidates[1:]:
                try:
                    bak_path = bak_dir / f"{target.stem}_legacy_{other_path.parent.name}_r{rev_o}_{uuid.uuid4().hex[:8]}.json.bak"
                    bak_path.write_bytes(other_path.read_bytes())
                except OSError:
                    pass
        self._atomic_write_json(target, best_data)

    def load_collab(self, map_id: int, osm_file: str) -> dict[str, Any] | None:
        p = self.collab_path_for(map_id, osm_file)
        with self._map_file_lock(p):
            self._maybe_migrate_legacy_collab(p, map_id, osm_file)
            if not p.is_file():
                return None
            data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("scope") != "collab":
            return None
        return data

    def save_collab(
        self,
        account: str,
        map_id: int,
        map_name: str,
        osm_file: str,
        mode_type: int,
        entities: list[MapEntitySpec],
        camp_anchors: dict[str, list[float]] | None = None,
        *,
        expected_revision: int | None = None,
        create_backup: bool = True,
    ) -> tuple[Path, int]:
        """Atomically save shared multi-player collaborative map layout under `drafts/.shared_collab/`."""
        p = self.collab_path_for(map_id, osm_file)
        with self._map_file_lock(p):
            self._maybe_migrate_legacy_collab(p, map_id, osm_file)
            disk_rev = 0
            contributors: list[str] = []
            existed = p.is_file()
            if existed:
                try:
                    prev = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(prev, dict) and prev.get("scope") == "collab":
                        raw_rev = prev.get("revision", 0)
                        if isinstance(raw_rev, int) and not isinstance(raw_rev, bool):
                            disk_rev = raw_rev
                        if isinstance(prev.get("contributors"), list):
                            contributors = [str(c) for c in prev["contributors"] if isinstance(c, str)][:32]
                except Exception:
                    disk_rev = 0
            if expected_revision is not None and disk_rev != expected_revision:
                raise MapLayoutConflictError(
                    f"共享协作草稿已被队友更新 (当前 r{disk_rev} != 预期 r{expected_revision})，请先刷新后再提交"
                )
            if existed and create_backup:
                bak_dir = p.parent / ".backups"
                bak_dir.mkdir(parents=True, exist_ok=True)
                bak_path = bak_dir / f"{p.stem}_r{disk_rev}_{int(time.time())}_{uuid.uuid4().hex[:8]}.json.bak"
                bak_path.write_bytes(p.read_bytes())
            acct_s = str(account)
            if acct_s and acct_s not in contributors:
                contributors.append(acct_s)
            new_rev = disk_rev + 1
            payload = {
                "schema_version": 2,
                "scope": "collab",
                "revision": new_rev,
                "author": acct_s,
                "contributors": contributors[-32:],
                "updated_at": int(time.time()),
                "map_id": map_id,
                "map_name": map_name,
                "osm_file": osm_file,
                "mode_type": mode_type,
                "provenance": {
                    "dynamic_entities": f"[老玩家共享共建] 最近提交：{acct_s} (r{new_rev})；管理员验收后 /ed 发布 生效",
                },
                "camp_anchors": camp_anchors or {},
                "entities": [e.to_dict() for e in entities],
            }
            self._atomic_write_json(p, payload)
        return p, new_rev

    def collab_summary(self, map_id: int, osm_file: str) -> dict[str, Any] | None:
        try:
            data = self.load_collab(map_id, osm_file)
            if not isinstance(data, dict) or data.get("scope") != "collab" or not isinstance(data.get("entities"), list):
                return None
            p = self.collab_path_for(map_id, osm_file)
            ents = data["entities"]
            b_cnt = sum(1 for e in ents if isinstance(e, dict) and str(e.get("kind", "")) in BUILDING_KINDS)
            mtime = int(p.stat().st_mtime) if p.is_file() else 0
            raw_rev = data.get("revision", 0)
            rev = raw_rev if (isinstance(raw_rev, int) and not isinstance(raw_rev, bool)) else 0
            raw_upd = data.get("updated_at")
            upd = raw_upd if (isinstance(raw_upd, int) and not isinstance(raw_upd, bool)) else mtime
            return {
                "revision": rev,
                "author": str(data.get("author", "")),
                "contributors": [str(c) for c in data.get("contributors", []) if isinstance(c, str)][:16],
                "total": len(ents),
                "buildings": b_cnt,
                "updated_at": upd,
            }
        except Exception:
            return None

    def list_drafts(self, map_id: int, osm_file: str) -> list[dict[str, Any]]:
        """List all saved personal player drafts for `(map_id, osm_file)` under `drafts/users/` (+ legacy `scope=='draft'`)."""
        stem = Path(osm_file).stem.lower()
        target_name = f"{stem}_id{map_id}.json"
        seen_cf: set[str] = set()
        out: list[dict[str, Any]] = []
        scan_dirs: list[Path] = []
        users_dir = self.drafts_directory / "users"
        if users_dir.is_dir():
            scan_dirs.extend(sorted(d for d in users_dir.iterdir() if d.is_dir() and not d.name.startswith(".")))
            # Also include a legacy personal draft for an account literally named `users` at `drafts/users/<map>.json`
            scan_dirs.append(users_dir)
        if self.drafts_directory.is_dir():
            scan_dirs.extend(
                sorted(
                    d for d in self.drafts_directory.iterdir()
                    if d.is_dir() and not d.name.startswith(".") and d.name != "users"
                )
            )
        for acct_dir in scan_dirs:
            p = acct_dir / target_name
            if not p.is_file():
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or data.get("scope") != "draft":
                    continue
                ents = data.get("entities", [])
                if not isinstance(ents, list):
                    continue
                acct_name = str(data.get("author") or acct_dir.name)
                if acct_name.casefold() in seen_cf:
                    continue
                seen_cf.add(acct_name.casefold())
                b_cnt = sum(1 for e in ents if isinstance(e, dict) and str(e.get("kind", "")) in BUILDING_KINDS)
                out.append({
                    "account": acct_name,
                    "total": len(ents),
                    "buildings": b_cnt,
                    "mtime": int(p.stat().st_mtime),
                })
            except Exception:
                continue
        out.sort(key=lambda r: r["mtime"], reverse=True)
        return out

    def sync_buildings_same_osm(
        self,
        source_map_id: int,
        osm_file: str,
        building_specs: list[MapEntitySpec],
        *,
        author: str = "admin",
        create_backup: bool = True,
    ) -> dict[str, list[str]]:
        """Sync only the building layer (`weapon_building`/`tower`/`bunker`) to sibling maps sharing `osm_file`.

        Preserves each sibling map's own mode-specific entities (`princess`/`monster`/`portal`/`spring`/`tree`/`ore`/`gold`/`box`),
        assigns non-colliding IDs, backs up each sibling file, and returns `{"updated": [...], "skipped": [...], "failed": [...]}`
        so partial I/O errors never abort or hide already-completed publications.
        """
        stem = Path(osm_file).stem.lower()
        src_name = f"{stem}_id{source_map_id}.json"
        result: dict[str, list[str]] = {"updated": [], "skipped": [], "failed": []}
        for p in sorted(self.directory.glob(f"{stem}_id*.json")):
            if p.name == src_name:
                continue
            try:
                with self._map_file_lock(p):
                    try:
                        data = json.loads(p.read_text(encoding="utf-8"))
                    except Exception as exc:
                        result["failed"].append(f"{p.name}({exc})")
                        continue
                    if not isinstance(data, dict):
                        result["failed"].append(f"{p.name}(根节点非对象)")
                        continue
                    if str(data.get("osm_file", "")).lower() != osm_file.lower():
                        continue
                    raw_ents = data.get("entities")
                    if not isinstance(raw_ents, list):
                        result["failed"].append(f"{p.name}(entities非列表)")
                        continue
                    raw_rev = data.get("revision", 0)
                    if isinstance(raw_rev, bool) or not isinstance(raw_rev, int):
                        result["failed"].append(f"{p.name}(revision非法)")
                        continue
                    kept = [
                        e for e in raw_ents
                        if isinstance(e, dict) and str(e.get("kind", "")) not in BUILDING_KINDS
                    ]
                    if len(kept) + len(building_specs) > MAX_EDITOR_NPCS:
                        result["skipped"].append(f"{p.name}(超上限)")
                        continue
                    used_ids = {int(e["id"]) for e in kept if isinstance(e.get("id"), int) and not isinstance(e.get("id"), bool)}
                    next_id = max(used_ids, default=9000) + 1
                    if next_id > 0xFFFFFFFF:
                        next_id = 9500
                    merged_buildings: list[dict[str, Any]] = []
                    for spec in building_specs:
                        d = spec.to_dict()
                        cand = int(d["id"])
                        if cand in used_ids or not (1 <= cand <= 0xFFFFFFFF):
                            while next_id in used_ids:
                                next_id = (next_id + 1) if next_id < 0xFFFFFFFF else 1
                            cand = next_id
                            next_id = (next_id + 1) if next_id < 0xFFFFFFFF else 9500
                        used_ids.add(cand)
                        d["id"] = cand
                        merged_buildings.append(d)
                    disk_rev = raw_rev
                    if create_backup:
                        bak_dir = self.directory / ".backups"
                        bak_dir.mkdir(parents=True, exist_ok=True)
                        bak_path = bak_dir / f"{p.stem}_r{disk_rev}_{int(time.time())}_{uuid.uuid4().hex[:8]}.json.bak"
                        bak_path.write_bytes(p.read_bytes())
                    data["schema_version"] = 2
                    data["revision"] = disk_rev + 1
                    data["author"] = str(author)
                    data["scope"] = "public"
                    prov = data.get("provenance")
                    if not isinstance(prov, dict):
                        prov = {}
                        data["provenance"] = prov
                    prov["dynamic_entities"] = (
                        f"[重构版自定] 管理员 {author} 从 {src_name} 同步发布同地形建筑层 (/ed 发布 同图)"
                    )
                    data["entities"] = kept + merged_buildings
                    self._atomic_write_json(p, data)
                    result["updated"].append(p.name)
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                result["failed"].append(f"{p.name}({exc})")
        return result


class AdminMapEditor319:
    """Per-room isolated `/ed` live map editor with draft/publish split & targeted inverse undo."""

    def __init__(
        self,
        layout_store: MapLayoutStore319 | None = None,
        admin_accounts: set[str] | frozenset[str] | None = None,
        *,
        allow_all_registered: bool = False,
        allow_all_publish: bool = False,
        auto_save: bool = False,
        valid_npc_base_ids: set[int] | frozenset[int] | None = None,
    ):
        self.store = layout_store or MapLayoutStore319()
        base_admins = admin_accounts if admin_accounts is not None else DEFAULT_PUBLISH_ADMINS
        self.publish_admins: set[str] = {a.casefold() for a in base_admins}
        self.admins: set[str] = set(self.publish_admins)
        self.allow_all_registered = allow_all_registered
        self.allow_all_publish = allow_all_publish
        self.default_auto_save = auto_save
        self._valid_npc_base_ids = valid_npc_base_ids
        # Strictly keyed by (id(world), account_casefold) so concurrent players in the SAME room NEVER collide
        # on undo stacks, last_placed, mirror toggles, or autosave toggles!
        self._undo_stacks: dict[tuple[int, str], list[dict[str, Any]]] = {}
        self._last_placed: dict[tuple[int, str], dict[str, Any]] = {}
        self._room_autosave: dict[tuple[int, str], bool] = {}
        self._room_mirror: dict[tuple[int, str], bool] = {}

    def _npc_base_ids(self) -> set[int] | frozenset[int]:
        if self._valid_npc_base_ids is None:
            try:
                self._valid_npc_base_ids = frozenset(int(k) for k in default_catalog319().by_id("NpcBase"))
            except Exception:
                self._valid_npc_base_ids = frozenset(int(v["base_id"]) for v in ENTITY_PRESETS.values())
        return self._valid_npc_base_ids

    def is_admin(self, account: str | None) -> bool:
        """Whether account can use in-room `/ed` editing and personal draft saving."""
        if not account:
            return False
        if self.allow_all_registered:
            return True
        return account.casefold() in self.admins

    def can_publish_public(self, account: str | None) -> bool:
        """Whether account is authorized to overwrite shared public maps under `data/maps_319/`."""
        if not account:
            return False
        if self.allow_all_publish:
            return True
        return account.casefold() in self.publish_admins

    def authorize_accounts(self, accounts: list[str] | set[str]) -> None:
        """Grant in-room edit & draft-save permission (never elevates to public publish_admins)."""
        for a in accounts:
            if a:
                self.admins.add(str(a).casefold())

    @staticmethod
    def _pkey(world: Any, account: str | None) -> tuple[int, str]:
        return (id(world), str(account or "").casefold())

    def cleanup_world(self, world: Any) -> None:
        """Release ALL per-player editor state for this room when a battle ends or a room closes."""
        if world is None:
            return
        wkey = id(world)
        for store_dict in (self._undo_stacks, self._last_placed, self._room_autosave, self._room_mirror):
            for k in [k for k in store_dict if isinstance(k, tuple) and k[0] == wkey]:
                store_dict.pop(k, None)

    def _clear_room_undo(self, world: Any, *, keep_account: str | None = None) -> None:
        """Clear stale per-player undo/last_placed entries after a whole-room reset/reload."""
        wkey = id(world)
        keep_cf = str(keep_account or "").casefold() if keep_account is not None else None
        for store_dict in (self._undo_stacks, self._last_placed):
            for k in [k for k in store_dict if isinstance(k, tuple) and k[0] == wkey]:
                if keep_cf is not None and k[1] == keep_cf:
                    continue
                store_dict.pop(k, None)

    def _autosave_enabled(self, world: Any, account: str | None = None) -> bool:
        return self._room_autosave.get(self._pkey(world, account), self.default_auto_save)

    def _mirror_enabled(self, world: Any, account: str | None = None) -> bool:
        return self._room_mirror.get(self._pkey(world, account), False)

    def undo_depth(self, world: Any, account: str | None = None) -> int:
        return len(self._undo_stacks.get(self._pkey(world, account), []))

    @staticmethod
    def _bump_seq(world: Any) -> int:
        seq = int(getattr(world, "_editor_mutation_seq", 0)) + 1
        setattr(world, "_editor_mutation_seq", seq)
        return seq

    @staticmethod
    def _snap_y(world: Any, x: float, z: float, y_hint: float) -> float:
        """Snap placement Y to verified 3.19 `.osm` collision terrain when available."""
        resolver = getattr(world, "_resolve_server_y", None)
        if callable(resolver):
            try:
                y = float(resolver(x, z, y_hint))
                if math.isfinite(y) and abs(y) <= Y_COORD_BOUND:
                    return y
            except Exception:
                pass
        return y_hint

    @staticmethod
    def _default_camp(world: Any, char_id: int, kind: str, x: float) -> int:
        """Smart default camp when omitted: neutral for resource/terrain props; Blue(x<0)/Red(x>0) or player camp for buildings."""
        if kind in NEUTRAL_DEFAULT_KINDS:
            return 0
        if x < -1.0:
            return 1
        if x > 1.0:
            return 2
        combat = getattr(world, "combat", None)
        if combat is not None:
            c = combat.combatants.get(char_id)
            if c is not None and c.camp in (1, 2):
                return int(c.camp)
        return 1

    def _blueprint_count(self, world: Any) -> int:
        return max(len(world.npcs), len(self._blueprint_specs(world)))

    def _place_with_optional_mirror(
        self,
        world: Any,
        *,
        account: str,
        kind: str,
        base_id: int,
        camp: int,
        x: float,
        y: float,
        z: float,
        hp: int,
        weapon_item_id: int = 0,
        yaw_deg: float = 0.0,
    ) -> tuple[list[Any], list[bytes], str | None]:
        """Place 1 entity (or 2 mirrored entities if mirror mode is ON and |x| >= 0.5), enforcing blueprint budget atomically."""
        mirror_on = self._mirror_enabled(world, account) and abs(x) >= 0.5
        needed = 2 if mirror_on else 1
        if self._blueprint_count(world) + needed > MAX_EDITOR_NPCS:
            return [], [], f"[地图编辑器] 静态蓝图实体数将超过上限 ({MAX_EDITOR_NPCS})，请先删除部分实体。"
        sy = self._snap_y(world, x, z, y)
        yaw_norm = round(float(yaw_deg) % 360.0, 2)
        if mirror_on:
            mx, mz = -x, z
            cerr = self._validate_coord_pair(mx, mz)
            if cerr is not None:
                return [], [], cerr
            opp_camp = 2 if camp == 1 else (1 if camp == 2 else 0)
            my = self._snap_y(world, mx, mz, sy)
            opp_yaw = round((-yaw_norm) % 360.0, 2)
            npc1, frames1 = world.editor_place_npc(
                kind=kind, base_id=base_id, camp=camp, x=x, y=sy, z=z, hp=hp, weapon_item_id=weapon_item_id, yaw_deg=yaw_norm,
            )
            try:
                npc2, frames2 = world.editor_place_npc(
                    kind=kind, base_id=base_id, camp=opp_camp, x=mx, y=my, z=mz, hp=hp, weapon_item_id=weapon_item_id, yaw_deg=opp_yaw,
                )
            except Exception as exc:
                world.editor_delete_npc(npc1.npc_id)
                return [], [], f"[地图编辑器] 镜像放置失败（已回滚）：{exc}"
            self._push_undo(world, {"op": "delete_many", "npc_ids": [npc1.npc_id, npc2.npc_id]}, account=account)
            self._bump_seq(world)
            return [npc1, npc2], frames1 + frames2, None
        npc1, frames1 = world.editor_place_npc(
            kind=kind, base_id=base_id, camp=camp, x=x, y=sy, z=z, hp=hp, weapon_item_id=weapon_item_id, yaw_deg=yaw_norm,
        )
        self._push_undo(world, {"op": "delete", "npc_id": npc1.npc_id}, account=account)
        self._bump_seq(world)
        return [npc1], frames1, None

    def _push_undo(self, world: Any, entry: dict[str, Any], *, account: str | None = None) -> None:
        stack = self._undo_stacks.setdefault(self._pkey(world, account), [])
        stack.append(entry)
        if len(stack) > 30:
            del stack[:-30]

    @staticmethod
    def _blueprint_specs(world: Any) -> list[MapEntitySpec]:
        """Extract clean static blueprint specs (never live moved monsters/upgraded weapons)."""
        if hasattr(world, "editor_blueprint_specs"):
            raw_list = world.editor_blueprint_specs()
        else:
            raw_list = [
                {
                    "id": e.npc_id, "kind": e.kind, "base_id": e.base_id, "camp": e.camp,
                    "x": round(e.x, 3), "y": round(e.y, 3), "z": round(e.z, 3),
                    "hp": e.max_hp, "weapon_item_id": e.weapon_item_id, "pair_id": e.pair_id,
                    "yaw_deg": round(float(getattr(e, "yaw_deg", 0.0)) % 360.0, 2),
                }
                for e in world.npcs.values()
            ]
        return [
            MapEntitySpec(
                id=int(ent["id"]),
                kind=str(ent["kind"]),
                base_id=int(ent["base_id"]),
                camp=int(ent.get("camp", 0)),
                x=round(float(ent["x"]), 3),
                y=round(float(ent.get("y", 10.0)), 3),
                z=round(float(ent["z"]), 3),
                hp=int(ent.get("hp", 500)),
                weapon_item_id=int(ent.get("weapon_item_id", 0)),
                pair_id=int(ent.get("pair_id", 0)),
                yaw_deg=round(float(ent.get("yaw_deg", 0.0)) % 360.0, 2),
            )
            for ent in raw_list
        ]

    def _save_draft(self, account: str, world: Any) -> Path:
        specs = self._blueprint_specs(world)
        return self.store.save_draft(
            account,
            world.map_id, world.map_name, world.osm_file, world.mode_type,
            specs, camp_anchors=world.camp_anchors,
        )

    def _publish_public(self, account: str, world: Any, *, force: bool = False) -> Path:
        specs = self._blueprint_specs(world)
        exp_rev = None if force else getattr(world, "layout_revision", 0)
        exp_existed = False if force else bool(getattr(world, "layout_existed_on_disk", False))
        saved = self.store.save(
            world.map_id, world.map_name, world.osm_file, world.mode_type,
            specs, camp_anchors=world.camp_anchors,
            expected_revision=exp_rev,
            expected_existed=exp_existed,
            author=account,
            create_backup=True,
        )
        if hasattr(world, "layout_revision"):
            world.layout_revision = int(json.loads(saved.read_text(encoding="utf-8")).get("revision", 0))
        if hasattr(world, "layout_existed_on_disk"):
            world.layout_existed_on_disk = True
        return saved

    @staticmethod
    def _find_nearest_npc(world: Any, px: float, pz: float, max_dist: float = 20.0) -> Any | None:
        if not world.npcs:
            return None
        best = min(world.npcs.values(), key=lambda e: math.hypot(e.x - px, e.z - pz))
        if math.hypot(best.x - px, best.z - pz) > max_dist:
            return None
        return best

    @staticmethod
    def _parse_camp(token: str) -> int | None:
        t = token.strip().lower()
        if t in CAMP_ALIASES:
            return CAMP_ALIASES[t]
        if t in ("0", "1", "2"):
            return int(t)
        return None

    @staticmethod
    def _validate_coord_pair(x: float, z: float) -> str | None:
        if not (math.isfinite(x) and math.isfinite(z)):
            return "[地图编辑器] 坐标无效（存在非有限数值）"
        if abs(x) > COORD_BOUND or abs(z) > COORD_BOUND:
            return f"[地图编辑器] 坐标越界（允许范围 ±{COORD_BOUND:.0f}）：({x:.1f}, {z:.1f})"
        return None

    @staticmethod
    def _parse_coord(token: str, label: str) -> tuple[float | None, str | None]:
        try:
            v = float(token)
        except ValueError:
            return None, f"[地图编辑器] {label} 坐标格式无效：{token}"
        if not math.isfinite(v) or abs(v) > COORD_BOUND:
            return None, f"[地图编辑器] {label} 坐标越界（允许范围 ±{COORD_BOUND:.0f}）：{token}"
        return v, None

    def handle_command(
        self,
        account: str | None,
        char_id: int,
        text: str,
        world: Any,
        player_pos: tuple[float, float, float] | None,
    ) -> tuple[str, list[bytes]]:
        """Execute `/ed ...` command. Returns `(reply_text, room_broadcast_frames)`."""
        if not self.is_admin(account):
            return "[地图编辑器] 权限不足：当前账号未授权使用 /ed 命令。", []
        if world is None:
            return "[地图编辑器] 请先进入战局地图后再使用 /ed 命令。", []
        assert account is not None
        text = str(text or "").replace("\x00", "").strip()
        parts = text.split()
        sub = "help" if len(parts) < 2 else SUBCMD_ALIASES.get(parts[1].lower(), parts[1].lower())

        if sub == "help":
            pub_hint = " | /ed 发布 [同图](管理员更新公共地图)" if self.can_publish_public(account) else ""
            return (
                "[多人建筑共建工具 /ed] "
                "放置: /ed 放 <工|炸|火|冰|牧|暗|弓|枪|战|骑|塔|堡|公|门|簧|树|矿> [蓝/红/中] "
                "| /ed 镜像 [开/关] | /ed 复制 | /ed 对称 | /ed 旋 [+45|+90|角度] | /ed 调 <东/西/南/北> [米] | /ed 阵营 <蓝/红/中> | /ed 移 | /ed 删 "
                "| /ed 清建筑 | /ed 撤销(仅撤自己) | /ed 和平 [开/关] | /ed 找 [队友] | /ed 延时 "
                "| /ed 提交(共享协作) | /ed 加载共享 | /ed 合并草稿 <共享|账号> | /ed 保存 | /ed 草稿列表"
                f"{pub_hint}",
                [],
            )

        px, py, pz = player_pos if player_pos else (0.0, 10.0, 0.0)
        pkey = self._pkey(world, account)

        if sub == "pos":
            mirror_tag = "开" if self._mirror_enabled(world, account) else "关"
            peace_tag = "开" if getattr(world, "editor_peace_mode", False) else "关"
            return (
                f"[地图编辑器] 当前地图: {world.map_name}(ID={world.map_id}, {world.osm_file}, r{getattr(world, 'layout_revision', 0)}) "
                f"你的坐标: x={px:.2f}, y={py:.2f}, z={pz:.2f} | 蓝图={self._blueprint_count(world)}/{MAX_EDITOR_NPCS} "
                f"| 我的镜像={mirror_tag} | 共建和平={peace_tag}",
                [],
            )

        if sub == "list":
            page = 1
            if len(parts) >= 3 and parts[2].isdigit():
                page = max(1, int(parts[2]))
            all_npcs = list(world.npcs.values())
            total = len(all_npcs)
            pages = max(1, (total + LIST_PAGE_SIZE - 1) // LIST_PAGE_SIZE)
            page = min(page, pages)
            chunk = all_npcs[(page - 1) * LIST_PAGE_SIZE: page * LIST_PAGE_SIZE]
            summary = ", ".join(
                f"#{e.npc_id}:{e.kind}(base={e.base_id},c={e.camp},x={e.x:.1f},z={e.z:.1f})"
                for e in chunk
            )
            return f"[地图编辑器] map={world.map_id} 实体数={total} (第{page}/{pages}页): {summary or '空'}", []

        if sub == "autosave":
            if len(parts) > 3:
                return f"[地图编辑器] 自动保存参数过多：{' '.join(parts[2:])}（请使用 /ed 自动保存 [开/关]）", []
            cur = self._autosave_enabled(world, account)
            if len(parts) < 3:
                nxt = not cur
            else:
                arg = parts[2].lower()
                if arg in ("on", "1", "开", "true"):
                    nxt = True
                elif arg in ("off", "0", "关", "false"):
                    nxt = False
                else:
                    return f"[地图编辑器] 自动保存参数无效：{parts[2]}（请使用 开/关 或省略参数切换）", []
            self._room_autosave[pkey] = nxt
            return f"[地图编辑器] 你的个人草稿自动保存已{'开启' if nxt else '关闭'}（不影响队友与公共地图）。", []

        if sub == "mirrormode":
            if len(parts) > 3:
                return f"[地图编辑器] 镜像模式参数过多：{' '.join(parts[2:])}（请使用 /ed 镜像 [开/关]）", []
            cur = self._mirror_enabled(world, account)
            if len(parts) < 3:
                nxt = not cur
            else:
                arg = parts[2].lower()
                if arg in ("on", "1", "开", "true"):
                    nxt = True
                elif arg in ("off", "0", "关", "false"):
                    nxt = False
                else:
                    return f"[地图编辑器] 镜像模式参数无效：{parts[2]}（请使用 开/关 或省略参数切换）", []
            self._room_mirror[pkey] = nxt
            return (
                f"[地图编辑器] 你的双边镜像模式已{'开启（/ed 放 将自动在对面 -X 对称生成敌方建筑，/ed 撤销 成对撤销，不影响队友开关）' if nxt else '关闭'}。",
                [],
            )

        if sub == "peace":
            if len(parts) > 3:
                return f"[地图编辑器] 和平模式参数过多：{' '.join(parts[2:])}（请使用 /ed 和平 [开/关]）", []
            cur = bool(getattr(world, "editor_peace_mode", False))
            if len(parts) < 3:
                nxt = not cur
            else:
                arg = parts[2].lower()
                if arg in ("on", "1", "开", "true"):
                    nxt = True
                elif arg in ("off", "0", "关", "false"):
                    nxt = False
                else:
                    return f"[地图编辑器] 和平模式参数无效：{parts[2]}（请使用 开/关 或省略参数切换）", []
            if hasattr(world, "editor_set_peace_mode"):
                world.editor_set_peace_mode(nxt)
            return (
                f"[地图编辑器] 本房共建和平模式已{'开启（免疫玩家互伤与怪物攻击，可安心多人同图修建筑）' if nxt else '关闭（恢复正常战斗）'}。",
                [],
            )

        if sub == "tp":
            return "[地图编辑器] 请在多人战局房间中使用 /ed 找 [队友名]。", []

        if sub == "extend":
            return "[地图编辑器] 已申请延长本房编辑时间 (+60 分钟)。", []

        if sub == "place":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed 放 <工|炸|火|冰|牧|暗|弓|枪|战|骑|塔|堡|树|矿...> [蓝/红/中] [x] [z]", []
            raw_key = parts[2].lower()
            kind_key = PRESET_ALIASES.get(parts[2], PRESET_ALIASES.get(raw_key, raw_key))
            preset = ENTITY_PRESETS.get(kind_key)
            if preset is None:
                if kind_key.isdigit():
                    bid = int(kind_key)
                    if not (1 <= bid <= 65535) or bid not in self._npc_base_ids():
                        return f"[地图编辑器] 无效的 NpcBase ID：{bid}（不在 3.19 NpcBase.tbl32 中）", []
                    # Canonical classification for all 3.19 NpcBase IDs
                    pal_hit = next((it for it in full_npc_palette_319() if it["base_id"] == bid), None)
                    preset = pal_hit or BASE_ID_TO_PRESET.get(bid, {"kind": "custom", "base_id": bid, "hp": 500})
                else:
                    # Match any 3.19 NpcBase Chinese name (exact first, then substring)
                    pal = full_npc_palette_319()
                    exact = next((it for it in pal if it["label"] == parts[2]), None)
                    partial = exact or next((it for it in pal if parts[2] in it["label"]), None)
                    if partial is not None:
                        preset = partial
                    else:
                        return f"[地图编辑器] 未知类型 {parts[2]}，支持简称(工/炸/火/冰/牧/暗/弓/枪/战/骑/塔/堡/公/门/簧/树/矿)或任意3.19建筑名称/NpcBase ID", []
            x, z = px, pz
            if len(parts) >= 5:
                x, err = self._parse_coord(parts[4], "X")
                if err is not None:
                    return err, []
            if len(parts) >= 6:
                z, err = self._parse_coord(parts[5], "Z")
                if err is not None:
                    return err, []
            assert x is not None and z is not None
            coord_err = self._validate_coord_pair(x, z)
            if coord_err is not None:
                return coord_err, []
            if len(parts) >= 4:
                parsed_camp = self._parse_camp(parts[3])
                if parsed_camp is None:
                    return f"[地图编辑器] 阵营参数无效：{parts[3]}（请使用 蓝/红/中 或 1/2/0）", []
                camp = parsed_camp
            else:
                camp = self._default_camp(world, char_id, preset["kind"], x)
            placed, frames, perr = self._place_with_optional_mirror(
                world,
                account=account,
                kind=preset["kind"],
                base_id=preset["base_id"],
                camp=camp,
                x=x,
                y=py,
                z=z,
                hp=preset["hp"],
                weapon_item_id=preset.get("weapon_item_id", 0),
            )
            if perr is not None:
                return perr, []
            npc = placed[0]
            self._last_placed[pkey] = {
                "kind": preset["kind"], "base_id": preset["base_id"], "camp": camp,
                "x": npc.x, "y": npc.y, "z": npc.z, "hp": preset["hp"],
                "weapon_item_id": preset.get("weapon_item_id", 0),
            }
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            if len(placed) == 2:
                n2 = placed[1]
                return (
                    f"[地图编辑器] 已镜像放置 #{npc.npc_id}(c={npc.camp} @ {npc.x:.1f},{npc.z:.1f}) "
                    f"& #{n2.npc_id}(c={n2.camp} @ {n2.x:.1f},{n2.z:.1f}) {npc.kind}(base={npc.base_id}){saved_tip}",
                    frames,
                )
            return (
                f"[地图编辑器] 已放置 #{npc.npc_id} {npc.kind}(base={npc.base_id}, camp={camp}) @ ({npc.x:.1f}, {npc.z:.1f}){saved_tip}",
                frames,
            )

        if sub == "copy":
            src = self._last_placed.get(pkey)
            if src is None:
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 没有可复制的建筑（请先 /ed 放 或靠近一个已有建筑）。", []
                src = {
                    "kind": near.kind, "base_id": near.base_id, "camp": near.camp,
                    "hp": near.max_hp, "weapon_item_id": near.weapon_item_id,
                }
            coord_err = self._validate_coord_pair(px, pz)
            if coord_err is not None:
                return coord_err, []
            camp = int(src["camp"]) if len(parts) < 3 else self._parse_camp(parts[2])
            if camp is None:
                return f"[地图编辑器] 阵营参数无效：{parts[2]}（请使用 蓝/红/中 或 1/2/0）", []
            placed, frames, perr = self._place_with_optional_mirror(
                world,
                account=account,
                kind=str(src["kind"]),
                base_id=int(src["base_id"]),
                camp=camp,
                x=px,
                y=py,
                z=pz,
                hp=int(src["hp"]),
                weapon_item_id=int(src.get("weapon_item_id", 0)),
            )
            if perr is not None:
                return perr, []
            npc = placed[0]
            self._last_placed[pkey] = {
                "kind": npc.kind, "base_id": npc.base_id, "camp": npc.camp,
                "x": npc.x, "y": npc.y, "z": npc.z, "hp": npc.max_hp,
                "weapon_item_id": npc.weapon_item_id,
            }
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return (
                f"[地图编辑器] 已复制放置 {len(placed)} 个 {npc.kind}(#{npc.npc_id}, camp={npc.camp}) @ ({npc.x:.1f}, {npc.z:.1f}){saved_tip}",
                frames,
            )

        if sub == "mirror":
            last = self._last_placed.get(pkey)
            if last is None:
                return "[地图编辑器] 你在本房还没有最近放置的建筑，请先用 /ed 放 放置一个。", []
            if self._blueprint_count(world) + 1 > MAX_EDITOR_NPCS:
                return f"[地图编辑器] 静态蓝图实体数已达上限 ({MAX_EDITOR_NPCS})。", []
            opp_camp = 2 if last["camp"] == 1 else (1 if last["camp"] == 2 else 0)
            mx = -float(last["x"])
            mz = float(last["z"])
            coord_err = self._validate_coord_pair(mx, mz)
            if coord_err is not None:
                return coord_err, []
            my = self._snap_y(world, mx, mz, float(last["y"]))
            npc, frames = world.editor_place_npc(
                kind=last["kind"], base_id=last["base_id"], camp=opp_camp,
                x=mx, y=my, z=mz, hp=int(last["hp"]),
                weapon_item_id=int(last.get("weapon_item_id", 0)),
            )
            self._push_undo(world, {"op": "delete", "npc_id": npc.npc_id}, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return (
                f"[地图编辑器] 已对称放置 #{npc.npc_id} {npc.kind}(camp={opp_camp}) @ ({mx:.1f}, {mz:.1f}){saved_tip}",
                frames,
            )

        if sub == "nudge":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed 调 <东|西|南|北|前|后|左|右> [米数(默认1)] [编号|最近]", []
            dvec = NUDGE_DIRS.get(parts[2].lower(), NUDGE_DIRS.get(parts[2]))
            if dvec is None:
                return f"[地图编辑器] 未知方向：{parts[2]}（支持 东/西/南/北/前/后/左/右/+x/-x/+z/-z）", []
            step = 1.0
            if len(parts) >= 4:
                try:
                    step = float(parts[3])
                except ValueError:
                    return f"[地图编辑器] 步长无效：{parts[3]}（请输入 0.05~50 之间的数字）", []
                if not math.isfinite(step) or not (0.05 <= step <= 50.0):
                    return f"[地图编辑器] 步长越界：{parts[3]}（允许 0.05~50 米）", []
            target = parts[4].lower() if len(parts) >= 5 else "near"
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可微调的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed 调 <方向> [米数] [编号|最近]", []
            old_npc = world.npcs.get(nid)
            if old_npc is None:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            nx = round(old_npc.x + dvec[0] * step, 3)
            nz = round(old_npc.z + dvec[1] * step, 3)
            coord_err = self._validate_coord_pair(nx, nz)
            if coord_err is not None:
                return coord_err, []
            ny = self._snap_y(world, nx, nz, old_npc.y)
            old_rt_pos = (old_npc.x, old_npc.y, old_npc.z)
            old_bp = world.editor_get_blueprint_spec(nid) if hasattr(world, "editor_get_blueprint_spec") else None
            old_bp_pos = (float(old_bp["x"]), float(old_bp["y"]), float(old_bp["z"])) if old_bp is not None else None
            frames = world.editor_move_npc(nid, nx, ny, nz)
            self._push_undo(world, {"op": "move", "npc_id": nid, "rt_pos": old_rt_pos, "bp_pos": old_bp_pos}, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return f"[地图编辑器] 已微调 #{nid} -> ({nx:.2f}, {nz:.2f}){saved_tip}", frames

        if sub == "rot":
            angle_tok = parts[2] if len(parts) >= 3 else "+90"
            target = parts[3].lower() if len(parts) >= 4 else "near"
            is_rel = angle_tok.startswith("+") or angle_tok.startswith("-")
            try:
                val = float(angle_tok)
                if not math.isfinite(val):
                    raise ValueError("non-finite")
            except ValueError:
                return f"[地图编辑器] 旋转角度无效：{angle_tok}（示例：/ed 旋 +45、/ed 旋 +90、/ed 旋 180）", []
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可旋转的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed 旋 <+45|+90|角度> [编号|最近]", []
            old_npc = world.npcs.get(nid)
            if old_npc is None:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            old_yaw = float(getattr(old_npc, "yaw_deg", 0.0))
            new_yaw = round(((old_yaw + val) if is_rel else val) % 360.0, 2)
            old_bp = world.editor_get_blueprint_spec(nid) if hasattr(world, "editor_get_blueprint_spec") else None
            old_bp_yaw = float(old_bp.get("yaw_deg", 0.0)) if old_bp is not None else None
            frames = world.editor_rotate_npc(nid, new_yaw) if hasattr(world, "editor_rotate_npc") else []
            self._push_undo(world, {"op": "set_yaw", "npc_id": nid, "rt_yaw": old_yaw, "bp_yaw": old_bp_yaw}, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return f"[地图编辑器] 已旋转 #{nid} 朝向 -> {new_yaw:.0f}°{saved_tip}", frames

        if sub == "camp":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed 阵营 <蓝|红|中> [编号|最近]", []
            new_camp = self._parse_camp(parts[2])
            if new_camp is None:
                return f"[地图编辑器] 阵营参数无效：{parts[2]}（请使用 蓝/红/中 或 1/2/0）", []
            target = parts[3].lower() if len(parts) >= 4 else "near"
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可修改阵营的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed 阵营 <蓝|红|中> [编号|最近]", []
            old_npc = world.npcs.get(nid)
            if old_npc is None:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            old_camp = int(old_npc.camp)
            old_bp = world.editor_get_blueprint_spec(nid) if hasattr(world, "editor_get_blueprint_spec") else None
            old_bp_camp = int(old_bp["camp"]) if old_bp is not None else None
            frames = world.editor_set_camp(nid, new_camp)
            self._push_undo(world, {"op": "set_camp", "npc_id": nid, "rt_camp": old_camp, "bp_camp": old_bp_camp}, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return f"[地图编辑器] 已将 #{nid} 阵营改为 {new_camp}{saved_tip}", frames

        if sub == "move":
            target = parts[2].lower() if len(parts) >= 3 else "near"
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可移动的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed move [npc_id|near] [x] [z] 或 /ed 移", []
            old_npc = world.npcs.get(nid)
            if old_npc is None:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            x, z = px, pz
            if len(parts) >= 4:
                x, err = self._parse_coord(parts[3], "X")
                if err is not None:
                    return err, []
            if len(parts) >= 5:
                z, err = self._parse_coord(parts[4], "Z")
                if err is not None:
                    return err, []
            assert x is not None and z is not None
            coord_err = self._validate_coord_pair(x, z)
            if coord_err is not None:
                return coord_err, []
            ny = self._snap_y(world, x, z, py)
            old_rt_pos = (old_npc.x, old_npc.y, old_npc.z)
            old_bp = world.editor_get_blueprint_spec(nid) if hasattr(world, "editor_get_blueprint_spec") else None
            old_bp_pos = (float(old_bp["x"]), float(old_bp["y"]), float(old_bp["z"])) if old_bp is not None else None
            frames = world.editor_move_npc(nid, x, ny, z)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            self._push_undo(world, {
                "op": "move",
                "npc_id": nid,
                "rt_pos": old_rt_pos,
                "bp_pos": old_bp_pos,
            }, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return f"[地图编辑器] 已移动 #{nid} -> ({x:.1f}, {z:.1f}){saved_tip}", frames

        if sub == "del":
            target = parts[2].lower() if len(parts) >= 3 else "near"
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可删除的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed del [npc_id|near] 或 /ed 删", []
            cur_npc = world.npcs.get(nid)
            if cur_npc is None:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            if getattr(cur_npc, "carrier_id", 0):
                return f"[地图编辑器] 实体 #{nid} 正被玩家携带，无法直接删除，请等待放下后再试。", []
            old_bp = world.editor_get_blueprint_spec(nid) if hasattr(world, "editor_get_blueprint_spec") else None
            was_in_blueprint = old_bp is not None
            old_spec = dict(old_bp) if old_bp is not None else MapEntitySpec(
                id=cur_npc.npc_id, kind=cur_npc.kind, base_id=cur_npc.base_id, camp=cur_npc.camp,
                x=round(cur_npc.x, 3), y=round(cur_npc.y, 3), z=round(cur_npc.z, 3),
                hp=cur_npc.max_hp, weapon_item_id=cur_npc.weapon_item_id, pair_id=cur_npc.pair_id,
                yaw_deg=round(float(getattr(cur_npc, "yaw_deg", 0.0)) % 360.0, 2),
            ).to_dict()
            old_spec["_template_id"] = int(getattr(cur_npc, "template_id", 0) or cur_npc.npc_id)
            old_spec["_was_dead"] = bool(cur_npc.cur_hp <= 0)
            frames = world.editor_delete_npc(nid)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            self._push_undo(world, {"op": "restore_one", "spec": old_spec, "in_blueprint": was_in_blueprint}, account=account)
            self._bump_seq(world)
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return f"[地图编辑器] 已删除实体 #{nid}{saved_tip}", frames

        if sub == "clearb":
            prev_building_specs = [s.to_dict() for s in self._blueprint_specs(world) if s.kind in BUILDING_KINDS]
            prev_collab_rev = int(getattr(world, "collab_revision", 0))
            count, frames = world.editor_clear_buildings()
            if count > 0 and prev_building_specs:
                seq = self._bump_seq(world)
                self._clear_room_undo(world, keep_account=account)
                self._push_undo(
                    world,
                    {"op": "restore_buildings", "specs": prev_building_specs, "expected_seq": seq, "prev_collab_revision": prev_collab_rev},
                    account=account,
                )
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return (
                f"[地图编辑器] 已清空本房 {count} 座建筑（已保留传送门/弹簧/公主/资源/怪物），可 /ed 撤销 恢复。{saved_tip}",
                frames,
            )

        if sub == "clear":
            prev_specs = [s.to_dict() for s in self._blueprint_specs(world)]
            prev_collab_rev = int(getattr(world, "collab_revision", 0))
            count, frames = world.editor_clear_all()
            seq = self._bump_seq(world)
            self._clear_room_undo(world, keep_account=account)
            self._push_undo(
                world,
                {"op": "restore_clear", "specs": prev_specs, "expected_seq": seq, "prev_collab_revision": prev_collab_rev},
                account=account,
            )
            saved_tip = ""
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                    saved_tip = " [已存草稿]"
                except OSError as exc:
                    saved_tip = f" [草稿保存失败:{exc}]"
            return (
                f"[地图编辑器] 已清空本房全部 {count} 个动态实体（不影响其他房间/公共地图），可 /ed 放 后 /ed 保存（或 /ed 撤销）。{saved_tip}",
                frames,
            )

        if sub == "undo":
            stack = self._undo_stacks.get(pkey)
            if not stack:
                return "[地图编辑器] 你在本房没有可撤销的操作。", []
            # Peek first and ONLY pop AFTER the inverse action succeeds so failed undo never loses history!
            action = stack[-1]
            op = action.get("op")
            if op in ("restore_clear", "restore_buildings") and "expected_seq" in action:
                cur_seq = int(getattr(world, "_editor_mutation_seq", 0))
                if cur_seq != int(action["expected_seq"]):
                    return "[地图编辑器] 撤销冲突：该次清空/加载之后已有新的修改（可能是队友新增了建筑），为防止覆盖队友成果已拒绝撤销。", []
            frames: list[bytes] = []
            try:
                if op == "delete":
                    frames = world.editor_delete_npc(int(action["npc_id"]))
                elif op == "delete_many":
                    if hasattr(world, "editor_delete_npcs"):
                        frames = world.editor_delete_npcs([int(nid) for nid in action.get("npc_ids", [])])
                    else:
                        for nid in action.get("npc_ids", []):
                            frames.extend(world.editor_delete_npc(int(nid)))
                elif op == "move":
                    rx, ry, rz = action["rt_pos"]
                    bp_pos = action.get("bp_pos")
                    frames = world.editor_move_npc(
                        int(action["npc_id"]), float(rx), float(ry), float(rz),
                        blueprint_pos=tuple(bp_pos) if bp_pos is not None else None,
                        update_blueprint=(bp_pos is not None),
                    )
                elif op == "set_camp":
                    rt_camp = int(action.get("rt_camp", action.get("camp", 0)))
                    bp_camp = action.get("bp_camp")
                    frames = world.editor_set_camp(
                        int(action["npc_id"]),
                        rt_camp,
                        blueprint_camp=int(bp_camp) if bp_camp is not None else None,
                        update_blueprint=(bp_camp is not None),
                    )
                elif op == "set_yaw":
                    rt_yaw = float(action.get("rt_yaw", 0.0))
                    bp_yaw = action.get("bp_yaw")
                    frames = world.editor_rotate_npc(
                        int(action["npc_id"]),
                        rt_yaw,
                        blueprint_yaw=float(bp_yaw) if bp_yaw is not None else None,
                        update_blueprint=(bp_yaw is not None),
                    )
                elif op == "restore_one":
                    if hasattr(world, "editor_restore_one"):
                        frames = world.editor_restore_one(action["spec"], add_to_blueprint=bool(action.get("in_blueprint", True)))
                    else:
                        frames = world.editor_restore_snapshot([action["spec"]])
                elif op == "restore_buildings":
                    frames = world.editor_restore_buildings(action["specs"])
                elif op == "restore_clear":
                    frames = world.editor_restore_snapshot(action["specs"])
            except Exception as exc:
                return f"[地图编辑器] 撤销失败（撤销记录已保留，现场未变更）：{exc}", []
            stack.pop()
            self._bump_seq(world)
            if op in ("restore_clear", "restore_buildings"):
                if "prev_collab_revision" in action:
                    setattr(world, "collab_revision", int(action["prev_collab_revision"]))
                self._clear_room_undo(world, keep_account=account)
            if self._autosave_enabled(world, account):
                try:
                    self._save_draft(account, world)
                except OSError:
                    pass
            return f"[地图编辑器] 已撤销你的上一步 ({op})，当前实体数={len(world.npcs)}", frames

        if sub == "drafts":
            collab = self.store.collab_summary(world.map_id, world.osm_file)
            rows = self.store.list_drafts(world.map_id, world.osm_file)
            segs: list[str] = []
            if collab is not None:
                segs.append(f"[共享协作 r{collab['revision']}: {collab['buildings']}建筑/{collab['total']}实体, 最近:{collab['author']}]")
            if rows:
                segs.append("个人草稿: " + ", ".join(f"{r['account']}({r['buildings']}建筑/{r['total']}实体)" for r in rows[:10]))
            if not segs:
                return f"[地图编辑器] 当前地图 {world.map_name}(ID={world.map_id}) 暂无共享协作或个人草稿。", []
            hint = "（/ed 加载共享 拉取共享版；管理员可用 /ed 加载草稿 <账号>）" if self.can_publish_public(account) else "（/ed 加载共享 拉取共享版，/ed 提交 保存至共享版）"
            return f"[地图编辑器] {world.map_name} {' | '.join(segs)} {hint}", []

        if sub == "savecollab":
            force = len(parts) >= 3 and parts[2].lower() in ("force", "强制")
            exp_rev = None if force else int(getattr(world, "collab_revision", 0))
            try:
                _p, new_rev = self.store.save_collab(
                    account,
                    world.map_id, world.map_name, world.osm_file, world.mode_type,
                    self._blueprint_specs(world),
                    camp_anchors=world.camp_anchors,
                    expected_revision=exp_rev,
                )
            except MapLayoutConflictError as exc:
                return f"[地图编辑器] 共享提交被拒：{exc}（请先 /ed 合并草稿 共享 或 /ed 加载共享，确认覆盖请用 /ed 提交 force）", []
            except OSError as exc:
                return f"[地图编辑器] 共享协作草稿提交失败：{exc}", []
            setattr(world, "collab_revision", new_rev)
            b_cnt = sum(1 for s in self._blueprint_specs(world) if s.kind in BUILDING_KINDS)
            return (
                f"[地图编辑器] 已提交至本图共享协作草稿 (r{new_rev}，含 {b_cnt} 座建筑)，队友可随时 /ed 加载共享 或在网页编辑器同步查看！",
                [],
            )

        if sub == "loadcollab":
            try:
                draft = self.store.load_collab(world.map_id, world.osm_file)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                return f"[地图编辑器] 共享协作草稿损坏，已拒绝加载（现场未修改）：{exc}", []
            if draft is None or not isinstance(draft, dict):
                return f"[地图编辑器] 当前地图 {world.map_name} 暂无共享协作草稿，请先摆好后 /ed 提交。", []
            try:
                validated_entities = validate_entity_specs(draft.get("entities"), valid_base_ids=self._npc_base_ids())
            except ValueError as exc:
                return f"[地图编辑器] 共享协作草稿校验失败，已拒绝加载（现场未修改）：{exc}", []
            prev_specs = [s.to_dict() for s in self._blueprint_specs(world)]
            prev_collab_rev = int(getattr(world, "collab_revision", 0))
            try:
                frames = world.editor_restore_snapshot(validated_entities)
            except (ValueError, TypeError, KeyError, OverflowError, Exception) as exc:
                return f"[地图编辑器] 共享协作草稿构建失败，已拒绝加载（现场未修改）：{exc}", []
            raw_rev = draft.get("revision", 0)
            setattr(world, "collab_revision", raw_rev if (isinstance(raw_rev, int) and not isinstance(raw_rev, bool)) else 0)
            seq = self._bump_seq(world)
            self._clear_room_undo(world, keep_account=account)
            self._push_undo(
                world,
                {"op": "restore_clear", "specs": prev_specs, "expected_seq": seq, "prev_collab_revision": prev_collab_rev},
                account=account,
            )
            return (
                f"[地图编辑器] 已加载共享协作草稿 (r{draft.get('revision', 0)}，最近提交:{draft.get('author', '')})，当前实体数={len(world.npcs)}",
                frames,
            )

        if sub == "merge":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed 合并草稿 <共享|自己账号>（管理员可合并任意账号草稿的建筑层）", []
            src_arg = parts[2].strip()
            src_low = src_arg.lower()
            try:
                if src_low in ("共享", "collab", "shared"):
                    draft = self.store.load_collab(world.map_id, world.osm_file)
                    src_label = "共享协作草稿"
                else:
                    target_acct = src_arg if self.can_publish_public(account) else account
                    draft = self.store.load_draft(target_acct, world.map_id, world.osm_file)
                    src_label = f"账号 {target_acct} 的草稿"
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                return f"[地图编辑器] 草稿文件损坏，合并已取消（现场未修改）：{exc}", []
            if draft is None or not isinstance(draft, dict):
                return f"[地图编辑器] 未找到 {src_label}。", []
            try:
                validated = validate_entity_specs(draft.get("entities"), valid_base_ids=self._npc_base_ids())
                added_ids, skipped_dup, frames = world.editor_merge_buildings(validated)
            except (ValueError, TypeError, OverflowError) as exc:
                return f"[地图编辑器] 合并建筑失败（现场未修改）：{exc}", []
            if added_ids:
                self._push_undo(world, {"op": "delete_many", "npc_ids": added_ids}, account=account)
                self._bump_seq(world)
            # Note: incremental merge ONLY appends missing buildings and never reconciles deletions,
            # so `world.collab_revision` intentionally stays at its prior baseline (use `/ed 加载共享`
            # to adopt the full shared baseline, or `/ed 提交 force` to override consciously).
            return (
                f"[地图编辑器] 已从 {src_label} 合并新增 {len(added_ids)} 座建筑（自动跳过 {skipped_dup} 座重复位置），可 /ed 撤销 还原。",
                frames,
            )

        if sub == "save":
            # Support `/ed save public` or `/ed 保存 公共` as shorthand for publish
            if len(parts) >= 3 and parts[2].lower() in ("public", "公共"):
                sub = "publish"
                parts = [parts[0], "publish", *parts[3:]]
            else:
                try:
                    saved = self._save_draft(account, world)
                except OSError as exc:
                    return f"[地图编辑器] 个人草稿保存失败：{exc}", []
                return (
                    f"[地图编辑器] 已保存 {len(self._blueprint_specs(world))} 个静态布局实体到个人草稿 {saved.parent.name}/{saved.name}（不影响公共地图；多人接力请用 /ed 提交）",
                    [],
                )

        if sub == "publish":
            if not self.can_publish_public(account):
                return "[地图编辑器] 权限不足：仅管理员可使用 /ed 发布 覆盖公共地图，普通账号请使用 /ed 提交（共享协作）或 /ed 保存（个人草稿）。", []
            flags = {p.lower() for p in parts[2:]}
            force = bool(flags & {"force", "强制"})
            sync_same = bool(flags & {"sync", "同图", "同步"})
            try:
                saved = self._publish_public(account, world, force=force)
            except MapLayoutConflictError as exc:
                return f"[地图编辑器] 发布被拒：{exc}", []
            except OSError as exc:
                return f"[地图编辑器] 公共地图发布失败：{exc}", []
            sync_note = ""
            if sync_same:
                b_specs = [s for s in self._blueprint_specs(world) if s.kind in BUILDING_KINDS]
                sync_res = self.store.sync_buildings_same_osm(
                    world.map_id, world.osm_file, b_specs, author=account, create_backup=True,
                )
                upd = sync_res.get("updated", [])
                skp = sync_res.get("skipped", [])
                fld = sync_res.get("failed", [])
                parts_note = [f"同步成功 {len(upd)} 张({', '.join(upd) or '无'})"]
                if skp:
                    parts_note.append(f"跳过 {len(skp)} 张({', '.join(skp)})")
                if fld:
                    parts_note.append(f"失败 {len(fld)} 张({', '.join(fld)})")
                sync_note = "；同地形建筑层：" + "，".join(parts_note)
            return (
                f"[地图编辑器] 已发布 {len(self._blueprint_specs(world))} 个静态布局实体至公共地图 {saved.name} "
                f"(r{getattr(world, 'layout_revision', 1)}，旧版已自动备份){sync_note}",
                [],
            )

        if sub == "loaddraft":
            if len(parts) >= 3 and parts[2].strip().lower() in ("共享", "collab", "shared"):
                return self.handle_command(account, char_id, "/ed 加载共享", world, player_pos)
            target_acct = account
            if len(parts) >= 3 and self.can_publish_public(account):
                target_acct = parts[2]
            try:
                draft = self.store.load_draft(target_acct, world.map_id, world.osm_file)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                return f"[地图编辑器] 草稿文件损坏，已拒绝加载（现场未修改）：{exc}", []
            if draft is None or not isinstance(draft, dict):
                return f"[地图编辑器] 未找到账号 {target_acct} 在当前地图的草稿布局。", []
            raw_entities = draft.get("entities")
            try:
                validated_entities = validate_entity_specs(raw_entities, valid_base_ids=self._npc_base_ids())
            except ValueError as exc:
                return f"[地图编辑器] 草稿校验失败，已拒绝加载（现场未修改）：{exc}", []
            prev_specs = [s.to_dict() for s in self._blueprint_specs(world)]
            prev_collab_rev = int(getattr(world, "collab_revision", 0))
            try:
                frames = world.editor_restore_snapshot(validated_entities)
            except (ValueError, TypeError, KeyError, OverflowError, Exception) as exc:
                return f"[地图编辑器] 草稿实体构建/编码失败，已拒绝加载（现场未修改）：{exc}", []
            seq = self._bump_seq(world)
            self._clear_room_undo(world, keep_account=account)
            self._push_undo(
                world,
                {"op": "restore_clear", "specs": prev_specs, "expected_seq": seq, "prev_collab_revision": prev_collab_rev},
                account=account,
            )
            return f"[地图编辑器] 已加载账号 {target_acct} 的草稿布局，当前实体数={len(world.npcs)}", frames

        if sub == "reload":
            frames = world.reload_from_layout(self.store)
            setattr(world, "collab_revision", 0)
            self._bump_seq(world)
            # Clear stale pre-reload undo history & last_placed for ALL players in this room!
            self._clear_room_undo(world, keep_account=None)
            return f"[地图编辑器] 已从公共地图磁盘重载布局 (r{getattr(world, 'layout_revision', 0)})，当前实体数={len(world.npcs)}（已重置全房撤销栈）", frames

        return f"[地图编辑器] 未知子命令 {sub}，请输入 /ed 帮助 查看用法。", []
