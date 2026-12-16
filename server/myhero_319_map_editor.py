"""3.19 P5 Per-Map Dynamic Layout Store & Live In-Game Map Editor (`/ed`).

Allows authorized players/administrators to inspect coordinates, clear, place,
mirror, move, delete (by ID or nearest), undo, save, and reload dynamic
buildings/towers/portals/springs/trees/ores/monsters per map into
`data/maps_319/<osm_stem>_id<map_id>.json`, immediately broadcasting live
3.19 `04/05`, `04/06`, `04/18`, `04/22`, `04/32`, `04/34`, `04/40` packets.

Supports both English (`/ed place warrior 1`) and Chinese (`/ed 放 战士 蓝`) commands.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import json
import math
from pathlib import Path
from typing import Any

DEFAULT_MAPS_DIR = Path(__file__).resolve().parents[1] / "data" / "maps_319"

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
    "bunker":   {"kind": "tower",           "base_id": 12001, "hp": 900},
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

# Chinese & shorthand aliases for ENTITY_PRESETS
PRESET_ALIASES: dict[str, str] = {
    "工人": "worker", "农民": "worker",
    "炸弹": "bomb", "投弹": "bomb", "爆破": "bomb",
    "火法": "fire", "烈焰": "fire",
    "冰法": "ice", "寒霜": "ice",
    "牧师": "priest", "光明": "priest",
    "祭祀": "dark", "暗牧": "dark", "黑暗": "dark",
    "弓箭": "archer", "弓手": "archer", "弓箭手": "archer",
    "火枪": "gunner", "火枪手": "gunner",
    "战士": "warrior", "剑士": "warrior", "近卫": "warrior",
    "骑士": "knight", "长枪": "knight",
    "哨塔": "tower", "塔哨": "tower", "塔": "tower",
    "碉堡": "bunker",
    "中立塔": "tower0",
    "公主": "princess",
    "传送门": "portal", "门": "portal",
    "弹簧": "spring", "大弹簧": "spring",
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
    "move": "move", "mv": "move", "移": "move", "移动": "move",
    "del": "del", "d": "del", "rm": "del", "删": "del", "删除": "del",
    "clear": "clear", "清空": "clear",
    "undo": "undo", "撤销": "undo", "撤回": "undo",
    "save": "save", "保存": "save",
    "reload": "reload", "重载": "reload",
    "autosave": "autosave", "自动保存": "autosave",
}

CAMP_ALIASES: dict[str, int] = {
    "0": 0, "中": 0, "中立": 0, "neutral": 0,
    "1": 1, "蓝": 1, "蓝方": 1, "blue": 1,
    "2": 2, "红": 2, "红方": 2, "red": 2,
}

# Includes all currently registered VPS accounts so friends can collaboratively place buildings
DEFAULT_ADMIN_ACCOUNTS = frozenset({
    "admin", "986036734", "p1testa", "p1testb", "p1testc", "test11", "test6",
})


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

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if not d["weapon_item_id"]:
            d.pop("weapon_item_id")
        if not d["pair_id"]:
            d.pop("pair_id")
        return d


class MapLayoutStore319:
    """Loads and saves per-map JSON dynamic layouts under `data/maps_319/`."""

    def __init__(self, directory: Path = DEFAULT_MAPS_DIR):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def path_for(self, map_id: int, osm_file: str) -> Path:
        stem = Path(osm_file).stem or f"map{map_id}"
        return self.directory / f"{stem}_id{map_id}.json"

    def load(self, map_id: int, osm_file: str) -> dict[str, Any] | None:
        p = self.path_for(map_id, osm_file)
        if not p.is_file():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def save(
        self,
        map_id: int,
        map_name: str,
        osm_file: str,
        mode_type: int,
        entities: list[MapEntitySpec],
        camp_anchors: dict[str, list[float]] | None = None,
    ) -> Path:
        p = self.path_for(map_id, osm_file)
        payload = {
            "schema_version": 1,
            "map_id": map_id,
            "map_name": map_name,
            "osm_file": osm_file,
            "mode_type": mode_type,
            "provenance": {
                "dynamic_entities": "[重构版自定] 玩家/管理员使用局内地图编辑器 (/ed) 现场摆放并导出的坐标",
            },
            "camp_anchors": camp_anchors or {},
            "entities": [e.to_dict() for e in entities],
        }
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)
        return p


class AdminMapEditor319:
    """In-game `/ed` live map editor with Chinese/English aliases, nearest targeting, mirror & undo."""

    def __init__(
        self,
        layout_store: MapLayoutStore319 | None = None,
        admin_accounts: set[str] | frozenset[str] | None = None,
        *,
        allow_all_registered: bool = False,
        auto_save: bool = False,
    ):
        self.store = layout_store or MapLayoutStore319()
        self.admins = {a.casefold() for a in (admin_accounts if admin_accounts is not None else DEFAULT_ADMIN_ACCOUNTS)}
        self.allow_all_registered = allow_all_registered
        self.auto_save = auto_save
        self._undo_stacks: dict[tuple[int, str], list[list[dict[str, Any]]]] = {}
        self._last_placed: dict[tuple[int, str], dict[str, Any]] = {}

    def is_admin(self, account: str | None) -> bool:
        if not account:
            return False
        if self.allow_all_registered:
            return True
        return account.casefold() in self.admins

    def authorize_accounts(self, accounts: list[str] | set[str]) -> None:
        for a in accounts:
            if a:
                self.admins.add(str(a).casefold())

    @staticmethod
    def _snapshot(world: Any) -> list[dict[str, Any]]:
        return [
            MapEntitySpec(
                id=e.npc_id, kind=e.kind, base_id=e.base_id, camp=e.camp,
                x=round(e.x, 3), y=round(e.y, 3), z=round(e.z, 3),
                hp=e.max_hp, weapon_item_id=e.weapon_item_id, pair_id=e.pair_id,
            ).to_dict()
            for e in world.npcs.values()
        ]

    def _push_undo(self, world: Any) -> None:
        key = (world.map_id, world.osm_file)
        stack = self._undo_stacks.setdefault(key, [])
        stack.append(self._snapshot(world))
        if len(stack) > 20:
            del stack[:-20]

    def _save_world(self, world: Any) -> Path:
        specs = [
            MapEntitySpec(
                id=e.npc_id, kind=e.kind, base_id=e.base_id, camp=e.camp,
                x=round(e.x, 3), y=round(e.y, 3), z=round(e.z, 3),
                hp=e.max_hp, weapon_item_id=e.weapon_item_id, pair_id=e.pair_id,
            )
            for e in world.npcs.values()
        ]
        return self.store.save(
            world.map_id, world.map_name, world.osm_file, world.mode_type,
            specs, camp_anchors=world.camp_anchors,
        )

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
        if t.lstrip("-").isdigit():
            return int(t)
        return None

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
        parts = text.strip().split()
        if len(parts) < 2:
            sub = "help"
        else:
            sub = SUBCMD_ALIASES.get(parts[1].lower(), parts[1].lower())

        if sub == "help":
            return (
                "[建筑放置系统 /ed] 快捷命令："
                "/ed 放 <工人|炸弹|火法|冰法|牧师|祭祀|弓箭|火枪|战士|骑士|哨塔|碉堡|公主|传送门|大弹簧|树|矿> [蓝/红/中] "
                "| /ed 对称(复制到对面阵营) | /ed 删 最近(或编号) | /ed 移 最近(到脚下) | /ed 撤销 | /ed 清空 | /ed 坐标 | /ed 列表 | /ed 保存 | /ed 自动保存 开/关",
                [],
            )

        px, py, pz = player_pos if player_pos else (0.0, 10.0, 0.0)
        map_key = (world.map_id, world.osm_file)

        if sub == "pos":
            return (
                f"[地图编辑器] 当前地图: {world.map_name}(ID={world.map_id}, {world.osm_file}) "
                f"你的坐标: x={px:.2f}, y={py:.2f}, z={pz:.2f} | 实体数={len(world.npcs)}",
                [],
            )

        if sub == "list":
            summary = ", ".join(
                f"#{e.npc_id}:{e.kind}(base={e.base_id},c={e.camp},x={e.x:.1f},z={e.z:.1f})"
                for e in world.npcs.values()
            )
            return f"[地图编辑器] map={world.map_id} 实体数={len(world.npcs)}: {summary or '空'}", []

        if sub == "autosave":
            arg = parts[2].lower() if len(parts) >= 3 else ""
            if arg in ("on", "1", "开", "true"):
                self.auto_save = True
            elif arg in ("off", "0", "关", "false"):
                self.auto_save = False
            else:
                self.auto_save = not self.auto_save
            return f"[地图编辑器] 自动保存已{'开启' if self.auto_save else '关闭'}。", []

        if sub == "place":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed 放 <战士|弓箭|火法|牧师|炸弹|哨塔|树|矿...> [蓝/红/中] [x] [z]", []
            raw_key = parts[2].lower()
            kind_key = PRESET_ALIASES.get(parts[2], PRESET_ALIASES.get(raw_key, raw_key))
            preset = ENTITY_PRESETS.get(kind_key)
            if preset is None:
                if kind_key.isdigit():
                    preset = {"kind": "custom", "base_id": int(kind_key), "hp": 500}
                else:
                    return f"[地图编辑器] 未知类型 {parts[2]}，支持: 工人/炸弹/火法/冰法/牧师/祭祀/弓箭/火枪/战士/骑士/哨塔/碉堡/公主/传送门/大弹簧/树/矿", []
            camp = 0
            if len(parts) >= 4:
                parsed_camp = self._parse_camp(parts[3])
                if parsed_camp is not None:
                    camp = parsed_camp
            x = float(parts[4]) if len(parts) >= 5 else px
            z = float(parts[5]) if len(parts) >= 6 else pz
            self._push_undo(world)
            npc, frames = world.editor_place_npc(
                kind=preset["kind"],
                base_id=preset["base_id"],
                camp=camp,
                x=x,
                y=py,
                z=z,
                hp=preset["hp"],
                weapon_item_id=preset.get("weapon_item_id", 0),
            )
            self._last_placed[map_key] = {
                "kind": preset["kind"], "base_id": preset["base_id"], "camp": camp,
                "x": x, "y": py, "z": z, "hp": preset["hp"],
                "weapon_item_id": preset.get("weapon_item_id", 0),
            }
            saved_tip = ""
            if self.auto_save:
                self._save_world(world)
                saved_tip = " [已自动保存]"
            return (
                f"[地图编辑器] 已放置 #{npc.npc_id} {npc.kind}(base={npc.base_id}, camp={camp}) @ ({x:.1f}, {z:.1f}){saved_tip}",
                frames,
            )

        if sub == "mirror":
            last = self._last_placed.get(map_key)
            if last is None:
                return "[地图编辑器] 还没有最近放置的建筑，请先用 /ed 放 放置一个。", []
            opp_camp = 2 if last["camp"] == 1 else (1 if last["camp"] == 2 else 0)
            mx = -float(last["x"])
            mz = float(last["z"])
            self._push_undo(world)
            npc, frames = world.editor_place_npc(
                kind=last["kind"], base_id=last["base_id"], camp=opp_camp,
                x=mx, y=float(last["y"]), z=mz, hp=int(last["hp"]),
                weapon_item_id=int(last.get("weapon_item_id", 0)),
            )
            saved_tip = ""
            if self.auto_save:
                self._save_world(world)
                saved_tip = " [已自动保存]"
            return (
                f"[地图编辑器] 已对称放置 #{npc.npc_id} {npc.kind}(camp={opp_camp}) @ ({mx:.1f}, {mz:.1f}){saved_tip}",
                frames,
            )

        if sub == "move":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed move <npc_id|near> [x] [z] 或 /ed 移 最近", []
            target = parts[2].lower()
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可移动的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed move <npc_id|near> [x] [z]", []
            x = float(parts[3]) if len(parts) >= 4 else px
            z = float(parts[4]) if len(parts) >= 5 else pz
            self._push_undo(world)
            frames = world.editor_move_npc(nid, x, py, z)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            saved_tip = ""
            if self.auto_save:
                self._save_world(world)
                saved_tip = " [已自动保存]"
            return f"[地图编辑器] 已移动 #{nid} -> ({x:.1f}, {z:.1f}){saved_tip}", frames

        if sub == "del":
            if len(parts) < 3:
                return "[地图编辑器] 用法: /ed del <npc_id|near> 或 /ed 删 最近", []
            target = parts[2].lower()
            if target in ("near", "最近"):
                near = self._find_nearest_npc(world, px, pz)
                if near is None:
                    return "[地图编辑器] 附近 20m 内没有可删除的建筑。", []
                nid = near.npc_id
            elif target.isdigit():
                nid = int(target)
            else:
                return "[地图编辑器] 用法: /ed del <npc_id|near>", []
            self._push_undo(world)
            frames = world.editor_delete_npc(nid)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            saved_tip = ""
            if self.auto_save:
                self._save_world(world)
                saved_tip = " [已自动保存]"
            return f"[地图编辑器] 已删除实体 #{nid}{saved_tip}", frames

        if sub == "clear":
            self._push_undo(world)
            count, frames = world.editor_clear_all()
            saved_tip = ""
            if self.auto_save:
                self._save_world(world)
                saved_tip = " [已自动保存]"
            return (
                f"[地图编辑器] 已清空当前地图全部 {count} 个动态建筑/资源点，可重新 /ed 放 后 /ed 保存（或 /ed 撤销 恢复）。{saved_tip}",
                frames,
            )

        if sub == "undo":
            stack = self._undo_stacks.get(map_key)
            if not stack:
                return "[地图编辑器] 当前地图没有可撤销的操作。", []
            snap = stack.pop()
            frames = world.editor_restore_snapshot(snap)
            if self.auto_save:
                self._save_world(world)
            return f"[地图编辑器] 已撤销上一步，恢复实体数={len(world.npcs)}", frames

        if sub == "save":
            saved = self._save_world(world)
            return f"[地图编辑器] 已保存 {len(world.npcs)} 个实体至 {saved.name}", []

        if sub == "reload":
            frames = world.reload_from_layout(self.store)
            return f"[地图编辑器] 已从磁盘重载布局，当前实体数={len(world.npcs)}", frames

        return f"[地图编辑器] 未知子命令 {sub}，请输入 /ed 帮助 查看用法。", []
