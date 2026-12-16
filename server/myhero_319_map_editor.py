"""3.19 P5 Admin-Only Per-Map Dynamic Layout Store & Live In-Game Map Editor.

Allows whitelisted administrators to clear, place, move, delete, inspect, and
persist dynamic buildings/towers/portals/trees/ores per map into
`data/maps_319/<osm_stem>_id<map_id>.json`, immediately broadcasting live
3.19 `04/05`, `04/06`, and `04/22` packets to players in the room.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import json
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
    "princess": {"kind": "princess",        "base_id": 13000, "hp": 1000},
    "portal":   {"kind": "portal",          "base_id": 17014, "hp": 9999},
    "spring":   {"kind": "spring",          "base_id": 17005, "hp": 9999},
    "tree":     {"kind": "tree",            "base_id": 20000, "hp": 60},
    "ore":      {"kind": "ore",             "base_id": 20002, "hp": 80},
    "gold":     {"kind": "gold",            "base_id": 16008, "hp": 100},
    "box":      {"kind": "box",             "base_id": 16007, "hp": 100},
    "monster":  {"kind": "monster",         "base_id": 40106, "hp": 200},
    "boss":     {"kind": "monster",         "base_id": 40141, "hp": 1200},
}

DEFAULT_ADMIN_ACCOUNTS = frozenset({"admin", "986036734"})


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
                "dynamic_entities": "[重构版自定] 管理员使用局内地图编辑器 (/ed) 现场摆放并导出的坐标",
            },
            "camp_anchors": camp_anchors or {},
            "entities": [e.to_dict() for e in entities],
        }
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)
        return p


class AdminMapEditor319:
    """Admin-whitelisted in-game `/ed` command processor for live map editing."""

    def __init__(
        self,
        layout_store: MapLayoutStore319 | None = None,
        admin_accounts: set[str] | frozenset[str] | None = None,
    ):
        self.store = layout_store or MapLayoutStore319()
        self.admins = {a.casefold() for a in (admin_accounts if admin_accounts is not None else DEFAULT_ADMIN_ACCOUNTS)}

    def is_admin(self, account: str | None) -> bool:
        return bool(account and account.casefold() in self.admins)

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
            return "[地图编辑器] 权限不足：仅管理员账号可使用 /ed 命令。", []
        if world is None:
            return "[地图编辑器] 请先进入战局地图后再使用 /ed 命令。", []
        parts = text.strip().split()
        if len(parts) < 2 or parts[1].lower() in ("help", "?"):
            return (
                "[地图编辑器] 用法: /ed list | /ed place <worker|bomb|fire|ice|priest|dark|archer|gunner|warrior|knight|tower|portal|tree|ore|princess> [camp 0/1/2] [x] [z]"
                " | /ed move <id> [x] [z] | /ed del <id> | /ed clear | /ed save | /ed reload",
                [],
            )
        sub = parts[1].lower()
        px, py, pz = player_pos if player_pos else (0.0, 10.0, 0.0)

        if sub == "list":
            summary = ", ".join(
                f"#{e.npc_id}:{e.kind}(base={e.base_id},c={e.camp},x={e.x:.1f},z={e.z:.1f})"
                for e in world.npcs.values()
            )
            return f"[地图编辑器] map={world.map_id} 实体数={len(world.npcs)}: {summary or '空'}", []

        if sub == "place":
            if len(parts) < 3:
                return "[地图编辑器] 请指定类型，如 /ed place tower 0", []
            kind_key = parts[2].lower()
            preset = ENTITY_PRESETS.get(kind_key)
            if preset is None:
                if kind_key.isdigit():
                    preset = {"kind": "custom", "base_id": int(kind_key), "hp": 500}
                else:
                    return f"[地图编辑器] 未知类型 {kind_key}，支持: {', '.join(sorted(ENTITY_PRESETS))}", []
            camp = int(parts[3]) if len(parts) >= 4 and parts[3].lstrip("-").isdigit() else 0
            x = float(parts[4]) if len(parts) >= 5 else px
            z = float(parts[5]) if len(parts) >= 6 else pz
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
            return f"[地图编辑器] 已放置 #{npc.npc_id} {npc.kind}(base={npc.base_id}, camp={camp}) @ ({x:.1f}, {z:.1f})", frames

        if sub == "move":
            if len(parts) < 3 or not parts[2].isdigit():
                return "[地图编辑器] 用法: /ed move <npc_id> [x] [z]", []
            nid = int(parts[2])
            x = float(parts[3]) if len(parts) >= 4 else px
            z = float(parts[4]) if len(parts) >= 5 else pz
            frames = world.editor_move_npc(nid, x, py, z)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            return f"[地图编辑器] 已移动 #{nid} -> ({x:.1f}, {z:.1f})", frames

        if sub == "del":
            if len(parts) < 3 or not parts[2].isdigit():
                return "[地图编辑器] 用法: /ed del <npc_id>", []
            nid = int(parts[2])
            frames = world.editor_delete_npc(nid)
            if not frames:
                return f"[地图编辑器] 未找到实体 #{nid}", []
            return f"[地图编辑器] 已删除实体 #{nid}", frames

        if sub == "clear":
            count, frames = world.editor_clear_all()
            return f"[地图编辑器] 已清空当前地图全部 {count} 个动态建筑/资源点，可按记忆重新 /ed place 后 /ed save。", frames

        if sub == "save":
            specs = [
                MapEntitySpec(
                    id=e.npc_id, kind=e.kind, base_id=e.base_id, camp=e.camp,
                    x=round(e.x, 3), y=round(e.y, 3), z=round(e.z, 3),
                    hp=e.max_hp, weapon_item_id=e.weapon_item_id, pair_id=e.pair_id,
                )
                for e in world.npcs.values()
            ]
            saved = self.store.save(
                world.map_id, world.map_name, world.osm_file, world.mode_type,
                specs, camp_anchors=world.camp_anchors,
            )
            return f"[地图编辑器] 已保存 {len(specs)} 个实体至 {saved.name}", []

        if sub == "reload":
            frames = world.reload_from_layout(self.store)
            return f"[地图编辑器] 已从磁盘重载布局，当前实体数={len(world.npcs)}", frames

        return f"[地图编辑器] 未知子命令 {sub}，请输入 /ed help 查看用法。", []
