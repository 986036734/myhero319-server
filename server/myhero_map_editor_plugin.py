"""Standalone Minecraft-style in-game Map Building Editor Plugin for MyHero.

Lets players clear incorrect map layouts and restore every building, watchtower,
resource node, gate, bridge, spring, portal, and princess prison/throne anchor
LIVE inside the running original client — either via in-game chat commands
(``/edit``, ``/p 战士 1``, ``/rot 90``, ``/mirror``, ``/undo``, ``/del``,
``/clear``, ``/tp x z``, ``/prison 1``, ``/throne 1``, ``/save``) or via a
built-in standalone local web control panel (default ``http://127.0.0.1:18082``).

Never modifies client archives or legacy test layout fixtures. All user edits
are atomically persisted to a dedicated custom layout JSON file.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

try:
    from server.myhero_battle_world import (
        CAMP_FREE_RESOURCE_BASE_IDS,
        BattleWorldLayout,
        WorldNpc,
    )
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_respawn_codec import FreshUserPosFrame
    from server.myhero_scene_npc_codec import get_npc_base, require_npc_base
except ModuleNotFoundError:
    from myhero_battle_world import (
        CAMP_FREE_RESOURCE_BASE_IDS,
        BattleWorldLayout,
        WorldNpc,
    )
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_respawn_codec import FreshUserPosFrame
    from myhero_scene_npc_codec import get_npc_base, require_npc_base


DEFAULT_WIRE_FIELDS: tuple[int | float, ...] = (0, 0.0, 0, 0, 0)
EDITOR_INSTANCE_ID_BASE = 0x61000000


@dataclass(frozen=True)
class PaletteEntry:
    base_id: int
    name: str
    category: str
    kind: str
    default_camp: int  # 0=neutral, 1=use player camp
    default_hp: int
    aliases: tuple[str, ...]
    color: str = "#60a5fa"


EDITOR_PALETTE: tuple[PaletteEntry, ...] = (
    # --- 职业建筑 (11000..11009) ---
    PaletteEntry(11000, "工人建筑", "职业", "profession_building", 1, 100, ("工人", "工人房", "采集", "采集者", "伐木"), "#f59e0b"),
    PaletteEntry(11001, "投弹手建筑", "职业", "profession_building", 1, 100, ("投弹", "炸弹", "炸弹房", "爆破", "爆破专家"), "#f97316"),
    PaletteEntry(11002, "火法建筑", "职业", "profession_building", 1, 100, ("火法", "法师", "法师房", "大元素师"), "#ef4444"),
    PaletteEntry(11003, "冰法建筑", "职业", "profession_building", 1, 100, ("冰法", "冰法房", "法师2"), "#38bdf8"),
    PaletteEntry(11004, "牧师建筑", "职业", "profession_building", 1, 100, ("牧师", "牧师房", "治疗"), "#a3e635"),
    PaletteEntry(11005, "祭祀建筑", "职业", "profession_building", 1, 100, ("祭祀", "暗牧", "黑暗祭司", "牧师2"), "#a855f7"),
    PaletteEntry(11006, "弓箭手建筑", "职业", "profession_building", 1, 100, ("弓箭", "弓箭手", "弓手", "猎杀", "猎杀者"), "#22c55e"),
    PaletteEntry(11007, "火枪手建筑", "职业", "profession_building", 1, 100, ("火枪", "火枪手", "弓箭2"), "#14b8a6"),
    PaletteEntry(11008, "战士建筑", "职业", "profession_building", 1, 100, ("战士", "战士房", "守卫", "守卫者"), "#3b82f6"),
    PaletteEntry(11009, "骑士建筑", "职业", "profession_building", 1, 100, ("骑士", "骑士房", "战士2"), "#6366f1"),
    # --- 哨塔与防御 (12000..12002) ---
    PaletteEntry(12000, "塔哨", "哨塔", "watchtower", 0, 100, ("哨塔", "塔哨", "塔"), "#eab308"),
    PaletteEntry(12001, "碉堡", "哨塔", "watchtower", 1, 150, ("碉堡",), "#ca8a04"),
    PaletteEntry(12002, "无阵营塔哨", "哨塔", "watchtower", 0, 100, ("中立塔", "中立哨塔", "无阵营塔哨"), "#facc15"),
    # --- 资源节点 (20000..20008, 恒为中立 camp=0) ---
    PaletteEntry(20000, "树木", "资源", "tree", 0, 100, ("树", "树木", "木头"), "#16a34a"),
    PaletteEntry(20002, "矿堆(大)", "资源", "ore", 0, 100, ("矿", "矿石", "矿堆", "大矿", "矿堆1"), "#64748b"),
    PaletteEntry(20003, "矿堆(中)", "资源", "ore", 0, 100, ("中矿", "矿堆2"), "#94a3b8"),
    PaletteEntry(20004, "矿堆(小)", "资源", "ore", 0, 100, ("小矿", "矿堆3"), "#cbd5e1"),
    PaletteEntry(20006, "椰子树", "资源", "tree", 0, 100, ("椰子树", "椰树"), "#15803d"),
    PaletteEntry(20008, "蘑菇树", "资源", "tree", 0, 100, ("蘑菇树", "大树"), "#d946ef"),
    # --- 城防与机关 (17000..18004) ---
    PaletteEntry(17000, "小弹簧垫", "机关", "spring", 0, 100, ("小弹簧", "小弹簧垫"), "#06b6d4"),
    PaletteEntry(17004, "大弹簧垫", "机关", "spring", 0, 100, ("大弹簧", "弹簧", "大弹簧垫"), "#0891b2"),
    PaletteEntry(18004, "中立弹簧", "机关", "spring", 0, 100, ("中立弹簧",), "#22d3ee"),
    PaletteEntry(17018, "蘑菇弹簧", "机关", "spring", 0, 100, ("蘑菇弹簧",), "#e879f9"),
    PaletteEntry(17014, "传送门", "机关", "portal", 0, 100, ("传送门", "传送"), "#8b5cf6"),
    PaletteEntry(17007, "城堡左大门", "机关", "gate", 1, 300, ("左大门", "左门", "城堡左大门"), "#78716c"),
    PaletteEntry(17008, "城堡右大门", "机关", "gate", 1, 300, ("右大门", "右门", "城堡右大门"), "#78716c"),
    PaletteEntry(17009, "透明城堡左大门", "机关", "gate", 1, 100, ("左门虚影", "透明左大门"), "#a8a29e"),
    PaletteEntry(17010, "透明城堡右大门", "机关", "gate", 1, 100, ("右门虚影", "透明右大门"), "#a8a29e"),
    PaletteEntry(18000, "伸缩桥", "机关", "bridge", 1, 100, ("伸缩桥", "桥"), "#b45309"),
    PaletteEntry(18002, "伸缩桥(未建)", "机关", "bridge", 1, 100, ("桥虚影", "未建桥"), "#d97706"),
    PaletteEntry(17002, "梯子", "机关", "ladder", 0, 100, ("梯子",), "#92400e"),
    PaletteEntry(17003, "透明梯子", "机关", "ladder", 0, 100, ("梯子虚影", "透明梯子"), "#b45309"),
    PaletteEntry(17011, "井", "机关", "portal", 0, 100, ("井", "密道"), "#475569"),
    PaletteEntry(17012, "井盖", "机关", "well_cover", 0, 100, ("井盖",), "#64748b"),
    PaletteEntry(17016, "火焰建筑", "机关", "fire", 0, 100, ("火", "火盆", "火焰", "火焰建筑"), "#dc2626"),
    PaletteEntry(17017, "竞技场火焰石", "机关", "fire", 0, 100, ("火焰石",), "#b91c1c"),
    PaletteEntry(17019, "公主笼子", "机关", "cage", 1, 200, ("牢笼", "笼子", "公主笼子"), "#ec4899"),
    PaletteEntry(18003, "浮动石块", "机关", "stone", 0, 100, ("浮石", "浮动石块"), "#94a3b8"),
    # --- 地牢 / 障碍 / 道具 (14000..19004) ---
    PaletteEntry(14000, "迷雾地牢", "特殊", "dungeon", 1, 100, ("迷雾地牢", "地牢"), "#f43f5e"),
    PaletteEntry(14001, "水晶地牢", "特殊", "dungeon", 1, 100, ("水晶地牢",), "#0ea5e9"),
    PaletteEntry(14002, "黄金地牢", "特殊", "dungeon", 1, 100, ("黄金地牢",), "#eab308"),
    PaletteEntry(14003, "龙骨地牢", "特殊", "dungeon", 1, 100, ("龙骨地牢",), "#d6d3d1"),
    PaletteEntry(14004, "蘑菇地牢", "特殊", "dungeon", 1, 100, ("蘑菇地牢",), "#d946ef"),
    PaletteEntry(16000, "蛋糕", "特殊", "cake", 0, 100, ("蛋糕",), "#fb7185"),
    PaletteEntry(16001, "大炸弹", "特殊", "bomb", 0, 80, ("大炸弹",), "#ef4444"),
    PaletteEntry(16002, "超级炸弹", "特殊", "bomb", 0, 120, ("超级炸弹",), "#b91c1c"),
    PaletteEntry(16007, "宝箱", "特殊", "box", 0, 100, ("宝箱",), "#fbbf24"),
    PaletteEntry(19001, "木栅栏", "特殊", "obstacle", 0, 100, ("木栅栏", "栅栏", "障碍1"), "#92400e"),
    PaletteEntry(19002, "大石块", "特殊", "obstacle", 0, 120, ("大石块", "障碍2"), "#64748b"),
    PaletteEntry(19003, "小石块", "特殊", "obstacle", 0, 80, ("小石块", "障碍3"), "#94a3b8"),
    PaletteEntry(19004, "蘑菇城挡路石", "特殊", "obstacle", 0, 120, ("挡路石", "障碍4"), "#a855f7"),
)

_PALETTE_BY_ID: dict[int, PaletteEntry] = {e.base_id: e for e in EDITOR_PALETTE}
_ALIAS_MAP: dict[str, PaletteEntry] = {}
for _entry in EDITOR_PALETTE:
    _ALIAS_MAP[_entry.name.lower()] = _entry
    for _al in _entry.aliases:
        _ALIAS_MAP[_al.lower()] = _entry


def resolve_palette_entry(token: str) -> PaletteEntry:
    """Resolve a building alias, exact Chinese name, or raw numeric NpcBase ID."""
    key = token.strip()
    if not key:
        raise ValueError("请指定建筑名称或 ID，例如 /p 战士 1 或 /p 11008 1")
    low = key.lower()
    if low in _ALIAS_MAP:
        return _ALIAS_MAP[low]
    if key.isdigit():
        bid = int(key)
        if bid in _PALETTE_BY_ID:
            return _PALETTE_BY_ID[bid]
        row = require_npc_base(bid)
        kind = "tree" if bid in (20000, 20006, 20008) else (
            "ore" if bid in (20002, 20003, 20004) else (
                "watchtower" if bid in (12000, 12001, 12002) else (
                    "profession_building" if 11000 <= bid <= 11009 else "npc"
                )
            )
        )
        default_camp = 0 if bid in CAMP_FREE_RESOURCE_BASE_IDS else 1
        return PaletteEntry(bid, getattr(row, "name", f"NPC_{bid}"), "自定义", kind, default_camp, 100, ())
    # Substring fallback match on Chinese names
    matches = [e for e in EDITOR_PALETTE if low in e.name.lower()]
    if len(matches) == 1:
        return matches[0]
    raise ValueError(f"未找到建筑 '{token}'，输入 /list 查看可用建筑列表")


def canonical_map_key(map_id: int) -> str:
    """Share custom layout between miwusenlin map_id 1 and 501."""
    return "1" if int(map_id) in (1, 501) else str(int(map_id))


class CustomMapLayoutStore:
    """Thread-safe atomic JSON store for user-edited map layouts."""

    def __init__(self, path: str | Path, *, clear_all_defaults: bool = True) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.clear_all_defaults = bool(clear_all_defaults)
        self._data: dict[str, Any] = {
            "schema_version": 1,
            "clear_all_defaults": self.clear_all_defaults,
            "maps": {},
        }
        self.reload()

    def reload(self) -> None:
        with self._lock:
            if self.path.exists():
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self.clear_all_defaults = bool(raw.get("clear_all_defaults", True))
                    maps = raw.get("maps", {})
                    self._data = {
                        "schema_version": 1,
                        "clear_all_defaults": self.clear_all_defaults,
                        "maps": maps if isinstance(maps, dict) else {},
                    }

    def _atomic_write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def has_custom_map(self, map_id: int) -> bool:
        with self._lock:
            return canonical_map_key(map_id) in self._data.get("maps", {})

    def load_layout_for_map(
        self,
        map_id: int,
        collision_sha256: str = "",
        *,
        fallback_layout: BattleWorldLayout | None = None,
    ) -> BattleWorldLayout | None:
        """Return a ``BattleWorldLayout`` for ``map_id`` from the custom store."""
        with self._lock:
            key = canonical_map_key(map_id)
            maps = self._data.get("maps", {})
            entry = maps.get(key)
            if entry is None:
                if not self.clear_all_defaults:
                    return fallback_layout
                return BattleWorldLayout(
                    map_id=int(map_id),
                    objects=(),
                    policy="EMPTY_CUSTOM_MAP_LAYOUT",
                    source_sha256=collision_sha256 or hashlib.sha256(b"empty").hexdigest(),
                )
            objects: list[WorldNpc] = []
            seen: set[int] = set()
            for item in entry.get("objects", []):
                if not isinstance(item, dict):
                    continue
                iid = int(item["instance_id"])
                if iid in seen:
                    continue
                bid = int(item["base_npc_id"])
                if get_npc_base(bid) is None:
                    continue
                camp = int(item.get("camp", 0))
                if bid in CAMP_FREE_RESOURCE_BASE_IDS:
                    camp = 0
                elif camp not in (0, 1, 2):
                    camp = 0
                pos_raw = item.get("position", [0.0, 0.0, 0.0])
                pos = (float(pos_raw[0]), float(pos_raw[1]), float(pos_raw[2]))
                yaw = float(item.get("yaw", 0.0))
                hp = int(item.get("initial_hp", 100))
                kind = str(item.get("kind", "npc"))
                npc = WorldNpc(
                    instance_id=iid,
                    base_id=bid,
                    camp=camp,
                    position=pos,
                    wire_values=(0, 0.0, 0, hp, hp),
                    yaw=yaw,
                    kind=kind,
                    initial_hp=hp,
                )
                npc.spawn_frame()
                seen.add(iid)
                objects.append(npc)
            policy = "CUSTOM_MAP_EDITOR_LAYOUT" if objects else "EMPTY_CUSTOM_MAP_LAYOUT"
            sha = hashlib.sha256(
                json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            return BattleWorldLayout(int(map_id), tuple(objects), policy, sha)

    def get_anchors(self, map_id: int) -> dict[str, dict[int, tuple[float, float, float]]]:
        with self._lock:
            entry = self._data.get("maps", {}).get(canonical_map_key(map_id), {})
            result: dict[str, dict[int, tuple[float, float, float]]] = {"prisons": {}, "thrones": {}}
            for field in ("prisons", "thrones"):
                raw_map = entry.get(field, {})
                if isinstance(raw_map, dict):
                    for k, v in raw_map.items():
                        try:
                            c = int(k)
                            if c in (1, 2) and isinstance(v, list) and len(v) == 3:
                                result[field][c] = (float(v[0]), float(v[1]), float(v[2]))
                        except (TypeError, ValueError):
                            continue
            return result

    def save_map_state(
        self,
        map_id: int,
        objects: tuple[WorldNpc, ...] | list[WorldNpc],
        *,
        prisons: dict[int, tuple[float, float, float]] | None = None,
        thrones: dict[int, tuple[float, float, float]] | None = None,
    ) -> int:
        """Persist current map objects and optional princess anchors atomically."""
        with self._lock:
            key = canonical_map_key(map_id)
            prev = self._data.setdefault("maps", {}).get(key, {})
            serialized = []
            for obj in objects:
                yaw = _npc_yaw(obj)
                hp = int(obj.initial_hp if obj.initial_hp is not None else 100)
                serialized.append({
                    "instance_id": int(obj.instance_id),
                    "base_npc_id": int(obj.base_id),
                    "camp": 0 if obj.base_id in CAMP_FREE_RESOURCE_BASE_IDS else int(obj.camp),
                    "position": [round(float(obj.position[0]), 3), round(float(obj.position[1]), 3), round(float(obj.position[2]), 3)],
                    "yaw": round(yaw, 4),
                    "kind": str(obj.kind),
                    "initial_hp": hp,
                })
            entry: dict[str, Any] = {
                "map_id": int(key),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "objects": serialized,
            }
            if prisons:
                entry["prisons"] = {str(k): [round(float(c), 3) for c in v] for k, v in prisons.items() if k in (1, 2)}
            elif "prisons" in prev:
                entry["prisons"] = prev["prisons"]
            if thrones:
                entry["thrones"] = {str(k): [round(float(c), 3) for c in v] for k, v in thrones.items() if k in (1, 2)}
            elif "thrones" in prev:
                entry["thrones"] = prev["thrones"]
            self._data["maps"][key] = entry
            self._atomic_write()
            return len(serialized)


def _npc_yaw(npc: WorldNpc) -> float:
    return float(npc.yaw or 0.0)


def _facing_to_yaw(fx: float, fz: float) -> float:
    return math.atan2(float(fx), float(fz))


def _normalize_yaw(rad: float) -> float:
    if not math.isfinite(rad):
        raise ValueError("yaw must be finite")
    rad = math.remainder(rad, math.tau)
    return math.pi if rad == -math.pi else rad


class MapEditorPlugin:
    """Standalone in-game & Web-UI Minecraft-style map building editor."""

    def __init__(
        self,
        store: CustomMapLayoutStore,
        *,
        web_port: int | None = None,
        web_host: str = "127.0.0.1",
        active_battle_provider: Callable[[], list[tuple[Any, Any]]] | None = None,
        broadcast_callback: Callable[[Any, list[bytes]], None] | None = None,
    ) -> None:
        self.store = store
        self.web_port = web_port
        self.web_host = web_host
        self._active_battle_provider = active_battle_provider
        self._broadcast_callback = broadcast_callback
        self._lock = threading.RLock()
        self._mirror_by_char: dict[int, bool] = {}
        self._undo_stack: dict[int, list[tuple[int, ...]]] = {}  # battle_id -> list of placed instance_id tuples
        self._next_id = EDITOR_INSTANCE_ID_BASE
        self._httpd: ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None

    def _alloc_instance_id(self, battle: Any) -> int:
        used = {o.instance_id for o in battle.world_layout.objects} if battle.world_layout is not None else set()
        if battle.construction is not None:
            used.update(battle.construction.nodes.keys())
        if battle.harvest is not None:
            used.update(battle.harvest.nodes.keys())
        while True:
            self._next_id += 1
            if self._next_id not in used:
                return self._next_id

    def apply_saved_anchors(self, battle: Any) -> None:
        """Apply persisted prison/throne overrides onto a freshly constructed PrincessRuntime."""
        if battle.special is None or getattr(battle, "mode_type", 0) != 1:
            return
        anchors = self.store.get_anchors(battle.map_id)
        prisons = anchors.get("prisons", {})
        thrones = anchors.get("thrones", {})
        if not prisons and not thrones:
            return
        now = battle.now_ms()
        for c, pos in prisons.items():
            battle.special.relocate_anchor("prison", c, pos, now)
        for c, pos in thrones.items():
            battle.special.relocate_anchor("throne", c, pos, now)

    def _sys(self, text: str) -> bytes:
        return ChatSystemMessage(text).encode()

    def _snap_pos(self, battle: Any, x: float, z: float, ref_y: float) -> tuple[float, float, float]:
        y = ref_y
        if battle.ground is not None:
            hy = battle.ground.height_at(x, z, ref_y, vertical_window=60.0)
            if hy is not None:
                y = float(hy) - float(getattr(battle.ground, "offset", 0.0))
        return (round(float(x), 3), round(float(y), 3), round(float(z), 3))

    def place_building(
        self,
        battle: Any,
        token: str,
        *,
        camp: int | None = None,
        yaw_deg: float | None = None,
        forward_dist: float = 0.0,
        mirror: bool | None = None,
        explicit_xz: tuple[float, float] | None = None,
    ) -> tuple[list[WorldNpc], list[bytes], str]:
        """Place a building live in ``battle`` at player position (+ optional forward offset) or explicit XZ."""
        with self._lock:
            entry = resolve_palette_entry(token)
            now = battle.now_ms()
            pos = battle.main_position_at(now)
            fx, fz = battle.main_facing_xz()
            if explicit_xz is not None:
                tx, tz = float(explicit_xz[0]), float(explicit_xz[1])
            else:
                tx = float(pos[0]) + fx * float(forward_dist)
                tz = float(pos[2]) + fz * float(forward_dist)
            snapped = self._snap_pos(battle, tx, tz, float(pos[1]))
            if yaw_deg is None:
                yaw_rad = _normalize_yaw(_facing_to_yaw(fx, fz))
            else:
                yaw_rad = _normalize_yaw(math.radians(float(yaw_deg)))

            if entry.base_id in CAMP_FREE_RESOURCE_BASE_IDS:
                eff_camp = 0
            elif camp is not None:
                if camp not in (0, 1, 2):
                    raise ValueError("阵营必须为 0(中立) / 1(蓝方) / 2(红方)")
                eff_camp = int(camp)
            else:
                eff_camp = int(battle.camp) if entry.default_camp == 1 else 0

            placed: list[WorldNpc] = []
            frames: list[bytes] = []

            def _spawn_one(p_xyz: tuple[float, float, float], p_camp: int, p_yaw: float) -> WorldNpc:
                iid = self._alloc_instance_id(battle)
                npc = WorldNpc(
                    instance_id=iid,
                    base_id=entry.base_id,
                    camp=p_camp,
                    position=p_xyz,
                    wire_values=(0, 0.0, 0, entry.default_hp, entry.default_hp),
                    yaw=p_yaw,
                    kind=entry.kind,
                    initial_hp=entry.default_hp,
                )
                frames.extend(battle.add_live_world_npc(npc))
                placed.append(npc)
                return npc

            first = _spawn_one(snapped, eff_camp, yaw_rad)
            use_mirror = self._mirror_by_char.get(battle.character.char_id, False) if mirror is None else bool(mirror)
            if use_mirror and abs(snapped[0]) >= 0.5:
                m_camp = (3 - eff_camp) if eff_camp in (1, 2) else 0
                m_pos = self._snap_pos(battle, -snapped[0], snapped[2], float(pos[1]))
                m_yaw = _normalize_yaw(-yaw_rad)  # Mirror X only: (sin(yaw), cos(yaw)).
                _spawn_one(m_pos, m_camp, m_yaw)

            self._undo_stack.setdefault(id(battle), []).append(tuple(n.instance_id for n in placed))
            camp_lbl = {0: "中立", 1: "蓝方", 2: "红方"}[eff_camp]
            deg = round(math.degrees(yaw_rad))
            if len(placed) == 2:
                msg = f"[建造] 已对称放置 {entry.name}({entry.base_id}) {camp_lbl} @ ({first.position[0]:.1f}, {first.position[2]:.1f}) 朝向{deg}° (+镜像)"
            else:
                msg = f"[建造] 已放置 {entry.name}({entry.base_id}) {camp_lbl} @ ({first.position[0]:.1f}, {first.position[2]:.1f}) 朝向{deg}° (ID={first.instance_id})"
            return placed, frames, msg

    def rotate_building(self, battle: Any, yaw_deg: float, *, instance_id: int | None = None, delta: bool = False) -> tuple[list[bytes], str]:
        """Rotate last placed or specified building live (removes and respawns at new yaw)."""
        with self._lock:
            objs = battle.world_layout.objects if battle.world_layout is not None else ()
            target: WorldNpc | None = None
            if instance_id is not None:
                target = next((o for o in objs if o.instance_id == int(instance_id)), None)
            else:
                stack = self._undo_stack.get(id(battle), [])
                if stack:
                    last_id = stack[-1][0]
                    target = next((o for o in objs if o.instance_id == last_id), None)
                if target is None and objs:
                    pos = battle.main_position_at(battle.now_ms())
                    target = min(objs, key=lambda o: math.hypot(o.position[0] - pos[0], o.position[2] - pos[2]))
            if target is None:
                raise ValueError("当前地图没有可旋转的建筑")
            cur_rad = _npc_yaw(target)
            new_rad = _normalize_yaw(cur_rad + math.radians(yaw_deg) if delta else math.radians(yaw_deg))
            frames = battle.remove_live_world_npc(target.instance_id)
            updated = replace(target, yaw=new_rad)
            frames.extend(battle.add_live_world_npc(updated))
            deg = round(math.degrees(new_rad))
            return frames, f"[建造] 已旋转建筑 ID={target.instance_id}({target.base_id}) 至 {deg}°"

    def move_last_building(self, battle: Any) -> tuple[list[bytes], str]:
        """Move last placed building to the player's current position and facing."""
        with self._lock:
            objs = battle.world_layout.objects if battle.world_layout is not None else ()
            stack = self._undo_stack.get(id(battle), [])
            target = None
            if stack:
                target = next((o for o in objs if o.instance_id == stack[-1][0]), None)
            if target is None:
                raise ValueError("没有最近放置的建筑可移动")
            now = battle.now_ms()
            pos = battle.main_position_at(now)
            fx, fz = battle.main_facing_xz()
            snapped = self._snap_pos(battle, pos[0], pos[2], pos[1])
            yaw_rad = _normalize_yaw(_facing_to_yaw(fx, fz))
            frames = battle.remove_live_world_npc(target.instance_id)
            updated = replace(target, position=snapped, yaw=yaw_rad)
            frames.extend(battle.add_live_world_npc(updated))
            return frames, f"[建造] 已将建筑 ID={target.instance_id} 移动到 ({snapped[0]:.1f}, {snapped[2]:.1f})"

    def undo(self, battle: Any) -> tuple[list[bytes], str]:
        with self._lock:
            stack = self._undo_stack.get(id(battle), [])
            while stack:
                batch = stack.pop()
                frames: list[bytes] = []
                removed = 0
                objs = {o.instance_id for o in battle.world_layout.objects} if battle.world_layout is not None else set()
                for iid in batch:
                    if iid in objs:
                        frames.extend(battle.remove_live_world_npc(iid))
                        removed += 1
                if removed:
                    return frames, f"[建造] 已撤销最近一次放置（移除 {removed} 个建筑）"
            raise ValueError("没有可撤销的放置记录")

    def delete_building(self, battle: Any, *, instance_id: int | None = None, max_dist: float = 12.0) -> tuple[list[bytes], str]:
        with self._lock:
            objs = battle.world_layout.objects if battle.world_layout is not None else ()
            if not objs:
                raise ValueError("当前地图没有任何建筑")
            target: WorldNpc | None = None
            if instance_id is not None:
                target = next((o for o in objs if o.instance_id == int(instance_id)), None)
                if target is None:
                    raise ValueError(f"未找到建筑 ID={instance_id}")
            else:
                pos = battle.main_position_at(battle.now_ms())
                nearest = min(objs, key=lambda o: math.hypot(o.position[0] - pos[0], o.position[2] - pos[2]))
                dist = math.hypot(nearest.position[0] - pos[0], nearest.position[2] - pos[2])
                if dist > float(max_dist):
                    raise ValueError(f"附近 {max_dist:.0f}m 内没有建筑（最近的在 {dist:.1f}m 处）")
                target = nearest
            frames = battle.remove_live_world_npc(target.instance_id)
            entry = _PALETTE_BY_ID.get(target.base_id)
            name = entry.name if entry else str(target.base_id)
            return frames, f"[建造] 已删除 {name}({target.base_id}) ID={target.instance_id}"

    def clear_map(self, battle: Any) -> tuple[list[bytes], str]:
        with self._lock:
            objs = tuple(battle.world_layout.objects) if battle.world_layout is not None else ()
            frames: list[bytes] = []
            for obj in objs:
                frames.extend(battle.remove_live_world_npc(obj.instance_id))
            self._undo_stack.pop(id(battle), None)
            return frames, f"[建造] 已清空当前地图全部 {len(objs)} 个建筑（记得 /save 保存）"

    def teleport(self, battle: Any, x: float, z: float) -> tuple[list[bytes], str]:
        if not (math.isfinite(x) and math.isfinite(z)) or abs(x) > 500 or abs(z) > 500:
            raise ValueError("传送坐标超出有效范围 (-500..500)")
        now = battle.now_ms()
        cur = battle.main_position_at(now)
        y = float(cur[1])
        if battle.ground is not None:
            hy = battle.ground.height_at(x, z, cur[1], vertical_window=80.0)
            if hy is not None:
                y = float(hy)
        battle.main_position = (float(x), float(y), float(z))
        battle.main_motion = None
        frames = [FreshUserPosFrame(battle.character.char_id, float(x), float(z)).encode()]
        return frames, f"[建造] 已传送到 ({x:.1f}, {y:.1f}, {z:.1f})"

    def set_princess_anchor(self, battle: Any, anchor_kind: str, camp: int) -> tuple[list[bytes], str]:
        if battle.special is None or getattr(battle, "mode_type", 0) != 1:
            raise ValueError("当前地图不是拯救公主模式，无法设置牢房/王座")
        now = battle.now_ms()
        pos = battle.main_position_at(now)
        frames = battle.special.relocate_anchor(anchor_kind, int(camp), pos, now)
        lbl = "牢房" if anchor_kind == "prison" else "王座"
        camp_lbl = "蓝方" if int(camp) == 1 else "红方"
        return frames, f"[建造] 已将{camp_lbl}{lbl}设置到 ({pos[0]:.1f}, {pos[1]:.1f}, {pos[2]:.1f})（记得 /save 保存）"

    def save_battle(self, battle: Any) -> str:
        with self._lock:
            objs = battle.world_layout.objects if battle.world_layout is not None else ()
            prisons = getattr(battle.special, "prisons", None) if getattr(battle, "mode_type", 0) == 1 else None
            thrones = getattr(battle.special, "thrones", None) if getattr(battle, "mode_type", 0) == 1 else None
            count = self.store.save_map_state(battle.map_id, objs, prisons=prisons, thrones=thrones)
            return f"[建造] 已保存地图 {battle.map_id} 共 {count} 个建筑到 {self.store.path.name}！"

    def handle_chat_command(self, battle: Any, text: str) -> tuple[list[bytes], list[bytes]] | None:
        """Parse an in-game ``/...`` map editor chat command.

        Returns ``None`` if ``text`` is not a map-editor command.
        Otherwise returns ``(world_frames_to_broadcast, self_only_chat_frames)``.
        """
        raw = text.strip()
        if not raw.startswith("/") and not raw.startswith("／"):
            return None
        parts = raw[1:].strip().split()
        if not parts:
            return None
        cmd = parts[0].lower()
        args = parts[1:]

        known = {
            "edit", "build", "help", "list", "p", "place", "put", "放",
            "rot", "r", "move", "mirror", "undo", "z", "del", "rm", "clear",
            "pos", "tp", "prison", "throne", "save",
        }
        if cmd not in known:
            return None

        try:
            if cmd in ("edit", "build", "help"):
                pos = battle.main_position_at(battle.now_ms())
                fx, fz = battle.main_facing_xz()
                deg = round(math.degrees(_facing_to_yaw(fx, fz)))
                url = f"http://{self.web_host}:{self.web_port}" if self.web_port else "未开启"
                count = len(battle.world_layout.objects) if battle.world_layout is not None else 0
                mirror_s = "开" if self._mirror_by_char.get(battle.character.char_id, False) else "关"
                return [], [
                    self._sys(f"[地图建造插件] 地图={battle.map_id} 建筑={count} 对称镜像={mirror_s} 坐标=({pos[0]:.1f},{pos[2]:.1f}) 朝向={deg}°"),
                    self._sys("指令: /p 建筑名 [阵营0/1/2] [角度] [前方距离] | /rot 角度 | /move | /mirror | /undo | /del | /clear | /tp x z | /save"),
                    self._sys(f"网页可视化建造台: {url}  |  输入 /list 查看全部建筑别名"),
                ]

            if cmd == "list":
                cat = args[0] if args else ""
                groups: dict[str, list[str]] = {}
                for e in EDITOR_PALETTE:
                    if cat and cat not in e.category and cat not in e.name:
                        continue
                    groups.setdefault(e.category, []).append(f"{e.aliases[0]}({e.base_id})")
                if not groups:
                    return [], [self._sys("[建造] 可选分类: 职业 / 哨塔 / 资源 / 机关 / 特殊")]
                msgs = [self._sys(f"[{k}] " + " ".join(v)) for k, v in groups.items()]
                return [], msgs

            if cmd == "pos":
                pos = battle.main_position_at(battle.now_ms())
                fx, fz = battle.main_facing_xz()
                deg = round(math.degrees(_facing_to_yaw(fx, fz)))
                extra = ""
                if battle.world_layout is not None and battle.world_layout.objects:
                    nearest = min(
                        battle.world_layout.objects,
                        key=lambda o: math.hypot(o.position[0] - pos[0], o.position[2] - pos[2]),
                    )
                    d = math.hypot(nearest.position[0] - pos[0], nearest.position[2] - pos[2])
                    extra = f" | 最近建筑: ID={nearest.instance_id}({nearest.base_id}) 距{d:.1f}m"
                return [], [self._sys(f"[坐标] X={pos[0]:.2f} Y={pos[1]:.2f} Z={pos[2]:.2f} 朝向={deg}°{extra}")]

            if cmd == "mirror":
                cid = battle.character.char_id
                cur = self._mirror_by_char.get(cid, False)
                if args:
                    val = args[0].lower() in ("1", "on", "true", "开")
                else:
                    val = not cur
                self._mirror_by_char[cid] = val
                return [], [self._sys(f"[建造] 红蓝对称镜像放置已{'开启（放蓝方自动对称放红方）' if val else '关闭'}")]

            if cmd in ("p", "place", "put", "放"):
                if not args:
                    raise ValueError("用法: /p <名称或ID> [阵营0/1/2] [朝向角度] [前方距离m]")
                token = args[0]
                camp = int(args[1]) if len(args) >= 2 else None
                yaw_deg = float(args[2]) if len(args) >= 3 else None
                fwd = float(args[3]) if len(args) >= 4 else 0.0
                _, world_frames, msg = self.place_building(
                    battle, token, camp=camp, yaw_deg=yaw_deg, forward_dist=fwd
                )
                return world_frames, [self._sys(msg)]

            if cmd in ("rot", "r"):
                if not args:
                    raise ValueError("用法: /rot <角度，如 0 / 90 / 180 / +45>")
                delta = args[0].startswith(("+", "-")) and len(args[0]) > 1 and args[0][0] == "+"
                deg = float(args[0])
                world_frames, msg = self.rotate_building(battle, deg, delta=delta)
                return world_frames, [self._sys(msg)]

            if cmd == "move":
                world_frames, msg = self.move_last_building(battle)
                return world_frames, [self._sys(msg)]

            if cmd in ("undo", "z"):
                world_frames, msg = self.undo(battle)
                return world_frames, [self._sys(msg)]

            if cmd in ("del", "rm"):
                if args and args[0].isdigit() and int(args[0]) >= 1000:
                    world_frames, msg = self.delete_building(battle, instance_id=int(args[0]))
                else:
                    dist = float(args[0]) if args else 12.0
                    world_frames, msg = self.delete_building(battle, max_dist=dist)
                return world_frames, [self._sys(msg)]

            if cmd == "clear":
                world_frames, msg = self.clear_map(battle)
                return world_frames, [self._sys(msg)]

            if cmd == "tp":
                if len(args) < 2:
                    raise ValueError("用法: /tp <X> <Z>")
                world_frames, msg = self.teleport(battle, float(args[0]), float(args[1]))
                return [], world_frames + [self._sys(msg)]

            if cmd in ("prison", "throne"):
                c = int(args[0]) if args else int(battle.camp)
                world_frames, msg = self.set_princess_anchor(battle, cmd, c)
                return world_frames, [self._sys(msg)]

            if cmd == "save":
                msg = self.save_battle(battle)
                return [], [self._sys(msg)]

        except ValueError as err:
            return [], [self._sys(f"[建造错误] {err}")]
        return None

    # ------------------------------------------------------------------
    # Standalone Local Web Control Panel (http://127.0.0.1:18082)
    # ------------------------------------------------------------------

    def _active_target(self) -> tuple[Any, Any] | None:
        if self._active_battle_provider is None:
            return None
        pairs = self._active_battle_provider()
        if not pairs:
            return None
        return pairs[0]

    def _build_state_payload(self) -> dict[str, Any]:
        pair = self._active_target()
        if pair is None:
            return {
                "connected": False,
                "message": "尚未进入战局（请在游戏内进入任意对战地图，页面会自动实时同步坐标）",
                "saved_maps": sorted(self.store._data.get("maps", {}).keys()),
                "store_path": str(self.store.path),
            }
        conn, battle = pair
        now = battle.now_ms()
        pos = battle.main_position_at(now)
        fx, fz = battle.main_facing_xz()
        deg = round(math.degrees(_facing_to_yaw(fx, fz)), 1)
        objs = []
        if battle.world_layout is not None:
            for o in battle.world_layout.objects:
                pe = _PALETTE_BY_ID.get(o.base_id)
                objs.append({
                    "instance_id": o.instance_id,
                    "base_id": o.base_id,
                    "name": pe.name if pe else str(o.base_id),
                    "category": pe.category if pe else "自定义",
                    "camp": o.camp,
                    "x": round(o.position[0], 2),
                    "y": round(o.position[1], 2),
                    "z": round(o.position[2], 2),
                    "yaw_deg": round(math.degrees(_npc_yaw(o)), 1),
                    "color": pe.color if pe else "#94a3b8",
                })
        anchors = {}
        if battle.special is not None and getattr(battle, "mode_type", 0) == 1:
            anchors = {
                "prisons": {str(k): [round(c, 2) for c in v] for k, v in battle.special.prisons.items()},
                "thrones": {str(k): [round(c, 2) for c in v] for k, v in battle.special.thrones.items()},
            }
        return {
            "connected": True,
            "map_id": battle.map_id,
            "mode_type": battle.mode_type,
            "char_name": battle.character.char_name,
            "camp": battle.camp,
            "mirror": self._mirror_by_char.get(battle.character.char_id, False),
            "player": {
                "x": round(pos[0], 2),
                "y": round(pos[1], 2),
                "z": round(pos[2], 2),
                "yaw_deg": deg,
                "fx": round(fx, 3),
                "fz": round(fz, 3),
            },
            "objects": objs,
            "anchors": anchors,
            "store_path": str(self.store.path),
        }

    def _dispatch_web_action(self, body: dict[str, Any]) -> dict[str, Any]:
        pair = self._active_target()
        if pair is None:
            return {"ok": False, "error": "当前没有活跃战局，请先在游戏内进入地图"}
        conn, battle = pair
        action = str(body.get("action", ""))
        world_frames: list[bytes] = []
        self_frames: list[bytes] = []
        msg = ""
        try:
            if action == "place":
                token = str(body.get("token", ""))
                camp = body.get("camp")
                camp_val = None if camp in (None, "", "auto") else int(camp)
                yaw_raw = body.get("yaw_deg")
                yaw_val = None if yaw_raw in (None, "", "follow") else float(yaw_raw)
                fwd = float(body.get("forward_dist", 0.0) or 0.0)
                explicit_xz = None
                if body.get("x") is not None and body.get("z") is not None:
                    explicit_xz = (float(body["x"]), float(body["z"]))
                _, world_frames, msg = self.place_building(
                    battle, token, camp=camp_val, yaw_deg=yaw_val, forward_dist=fwd, explicit_xz=explicit_xz
                )
            elif action == "rotate":
                iid = body.get("instance_id")
                world_frames, msg = self.rotate_building(
                    battle,
                    float(body.get("yaw_deg", 90.0)),
                    instance_id=int(iid) if iid is not None else None,
                    delta=bool(body.get("delta", False)),
                )
            elif action == "move_last":
                world_frames, msg = self.move_last_building(battle)
            elif action == "undo":
                world_frames, msg = self.undo(battle)
            elif action == "delete":
                iid = body.get("instance_id")
                world_frames, msg = self.delete_building(
                    battle,
                    instance_id=int(iid) if iid is not None else None,
                    max_dist=float(body.get("max_dist", 15.0)),
                )
            elif action == "clear":
                world_frames, msg = self.clear_map(battle)
            elif action == "mirror":
                cid = battle.character.char_id
                val = bool(body.get("enabled", not self._mirror_by_char.get(cid, False)))
                self._mirror_by_char[cid] = val
                msg = f"[建造] 红蓝对称镜像已{'开启' if val else '关闭'}"
            elif action == "tp":
                self_frames, msg = self.teleport(battle, float(body["x"]), float(body["z"]))
            elif action in ("prison", "throne"):
                world_frames, msg = self.set_princess_anchor(battle, action, int(body.get("camp", battle.camp)))
            elif action == "save":
                msg = self.save_battle(battle)
            else:
                return {"ok": False, "error": f"未知操作: {action}"}
        except (ValueError, KeyError, TypeError) as err:
            return {"ok": False, "error": str(err)}

        if msg:
            self_frames.append(self._sys(msg))
        if self._broadcast_callback is not None:
            if world_frames:
                self._broadcast_callback(conn, world_frames)
            if self_frames:
                with self._lock:
                    conn.pending_frames.extend(self_frames)
        return {"ok": True, "message": msg, "state": self._build_state_payload()}

    def start_web_server(self) -> int | None:
        if not self.web_port:
            return None
        plugin = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, payload: dict[str, Any], code: int = 200) -> None:
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                if path in ("/", "/index.html", "/map_editor"):
                    html = _EDITOR_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                if path == "/api/state":
                    self._send_json(plugin._build_state_payload())
                    return
                if path == "/api/palette":
                    self._send_json({
                        "palette": [
                            {
                                "base_id": e.base_id,
                                "name": e.name,
                                "category": e.category,
                                "kind": e.kind,
                                "default_camp": e.default_camp,
                                "aliases": list(e.aliases),
                                "color": e.color,
                            }
                            for e in EDITOR_PALETTE
                        ]
                    })
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                if path != "/api/action":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(min(length, 65536))
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    self._send_json({"ok": False, "error": "invalid json"}, 400)
                    return
                self._send_json(plugin._dispatch_web_action(body))

        self._httpd = ThreadingHTTPServer((self.web_host, int(self.web_port)), _Handler)
        self._httpd.daemon_threads = True
        self._http_thread = threading.Thread(
            target=self._httpd.serve_forever, name="myhero-map-editor-web", daemon=True
        )
        self._http_thread.start()
        return self._httpd.server_address[1]

    def stop_web_server(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None


_EDITOR_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>疯狂勇士 · 我的世界式实时地图建造台</title>
<style>
  :root{--bg:#0f172a;--panel:#1e293b;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;--blue:#3b82f6;--red:#ef4444;--green:#22c55e;--amber:#f59e0b;}
  *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Microsoft YaHei",system-ui,sans-serif}
  header{display:flex;align-items:center;justify-content:space-between;padding:12px 18px;background:#0b1220;border-bottom:1px solid var(--border);gap:12px;flex-wrap:wrap}
  header h1{margin:0;font-size:17px;letter-spacing:.5px}
  .badge{padding:3px 10px;border-radius:999px;font-size:12px;background:#1e293b;border:1px solid var(--border)}
  .badge.ok{border-color:var(--green);color:#86efac} .badge.warn{border-color:var(--amber);color:#fde68a}
  .layout{display:grid;grid-template-columns:1.15fr 1fr;gap:14px;padding:14px;max-width:1440px;margin:0 auto}
  @media(max-width:980px){.layout{grid-template-columns:1fr}}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px}
  .card h2{margin:0 0 10px;font-size:14px;color:#cbd5e1;display:flex;justify-content:space-between;align-items:center}
  .controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
  button,select,input{background:#0f172a;color:var(--text);border:1px solid var(--border);border-radius:7px;padding:6px 10px;font:inherit}
  button{cursor:pointer;transition:.12s} button:hover{border-color:#60a5fa;background:#172554}
  button.primary{background:#2563eb;border-color:#3b82f6;color:#fff;font-weight:600}
  button.primary:hover{background:#1d4ed8}
  button.danger{background:#7f1d1d;border-color:#dc2626;color:#fecaca}
  button.danger:hover{background:#991b1b}
  button.on{background:#065f46;border-color:#10b981;color:#a7f3d0}
  .tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
  .tabs button.active{background:#1d4ed8;border-color:#60a5fa;color:#fff}
  .palette{display:grid;grid-template-columns:repeat(auto-fill,minmax(122px,1fr));gap:8px;max-height:380px;overflow:auto;padding-right:4px}
  .tile{display:flex;flex-direction:column;align-items:flex-start;gap:2px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;cursor:pointer;text-align:left}
  .tile:hover{border-color:#60a5fa;transform:translateY(-1px)}
  .tile .dot{width:10px;height:10px;border-radius:3px;display:inline-block;margin-right:5px}
  .tile .nm{font-weight:600;font-size:13px} .tile .id{font-size:11px;color:var(--muted)}
  canvas{width:100%;height:360px;background:#09101d;border:1px solid var(--border);border-radius:8px;display:block;cursor:crosshair}
  .list{max-height:220px;overflow:auto;border:1px solid var(--border);border-radius:8px}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{padding:5px 8px;border-bottom:1px solid #1e293b;text-align:left}
  th{background:#0f172a;position:sticky;top:0;color:var(--muted)}
  .toast{position:fixed;right:16px;bottom:16px;background:#0b1220;border:1px solid #38bdf8;color:#e0f2fe;padding:10px 14px;border-radius:8px;max-width:460px;display:none;z-index:99;box-shadow:0 10px 25px rgba(0,0,0,.45)}
</style>
</head>
<body>
<header>
  <h1>🧱 疯狂勇士 · 实时地图建造台 (Minecraft 模式)</h1>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
    <span id="statusBadge" class="badge warn">连接中...</span>
    <span id="posBadge" class="badge">坐标: --</span>
    <button class="primary" onclick="act({action:'save'})">💾 保存当前地图</button>
    <button class="danger" onclick="if(confirm('确定清空当前地图全部建筑？'))act({action:'clear'})">🧹 清空地图</button>
  </div>
</header>
<div class="layout">
  <div style="display:flex;flex-direction:column;gap:14px">
    <div class="card">
      <h2>
        <span>🗺️ 实时 2D 地图雷达（点击任意建筑可选中；按住 Shift+点击空白可原地传送）</span>
        <span id="objCount" style="color:var(--muted);font-weight:400">0 个建筑</span>
      </h2>
      <canvas id="radar" width="700" height="360"></canvas>
      <div class="controls" style="margin-top:10px;margin-bottom:0">
        <button onclick="act({action:'undo'})">↩️ 撤销上次</button>
        <button onclick="act({action:'rotate',yaw_deg:45,delta:true})">🔄 旋转 +45°</button>
        <button onclick="act({action:'rotate',yaw_deg:90,delta:true})">🔄 旋转 +90°</button>
        <button onclick="act({action:'move_last'})">📍 移到脚下</button>
        <button class="danger" onclick="act({action:'delete'})">🗑️ 删除最近</button>
        <button id="mirrorBtn" onclick="act({action:'mirror'})">🪞 红蓝对称镜像: 关</button>
      </div>
    </div>
    <div class="card">
      <h2><span>📋 已放置建筑列表</span><span style="font-size:12px;color:var(--muted)">点击“删”或“旋”立即同步游戏画面</span></h2>
      <div class="list">
        <table>
          <thead><tr><th>建筑</th><th>阵营</th><th>坐标 (X, Z)</th><th>角度</th><th>操作</th></tr></thead>
          <tbody id="objTable"></tbody>
        </table>
      </div>
    </div>
  </div>
  <div style="display:flex;flex-direction:column;gap:14px">
    <div class="card">
      <h2><span>🏗️ 建筑方块面板（点击立即在游戏人物处实时放置）</span></h2>
      <div class="controls">
        <label>阵营:
          <select id="campSel">
            <option value="auto">自动(跟人物/资源中立)</option>
            <option value="1">1 蓝方</option>
            <option value="2">2 红方</option>
            <option value="0">0 中立</option>
          </select>
        </label>
        <label>放置位置:
          <select id="fwdSel">
            <option value="0">人物脚下 (0m)</option>
            <option value="3" selected>人物前方 3m</option>
            <option value="5">人物前方 5m</option>
          </select>
        </label>
        <label>朝向:
          <select id="yawSel">
            <option value="follow">跟随人物朝向</option>
            <option value="0">0° (南/+Z)</option>
            <option value="90">90° (东/+X)</option>
            <option value="180">180° (北/-Z)</option>
            <option value="-90">-90° (西/-X)</option>
          </select>
        </label>
      </div>
      <div class="tabs" id="catTabs"></div>
      <div class="palette" id="paletteGrid"></div>
    </div>
    <div class="card">
      <h2><span>👑 公主模式锚点 & 快速传送</span></h2>
      <div class="controls">
        <button onclick="act({action:'prison',camp:1})">设蓝方牢房到脚下</button>
        <button onclick="act({action:'prison',camp:2})">设红方牢房到脚下</button>
        <button onclick="act({action:'throne',camp:1})">设蓝方王座到脚下</button>
        <button onclick="act({action:'throne',camp:2})">设红方王座到脚下</button>
      </div>
      <div class="controls" style="margin-bottom:0">
        <input id="tpX" type="number" step="1" placeholder="X 坐标" style="width:95px"/>
        <input id="tpZ" type="number" step="1" placeholder="Z 坐标" style="width:95px"/>
        <button onclick="tpGo()">🚀 传送</button>
        <button onclick="act({action:'tp',x:0,z:0})">中路(0,0)</button>
        <button onclick="act({action:'tp',x:-100,z:0})">蓝家(-100,0)</button>
        <button onclick="act({action:'tp',x:100,z:0})">红家(100,0)</button>
      </div>
    </div>
  </div>
</div>
<div id="toast" class="toast"></div>
<script>
let PALETTE=[], ACTIVE_CAT="全部", STATE=null;
function toast(msg){const t=document.getElementById("toast");t.textContent=msg;t.style.display="block";clearTimeout(t._tm);t._tm=setTimeout(()=>t.style.display="none",3200);}
async function act(payload){
  try{
    const r=await fetch("/api/action",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const d=await r.json();
    if(!d.ok){toast("❌ "+(d.error||"操作失败"));return;}
    if(d.message)toast(d.message);
    if(d.state){STATE=d.state;renderState();}
  }catch(e){toast("网络错误: "+e);}
}
function tpGo(){const x=parseFloat(document.getElementById("tpX").value),z=parseFloat(document.getElementById("tpZ").value);if(isFinite(x)&&isFinite(z))act({action:"tp",x,z});}
function placeTile(baseId){
  act({action:"place",token:String(baseId),camp:document.getElementById("campSel").value,yaw_deg:document.getElementById("yawSel").value,forward_dist:parseFloat(document.getElementById("fwdSel").value)||0});
}
function renderPalette(){
  const cats=["全部",...new Set(PALETTE.map(e=>e.category))];
  const tabs=document.getElementById("catTabs");
  tabs.innerHTML=cats.map(c=>`<button class="${c===ACTIVE_CAT?'active':''}" onclick="ACTIVE_CAT='${c}';renderPalette()">${c}</button>`).join("");
  const grid=document.getElementById("paletteGrid");
  const rows=ACTIVE_CAT==="全部"?PALETTE:PALETTE.filter(e=>e.category===ACTIVE_CAT);
  grid.innerHTML=rows.map(e=>`<button class="tile" onclick="placeTile(${e.base_id})"><div class="nm"><span class="dot" style="background:${e.color}"></span>${e.name}</div><div class="id">ID ${e.base_id} · ${e.aliases[0]||e.category}</div></button>`).join("");
}
function renderState(){
  const sb=document.getElementById("statusBadge"), pb=document.getElementById("posBadge"), mb=document.getElementById("mirrorBtn");
  if(!STATE||!STATE.connected){
    sb.className="badge warn"; sb.textContent=STATE?STATE.message:"等待进入战局";
    pb.textContent="坐标: --";
    drawRadar();
    return;
  }
  sb.className="badge ok"; sb.textContent=`已连接 · 地图 ${STATE.map_id} · ${STATE.char_name}`;
  const p=STATE.player;
  pb.textContent=`X=${p.x}  Y=${p.y}  Z=${p.z}  朝向=${p.yaw_deg}°`;
  mb.textContent=`🪞 红蓝对称镜像: ${STATE.mirror?"开":"关"}`;
  mb.className=STATE.mirror?"on":"";
  document.getElementById("objCount").textContent=`${STATE.objects.length} 个建筑`;
  const campText={0:"中立",1:"蓝方",2:"红方"};
  document.getElementById("objTable").innerHTML=STATE.objects.map(o=>`<tr><td><span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${o.color};margin-right:5px"></span>${o.name} (${o.base_id})</td><td>${campText[o.camp]||o.camp}</td><td>(${o.x}, ${o.z})</td><td>${o.yaw_deg}°</td><td><button onclick="act({action:'rotate',instance_id:${o.instance_id},yaw_deg:45,delta:true})">旋</button> <button onclick="act({action:'tp',x:${o.x},z:${o.z}})">飞</button> <button class="danger" onclick="act({action:'delete',instance_id:${o.instance_id}})">删</button></td></tr>`).join("");
  drawRadar();
}
function worldToCanvas(x,z,w,h){return [w/2 + (x/155)*(w/2-20), h/2 + (z/85)*(h/2-20)];}
function canvasToWorld(cx,cy,w,h){return [((cx-w/2)/(w/2-20))*155, ((cy-h/2)/(h/2-20))*85];}
function drawRadar(){
  const c=document.getElementById("radar"), ctx=c.getContext("2d"), w=c.width, h=c.height;
  ctx.clearRect(0,0,w,h);
  ctx.strokeStyle="#1e293b"; ctx.lineWidth=1;
  for(let gx=-140;gx<=140;gx+=20){const [cx]=worldToCanvas(gx,0,w,h);ctx.beginPath();ctx.moveTo(cx,0);ctx.lineTo(cx,h);ctx.stroke();}
  for(let gz=-80;gz<=80;gz+=20){const [,cy]=worldToCanvas(0,gz,w,h);ctx.beginPath();ctx.moveTo(0,cy);ctx.lineTo(w,cy);ctx.stroke();}
  ctx.strokeStyle="#334155"; ctx.beginPath(); ctx.moveTo(w/2,0); ctx.lineTo(w/2,h); ctx.moveTo(0,h/2); ctx.lineTo(w,h/2); ctx.stroke();
  if(!STATE||!STATE.connected)return;
  for(const o of STATE.objects){
    const [cx,cy]=worldToCanvas(o.x,o.z,w,h);
    ctx.fillStyle=o.camp===1?"#3b82f6":(o.camp===2?"#ef4444":o.color);
    ctx.fillRect(cx-5,cy-5,10,10);
    ctx.strokeStyle="#fff"; ctx.lineWidth=1; ctx.strokeRect(cx-5,cy-5,10,10);
    ctx.fillStyle="#cbd5e1"; ctx.font="10px sans-serif"; ctx.fillText(o.name.slice(0,3),cx+7,cy+3);
  }
  const p=STATE.player, [px,py]=worldToCanvas(p.x,p.z,w,h);
  ctx.fillStyle="#22c55e"; ctx.beginPath(); ctx.arc(px,py,6,0,Math.PI*2); ctx.fill();
  ctx.strokeStyle="#86efac"; ctx.lineWidth=2; ctx.beginPath(); ctx.moveTo(px,py); ctx.lineTo(px+p.fx*18,py+p.fz*18); ctx.stroke();
}
document.getElementById("radar").addEventListener("click",(ev)=>{
  if(!STATE||!STATE.connected)return;
  const r=ev.target.getBoundingClientRect(), cx=(ev.clientX-r.left)*(ev.target.width/r.width), cy=(ev.clientY-r.top)*(ev.target.height/r.height);
  if(ev.shiftKey){const [wx,wz]=canvasToWorld(cx,cy,ev.target.width,ev.target.height);act({action:"tp",x:Math.round(wx),z:Math.round(wz)});return;}
  for(const o of STATE.objects){
    const [ox,oy]=worldToCanvas(o.x,o.z,ev.target.width,ev.target.height);
    if(Math.hypot(ox-cx,oy-cy)<=10){if(confirm(`删除 ${o.name} (ID=${o.instance_id})？`))act({action:"delete",instance_id:o.instance_id});return;}
  }
});
async function poll(){try{const r=await fetch("/api/state");STATE=await r.json();renderState();}catch(e){}}
fetch("/api/palette").then(r=>r.json()).then(d=>{PALETTE=d.palette||[];renderPalette();});
poll(); setInterval(poll, 600);
</script>
</body>
</html>
"""
