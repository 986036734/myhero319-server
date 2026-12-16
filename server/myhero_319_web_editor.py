"""Real-Time Multiplayer Visual Web Map Editor for MyHero 3.19 (mounted on VPS HTTP port 18319).

Security & concurrency guarantees:
- Authenticates against the real SQLite `AccountStore` (`verify_md5` PBKDF2 timing-safe verifier) with per-IP
  brute-force rate limiting and `HttpOnly; SameSite=Lax` CSPRNG session cookies + `X-Editor-CSRF` header.
- Strict draft vs public isolation: regular registered players edit the map's shared collaborative
  layout (`drafts/.shared_collab/<map>.json`) and may sync to their own active battle room, but NEVER overwrite public
  `data/maps_319/*.json` (enforced via `can_publish_public`, HTTP 403 otherwise).
- All mutations run under per-map `RLock` + `MapLayoutStore319._map_file_lock` + `validate_entity_specs` +
  atomic JSON writes + per-user undo stacks (two web builders on the same map NEVER undo each other's edits).
"""
from __future__ import annotations

import hashlib
from http.cookies import SimpleCookie
import json
import math
from pathlib import Path
import secrets
import threading
import time
from typing import Any

from server.myhero_319_map_editor import (
    BUILDING_KINDS,
    COORD_BOUND,
    ENTITY_PRESETS,
    MAX_EDITOR_NPCS,
    NEUTRAL_DEFAULT_KINDS,
    MapEntitySpec,
    MapLayoutConflictError,
    MapLayoutStore319,
    full_npc_palette_319,
    validate_entity_specs,
)
from server.myhero_319_map_geometry import default_map_geometry319
from server.myhero_319_world_index import default_water_world_index319

SESSION_COOKIE_NAME = "myhero_ed_sid"
SESSION_TTL_SECONDS = 24 * 3600
MAX_SESSIONS = 512
LOGIN_WINDOW_SECONDS = 60.0
LOGIN_MAX_ATTEMPTS = 15
PRESENCE_TTL_SECONDS = 20.0
MAX_ACTIVITY_LOG = 25

MODE_NAMES: dict[int, str] = {
    1: "夺旗(救公主)",
    2: "自由竞技",
    5: "新手引导",
    6: "僵尸感染",
    7: "抢金币",
    8: "团队竞技",
    9: "试炼",
    10: "推塔/攻防",
    11: "工人试炼",
    12: "牧师试炼",
    13: "战士试炼",
    14: "跑酷竞速",
    15: "海贼远征PVE",
    16: "元素远征PVE",
    17: "抢宝石",
}

WEB_PALETTE: list[dict[str, Any]] = [
    {"key": "worker",   "label": "工人",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11000, "color": "#d97706"},
    {"key": "bomb",     "label": "炸弹",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11001, "color": "#dc2626"},
    {"key": "fire",     "label": "火法",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11002, "color": "#ea580c"},
    {"key": "ice",      "label": "冰法",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11003, "color": "#0284c7"},
    {"key": "priest",   "label": "牧师",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11004, "color": "#facc15"},
    {"key": "dark",     "label": "暗牧",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11005, "color": "#9333ea"},
    {"key": "archer",   "label": "弓箭",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11006, "color": "#16a34a"},
    {"key": "gunner",   "label": "火枪",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11007, "color": "#65a30d"},
    {"key": "warrior",  "label": "战士",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11008, "color": "#2563eb"},
    {"key": "knight",   "label": "骑士",   "group": "职业建筑", "kind": "weapon_building", "base_id": 11009, "color": "#4f46e5"},
    {"key": "tower",    "label": "哨塔",   "group": "防御建筑", "kind": "tower",           "base_id": 12000, "color": "#f59e0b"},
    {"key": "bunker",   "label": "碉堡",   "group": "防御建筑", "kind": "bunker",          "base_id": 12001, "color": "#78716c"},
    {"key": "tree",     "label": "树",     "group": "资源/点位", "kind": "tree",            "base_id": 20000, "color": "#22c55e"},
    {"key": "ore",      "label": "矿石",   "group": "资源/点位", "kind": "ore",             "base_id": 20002, "color": "#94a3b8"},
    {"key": "princess", "label": "公主",   "group": "资源/点位", "kind": "princess",        "base_id": 13000, "color": "#ec4899"},
    {"key": "portal",   "label": "传送门", "group": "资源/点位", "kind": "portal",          "base_id": 17014, "color": "#a855f7"},
    {"key": "spring",   "label": "大弹簧", "group": "资源/点位", "kind": "spring",          "base_id": 17005, "color": "#06b6d4"},
]


def get_web_palette() -> list[dict[str, Any]]:
    pal = full_npc_palette_319()
    return pal if pal else WEB_PALETTE


def _resolve_web_place_item(body: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve placement item by canonical `preset` key (`worker`, `npc_17007`, ...) or numeric `base_id`."""
    pal = get_web_palette()
    raw_bid = body.get("base_id")
    if isinstance(raw_bid, int) and not isinstance(raw_bid, bool):
        hit = next((p for p in pal if int(p["base_id"]) == raw_bid), None)
        if hit is not None:
            return hit
    preset_key = str(body.get("preset", "")).strip().lower()
    if preset_key:
        hit = next((p for p in pal if str(p["key"]).lower() == preset_key), None)
        if hit is not None:
            return hit
        if preset_key.startswith("npc_") and preset_key[4:].isdigit():
            bid = int(preset_key[4:])
            hit = next((p for p in pal if int(p["base_id"]) == bid), None)
            if hit is not None:
                return hit
        ep = ENTITY_PRESETS.get(preset_key)
        if ep is not None:
            return {
                "key": preset_key, "label": preset_key, "group": "其他",
                "kind": ep["kind"], "base_id": ep["base_id"], "hp": ep["hp"],
                "weapon_item_id": ep.get("weapon_item_id", 0), "color": "#f59e0b",
            }
    return None


def _load_scene_starts() -> dict[str, Any]:
    p = Path(__file__).resolve().parents[1] / "artifacts" / "runtime_319" / "scene_starts.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


class WebMapEditorService319:
    """Thread-safe multi-player collaborative web map editor backend."""

    def __init__(
        self,
        *,
        account_store: Any,
        rooms319: Any,
        layout_store: MapLayoutStore319 | None = None,
        map_editor: Any | None = None,
    ):
        self.account_store = account_store
        self.rooms319 = rooms319
        self.store: MapLayoutStore319 = layout_store or rooms319.layout_store
        self.map_editor = map_editor or rooms319.map_editor
        self._geom = default_map_geometry319()
        self._world_index = default_water_world_index319()
        self._scene_starts = _load_scene_starts()

        self._auth_lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._login_attempts: dict[str, list[tuple[float, str]]] = {}

        self._meta_lock = threading.Lock()
        self._map_locks: dict[str, threading.RLock] = {}
        self._map_next_id: dict[str, int] = {}
        self._presence: dict[str, dict[str, dict[str, Any]]] = {}
        self._activity: dict[str, list[dict[str, Any]]] = {}
        self._web_undo: dict[tuple[str, str], list[dict[str, Any]]] = {}

    # ---- Auth & CSRF ----

    def _prune_sessions(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if now >= v["expires_at"]]
        for k in expired:
            self._sessions.pop(k, None)
        if len(self._sessions) > MAX_SESSIONS:
            oldest = sorted(self._sessions.items(), key=lambda kv: kv[1]["created_at"])[: len(self._sessions) - MAX_SESSIONS]
            for k, _ in oldest:
                self._sessions.pop(k, None)

    def login(self, client_ip: str, account: Any, password: Any) -> tuple[int, dict[str, Any], str | None]:
        """Verify credentials against SQLite `AccountStore`. Returns `(http_status, payload, sid_or_none)`."""
        now = time.monotonic()
        ip_key = str(client_ip or "unknown")[:64]
        attempt_tok = secrets.token_hex(8)
        with self._auth_lock:
            attempts = [(t, tok) for (t, tok) in self._login_attempts.get(ip_key, []) if now - t < LOGIN_WINDOW_SECONDS]
            if len(attempts) >= LOGIN_MAX_ATTEMPTS:
                self._login_attempts[ip_key] = attempts
                return 429, {"error": "登录尝试过于频繁，请 1 分钟后再试。"}, None
            attempts.append((now, attempt_tok))
            self._login_attempts[ip_key] = attempts

        if not isinstance(account, str) or not isinstance(password, str):
            return 400, {"error": "账号和密码必须为字符串。"}, None
        acct_clean = account.strip()
        pwd_raw = password
        if not acct_clean or not pwd_raw or len(acct_clean) > 32 or len(pwd_raw) > 64:
            return 401, {"error": "账号或密码错误。"}, None

        try:
            acct_clean.encode("utf-8")
            pwd_bytes = pwd_raw.encode("utf-8")
        except UnicodeEncodeError:
            return 400, {"error": "账号或密码包含非法字符。"}, None

        md5_hex = hashlib.md5(pwd_bytes).hexdigest()
        ok = False
        try:
            ok = bool(self.account_store.verify_md5(acct_clean, md5_hex))
        except Exception:
            ok = False
        if not ok or not self.map_editor.is_admin(acct_clean):
            return 401, {"error": "账号或密码错误，请确认已在注册页完成注册。"}, None

        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        can_pub = bool(self.map_editor.can_publish_public(acct_clean))
        with self._auth_lock:
            self._prune_sessions(now)
            self._sessions[sid] = {
                "account": acct_clean,
                "csrf": csrf,
                "created_at": now,
                "expires_at": now + SESSION_TTL_SECONDS,
            }
            self._login_attempts.pop(ip_key, None)
        return 200, {
            "account": acct_clean,
            "csrf": csrf,
            "can_publish": can_pub,
        }, sid

    def logout(self, sid: str | None) -> None:
        if not sid:
            return
        with self._auth_lock:
            self._sessions.pop(sid, None)

    def extract_sid(self, cookie_header: str | None) -> str | None:
        if not cookie_header:
            return None
        c = SimpleCookie()
        try:
            c.load(cookie_header)
        except Exception:
            return None
        m = c.get(SESSION_COOKIE_NAME)
        return m.value if m is not None else None

    def get_session(self, cookie_header: str | None) -> dict[str, Any] | None:
        sid = self.extract_sid(cookie_header)
        if not sid:
            return None
        now = time.monotonic()
        with self._auth_lock:
            sess = self._sessions.get(sid)
            if sess is None:
                return None
            if now >= sess["expires_at"]:
                self._sessions.pop(sid, None)
                return None
            acct = sess["account"]
            return {
                "sid": sid,
                "account": acct,
                "csrf": sess["csrf"],
                "can_publish": bool(self.map_editor.can_publish_public(acct)),
            }

    @staticmethod
    def verify_csrf(sess: dict[str, Any], token: str | None) -> bool:
        if not token or not isinstance(token, str):
            return False
        try:
            expected = str(sess["csrf"]).encode("utf-8")
            provided = token.encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError):
            return False
        return secrets.compare_digest(expected, provided)

    # ---- Map Registry & Geometry ----

    def _map_lock(self, map_key: str) -> threading.RLock:
        with self._meta_lock:
            lk = self._map_locks.get(map_key)
            if lk is None:
                lk = threading.RLock()
                self._map_locks[map_key] = lk
            return lk

    def _resolve_registered_map(self, map_id: int) -> dict[str, Any] | None:
        """Resolve an existing map strictly from `store.directory/*.json` by `map_id` (no arbitrary paths)."""
        for p in sorted(self.store.directory.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict) and int(data.get("map_id", -1)) == int(map_id):
                    return {
                        "path": p,
                        "map_id": int(data["map_id"]),
                        "map_name": str(data.get("map_name", p.stem)),
                        "osm_file": str(data.get("osm_file", "")),
                        "mode_type": int(data.get("mode_type", 1)),
                        "public_data": data,
                    }
            except Exception:
                continue
        return None

    def list_maps(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        out: list[dict[str, Any]] = []
        for p in sorted(self.store.directory.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                mid = int(data["map_id"])
                osm = str(data.get("osm_file", ""))
                mtype = int(data.get("mode_type", 1))
                pub_ents = data.get("entities", [])
                pub_b = sum(1 for e in pub_ents if isinstance(e, dict) and str(e.get("kind", "")) in BUILDING_KINDS)
                csum = self.store.collab_summary(mid, osm)
                mkey = f"{Path(osm).stem.lower()}_id{mid}"
                with self._meta_lock:
                    pmap = self._presence.get(mkey, {})
                    online = sum(1 for v in pmap.values() if now - v["last_seen"] <= PRESENCE_TTL_SECONDS)
                live_cnt = len(self.rooms319.live_players_on_map(mid)) if self.rooms319 is not None else 0
                out.append({
                    "map_id": mid,
                    "map_name": str(data.get("map_name", p.stem)),
                    "osm_file": osm,
                    "mode_type": mtype,
                    "mode_name": MODE_NAMES.get(mtype, f"模式{mtype}"),
                    "public_revision": int(data.get("revision", 0)) if isinstance(data.get("revision"), int) else 0,
                    "public_buildings": pub_b,
                    "collab_revision": csum["revision"] if csum else 0,
                    "collab_buildings": csum["buildings"] if csum else pub_b,
                    "collab_author": csum["author"] if csum else "",
                    "online_editors": online,
                    "live_players": live_cnt,
                })
            except Exception:
                continue
        out.sort(key=lambda r: (r["mode_type"], r["map_id"]))
        return out

    def _build_geometry_overlay(self, osm_file: str, camp_anchors: dict[str, Any], entities: list[dict[str, Any]]) -> dict[str, Any]:
        stem = Path(osm_file).stem.lower()
        waters_raw = self._geom.waters_by_map.get(stem, []) if self._geom is not None else []
        waters = [
            {
                "min_x": round(float(getattr(w, "min_x", w.get("min_x", 0.0) if isinstance(w, dict) else 0.0)), 2),
                "max_x": round(float(getattr(w, "max_x", w.get("max_x", 0.0) if isinstance(w, dict) else 0.0)), 2),
                "min_z": round(float(getattr(w, "min_z", w.get("min_z", 0.0) if isinstance(w, dict) else 0.0)), 2),
                "max_z": round(float(getattr(w, "max_z", w.get("max_z", 0.0) if isinstance(w, dict) else 0.0)), 2),
            }
            for w in waters_raw
        ]
        shapes_raw = self._geom.shapes_by_map.get(stem, []) if self._geom is not None else []
        shapes: list[dict[str, Any]] = []
        for sh in shapes_raw[:32]:
            if isinstance(sh, dict):
                pts = sh.get("points") or []
                name = str(sh.get("name", ""))[:32]
                if len(pts) >= 2:
                    shapes.append({
                        "name": name,
                        "points": [[round(float(pt[0]), 2), round(float(pt[2]), 2)] for pt in pts[:64] if len(pt) >= 3],
                    })
            else:
                st_pt = getattr(sh, "start", None)
                en_pt = getattr(sh, "end", None)
                if st_pt and en_pt and len(st_pt) >= 3 and len(en_pt) >= 3:
                    shapes.append({
                        "name": str(getattr(sh, "name", ""))[:32],
                        "points": [
                            [round(float(st_pt[0]), 2), round(float(st_pt[2]), 2)],
                            [round(float(en_pt[0]), 2), round(float(en_pt[2]), 2)],
                        ],
                    })
        starts: list[dict[str, Any]] = []
        raw_st = self._scene_starts.get(osm_file) or self._scene_starts.get(stem) or self._scene_starts.get(f"{stem}.osm")
        if isinstance(raw_st, dict):
            for k, val in raw_st.items():
                if isinstance(val, list) and len(val) >= 3 and all(isinstance(v, (int, float)) for v in val[:3]):
                    starts.append({"label": str(k)[:24], "x": round(float(val[0]), 2), "z": round(float(val[2]), 2)})
                elif isinstance(val, dict) and "x" in val and "z" in val:
                    starts.append({"label": str(k)[:24], "x": round(float(val["x"]), 2), "z": round(float(val["z"]), 2)})

        xs: list[float] = [-60.0, 60.0]
        zs: list[float] = [-45.0, 45.0]
        for a in (camp_anchors or {}).values():
            if isinstance(a, list) and len(a) >= 3:
                xs.append(float(a[0])); zs.append(float(a[2]))
        for w in waters:
            xs.extend([w["min_x"], w["max_x"]]); zs.extend([w["min_z"], w["max_z"]])
        for sh in shapes:
            for px, pz in sh["points"]:
                xs.append(px); zs.append(pz)
        for st in starts:
            xs.append(st["x"]); zs.append(st["z"])
        for e in entities:
            if isinstance(e.get("x"), (int, float)) and isinstance(e.get("z"), (int, float)):
                xs.append(float(e["x"])); zs.append(float(e["z"]))
        pad = 18.0
        return {
            "waters": waters,
            "shapes": shapes,
            "starts": starts,
            "bounds": {
                "min_x": round(max(-COORD_BOUND, min(xs) - pad), 1),
                "max_x": round(min(COORD_BOUND, max(xs) + pad), 1),
                "min_z": round(max(-COORD_BOUND, min(zs) - pad), 1),
                "max_z": round(min(COORD_BOUND, max(zs) + pad), 1),
            },
        }

    def _snap_y(self, osm_file: str, x: float, z: float, y_hint: float = 10.0) -> float:
        stem = Path(osm_file).stem
        if self._world_index is not None:
            try:
                h = self._world_index.height_at(stem, x, z, y_hint)
                if h is not None and math.isfinite(h) and abs(float(h)) <= 1000.0:
                    return round(float(h), 3)
            except Exception:
                pass
        return round(float(y_hint), 3)

    def _active_layout(self, info: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any], int, str]:
        """Return `(entities, camp_anchors, collab_revision, last_author)` for a registered map."""
        collab = None
        try:
            collab = self.store.load_collab(info["map_id"], info["osm_file"])
        except Exception:
            collab = None
        if isinstance(collab, dict) and isinstance(collab.get("entities"), list):
            rev = collab.get("revision", 0)
            rev_i = rev if (isinstance(rev, int) and not isinstance(rev, bool)) else 0
            anchors = collab.get("camp_anchors") if isinstance(collab.get("camp_anchors"), dict) else info["public_data"].get("camp_anchors", {})
            return list(collab["entities"]), dict(anchors or {}), rev_i, str(collab.get("author", ""))
        pub = info["public_data"]
        return list(pub.get("entities", [])), dict(pub.get("camp_anchors", {}) or {}), 0, str(pub.get("author", ""))

    def _record_activity(self, map_key: str, account: str, text: str) -> None:
        with self._meta_lock:
            log = self._activity.setdefault(map_key, [])
            log.append({"account": account, "text": text, "ts": int(time.time())})
            if len(log) > MAX_ACTIVITY_LOG:
                del log[:-MAX_ACTIVITY_LOG]

    def _touch_presence(self, map_key: str, account: str, x: float | None = None, z: float | None = None) -> list[dict[str, Any]]:
        now = time.monotonic()
        acf = account.casefold()
        with self._meta_lock:
            pmap = self._presence.setdefault(map_key, {})
            prev = pmap.get(acf, {})
            pmap[acf] = {
                "account": account,
                "x": round(float(x), 2) if (x is not None and math.isfinite(x)) else prev.get("x"),
                "z": round(float(z), 2) if (z is not None and math.isfinite(z)) else prev.get("z"),
                "last_seen": now,
            }
            for k in [k for k, v in pmap.items() if now - v["last_seen"] > PRESENCE_TTL_SECONDS]:
                pmap.pop(k, None)
            return [
                {"account": v["account"], "x": v.get("x"), "z": v.get("z")}
                for v in pmap.values()
            ]

    def my_room(self, account: str) -> dict[str, Any] | None:
        if self.rooms319 is None or not hasattr(self.rooms319, "active_room_for_account"):
            return None
        return self.rooms319.active_room_for_account(account)

    def get_map_state(self, sess: dict[str, Any], map_id: int) -> tuple[int, dict[str, Any]]:
        info = self._resolve_registered_map(map_id)
        if info is None:
            return 404, {"error": f"未找到地图 ID={map_id}"}
        mkey = f"{Path(info['osm_file']).stem.lower()}_id{info['map_id']}"
        with self._map_lock(mkey):
            entities, anchors, collab_rev, last_author = self._active_layout(info)
        presence = self._touch_presence(mkey, sess["account"])
        geom = self._build_geometry_overlay(info["osm_file"], anchors, entities)
        live_players = self.rooms319.live_players_on_map(info["map_id"]) if self.rooms319 is not None else []
        room_info = self.my_room(sess["account"])
        with self._meta_lock:
            recent_log = list(self._activity.get(mkey, []))
            my_undo = len(self._web_undo.get((mkey, sess["account"].casefold()), []))
        pub_rev = info["public_data"].get("revision", 0)
        return 200, {
            "map_id": info["map_id"],
            "map_name": info["map_name"],
            "osm_file": info["osm_file"],
            "mode_type": info["mode_type"],
            "mode_name": MODE_NAMES.get(info["mode_type"], f"模式{info['mode_type']}"),
            "public_revision": pub_rev if isinstance(pub_rev, int) else 0,
            "collab_revision": collab_rev,
            "last_author": last_author,
            "camp_anchors": anchors,
            "entities": entities,
            "geometry": geom,
            "presence": presence,
            "live_players": live_players,
            "my_room": room_info,
            "recent_log": recent_log[-20:],
            "my_undo_depth": my_undo,
            "can_publish": sess["can_publish"],
            "palette": get_web_palette(),
            "max_entities": MAX_EDITOR_NPCS,
        }

    @staticmethod
    def _entity_fingerprint(e: dict[str, Any]) -> tuple[Any, ...]:
        return (
            int(e.get("id", 0)),
            str(e.get("kind", "")),
            int(e.get("base_id", 0)),
            int(e.get("camp", 0)),
            round(float(e.get("x", 0.0)), 3),
            round(float(e.get("y", 0.0)), 3),
            round(float(e.get("z", 0.0)), 3),
            int(e.get("hp", 0)),
            e.get("weapon_item_id"),
            e.get("pair_id"),
        )

    def _alloc_unique_id(self, mkey: str, entities: list[dict[str, Any]]) -> int:
        """Allocate a strictly monotonic per-map ID (never immediately reusing deleted IDs)."""
        used = {int(e["id"]) for e in entities if isinstance(e.get("id"), int)}
        max_used = max(used, default=9499)
        cur = self._map_next_id.get(mkey, 9500)
        cand = max(cur, (max_used + 1) if max_used < 0xFFFFFFFF else cur)
        if not (1 <= cand <= 0xFFFFFFFF):
            cand = 1
        for _ in range(len(used) + 4):
            if cand not in used:
                self._map_next_id[mkey] = (cand + 1) if cand < 0xFFFFFFFF else 1
                return cand
            cand = (cand + 1) if cand < 0xFFFFFFFF else 1
        raise ValueError("NPC ID space exhausted")

    def _save_collab_entities(
        self,
        info: dict[str, Any],
        account: str,
        entities: list[dict[str, Any]],
        anchors: dict[str, Any],
        *,
        expected_revision: int | None = None,
        auto_sync: bool = False,
    ) -> tuple[int, int]:
        validated = validate_entity_specs(entities, valid_base_ids=self.map_editor._npc_base_ids())
        specs = [
            MapEntitySpec(
                id=e["id"], kind=e["kind"], base_id=e["base_id"], camp=e["camp"],
                x=round(e["x"], 3), y=round(e["y"], 3), z=round(e["z"], 3),
                hp=e["hp"], weapon_item_id=e["weapon_item_id"], pair_id=e["pair_id"],
            )
            for e in validated
        ]
        _p, new_rev = self.store.save_collab(
            account, info["map_id"], info["map_name"], info["osm_file"], info["mode_type"],
            specs, camp_anchors=anchors, create_backup=True, expected_revision=expected_revision,
        )
        synced = 0
        if auto_sync and self.rooms319 is not None:
            try:
                synced = self.rooms319.sync_collab_to_account_room(
                    account, info["map_id"], validated, collab_revision=new_rev
                )
            except Exception:
                synced = 0
        return new_rev, synced

    def apply_op(self, sess: dict[str, Any], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(body, dict):
            return 400, {"error": "请求体必须为 JSON 对象"}
        raw_mid = body.get("map_id")
        if isinstance(raw_mid, bool) or not isinstance(raw_mid, int):
            return 400, {"error": "缺少合法 map_id"}
        info = self._resolve_registered_map(raw_mid)
        if info is None:
            return 404, {"error": f"未找到地图 ID={raw_mid}"}
        op = str(body.get("op", "")).strip().lower()
        account = sess["account"]
        acf = account.casefold()
        mkey = f"{Path(info['osm_file']).stem.lower()}_id{info['map_id']}"

        if op == "cursor":
            cx, cz = body.get("x"), body.get("z")
            try:
                if cx is None:
                    fx = None
                elif isinstance(cx, bool) or not isinstance(cx, (int, float)):
                    return 400, {"error": "无效光标 X 坐标"}
                else:
                    fx = float(cx)
                    if not math.isfinite(fx) or abs(fx) > COORD_BOUND:
                        return 400, {"error": "光标 X 坐标越界"}
                if cz is None:
                    fz = None
                elif isinstance(cz, bool) or not isinstance(cz, (int, float)):
                    return 400, {"error": "无效光标 Z 坐标"}
                else:
                    fz = float(cz)
                    if not math.isfinite(fz) or abs(fz) > COORD_BOUND:
                        return 400, {"error": "光标 Z 坐标越界"}
            except (TypeError, ValueError, OverflowError):
                return 400, {"error": "无效光标坐标"}
            pres = self._touch_presence(mkey, account, fx, fz)
            return 200, {"ok": True, "presence": pres}

        auto_sync = body.get("auto_sync", False) is True
        with self._map_lock(mkey):
            entities, anchors, cur_rev, _author = self._active_layout(info)
            entities = [dict(e) for e in entities]
            undo_key = (mkey, acf)

            if op == "place":
                preset = _resolve_web_place_item(body)
                if preset is None:
                    return 400, {"error": f"不支持的建筑类型: {body.get('preset') or body.get('base_id')}"}
                try:
                    raw_x, raw_z = body.get("x"), body.get("z")
                    if isinstance(raw_x, bool) or isinstance(raw_z, bool) or not isinstance(raw_x, (int, float)) or not isinstance(raw_z, (int, float)):
                        raise ValueError("坐标必须为数字")
                    x, z = round(float(raw_x), 3), round(float(raw_z), 3)
                    if not (math.isfinite(x) and math.isfinite(z)) or abs(x) > COORD_BOUND or abs(z) > COORD_BOUND:
                        raise ValueError(f"坐标越界 (±{COORD_BOUND:.0f})")
                except (ValueError, TypeError, OverflowError) as exc:
                    return 400, {"error": str(exc)}
                raw_camp = body.get("camp", "auto")
                if raw_camp == "auto":
                    if preset["kind"] in NEUTRAL_DEFAULT_KINDS:
                        camp = 0
                    elif x < -1.0:
                        camp = 1
                    elif x > 1.0:
                        camp = 2
                    else:
                        camp = 0
                elif not isinstance(raw_camp, bool) and raw_camp in (0, 1, 2):
                    camp = int(raw_camp)
                else:
                    return 400, {"error": "阵营必须为 auto/0/1/2"}
                raw_mirror = body.get("mirror", False)
                if not isinstance(raw_mirror, bool):
                    return 400, {"error": "mirror 必须为布尔值"}
                mirror = raw_mirror and abs(x) >= 0.5
                needed = 2 if mirror else 1
                if len(entities) + needed > MAX_EDITOR_NPCS:
                    return 400, {"error": f"实体数将超过上限 ({MAX_EDITOR_NPCS})"}
                y1 = self._snap_y(info["osm_file"], x, z)
                id1 = self._alloc_unique_id(mkey, entities)
                e1 = {
                    "id": id1, "kind": preset["kind"], "base_id": preset["base_id"], "camp": camp,
                    "x": x, "y": y1, "z": z, "hp": preset["hp"],
                }
                if preset.get("weapon_item_id"):
                    e1["weapon_item_id"] = int(preset["weapon_item_id"])
                entities.append(e1)
                added_ids = [id1]
                added_ents = [dict(e1)]
                if mirror:
                    mx, mz = round(-x, 3), z
                    opp = 2 if camp == 1 else (1 if camp == 2 else 0)
                    y2 = self._snap_y(info["osm_file"], mx, mz, y1)
                    id2 = self._alloc_unique_id(mkey, entities)
                    e2 = {
                        "id": id2, "kind": preset["kind"], "base_id": preset["base_id"], "camp": opp,
                        "x": mx, "y": y2, "z": mz, "hp": preset["hp"],
                    }
                    if preset.get("weapon_item_id"):
                        e2["weapon_item_id"] = int(preset["weapon_item_id"])
                    entities.append(e2)
                    added_ids.append(id2)
                    added_ents.append(dict(e2))
                try:
                    new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存失败: {exc}"}
                with self._meta_lock:
                    st = self._web_undo.setdefault(undo_key, [])
                    st.append({"op": "delete_ids", "ids": added_ids, "expected": added_ents})
                    del st[:-30]
                label = str(preset.get("label") or preset.get("key") or preset["base_id"])
                self._record_activity(mkey, account, f"{'镜像放置' if mirror else '放置'} {label}×{len(added_ids)} @ ({x:.1f},{z:.1f})")
                _, state = self.get_map_state(sess, info["map_id"])
                state["added_ids"] = added_ids
                state["collab_revision"] = new_rev
                state["synced_rooms"] = synced
                return 200, state

            if op == "move":
                eid = body.get("id")
                if isinstance(eid, bool) or not isinstance(eid, int):
                    return 400, {"error": "缺少实体 ID"}
                idx = next((i for i, e in enumerate(entities) if e.get("id") == eid), None)
                if idx is None:
                    return 404, {"error": f"未找到实体 #{eid}"}
                try:
                    raw_x, raw_z = body.get("x"), body.get("z")
                    if isinstance(raw_x, bool) or isinstance(raw_z, bool) or not isinstance(raw_x, (int, float)) or not isinstance(raw_z, (int, float)):
                        raise ValueError("坐标必须为数字")
                    nx, nz = round(float(raw_x), 3), round(float(raw_z), 3)
                    if not (math.isfinite(nx) and math.isfinite(nz)) or abs(nx) > COORD_BOUND or abs(nz) > COORD_BOUND:
                        raise ValueError(f"坐标越界 (±{COORD_BOUND:.0f})")
                except (ValueError, TypeError, OverflowError) as exc:
                    return 400, {"error": str(exc)}
                old = dict(entities[idx])
                ny = self._snap_y(info["osm_file"], nx, nz, float(old.get("y", 10.0)))
                entities[idx]["x"], entities[idx]["y"], entities[idx]["z"] = nx, ny, nz
                after_ent = dict(entities[idx])
                try:
                    _new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存失败: {exc}"}
                with self._meta_lock:
                    st = self._web_undo.setdefault(undo_key, [])
                    st.append({
                        "op": "restore_pos",
                        "id": eid,
                        "x": old["x"],
                        "y": old.get("y", 10.0),
                        "z": old["z"],
                        "expected": after_ent,
                    })
                    del st[:-30]
                self._record_activity(mkey, account, f"移动 #{eid} -> ({nx:.1f},{nz:.1f})")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            if op == "set_camp":
                eid = body.get("id")
                camp = body.get("camp")
                if isinstance(eid, bool) or not isinstance(eid, int) or isinstance(camp, bool) or camp not in (0, 1, 2):
                    return 400, {"error": "无效的实体 ID 或阵营"}
                idx = next((i for i, e in enumerate(entities) if e.get("id") == eid), None)
                if idx is None:
                    return 404, {"error": f"未找到实体 #{eid}"}
                old_camp = int(entities[idx].get("camp", 0))
                entities[idx]["camp"] = int(camp)
                after_ent = dict(entities[idx])
                try:
                    _new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存失败: {exc}"}
                with self._meta_lock:
                    st = self._web_undo.setdefault(undo_key, [])
                    st.append({"op": "restore_camp", "id": eid, "camp": old_camp, "expected": after_ent})
                    del st[:-30]
                self._record_activity(mkey, account, f"修改 #{eid} 阵营 -> {camp}")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            if op == "delete":
                eid = body.get("id")
                if isinstance(eid, bool) or not isinstance(eid, int):
                    return 400, {"error": "缺少实体 ID"}
                idx = next((i for i, e in enumerate(entities) if e.get("id") == eid), None)
                if idx is None:
                    return 404, {"error": f"未找到实体 #{eid}"}
                removed = dict(entities.pop(idx))
                try:
                    _new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存失败: {exc}"}
                with self._meta_lock:
                    st = self._web_undo.setdefault(undo_key, [])
                    st.append({"op": "restore_entity", "entity": removed})
                    del st[:-30]
                self._record_activity(mkey, account, f"删除 #{eid} ({removed.get('kind')})")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            if op == "clear_buildings":
                removed_blds = [dict(e) for e in entities if str(e.get("kind", "")) in BUILDING_KINDS]
                kept = [e for e in entities if str(e.get("kind", "")) not in BUILDING_KINDS]
                if not removed_blds:
                    return self.get_map_state(sess, info["map_id"])
                try:
                    new_rev, synced = self._save_collab_entities(
                        info, account, kept, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存失败: {exc}"}
                with self._meta_lock:
                    for k in [k for k in self._web_undo if k[0] == mkey and k[1] != acf]:
                        self._web_undo.pop(k, None)
                    st = self._web_undo.setdefault(undo_key, [])
                    st.append({"op": "restore_buildings", "entities": removed_blds, "expected_rev": new_rev})
                    del st[:-30]
                self._record_activity(mkey, account, f"清空了 {len(removed_blds)} 座建筑")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            if op == "restore_public":
                pub_ents = [dict(e) for e in info["public_data"].get("entities", [])]
                try:
                    _new_rev, synced = self._save_collab_entities(
                        info, account, pub_ents, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"重置失败: {exc}"}
                with self._meta_lock:
                    for k in [k for k in self._web_undo if k[0] == mkey]:
                        self._web_undo.pop(k, None)
                self._record_activity(mkey, account, "重置为当前全服公共布局")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            if op == "undo":
                with self._meta_lock:
                    st = self._web_undo.get(undo_key)
                    if not st:
                        return 400, {"error": "你在当前地图没有可撤销的操作"}
                    act = st[-1]
                uop = act.get("op")
                if uop == "delete_ids":
                    by_id = {e.get("id"): e for e in entities}
                    expected_list = act.get("expected") or []
                    if not expected_list:
                        return 409, {"error": "撤销冲突：缺少实体快照，已取消撤销"}
                    for exp in expected_list:
                        cur_ent = by_id.get(exp["id"])
                        if cur_ent is None or self._entity_fingerprint(cur_ent) != self._entity_fingerprint(exp):
                            return 409, {"error": f"撤销冲突：实体 #{exp['id']} 已被队友删除、修改或替换，为防止误删已取消撤销"}
                    rm_set = {exp["id"] for exp in expected_list}
                    entities = [e for e in entities if e.get("id") not in rm_set]
                elif uop == "restore_pos":
                    cur_ent = next((e for e in entities if e.get("id") == act["id"]), None)
                    exp = act.get("expected")
                    if cur_ent is None or exp is None or self._entity_fingerprint(cur_ent) != self._entity_fingerprint(exp):
                        return 409, {"error": f"撤销冲突：实体 #{act['id']} 已被队友移动、修改或删除，已取消撤销"}
                    cur_ent["x"], cur_ent["y"], cur_ent["z"] = act["x"], act["y"], act["z"]
                elif uop == "restore_camp":
                    cur_ent = next((e for e in entities if e.get("id") == act["id"]), None)
                    exp = act.get("expected")
                    if cur_ent is None or exp is None or self._entity_fingerprint(cur_ent) != self._entity_fingerprint(exp):
                        return 409, {"error": f"撤销冲突：实体 #{act['id']} 已被队友修改或删除，已取消撤销"}
                    cur_ent["camp"] = act["camp"]
                elif uop == "restore_entity":
                    ent = dict(act["entity"])
                    if len(entities) + 1 > MAX_EDITOR_NPCS:
                        return 400, {"error": f"撤销失败：实体数将超过上限 ({MAX_EDITOR_NPCS})"}
                    if any(e.get("id") == ent["id"] for e in entities):
                        return 409, {"error": f"撤销冲突：实体 ID #{ent['id']} 已被新实体占用，已取消恢复"}
                    entities.append(ent)
                elif uop == "restore_buildings":
                    exp_rev = act.get("expected_rev")
                    if exp_rev is not None and cur_rev != int(exp_rev):
                        return 409, {"error": f"撤销冲突：清空建筑后共享布局已更新至 r{cur_rev}（预期 r{exp_rev}），为避免覆盖队友新放建筑已取消撤销"}
                    blds = [dict(b) for b in act["entities"]]
                    if len(entities) + len(blds) > MAX_EDITOR_NPCS:
                        return 400, {"error": f"撤销失败：恢复后将超过上限 ({MAX_EDITOR_NPCS})"}
                    used_ids = {int(e["id"]) for e in entities if isinstance(e.get("id"), int)}
                    for b in blds:
                        if b["id"] in used_ids:
                            return 409, {"error": f"撤销冲突：实体 ID #{b['id']} 已被占用，已取消恢复"}
                    entities.extend(blds)
                try:
                    _new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"撤销冲突：共享布局刚被队友更新：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"撤销失败: {exc}"}
                with self._meta_lock:
                    st = self._web_undo.get(undo_key)
                    if st:
                        st.pop()
                self._record_activity(mkey, account, f"撤销了上一步 ({uop})")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                return 200, state

            return 400, {"error": f"未知操作: {op}"}

    def sync_to_room(self, sess: dict[str, Any], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(body, dict) or isinstance(body.get("map_id"), bool) or not isinstance(body.get("map_id"), int):
            return 400, {"error": "缺少合法 map_id"}
        info = self._resolve_registered_map(body["map_id"])
        if info is None:
            return 404, {"error": "未找到地图"}
        mkey = f"{Path(info['osm_file']).stem.lower()}_id{info['map_id']}"
        with self._map_lock(mkey):
            entities, _anchors, collab_rev, _author = self._active_layout(info)
        try:
            validated = validate_entity_specs(entities, valid_base_ids=self.map_editor._npc_base_ids())
        except ValueError as exc:
            return 400, {"error": f"布局校验失败: {exc}"}
        try:
            cnt = self.rooms319.sync_collab_to_account_room(
                sess["account"], info["map_id"], validated, collab_revision=collab_rev
            ) if self.rooms319 is not None else 0
        except Exception as exc:
            return 400, {"error": f"同步到局内房间失败: {exc}"}
        if cnt == 0:
            return 200, {"synced_rooms": 0, "message": "未找到你当前正在游玩的同地图战局房间（你也可以在游戏聊天框输入 /ed 加载共享）。"}
        self._record_activity(mkey, sess["account"], f"同步布局到 {cnt} 个局内房间")
        return 200, {"synced_rooms": cnt, "message": f"已实时同步到 {cnt} 个局内游戏房间！"}

    def publish(self, sess: dict[str, Any], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not sess.get("can_publish"):
            return 403, {"error": "权限不足：仅管理员账号可发布到全服公共地图，你的修改已保存在共享协作版中。"}
        if not isinstance(body, dict) or isinstance(body.get("map_id"), bool) or not isinstance(body.get("map_id"), int):
            return 400, {"error": "缺少合法 map_id"}
        raw_exp_rev = body.get("expected_collab_revision")
        if isinstance(raw_exp_rev, bool) or not isinstance(raw_exp_rev, int) or raw_exp_rev < 0:
            return 400, {"error": "缺少合法的 expected_collab_revision（请刷新页面复核最新共享版本后再发布）"}
        info = self._resolve_registered_map(body["map_id"])
        if info is None:
            return 404, {"error": "未找到地图"}
        raw_sync = body.get("sync_same_osm", False)
        if not isinstance(raw_sync, bool):
            return 400, {"error": "sync_same_osm 必须为布尔值"}
        sync_same = raw_sync
        mkey = f"{Path(info['osm_file']).stem.lower()}_id{info['map_id']}"
        with self._map_lock(mkey):
            entities, anchors, collab_rev, _author = self._active_layout(info)
            if collab_rev != raw_exp_rev:
                return 409, {
                    "error": f"发布冲突：共享协作草稿已更新至 r{collab_rev}（你当前复核的是 r{raw_exp_rev}），请先刷新核对最新布局后再发布。",
                    "current_collab_revision": collab_rev,
                }
            try:
                validated = validate_entity_specs(entities, valid_base_ids=self.map_editor._npc_base_ids())
            except ValueError as exc:
                return 400, {"error": f"布局校验失败: {exc}"}
            specs = [
                MapEntitySpec(
                    id=e["id"], kind=e["kind"], base_id=e["base_id"], camp=e["camp"],
                    x=round(e["x"], 3), y=round(e["y"], 3), z=round(e["z"], 3),
                    hp=e["hp"], weapon_item_id=e["weapon_item_id"], pair_id=e["pair_id"],
                )
                for e in validated
            ]
            try:
                saved = self.store.save(
                    info["map_id"], info["map_name"], info["osm_file"], info["mode_type"],
                    specs, camp_anchors=anchors,
                    expected_revision=None, expected_existed=False,
                    author=sess["account"], create_backup=True,
                )
            except (MapLayoutConflictError, OSError) as exc:
                return 500, {"error": f"公共地图发布失败: {exc}"}
            sync_res = {"updated": [], "skipped": [], "failed": []}
            if sync_same:
                b_specs = [s for s in specs if s.kind in BUILDING_KINDS]
                sync_res = self.store.sync_buildings_same_osm(
                    info["map_id"], info["osm_file"], b_specs, author=sess["account"], create_backup=True,
                )
        live_synced = 0
        if self.rooms319 is not None:
            try:
                live_synced = self.rooms319.sync_collab_to_account_room(
                    sess["account"], info["map_id"], validated, collab_revision=collab_rev
                )
            except Exception:
                live_synced = 0
        self._record_activity(mkey, sess["account"], f"管理员发布了全服公共地图 {saved.name}" + (f" (+同步 {len(sync_res['updated'])} 张同地形图)" if sync_same else ""))
        return 200, {
            "ok": True,
            "file": saved.name,
            "collab_revision": collab_rev,
            "synced_rooms": live_synced,
            "sync": sync_res,
            "message": f"已发布 {saved.name}"
            + (f"（已实时刷入 {live_synced} 个运行中房间）" if live_synced else "")
            + (f"；同地形同步成功 {len(sync_res['updated'])} 张，跳过 {len(sync_res['skipped'])} 张，失败 {len(sync_res['failed'])} 张" if sync_same else ""),
        }


EDITOR_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>疯狂勇士 3.19 · 多人可视化地图共建编辑器</title>
<style>
:root{--bg:#14110f;--panel:#211b17;--panel2:#2a221c;--border:#4a392c;--gold:#f3bb5a;--txt:#f5eadb;--muted:#a89683;--blue:#3b82f6;--red:#ef4444;--neu:#eab308;--ok:#22c55e}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.45 system-ui,-apple-system,sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;gap:10px;padding:8px 14px;background:var(--panel);border-bottom:1px solid var(--border);flex-wrap:wrap}
header h1{font-size:16px;margin:0;color:var(--gold);white-space:nowrap}
select,input,button{font:inherit;border-radius:6px;border:1px solid var(--border);background:var(--panel2);color:var(--txt);padding:5px 9px}
button{cursor:pointer;transition:.12s}
button:hover{border-color:var(--gold)}
button.primary{background:var(--gold);color:#231709;border-color:var(--gold);font-weight:600}
button.danger{background:#451a1a;border-color:#991b1b;color:#fecaca}
button.active{background:#523c1b;border-color:var(--gold);color:var(--gold)}
.badge{padding:3px 8px;border-radius:999px;background:#2f261e;border:1px solid var(--border);font-size:12px;color:var(--muted)}
.badge.online{border-color:#166534;color:#86efac}
.spacer{flex:1}
.workspace{flex:1;display:grid;grid-template-columns:278px 1fr 270px;min-height:0}
aside{background:var(--panel);border-right:1px solid var(--border);padding:10px;overflow-y:auto;display:flex;flex-direction:column;gap:10px}
aside.right{border-right:0;border-left:1px solid var(--border)}
.sec-title{font-size:12px;font-weight:600;color:var(--gold);letter-spacing:.04em;margin-bottom:4px;text-transform:uppercase}
.palette{display:grid;grid-template-columns:1fr 1fr;gap:5px}
.pal-btn{display:flex;align-items:center;gap:5px;padding:5px 6px;text-align:left;font-size:12px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.pal-btn span:last-child{overflow:hidden;text-overflow:ellipsis}
.dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}
.row{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.row > button{flex:1}
.canvas-wrap{position:relative;background:#0e0c0a;overflow:hidden;min-width:0;min-height:0}
canvas{display:block;width:100%;height:100%;cursor:crosshair}
.hud{position:absolute;left:10px;bottom:10px;background:rgba(20,17,15,.85);border:1px solid var(--border);padding:5px 10px;border-radius:6px;font-size:12px;color:var(--muted);pointer-events:none}
.toast{position:absolute;top:10px;left:50%;transform:translateX(-50%);background:#2c2218;border:1px solid var(--gold);color:var(--txt);padding:7px 14px;border-radius:8px;font-size:13px;display:none;z-index:20}
.card{background:var(--panel2);border:1px solid var(--border);border-radius:8px;padding:9px;display:flex;flex-direction:column;gap:7px}
.log-list{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted);max-height:260px;overflow-y:auto}
.log-item{padding:4px 6px;background:rgba(255,255,255,.03);border-radius:4px}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.78);display:flex;align-items:center;justify-content:center;z-index:50}
.modal{width:360px;background:var(--panel);border:1px solid var(--gold);border-radius:12px;padding:22px;display:flex;flex-direction:column;gap:12px}
.modal h2{margin:0;color:var(--gold);font-size:19px}
.modal label{display:block;font-size:12px;color:var(--muted);margin-bottom:3px}
.modal input{width:100%;padding:8px 10px}
.err{color:#fca5a5;font-size:12px;min-height:16px}
.hint{font-size:12px;color:var(--muted);line-height:1.5}
.small-in{width:76px;padding:4px 6px}
</style>
</head>
<body>
<header>
  <h1>疯狂勇士 3.19 · 多人地图共建</h1>
  <select id="mapSel" style="min-width:230px"></select>
  <label style="display:inline-flex;font-size:12px;align-items:center;gap:4px;cursor:pointer" title="游戏内切图或换房间时自动切换网页地图">
    <input type="checkbox" id="followRoomChk" checked> 跟随房间
  </label>
  <label style="display:inline-flex;font-size:12px;align-items:center;gap:4px;cursor:pointer" title="网页每次放置/移动/删除自动实时刷入你正在游玩的房间">
    <input type="checkbox" id="autoSyncChk" checked> 实时同步游戏
  </label>
  <span id="roomBadge" class="badge">未进房间</span>
  <span id="revBadge" class="badge">r0</span>
  <span id="cntBadge" class="badge">0/128</span>
  <span id="onlineBadge" class="badge online">同图在线: 1</span>
  <div class="spacer"></div>
  <button id="undoBtn" title="仅撤销你自己的上一步 (Ctrl+Z)">撤销</button>
  <button id="clearBldBtn" class="danger">仅清建筑</button>
  <button id="syncRoomBtn">立即同步房间</button>
  <label id="syncOsmWrap" style="display:none;font-size:12px;align-items:center;gap:4px">
    <input type="checkbox" id="syncOsmChk" checked> 同步同地形图
  </label>
  <button id="pubBtn" class="primary" style="display:none">发布到全服</button>
  <span id="userBadge" class="badge">未登录</span>
  <button id="logoutBtn" style="display:none">退出</button>
</header>

<div class="workspace">
  <aside>
    <div>
      <div class="sec-title">操作模式</div>
      <div class="row">
        <button id="modePlace" class="active">点击放置</button>
        <button id="modeSelect">选中/拖拽</button>
      </div>
    </div>
    <div>
      <div class="sec-title">放置阵营</div>
      <div class="row" id="campRow">
        <button data-camp="auto" class="active">自动</button>
        <button data-camp="1">蓝方</button>
        <button data-camp="2">红方</button>
        <button data-camp="0">中立</button>
      </div>
      <label class="row" style="margin-top:8px;cursor:pointer">
        <input type="checkbox" id="mirrorChk" checked>
        <span>双边镜像模式（-X 自动对称）</span>
      </label>
    </div>
    <div style="display:flex;flex-direction:column;gap:5px">
      <div class="sec-title" id="palHeader">3.19 全建筑与NPC库</div>
      <input id="palSearch" type="search" placeholder="搜索名称或ID (如: 塔/大门/弹簧/树/箱)...">
      <select id="palCatSel"><option value="all">全部分类</option></select>
    </div>
    <div id="paletteBox" style="display:flex;flex-direction:column;gap:8px"></div>
    <div class="hint">
      左键：放置 / 选中拖拽<br>
      滚轮：缩放视角；右键拖动：平移<br>
      方向键：微调 1m（Shift 0.2m）<br>
      Delete：删除选中；Ctrl+Z：撤销<br>
      绿点：正在游戏内走动的队友
    </div>
  </aside>

  <div class="canvas-wrap">
    <canvas id="cv"></canvas>
    <div class="toast" id="toast"></div>
    <div class="hud" id="hud">坐标: (0.0, 0.0) | 滚轮缩放 / 右键拖拽平移</div>
  </div>

  <aside class="right">
    <div class="card">
      <div class="sec-title">选中实体属性</div>
      <div id="selEmpty" class="hint">点击地图上的实体即可查看、改阵营、精确改坐标或删除。</div>
      <div id="selBox" style="display:none;flex-direction:column;gap:7px">
        <div id="selTitle" style="font-weight:600;color:var(--gold)"></div>
        <div class="row">
          <button id="selCamp1">蓝方</button>
          <button id="selCamp2">红方</button>
          <button id="selCamp0">中立</button>
        </div>
        <div class="row">
          <span>X</span><input id="selX" class="small-in" type="number" step="0.5">
          <span>Z</span><input id="selZ" class="small-in" type="number" step="0.5">
          <button id="selApplyPos">移动</button>
        </div>
        <button id="selDel" class="danger">删除此实体</button>
      </div>
    </div>

    <div class="card">
      <div class="sec-title">同图共建队友</div>
      <div id="presList" class="hint">加载中...</div>
      <button id="resetViewBtn">重置地图视角</button>
    </div>

    <div class="card" style="flex:1;min-height:0">
      <div class="sec-title">实时共建记录</div>
      <div id="logList" class="log-list"></div>
    </div>
  </aside>
</div>

<div class="modal-bg" id="loginModal">
  <div class="modal">
    <h2>登录多人地图共建编辑器</h2>
    <div class="hint">请使用你的疯狂勇士 3.19 游戏账号和密码登录（没有账号请先去 <a href="/register" style="color:var(--gold)">注册页</a> 注册）。</div>
    <div><label>游戏账号</label><input id="inAcct" autocomplete="username" maxlength="20"></div>
    <div><label>密码</label><input id="inPwd" type="password" autocomplete="current-password" maxlength="64"></div>
    <div id="loginErr" class="err"></div>
    <button id="loginBtn" class="primary">登录进入共建</button>
  </div>
</div>

<script>
(() => {
  const $ = id => document.getElementById(id);
  const cv = $("cv"), ctx = cv.getContext("2d");

  let sess = null; // {account, csrf, can_publish}
  let maps = [];
  let curMapId = null;
  let state = null;
  let toolMode = "place"; // "place" | "select"
  let activePreset = "warrior";
  let activeCamp = "auto";
  let selectedId = null;
  let hoverWorld = null;
  let draggingId = null;
  let panning = false, panStart = null;
  let cam = { cx: 0, cz: 0, scale: 4.5 };
  let lastCursorSent = 0;
  let mapLoadToken = 0;
  let mapLoading = false;
  let opInFlight = 0;

  function isMapReady() {
    return Boolean(sess && state && curMapId != null && !mapLoading && state.map_id === curMapId);
  }

  function setControlsBusy(busy) {
    for (const id of ["undoBtn", "clearBldBtn", "syncRoomBtn", "pubBtn", "selCamp1", "selCamp2", "selCamp0", "selApplyPos", "selDel"]) {
      const el = $(id);
      if (el) el.disabled = Boolean(busy);
    }
  }

  function applyFreshState(fresh, tok, targetMid) {
    if (!fresh || tok !== mapLoadToken || curMapId !== targetMid || fresh.map_id !== targetMid) return false;
    if (
      state && state.map_id === fresh.map_id &&
      typeof fresh.collab_revision === "number" && typeof state.collab_revision === "number" &&
      fresh.collab_revision < state.collab_revision
    ) {
      return false;
    }
    state = fresh;
    renderSidebars();
    return true;
  }

  const KIND_LABELS = {
    11000:"工", 11001:"炸", 11002:"火", 11003:"冰", 11004:"牧",
    11005:"暗", 11006:"弓", 11007:"枪", 11008:"战", 11009:"骑",
    12000:"塔", 12001:"堡", 12002:"塔", 13000:"公", 17014:"门",
    17005:"簧", 17000:"簧", 20000:"树", 20002:"矿", 16008:"金", 16007:"箱"
  };

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.style.display = "block";
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.style.display = "none"; }, 2600);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.body) {
      headers["Content-Type"] = "application/json";
      if (sess && sess.csrf) headers["X-Editor-CSRF"] = sess.csrf;
    }
    const res = await fetch(path, Object.assign({}, opts, { headers, credentials: "same-origin" }));
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && path !== "/api/editor/login") {
      sess = null;
      $("loginModal").style.display = "flex";
    }
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function resize() {
    const r = cv.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    cv.width = Math.max(300, Math.floor(r.width * dpr));
    cv.height = Math.max(200, Math.floor(r.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }
  window.addEventListener("resize", resize);

  function w2s(wx, wz) {
    const r = cv.parentElement.getBoundingClientRect();
    return [r.width / 2 + (wx - cam.cx) * cam.scale, r.height / 2 - (wz - cam.cz) * cam.scale];
  }
  function s2w(sx, sy) {
    const r = cv.parentElement.getBoundingClientRect();
    return [cam.cx + (sx - r.width / 2) / cam.scale, cam.cz - (sy - r.height / 2) / cam.scale];
  }
  function fitCamera() {
    if (!state || !state.geometry) return;
    const b = state.geometry.bounds;
    const r = cv.parentElement.getBoundingClientRect();
    const spanX = Math.max(40, b.max_x - b.min_x);
    const spanZ = Math.max(40, b.max_z - b.min_z);
    cam.cx = (b.min_x + b.max_x) / 2;
    cam.cz = (b.min_z + b.max_z) / 2;
    cam.scale = Math.max(1.2, Math.min(25, Math.min((r.width - 40) / spanX, (r.height - 40) / spanZ)));
    draw();
  }

  function campColor(c) {
    return c === 1 ? "#3b82f6" : (c === 2 ? "#ef4444" : "#eab308");
  }

  function drawEntity(e, isGhost = false, isSel = false) {
    const [sx, sy] = w2s(e.x, e.z);
    const col = campColor(e.camp);
    ctx.save();
    if (isGhost) ctx.globalAlpha = 0.55;
    if (isSel) {
      ctx.beginPath(); ctx.arc(sx, sy, 15, 0, Math.PI * 2);
      ctx.strokeStyle = "#f3bb5a"; ctx.lineWidth = 2.5; ctx.stroke();
    }
    ctx.fillStyle = col;
    ctx.strokeStyle = "#111";
    ctx.lineWidth = 1.5;
    if (e.kind === "weapon_building") {
      ctx.fillRect(sx - 9, sy - 9, 18, 18); ctx.strokeRect(sx - 9, sy - 9, 18, 18);
    } else if (e.kind === "tower") {
      ctx.beginPath(); ctx.moveTo(sx, sy - 11); ctx.lineTo(sx + 10, sy + 8); ctx.lineTo(sx - 10, sy + 8); ctx.closePath();
      ctx.fill(); ctx.stroke();
    } else if (e.kind === "bunker") {
      ctx.beginPath(); ctx.moveTo(sx, sy - 10); ctx.lineTo(sx + 10, sy); ctx.lineTo(sx, sy + 10); ctx.lineTo(sx - 10, sy); ctx.closePath();
      ctx.fill(); ctx.stroke();
    } else if (e.kind === "princess") {
      ctx.beginPath(); ctx.arc(sx, sy, 9, 0, Math.PI * 2); ctx.fillStyle = "#ec4899"; ctx.fill(); ctx.stroke();
    } else if (e.kind === "portal" || e.kind === "spring") {
      ctx.beginPath(); ctx.arc(sx, sy, 8, 0, Math.PI * 2); ctx.strokeStyle = e.kind === "portal" ? "#c084fc" : "#22d3ee"; ctx.lineWidth = 2.5; ctx.stroke();
    } else if (e.kind === "monster") {
      ctx.beginPath(); ctx.arc(sx, sy, 7, 0, Math.PI * 2); ctx.fillStyle = "#f97316"; ctx.fill(); ctx.stroke();
    } else {
      ctx.beginPath(); ctx.arc(sx, sy, 6, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    }
    const palItem = state && (state.palette || []).find(p => p.base_id === e.base_id);
    const lbl = KIND_LABELS[e.base_id] || (palItem ? palItem.label.slice(0, 1) : (e.kind === "monster" ? "怪" : "•"));
    ctx.fillStyle = "#fff";
    ctx.font = "bold 11px system-ui";
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.fillText(lbl, sx, sy + 0.5);
    ctx.restore();
  }

  function draw() {
    const r = cv.parentElement.getBoundingClientRect();
    ctx.clearRect(0, 0, r.width, r.height);
    // Grid
    const step = cam.scale < 2.2 ? 50 : (cam.scale < 5 ? 20 : 10);
    const [wMinX, wMaxZ] = s2w(0, 0);
    const [wMaxX, wMinZ] = s2w(r.width, r.height);
    ctx.strokeStyle = "rgba(255,255,255,.06)"; ctx.lineWidth = 1;
    for (let x = Math.floor(wMinX / step) * step; x <= wMaxX; x += step) {
      const [sx] = w2s(x, 0);
      ctx.beginPath(); ctx.moveTo(sx, 0); ctx.lineTo(sx, r.height); ctx.stroke();
    }
    for (let z = Math.floor(wMinZ / step) * step; z <= wMaxZ; z += step) {
      const [, sy] = w2s(0, z);
      ctx.beginPath(); ctx.moveTo(0, sy); ctx.lineTo(r.width, sy); ctx.stroke();
    }
    // Center symmetry axis X=0
    const [ax0, ay0] = w2s(0, 0);
    ctx.strokeStyle = "rgba(243,187,90,.35)"; ctx.setLineDash([5, 5]);
    ctx.beginPath(); ctx.moveTo(ax0, 0); ctx.lineTo(ax0, r.height); ctx.stroke();
    ctx.strokeStyle = "rgba(255,255,255,.15)";
    ctx.beginPath(); ctx.moveTo(0, ay0); ctx.lineTo(r.width, ay0); ctx.stroke();
    ctx.setLineDash([]);
    if (!state) return;

    // Waters
    for (const w of (state.geometry.waters || [])) {
      const [x1, y1] = w2s(w.min_x, w.max_z);
      const [x2, y2] = w2s(w.max_x, w.min_z);
      ctx.fillStyle = "rgba(14,165,233,.20)";
      ctx.strokeStyle = "rgba(56,189,248,.45)";
      ctx.fillRect(x1, y1, x2 - x1, y2 - y1);
      ctx.strokeRect(x1, y1, x2 - x1, y2 - y1);
    }
    // Shapes (.shapes curves)
    ctx.strokeStyle = "rgba(251,191,36,.35)"; ctx.lineWidth = 1.5;
    for (const sh of (state.geometry.shapes || [])) {
      if (!sh.points || sh.points.length < 2) continue;
      ctx.beginPath();
      sh.points.forEach((pt, idx) => {
        const [sx, sy] = w2s(pt[0], pt[1]);
        if (idx === 0) ctx.moveTo(sx, sy); else ctx.lineTo(sx, sy);
      });
      ctx.stroke();
    }
    // Camp anchors (thrones & prisons)
    for (const [k, a] of Object.entries(state.camp_anchors || {})) {
      if (!Array.isArray(a) || a.length < 3) continue;
      const [sx, sy] = w2s(a[0], a[2]);
      ctx.fillStyle = k.includes("blue") ? "rgba(59,130,246,.28)" : "rgba(239,68,68,.28)";
      ctx.strokeStyle = k.includes("blue") ? "#60a5fa" : "#f87171";
      ctx.beginPath(); ctx.arc(sx, sy, 13, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#e5e7eb"; ctx.font = "11px system-ui"; ctx.textAlign = "center";
      ctx.fillText(k.includes("throne") ? (k.includes("blue") ? "蓝王座" : "红王座") : (k.includes("blue") ? "蓝牢房" : "红牢房"), sx, sy - 16);
    }
    // Entities
    for (const e of (state.entities || [])) {
      drawEntity(e, false, e.id === selectedId);
    }
    // Hover ghost preview in place mode
    if (toolMode === "place" && hoverWorld && state.palette) {
      const p = state.palette.find(x => x.key === activePreset);
      if (p) {
        const c = activeCamp === "auto"
          ? (["tree","ore","portal","spring"].includes(p.kind) ? 0 : (hoverWorld[0] < -1 ? 1 : (hoverWorld[0] > 1 ? 2 : 0)))
          : Number(activeCamp);
        drawEntity({ kind: p.kind, base_id: p.base_id, camp: c, x: hoverWorld[0], z: hoverWorld[1] }, true, false);
        if ($("mirrorChk").checked && Math.abs(hoverWorld[0]) >= 0.5) {
          const opp = c === 1 ? 2 : (c === 2 ? 1 : 0);
          drawEntity({ kind: p.kind, base_id: p.base_id, camp: opp, x: -hoverWorld[0], z: hoverWorld[1] }, true, false);
        }
      }
    }
    // Live in-game 3D players
    for (const lp of (state.live_players || [])) {
      const [sx, sy] = w2s(lp.x, lp.z);
      ctx.fillStyle = "#22c55e"; ctx.strokeStyle = "#052e16"; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(sx, sy - 7); ctx.lineTo(sx + 7, sy); ctx.lineTo(sx, sy + 7); ctx.lineTo(sx - 7, sy); ctx.closePath();
      ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#86efac"; ctx.font = "11px system-ui"; ctx.textAlign = "center";
      ctx.fillText("[游戏中]" + lp.name, sx, sy - 11);
    }
    // Live web teammate cursors
    for (const pr of (state.presence || [])) {
      if (sess && pr.account.toLowerCase() === sess.account.toLowerCase()) continue;
      if (typeof pr.x !== "number" || typeof pr.z !== "number") continue;
      const [sx, sy] = w2s(pr.x, pr.z);
      ctx.fillStyle = "#f472b6";
      ctx.beginPath(); ctx.arc(sx, sy, 4, 0, Math.PI * 2); ctx.fill();
      ctx.font = "11px system-ui"; ctx.textAlign = "left";
      ctx.fillText(pr.account, sx + 7, sy + 4);
    }
  }

  let palCatInited = false;
  function renderPalette() {
    if (!state || !state.palette) return;
    const pal = state.palette;
    const hdr = $("palHeader");
    if (hdr) hdr.textContent = `3.19 全建筑与NPC库 (${pal.length}种)`;
    const catSel = $("palCatSel");
    if (catSel && !palCatInited && pal.length) {
      palCatInited = true;
      const counts = {};
      for (const it of pal) counts[it.group] = (counts[it.group] || 0) + 1;
      catSel.textContent = "";
      const optAll = document.createElement("option");
      optAll.value = "all"; optAll.textContent = `全部分类 (${pal.length})`;
      catSel.appendChild(optAll);
      for (const [g, cnt] of Object.entries(counts)) {
        const opt = document.createElement("option");
        opt.value = g; opt.textContent = `${g} (${cnt})`;
        catSel.appendChild(opt);
      }
    }
    const q = ($("palSearch") && $("palSearch").value ? $("palSearch").value.trim().toLowerCase() : "");
    const chosenCat = (catSel && catSel.value) ? catSel.value : "all";
    const box = $("paletteBox");
    box.textContent = "";
    const groups = {};
    for (const item of pal) {
      if (chosenCat !== "all" && item.group !== chosenCat) continue;
      if (q && !item.label.toLowerCase().includes(q) && !String(item.base_id).includes(q) && !item.key.toLowerCase().includes(q)) continue;
      (groups[item.group] = groups[item.group] || []).push(item);
    }
    for (const [gname, items] of Object.entries(groups)) {
      const sec = document.createElement("div");
      const title = document.createElement("div");
      title.className = "sec-title"; title.textContent = `${gname} (${items.length})`;
      sec.appendChild(title);
      const grid = document.createElement("div");
      grid.className = "palette";
      for (const it of items) {
        const btn = document.createElement("button");
        btn.className = "pal-btn" + (it.key === activePreset ? " active" : "");
        btn.title = `${it.label} (NpcBase ID: ${it.base_id})`;
        const dot = document.createElement("span");
        dot.className = "dot"; dot.style.background = it.color;
        const txt = document.createElement("span");
        txt.textContent = it.label;
        btn.append(dot, txt);
        btn.onclick = () => {
          activePreset = it.key;
          setMode("place");
          renderPalette();
        };
        grid.appendChild(btn);
      }
      sec.appendChild(grid);
      box.appendChild(sec);
    }
  }

  function renderInspector() {
    const ent = state && (state.entities || []).find(e => e.id === selectedId);
    $("selEmpty").style.display = ent ? "none" : "block";
    $("selBox").style.display = ent ? "flex" : "none";
    if (!ent) return;
    const palItem = (state.palette || []).find(p => p.base_id === ent.base_id);
    const titleName = palItem ? palItem.label : (KIND_LABELS[ent.base_id] || ent.kind);
    $("selTitle").textContent = `#${ent.id} ${titleName} (ID=${ent.base_id})`;
    $("selX").value = ent.x;
    $("selZ").value = ent.z;
  }

  function updateRoomBadge(rm) {
    const rb = $("roomBadge");
    if (!rb) return;
    if (!rm) {
      rb.textContent = "未进房间";
      rb.className = "badge";
      return;
    }
    const phaseTxt = rm.in_battle ? "战局中" : "准备房";
    rb.textContent = `房间#${rm.room_id} 图${rm.map_id} (${phaseTxt})`;
    rb.className = "badge online";
  }

  let lastBattleSyncKey = "";
  function maybeFollowRoom(rm) {
    updateRoomBadge(rm);
    if (!rm) { lastBattleSyncKey = ""; return; }
    const chk = $("followRoomChk");
    if (chk && chk.checked && typeof rm.map_id === "number" && !mapLoading && draggingId == null && opInFlight === 0) {
      if (rm.map_id !== curMapId && (!maps.length || maps.some(m => m.map_id === rm.map_id))) {
        $("mapSel").value = String(rm.map_id);
        toast(`已跟随你的游戏房间切换至地图 #${rm.map_id}`);
        loadMap(rm.map_id, true);
        return;
      }
    }
    const autoChk = $("autoSyncChk");
    if (
      autoChk && autoChk.checked && rm.in_battle && isMapReady() &&
      rm.map_id === state.map_id && state.collab_revision > 0
    ) {
      const bkey = `${rm.room_id}:${rm.map_id}`;
      if (bkey !== lastBattleSyncKey) {
        lastBattleSyncKey = bkey;
        api("/api/editor/sync_room", { method: "POST", body: JSON.stringify({ map_id: state.map_id }) })
          .then(r => { if (r && r.synced_rooms > 0) toast("已自动将当前共享建筑同步进刚进入的战局房间！"); })
          .catch(() => {});
      }
    }
  }

  function renderSidebars() {
    if (!state) return;
    $("revBadge").textContent = `共享 r${state.collab_revision} / 公共 r${state.public_revision}`;
    $("cntBadge").textContent = `${state.entities.length}/${state.max_entities}`;
    $("onlineBadge").textContent = `同图在线: ${state.presence.length}人` + (state.live_players.length ? ` · 局内${state.live_players.length}人` : "");
    $("undoBtn").textContent = `撤销 (${state.my_undo_depth || 0})`;
    $("presList").textContent = state.presence.map(p => p.account).join("、") || "仅你在线";
    if ("my_room" in state) updateRoomBadge(state.my_room);
    const logEl = $("logList");
    logEl.textContent = "";
    for (const item of [...(state.recent_log || [])].reverse()) {
      const div = document.createElement("div");
      div.className = "log-item";
      const d = new Date((item.ts || 0) * 1000);
      const hh = String(d.getHours()).padStart(2, "0"), mm = String(d.getMinutes()).padStart(2, "0");
      div.textContent = `[${hh}:${mm}] ${item.account}: ${item.text}`;
      logEl.appendChild(div);
    }
    renderInspector();
    draw();
  }

  function setMode(m) {
    toolMode = m;
    $("modePlace").classList.toggle("active", m === "place");
    $("modeSelect").classList.toggle("active", m === "select");
    cv.style.cursor = m === "place" ? "crosshair" : "pointer";
    draw();
  }

  function hitTest(sx, sy) {
    if (!state) return null;
    let best = null, bestD = 15;
    for (const e of (state.entities || [])) {
      const [ex, ey] = w2s(e.x, e.z);
      const d = Math.hypot(ex - sx, ey - sy);
      if (d < bestD) { bestD = d; best = e; }
    }
    return best;
  }

  async function doOp(payload) {
    if (!isMapReady()) return;
    const targetMid = state.map_id;
    const tok = mapLoadToken;
    const autoSync = Boolean($("autoSyncChk") && $("autoSyncChk").checked);
    opInFlight++;
    try {
      const fresh = await api("/api/editor/op", {
        method: "POST",
        body: JSON.stringify(Object.assign({ map_id: targetMid, auto_sync: autoSync }, payload)),
      });
      applyFreshState(fresh, tok, targetMid);
    } catch (e) {
      toast(e.message);
    } finally {
      opInFlight = Math.max(0, opInFlight - 1);
    }
  }

  async function loadMap(mid, refit = true) {
    const tok = ++mapLoadToken;
    const targetMid = Number(mid);
    curMapId = targetMid;
    selectedId = null;
    draggingId = null;
    state = null;
    mapLoading = true;
    setControlsBusy(true);
    draw();
    try {
      const fresh = await api("/api/editor/state?map_id=" + targetMid);
      if (tok !== mapLoadToken || curMapId !== targetMid || !fresh || fresh.map_id !== targetMid) return;
      state = fresh;
      renderPalette();
      renderSidebars();
      if (refit) fitCamera();
    } catch (e) {
      if (tok === mapLoadToken) toast(e.message);
    } finally {
      if (tok === mapLoadToken) {
        mapLoading = false;
        setControlsBusy(false);
      }
    }
  }

  async function refreshMaps() {
    maps = (await api("/api/editor/maps")).maps || [];
    const sel = $("mapSel");
    const prev = sel.value;
    sel.textContent = "";
    for (const m of maps) {
      const opt = document.createElement("option");
      opt.value = String(m.map_id);
      opt.textContent = `[${m.mode_name}] ${m.map_name} (ID:${m.map_id} · ${m.collab_buildings}建筑${m.online_editors ? " · 在线" + m.online_editors : ""})`;
      sel.appendChild(opt);
    }
    if (prev && maps.some(m => String(m.map_id) === prev)) sel.value = prev;
    else if (sess && sess.my_room && maps.some(m => m.map_id === sess.my_room.map_id)) {
      sel.value = String(sess.my_room.map_id);
      updateRoomBadge(sess.my_room);
    } else if (maps.length) {
      const def = maps.find(m => m.map_id === 3) || maps[0];
      sel.value = String(def.map_id);
    }
    if (sel.value && curMapId == null) await loadMap(sel.value, true);
  }

  function applySession(s) {
    sess = s;
    $("loginModal").style.display = "none";
    $("userBadge").textContent = s.account + (s.can_publish ? " (管理员)" : " (老玩家)");
    $("logoutBtn").style.display = "inline-block";
    $("pubBtn").style.display = s.can_publish ? "inline-block" : "none";
    $("syncOsmWrap").style.display = s.can_publish ? "inline-flex" : "none";
  }

  // Canvas events
  cv.addEventListener("contextmenu", e => e.preventDefault());
  cv.addEventListener("mousedown", e => {
    const r = cv.getBoundingClientRect();
    const sx = e.clientX - r.left, sy = e.clientY - r.top;
    if (e.button === 2 || e.button === 1) {
      panning = true; panStart = { sx, sy, cx: cam.cx, cz: cam.cz };
      return;
    }
    if (e.button !== 0 || !isMapReady()) return;
    const hit = hitTest(sx, sy);
    if (toolMode === "select") {
      selectedId = hit ? hit.id : null;
      draggingId = hit ? hit.id : null;
      renderInspector(); draw();
      return;
    }
    if (hit && e.shiftKey) {
      selectedId = hit.id; setMode("select"); renderInspector(); draw(); return;
    }
    const [wx, wz] = s2w(sx, sy);
    doOp({ op: "place", preset: activePreset, camp: activeCamp === "auto" ? "auto" : Number(activeCamp), x: Math.round(wx * 10) / 10, z: Math.round(wz * 10) / 10, mirror: $("mirrorChk").checked });
  });
  cv.addEventListener("mousemove", e => {
    const r = cv.getBoundingClientRect();
    const sx = e.clientX - r.left, sy = e.clientY - r.top;
    if (panning && panStart) {
      cam.cx = panStart.cx - (sx - panStart.sx) / cam.scale;
      cam.cz = panStart.cz + (sy - panStart.sy) / cam.scale;
      draw(); return;
    }
    const [wx, wz] = s2w(sx, sy);
    hoverWorld = [wx, wz];
    $("hud").textContent = `坐标: (X=${wx.toFixed(1)}, Z=${wz.toFixed(1)}) | 缩放 ${cam.scale.toFixed(1)}x | 右键拖拽平移`;
    if (draggingId != null && state) {
      const ent = state.entities.find(x => x.id === draggingId);
      if (ent) { ent.x = Math.round(wx * 10) / 10; ent.z = Math.round(wz * 10) / 10; renderInspector(); }
    }
    draw();
    const now = Date.now();
    if (isMapReady() && now - lastCursorSent > 1200) {
      lastCursorSent = now;
      api("/api/editor/op", { method: "POST", body: JSON.stringify({ map_id: state.map_id, op: "cursor", x: Math.round(wx * 10) / 10, z: Math.round(wz * 10) / 10 }) }).catch(() => {});
    }
  });
  window.addEventListener("mouseup", () => {
    panning = false; panStart = null;
    if (draggingId != null && state) {
      const id = draggingId; draggingId = null;
      const ent = state.entities.find(x => x.id === id);
      if (ent) doOp({ op: "move", id, x: ent.x, z: ent.z });
    }
  });
  cv.addEventListener("wheel", e => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
    cam.scale = Math.max(0.8, Math.min(32, cam.scale * factor));
    draw();
  }, { passive: false });

  // Keyboard shortcuts
  window.addEventListener("keydown", e => {
    if (document.activeElement && ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") { e.preventDefault(); doOp({ op: "undo" }); return; }
    if (selectedId == null || !state) return;
    const ent = state.entities.find(x => x.id === selectedId);
    if (!ent) return;
    if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); doOp({ op: "delete", id: selectedId }); selectedId = null; return; }
    const step = e.shiftKey ? 0.2 : 1.0;
    if (e.key === "ArrowRight") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x + step, z: ent.z }); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x - step, z: ent.z }); }
    else if (e.key === "ArrowUp") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x, z: ent.z + step }); }
    else if (e.key === "ArrowDown") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x, z: ent.z - step }); }
  });

  // UI bindings
  $("mapSel").onchange = e => loadMap(e.target.value, true);
  if ($("palSearch")) $("palSearch").oninput = () => renderPalette();
  if ($("palCatSel")) $("palCatSel").onchange = () => renderPalette();
  $("modePlace").onclick = () => setMode("place");
  $("modeSelect").onclick = () => setMode("select");
  $("campRow").querySelectorAll("button").forEach(b => {
    b.onclick = () => {
      activeCamp = b.dataset.camp;
      $("campRow").querySelectorAll("button").forEach(x => x.classList.toggle("active", x === b));
    };
  });
  $("undoBtn").onclick = () => doOp({ op: "undo" });
  $("clearBldBtn").onclick = () => { if (confirm("仅清空本图所有建筑（保留传送门/弹簧/公主/资源/怪物）？可随时撤销。")) doOp({ op: "clear_buildings" }); };
  $("resetViewBtn").onclick = fitCamera;
  $("selCamp1").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 1 });
  $("selCamp2").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 2 });
  $("selCamp0").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 0 });
  $("selApplyPos").onclick = () => selectedId && doOp({ op: "move", id: selectedId, x: Number($("selX").value), z: Number($("selZ").value) });
  $("selDel").onclick = () => { if (selectedId) { const id = selectedId; selectedId = null; doOp({ op: "delete", id }); } };
  $("syncRoomBtn").onclick = async () => {
    if (!isMapReady()) return;
    const targetMid = state.map_id;
    try {
      const r = await api("/api/editor/sync_room", { method: "POST", body: JSON.stringify({ map_id: targetMid }) });
      toast(r.message || "已同步");
    } catch (e) { toast(e.message); }
  };
  $("pubBtn").onclick = async () => {
    if (!isMapReady()) return;
    const syncSame = $("syncOsmChk").checked;
    const pubMapId = state.map_id;
    const expRev = state.collab_revision;
    const tok = mapLoadToken;
    if (!confirm(`确认将地图 #${pubMapId} 的当前共享共建布局 (r${expRev}) 发布为全服公共地图` + (syncSame ? "（并同步建筑层到同地形其他模式图）" : "") + "？旧版会自动备份。")) return;
    if (tok !== mapLoadToken || !isMapReady() || state.map_id !== pubMapId || state.collab_revision !== expRev) {
      toast("地图已切换或共享版本已更新，已取消本次发布");
      return;
    }
    try {
      const r = await api("/api/editor/publish", {
        method: "POST",
        body: JSON.stringify({ map_id: pubMapId, sync_same_osm: syncSame, expected_collab_revision: expRev }),
      });
      toast(r.message || "发布成功");
      if (tok === mapLoadToken && curMapId === pubMapId) await loadMap(pubMapId, false);
    } catch (e) { toast(e.message); }
  };
  $("logoutBtn").onclick = async () => {
    try { await api("/api/editor/logout", { method: "POST", body: "{}" }); } catch {}
    sess = null; $("loginModal").style.display = "flex";
  };
  async function submitLogin() {
    $("loginErr").textContent = "";
    try {
      const data = await api("/api/editor/login", {
        method: "POST",
        body: JSON.stringify({ account: $("inAcct").value.trim(), password: $("inPwd").value }),
      });
      applySession(data);
      await refreshMaps();
    } catch (e) { $("loginErr").textContent = e.message; }
  }
  $("loginBtn").onclick = submitLogin;
  $("inPwd").onkeydown = e => { if (e.key === "Enter") submitLogin(); };

  // Poll shared state every 1.8s so multiple players see each other's changes in real time (+ auto-follow active game room)
  setInterval(async () => {
    if (!isMapReady() || draggingId != null || opInFlight > 0) return;
    const targetMid = state.map_id;
    const tok = mapLoadToken;
    try {
      const fresh = await api("/api/editor/state?map_id=" + targetMid);
      if (draggingId != null || opInFlight > 0) return;
      applyFreshState(fresh, tok, targetMid);
      if (fresh && "my_room" in fresh) maybeFollowRoom(fresh.my_room);
    } catch {}
  }, 1800);

  // Boot
  resize();
  api("/api/editor/me").then(async s => {
    applySession(s);
    await refreshMaps();
  }).catch(() => { $("loginModal").style.display = "flex"; });
})();
</script>
</body>
</html>
"""
