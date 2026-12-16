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


_MINIMAP_DIR = Path(__file__).resolve().parents[1] / "data" / "maps_319_minimaps"


def _load_minimap_manifest() -> dict[str, Any]:
    p = _MINIMAP_DIR / "manifest.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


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
        self._minimaps = _load_minimap_manifest()
        self._minimap_bytes: dict[str, bytes] = {}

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

    def get_minimap_image(self, map_id: int) -> tuple[bytes | None, str]:
        meta = self._minimaps.get(str(int(map_id)))
        if not isinstance(meta, dict):
            return None, "application/octet-stream"
        img_name = str(meta.get("img") or meta.get("png") or "").strip()
        if not img_name or "/" in img_name or "\\" in img_name or ".." in img_name:
            return None, "application/octet-stream"
        raw = self._minimap_bytes.get(img_name)
        if raw is None:
            p = _MINIMAP_DIR / img_name
            if not p.is_file():
                return None, "application/octet-stream"
            raw = p.read_bytes()
            self._minimap_bytes[img_name] = raw
        ctype = "image/png" if img_name.lower().endswith(".png") else "image/jpeg"
        return raw, ctype

    def _minimap_info(self, map_id: int) -> dict[str, Any] | None:
        meta = self._minimaps.get(str(int(map_id)))
        if not isinstance(meta, dict):
            return None
        return {
            "url": f"/api/editor/minimap?map_id={int(map_id)}",
            "min_x": float(meta["min_x"]),
            "min_z": float(meta["min_z"]),
            "width": float(meta["width"]),
            "height": float(meta["height"]),
            "img_w": int(meta.get("img_w", 860)),
            "img_h": int(meta.get("img_h", 430)),
        }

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
        my_player = (
            self.rooms319.account_player_pose(sess["account"], info["map_id"])
            if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose"))
            else None
        )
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
            "minimap": self._minimap_info(info["map_id"]),
            "presence": presence,
            "live_players": live_players,
            "my_player": my_player,
            "my_room": room_info,
            "recent_log": recent_log[-20:],
            "my_undo_depth": my_undo,
            "can_publish": sess["can_publish"],
            "palette": get_web_palette(),
            "max_entities": MAX_EDITOR_NPCS,
        }

    @staticmethod
    def _entity_fingerprint(e: dict[str, Any]) -> tuple[Any, ...]:
        yaw_v = round(float(e.get("yaw_deg", 0.0)) % 360.0, 2)
        if abs(yaw_v) < 1e-6 or abs(yaw_v - 360.0) < 1e-6:
            yaw_v = 0.0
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
            yaw_v,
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
                yaw_deg=e["yaw_deg"],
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

        if op == "teleport":
            raw_x, raw_z = body.get("x"), body.get("z")
            try:
                if isinstance(raw_x, bool) or isinstance(raw_z, bool) or not isinstance(raw_x, (int, float)) or not isinstance(raw_z, (int, float)):
                    raise ValueError("坐标必须为数字")
                tx, tz = float(raw_x), float(raw_z)
                if not (math.isfinite(tx) and math.isfinite(tz)) or abs(tx) > COORD_BOUND or abs(tz) > COORD_BOUND:
                    raise ValueError(f"坐标越界 (±{COORD_BOUND:.0f})")
            except (ValueError, TypeError, OverflowError) as exc:
                return 400, {"error": str(exc)}
            if self.rooms319 is None or not hasattr(self.rooms319, "teleport_account_in_room"):
                return 400, {"error": "当前服务不支持传送"}
            ok, msg = self.rooms319.teleport_account_in_room(account, info["map_id"], tx, tz)
            if not ok:
                return 400, {"error": msg}
            _, st = self.get_map_state(sess, info["map_id"])
            st["message"] = msg
            return 200, st

        if op == "peace":
            if self.rooms319 is None or not hasattr(self.rooms319, "toggle_peace_for_account"):
                return 400, {"error": "当前服务不支持和平模式"}
            raw_en = body.get("enabled")
            en = raw_en if isinstance(raw_en, bool) else None
            ok, msg, _nxt = self.rooms319.toggle_peace_for_account(account, info["map_id"], en)
            if not ok:
                return 400, {"error": msg}
            _, st = self.get_map_state(sess, info["map_id"])
            st["message"] = msg
            return 200, st

        if op == "extend":
            if self.rooms319 is None or not hasattr(self.rooms319, "extend_timer_for_account"):
                return 400, {"error": "当前服务不支持延时"}
            ok, msg = self.rooms319.extend_timer_for_account(account, info["map_id"])
            if not ok:
                return 400, {"error": msg}
            _, st = self.get_map_state(sess, info["map_id"])
            st["message"] = msg
            return 200, st

        if op == "place_at_player":
            pose = self.rooms319.account_player_pose(account, info["map_id"]) if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose")) else None
            if pose is None:
                return 400, {"error": "你当前不在该地图的 3D 战局中！请先在游戏里开局进图，或在左侧地图上直接点击放置。"}
            raw_fwd = body.get("forward_dist", 0.0)
            try:
                fwd = 0.0 if raw_fwd is None else float(raw_fwd)
                if not math.isfinite(fwd) or abs(fwd) > 50.0:
                    fwd = 0.0
            except (TypeError, ValueError, OverflowError):
                fwd = 0.0
            tx = round(float(pose["x"]) + float(pose.get("fx", 0.0)) * fwd, 2)
            tz = round(float(pose["z"]) + float(pose.get("fz", 1.0)) * fwd, 2)
            sub_body = dict(body)
            sub_body["op"] = "place"
            sub_body["x"] = tx
            sub_body["z"] = tz
            if sub_body.get("yaw_deg") == "follow":
                sub_body["yaw_deg"] = float(pose.get("yaw_deg", 0.0))
            return self.apply_op(sess, sub_body)

        if op == "move_last_to_player":
            pose = self.rooms319.account_player_pose(account, info["map_id"]) if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose")) else None
            if pose is None:
                return 400, {"error": "你当前不在该地图的 3D 战局中。"}
            with self._meta_lock:
                st_u = self._web_undo.get((mkey, acf)) or []
                last_id = None
                for act in reversed(st_u):
                    if act.get("op") == "delete_ids" and act.get("ids"):
                        last_id = act["ids"][0]
                        break
            if last_id is None:
                return 400, {"error": "你还没有最近放置的建筑可移动。"}
            return self.apply_op(sess, {
                "map_id": info["map_id"], "op": "move", "id": last_id,
                "x": pose["x"], "z": pose["z"], "auto_sync": body.get("auto_sync", False) is True,
            })

        if op == "delete_nearest_to_player":
            pose = self.rooms319.account_player_pose(account, info["map_id"]) if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose")) else None
            if pose is None:
                return 400, {"error": "你当前不在该地图的 3D 战局中。"}
            with self._map_lock(mkey):
                ents_now, _a, _r, _au = self._active_layout(info)
            if not ents_now:
                return 400, {"error": "当前地图没有任何实体可删除。"}
            nearest = min(ents_now, key=lambda e: math.hypot(float(e.get("x", 0.0)) - pose["x"], float(e.get("z", 0.0)) - pose["z"]))
            dist = math.hypot(float(nearest.get("x", 0.0)) - pose["x"], float(nearest.get("z", 0.0)) - pose["z"])
            if dist > 20.0:
                return 400, {"error": f"脚下 20m 内没有建筑（最近的在 {dist:.1f}m 处）。"}
            return self.apply_op(sess, {
                "map_id": info["map_id"], "op": "delete", "id": int(nearest["id"]),
                "auto_sync": body.get("auto_sync", False) is True,
            })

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
                raw_yaw = body.get("yaw_deg", 0.0)
                if raw_yaw == "follow":
                    pose_y = self.rooms319.account_player_pose(account, info["map_id"]) if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose")) else None
                    yaw_val = float(pose_y.get("yaw_deg", 0.0)) if pose_y else 0.0
                elif raw_yaw is None:
                    yaw_val = 0.0
                elif isinstance(raw_yaw, bool) or not isinstance(raw_yaw, (int, float)):
                    return 400, {"error": "朝向角度必须为数字"}
                else:
                    yaw_val = float(raw_yaw)
                    if not math.isfinite(yaw_val):
                        return 400, {"error": "朝向角度无效"}
                yaw_norm = round(yaw_val % 360.0, 2)
                if abs(yaw_norm) < 1e-6 or abs(yaw_norm - 360.0) < 1e-6:
                    yaw_norm = 0.0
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
                if yaw_norm != 0.0:
                    e1["yaw_deg"] = yaw_norm
                entities.append(e1)
                added_ids = [id1]
                added_ents = [dict(e1)]
                if mirror:
                    mx, mz = round(-x, 3), z
                    opp = 2 if camp == 1 else (1 if camp == 2 else 0)
                    y2 = self._snap_y(info["osm_file"], mx, mz, y1)
                    id2 = self._alloc_unique_id(mkey, entities)
                    opp_yaw = round((-yaw_norm) % 360.0, 2)
                    if abs(opp_yaw) < 1e-6 or abs(opp_yaw - 360.0) < 1e-6:
                        opp_yaw = 0.0
                    e2 = {
                        "id": id2, "kind": preset["kind"], "base_id": preset["base_id"], "camp": opp,
                        "x": mx, "y": y2, "z": mz, "hp": preset["hp"],
                    }
                    if preset.get("weapon_item_id"):
                        e2["weapon_item_id"] = int(preset["weapon_item_id"])
                    if opp_yaw != 0.0:
                        e2["yaw_deg"] = opp_yaw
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

            if op == "rotate":
                eid = body.get("id")
                if eid is None:
                    # Fallback: user's last placed entity, or nearest entity to player in room
                    with self._meta_lock:
                        st_u = self._web_undo.get(undo_key) or []
                        for act in reversed(st_u):
                            if act.get("op") == "delete_ids" and act.get("ids"):
                                eid = act["ids"][0]
                                break
                    if eid is None:
                        pose_r = self.rooms319.account_player_pose(account, info["map_id"]) if (self.rooms319 is not None and hasattr(self.rooms319, "account_player_pose")) else None
                        if pose_r is not None and entities:
                            near = min(entities, key=lambda e: math.hypot(float(e.get("x", 0.0)) - pose_r["x"], float(e.get("z", 0.0)) - pose_r["z"]))
                            if math.hypot(float(near.get("x", 0.0)) - pose_r["x"], float(near.get("z", 0.0)) - pose_r["z"]) <= 25.0:
                                eid = int(near["id"])
                if isinstance(eid, bool) or not isinstance(eid, int):
                    return 400, {"error": "请先选中一个建筑（或先放置一个建筑后再点击旋转）"}
                idx = next((i for i, e in enumerate(entities) if e.get("id") == eid), None)
                if idx is None:
                    return 404, {"error": f"未找到实体 #{eid}"}
                old_yaw = float(entities[idx].get("yaw_deg", 0.0))
                raw_delta = body.get("delta")
                raw_abs = body.get("yaw_deg")
                try:
                    if raw_delta is not None:
                        if isinstance(raw_delta, bool) or not isinstance(raw_delta, (int, float)):
                            raise ValueError("delta 必须为数字")
                        dv = float(raw_delta)
                        if not math.isfinite(dv):
                            raise ValueError("delta 数值无效")
                        new_yaw = round((old_yaw + dv) % 360.0, 2)
                    elif raw_abs is not None:
                        if isinstance(raw_abs, bool) or not isinstance(raw_abs, (int, float)):
                            raise ValueError("yaw_deg 必须为数字")
                        av = float(raw_abs)
                        if not math.isfinite(av):
                            raise ValueError("yaw_deg 数值无效")
                        new_yaw = round(av % 360.0, 2)
                    else:
                        new_yaw = round((old_yaw + 45.0) % 360.0, 2)
                except (ValueError, TypeError, OverflowError) as exc:
                    return 400, {"error": str(exc)}
                if abs(new_yaw) < 1e-6 or abs(new_yaw - 360.0) < 1e-6:
                    new_yaw = 0.0
                    entities[idx].pop("yaw_deg", None)
                else:
                    entities[idx]["yaw_deg"] = new_yaw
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
                    st.append({"op": "restore_yaw", "id": eid, "yaw_deg": old_yaw, "expected": after_ent})
                    del st[:-30]
                self._record_activity(mkey, account, f"旋转 #{eid} 朝向 -> {new_yaw:.0f}°")
                _, state = self.get_map_state(sess, info["map_id"])
                state["synced_rooms"] = synced
                state["message"] = f"已将 #{eid} 朝向旋转至 {new_yaw:.0f}°"
                return 200, state

            if op == "save_progress":
                try:
                    new_rev, synced = self._save_collab_entities(
                        info, account, entities, anchors, expected_revision=cur_rev, auto_sync=auto_sync
                    )
                except MapLayoutConflictError as exc:
                    return 409, {"error": f"共享布局刚被队友更新，请刷新后重试：{exc}"}
                except (ValueError, OSError) as exc:
                    return 400, {"error": f"保存进度失败: {exc}"}
                b_cnt = sum(1 for e in entities if str(e.get("kind", "")) in BUILDING_KINDS)
                self._record_activity(mkey, account, f"保存了当前进度 (r{new_rev} · {b_cnt}建筑/{len(entities)}实体)")
                _, state = self.get_map_state(sess, info["map_id"])
                state["collab_revision"] = new_rev
                state["synced_rooms"] = synced
                state["message"] = f"💾 进度已永久保存（共享协作版 r{new_rev} · {b_cnt}建筑/{len(entities)}实体），下次打开本页或切换地图随时继续做！"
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
                elif uop == "restore_yaw":
                    cur_ent = next((e for e in entities if e.get("id") == act["id"]), None)
                    exp = act.get("expected")
                    if cur_ent is None or exp is None or self._entity_fingerprint(cur_ent) != self._entity_fingerprint(exp):
                        return 409, {"error": f"撤销冲突：实体 #{act['id']} 已被队友修改或删除，已取消撤销"}
                    old_y = round(float(act.get("yaw_deg", 0.0)) % 360.0, 2)
                    if abs(old_y) < 1e-6 or abs(old_y - 360.0) < 1e-6:
                        cur_ent.pop("yaw_deg", None)
                    else:
                        cur_ent["yaw_deg"] = old_y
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
                    yaw_deg=e["yaw_deg"],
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
<title>疯狂勇士 3.19 · 实时地图编辑器（Minecraft 共建模式）</title>
<style>
:root{
  --bg:#0f172a;--panel:#1e293b;--panel2:#273449;--border:#334155;
  --accent:#38bdf8;--gold:#fbbf24;--green:#22c55e;--red:#ef4444;
  --blue:#3b82f6;--txt:#e2e8f0;--muted:#94a3b8;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 "Microsoft YaHei",system-ui,-apple-system,sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--panel);border-bottom:1px solid var(--border);flex-wrap:wrap;z-index:10}
header h1{font-size:15px;margin:0;color:var(--accent);white-space:nowrap;font-weight:700}
select,input,button{font:inherit;border-radius:6px;border:1px solid var(--border);background:#0f172a;color:var(--txt);padding:4px 8px}
button{cursor:pointer;background:var(--panel2);transition:.12s;white-space:nowrap}
button:hover:not(:disabled){border-color:var(--accent);background:#334155}
button:disabled{opacity:.48;cursor:not-allowed}
button.primary{background:#0284c7;border-color:#38bdf8;color:#fff;font-weight:600}
button.primary:hover:not(:disabled){background:#0369a1}
button.gold{background:#f59e0b;border-color:#fbbf24;color:#0f172a;font-weight:700}
button.gold:hover:not(:disabled){background:#d97706}
button.ok{background:#15803d;border-color:#22c55e;color:#fff;font-weight:600}
button.ok:hover:not(:disabled){background:#166534}
button.danger{background:#7f1d1d;border-color:#ef4444;color:#fee2e2}
button.danger:hover:not(:disabled){background:#991b1b}
button.active{background:#0369a1;border-color:#38bdf8;color:#fff;font-weight:600}
.badge{padding:3px 8px;border-radius:999px;background:#0f172a;border:1px solid var(--border);font-size:12px;color:var(--muted);white-space:nowrap}
.badge.online{border-color:#22c55e;color:#86efac;background:#052e16}
.badge.pos{border-color:#0284c7;color:#7dd3fc;font-family:Consolas,monospace}
.badge.warn{border-color:#f59e0b;color:#fde68a}
.chk{display:inline-flex;align-items:center;gap:4px;font-size:12px;color:var(--txt);cursor:pointer;white-space:nowrap}
.spacer{flex:1}
.main{flex:1;display:grid;grid-template-columns:minmax(480px,1.35fr) minmax(390px,1fr);gap:10px;padding:10px;min-height:0;overflow:hidden}
.col{display:flex;flex-direction:column;gap:8px;min-height:0;overflow:hidden}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:9px;display:flex;flex-direction:column;gap:7px;min-height:0}
.card-hd{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sec-title{font-size:13px;font-weight:700;color:var(--accent);display:flex;align-items:center;gap:6px}
.radar-card{flex:1.15;min-height:280px;padding:8px}
.canvas-wrap{position:relative;flex:1;background:#0b1220;border:1px solid var(--border);border-radius:8px;overflow:hidden;min-height:220px}
canvas{display:block;width:100%;height:100%;cursor:crosshair}
.map-tools{position:absolute;top:8px;right:8px;display:flex;gap:5px;z-index:5}
.map-tools button{padding:3px 7px;font-size:12px;background:rgba(15,23,42,.86);border-color:#475569}
.hud{position:absolute;left:8px;bottom:8px;background:rgba(15,23,42,.88);border:1px solid #475569;padding:4px 9px;border-radius:6px;font-size:12px;color:#cbd5e1;pointer-events:none;font-family:Consolas,monospace}
.legend{position:absolute;left:8px;top:8px;background:rgba(15,23,42,.84);border:1px solid #475569;padding:3px 8px;border-radius:6px;font-size:11px;color:#cbd5e1;pointer-events:none;display:flex;gap:8px;align-items:center}
.lg-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:3px;vertical-align:middle}
.toast{position:fixed;top:54px;left:50%;transform:translateX(-50%);background:#0f172a;border:1px solid var(--accent);color:#f8fafc;padding:8px 16px;border-radius:8px;font-size:13px;display:none;z-index:40;box-shadow:0 8px 24px rgba(0,0,0,.45)}
.qbar{display:flex;gap:5px;flex-wrap:wrap}
.qbar button{padding:4px 8px;font-size:12px}
.sel-bar{display:flex;gap:6px;align-items:center;flex-wrap:wrap;background:#0f172a;border:1px solid #0284c7;border-radius:8px;padding:6px 8px;font-size:12px}
.sel-bar input{width:64px;padding:3px 5px;font-family:Consolas,monospace}
.tbl-card{flex:.82;min-height:150px}
.tbl-scroll{flex:1;overflow-y:auto;border:1px solid var(--border);border-radius:6px;background:#0f172a}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:4px 6px;border-bottom:1px solid #1e293b;text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:#1e293b;color:var(--muted);font-weight:600;z-index:2}
tr.ent-row{cursor:pointer}
tr.ent-row:hover{background:#1e293b}
tr.ent-row.selected{background:#0c4a6e}
.mini-btn{padding:2px 5px;font-size:11px;margin-right:2px}
.camp-tag{display:inline-block;padding:1px 5px;border-radius:4px;font-size:11px;font-weight:600}
.camp-1{background:#1d4ed8;color:#dbeafe}
.camp-2{background:#b91c1c;color:#fee2e2}
.camp-0{background:#854d0e;color:#fef3c7}
.pal-card{flex:1.45;min-height:240px}
.ctrl-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px}
.ctrl-item{display:flex;flex-direction:column;gap:2px;font-size:11px;color:var(--muted)}
.ctrl-item select{width:100%;font-size:12px}
.tab-row{display:flex;gap:4px;flex-wrap:wrap}
.tab-btn{padding:3px 7px;font-size:11px;border-radius:999px;background:#0f172a}
.tab-btn.active{background:#0284c7;border-color:#38bdf8;color:#fff}
.palette-scroll{flex:1;overflow-y:auto;padding-right:2px}
.palette-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(112px,1fr));gap:5px}
.tile{display:flex;align-items:center;gap:6px;padding:6px 7px;border-radius:7px;background:#0f172a;border:1px solid var(--border);text-align:left;font-size:12px;overflow:hidden}
.tile:hover{border-color:var(--accent);background:#172554}
.tile.active{border-color:var(--gold);background:#1e3a5f;box-shadow:0 0 0 1px var(--gold) inset}
.tile-dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}
.tile-meta{min-width:0;display:flex;flex-direction:column}
.tile-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600;color:#f1f5f9}
.tile-sub{font-size:10px;color:var(--muted)}
.tp-row{display:flex;gap:5px;align-items:center;flex-wrap:wrap}
.tp-row input{width:68px;font-family:Consolas,monospace}
.log-card{flex:.68;min-height:120px}
.log-list{flex:1;overflow-y:auto;display:flex;flex-direction:column;gap:4px;font-size:11px;color:#cbd5e1}
.log-item{padding:3px 6px;background:#0f172a;border-radius:5px;border-left:2px solid #38bdf8}
.modal-bg{position:fixed;inset:0;background:rgba(2,6,23,.82);display:flex;align-items:center;justify-content:center;z-index:60}
.modal{width:360px;background:var(--panel);border:1px solid var(--accent);border-radius:12px;padding:22px;display:flex;flex-direction:column;gap:12px}
.modal h2{margin:0;color:var(--accent);font-size:18px}
.modal label{display:block;font-size:12px;color:var(--muted);margin-bottom:3px}
.modal input{width:100%;padding:8px 10px}
.err{color:#fca5a5;font-size:12px;min-height:16px}
.hint{font-size:12px;color:var(--muted);line-height:1.5}
@media (max-width:960px){
  body{height:auto;overflow:auto}
  .main{grid-template-columns:1fr;overflow:visible}
  .canvas-wrap{min-height:360px}
}
</style>
</head>
<body>
<header>
  <h1>🏰 疯狂勇士 3.19 · 实时地图编辑器</h1>
  <select id="mapSel" style="min-width:255px;max-width:340px"></select>
  <label class="chk" title="游戏内进入战局或切图时自动跟随切换网页地图"><input type="checkbox" id="followRoomChk" checked> 跟随房间</label>
  <label class="chk" title="网页每次放置/旋转/移动/删除自动实时刷入你的 3D 游戏房间"><input type="checkbox" id="autoSyncChk" checked> 实时同步游戏</label>
  <span id="roomBadge" class="badge">未进房间</span>
  <span id="posBadge" class="badge pos">X:0.0 Z:0.0 朝向:0°</span>
  <span id="revBadge" class="badge">r0</span>
  <span id="cntBadge" class="badge">0/128</span>
  <span id="onlineBadge" class="badge online">同图在线: 0</span>
  <div class="spacer"></div>
  <button id="saveProgBtn" class="ok" title="显式保存当前进度到共享存档，没做完下次打开随时继续">💾 保存进度</button>
  <label class="chk" id="syncOsmWrap" style="display:none"><input type="checkbox" id="syncOsmChk" checked> 同步同地形图</label>
  <button id="pubBtn" class="gold" style="display:none">🚀 发布到全服</button>
  <span id="userBadge" class="badge">未登录</span>
  <button id="logoutBtn">退出</button>
</header>

<div id="toast" class="toast"></div>

<div class="main">
  <!-- LEFT COLUMN: HD Minimap Radar + Quick Bar + Selected Inspector + Placed Table -->
  <div class="col">
    <div class="card radar-card">
      <div class="card-hd">
        <div class="sec-title">🗺️ 3.19 原版高清小地图 · 实时多人雷达 <span id="modeHintBadge" class="badge">左键选中/拖拽 · Shift+点击瞬移</span></div>
      </div>
      <div class="canvas-wrap">
        <canvas id="cv"></canvas>
        <div class="legend">
          <span><i class="lg-dot" style="background:#22c55e"></i>你(含朝向)</span>
          <span><i class="lg-dot" style="background:#60a5fa"></i>蓝队友</span>
          <span><i class="lg-dot" style="background:#f87171"></i>红玩家</span>
          <span><i class="lg-dot" style="background:#f472b6"></i>网页队友</span>
          <span><i class="lg-dot" style="background:#fbbf24"></i>建筑朝向箭头</span>
        </div>
        <div class="map-tools">
          <button id="zoomInBtn" title="放大">🔍+</button>
          <button id="zoomOutBtn" title="缩小">🔍-</button>
          <button id="centerMeBtn" title="居中到我的 3D 人物">🎯 居中到我</button>
          <button id="resetViewBtn" title="显示完整地图">🗺️ 全图视角</button>
        </div>
        <div id="hud" class="hud">坐标: (0.0, 0.0) | 滚轮缩放 · 右键拖拽平移 · Shift+左键瞬移</div>
      </div>
      <div class="qbar">
        <button id="undoBtn">↩️ 撤销 (0)</button>
        <button id="rot45Btn" title="将选中或最近放置的建筑顺时针旋转 45°">🔄 旋转 +45°</button>
        <button id="rot90Btn" title="将选中或最近放置的建筑顺时针旋转 90°">🔄 旋转 +90°</button>
        <button id="moveLastBtn" title="把最近放置的建筑移到你 3D 人物脚下">📍 移到脚下</button>
        <button id="delNearBtn" class="danger" title="删除你 3D 人物脚下最近的建筑">🗑️ 删脚下最近</button>
        <button id="mirrorBtn" class="active" title="开启后自动在对面 -X 对称放置敌方建筑">🪞 双边镜像: 开</button>
        <button id="peaceBtn" title="开启本房和平模式（免伤，安心一起搭建筑）">🕊️ 和平模式</button>
        <button id="extendBtn" title="延长当前房间编辑时间 +60 分钟">⏱️ 延时 +60分</button>
        <button id="clearBldBtn" class="danger">🧹 仅清建筑</button>
        <button id="syncRoomBtn">🔄 同步房间</button>
      </div>
      <div id="selBar" class="sel-bar" style="display:none">
        <strong id="selTitle" style="color:#7dd3fc">#0</strong>
        <span>X:<input id="selX" type="number" step="0.5"></span>
        <span>Z:<input id="selZ" type="number" step="0.5"></span>
        <span>朝向°:<input id="selYaw" type="number" step="15" min="0" max="360"></span>
        <button id="selRotM45" class="mini-btn">-45°</button>
        <button id="selRotP45" class="mini-btn">+45°</button>
        <button id="selRotP90" class="mini-btn">+90°</button>
        <button id="selCamp1" class="mini-btn">蓝</button>
        <button id="selCamp2" class="mini-btn">红</button>
        <button id="selCamp0" class="mini-btn">中</button>
        <button id="selApply" class="mini-btn primary">应用</button>
        <button id="selTp" class="mini-btn">🚀飞过去</button>
        <button id="selDel" class="mini-btn danger">删除</button>
      </div>
    </div>

    <div class="card tbl-card">
      <div class="card-hd">
        <div class="sec-title">📋 本图已放置实体列表 <span id="tblCnt" class="badge">0</span></div>
        <label class="chk"><input type="checkbox" id="onlyBldChk"> 只看建筑</label>
      </div>
      <div class="tbl-scroll">
        <table>
          <thead><tr><th>ID</th><th>名称</th><th>阵营</th><th>坐标 (X, Z)</th><th>朝向</th><th>操作</th></tr></thead>
          <tbody id="entTbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- RIGHT COLUMN: Minecraft Building Blocks Palette + Quick Teleport + Teammates/Log -->
  <div class="col">
    <div class="card pal-card">
      <div class="card-hd">
        <div class="sec-title">🏗️ 建筑方块面板（3.19 全 220 种 · 点击即放）</div>
      </div>
      <div class="ctrl-grid">
        <div class="ctrl-item">
          <span>放置方式（Minecraft 模式）</span>
          <select id="placeModeSel">
            <option value="feet">👣 放在人物脚下 (0m)</option>
            <option value="fwd3">➡️ 放在人物前方 3m</option>
            <option value="fwd5">➡️ 放在人物前方 5m</option>
            <option value="map" selected>🖱️ 点击左侧地图放置</option>
          </select>
        </div>
        <div class="ctrl-item">
          <span>放置阵营</span>
          <select id="campSel">
            <option value="auto" selected>自动（左蓝/右红）</option>
            <option value="1">🔵 蓝方 (1)</option>
            <option value="2">🔴 红方 (2)</option>
            <option value="0">🟡 中立 (0)</option>
          </select>
        </div>
        <div class="ctrl-item">
          <span>放置初始朝向</span>
          <select id="yawSel">
            <option value="follow" selected>🧭 跟随人物朝向</option>
            <option value="0">0°（正南 +Z）</option>
            <option value="45">45°（东南）</option>
            <option value="90">90°（正东 +X）</option>
            <option value="135">135°（东北）</option>
            <option value="180">180°（正北 -Z）</option>
            <option value="225">225°（西北）</option>
            <option value="270">270°（正西 -X）</option>
            <option value="315">315°（西南）</option>
          </select>
        </div>
      </div>
      <input id="palSearch" type="text" placeholder="🔍 搜索全部 220 种建筑/大门/弹簧/资源/怪物（名称或 ID，如 塔 / 大门 / 17007）">
      <div id="palTabs" class="tab-row"></div>
      <div class="palette-scroll">
        <div id="paletteBox" class="palette-grid"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        <div class="sec-title">🚀 快速传送（配合 3D 走位摆建筑）</div>
      </div>
      <div class="tp-row">
        <span>X:</span><input id="tpX" type="number" step="1" value="0">
        <span>Z:</span><input id="tpZ" type="number" step="1" value="0">
        <button id="tpGoBtn" class="primary">🚀 传送</button>
        <button id="tpMidBtn">中路(0,0)</button>
        <button id="tpBlueBtn">🔵蓝王座</button>
        <button id="tpRedBtn">🔴红王座</button>
      </div>
      <div id="tpPlayersRow" class="tp-row" style="font-size:12px;color:#94a3b8"></div>
    </div>

    <div class="card log-card">
      <div class="card-hd">
        <div class="sec-title">👥 同图队友 & 实时共建记录</div>
        <span id="teammatesText" class="badge">暂无</span>
      </div>
      <div id="logBox" class="log-list"></div>
    </div>
  </div>
</div>

<div id="loginModal" class="modal-bg" style="display:none">
  <div class="modal">
    <h2>🏰 登录 3.19 地图编辑器</h2>
    <div class="hint">使用你的游戏账号密码登录。未做完的地图会自动保存为共享进度（标 ⭐进行中），下次登录随时继续！</div>
    <div><label>游戏账号</label><input id="inAcct" autocomplete="username" placeholder="例如 test1 / 986036734"></div>
    <div><label>登录密码</label><input id="inPwd" type="password" autocomplete="current-password"></div>
    <div id="loginErr" class="err"></div>
    <button id="loginBtn" class="primary" style="padding:8px">登录进入编辑器</button>
  </div>
</div>

<script>
(() => {
  const $ = id => document.getElementById(id);
  const cv = $("cv");
  const ctx = cv.getContext("2d");
  const BLD_KINDS = new Set(["weapon_building", "tower", "bunker"]);
  const CAMP_COLOR = { 0: "#eab308", 1: "#3b82f6", 2: "#ef4444" };
  const CAMP_NAME = { 0: "中立", 1: "蓝方", 2: "红方" };

  let sess = null;
  let mapsList = [];
  let state = null;
  let curMapId = 3;
  let activePreset = "warrior";
  let activeCat = "all";
  let mirrorEnabled = true;
  let placeModeAutoSwitched = false;
  let selectedId = null;
  let draggingId = null;
  let panning = false;
  let panStart = null;
  let cam = { cx: 0, cz: 0, scale: 3.0 };
  let hoverWorld = null;
  let lastCursorSent = 0;
  let mapLoadToken = 0;
  let mapLoading = false;
  let writeSeq = 0;
  let latestWriteSeq = 0;
  let opInFlight = 0;
  let mmImg = null;
  let mmImgUrl = "";
  let mmLoaded = false;

  const isMapReady = () => !!state && !mapLoading && state.map_id === curMapId;
  const setControlsBusy = busy => {
    const canPub = !!sess && !!sess.can_publish;
    $("pubBtn").disabled = busy || !canPub;
    $("undoBtn").disabled = busy || !state || !state.my_undo_depth;
    $("clearBldBtn").disabled = busy;
    $("syncRoomBtn").disabled = busy;
    if ($("saveProgBtn")) $("saveProgBtn").disabled = busy;
  };

  function toast(msg) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.style.display = "block";
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.style.display = "none"; }, 3400);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    if (sess && sess.csrf && opts.method && opts.method !== "GET") headers["X-Editor-CSRF"] = sess.csrf;
    const r = await fetch(url, Object.assign({ credentials: "same-origin", headers }, opts));
    const data = await r.json().catch(() => ({}));
    if (r.status === 401) {
      sess = null;
      $("loginModal").style.display = "flex";
      throw new Error(data.error || "请先登录");
    }
    if (!r.ok) throw new Error(data.error || ("请求失败 " + r.status));
    return data;
  }

  function resize() {
    const rect = cv.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    cv.width = Math.max(300, Math.floor(rect.width * dpr));
    cv.height = Math.max(220, Math.floor(rect.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }
  window.addEventListener("resize", resize);

  // EXACT 3.19 client Coordinate3DPosTo2D orientation: +X right, +Z DOWNWARD (matches HD minimap!)
  function w2s(wx, wz) {
    const W = cv.parentElement.getBoundingClientRect().width;
    const H = cv.parentElement.getBoundingClientRect().height;
    return [W / 2 + (wx - cam.cx) * cam.scale, H / 2 + (wz - cam.cz) * cam.scale];
  }
  function s2w(sx, sy) {
    const W = cv.parentElement.getBoundingClientRect().width;
    const H = cv.parentElement.getBoundingClientRect().height;
    return [cam.cx + (sx - W / 2) / cam.scale, cam.cz + (sy - H / 2) / cam.scale];
  }

  function fitCamera() {
    if (!state) return;
    const W = cv.parentElement.getBoundingClientRect().width;
    const H = cv.parentElement.getBoundingClientRect().height;
    const mm = state.minimap;
    if (mm && mm.width > 1 && mm.height > 1) {
      cam.cx = mm.min_x + mm.width / 2;
      cam.cz = mm.min_z + mm.height / 2;
      cam.scale = Math.max(0.6, Math.min(24, Math.min((W - 24) / mm.width, (H - 24) / mm.height)));
    } else if (state.geometry && state.geometry.bounds) {
      const b = state.geometry.bounds;
      cam.cx = (b.min_x + b.max_x) / 2;
      cam.cz = (b.min_z + b.max_z) / 2;
      const sx = (W - 40) / Math.max(40, b.max_x - b.min_x);
      const sz = (H - 40) / Math.max(40, b.max_z - b.min_z);
      cam.scale = Math.max(0.8, Math.min(18, Math.min(sx, sz)));
    }
    draw();
  }

  function ensureMinimapImage() {
    const url = (state && state.minimap && state.minimap.url) ? state.minimap.url : "";
    if (!url) { mmImg = null; mmImgUrl = ""; mmLoaded = false; return; }
    if (url === mmImgUrl) return;
    mmImgUrl = url;
    mmLoaded = false;
    if (typeof Image === "undefined") { mmImg = null; return; }
    const img = new Image();
    img.onload = () => { if (mmImgUrl === url) { mmImg = img; mmLoaded = true; draw(); } };
    img.onerror = () => { if (mmImgUrl === url) { mmImg = null; mmLoaded = false; draw(); } };
    img.src = url;
  }

  function paletteByBaseId(bid) {
    if (!state || !state.palette) return null;
    return state.palette.find(p => p.base_id === bid) || null;
  }

  function entityLabel(ent) {
    const p = paletteByBaseId(ent.base_id);
    if (p) return p.label;
    return ent.kind + "#" + ent.base_id;
  }

  function drawArrow(sx, sy, fx, fz, len, color, lw) {
    const norm = Math.hypot(fx, fz);
    if (norm < 1e-4) return;
    const ux = fx / norm, uz = fz / norm;
    const ex = sx + ux * len, ey = sy + uz * len;
    ctx.strokeStyle = color;
    ctx.lineWidth = lw || 2.2;
    ctx.beginPath();
    ctx.moveTo(sx, sy);
    ctx.lineTo(ex, ey);
    ctx.stroke();
    const head = 6;
    const ang = Math.atan2(uz, ux);
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(ex, ey);
    ctx.lineTo(ex - head * Math.cos(ang - 0.55), ey - head * Math.sin(ang - 0.55));
    ctx.lineTo(ex - head * Math.cos(ang + 0.55), ey - head * Math.sin(ang + 0.55));
    ctx.closePath();
    ctx.fill();
  }

  function draw() {
    const W = cv.parentElement.getBoundingClientRect().width;
    const H = cv.parentElement.getBoundingClientRect().height;
    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = "#0b1220";
    ctx.fillRect(0, 0, W, H);
    if (!state) return;

    // 1. Real 3.19 HD Color Minimap Texture (EXACT Coordinate3DPosTo2D projection!)
    const mm = state.minimap;
    if (mm && mmLoaded && mmImg && typeof ctx.drawImage === "function") {
      const [x0, y0] = w2s(mm.min_x, mm.min_z);
      const [x1, y1] = w2s(mm.min_x + mm.width, mm.min_z + mm.height);
      ctx.drawImage(mmImg, x0, y0, x1 - x0, y1 - y0);
      ctx.strokeStyle = "rgba(56,189,248,0.45)";
      ctx.lineWidth = 1.5;
      ctx.strokeRect(x0, y0, x1 - x0, y1 - y0);
    }

    // 2. Subtle world coordinate grid + X=0 mirror symmetry line
    const step = cam.scale > 4 ? 10 : (cam.scale > 1.8 ? 20 : 50);
    const [wx0, wz0] = s2w(0, 0);
    const [wx1, wz1] = s2w(W, H);
    ctx.lineWidth = 1;
    ctx.strokeStyle = mmLoaded ? "rgba(255,255,255,0.09)" : "rgba(148,163,184,0.16)";
    for (let x = Math.floor(Math.min(wx0, wx1) / step) * step; x <= Math.max(wx0, wx1); x += step) {
      const [sx] = w2s(x, 0);
      ctx.beginPath(); ctx.moveTo(sx, 0); ctx.lineTo(sx, H); ctx.stroke();
    }
    for (let z = Math.floor(Math.min(wz0, wz1) / step) * step; z <= Math.max(wz0, wz1); z += step) {
      const [, sy] = w2s(0, z);
      ctx.beginPath(); ctx.moveTo(0, sy); ctx.lineTo(W, sy); ctx.stroke();
    }
    const [zx, zy] = w2s(0, 0);
    ctx.strokeStyle = "rgba(251,191,36,0.42)";
    ctx.setLineDash([6, 4]);
    ctx.beginPath(); ctx.moveTo(zx, 0); ctx.lineTo(zx, H); ctx.stroke();
    ctx.strokeStyle = "rgba(255,255,255,0.18)";
    ctx.beginPath(); ctx.moveTo(0, zy); ctx.lineTo(W, zy); ctx.stroke();
    ctx.setLineDash([]);

    // 3. Fallback geometry water/starts when no HD minimap exists
    const g = state.geometry || {};
    if (!mmLoaded) {
      for (const w of (g.waters || [])) {
        const [x1, y1] = w2s(w.min_x, w.min_z);
        const [x2, y2] = w2s(w.max_x, w.max_z);
        ctx.fillStyle = "rgba(37,99,235,0.28)";
        ctx.fillRect(Math.min(x1, x2), Math.min(y1, y2), Math.abs(x2 - x1), Math.abs(y2 - y1));
      }
    }

    // 4. Camp anchors (Thrones / Prisons)
    const anc = state.camp_anchors || {};
    const ancMeta = [
      ["blue_throne", "蓝王座", "#3b82f6"], ["red_throne", "红王座", "#ef4444"],
      ["blue_prison", "蓝牢房", "#38bdf8"], ["red_prison", "红牢房", "#fb7185"],
    ];
    for (const [k, label, col] of ancMeta) {
      const a = anc[k];
      if (!a || a.length < 3) continue;
      const [sx, sy] = w2s(a[0], a[2]);
      ctx.fillStyle = col + "33";
      ctx.strokeStyle = col;
      ctx.lineWidth = 1.8;
      ctx.beginPath(); ctx.arc(sx, sy, 10, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#f8fafc";
      ctx.font = "bold 11px Microsoft YaHei,sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(label, sx, sy - 13);
    }

    // 5. All map entities + facing direction arrows
    const ents = state.entities || [];
    for (const e of ents) {
      const [sx, sy] = w2s(e.x, e.z);
      const isSel = e.id === selectedId;
      const isBld = BLD_KINDS.has(e.kind);
      const pal = paletteByBaseId(e.base_id);
      const col = e.kind === "princess" ? "#ec4899" : (CAMP_COLOR[e.camp] || (pal ? pal.color : "#eab308"));
      const yaw = Number(e.yaw_deg || 0);
      const rad = yaw * Math.PI / 180;

      // Facing direction arrow
      drawArrow(sx, sy, Math.sin(rad), Math.cos(rad), isSel ? 22 : 16, isSel ? "#ffffff" : "#fbbf24", isSel ? 2.5 : 1.8);

      ctx.save();
      if (isSel) {
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 3;
        ctx.beginPath(); ctx.arc(sx, sy, 14, 0, Math.PI * 2); ctx.stroke();
      }
      ctx.fillStyle = col;
      ctx.strokeStyle = "#0f172a";
      ctx.lineWidth = 1.6;
      if (isBld) {
        ctx.fillRect(sx - 8, sy - 8, 16, 16);
        ctx.strokeRect(sx - 8, sy - 8, 16, 16);
      } else {
        ctx.beginPath(); ctx.arc(sx, sy, 7, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      }
      ctx.fillStyle = "#ffffff";
      ctx.font = "bold 10px Microsoft YaHei,sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      const lbl = entityLabel(e);
      ctx.fillText(lbl.slice(0, 2), sx, sy);
      ctx.restore();
    }

    // 6. ALL live 3D players in the room (YOU = bright green + facing arrow; OTHERS = team colors + facing arrow!)
    const myAcct = sess ? String(sess.account || "").toLowerCase() : "";
    for (const lp of (state.live_players || [])) {
      const [sx, sy] = w2s(lp.x, lp.z);
      const isMe = (lp.account && String(lp.account).toLowerCase() === myAcct);
      const col = isMe ? "#22c55e" : (lp.camp === 1 ? "#60a5fa" : (lp.camp === 2 ? "#f87171" : "#22d3ee"));
      const fx = typeof lp.fx === "number" ? lp.fx : 0;
      const fz = typeof lp.fz === "number" ? lp.fz : 1;
      drawArrow(sx, sy, fx, fz, isMe ? 24 : 18, col, isMe ? 3 : 2);
      ctx.fillStyle = col;
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = isMe ? 2.5 : 1.5;
      ctx.beginPath(); ctx.arc(sx, sy, isMe ? 7.5 : 6, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.font = "bold 11px Microsoft YaHei,sans-serif";
      ctx.textAlign = "center";
      ctx.fillStyle = "#0f172a";
      ctx.fillText((isMe ? "★" : "") + lp.name, sx + 1, sy - 11);
      ctx.fillStyle = isMe ? "#86efac" : "#f8fafc";
      ctx.fillText((isMe ? "★" : "") + lp.name, sx, sy - 12);
    }

    // 7. Web teammates cursors
    for (const pr of (state.presence || [])) {
      if (sess && pr.account === sess.account) continue;
      if (pr.x == null || pr.z == null) continue;
      const [sx, sy] = w2s(pr.x, pr.z);
      ctx.fillStyle = "#f472b6";
      ctx.beginPath(); ctx.arc(sx, sy, 4.5, 0, Math.PI * 2); ctx.fill();
      ctx.font = "11px Microsoft YaHei,sans-serif";
      ctx.textAlign = "left";
      ctx.fillText("🖱️" + pr.account, sx + 7, sy + 4);
    }

    // 8. Mirror ghost preview when in click-map placement mode
    if ($("placeModeSel") && $("placeModeSel").value === "map" && hoverWorld) {
      const [wx, wz] = hoverWorld;
      const [sx, sy] = w2s(wx, wz);
      ctx.strokeStyle = "rgba(56,189,248,0.85)";
      ctx.lineWidth = 1.5;
      ctx.strokeRect(sx - 8, sy - 8, 16, 16);
      if (mirrorEnabled && Math.abs(wx) >= 0.5) {
        const [mx, my] = w2s(-wx, wz);
        ctx.strokeStyle = "rgba(251,191,36,0.78)";
        ctx.setLineDash([3, 3]);
        ctx.strokeRect(mx - 8, my - 8, 16, 16);
        ctx.setLineDash([]);
      }
    }
  }

  function hitTest(sx, sy) {
    if (!state) return null;
    let best = null, bestD = 16;
    for (const e of (state.entities || [])) {
      const [ex, ey] = w2s(e.x, e.z);
      const d = Math.hypot(ex - sx, ey - sy);
      if (d < bestD) { bestD = d; best = e; }
    }
    return best;
  }

  function renderPalette() {
    const box = $("paletteBox");
    const tabs = $("palTabs");
    if (!box || !state || !state.palette) return;
    const allItems = state.palette;
    const cats = [];
    const seenCat = new Set();
    for (const it of allItems) {
      const g = it.group || "其他";
      if (!seenCat.has(g)) { seenCat.add(g); cats.push(g); }
    }
    if (tabs) {
      tabs.innerHTML = "";
      const mkTab = (val, text) => {
        const b = document.createElement("button");
        b.className = "tab-btn" + (activeCat === val ? " active" : "");
        b.textContent = text;
        b.onclick = () => { activeCat = val; renderPalette(); };
        tabs.appendChild(b);
      };
      mkTab("all", `全部(${allItems.length})`);
      for (const g of cats) {
        const cnt = allItems.filter(x => (x.group || "其他") === g).length;
        mkTab(g, `${g}(${cnt})`);
      }
    }
    const q = ($("palSearch") ? $("palSearch").value : "").trim().toLowerCase();
    box.innerHTML = "";
    const filtered = allItems.filter(it => {
      if (activeCat !== "all" && (it.group || "其他") !== activeCat) return false;
      if (!q) return true;
      return String(it.label || "").toLowerCase().includes(q)
        || String(it.key || "").toLowerCase().includes(q)
        || String(it.base_id || "").includes(q);
    });
    for (const it of filtered) {
      const btn = document.createElement("button");
      btn.className = "tile" + (it.key === activePreset ? " active" : "");
      btn.title = `${it.label} (NpcBase=${it.base_id})\n点击即可按当前放置方式放置！`;
      const dot = document.createElement("span");
      dot.className = "tile-dot";
      dot.style.background = it.color || "#38bdf8";
      const meta = document.createElement("div");
      meta.className = "tile-meta";
      const nm = document.createElement("span");
      nm.className = "tile-name";
      nm.textContent = it.label;
      const sb = document.createElement("span");
      sb.className = "tile-sub";
      sb.textContent = "#" + it.base_id;
      meta.appendChild(nm);
      meta.appendChild(sb);
      btn.appendChild(dot);
      btn.appendChild(meta);
      btn.onclick = () => onTileClick(it);
      box.appendChild(btn);
    }
  }

  function currentCampVal() {
    const v = $("campSel") ? $("campSel").value : "auto";
    return v === "auto" ? "auto" : Number(v);
  }
  function currentYawVal() {
    const v = $("yawSel") ? $("yawSel").value : "follow";
    return v === "follow" ? "follow" : Number(v);
  }

  function onTileClick(it) {
    activePreset = it.key;
    renderPalette();
    const pm = $("placeModeSel") ? $("placeModeSel").value : "map";
    if (pm === "map") {
      toast(`已选中【${it.label}】，在左侧高清地图上左键点击即可放置！`);
      return;
    }
    const fwd = pm === "fwd3" ? 3.0 : (pm === "fwd5" ? 5.0 : 0.0);
    doOp({
      op: "place_at_player",
      preset: it.key,
      camp: currentCampVal(),
      yaw_deg: currentYawVal(),
      forward_dist: fwd,
      mirror: mirrorEnabled,
    });
  }

  function renderInspector() {
    const bar = $("selBar");
    if (!bar) return;
    if (!state || selectedId == null) { bar.style.display = "none"; return; }
    const ent = (state.entities || []).find(e => e.id === selectedId);
    if (!ent) { selectedId = null; bar.style.display = "none"; return; }
    bar.style.display = "flex";
    $("selTitle").textContent = `#${ent.id} ${entityLabel(ent)}`;
    $("selX").value = ent.x;
    $("selZ").value = ent.z;
    $("selYaw").value = Math.round(Number(ent.yaw_deg || 0));
  }

  function renderTable() {
    const tbody = $("entTbody");
    if (!tbody || !state) return;
    const onlyBld = $("onlyBldChk") && $("onlyBldChk").checked;
    const ents = (state.entities || []).filter(e => !onlyBld || BLD_KINDS.has(e.kind));
    if ($("tblCnt")) $("tblCnt").textContent = String(ents.length);
    tbody.innerHTML = "";
    for (const e of ents) {
      const tr = document.createElement("tr");
      tr.className = "ent-row" + (e.id === selectedId ? " selected" : "");
      tr.onclick = () => { selectedId = e.id; renderInspector(); renderTable(); draw(); };

      const tdId = document.createElement("td"); tdId.textContent = "#" + e.id;
      const tdNm = document.createElement("td"); tdNm.textContent = entityLabel(e);
      const tdCp = document.createElement("td");
      const sp = document.createElement("span");
      sp.className = "camp-tag camp-" + (e.camp || 0);
      sp.textContent = CAMP_NAME[e.camp] || "中立";
      tdCp.appendChild(sp);
      const tdPos = document.createElement("td");
      tdPos.textContent = `${Number(e.x).toFixed(1)}, ${Number(e.z).toFixed(1)}`;
      const tdYaw = document.createElement("td");
      tdYaw.textContent = `${Math.round(Number(e.yaw_deg || 0))}°`;
      const tdOp = document.createElement("td");

      const mkBtn = (txt, cls, fn) => {
        const b = document.createElement("button");
        b.className = "mini-btn" + (cls ? " " + cls : "");
        b.textContent = txt;
        b.onclick = ev => { ev.stopPropagation(); fn(); };
        return b;
      };
      tdOp.appendChild(mkBtn("旋+45°", "", () => doOp({ op: "rotate", id: e.id, delta: 45 })));
      tdOp.appendChild(mkBtn("阵营", "", () => doOp({ op: "set_camp", id: e.id, camp: ((e.camp || 0) + 1) % 3 })));
      tdOp.appendChild(mkBtn("飞", "", () => doOp({ op: "teleport", x: Number(e.x), z: Number(e.z) })));
      tdOp.appendChild(mkBtn("删", "danger", () => { if (selectedId === e.id) selectedId = null; doOp({ op: "delete", id: e.id }); }));

      tr.appendChild(tdId); tr.appendChild(tdNm); tr.appendChild(tdCp);
      tr.appendChild(tdPos); tr.appendChild(tdYaw); tr.appendChild(tdOp);
      tbody.appendChild(tr);
    }
  }

  function renderTeleportPlayers() {
    const row = $("tpPlayersRow");
    if (!row || !state) return;
    row.innerHTML = "";
    const lps = state.live_players || [];
    if (!lps.length) {
      row.textContent = "提示：进入 3D 战局后，这里会显示全部在线队友，可一键传送过去汇合；也可在左图 Shift+左键 瞬移！";
      return;
    }
    const lbl = document.createElement("span");
    lbl.textContent = "局内玩家一键汇合：";
    row.appendChild(lbl);
    for (const lp of lps) {
      const b = document.createElement("button");
      b.className = "mini-btn";
      b.textContent = `🤝 ${lp.name} (${lp.x.toFixed(0)},${lp.z.toFixed(0)})`;
      b.onclick = () => doOp({ op: "teleport", x: Number(lp.x), z: Number(lp.z) });
      row.appendChild(b);
    }
  }

  function renderMeta() {
    if (!state) return;
    ensureMinimapImage();
    $("revBadge").textContent = `共享 r${state.collab_revision} / 公共 r${state.public_revision}`;
    $("cntBadge").textContent = `${(state.entities || []).length}/${state.max_entities}`;
    $("undoBtn").textContent = `↩️ 撤销 (${state.my_undo_depth || 0})`;
    $("undoBtn").disabled = mapLoading || !state.my_undo_depth;
    const names = (state.presence || []).map(p => p.account);
    const liveCnt = (state.live_players || []).length;
    $("onlineBadge").textContent = `同图: 网页${names.length} · 局内${liveCnt}`;
    if ($("teammatesText")) $("teammatesText").textContent = names.length ? names.join("、") : "仅你一人";

    const rm = state.my_room;
    const mp = state.my_player;
    if ($("roomBadge")) {
      if (rm && rm.in_battle) {
        $("roomBadge").textContent = `游戏中: 房#${rm.room_id} ${rm.map_name}`;
        $("roomBadge").className = "badge online";
        if (!placeModeAutoSwitched && $("placeModeSel")) {
          $("placeModeSel").value = "feet";
          placeModeAutoSwitched = true;
          updateModeHint();
        }
      } else if (rm) {
        $("roomBadge").textContent = `准备房#${rm.room_id} ${rm.map_name}`;
        $("roomBadge").className = "badge warn";
      } else {
        $("roomBadge").textContent = "未进房间";
        $("roomBadge").className = "badge";
      }
    }
    if ($("posBadge")) {
      if (mp) {
        $("posBadge").textContent = `X:${mp.x.toFixed(1)} Y:${mp.y.toFixed(1)} Z:${mp.z.toFixed(1)} 朝向:${Math.round(mp.yaw_deg || 0)}°`;
        if ($("peaceBtn")) {
          $("peaceBtn").classList.toggle("active", !!mp.peace_mode);
          $("peaceBtn").textContent = mp.peace_mode ? "🕊️ 和平: 开" : "🕊️ 和平: 关";
        }
      } else {
        $("posBadge").textContent = "未在当前图3D中";
      }
    }

    const logBox = $("logBox");
    if (logBox) {
      logBox.innerHTML = "";
      for (const item of (state.recent_log || []).slice().reverse()) {
        const div = document.createElement("div");
        div.className = "log-item";
        const t = new Date((item.ts || 0) * 1000);
        const hh = String(t.getHours()).padStart(2, "0"), mm = String(t.getMinutes()).padStart(2, "0");
        div.textContent = `[${hh}:${mm}] ${item.account}: ${item.text}`;
        logBox.appendChild(div);
      }
    }
    renderInspector();
    renderTable();
    renderTeleportPlayers();
  }

  function updateModeHint() {
    const pm = $("placeModeSel") ? $("placeModeSel").value : "map";
    if ($("modeHintBadge")) {
      $("modeHintBadge").textContent = pm === "map"
        ? "左键: 点击地图放置 · 拖拽已有建筑移动 · Shift+点击瞬移"
        : "左键: 选中/拖拽建筑 · 右侧点击方块即放脚下/前方 · Shift+点击瞬移";
    }
  }

  function applyFreshState(fresh, tok, expectedMapId) {
    if (tok !== mapLoadToken || !fresh || fresh.map_id !== expectedMapId || fresh.map_id !== curMapId) return false;
    state = fresh;
    renderMeta();
    draw();
    return true;
  }

  async function maybeFollowRoom(room) {
    if (!room || !room.map_id || !($("followRoomChk") && $("followRoomChk").checked)) return;
    const rmid = Number(room.map_id);
    if (!rmid || rmid === curMapId || mapLoading) return;
    if (!mapsList.some(m => Number(m.map_id) === rmid)) return;
    $("mapSel").value = String(rmid);
    toast(`已自动跟随你的游戏房间切换到【${room.map_name}】(ID=${rmid})`);
    await loadMap(rmid, true);
  }

  async function loadMap(mid, refit = false) {
    const targetMid = Number(mid);
    const tok = ++mapLoadToken;
    curMapId = targetMid;
    mapLoading = true;
    selectedId = null;
    draggingId = null;
    setControlsBusy(true);
    try {
      const fresh = await api("/api/editor/state?map_id=" + targetMid);
      if (tok !== mapLoadToken) return;
      state = fresh;
      mapLoading = false;
      setControlsBusy(false);
      renderPalette();
      renderMeta();
      if (refit) fitCamera(); else draw();
    } catch (e) {
      if (tok === mapLoadToken) { mapLoading = false; setControlsBusy(false); }
      toast(e.message);
    }
  }

  async function refreshMaps() {
    const d = await api("/api/editor/maps");
    mapsList = d.maps || [];
    const sel = $("mapSel");
    sel.innerHTML = "";
    for (const m of mapsList) {
      const opt = document.createElement("option");
      opt.value = m.map_id;
      const inProg = Number(m.collab_revision || 0) > 0 ? `⭐进行中 r${m.collab_revision} · ` : "";
      const liveTag = Number(m.live_players || 0) > 0 ? ` · 🎮${m.live_players}人` : "";
      opt.textContent = `${inProg}[${m.mode_name}] ${m.map_name} (ID:${m.map_id} · ${m.collab_buildings}建筑${liveTag})`;
      sel.appendChild(opt);
    }
    let initMid = mapsList.length ? mapsList[0].map_id : 3;
    if (d.my_room && d.my_room.map_id && mapsList.some(m => m.map_id === d.my_room.map_id)) {
      initMid = d.my_room.map_id;
    } else if (mapsList.some(m => m.map_id === curMapId)) {
      initMid = curMapId;
    }
    curMapId = initMid;
    sel.value = String(curMapId);
    await loadMap(curMapId, true);
  }

  async function doOp(payload) {
    if (!isMapReady()) return;
    const targetMid = state.map_id;
    const tok = mapLoadToken;
    const seq = ++writeSeq;
    opInFlight++;
    const autoSync = !($("autoSyncChk") && !$("autoSyncChk").checked);
    try {
      const res = await api("/api/editor/op", {
        method: "POST",
        body: JSON.stringify(Object.assign({ map_id: targetMid, auto_sync: autoSync }, payload)),
      });
      if (tok !== mapLoadToken || targetMid !== curMapId) return;
      if (seq < latestWriteSeq) return;
      latestWriteSeq = seq;
      applyFreshState(res, tok, targetMid);
      if (res && res.added_ids && res.added_ids.length) {
        selectedId = res.added_ids[0];
        renderInspector();
        renderTable();
        draw();
      }
      if (res && res.message) toast(res.message);
      else if (res && res.synced_rooms > 0) toast(`已同步到游戏房间 (${res.synced_rooms} 房)`);
    } catch (e) {
      toast(e.message);
      if (tok === mapLoadToken && curMapId === targetMid) loadMap(targetMid, false);
    } finally {
      opInFlight = Math.max(0, opInFlight - 1);
    }
  }

  function applySession(s) {
    sess = s;
    $("loginModal").style.display = "none";
    $("userBadge").textContent = s.account + (s.can_publish ? " (可发布)" : " (共建成员)");
    $("pubBtn").style.display = s.can_publish ? "" : "none";
    $("syncOsmWrap").style.display = s.can_publish ? "inline-flex" : "none";
    setControlsBusy(mapLoading);
  }

  // Canvas interactions: right-drag pan, wheel zoom, Shift+click teleport, left-click select/drag OR place on map
  cv.addEventListener("contextmenu", e => e.preventDefault());
  cv.addEventListener("mousedown", e => {
    const r = cv.getBoundingClientRect();
    const sx = e.clientX - r.left, sy = e.clientY - r.top;
    if (e.button === 2 || e.button === 1) {
      panning = true; panStart = { sx, sy, cx: cam.cx, cz: cam.cz };
      return;
    }
    if (e.button !== 0 || !isMapReady()) return;
    const [wx, wz] = s2w(sx, sy);
    if (e.shiftKey) {
      doOp({ op: "teleport", x: Math.round(wx * 10) / 10, z: Math.round(wz * 10) / 10 });
      return;
    }
    const hit = hitTest(sx, sy);
    if (hit) {
      selectedId = hit.id;
      draggingId = hit.id;
      renderInspector(); renderTable(); draw();
      return;
    }
    const pm = $("placeModeSel") ? $("placeModeSel").value : "map";
    if (pm === "map") {
      doOp({
        op: "place",
        preset: activePreset,
        camp: currentCampVal(),
        yaw_deg: currentYawVal(),
        x: Math.round(wx * 10) / 10,
        z: Math.round(wz * 10) / 10,
        mirror: mirrorEnabled,
      });
    } else {
      selectedId = null;
      renderInspector(); renderTable(); draw();
    }
  });
  cv.addEventListener("mousemove", e => {
    const r = cv.getBoundingClientRect();
    const sx = e.clientX - r.left, sy = e.clientY - r.top;
    if (panning && panStart) {
      cam.cx = panStart.cx - (sx - panStart.sx) / cam.scale;
      cam.cz = panStart.cz - (sy - panStart.sy) / cam.scale;
      draw(); return;
    }
    const [wx, wz] = s2w(sx, sy);
    hoverWorld = [wx, wz];
    $("hud").textContent = `鼠标坐标: (X=${wx.toFixed(1)}, Z=${wz.toFixed(1)}) | 缩放 ${cam.scale.toFixed(1)}x | 右键平移 · 滚轮缩放 · Shift+左键瞬移`;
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
    const factor = e.deltaY < 0 ? 1.16 : 1 / 1.16;
    cam.scale = Math.max(0.5, Math.min(32, cam.scale * factor));
    draw();
  }, { passive: false });

  // Keyboard shortcuts
  window.addEventListener("keydown", e => {
    if (document.activeElement && ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") { e.preventDefault(); doOp({ op: "undo" }); return; }
    if (e.key.toLowerCase() === "r" && selectedId != null) { e.preventDefault(); doOp({ op: "rotate", id: selectedId, delta: e.shiftKey ? 90 : 45 }); return; }
    if (selectedId == null || !state) return;
    const ent = state.entities.find(x => x.id === selectedId);
    if (!ent) return;
    if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); doOp({ op: "delete", id: selectedId }); selectedId = null; return; }
    const step = e.shiftKey ? 0.2 : 1.0;
    if (e.key === "ArrowRight") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x + step, z: ent.z }); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x - step, z: ent.z }); }
    else if (e.key === "ArrowUp") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x, z: ent.z - step }); }
    else if (e.key === "ArrowDown") { e.preventDefault(); doOp({ op: "move", id: selectedId, x: ent.x, z: ent.z + step }); }
  });

  // UI bindings
  $("mapSel").onchange = e => loadMap(e.target.value, true);
  if ($("palSearch")) $("palSearch").oninput = () => renderPalette();
  if ($("placeModeSel")) $("placeModeSel").onchange = () => { updateModeHint(); draw(); };
  if ($("onlyBldChk")) $("onlyBldChk").onchange = () => renderTable();
  $("undoBtn").onclick = () => doOp({ op: "undo" });
  if ($("rot45Btn")) $("rot45Btn").onclick = () => doOp(selectedId != null ? { op: "rotate", id: selectedId, delta: 45 } : { op: "rotate", delta: 45 });
  if ($("rot90Btn")) $("rot90Btn").onclick = () => doOp(selectedId != null ? { op: "rotate", id: selectedId, delta: 90 } : { op: "rotate", delta: 90 });
  if ($("moveLastBtn")) $("moveLastBtn").onclick = () => doOp({ op: "move_last_to_player" });
  if ($("delNearBtn")) $("delNearBtn").onclick = () => doOp({ op: "delete_nearest_to_player" });
  if ($("mirrorBtn")) $("mirrorBtn").onclick = () => {
    mirrorEnabled = !mirrorEnabled;
    $("mirrorBtn").classList.toggle("active", mirrorEnabled);
    $("mirrorBtn").textContent = mirrorEnabled ? "🪞 双边镜像: 开" : "🪞 双边镜像: 关";
    draw();
  };
  if ($("peaceBtn")) $("peaceBtn").onclick = () => doOp({ op: "peace" });
  if ($("extendBtn")) $("extendBtn").onclick = () => doOp({ op: "extend" });
  $("clearBldBtn").onclick = () => { if (confirm("仅清空本图所有建筑（保留传送门/弹簧/公主/资源/怪物）？可随时撤销。")) doOp({ op: "clear_buildings" }); };
  $("resetViewBtn").onclick = fitCamera;
  if ($("zoomInBtn")) $("zoomInBtn").onclick = () => { cam.scale = Math.min(32, cam.scale * 1.25); draw(); };
  if ($("zoomOutBtn")) $("zoomOutBtn").onclick = () => { cam.scale = Math.max(0.5, cam.scale / 1.25); draw(); };
  if ($("centerMeBtn")) $("centerMeBtn").onclick = () => {
    if (state && state.my_player) { cam.cx = state.my_player.x; cam.cz = state.my_player.z; cam.scale = Math.max(cam.scale, 4.5); draw(); }
    else toast("你当前不在该地图的 3D 战局中");
  };
  if ($("saveProgBtn")) $("saveProgBtn").onclick = async () => {
    await doOp({ op: "save_progress" });
    refreshMapsListLabelsOnly();
  };
  async function refreshMapsListLabelsOnly() {
    try {
      const d = await api("/api/editor/maps");
      mapsList = d.maps || [];
      const sel = $("mapSel");
      const cur = String(curMapId);
      sel.innerHTML = "";
      for (const m of mapsList) {
        const opt = document.createElement("option");
        opt.value = m.map_id;
        const inProg = Number(m.collab_revision || 0) > 0 ? `⭐进行中 r${m.collab_revision} · ` : "";
        const liveTag = Number(m.live_players || 0) > 0 ? ` · 🎮${m.live_players}人` : "";
        opt.textContent = `${inProg}[${m.mode_name}] ${m.map_name} (ID:${m.map_id} · ${m.collab_buildings}建筑${liveTag})`;
        sel.appendChild(opt);
      }
      sel.value = cur;
    } catch {}
  }

  // Inspector controls
  if ($("selRotM45")) $("selRotM45").onclick = () => selectedId && doOp({ op: "rotate", id: selectedId, delta: -45 });
  if ($("selRotP45")) $("selRotP45").onclick = () => selectedId && doOp({ op: "rotate", id: selectedId, delta: 45 });
  if ($("selRotP90")) $("selRotP90").onclick = () => selectedId && doOp({ op: "rotate", id: selectedId, delta: 90 });
  $("selCamp1").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 1 });
  $("selCamp2").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 2 });
  $("selCamp0").onclick = () => selectedId && doOp({ op: "set_camp", id: selectedId, camp: 0 });
  if ($("selApply")) $("selApply").onclick = async () => {
    if (!selectedId) return;
    await doOp({ op: "move", id: selectedId, x: Number($("selX").value), z: Number($("selZ").value) });
    await doOp({ op: "rotate", id: selectedId, yaw_deg: Number($("selYaw").value) });
  };
  if ($("selTp")) $("selTp").onclick = () => selectedId && doOp({ op: "teleport", x: Number($("selX").value), z: Number($("selZ").value) });
  $("selDel").onclick = () => { if (selectedId) { const id = selectedId; selectedId = null; doOp({ op: "delete", id }); } };

  // Quick teleport buttons
  if ($("tpGoBtn")) $("tpGoBtn").onclick = () => doOp({ op: "teleport", x: Number($("tpX").value), z: Number($("tpZ").value) });
  if ($("tpMidBtn")) $("tpMidBtn").onclick = () => doOp({ op: "teleport", x: 0, z: 0 });
  if ($("tpBlueBtn")) $("tpBlueBtn").onclick = () => {
    const a = state && state.camp_anchors && state.camp_anchors.blue_throne;
    doOp({ op: "teleport", x: a ? Number(a[0]) : -60, z: a ? Number(a[2]) : -40 });
  };
  if ($("tpRedBtn")) $("tpRedBtn").onclick = () => {
    const a = state && state.camp_anchors && state.camp_anchors.red_throne;
    doOp({ op: "teleport", x: a ? Number(a[0]) : 60, z: a ? Number(a[2]) : -40 });
  };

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

  // Poll shared state + ALL live player positions every 1.2s for smooth real-time radar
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
  }, 1200);

  // Boot
  updateModeHint();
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
