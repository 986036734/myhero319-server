"""3.19 Batch 4 Deep-Native Combat Mechanics, Arsenal Profession Challenge, Scene Gizmos & Pet Control.

Wires previously unused 3.19 `.tbl32` tables and native `04/*`, `07/3f..40,6f..70`, `09/*` opcodes:
- ArsenalData.tbl32 (10 rows) -> 07/3f->40 profession challenge, login 07/6f & 07/70, 04/84 target notice
- ChatMotion.tbl32 (14 rows) + EmoticonInfo.tbl32 (50 rows) -> 04/ac->04/ad facial/emote broadcast
- ItemBuffEffect.tbl32 (34 rows) + StatusBase.tbl32 (340 rows) + SkillBase.tbl32 (177 rows) ->
  authoritative cooldown/duration lookup & persistent timed item buffs (double exp/star)
- SceneObj.tbl32 (316 rows) + Battle scene gizmos:
  - 04/25 small spring & 04/81 occupation spring -> 04/28 S2C_NotifyUserJumpWithHeightCommand
  - 04/26 big spring compress -> 04/45 S2C_EndShootFromBigSpringCommand
  - 04/5f telescopic bridge toggle -> 04/8b S2C_NotifyShowDirectSignCommand
  - 04/42..43 help-carry start/end -> 04/89 S2C_FreshHelperNumCommand
  - 04/6c user drift -> 04/6d S2C_NotifyUserDriftCommand broadcast
  - 04/7c watch next/prev player & 04/7f watch camp -> 04/7d S2C_SendWatchUserDataCommand
  - 04/61 help throw pos ack & 04/8a in-war buff box encoder
  - 09/03 pet/summon control -> 09/02 move speed & 09/04 camp sync

Authority annotations:
- All wire formats, opcodes, and `.tbl32` rows are [原版已验证] from 3.19 client assets.
- Small spring launch height (`bigjump=10.0`/`bigjumpEx=10.0`) & telescopic bridge offset (`revPosZ=-14.965662`) are [原版已验证] from `myhero.ini`; daily profession challenge attempt cap (5/day) is [重构版自定].
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import struct
import threading
import time
from typing import Any

from server import myhero_postauth_codec as post
from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_p2 import encode_system_message

PHASE = post.PostAuthPhase
MAX_DAILY_PROF_CHALLENGES = 5  # [重构版自定]


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class B4Store319:
    """SQLite WAL persistence for Arsenal profession challenge stars and active ItemBuffEffect buffs."""

    def __init__(self, database: Path):
        self.path = Path(database)
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return closing(conn)

    def _init_schema(self) -> None:
        with self._connect() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS profession_challenges_319 (
                    char_id INTEGER NOT NULL,
                    prof_id INTEGER NOT NULL,
                    prof_lv INTEGER NOT NULL,
                    stars INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, prof_id, prof_lv)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS profession_challenge_quota_319 (
                    char_id INTEGER NOT NULL,
                    day_key TEXT NOT NULL,
                    used_times INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, day_key)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS item_buffs_319 (
                    char_id INTEGER NOT NULL,
                    buff_id INTEGER NOT NULL,
                    expire_sec INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (char_id, buff_id)
                )"""
            )

    def get_challenge_quota(self, char_id: int) -> tuple[int, int]:
        today = _utc_day()
        with self._connect() as db, db:
            row = db.execute(
                "SELECT used_times FROM profession_challenge_quota_319 WHERE char_id=? AND day_key=?",
                (char_id, today),
            ).fetchone()
            used = int(row[0]) if row else 0
            left = max(0, MAX_DAILY_PROF_CHALLENGES - used)
            return left, MAX_DAILY_PROF_CHALLENGES

    def consume_challenge_attempt(self, char_id: int, prof_id: int, prof_lv: int, stars: int = 3) -> tuple[bool, int, bool]:
        """Returns (ok, left_times, is_first_time)."""
        today = _utc_day()
        with self._connect() as db, db:
            row = db.execute(
                "SELECT used_times FROM profession_challenge_quota_319 WHERE char_id=? AND day_key=?",
                (char_id, today),
            ).fetchone()
            used = int(row[0]) if row else 0
            if used >= MAX_DAILY_PROF_CHALLENGES:
                return False, 0, False
            new_used = used + 1
            db.execute(
                "INSERT INTO profession_challenge_quota_319(char_id,day_key,used_times) VALUES (?,?,?) "
                "ON CONFLICT(char_id,day_key) DO UPDATE SET used_times=excluded.used_times",
                (char_id, today, new_used),
            )
            prev = db.execute(
                "SELECT stars FROM profession_challenges_319 WHERE char_id=? AND prof_id=? AND prof_lv=?",
                (char_id, prof_id, prof_lv),
            ).fetchone()
            is_first = prev is None
            best = max(stars, int(prev[0]) if prev else 0)
            db.execute(
                "INSERT INTO profession_challenges_319(char_id,prof_id,prof_lv,stars) VALUES (?,?,?,?) "
                "ON CONFLICT(char_id,prof_id,prof_lv) DO UPDATE SET stars=excluded.stars",
                (char_id, prof_id, prof_lv, best),
            )
            return True, max(0, MAX_DAILY_PROF_CHALLENGES - new_used), is_first

    def list_challenges(self, char_id: int) -> list[tuple[int, int, int]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT prof_id, prof_lv, stars FROM profession_challenges_319 WHERE char_id=? ORDER BY prof_id, prof_lv",
                (char_id,),
            ).fetchall()
        return [(int(r[0]), int(r[1]), int(r[2])) for r in rows]

    def set_item_buff(self, char_id: int, buff_id: int, duration_sec: int) -> int:
        exp = int(time.time()) + max(60, duration_sec)
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO item_buffs_319(char_id,buff_id,expire_sec) VALUES (?,?,?) "
                "ON CONFLICT(char_id,buff_id) DO UPDATE SET expire_sec=excluded.expire_sec",
                (char_id, buff_id, exp),
            )
        return exp

    def active_item_buffs(self, char_id: int) -> list[tuple[int, int]]:
        now = int(time.time())
        with self._connect() as db:
            rows = db.execute(
                "SELECT buff_id, expire_sec FROM item_buffs_319 WHERE char_id=? AND expire_sec > ?",
                (char_id, now),
            ).fetchall()
        return [(int(r[0]), int(r[1])) for r in rows]


class B4MechanicsService319:
    """Authoritative 3.19 Batch 4 service for Arsenal, Emotes, Buff/Skill tables, Scene Gizmos & Pets."""

    def __init__(
        self,
        database: Path,
        rooms319: Any,
        *,
        catalog: TableCatalog319 | None = None,
        sessions_provider=None,
    ):
        self.store = B4Store319(database)
        self.rooms319 = rooms319
        self.catalog = catalog or default_catalog319()
        self.sessions_provider = sessions_provider or (lambda: [])
        self._lock = threading.RLock()

        # Index all Batch 4 native 3.19 tables ([原版已验证])
        self.arsenal_by_key: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["ID"]), int(r["Level"])): r for r in self.catalog.tables["ArsenalData"]["rows"]
        }
        self.chat_motions: dict[int, dict[str, Any]] = self.catalog.by_id("ChatMotion")
        self.emoticons: dict[int, dict[str, Any]] = self.catalog.by_id("EmoticonInfo")
        self.item_buffs: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["BuffOverTimeType"]), int(r["ID"])): r for r in self.catalog.tables["ItemBuffEffect"]["rows"]
        }
        self.status_base: dict[int, dict[str, Any]] = self.catalog.by_id("StatusBase")
        self.skill_base_rows: list[dict[str, Any]] = list(self.catalog.tables["SkillBase"]["rows"])
        self.skill_base: dict[int, dict[str, Any]] = self.catalog.by_id("SkillBase")
        self.scene_objs: dict[int, dict[str, Any]] = self.catalog.by_id("SceneObj")

        # In-memory transient battle gizmo states
        self._help_carriers: dict[int, set[int]] = {}  # carrier_cid -> set of helper_cids
        self._helper_target: dict[int, int] = {}       # helper_cid -> carrier_cid
        self._watch_target: dict[int, int] = {}        # watcher_cid -> target_cid
        self._bridge_extended: dict[int, bool] = {}    # npc_id -> extended bool
        self._pet_actions: dict[int, int] = {}         # char_id -> petAction byte

    # ---- Native Table Lookups ----

    def skill_cooldown_ms(self, skill_id: int) -> int:
        row = self.skill_base.get(skill_id)
        if not row:
            return 500
        return max(0, int(row.get("coolDownTimeInMsec", 0) or row.get("cd", 0) or 0))

    def status_duration_ms(self, status_id: int) -> int:
        row = self.status_base.get(status_id)
        if not row:
            return 0
        return max(0, int(row.get("timeInMsec", 0) or row.get("lastTime", 0) or 0))

    @staticmethod
    def encode_open_in_war_box(npc_base_id: int, user_id: int) -> bytes:
        return struct.pack("<BBII", 4, 0x8A, npc_base_id, user_id)

    # ---- Login Bootstrap ----

    def encode_profession_challenges(self, char_id: int) -> list[bytes]:
        left, mx = self.store.get_challenge_quota(char_id)
        rows = self.store.list_challenges(char_id)
        body = b"".join(struct.pack("<BBB", pid, plv, st) for pid, plv, st in rows)
        return [
            struct.pack("<BBBBB", 7, 0x6F, left & 0xFF, mx & 0xFF, len(rows) & 0xFF) + body,
            struct.pack("<BBBB", 7, 0x70, left & 0xFF, mx & 0xFF),
        ]

    def login_bootstrap_frames(self, char_id: int) -> list[bytes]:
        with self._lock:
            return self.encode_profession_challenges(char_id)

    # ---- C2S Dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x07 and sub == 0x3F:
            return True
        if fam == 0x04 and sub in (0x0D, 0x0E, 0x25, 0x26, 0x42, 0x43, 0x5F, 0x61, 0x6C, 0x7C, 0x7F, 0x81, 0xAC):
            return True
        if fam == 0x09 and sub == 0x03:
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        cid = session.selected_character_id
        if cid is None:
            return []
        fam, sub = payload[0], payload[1]
        with self._lock:
            if fam == 0x07 and sub == 0x3F and len(payload) == 4:
                return self._handle_profession_challenge(cid, payload[2], payload[3])
            if fam == 0x04:
                return self._handle_scene_gizmo(session, cid, sub, payload)
            if fam == 0x09 and sub == 0x03 and len(payload) == 3:
                return self._handle_pet_control(session, cid, payload[2])
        return []

    # ---- Arsenal Profession Challenge (07/3f -> 07/40 + 07/70 + 04/84) ----

    def _handle_profession_challenge(self, cid: int, prof_id: int, prof_lv: int) -> list[bytes]:
        if (prof_id, prof_lv) not in self.arsenal_by_key:
            return [encode_system_message("该职业挑战关卡配置不存在")]
        ok, left, is_first = self.store.consume_challenge_attempt(cid, prof_id, prof_lv, stars=3)
        if not ok:
            return [encode_system_message("今日职业挑战次数已用完")]
        return [
            struct.pack("<BBBBBI", 7, 0x40, prof_id & 0xFF, prof_lv & 0xFF, 3, left),
            struct.pack("<BBBB", 7, 0x70, left & 0xFF, MAX_DAILY_PROF_CHALLENGES & 0xFF),
            struct.pack("<BBBB?", 4, 0x84, prof_id & 0xFF, prof_lv & 0xFF, is_first),
        ]

    # ---- Scene Gizmos & Facial Motions (04/*) ----

    def _room_peers(self, session: Any, cid: int) -> list[Any]:
        with self.rooms319.lock:
            if cid in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(cid)
                if room is not None:
                    return [self.rooms319.members[p.char_id] for p in room.players if p.char_id in self.rooms319.members]
        return [
            s for s in self.sessions_provider()
            if getattr(s, "selected_character_id", None) is not None
            and s.postauth_machine.phase == session.postauth_machine.phase
        ]

    def _broadcast_peers(self, session: Any, cid: int, frames: list[bytes], *, include_self: bool = True) -> list[bytes]:
        for peer in self._room_peers(session, cid):
            if peer is not session:
                peer.pending_frames.extend(frames)
        return list(frames) if include_self else []

    def _handle_scene_gizmo(self, session: Any, cid: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x0D and len(payload) == 10:  # C2S_RequestUserLockUserCommand -> 04/0c
            target_type, target_id = struct.unpack_from("<II", payload, 2)
            return self._broadcast_peers(session, cid, [struct.pack("<BBIII", 4, 0x0C, cid, target_type, target_id)])

        if sub == 0x0E:  # C2S_RequestUserUnLockUserCommand -> 04/0f
            return self._broadcast_peers(session, cid, [struct.pack("<BBI", 4, 0x0F, cid)])

        if sub == 0xAC and len(payload) == 4:  # C2S_RequestPlayFacialActionCommand -> 04/ad
            action_id, = struct.unpack_from("<H", payload, 2)
            row = self.chat_motions.get(action_id)
            if row is None:
                return []
            role_lv = getattr(getattr(session.postauth_machine, "character", None), "level", 1) or 1
            lvl_store = getattr(session, "level_store", None)
            acct = getattr(session, "authenticated_account", None)
            if lvl_store is not None and acct:
                try:
                    role_lv = int(lvl_store.get_for_account(acct).level) or role_lv
                except Exception:
                    pass
            if role_lv < int(row.get("minLevel", 1)):
                return [encode_system_message(f"需要达到 {row['minLevel']} 级才可使用该交互动作")]
            return self._broadcast_peers(session, cid, [struct.pack("<BBIH", 4, 0xAD, cid, action_id)])

        if sub in (0x25, 0x81) and len(payload) == 6:  # Small spring / Occupation spring -> 04/28
            from server.myhero_319_map_geometry import default_map_geometry319
            geom = default_map_geometry319()
            pos = self._current_pos(cid)
            mode_type = self._current_mode_type(cid)
            jump_h = geom.small_spring_jump_height(mode_type)
            jump_frame = struct.pack("<BBIfff", 4, 0x28, cid, jump_h, pos[0], pos[2])
            return self._broadcast_peers(session, cid, [jump_frame])

        if sub == 0x26 and len(payload) == 6:  # Big spring compress -> real 3.19 .shapes Tanhuang + 04/3a, 04/3c, 04/45
            from server.myhero_319_map_geometry import default_map_geometry319
            npc_id, = struct.unpack_from("<I", payload, 2)
            geom = default_map_geometry319()
            pos = self._current_pos(cid)
            map_stem = self._current_map_stem(cid)
            traj = geom.find_nearest_spring(map_stem, pos[0], pos[2]) if map_stem else None
            if traj is not None:
                line_bytes = traj.name.encode("ascii", errors="ignore")
                fly_ms = geom.spring_flight_ms(traj)
                frames = [
                    struct.pack("<BBI", 4, 0x3A, npc_id),
                    struct.pack(
                        "<BBIIIIffH", 4, 0x3C, npc_id, cid, 1, fly_ms,
                        float(traj.end[0]), float(traj.end[2]), len(line_bytes),
                    ) + line_bytes,
                    struct.pack("<BBBIH", 4, 0x45, 1, cid, len(line_bytes)) + line_bytes,
                ]
                return self._broadcast_peers(session, cid, frames)
            line_name = f"spring_{npc_id}".encode("ascii")
            frame = struct.pack("<BBBIH", 4, 0x45, 1, cid, len(line_name)) + line_name
            return self._broadcast_peers(session, cid, [frame])

        if sub == 0x5F and len(payload) == 6:  # Telescopic bridge toggle -> 04/8b direct sign + myhero.ini offset
            from server.myhero_319_map_geometry import default_map_geometry319
            npc_id, = struct.unpack_from("<I", payload, 2)
            extended = not self._bridge_extended.get(npc_id, False)
            self._bridge_extended[npc_id] = extended
            pos = self._current_pos(cid)
            rx, _ry, rz = default_map_geometry319().telescopic_bridge_offset()
            sign = struct.pack("<BBffBB", 4, 0x8B, pos[0] + rx, pos[2] + rz, 0, 1 if extended else 0)
            return self._broadcast_peers(session, cid, [sign])

        if sub == 0x42 and len(payload) == 6:  # Start help-carry -> 04/89
            carrier_id, = struct.unpack_from("<I", payload, 2)
            if carrier_id == cid:
                return []
            prev = self._helper_target.get(cid)
            if prev is not None and prev in self._help_carriers:
                self._help_carriers[prev].discard(cid)
            self._helper_target[cid] = carrier_id
            helpers = self._help_carriers.setdefault(carrier_id, set())
            helpers.add(cid)
            notice = struct.pack("<BBH", 4, 0x89, len(helpers))
            return self._broadcast_peers(session, cid, [notice])

        if sub == 0x43:  # End help-carry -> 04/89
            carrier_id = self._helper_target.pop(cid, None)
            if carrier_id is not None and carrier_id in self._help_carriers:
                self._help_carriers[carrier_id].discard(cid)
                cnt = len(self._help_carriers[carrier_id])
                return self._broadcast_peers(session, cid, [struct.pack("<BBH", 4, 0x89, cnt)])
            return [struct.pack("<BBH", 4, 0x89, 0)]

        if sub == 0x6C and len(payload) == 29:  # User drift -> 04/6d
            frame = struct.pack("<BBI", 4, 0x6D, cid) + payload[2:]
            return self._broadcast_peers(session, cid, [frame], include_self=False)

        if sub in (0x7C, 0x7F) and len(payload) == 3:  # Spectate next/prev or camp -> 04/7d
            candidates = self._watch_candidates(cid, camp_filter=payload[2] if sub == 0x7F else None)
            if not candidates:
                return []
            cur = self._watch_target.get(cid)
            if cur in candidates:
                idx = candidates.index(cur)
                step = 1 if (sub == 0x7F or bool(payload[2])) else -1
                nxt = candidates[(idx + step) % len(candidates)]
            else:
                nxt = candidates[0]
            self._watch_target[cid] = nxt
            return [struct.pack("<BBI", 4, 0x7D, nxt)]

        if sub == 0x61 and len(payload) == 19:  # HelpOperationThrowPosResult ack
            return []

        return []

    # ---- Pet / Summon Control (09/03 -> 09/02 + 09/04) ----

    def _handle_pet_control(self, session: Any, cid: int, pet_action: int) -> list[bytes]:
        self._pet_actions[cid] = pet_action
        pet_npc_id = 0x70000000 | (cid & 0x0FFFFFFF)
        speed = 0.0 if pet_action == 2 else (14.0 if pet_action == 1 else 10.0)
        camp = 1
        with self.rooms319.lock:
            if cid in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(cid)
                if room is not None and room.room_id in self.rooms319.settings:
                    camp = self.rooms319.settings[room.room_id].camps.get(cid, 1)
        frames = [
            struct.pack("<BBIf", 9, 2, pet_npc_id, speed),
            struct.pack("<BBIB", 9, 4, pet_npc_id, camp & 0xFF),
        ]
        return self._broadcast_peers(session, cid, frames)

    def _current_pos(self, cid: int) -> tuple[float, float, float]:
        with self.rooms319.lock:
            if cid in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(cid)
                if room is not None:
                    st = self.rooms319.settings.get(room.room_id)
                    if st and st.current and cid in st.current.positions:
                        return tuple(st.current.positions[cid])
        return (0.0, 1.5, 0.0)

    def _current_map_stem(self, cid: int) -> str:
        with self.rooms319.lock:
            if cid in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(cid)
                if room is not None:
                    st = self.rooms319.settings.get(room.room_id)
                    if st and st.current and st.current.world is not None:
                        return Path(st.current.world.osm_file).stem
                    if st and st.current and st.current.combat is not None:
                        return Path(st.current.combat.map_filename).stem
        return ""

    def _current_mode_type(self, cid: int) -> int:
        with self.rooms319.lock:
            if cid in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(cid)
                if room is not None:
                    return int(getattr(room, "game_mode", 1) or 1)
        return 1

    def _watch_candidates(self, cid: int, *, camp_filter: int | None = None) -> list[int]:
        with self.rooms319.lock:
            if cid not in self.rooms319.members:
                return []
            room = self.rooms319.registry.room_for_character(cid)
            if room is None:
                return []
            st = self.rooms319.settings.get(room.room_id)
            out = []
            for p in room.players:
                if p.char_id == cid:
                    continue
                if camp_filter in (1, 2) and st and st.camps.get(p.char_id, 1) != camp_filter:
                    continue
                out.append(p.char_id)
            return out
