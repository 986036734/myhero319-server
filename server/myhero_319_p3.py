"""3.19 P3 Subsystem: Multi-channel Chat, Friends/Blacklist + Online Presence Push, Clubs, Room Aux & Quick-Match Teams.

Evidence & policy boundaries:
- Wire formats for 05/* (Chat), 0d/* (Relation + 114B CommonListData / 115B FriendUserData),
  0a/* (Club + Club.proto), 0e/25->0e/4e, 0e/64->0e/65, 02/15 & 17/* (Match/Team) are
  [原版已验证] directly from `artifacts/reports/myhero_319_protocol_spec.json` and `Club.proto`.
- Sensitive word list reads 3.19 `KeyCharacter.tbl32` directly ([原版已验证]).
- Club creation cost/capacity limits (max 50 members, free creation on test server), instant-join
  open-club behavior, and quick-match auto-room pairing threshold are explicitly [重构版自定].
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import struct
import threading
import time
from typing import Any, Callable

from server import myhero_postauth_codec as post
from server.myhero_319_catalog import default_catalog319
from server.myhero_319_p2 import encode_system_message
from server.myhero_319_protocol import ProtoRegistry319, default_proto_registry319
from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path

PHASE = post.PostAuthPhase

# Chat channels ([原版已验证] 04_sample_chains.md)
CHAT_WORLD = 1
CHAT_CLUB = 2
CHAT_ROOM = 3
CHAT_TEAM = 4
CHAT_SCENE = 5
CHAT_SMALL_HORN = 6
CHAT_GM = 7

# Club titles ([重构版自定] conventional hierarchy: 1=owner, 2=vice, 3=member)
CLUB_TITLE_OWNER = 1
CLUB_TITLE_VICE = 2
CLUB_TITLE_MEMBER = 3
DEFAULT_CLUB_MAX_MEMBERS = 50

COMMON_LIST_STRUCT = struct.Struct("<IBBBBBH32sBIIIII?B?BIH?32sBHBHB")
assert COMMON_LIST_STRUCT.size == 114


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _place_type_for_phase(phase: Any) -> int:
    if phase == PHASE.SQUARE:
        return 1
    if phase == PHASE.HALL:
        return 2
    if phase == PHASE.PREPARE_ROOM:
        return 3
    if phase in (PHASE.BATTLE_LOADING, PHASE.BATTLE):
        return 4
    return 0


_P3_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS friends_319 (
        owner_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        target_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        PRIMARY KEY (owner_char_id, target_char_id)
    )""",
    """CREATE TABLE IF NOT EXISTS blacklist_319 (
        owner_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        target_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        PRIMARY KEY (owner_char_id, target_char_id)
    )""",
    """CREATE TABLE IF NOT EXISTS clubs_319 (
        club_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        flag INTEGER NOT NULL DEFAULT 1,
        level INTEGER NOT NULL DEFAULT 1,
        power INTEGER NOT NULL DEFAULT 0,
        is_open INTEGER NOT NULL DEFAULT 1,
        notice TEXT NOT NULL DEFAULT '',
        contact TEXT NOT NULL DEFAULT '',
        owner_char_id INTEGER NOT NULL REFERENCES characters(char_id),
        cur_exp INTEGER NOT NULL DEFAULT 0,
        active_degree INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS club_members_319 (
        club_id INTEGER NOT NULL REFERENCES clubs_319(club_id) ON DELETE CASCADE,
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id) ON DELETE CASCADE,
        title INTEGER NOT NULL DEFAULT 3,
        contribution INTEGER NOT NULL DEFAULT 0,
        last_offline_sec INTEGER NOT NULL DEFAULT 0,
        joined_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS club_requests_319 (
        club_id INTEGER NOT NULL REFERENCES clubs_319(club_id) ON DELETE CASCADE,
        char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        PRIMARY KEY (club_id, char_id)
    )""",
    """CREATE TABLE IF NOT EXISTS recent_contacts_319 (
        owner_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        target_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        join_time_sec INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (owner_char_id, target_char_id)
    )""",
    """CREATE TABLE IF NOT EXISTS fighter_contacts_319 (
        owner_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        target_char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,
        join_time_sec INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (owner_char_id, target_char_id)
    )""",
)


class P3Store319:
    """SQLite WAL persistence for friends, blacklist, and clubs."""

    def __init__(self, db_path: str | Path):
        self.path = _checked_db_path(db_path).resolve()
        with self._connect() as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            for stmt in _P3_SCHEMA:
                db.execute(stmt)

    @contextlib.contextmanager
    def _connect(self):
        db = sqlite3.connect(
            self.path.as_uri() + "?mode=rw",
            uri=True,
            timeout=DEFAULT_BUSY_TIMEOUT_SECONDS,
        )
        try:
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    def get_char_profile(self, char_id: int) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT c.char_id, c.char_name, c.sex, COALESCE(l.level, 1), "
                "COALESCE(v.vip_level, 0), COALESCE(v.vip_type, 0), "
                "COALESCE(cl.name, ''), COALESCE(cm.title, 0) "
                "FROM characters c "
                "LEFT JOIN character_levels l ON l.char_id = c.char_id "
                "LEFT JOIN vip_state_319 v ON v.char_id = c.char_id "
                "LEFT JOIN club_members_319 cm ON cm.char_id = c.char_id "
                "LEFT JOIN clubs_319 cl ON cl.club_id = cm.club_id "
                "WHERE c.char_id = ?",
                (char_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "char_id": int(row[0]), "char_name": str(row[1]), "sex": int(row[2]),
            "level": int(row[3]), "vip_level": int(row[4]), "vip_type": int(row[5]),
            "club_name": str(row[6]), "club_title": int(row[7]),
        }

    def find_char_by_name(self, name: str) -> int | None:
        with self._connect() as db:
            row = db.execute("SELECT char_id FROM characters WHERE char_name=? COLLATE NOCASE", (name,)).fetchone()
        return int(row[0]) if row else None

    # ---- Friends & Blacklist ----

    def add_friend(self, owner_id: int, target_id: int) -> bool:
        if owner_id == target_id:
            return False
        with self._connect() as db, db:
            db.execute("DELETE FROM blacklist_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id))
            cur = db.execute(
                "INSERT OR IGNORE INTO friends_319(owner_char_id, target_char_id, created_at) VALUES (?,?,?)",
                (owner_id, target_id, _utc_now()),
            )
            return cur.rowcount > 0

    def remove_friend(self, owner_id: int, target_id: int) -> bool:
        with self._connect() as db, db:
            cur = db.execute(
                "DELETE FROM friends_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id)
            )
            return cur.rowcount > 0

    def list_friends(self, owner_id: int) -> list[tuple[int, bool]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT f.target_char_id, "
                "EXISTS(SELECT 1 FROM friends_319 f2 WHERE f2.owner_char_id=f.target_char_id AND f2.target_char_id=f.owner_char_id) "
                "FROM friends_319 f WHERE f.owner_char_id=? ORDER BY f.target_char_id",
                (owner_id,),
            ).fetchall()
        return [(int(r[0]), bool(r[1])) for r in rows]

    def list_followers(self, target_id: int) -> list[tuple[int, bool]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT f.owner_char_id, "
                "EXISTS(SELECT 1 FROM friends_319 f2 WHERE f2.owner_char_id=f.target_char_id AND f2.target_char_id=f.owner_char_id) "
                "FROM friends_319 f WHERE f.target_char_id=? ORDER BY f.owner_char_id",
                (target_id,),
            ).fetchall()
        return [(int(r[0]), bool(r[1])) for r in rows]

    def add_black(self, owner_id: int, target_id: int) -> bool:
        if owner_id == target_id:
            return False
        with self._connect() as db, db:
            db.execute("DELETE FROM friends_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id))
            cur = db.execute(
                "INSERT OR IGNORE INTO blacklist_319(owner_char_id, target_char_id, created_at) VALUES (?,?,?)",
                (owner_id, target_id, _utc_now()),
            )
            return cur.rowcount > 0

    def remove_black(self, owner_id: int, target_id: int) -> bool:
        with self._connect() as db, db:
            cur = db.execute(
                "DELETE FROM blacklist_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id)
            )
            return cur.rowcount > 0

    def list_black(self, owner_id: int) -> list[int]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT target_char_id FROM blacklist_319 WHERE owner_char_id=? ORDER BY target_char_id",
                (owner_id,),
            ).fetchall()
        return [int(r[0]) for r in rows]

    def is_blacklisted(self, owner_id: int, sender_id: int) -> bool:
        with self._connect() as db:
            row = db.execute(
                "SELECT 1 FROM blacklist_319 WHERE owner_char_id=? AND target_char_id=?",
                (owner_id, sender_id),
            ).fetchone()
        return row is not None

    # ---- Clubs ----

    def get_char_club(self, char_id: int) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT cl.club_id,cl.name,cl.flag,cl.level,cl.power,cl.is_open,cl.notice,cl.contact,"
                "cl.owner_char_id,cl.cur_exp,cl.active_degree,cm.title,cm.contribution "
                "FROM club_members_319 cm JOIN clubs_319 cl ON cl.club_id = cm.club_id WHERE cm.char_id=?",
                (char_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "club_id": int(row[0]), "name": str(row[1]), "flag": int(row[2]), "level": int(row[3]),
            "power": int(row[4]), "is_open": bool(row[5]), "notice": str(row[6]), "contact": str(row[7]),
            "owner_char_id": int(row[8]), "cur_exp": int(row[9]), "active_degree": int(row[10]),
            "title": int(row[11]), "contribution": int(row[12]),
        }

    def get_club(self, club_id: int) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT club_id,name,flag,level,power,is_open,notice,contact,owner_char_id,cur_exp,active_degree "
                "FROM clubs_319 WHERE club_id=?",
                (club_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "club_id": int(row[0]), "name": str(row[1]), "flag": int(row[2]), "level": int(row[3]),
            "power": int(row[4]), "is_open": bool(row[5]), "notice": str(row[6]), "contact": str(row[7]),
            "owner_char_id": int(row[8]), "cur_exp": int(row[9]), "active_degree": int(row[10]),
        }

    def create_club(self, owner_id: int, name: str, flag: int, contact: str, notice: str) -> int:
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM club_members_319 WHERE char_id=?", (owner_id,)).fetchone():
                raise ValueError("already in a club")
            cur = db.execute(
                "INSERT INTO clubs_319(name,flag,level,power,is_open,notice,contact,owner_char_id,created_at) "
                "VALUES (?,?,1,0,1,?,?,?,?)",
                (name, flag, notice[:200], contact[:31], owner_id, _utc_now()),
            )
            club_id = int(cur.lastrowid)
            db.execute(
                "INSERT INTO club_members_319(club_id,char_id,title,contribution,last_offline_sec,joined_at) "
                "VALUES (?,?,?,0,0,?)",
                (club_id, owner_id, CLUB_TITLE_OWNER, _utc_now()),
            )
            return club_id

    def list_clubs(self) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT cl.club_id,cl.name,cl.flag,cl.level,cl.is_open,cl.owner_char_id,"
                "(SELECT COUNT(*) FROM club_members_319 cm WHERE cm.club_id=cl.club_id) "
                "FROM clubs_319 cl ORDER BY cl.club_id"
            ).fetchall()
        return [
            {
                "club_id": int(r[0]), "name": str(r[1]), "flag": int(r[2]), "level": int(r[3]),
                "is_open": bool(r[4]), "owner_char_id": int(r[5]), "member_count": int(r[6]),
            }
            for r in rows
        ]

    def list_club_members(self, club_id: int) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT char_id, title, contribution, last_offline_sec "
                "FROM club_members_319 WHERE club_id=? ORDER BY title, char_id",
                (club_id,),
            ).fetchall()
        return [
            {"char_id": int(r[0]), "title": int(r[1]), "contribution": int(r[2]), "last_offline_sec": int(r[3])}
            for r in rows
        ]

    def join_club_direct(self, club_id: int, char_id: int) -> bool:
        with self._connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM club_members_319 WHERE char_id=?", (char_id,)).fetchone():
                return False
            cnt = int(db.execute("SELECT COUNT(*) FROM club_members_319 WHERE club_id=?", (club_id,)).fetchone()[0])
            if cnt >= DEFAULT_CLUB_MAX_MEMBERS:
                return False
            db.execute(
                "INSERT INTO club_members_319(club_id,char_id,title,contribution,last_offline_sec,joined_at) "
                "VALUES (?,?,?,0,0,?)",
                (club_id, char_id, CLUB_TITLE_MEMBER, _utc_now()),
            )
            db.execute("DELETE FROM club_requests_319 WHERE char_id=?", (char_id,))
            return True

    def add_club_request(self, club_id: int, char_id: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT OR IGNORE INTO club_requests_319(club_id, char_id, created_at) VALUES (?,?,?)",
                (club_id, char_id, _utc_now()),
            )

    def remove_club_request(self, club_id: int, char_id: int) -> None:
        with self._connect() as db, db:
            db.execute("DELETE FROM club_requests_319 WHERE club_id=? AND char_id=?", (club_id, char_id))

    def remove_club_member(self, club_id: int, char_id: int) -> bool:
        with self._connect() as db, db:
            cur = db.execute("DELETE FROM club_members_319 WHERE club_id=? AND char_id=?", (club_id, char_id))
            return cur.rowcount > 0

    def destroy_club(self, club_id: int) -> list[int]:
        members = [m["char_id"] for m in self.list_club_members(club_id)]
        with self._connect() as db, db:
            db.execute("DELETE FROM clubs_319 WHERE club_id=?", (club_id,))
        return members

    def set_club_title(self, club_id: int, char_id: int, title: int) -> bool:
        with self._connect() as db, db:
            cur = db.execute(
                "UPDATE club_members_319 SET title=? WHERE club_id=? AND char_id=?", (title, club_id, char_id)
            )
            return cur.rowcount > 0

    def update_club_meta(self, club_id: int, *, notice: str | None = None, contact: str | None = None, is_open: bool | None = None) -> None:
        with self._connect() as db, db:
            if notice is not None:
                db.execute("UPDATE clubs_319 SET notice=? WHERE club_id=?", (notice[:200], club_id))
            if contact is not None:
                db.execute("UPDATE clubs_319 SET contact=? WHERE club_id=?", (contact[:31], club_id))
            if is_open is not None:
                db.execute("UPDATE clubs_319 SET is_open=? WHERE club_id=?", (int(is_open), club_id))

    def rename_club(self, club_id: int, new_name: str) -> bool:
        try:
            with self._connect() as db, db:
                cur = db.execute("UPDATE clubs_319 SET name=? WHERE club_id=?", (new_name[:31], club_id))
                return cur.rowcount > 0
        except sqlite3.IntegrityError:
            return False

    def touch_recent(self, owner_id: int, target_id: int) -> None:
        if owner_id == target_id:
            return
        now = int(time.time())
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO recent_contacts_319(owner_char_id, target_char_id, join_time_sec) VALUES (?,?,?) "
                "ON CONFLICT(owner_char_id, target_char_id) DO UPDATE SET join_time_sec=excluded.join_time_sec",
                (owner_id, target_id, now),
            )

    def list_recent(self, owner_id: int) -> list[tuple[int, int]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT target_char_id, join_time_sec FROM recent_contacts_319 "
                "WHERE owner_char_id=? ORDER BY join_time_sec DESC LIMIT 30",
                (owner_id,),
            ).fetchall()
        return [(int(r[0]), int(r[1])) for r in rows]

    def remove_recent(self, owner_id: int, target_id: int) -> None:
        with self._connect() as db, db:
            db.execute("DELETE FROM recent_contacts_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id))

    def touch_fighter(self, owner_id: int, target_id: int) -> None:
        if owner_id == target_id:
            return
        now = int(time.time())
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO fighter_contacts_319(owner_char_id, target_char_id, join_time_sec) VALUES (?,?,?) "
                "ON CONFLICT(owner_char_id, target_char_id) DO UPDATE SET join_time_sec=excluded.join_time_sec",
                (owner_id, target_id, now),
            )

    def list_fighters(self, owner_id: int) -> list[tuple[int, int]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT target_char_id, join_time_sec FROM fighter_contacts_319 "
                "WHERE owner_char_id=? ORDER BY join_time_sec DESC LIMIT 30",
                (owner_id,),
            ).fetchall()
        return [(int(r[0]), int(r[1])) for r in rows]

    def remove_fighter(self, owner_id: int, target_id: int) -> None:
        with self._connect() as db, db:
            db.execute("DELETE FROM fighter_contacts_319 WHERE owner_char_id=? AND target_char_id=?", (owner_id, target_id))


@dataclass
class MatchTeam319:
    team_id: int
    owner_id: int
    members: list[int] = field(default_factory=list)
    modes: list[int] = field(default_factory=lambda: [8, 1])
    user_num: int = 6
    in_queue: bool = False
    expert_prof: dict[int, int] = field(default_factory=dict)


class P3Service319:
    """3.19 P3 protocol handler for Chat, Relation, Clubs, Room Aux & Quick Match."""

    def __init__(
        self,
        db_path: str | Path,
        rooms319: Any,
        *,
        sessions_provider: Callable[[], list[Any]],
        session_by_char: Callable[[int], Any],
        protos: ProtoRegistry319 | None = None,
    ):
        self.store = P3Store319(db_path)
        self.rooms319 = rooms319
        self.sessions_provider = sessions_provider
        self.session_by_char = session_by_char
        self.protos = protos or default_proto_registry319()
        self.b2: Any = None
        self.b3: Any = None
        self._lock = threading.RLock()
        self._next_team_id = 1
        self._teams: dict[int, MatchTeam319] = {}
        self._char_team: dict[int, int] = {}

        # Load 3.19 KeyCharacter.tbl32 sensitive words & FriendRecommend.tbl32 ([原版已验证])
        cat = default_catalog319()
        self._bad_words: tuple[str, ...] = tuple(
            str(r.get("key") or r.get("word") or r.get("Name") or r.get("name") or "").strip()
            for r in cat.tables.get("KeyCharacter", {}).get("rows", [])
            if str(r.get("key") or r.get("word") or r.get("Name") or r.get("name") or "").strip()
        )
        self._friend_recommend: dict[int, dict[str, Any]] = cat.by_id("FriendRecommend")

    def filter_chat(self, text: str) -> str:
        out = text
        for word in self._bad_words:
            if word and word in out:
                out = out.replace(word, "*" * len(word))
        return out

    # ---- Common 114B CommonListData encoder ([原版已验证]) ----

    def encode_common_list_data(self, char_id: int) -> bytes:
        prof = self.store.get_char_profile(char_id) or {
            "char_id": char_id, "char_name": f"Hero_{char_id}", "sex": 1,
            "level": 1, "vip_level": 0, "vip_type": 0, "club_name": "", "club_title": 0,
        }
        sess = self.session_by_char(char_id)
        online = sess is not None
        place = _place_type_for_phase(sess.postauth_machine.phase) if online else 0
        room_id = 0
        map_id = 0
        if online and char_id in self.rooms319.members:
            room = self.rooms319.registry.room_for_character(char_id)
            if room is not None:
                room_id = room.room_id
                map_id = room.map_id
        label_id = self.b2.store.get_labels(char_id)[0] if self.b2 is not None else 0
        elo = self.b3.store.get_elo(char_id) if self.b3 is not None else {
            "common_elo": 0, "rank_elo": 0, "wins": 0, "losses": 0, "draws": 0, "run_offs": 0
        }
        c_grp = self.b3.elo_group_for_value(elo["common_elo"]) if self.b3 is not None else 1
        r_grp = self.b3.elo_group_for_value(elo["rank_elo"]) if self.b3 is not None else 1
        return COMMON_LIST_STRUCT.pack(
            char_id,
            1 if online else 0,
            prof["sex"] & 0xFF,
            min(255, prof["level"]),
            min(255, prof["vip_level"]),
            min(255, prof["vip_type"]),
            label_id & 0xFFFF,
            post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"),
            0,  # nickNameColor
            elo["wins"], elo["losses"], elo["draws"], elo["wins"] + elo["losses"] + elo["draws"], elo["run_offs"],
            False, 0, False,  # blue VIP
            place, room_id, map_id, False,
            post.encode_fixed_cstring(prof["club_name"], 32, encoding="utf-8"),
            c_grp & 0xFF, elo["common_elo"] & 0xFFFF, r_grp & 0xFF, elo["rank_elo"] & 0xFFFF,
            prof["club_title"] & 0xFF,
        )

    def encode_friend_data(self, char_id: int, is_inter: bool) -> bytes:
        return self.encode_common_list_data(char_id) + bytes([int(is_inter)])

    def encode_match_team_user(self, char_id: int, expert_prof: int = 0) -> bytes:
        return self.encode_common_list_data(char_id) + struct.pack("<HB", 0, expert_prof & 0xFF)

    def _read_user_snapshot(self, char_id: int) -> tuple[dict[str, Any], int, dict[str, int], int, int]:
        """Single read-only SQLite snapshot for 07/21 & 0d/21 (avoids N*6 writes during Square fan-out)."""
        prof = {
            "char_id": char_id, "char_name": f"Hero_{char_id}", "sex": 1,
            "level": 1, "vip_level": 0, "vip_type": 0, "club_name": "", "club_title": 0,
        }
        label_id = 0
        elo = {"common_elo": 1000, "wins": 0, "losses": 0, "draws": 0, "run_offs": 0}
        flowers, eggs = 0, 0
        with self.store._connect() as db:
            row = db.execute(
                "SELECT c.char_id, c.char_name, c.sex, COALESCE(l.level, 1), "
                "COALESCE(v.vip_level, 0), COALESCE(v.vip_type, 0), "
                "COALESCE(cl.name, ''), COALESCE(cm.title, 0) "
                "FROM characters c "
                "LEFT JOIN character_levels l ON l.char_id = c.char_id "
                "LEFT JOIN vip_state_319 v ON v.char_id = c.char_id "
                "LEFT JOIN club_members_319 cm ON cm.char_id = c.char_id "
                "LEFT JOIN clubs_319 cl ON cl.club_id = cm.club_id "
                "WHERE c.char_id = ?",
                (char_id,),
            ).fetchone()
            if row is not None:
                prof = {
                    "char_id": int(row[0]), "char_name": str(row[1]), "sex": int(row[2]),
                    "level": int(row[3]), "vip_level": int(row[4]), "vip_type": int(row[5]),
                    "club_name": str(row[6]), "club_title": int(row[7]),
                }
            if self.b2 is not None:
                lrow = db.execute(
                    "SELECT selected_label FROM user_labels_319 WHERE char_id=?", (char_id,)
                ).fetchone()
                if lrow is not None:
                    label_id = int(lrow[0])
            if self.b3 is not None:
                erow = db.execute(
                    "SELECT common_elo, wins, losses, draws, run_offs FROM player_elo_319 WHERE char_id=?",
                    (char_id,),
                ).fetchone()
                if erow is not None:
                    elo = {
                        "common_elo": int(erow[0]), "wins": int(erow[1]), "losses": int(erow[2]),
                        "draws": int(erow[3]), "run_offs": int(erow[4]),
                    }
                prow = db.execute(
                    "SELECT flowers, eggs FROM social_popularity_319 WHERE char_id=?", (char_id,)
                ).fetchone()
                if prow is not None:
                    flowers, eggs = int(prow[0]), int(prow[1])
        return prof, label_id, elo, flowers, eggs

    def _pack_watched_data(self, sex: int, flowers: int, eggs: int, elo_val: int) -> bytes:
        """Exact 16B command::relation::WatchedData: sex(B), flower(I), egg(I), elo(H), eloGroup(B), num(I)."""
        elo_grp = self.b3.elo_group_for_value(elo_val) if self.b3 is not None else 2
        return struct.pack("<BIIHBI", sex & 0xFF, flowers, eggs, elo_val & 0xFFFF, elo_grp & 0xFF, 0)

    def _encode_watched_data(self, char_id: int) -> bytes:
        prof, _label, elo, flowers, eggs = self._read_user_snapshot(char_id)
        return self._pack_watched_data(prof["sex"], flowers, eggs, elo["common_elo"])

    def encode_user_data_0721(self, char_id: int) -> bytes:
        """Exact 131B S2C_SendUserDataCommand (07/21: 113B BaseRoleInfoData + 16B WatchedData)."""
        prof, label_id, elo, flowers, eggs = self._read_user_snapshot(char_id)
        has_club = bool(prof["club_name"])
        base = struct.pack(
            "<IB32sBHIIIIIIIHHB?B???32sHB",
            char_id,
            prof["sex"] & 0xFF,
            post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"),
            0,  # nickNameColor
            min(65535, prof["level"]),
            elo["wins"], elo["losses"], elo["draws"],
            elo["wins"] + elo["losses"] + elo["draws"], elo["run_offs"],
            0, 0,  # killNum, killedNum
            label_id & 0xFFFF,
            min(65535, prof["vip_level"]),
            prof["vip_type"] & 0xFF,
            False, 0, False, False, has_club,
            post.encode_fixed_cstring(prof["club_name"], 32, encoding="utf-8"),
            prof["club_title"] & 0xFFFF,
            1 if has_club else 0,
        )
        return b"\x07\x21" + base + self._pack_watched_data(prof["sex"], flowers, eggs, elo["common_elo"])

    def encode_watched_user_data_0d21(self, char_id: int, watch_type: int = 0) -> bytes:
        """Exact 19B S2C_SendWatchedUserDataCommand (0d/21)."""
        return struct.pack("<BBB", 0x0D, 0x21, watch_type & 0xFF) + self._encode_watched_data(char_id)

    def encode_room_rest_user_0e48(self, char_id: int) -> bytes:
        """Exact 117B S2C_AddRoomRestUserCommand (0e/48): registers peer in SceneObjectDataManager for Square/Rest."""
        prof, label_id, elo, _flowers, _eggs = self._read_user_snapshot(char_id)
        elo_val = elo["common_elo"]
        elo_grp = self.b3.elo_group_for_value(elo_val) if self.b3 is not None else 2
        has_club = bool(prof["club_name"])
        total_pvp = elo["wins"] + elo["losses"] + elo["draws"]
        body = struct.pack(
            "<IBHH32sHHIIIIIBBBBBI32sHBHBHB",
            char_id,
            prof["sex"] & 0xFF,
            min(65535, prof["level"]),
            label_id & 0xFFFF,
            post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"),
            0, 20,  # worldRank, ping
            elo["wins"], elo["losses"], elo["draws"], elo["run_offs"], total_pvp,
            1, 0,  # state=online, nickNameColor
            min(255, prof["vip_level"]), prof["vip_type"] & 0xFF, 0,  # vipLevel, vipType, blueLevel
            1 if has_club else 0,
            post.encode_fixed_cstring(prof["club_name"], 32, encoding="utf-8"),
            1 if has_club else 0,
            prof["club_title"] & 0xFF,
            elo_val & 0xFFFF, elo_grp & 0xFF,
            elo_val & 0xFFFF, elo_grp & 0xFF,
        )
        return b"\x0e\x48" + body

    # ---- Passive online/offline presence notifications (0d/25) ----

    def notify_presence(self, char_id: int, is_online: bool) -> None:
        """Push S2C 0d/25 to all online followers/friends without requiring any manual refresh."""
        followers = self.store.list_followers(char_id)
        if not followers:
            return
        frame = struct.pack("<BBI?", 0x0D, 0x25, char_id, is_online)
        for follower_id, _ in followers:
            peer = self.session_by_char(follower_id)
            if peer is not None and peer.selected_character_id == follower_id:
                peer.pending_frames.append(frame)

    def on_disconnect(self, char_id: int | None) -> None:
        if char_id is None:
            return
        self.notify_presence(char_id, False)
        with self._lock:
            tid = self._char_team.pop(char_id, None)
            if tid is not None and tid in self._teams:
                team = self._teams[tid]
                if char_id in team.members:
                    team.members.remove(char_id)
                if not team.members:
                    del self._teams[tid]
                else:
                    if team.owner_id == char_id:
                        team.owner_id = team.members[0]
                    for mid in team.members:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(struct.pack("<BBI", 0x17, 0x14, char_id))
                            peer.pending_frames.append(struct.pack("<BBI", 0x17, 0x17, team.owner_id))

    # ---- Dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x05 and sub in (0x03, 0x04):
            return True
        if fam == 0x0D and sub in (0x00, 0x02, 0x04, 0x06, 0x09, 0x0B, 0x0D, 0x0F, 0x12, 0x14, 0x17, 0x19, 0x1C, 0x20, 0x23, 0x24, 0x27, 0x33, 0x40):
            return True
        if fam == 0x0A and sub in (0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0D, 0x14, 0x17, 0x19, 0x1B, 0x20, 0x28):
            return True
        if fam == 0x0E and sub in (0x0E, 0x25, 0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62, 0x64):
            return True
        if fam == 0x02 and sub == 0x15:
            return True
        if fam == 0x17 and sub in (0x0B, 0x0C, 0x10, 0x12, 0x15, 0x21, 0x26):
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        char_id = session.selected_character_id
        if char_id is None:
            return []
        fam, sub = payload[0], payload[1]
        if fam == 0x05:
            return self._handle_chat(session, char_id, sub, payload)
        if fam == 0x0D:
            return self._handle_relation(session, char_id, sub, payload)
        if fam == 0x0A:
            return self._handle_club(session, char_id, sub, payload)
        if fam == 0x0E:
            return self._handle_room_aux(session, char_id, sub, payload)
        if fam == 0x02 and sub == 0x15:
            return self._enter_match_team(session, char_id)
        if fam == 0x17:
            return self._handle_match(session, char_id, sub, payload)
        return []

    # ---- Family 0x05: Chat ----

    def _handle_chat(self, session: Any, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        prof = self.store.get_char_profile(char_id) or {"char_name": "", "vip_level": 0}
        sender_name = prof["char_name"]
        vip_lv = min(255, prof["vip_level"])

        if sub == 0x03 and len(payload) >= 5:  # RequestBroadcastChatUserCommand
            channel, msg_len = struct.unpack_from("<BH", payload, 2)
            raw_text = payload[5:5 + msg_len].split(b"\0", 1)[0].decode("utf-8", "replace")
            if raw_text.strip().lower().startswith("/ed"):
                reply = self.rooms319.handle_editor_chat(session, raw_text)
                return [encode_system_message(reply)]
            filtered = self.filter_chat(raw_text).encode("utf-8")
            frame = (
                struct.pack("<BBBI32sBBBH", 5, 5, channel, char_id,
                            post.encode_fixed_cstring(sender_name, 32, encoding="utf-8"),
                            1, vip_lv, 0, len(filtered))
                + filtered
            )
            targets = self._chat_targets(session, char_id, channel)
            for peer in targets:
                if peer is not session:
                    peer.pending_frames.append(frame)
            return [frame] if session in targets else []

        if sub == 0x04 and len(payload) >= 36:  # RequestUserChatUserCommand (whisper)
            dest_name = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            msg_len, = struct.unpack_from("<H", payload, 34)
            raw_text = payload[36:36 + msg_len].split(b"\0", 1)[0].decode("utf-8", "replace")
            dest_id = self.store.find_char_by_name(dest_name)
            if dest_id is None:
                return [encode_system_message("对方不在线或不存在")]
            if self.store.is_blacklisted(dest_id, char_id):
                return [encode_system_message("对方已将你加入黑名单")]
            peer = self.session_by_char(dest_id)
            if peer is None:
                return [encode_system_message("对方当前不在线")]
            filtered = self.filter_chat(raw_text).encode("utf-8")
            to_dest = (
                struct.pack("<BBI32sBBBH", 5, 6, char_id,
                            post.encode_fixed_cstring(sender_name, 32, encoding="utf-8"),
                            1, vip_lv, 0, len(filtered))
                + filtered
            )
            to_sender = (
                struct.pack("<BBI32sBBBH", 5, 0x0B, dest_id,
                            post.encode_fixed_cstring(dest_name, 32, encoding="utf-8"),
                            1, vip_lv, 0, len(filtered))
                + filtered
            )
            self.store.touch_recent(char_id, dest_id)
            self.store.touch_recent(dest_id, char_id)
            peer.pending_frames.append(to_dest)
            return [to_sender]
        return []

    def _chat_targets(self, session: Any, char_id: int, channel: int) -> list[Any]:
        all_online = [s for s in self.sessions_provider() if getattr(s, "selected_character_id", None) is not None]
        if channel in (CHAT_WORLD, CHAT_SMALL_HORN, CHAT_GM):
            return all_online
        if channel == CHAT_CLUB:
            club = self.store.get_char_club(char_id)
            if club is None:
                return []
            mids = {m["char_id"] for m in self.store.list_club_members(club["club_id"])}
            return [s for s in all_online if s.selected_character_id in mids]
        if channel in (CHAT_ROOM, CHAT_TEAM):
            with self.rooms319.lock:
                if char_id not in self.rooms319.members:
                    return [session]
                room = self.rooms319.registry.room_for_character(char_id)
                settings = self.rooms319.settings[room.room_id]
                my_camp = settings.camps.get(char_id, 0)
                out = []
                for p in room.players:
                    if channel == CHAT_TEAM and my_camp and settings.camps.get(p.char_id, 0) != my_camp:
                        continue
                    peer = self.rooms319.members.get(p.char_id)
                    if peer is not None:
                        out.append(peer)
                return out
        # CHAT_SCENE (5) -> same phase (Square/Hall) or same room
        with self.rooms319.lock:
            if char_id in self.rooms319.members:
                room = self.rooms319.registry.room_for_character(char_id)
                return [self.rooms319.members[p.char_id] for p in room.players if p.char_id in self.rooms319.members]
        return [s for s in all_online if s.postauth_machine.phase == session.postauth_machine.phase]

    # ---- Family 0x0D: Friends / Blacklist / Hall Users / Recommend ----

    def broadcast_hall_user_enter(self, char_id: int) -> None:
        """[原版已验证] family_0e_room.cpp:1809 broadcast 116B 0d/1e S2C_AddHallUserListUserCommand to Hall peers."""
        frame = b"\x0d\x1e" + self.encode_common_list_data(char_id)
        for peer in list(self.rooms319.lobby):
            pcid = getattr(peer, "selected_character_id", None)
            if pcid is not None and pcid != char_id:
                peer.pending_frames.append(frame)

    def broadcast_hall_user_leave(self, char_id: int) -> None:
        """[原版已验证] family_0e_room.cpp:1909 broadcast 6B 0d/1f S2C_SubHallUserListUserCommand to Hall peers."""
        frame = struct.pack("<BBI", 0x0D, 0x1F, char_id)
        for peer in list(self.rooms319.lobby):
            pcid = getattr(peer, "selected_character_id", None)
            if pcid is not None and pcid != char_id:
                peer.pending_frames.append(frame)

    def _handle_relation(self, session: Any, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x00:  # C2S_RequestFriendListCommand
            friends = self.store.list_friends(char_id)
            body = b"".join(self.encode_friend_data(tid, inter) for tid, inter in friends)
            return [struct.pack("<BBH", 0x0D, 0x01, len(friends)) + body]
        if sub == 0x02 and len(payload) == 38:  # C2S_RequestAddFriendCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            uname = payload[6:38].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            if target_id == 0 and uname:
                target_id = self.store.find_char_by_name(uname) or 0
            if target_id <= 0 or target_id == char_id or self.store.get_char_profile(target_id) is None:
                return [encode_system_message("目标玩家不存在")]
            self.store.add_friend(char_id, target_id)
            inter = any(fid == char_id for fid, _ in self.store.list_friends(target_id))
            peer = self.session_by_char(target_id)
            if peer is not None:
                peer.pending_frames.append(struct.pack("<BBH", 0x0D, 0x26, 1))
            return [b"\x0d\x03" + self.encode_friend_data(target_id, inter)]
        if sub == 0x04 and len(payload) == 6:  # C2S_RequestRemoveFriendCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            self.store.remove_friend(char_id, target_id)
            return [struct.pack("<BBI", 0x0D, 0x05, target_id)]
        if sub == 0x06:  # C2S_RequestFollwerListCommand
            followers = self.store.list_followers(char_id)
            body = b"".join(self.encode_friend_data(fid, inter) for fid, inter in followers)
            return [struct.pack("<BB?I", 0x0D, 0x07, True, len(followers)) + body]
        if sub == 0x09:  # C2S_RequestBlackCommand
            bl = self.store.list_black(char_id)
            body = b"".join(self.encode_common_list_data(tid) for tid in bl)
            return [struct.pack("<BBH", 0x0D, 0x0A, len(bl)) + body]
        if sub == 0x0B and len(payload) == 38:  # C2S_RequestAddBlackCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            uname = payload[6:38].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            if target_id == 0 and uname:
                target_id = self.store.find_char_by_name(uname) or 0
            if target_id <= 0 or target_id == char_id or self.store.get_char_profile(target_id) is None:
                return [encode_system_message("目标玩家不存在")]
            self.store.add_black(char_id, target_id)
            return [b"\x0d\x0c" + self.encode_common_list_data(target_id)]
        if sub == 0x0D and len(payload) == 6:  # C2S_RequestRemoveBlackCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            self.store.remove_black(char_id, target_id)
            return [struct.pack("<BBI", 0x0D, 0x0E, target_id)]
        if sub == 0x0F:  # C2S_RequestRecentListCommand -> 0d/10 (118B RecentListData[])
            recents = self.store.list_recent(char_id)
            body = b"".join(self.encode_common_list_data(tid) + struct.pack("<I", ts) for tid, ts in recents)
            return [struct.pack("<BBH", 0x0D, 0x10, len(recents)) + body]
        if sub == 0x12 and len(payload) == 6:  # C2S_RequestRemoveRecentCommand -> 0d/13
            target_id, = struct.unpack_from("<I", payload, 2)
            self.store.remove_recent(char_id, target_id)
            return [struct.pack("<BBI", 0x0D, 0x13, target_id)]
        if sub == 0x14:  # C2S_RequestFighterListCommand -> 0d/15 (118B FighterListData[])
            fighters = self.store.list_fighters(char_id)
            body = b"".join(self.encode_common_list_data(tid) + struct.pack("<I", ts) for tid, ts in fighters)
            return [struct.pack("<BBH", 0x0D, 0x15, len(fighters)) + body]
        if sub == 0x17 and len(payload) == 6:  # C2S_RequestRemoveFighterCommand -> 0d/18
            target_id, = struct.unpack_from("<I", payload, 2)
            self.store.remove_fighter(char_id, target_id)
            return [struct.pack("<BBI", 0x0D, 0x18, target_id)]
        if sub == 0x19 and len(payload) >= 4:  # C2S_RequestUserNameCommand -> 0d/1a (NamePair[])
            cnt, = struct.unpack_from("<H", payload, 2)
            max_cnt = min(cnt, (len(payload) - 4) // 4, 64)
            ids = [struct.unpack_from("<I", payload, 4 + i * 4)[0] for i in range(max_cnt)]
            pairs = []
            with self.store._connect() as db:
                for tid in ids:
                    row = db.execute("SELECT char_name FROM characters WHERE char_id=?", (tid,)).fetchone()
                    nm = str(row[0]) if row else f"Hero_{tid}"
                    pairs.append(struct.pack("<I32s", tid, post.encode_fixed_cstring(nm, 32, encoding="utf-8")))
            return [struct.pack("<BBBH", 0x0D, 0x1A, 0, len(pairs)) + b"".join(pairs)]
        if sub in (0x20, 0x24) and len(payload) == 6:  # C2S_RequestWatchedUserData / RequestRoleInfo -> 07/21 + 0d/21
            target_id, = struct.unpack_from("<I", payload, 2)
            if self.store.get_char_profile(target_id) is None:
                return []
            return [self.encode_user_data_0721(target_id), self.encode_watched_user_data_0d21(target_id, 0)]
        if sub == 0x23:  # C2S_RequestHallUserListCommand -> 0d/1b
            hall_ids = [
                s.selected_character_id for s in self.sessions_provider()
                if getattr(s, "selected_character_id", None) is not None
                and s.postauth_machine.phase in (PHASE.HALL, PHASE.SQUARE)
            ][:30]
            body = b"".join(self.encode_common_list_data(cid) for cid in hall_ids)
            return [struct.pack("<BBHH", 0x0D, 0x1B, 1, len(hall_ids)) + body]
        if sub == 0x1C and len(payload) == 3:  # C2S_RequestSequenceCommand -> 0d/1d (152B SequenceUserData[])
            seq_type = payload[2]
            with self.store._connect() as db:
                rows = db.execute(
                    "SELECT c.char_id, COALESCE(l.level, 1) AS lv "
                    "FROM characters c LEFT JOIN character_levels l ON l.char_id = c.char_id "
                    "ORDER BY lv DESC, c.char_id ASC LIMIT 20"
                ).fetchall()
            body = b"".join(
                self.encode_common_list_data(int(r[0]))
                + struct.pack("<IIIIIIIIIH", int(r[1]) * 100, 0, 0, 0, 0, 0, 0, 0, 0, 1000)
                for r in rows
            )
            return [struct.pack("<BBBH", 0x0D, 0x1D, seq_type, len(rows)) + body]
        if sub == 0x33 and len(payload) == 7:  # C2S_RequestCommonMatchUserDataCommand -> 0d/34 (+ 0d/36 RankMatchData)
            target_id, open_type = struct.unpack_from("<IB", payload, 2)
            prof = self.store.get_char_profile(target_id) or {"char_name": ""}
            elo = self.b3.store.get_elo(target_id) if self.b3 is not None else {
                "common_elo": 1000, "max_common_elo": 1000, "wins": 0, "draws": 0, "losses": 0, "run_offs": 0
            }
            c_grp = self.b3.elo_group_for_value(elo["common_elo"]) if self.b3 is not None else 1
            cls = self.protos.get_message_class("command.userdata.CommonMatchUserData")
            msg = cls(
                name=prof["char_name"],
                commonEloValue=elo["common_elo"],
                commonEloGroup=c_grp,
                commonEloRank=1,
                winTimes=elo["wins"],
                drawTimes=elo["draws"],
                loseTimes=elo["losses"],
                runOffTimes=elo["run_offs"],
                maxCommonEloValue=elo["max_common_elo"],
            )
            pb = msg.SerializeToString()
            out = [struct.pack("<BBHB", 0x0D, 0x34, len(pb), open_type) + pb]
            if self.b3 is not None:
                out.append(self.b3.encode_rank_match_data(target_id))
            return out
        if sub == 0x40:  # C2S_ChannelChallengeUserCommand (DuelsInvite.lua:274,279 / lua_callbacks_GameProcedure.cpp:5180-5201)
            prof = self.store.get_char_profile(char_id) or {"char_name": f"Hero_{char_id}"}
            banner = encode_system_message(f"[频道约战] {prof['char_name']} 发起了公开决斗挑战，欢迎迎战！")
            for peer in self.sessions_provider():
                pcid = getattr(peer, "selected_character_id", None)
                if pcid is not None and pcid != char_id:
                    peer.pending_frames.append(banner)
            return [banner]

        if sub == 0x27:  # C2S_RequestRecommandUserListCommand -> 0d/28 (FriendRecommend.tbl32)
            existing = {fid for fid, _ in self.store.list_friends(char_id)} | {char_id}
            my_lv = getattr(getattr(session.postauth_machine, "character", None), "level", 1) or 1
            rec_rule = self._friend_recommend.get(my_lv)
            if rec_rule is None and self._friend_recommend:
                keys = sorted(self._friend_recommend.keys())
                rec_rule = self._friend_recommend[keys[0] if my_lv < keys[0] else keys[-1]]
            min_lv = int(rec_rule["minLevel"]) if rec_rule else 1
            max_lv = int(rec_rule["maxLevel"]) if rec_rule else 200
            max_num = max(1, int(rec_rule["maxNum"])) if rec_rule else 10
            in_bracket: list[tuple[int, int]] = []
            out_bracket: list[tuple[int, int]] = []
            for s in self.sessions_provider():
                scid = getattr(s, "selected_character_id", None)
                if scid is None or scid in existing:
                    continue
                slv = getattr(getattr(s.postauth_machine, "character", None), "level", 1) or 1
                dist = abs(slv - my_lv)
                if min_lv <= slv <= max_lv:
                    in_bracket.append((dist, scid))
                else:
                    out_bracket.append((dist, scid))
            in_bracket.sort()
            out_bracket.sort()
            rec_ids = [cid for _, cid in (in_bracket + out_bracket)[:max_num]]
            body = b"".join(self.encode_common_list_data(cid) for cid in rec_ids)
            return [struct.pack("<BBB", 0x0D, 0x28, len(rec_ids)) + body]
        return []

    # ---- Family 0x0A: Clubs ----

    def _encode_club_detail_pb(self, club: dict[str, Any]) -> bytes:
        cls = self.protos.get_message_class("command.club.ClubDetailData")
        msg = cls(
            id=club["club_id"],
            name=club["name"],
            flag=club["flag"],
            level=club["level"],
            power=club["power"],
            state=1 if club["is_open"] else 0,
            notice=club["notice"],
            ownerdata=self.encode_common_list_data(club["owner_char_id"]),
            contact=club["contact"],
            curExp=club["cur_exp"],
            totalExp=1000 * club["level"],
            activeDegree=club["active_degree"],
        )
        return msg.SerializeToString()

    def _encode_self_club_frame(self, char_id: int) -> bytes | None:
        club = self.store.get_char_club(char_id)
        if club is None:
            return None
        self_cls = self.protos.get_message_class("command.club.SelfClubData")
        detail_cls = self.protos.get_message_class("command.club.ClubDetailData")
        det = detail_cls()
        det.ParseFromString(self._encode_club_detail_pb(club))
        msg = self_cls(detailData=det, asset=club["contribution"], power=club["power"], title=club["title"])
        pb = msg.SerializeToString()
        return struct.pack("<BBI", 0x0A, 0x0E, len(pb)) + pb

    def _handle_club(self, session: Any, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x01 and len(payload) >= 70:  # C2S_RequestCreateClubCommand
            name = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            flag, = struct.unpack_from("<H", payload, 34)
            contact = payload[36:68].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            nlen, = struct.unpack_from("<H", payload, 68)
            notice = payload[70:70 + nlen].decode("utf-8", "replace")
            if not 2 <= len(name) <= 16:
                return [struct.pack("<BBB", 0x0A, 0x02, 2)]
            try:
                self.store.create_club(char_id, name, flag or 1, contact, notice)
            except (ValueError, sqlite3.IntegrityError):
                return [struct.pack("<BBB", 0x0A, 0x02, 1)]
            self_frame = self._encode_self_club_frame(char_id)
            return [struct.pack("<BBB", 0x0A, 0x02, 0), *( [self_frame] if self_frame else [] )]

        if sub == 0x09:  # C2S_RequestClubListCommand -> 0a/0a
            clubs = self.store.list_clubs()
            body = b"".join(
                struct.pack("<I32sHHII?", c["club_id"], post.encode_fixed_cstring(c["name"], 32, encoding="utf-8"),
                            c["flag"], c["level"], c["member_count"], DEFAULT_CLUB_MAX_MEMBERS, c["is_open"])
                + self.encode_common_list_data(c["owner_char_id"])
                for c in clubs
            )
            return [struct.pack("<BBHH", 0x0A, 0x0A, 0, len(clubs)) + body]

        if sub == 0x0B and len(payload) == 6:  # C2S_RequestClubDetailDataCommand -> 0a/0c
            club_id, = struct.unpack_from("<I", payload, 2)
            club = self.store.get_club(club_id)
            if club is None:
                return []
            pb = self._encode_club_detail_pb(club)
            return [struct.pack("<BBI", 0x0A, 0x0C, len(pb)) + pb]

        if sub == 0x0D:  # C2S_RequestClubMemberListCommand -> 0a/0f
            club = self.store.get_char_club(char_id)
            if club is None:
                return []
            members = self.store.list_club_members(club["club_id"])
            online_cnt = sum(1 for m in members if self.session_by_char(m["char_id"]) is not None)
            body = b"".join(
                struct.pack("<II", m["contribution"], m["last_offline_sec"]) + self.encode_common_list_data(m["char_id"])
                for m in members
            )
            return [struct.pack("<BBIIII", 0x0A, 0x0F, online_cnt, len(members), DEFAULT_CLUB_MAX_MEMBERS, len(members)) + body]

        if sub == 0x03 and len(payload) == 6:  # C2S_RequestJoinClubCommand
            club_id, = struct.unpack_from("<I", payload, 2)
            club = self.store.get_club(club_id)
            if club is None or self.store.get_char_club(char_id) is not None:
                return [struct.pack("<BBBI", 0x0A, 0x1F, 1, club_id)]
            if club["is_open"]:
                if not self.store.join_club_direct(club_id, char_id):
                    return [struct.pack("<BBBI", 0x0A, 0x1F, 3, club_id)]
                sf = self._encode_self_club_frame(char_id)
                return [struct.pack("<BBBI", 0x0A, 0x1F, 0, club_id), *( [sf] if sf else [] )]
            self.store.add_club_request(club_id, char_id)
            owner = self.session_by_char(club["owner_char_id"])
            if owner is not None:
                owner.pending_frames.append(b"\x0a\x1d")
            return [struct.pack("<BBBI", 0x0A, 0x1F, 0, club_id)]

        if sub == 0x04 and len(payload) == 7:  # C2S_RequestApproveCommand
            target_id, permit = struct.unpack_from("<I?", payload, 2)
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] not in (CLUB_TITLE_OWNER, CLUB_TITLE_VICE):
                return []
            self.store.remove_club_request(club["club_id"], target_id)
            if permit and self.store.join_club_direct(club["club_id"], target_id):
                peer = self.session_by_char(target_id)
                if peer is not None:
                    sf = self._encode_self_club_frame(target_id)
                    if sf:
                        peer.pending_frames.append(sf)
            return [struct.pack("<BBI", 0x0A, 0x1C, target_id)]

        if sub == 0x05:  # C2S_RequestLeaveClubCommand
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] == CLUB_TITLE_OWNER:
                return [encode_system_message("会长请先转让或解散公会")]
            self.store.remove_club_member(club["club_id"], char_id)
            notice = struct.pack("<BBII?", 0x0A, 0x12, club["club_id"], char_id, False)
            for m in self.store.list_club_members(club["club_id"]):
                peer = self.session_by_char(m["char_id"])
                if peer is not None:
                    peer.pending_frames.append(notice)
            return [notice]

        if sub == 0x06:  # C2S_RequestDestroyClubCommand
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] != CLUB_TITLE_OWNER:
                return []
            mids = self.store.destroy_club(club["club_id"])
            notice = struct.pack("<BBI", 0x0A, 0x11, club["club_id"])
            for mid in mids:
                if mid != char_id:
                    peer = self.session_by_char(mid)
                    if peer is not None:
                        peer.pending_frames.append(notice)
            return [notice]

        if sub == 0x07 and len(payload) == 6:  # C2S_RequestKickOutCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] not in (CLUB_TITLE_OWNER, CLUB_TITLE_VICE) or target_id == char_id:
                return []
            if not self.store.remove_club_member(club["club_id"], target_id):
                return []
            notice = struct.pack("<BBII?", 0x0A, 0x12, club["club_id"], target_id, True)
            peer = self.session_by_char(target_id)
            if peer is not None:
                peer.pending_frames.append(notice)
            return [notice]

        if sub == 0x08 and len(payload) == 7:  # C2S_RequestSetTitleCommand
            target_id, title = struct.unpack_from("<IB", payload, 2)
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] != CLUB_TITLE_OWNER or target_id == char_id:
                return []
            if not self.store.set_club_title(club["club_id"], target_id, title):
                return []
            notice = struct.pack("<BBBI", 0x0A, 0x13, title, target_id)
            for m in self.store.list_club_members(club["club_id"]):
                if m["char_id"] != char_id:
                    peer = self.session_by_char(m["char_id"])
                    if peer is not None:
                        peer.pending_frames.append(notice)
            return [notice]

        if sub == 0x14 and len(payload) >= 36:  # C2S_RequestUpdateClubDataCommand
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] not in (CLUB_TITLE_OWNER, CLUB_TITLE_VICE):
                return []
            contact = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace")
            nlen, = struct.unpack_from("<H", payload, 34)
            notice = payload[36:36 + nlen].decode("utf-8", "replace")
            self.store.update_club_meta(club["club_id"], notice=notice, contact=contact)
            return [b"\x0a\x15" + payload[2:]]

        if sub == 0x17 and len(payload) == 3:  # C2S_RequestSetOpenStateClubCommand
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] not in (CLUB_TITLE_OWNER, CLUB_TITLE_VICE):
                return []
            is_open = bool(payload[2])
            self.store.update_club_meta(club["club_id"], is_open=is_open)
            return [struct.pack("<BB?", 0x0A, 0x18, is_open)]

        if sub == 0x20 and len(payload) == 39:  # C2S_RequestChangeClubNameCommand -> 0a/21 + 0a/2d
            _change_type = payload[2]
            new_name = payload[3:35].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            club = self.store.get_char_club(char_id)
            if club is None or club["title"] != CLUB_TITLE_OWNER:
                return [struct.pack("<BBB", 0x0A, 0x21, 1)]
            if not 2 <= len(new_name) <= 16:
                return [struct.pack("<BBB", 0x0A, 0x21, 2)]
            if not self.store.rename_club(club["club_id"], new_name):
                return [struct.pack("<BBB", 0x0A, 0x21, 3)]
            name_notice = struct.pack("<BB32s", 0x0A, 0x2D, post.encode_fixed_cstring(new_name, 32, encoding="utf-8"))
            for m in self.store.list_club_members(club["club_id"]):
                if m["char_id"] != char_id:
                    peer = self.session_by_char(m["char_id"])
                    if peer is not None:
                        peer.pending_frames.append(name_notice)
            return [struct.pack("<BBB", 0x0A, 0x21, 0), name_notice]

        if sub == 0x19 and len(payload) == 6:  # C2S_RequestInviteUserCommand
            target_id, = struct.unpack_from("<I", payload, 2)
            club = self.store.get_char_club(char_id)
            peer = self.session_by_char(target_id)
            if club is None or peer is None:
                return []
            prof = self.store.get_char_profile(char_id) or {"char_name": ""}
            peer.pending_frames.append(
                struct.pack("<BBII32s32s", 0x0A, 0x1A, club["club_id"], char_id,
                            post.encode_fixed_cstring(club["name"], 32, encoding="utf-8"),
                            post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"))
            )
            return []

        if sub == 0x28 and len(payload) == 6:  # C2S_RequestCancelJoinClubCommand
            club_id, = struct.unpack_from("<I", payload, 2)
            with self.store._connect() as db, db:
                db.execute("DELETE FROM club_requests_319 WHERE club_id=? AND char_id=?", (club_id, char_id))
            return [encode_system_message("已取消加入公会申请")]
        if sub == 0x1B and len(payload) == 6:  # C2S_AcceptInviteUserCommand
            club_id, = struct.unpack_from("<I", payload, 2)
            if self.store.join_club_direct(club_id, char_id):
                sf = self._encode_self_club_frame(char_id)
                return [sf] if sf else []
        return []

    # ---- Family 0x0E Aux: Room Owner Info, Invite, Fast Select ----

    def _handle_room_aux(self, session: Any, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        if sub in (0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62):  # Room open/close bag/shop/mail icon broadcasts
            notice = struct.pack("<BBI", 0x0E, sub + 1, char_id)
            with self.rooms319.lock:
                if char_id in self.rooms319.members:
                    room = self.rooms319.registry.room_for_character(char_id)
                    for p in room.players:
                        if p.char_id != char_id:
                            peer = self.rooms319.members.get(p.char_id)
                            if peer is not None:
                                peer.pending_frames.append(notice)
                    return [notice]
            return []

        if sub == 0x64 and len(payload) == 6:  # C2S_RequestRoomOwnerDataCommand -> 0e/65
            room_id, = struct.unpack_from("<I", payload, 2)
            with self.rooms319.lock:
                room = next((r for r in self.rooms319.registry.list_rooms() if r.room_id == room_id), None)
            if room is None:
                return []
            return [struct.pack("<BBI", 0x0E, 0x65, room_id) + self.encode_common_list_data(room.host_char_id)]

        if sub == 0x25 and len(payload) >= 4:  # C2S_RequestInviteUserCommand -> 0e/4e
            num, = struct.unpack_from("<H", payload, 2)
            if len(payload) < 4 + 4 * num:
                return []
            with self.rooms319.lock:
                if char_id not in self.rooms319.members:
                    return []
                room = self.rooms319.registry.room_for_character(char_id)
            prof = self.store.get_char_profile(char_id) or {"char_name": ""}
            invite_frame = struct.pack(
                "<BBBII32s", 0x0E, 0x4E, room.game_mode & 0xFF, room.room_id, char_id,
                post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"),
            )
            for i in range(num):
                tid, = struct.unpack_from("<I", payload, 4 + i * 4)
                peer = self.session_by_char(tid)
                if peer is not None and tid != char_id:
                    peer.pending_frames.append(invite_frame)
            return []

        if sub == 0x0E:  # C2S_RequestFastSelectRoomUserCommand
            with self.rooms319.lock:
                if session not in self.rooms319.lobby:
                    return []
                for room in self.rooms319.registry.list_rooms():
                    st = self.rooms319.settings.get(room.room_id)
                    if st and not st.current and not st.password and len(room.players) < room.capacity:
                        return self.rooms319.handle(session, struct.pack("<BBIB", 0x0E, 0x02, room.room_id, 0))
            return [encode_system_message("当前没有可快速加入的空闲房间")]

        if sub == 0x47:  # C2S_RequestIntoRestRoomCommand (placeholder handled safely; full cake rest room in P5)
            return [encode_system_message("蛋糕休息室将于 P5 扩展模式阶段开放")]
        return []

    # ---- Family 0x02/15 & 0x17: Team & Quick Match ----

    def _encode_team_data(self, team: MatchTeam319) -> bytes:
        modes3 = (team.modes + [0, 0, 0])[:3]
        body = b"".join(self.encode_match_team_user(cid, team.expert_prof.get(cid, 0)) for cid in team.members)
        return struct.pack(
            "<BBIIBBBBHH",
            0x17, 0x11, team.team_id, team.owner_id,
            min(3, len(team.modes)), modes3[0], modes3[1], modes3[2],
            team.user_num, len(team.members),
        ) + body

    def _enter_match_team(self, session: Any, char_id: int) -> list[bytes]:
        with self._lock:
            tid = self._char_team.get(char_id)
            if tid is not None and tid in self._teams:
                return [self._encode_team_data(self._teams[tid])]
            tid = self._next_team_id
            self._next_team_id += 1
            team = MatchTeam319(team_id=tid, owner_id=char_id, members=[char_id])
            self._teams[tid] = team
            self._char_team[char_id] = tid
            return [self._encode_team_data(team)]

    def _handle_match(self, session: Any, char_id: int, sub: int, payload: bytes) -> list[bytes]:
        with self._lock:
            if sub == 0x10 and len(payload) >= 4:  # C2S_RequestInviteIntoTeamCommand
                if char_id not in self._char_team:
                    self._enter_match_team(session, char_id)
                team = self._teams[self._char_team[char_id]]
                num, = struct.unpack_from("<H", payload, 2)
                prof = self.store.get_char_profile(char_id) or {"char_name": ""}
                inv = struct.pack(
                    "<BBII32s", 0x17, 0x20, team.team_id, char_id,
                    post.encode_fixed_cstring(prof["char_name"], 32, encoding="utf-8"),
                )
                for i in range(num):
                    tid, = struct.unpack_from("<I", payload, 4 + i * 4)
                    peer = self.session_by_char(tid)
                    if peer is not None and tid != char_id:
                        peer.pending_frames.append(inv)
                return []

            if sub == 0x12 and len(payload) == 10:  # C2S_RequestIntoTeamCommand
                team_id, _req_id = struct.unpack_from("<II", payload, 2)
                team = self._teams.get(team_id)
                if team is None or char_id in team.members or len(team.members) >= team.user_num:
                    return []
                team.members.append(char_id)
                self._char_team[char_id] = team_id
                add_frame = struct.pack("<BBI", 0x17, 0x13, team_id) + self.encode_match_team_user(char_id)
                for mid in team.members:
                    if mid != char_id:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(add_frame)
                return [self._encode_team_data(team)]

            tid = self._char_team.get(char_id)
            team = self._teams.get(tid) if tid is not None else None
            if team is None:
                return []

            if sub == 0x15 and len(payload) >= 5:  # C2S_SetMatchQueueDataCommand
                if team.owner_id != char_id:
                    return []
                user_num, mode_num = struct.unpack_from("<HB", payload, 2)
                modes = list(payload[5:5 + mode_num])
                team.user_num = max(2, min(12, user_num))
                team.modes = modes or [8]
                notice = struct.pack("<BBHB", 0x17, 0x16, team.user_num, len(team.modes)) + bytes(team.modes)
                for mid in team.members:
                    if mid != char_id:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(notice)
                return [notice]

            if sub == 0x21 and len(payload) == 6:  # C2S_RequestKickUserFromTeamCommand
                target_id, = struct.unpack_from("<I", payload, 2)
                if team.owner_id != char_id or target_id == char_id or target_id not in team.members:
                    return []
                team.members.remove(target_id)
                self._char_team.pop(target_id, None)
                notice = struct.pack("<BBI", 0x17, 0x14, target_id)
                for mid in [*team.members, target_id]:
                    if mid != char_id:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(notice)
                return [notice]

            if sub == 0x26 and len(payload) == 3:  # C2S_RequestSetQueueMatchExpertProfessionTypeCommand
                prof_type = payload[2]
                team.expert_prof[char_id] = prof_type
                notice = struct.pack("<BBIB", 0x17, 0x27, char_id, prof_type)
                for mid in team.members:
                    if mid != char_id:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(notice)
                return [notice]

            if sub == 0x0B:  # C2S_RequestIntoMatchQueueCommand
                if team.owner_id != char_id:
                    return []
                team.in_queue = True
                for mid in team.members:
                    if mid != char_id:
                        peer = self.session_by_char(mid)
                        if peer is not None:
                            peer.pending_frames.append(b"\x17\x0d")
                # Check if queued players >= 2 -> immediately pair into a match room ([重构版自定])
                queued_teams = [t for t in self._teams.values() if t.in_queue]
                total_players = sum(len(t.members) for t in queued_teams)
                if total_players >= 2:
                    self._launch_matched_room(queued_teams)
                return [b"\x17\x0d"]

            if sub == 0x0C:  # C2S_RequestLeaveMatchQueueCommand
                team.in_queue = False
                return [
                    struct.pack("<BBI", 0x17, 0x22, 0),
                    encode_system_message("已退出匹配队列"),
                ]
        return []

    def _launch_matched_room(self, teams: list[MatchTeam319]) -> None:
        all_sessions = []
        for t in teams:
            t.in_queue = False
            for mid in t.members:
                s = self.session_by_char(mid)
                if s is not None:
                    all_sessions.append(s)
        if len(all_sessions) < 2:
            return
        wait_notice = struct.pack("<BBI", 0x17, 0x1B, 15)  # family_17_match.cpp:77 S2C_InviteIntoTeamGroupRoomCommand
        for s in all_sessions:
            s.pending_frames.append(wait_notice)
        host = all_sessions[0]
        # Ensure everyone is in lobby first so Rooms319 can create/join cleanly
        for s in all_sessions:
            self.rooms319.leave(s)
            self.rooms319.lobby.add(s)
        opts_503 = struct.pack("<HIIBBHB", 503, 1200, 12, 8, 0, 50, 0)
        create_pkt = (
            struct.pack("<BBB32s32s", 14, 0, 2, "快速匹配房".encode("utf-8"), b"") + opts_503
        )
        host_frames = self.rooms319.handle(host, create_pkt)
        host.pending_frames.extend(host_frames)
        room = self.rooms319.registry.room_for_character(host.selected_character_id)
        if room is None:
            return
        join_pkt = struct.pack("<BBIB", 14, 2, room.room_id, 0)
        for guest in all_sessions[1:]:
            guest_frames = self.rooms319.handle(guest, join_pkt)
            guest.pending_frames.append(b"\x17\x0d")
            guest.pending_frames.extend(guest_frames)
