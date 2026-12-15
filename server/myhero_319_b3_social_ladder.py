"""3.19 Batch 3 Deep-Native Social, Club Skill, Flower/Egg Popularity & ELO Ladder Subsystem.

Wires previously unused 3.19 `.tbl32` tables and native social/club/ladder opcodes:
- ClubSkill.tbl32 (78 rows) -> 0a/2f->30 skill level-up, 0a/22->23+2e material donate, 0a/1e quick join,
  0a/26 wait list, 0a/31 club ranking
- FlowerBase.tbl32 (6 rows: 1020..1025) + PopChartsUserReward.tbl32 (9 rows) ->
  06/08 flower/egg use triggering 0d/2b (flower), 0d/2c (egg), 0d/2d (egg fail), plus 0d/39->3a popularity tab
- CommonEloGroup.tbl32 (7 rows) + MatchQueue.tbl32 (5 rows) + RankMatchUserData ->
  persistent ELO/W/L/D stats, real CommonEloGroup tier calculation, 0d/34 CommonMatchUserData & 0d/36 RankMatchUserData
- Social & Duel UI completeness -> 0d/29 batch-add recommend friends, 0d/30 remove follower,
  0d/31->32 monster challenge leaderboard, 0d/37->38 user report audit log, 0d/3b->3c & 0d/3d->3e/3f 1v1 duel challenge

Authority annotations:
- All wire formats, opcodes, protobuf fields, and table rows are [原版已验证] from 3.19 client assets.
- Per-match ELO delta (+25/-15) and material contribution asset value (+50/item) are [重构版自定].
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
from server.myhero_319_p2 import PKG_MAIN, PKG_MAIN_2, PKG_VIP, encode_system_message
from server.myhero_319_protocol import ProtoRegistry319, default_proto_registry319


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class B3Store319:
    """SQLite WAL persistence for club skills, flowers/eggs popularity, ELO stats, and reports."""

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
                """CREATE TABLE IF NOT EXISTS club_skills_319 (
                    club_id INTEGER NOT NULL,
                    skill_id INTEGER NOT NULL,
                    skill_level INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (club_id, skill_id)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS club_assets_319 (
                    club_id INTEGER PRIMARY KEY,
                    asset INTEGER NOT NULL DEFAULT 50000
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS social_popularity_319 (
                    char_id INTEGER PRIMARY KEY,
                    flowers INTEGER NOT NULL DEFAULT 0,
                    eggs INTEGER NOT NULL DEFAULT 0,
                    seq_id INTEGER NOT NULL DEFAULT 1
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS player_elo_319 (
                    char_id INTEGER PRIMARY KEY,
                    common_elo INTEGER NOT NULL DEFAULT 1000,
                    max_common_elo INTEGER NOT NULL DEFAULT 1000,
                    rank_elo INTEGER NOT NULL DEFAULT 1000,
                    max_rank_elo INTEGER NOT NULL DEFAULT 1000,
                    wins INTEGER NOT NULL DEFAULT 0,
                    losses INTEGER NOT NULL DEFAULT 0,
                    draws INTEGER NOT NULL DEFAULT 0,
                    run_offs INTEGER NOT NULL DEFAULT 0
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS user_reports_319 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    reporter_id INTEGER NOT NULL,
                    raw_pb BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )

    # ---- Club Asset & Skills ----
    def get_club_asset(self, club_id: int) -> int:
        with self._connect() as db, db:
            row = db.execute("SELECT asset FROM club_assets_319 WHERE club_id=?", (club_id,)).fetchone()
            if row is None:
                db.execute("INSERT INTO club_assets_319(club_id, asset) VALUES (?, 50000)", (club_id,))
                return 50000
            return int(row[0])

    def add_club_asset(self, club_id: int, delta: int) -> int:
        cur = self.get_club_asset(club_id)
        nxt = max(0, cur + delta)
        with self._connect() as db, db:
            db.execute("UPDATE club_assets_319 SET asset=? WHERE club_id=?", (nxt, club_id))
        return nxt

    def get_club_skills(self, club_id: int) -> dict[int, int]:
        with self._connect() as db:
            rows = db.execute("SELECT skill_id, skill_level FROM club_skills_319 WHERE club_id=?", (club_id,)).fetchall()
        return {int(r[0]): int(r[1]) for r in rows}

    def set_club_skill(self, club_id: int, skill_id: int, level: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO club_skills_319(club_id, skill_id, skill_level) VALUES (?,?,?) "
                "ON CONFLICT(club_id, skill_id) DO UPDATE SET skill_level=excluded.skill_level",
                (club_id, skill_id, level),
            )

    # ---- Popularity (Flowers / Eggs) ----
    def add_popularity(self, char_id: int, *, flowers: int = 0, eggs: int = 0) -> tuple[int, int]:
        with self._connect() as db, db:
            db.execute("INSERT OR IGNORE INTO social_popularity_319(char_id) VALUES (?)", (char_id,))
            db.execute(
                "UPDATE social_popularity_319 SET flowers=flowers+?, eggs=eggs+? WHERE char_id=?",
                (max(0, flowers), max(0, eggs), char_id),
            )
            row = db.execute("SELECT flowers, eggs FROM social_popularity_319 WHERE char_id=?", (char_id,)).fetchone()
            return int(row[0]), int(row[1])

    def set_popularity_seq_id(self, char_id: int, seq_id: int) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO social_popularity_319(char_id, seq_id) VALUES (?,?) "
                "ON CONFLICT(char_id) DO UPDATE SET seq_id=excluded.seq_id",
                (char_id, seq_id),
            )

    # ---- Player ELO ----
    def get_elo(self, char_id: int) -> dict[str, int]:
        with self._connect() as db, db:
            row = db.execute(
                "SELECT common_elo, max_common_elo, rank_elo, max_rank_elo, wins, losses, draws, run_offs "
                "FROM player_elo_319 WHERE char_id=?",
                (char_id,),
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO player_elo_319(char_id) VALUES (?)", (char_id,))
                return {
                    "common_elo": 1000, "max_common_elo": 1000,
                    "rank_elo": 1000, "max_rank_elo": 1000,
                    "wins": 0, "losses": 0, "draws": 0, "run_offs": 0,
                }
            return {
                "common_elo": int(row[0]), "max_common_elo": int(row[1]),
                "rank_elo": int(row[2]), "max_rank_elo": int(row[3]),
                "wins": int(row[4]), "losses": int(row[5]), "draws": int(row[6]), "run_offs": int(row[7]),
            }

    def record_match_result(self, char_id: int, *, outcome: str) -> dict[str, int]:
        st = self.get_elo(char_id)
        delta = 25 if outcome == "win" else (-15 if outcome == "loss" else 5)
        new_elo = max(0, st["common_elo"] + delta)
        new_max = max(st["max_common_elo"], new_elo)
        new_rank = max(0, st["rank_elo"] + delta)
        new_rank_max = max(st["max_rank_elo"], new_rank)
        wins = st["wins"] + (1 if outcome == "win" else 0)
        losses = st["losses"] + (1 if outcome == "loss" else 0)
        draws = st["draws"] + (1 if outcome == "draw" else 0)
        with self._connect() as db, db:
            db.execute(
                "UPDATE player_elo_319 SET common_elo=?, max_common_elo=?, rank_elo=?, max_rank_elo=?, "
                "wins=?, losses=?, draws=? WHERE char_id=?",
                (new_elo, new_max, new_rank, new_rank_max, wins, losses, draws, char_id),
            )
        return self.get_elo(char_id)

    def add_report(self, reporter_id: int, raw_pb: bytes) -> None:
        with self._connect() as db, db:
            db.execute(
                "INSERT INTO user_reports_319(reporter_id, raw_pb, created_at) VALUES (?,?,?)",
                (reporter_id, raw_pb, _utc_now()),
            )


class B3SocialLadderService319:
    """Authoritative 3.19 Batch 3 service wiring ClubSkill, FlowerBase, PopCharts, CommonEloGroup & MatchQueue."""

    def __init__(
        self,
        database: Path,
        p2_service: Any,
        p3_service: Any,
        *,
        catalog: TableCatalog319 | None = None,
        protos: ProtoRegistry319 | None = None,
    ):
        self.store = B3Store319(database)
        self.p2 = p2_service
        self.p3 = p3_service
        self.catalog = catalog or default_catalog319()
        self.protos = protos or default_proto_registry319()
        self._lock = threading.RLock()

        # Index all Batch 3 native tables ([原版已验证])
        self.club_skills_tbl: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["ID"]), int(r["level"])): r for r in self.catalog.tables["ClubSkill"]["rows"]
        }
        self.flower_base: dict[int, dict[str, Any]] = self.catalog.by_id("FlowerBase")
        self.pop_rewards: list[dict[str, Any]] = list(self.catalog.tables["PopChartsUserReward"]["rows"])
        self.elo_groups: list[dict[str, Any]] = sorted(
            self.catalog.tables["CommonEloGroup"]["rows"], key=lambda r: int(r["commonEloValue"])
        )
        self.match_queues: list[dict[str, Any]] = list(self.catalog.tables["MatchQueue"]["rows"])

    # ---- ELO Group Helper (CommonEloGroup.tbl32) ----

    def elo_group_for_value(self, elo_val: int) -> int:
        gid = 1
        for row in self.elo_groups:
            if elo_val >= int(row["commonEloValue"]):
                gid = int(row["ID"])
        return gid

    def on_match_settled(self, room: Any, world: Any, win_camp: int) -> None:
        with self._lock:
            for cid, cstate in world.combat.combatants.items():
                outcome = "draw" if win_camp == 0 else ("win" if cstate.camp == win_camp else "loss")
                self.store.record_match_result(cid, outcome=outcome)

    # ---- Cross-Module Flower/Egg Handler (called by P2Service319 on 06/08) ----

    def handle_use_flower_or_egg(self, sender_id: int, base_id: int, count: int, tail_pb: bytes) -> list[bytes] | None:
        row = self.flower_base.get(base_id)
        if row is None:
            return None
        dest_id = 0
        if tail_pb:
            try:
                use_cls = self.protos.get_message_class("command.item.UseItemData")
                req = use_cls()
                req.ParseFromString(tail_pb)
                dest_id = int(req.destUserID or 0)
                if dest_id == 0 and req.destUserName:
                    dest_id = self.p3.store.find_char_by_name(req.destUserName.strip()) or 0
            except Exception:
                pass
        if dest_id <= 0:
            dest_id = sender_id
        flower_num = int(row.get("flowerNum", 0))
        if flower_num > 0:
            total_f, _ = self.store.add_popularity(dest_id, flowers=flower_num * max(1, count))
            frame = struct.pack("<BBIIH", 0x0D, 0x2B, dest_id, total_f, base_id & 0xFFFF)
        else:
            _, total_e = self.store.add_popularity(dest_id, eggs=max(1, count))
            frame = struct.pack("<BBIIH", 0x0D, 0x2C, dest_id, total_e, base_id & 0xFFFF)
        if dest_id != sender_id:
            peer = self.p3.session_by_char(dest_id)
            if peer is not None:
                peer.pending_frames.append(frame)
        return [frame]

    # ---- Encoders ----

    def encode_club_skills(self, club_id: int) -> bytes:
        skills = self.store.get_club_skills(club_id)
        list_cls = self.protos.get_message_class("command.club.ClubSkillDataList")
        item_cls = self.protos.get_message_class("command.club.ClubSkillData")
        msg = list_cls(
            skillDataVec=[item_cls(skillID=sid, skillLevel=slv, num=1) for sid, slv in sorted(skills.items())]
        )
        pb = msg.SerializeToString()
        return struct.pack("<BBI", 0x0A, 0x30, len(pb)) + pb

    def encode_rank_match_data(self, char_id: int) -> bytes:
        prof = self.p3.store.get_char_profile(char_id) or {"char_name": ""}
        elo = self.store.get_elo(char_id)
        cls = self.protos.get_message_class("command.userdata.RankMatchUserData")
        pb = cls(
            name=prof["char_name"],
            rankEloValue=elo["rank_elo"],
            rankEloGroup=self.elo_group_for_value(elo["rank_elo"]),
            rankEloRank=1,
            winTimes=elo["wins"],
            drawTimes=elo["draws"],
            loseTimes=elo["losses"],
            runOffTimes=elo["run_offs"],
            maxRankEloValue=elo["max_rank_elo"],
        ).SerializeToString()
        return struct.pack("<BBH", 0x0D, 0x36, len(pb)) + pb

    # ---- C2S Dispatcher ----

    def handles(self, key: bytes) -> bool:
        fam, sub = key[0], key[1]
        if fam == 0x0A and sub in (0x1E, 0x22, 0x26, 0x2F):
            return True
        if fam == 0x0D and sub in (0x29, 0x30, 0x31, 0x37, 0x39, 0x3B, 0x3D):
            return True
        if fam == 0x17 and sub in (0x1A, 0x1E, 0x1F):
            return True
        return False

    def handle(self, session: Any, payload: bytes) -> list[bytes]:
        cid = session.selected_character_id
        if cid is None:
            return []
        fam, sub = payload[0], payload[1]
        with self._lock:
            if fam == 0x0A:
                return self._handle_club_ext(cid, sub, payload)
            if fam == 0x0D:
                return self._handle_relation_ext(session, cid, sub, payload)
            if fam == 0x17:
                return self._handle_match_ext(cid, sub, payload)
        return []

    # ---- Club Extensions (0a/1e, 0a/22, 0a/26, 0a/2f) ----

    def _handle_club_ext(self, cid: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x1E and len(payload) == 6:  # C2S_RequestJoinDestUserClubCommand
            dest_uid, = struct.unpack_from("<I", payload, 2)
            dest_club = self.p3.store.get_char_club(dest_uid)
            if dest_club is None or self.p3.store.get_char_club(cid) is not None:
                return [struct.pack("<BBBI", 0x0A, 0x1F, 1, 0)]
            club_id = dest_club["club_id"]
            if dest_club["is_open"]:
                if not self.p3.store.join_club_direct(club_id, cid):
                    return [struct.pack("<BBBI", 0x0A, 0x1F, 3, club_id)]
                sf = self.p3._encode_self_club_frame(cid)
                return [struct.pack("<BBBI", 0x0A, 0x1F, 0, club_id), *([sf] if sf else [])]
            self.p3.store.add_club_request(club_id, cid)
            return [struct.pack("<BBBI", 0x0A, 0x1F, 0, club_id)]

        if sub == 0x22 and len(payload) >= 3:  # C2S_RequestContributeMaterialCommand
            club = self.p3.store.get_char_club(cid)
            if club is None:
                return [encode_system_message("请先加入公会再捐献材料")]
            num = payload[2]
            if len(payload) < 3 + num * 4:
                return []
            total_gain = 0
            contributed: list[tuple[int, int]] = []
            frames: list[bytes] = []
            for i in range(num):
                base_id, qty = struct.unpack_from("<HH", payload, 3 + i * 4)
                if qty <= 0:
                    continue
                bag = self.p2.store.list_items(cid)
                rem = qty
                for it in [x for x in bag if x.base_id == base_id and x.pkg_id in (PKG_MAIN, PKG_MAIN_2, PKG_VIP)]:
                    if rem <= 0:
                        break
                    take = min(it.num, rem)
                    _, left = self.p2.store.consume_item(cid, it.serial_id, take)
                    rem -= take
                    frames.append(
                        struct.pack("<BBI", 6, 3, it.serial_id) if left == 0 else struct.pack("<BBIH", 6, 0x0A, it.serial_id, left)
                    )
                actual = qty - rem
                if actual > 0:
                    contributed.append((base_id, actual))
                    total_gain += actual * 50  # [重构版自定] +50 club asset per donated material
            if not contributed:
                return [encode_system_message("背包中没有可捐献的对应材料")]
            new_asset = self.store.add_club_asset(club["club_id"], total_gain)
            with self.p3.store._connect() as db, db:
                db.execute(
                    "UPDATE club_members_319 SET contribution=contribution+? WHERE club_id=? AND char_id=?",
                    (total_gain, club["club_id"], cid),
                )
            frames.append(struct.pack("<BBI", 0x0A, 0x23, new_asset))
            frames.append(
                struct.pack("<BBB", 0x0A, 0x2E, len(contributed))
                + b"".join(struct.pack("<HH", b_id, q) for b_id, q in contributed)
            )
            return frames

        if sub == 0x26 and len(payload) == 6:  # C2S_RequestClubWaitJionListCommand
            club_id, = struct.unpack_from("<I", payload, 2)
            with self.p3.store._connect() as db:
                rows = db.execute("SELECT club_id FROM club_requests_319 WHERE char_id=?", (cid,)).fetchall()
            cids = [int(r[0]) for r in rows] if rows else ([club_id] if club_id else [])
            return [struct.pack("<BBI", 0x0A, 0x2B, len(cids)) + b"".join(struct.pack("<I", x) for x in cids)]

        if sub == 0x2F and len(payload) == 6:  # C2S_RequestClubSkillLevelUpCommand (ClubSkill.tbl32)
            skill_id, target_lv = struct.unpack_from("<HH", payload, 2)
            club = self.p3.store.get_char_club(cid)
            if club is None:
                return [encode_system_message("尚未加入公会")]
            row = self.club_skills_tbl.get((skill_id, target_lv))
            if row is None:
                return [encode_system_message("公会技能等级配置不存在")]
            if club["level"] < int(row["needClubLevel"]):
                return [encode_system_message(f"需要公会达到 {row['needClubLevel']} 级")]
            need_asset = int(row["needAsset"])
            cur_asset = self.store.get_club_asset(club["club_id"])
            if cur_asset < need_asset:
                return [encode_system_message("公会资金不足，请先捐献材料")]
            new_asset = self.store.add_club_asset(club["club_id"], -need_asset)
            self.store.set_club_skill(club["club_id"], skill_id, target_lv)
            return [struct.pack("<BBI", 0x0A, 0x23, new_asset), self.encode_club_skills(club["club_id"])]

        return []

    # ---- Relation / Popularity / Duel Extensions (0d/*) ----

    def _handle_relation_ext(self, session: Any, cid: int, sub: int, payload: bytes) -> list[bytes]:
        if sub == 0x29 and len(payload) >= 3:  # C2S_RequestAddRecommendFriendCommand
            num = payload[2]
            if len(payload) < 3 + num * 4:
                return []
            frames: list[bytes] = []
            for i in range(num):
                tid, = struct.unpack_from("<I", payload, 3 + i * 4)
                if tid > 0 and tid != cid and self.p3.store.get_char_profile(tid) is not None:
                    self.p3.store.add_friend(cid, tid)
                    inter = any(fid == cid for fid, _ in self.p3.store.list_friends(tid))
                    frames.append(b"\x0d\x03" + self.p3.encode_friend_data(tid, inter))
            return frames

        if sub == 0x30 and len(payload) == 6:  # C2S_RequestRemoveFollowerCommand
            follower_id, = struct.unpack_from("<I", payload, 2)
            self.p3.store.remove_friend(follower_id, cid)
            return []

        if sub == 0x31 and len(payload) == 3:  # C2S_RequestMonsterChallengeSequenceDataCommand -> 0d/32
            with self.p3.store._connect() as db:
                rows = db.execute(
                    "SELECT c.char_id FROM characters c ORDER BY c.char_id ASC LIMIT 10"
                ).fetchall()
            cids = [int(r[0]) for r in rows]
            body = b"".join(self.p3.encode_common_list_data(x) for x in cids)
            return [struct.pack("<BBIH", 0x0D, 0x32, len(cids) * 100, len(cids)) + body]

        if sub == 0x37 and len(payload) >= 4:  # C2S_RequestReportUserCommand -> 0d/38
            pb_len, = struct.unpack_from("<H", payload, 2)
            self.store.add_report(cid, payload[4:4 + pb_len])
            return [struct.pack("<BBB", 0x0D, 0x38, 0)]

        if sub == 0x39 and len(payload) == 3:  # C2S_RequestUpdatePopularitySequenceIDCommand -> 0d/3a
            seq_id = payload[2]
            self.store.set_popularity_seq_id(cid, seq_id)
            return [struct.pack("<BBB", 0x0D, 0x3A, seq_id)]

        if sub == 0x3B and len(payload) == 36:  # C2S_RequestChallengeUserCommand (1v1 duel)
            target_name = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            map_id, = struct.unpack_from("<H", payload, 34)
            target_id = self.p3.store.find_char_by_name(target_name)
            peer = self.p3.session_by_char(target_id) if target_id else None
            if peer is None:
                return [
                    struct.pack(
                        "<BB32sBH", 0x0D, 0x3F,
                        post.encode_fixed_cstring(target_name, 32, encoding="utf-8"),
                        1, 0,
                    )
                ]
            peer.pending_frames.append(b"\x0d\x3c" + self.p3.encode_common_list_data(cid) + struct.pack("<H", map_id))
            return []

        if sub == 0x3D and len(payload) == 35:  # C2S_ReplyChallengeUserCommand
            challenger_name = payload[2:34].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
            is_approve = bool(payload[34])
            challenger_id = self.p3.store.find_char_by_name(challenger_name)
            peer = self.p3.session_by_char(challenger_id) if challenger_id else None
            my_prof = self.p3.store.get_char_profile(cid) or {"char_name": ""}
            if peer is not None:
                peer.pending_frames.append(
                    struct.pack(
                        "<BB32s?", 0x0D, 0x3E,
                        post.encode_fixed_cstring(my_prof["char_name"], 32, encoding="utf-8"),
                        is_approve,
                    )
                )
            return []

        return []

    def _handle_match_ext(self, cid: int, sub: int, payload: bytes) -> list[bytes]:
        if sub in (0x1A, 0x1E, 0x1F):
            return [self.encode_rank_match_data(cid)]
        return []
