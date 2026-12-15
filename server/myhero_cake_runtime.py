"""Multiplayer & solo cake room: cooperative 3-stage baking, room pool/change/find, daily cream/idle reset."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import time
from typing import Any, Final

try:
    from server import myhero_special_modes_codec as wire
    from server.myhero_battle_world import WorldNpc
    from server.myhero_wave17_systems import EscapePenaltyAndAnnounceService
except ModuleNotFoundError:
    import myhero_special_modes_codec as wire
    from myhero_battle_world import WorldNpc
    from myhero_wave17_systems import EscapePenaltyAndAnnounceService

CAKE_STAGE_EXP_RATE: Final[dict[int, float]] = {1: 1.0, 2: 1.5, 3: 2.0}
CAKE_STAGE_THRESHOLDS: Final[tuple[tuple[int, int], ...]] = ((0, 1), (3, 2), (7, 3))
DAILY_MAX_IDLE_SEC: Final[int] = 3 * 3600  # SystemMessageStringInfo 134: daily idle cap


@dataclass(frozen=True)
class CakeState:
    cream: int
    sequence: int
    exp_got: int
    last_reset_day: str = ""
    idle_sec_today: int = 0


class CakeStore:
    def __init__(self, rewards):
        self.rewards = rewards
        with rewards.wallets._connection() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_cake (
                char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                cream INTEGER NOT NULL CHECK(cream BETWEEN 0 AND 10),
                sequence INTEGER NOT NULL CHECK(sequence BETWEEN 0 AND 10),
                exp_got INTEGER NOT NULL CHECK(exp_got BETWEEN 0 AND 200))"""
            )
            cols = {r[1] for r in db.execute("PRAGMA table_info(character_cake)").fetchall()}
            if "last_reset_day" not in cols:
                db.execute("ALTER TABLE character_cake ADD COLUMN last_reset_day TEXT NOT NULL DEFAULT ''")
            if "idle_sec_today" not in cols:
                db.execute("ALTER TABLE character_cake ADD COLUMN idle_sec_today INTEGER NOT NULL DEFAULT 0")

    @staticmethod
    def _today() -> str:
        return datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")

    @staticmethod
    def _state(db, char_id):
        row = db.execute(
            "SELECT cream,sequence,exp_got,last_reset_day,idle_sec_today FROM character_cake WHERE char_id=?",
            (char_id,),
        ).fetchone()
        return CakeState(*row) if row else CakeState(10, 0, 0, "", 0)

    def snapshot(self, account, char_id, *, today: str | None = None):
        day = self._today() if today is None else today
        with self.rewards.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.rewards.wallets._character_id(db, account) != char_id:
                raise ValueError("cake actor is not owned")
            db.execute(
                "INSERT INTO character_cake(char_id,cream,sequence,exp_got,last_reset_day,idle_sec_today) "
                "VALUES(?,10,0,0,?,0) ON CONFLICT(char_id) DO NOTHING",
                (char_id, day),
            )
            st = self._state(db, char_id)
            if st.last_reset_day and st.last_reset_day != day:
                db.execute(
                    "UPDATE character_cake SET cream=10,sequence=0,exp_got=0,last_reset_day=?,idle_sec_today=0 WHERE char_id=?",
                    (day, char_id),
                )
                st = self._state(db, char_id)
            elif not st.last_reset_day:
                db.execute("UPDATE character_cake SET last_reset_day=? WHERE char_id=?", (day, char_id))
                st = CakeState(st.cream, st.sequence, st.exp_got, day, st.idle_sec_today)
            return st

    def add_idle_seconds(self, char_id: int, delta_sec: int) -> tuple[int, bool]:
        """Track daily cake-room idle seconds; returns ``(idle_sec_today, reached_cap)``."""
        with self.rewards.wallets._connection() as db, db:
            row = db.execute("SELECT idle_sec_today FROM character_cake WHERE char_id=?", (char_id,)).fetchone()
            cur = int(row[0]) if row else 0
            nxt = min(DAILY_MAX_IDLE_SEC, cur + max(0, int(delta_sec)))
            if row is not None:
                db.execute("UPDATE character_cake SET idle_sec_today=? WHERE char_id=?", (nxt, char_id))
            return nxt, nxt >= DAILY_MAX_IDLE_SEC

    def award(
        self,
        account,
        char_id,
        sequence,
        prepare_frames,
        *,
        exp_bonus_rate: float = 1.0,
        day_tag: str = "",
        char_level: int = 0,
        vip_level: int = 0,
    ):
        operation = f"cake:{char_id}:{day_tag}:{sequence}" if day_tag else f"cake:{char_id}:{sequence}"
        base_exp = 20.0
        if char_level > 0:
            try:
                from server.myhero_progression_economy_catalog import CHARACTER_LEVEL_CATALOG
            except ModuleNotFoundError:
                from myhero_progression_economy_catalog import CHARACTER_LEVEL_CATALOG
            lvl_entry = CHARACTER_LEVEL_CATALOG.get(int(char_level))
            if lvl_entry is not None and lvl_entry.rest_base_exp > 0:
                base_exp = max(20.0, float(lvl_entry.rest_base_exp))
        vip_mult = 1.0
        if vip_level > 0:
            try:
                from server.myhero_progression_economy_catalog import get_vip_entry
            except ModuleNotFoundError:
                from myhero_progression_economy_catalog import get_vip_entry
            ve = get_vip_entry(int(vip_level))
            if ve is not None and ve.add_rest_exp_percent > 0:
                vip_mult = 1.0 + (float(ve.add_rest_exp_percent) / 10000.0)
        if char_level > 0 or vip_level > 0:
            exp_delta = max(20, int(round(base_exp * exp_bonus_rate * vip_mult)))
        else:
            exp_delta = max(20, min(40, int(round(20 * exp_bonus_rate))))
        holder = {}

        def authorize(db, owned):
            state = self._state(db, owned)
            holder["state"] = state
            old = db.execute(
                "SELECT 1 FROM battle_reward_grants WHERE char_id=? AND operation_id=?",
                (owned, operation),
            ).fetchone()
            if old is None and (state.sequence != sequence or state.cream <= 0):
                raise ValueError("cake cream/sequence changed")

        def delivery(balance, progress, applied):
            state = holder["state"]
            if applied:
                next_exp = min(200, state.exp_got + 20)
                state = CakeState(state.cream - 1, state.sequence + 1, next_exp, state.last_reset_day, state.idle_sec_today)
            holder["after"] = state
            return prepare_frames(state, progress)

        def mutate(db, owned):
            changed = db.execute(
                "UPDATE character_cake SET cream=cream-1,sequence=sequence+1,exp_got=MIN(200,exp_got+20) "
                "WHERE char_id=? AND sequence=? AND cream>0",
                (owned, sequence),
            ).rowcount
            if changed != 1:
                raise ValueError("cake transaction lost its sequence")

        receipt = self.rewards.grant(
            account,
            char_id,
            operation,
            cash=0,
            exp=exp_delta,
            authorize=authorize,
            apply_mutation=mutate,
            prepare_delivery=delivery,
        )
        return holder["after"], receipt


@dataclass
class SharedCakeRoom:
    room_id: int
    max_players: int = 24
    members: dict[int, Any] = field(default_factory=dict)  # char_id -> CharacterRecord / player meta
    active_builders: set[int] = field(default_factory=set)
    completed_creams: int = 0
    cake_level: int = 1
    progress: int = 0

    @property
    def exp_rate(self) -> float:
        return CAKE_STAGE_EXP_RATE.get(self.cake_level, 1.0)

    @property
    def coop_speed_multiplier(self) -> float:
        return 1.0 + 0.25 * max(0, len(self.active_builders) - 1)


class CakeRoomPool:
    """Shared multi-room cake room manager supporting ``0e/66`` change room, ``RequestFindCakeRoom``, and ``0e/47`` roster."""

    CHANGE_ROOM_COOLDOWN_MS: Final[int] = 3000

    def __init__(self, room_count: int = 8, max_players_per_room: int = 24) -> None:
        self.rooms: dict[int, SharedCakeRoom] = {
            rid: SharedCakeRoom(room_id=rid, max_players=max_players_per_room)
            for rid in range(1, max(2, int(room_count)) + 1)
        }
        self._char_room: dict[int, int] = {}
        self._last_change_ms: dict[int, int] = {}

    def room_of(self, char_id: int) -> SharedCakeRoom | None:
        rid = self._char_room.get(char_id)
        return self.rooms.get(rid) if rid is not None else None

    def join_room(self, char_id: int, member_meta: Any, *, preferred_room_id: int | None = None) -> SharedCakeRoom:
        self.leave_room(char_id)
        target: SharedCakeRoom | None = None
        if preferred_room_id is not None and preferred_room_id in self.rooms:
            cand = self.rooms[preferred_room_id]
            if len(cand.members) < cand.max_players:
                target = cand
        if target is None:
            for cand in self.rooms.values():
                if len(cand.members) < cand.max_players:
                    target = cand
                    break
        if target is None:
            target = self.rooms[1]
        target.members[char_id] = member_meta
        self._char_room[char_id] = target.room_id
        return target

    def leave_room(self, char_id: int) -> None:
        rid = self._char_room.pop(char_id, None)
        if rid is not None and rid in self.rooms:
            room = self.rooms[rid]
            room.members.pop(char_id, None)
            room.active_builders.discard(char_id)

    def change_room(
        self,
        char_id: int,
        member_meta: Any,
        *,
        target_room_id: int = 0,
        now_ms: int | None = None,
    ) -> tuple[SharedCakeRoom, bool]:
        """Handle ``C2S 0e/66`` (`RequestChangeCakeRoom`): respects cooldown, cycles to next room if ``target_room_id==0``."""
        ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
        cur_rid = self._char_room.get(char_id, 0)
        last = self._last_change_ms.get(char_id, -100_000)
        if cur_rid > 0 and (ts - last) < self.CHANGE_ROOM_COOLDOWN_MS:
            return self.rooms[cur_rid], False
        if target_room_id <= 0 or target_room_id not in self.rooms or target_room_id == cur_rid:
            ordered = sorted(self.rooms.keys())
            next_rid = ordered[(ordered.index(cur_rid) + 1) % len(ordered)] if cur_rid in ordered else ordered[0]
        else:
            next_rid = target_room_id
        self._last_change_ms[char_id] = ts
        return self.join_room(char_id, member_meta, preferred_room_id=next_rid), True

    def find_room(self, *, room_id: int | None = None, friend_char_id: int | None = None) -> SharedCakeRoom | None:
        """Handle ``RequestFindCakeRoom`` by explicit room number or friend's char_id."""
        if friend_char_id is not None:
            return self.room_of(friend_char_id)
        if room_id is not None:
            return self.rooms.get(int(room_id))
        return None

    def list_members(self, char_id: int) -> list[Any]:
        room = self.room_of(char_id)
        return list(room.members.values()) if room is not None else []


class CakeRuntime:
    def __init__(
        self,
        session,
        store,
        account,
        position,
        *,
        prepare_delivery,
        room_pool: CakeRoomPool | None = None,
        room_id: int | None = None,
    ):
        self.s = session
        self.store = store
        self.account = account
        self.prepare_delivery = prepare_delivery
        self.room_pool = room_pool
        self.shared_room: SharedCakeRoom | None = None
        if room_pool is not None:
            self.shared_room = room_pool.join_room(
                session.character.char_id,
                session.character,
                preferred_room_id=room_id,
            )
        self.npc = WorldNpc(0x56000001, 11021, 0, tuple(position), (0, 0.0, 0, 0, 0), "cake")
        self.state = store.snapshot(account, session.character.char_id)
        self.started = None
        self.progress = 0
        self.level = self.shared_room.cake_level if self.shared_room is not None else 1
        self.last_progress = store.rewards.progress(account, session.character.char_id)

    @property
    def cream_count(self) -> int:
        return int(self.state.cream)

    @property
    def exp_rate(self) -> float:
        return CAKE_STAGE_EXP_RATE.get(self.level, 1.0)

    def stats(self, state=None):
        state = state or self.state
        return wire.CakeRoomPlayerStatsInitS2C(state.exp_got, state.sequence, state.cream).encode()

    def full(self, progress=None):
        return wire.CakeFullStateS2C(
            self.npc.instance_id,
            self.level,
            self.progress if progress is None else progress,
            100,
            self.exp_rate,
        ).encode()

    def initial_frames(self):
        max_p = self.shared_room.max_players if self.shared_room is not None else 24
        return [
            self.npc.spawn_frame(),
            self.full(),
            self.stats(),
            wire.CakeRoomMaxPlayerUpdateS2C(max_p).encode(),
        ]

    def stop(self):
        if self.shared_room is not None:
            self.shared_room.active_builders.discard(self.s.character.char_id)
        if self.started is None:
            return []
        frames = [
            wire.StopBuildCakeS2C(self.s.character.char_id).encode(),
            wire.CakeBuildProgressS2C(self.npc.instance_id, 0).encode(),
        ]
        self.started = None
        self.progress = 0
        return frames

    def start(self, npc_id):
        if not self.s.active or self.s.main_hp <= 0 or npc_id != self.npc.instance_id:
            raise ValueError("cake actor/NPC is not ready")
        if not self.s._in_melee_range(self.s.main_position_at(self.s.now_ms()), self.npc.position, 4):
            raise ValueError("cake is outside baking reach")
        self.state = self.store.snapshot(self.account, self.s.character.char_id)
        if self.state.cream == 0:
            return [self.stats()]
        if self.started is not None:
            return []
        if self.shared_room is not None:
            self.shared_room.active_builders.add(self.s.character.char_id)
        frames = [wire.StartBuildCakeS2C(self.s.character.char_id).encode(), self.full(), self.stats()]
        for p in frames:
            self.prepare_delivery(p)
        self.started = self.s.now_ms()
        self.progress = 0
        return frames

    def _compute_cake_level(self, completed: int) -> int:
        lvl = 1
        for threshold, stage in CAKE_STAGE_THRESHOLDS:
            if completed >= threshold:
                lvl = stage
        return lvl

    def poll(self, now):
        if self.started is None:
            return []
        if not self.s._in_melee_range(self.s.main_position_at(now), self.npc.position, 4):
            return self.stop()
        coop_mult = self.shared_room.coop_speed_multiplier if self.shared_room is not None else 1.0
        elapsed_ms = max(0, now - self.started)
        progress = min(100, int((elapsed_ms * coop_mult) // 100))  # 10s solo, faster with coop builders
        if progress < 100:
            if progress == self.progress:
                return []
            frames = [wire.CakeBuildProgressS2C(self.npc.instance_id, progress).encode()]
            self.progress = progress
            return frames

        # Compute cooperative cake stage progression (level 1 -> 2 -> 3) WITHOUT mutating before DB commit.
        stage_announcement: bytes | None = None
        if self.shared_room is not None:
            next_completed = self.shared_room.completed_creams + 1
            new_lvl = self._compute_cake_level(next_completed)
            is_coop = len(self.shared_room.members) > 1
            if new_lvl > self.shared_room.cake_level:
                stage_announcement = EscapePenaltyAndAnnounceService.build_cake_stage_announcement(
                    self.shared_room.room_id,
                    new_lvl,
                    getattr(self.s.character, "char_name", f"Player#{self.s.character.char_id}"),
                )
        else:
            next_completed = self.state.sequence + 1
            new_lvl = self._compute_cake_level(next_completed)
            is_coop = False
        next_exp_rate = CAKE_STAGE_EXP_RATE.get(new_lvl, 1.0)
        award_rate = next_exp_rate if is_coop else 1.0

        def frames(state, player_progress):
            output = [
                wire.CakeBuildProgressS2C(self.npc.instance_id, 100).encode(),
                self.stats(state),
                wire.CakeRoomExpGotUpdateS2C(state.exp_got).encode(),
                wire.CakeFullStateS2C(self.npc.instance_id, new_lvl, 0, 100, next_exp_rate).encode(),
            ]
            if stage_announcement is not None:
                output.append(stage_announcement)
            if state.cream == 0:
                output.append(wire.StopBuildCakeS2C(self.s.character.char_id).encode())
            for p in output:
                self.prepare_delivery(p)
            return output

        state, receipt = self.store.award(
            self.account,
            self.s.character.char_id,
            self.state.sequence,
            frames,
            exp_bonus_rate=award_rate,
        )
        if receipt.applied:
            self.level = new_lvl
            if self.shared_room is not None:
                self.shared_room.completed_creams = next_completed
                self.shared_room.cake_level = max(self.shared_room.cake_level, new_lvl)
        self.state = state
        self.last_progress = receipt.progress
        self.started = now if state.cream else None
        if state.cream == 0 and self.shared_room is not None:
            self.shared_room.active_builders.discard(self.s.character.char_id)
        self.progress = 0
        return list(receipt.frames)

    def close(self):
        if self.room_pool is not None:
            self.room_pool.leave_room(self.s.character.char_id)
        self.started = None
