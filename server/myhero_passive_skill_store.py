"""Unified SQLite store for PassiveSkillBinary protobuf & legacy JSON plan views.

Unifies the previously split storage between:
- ``character_passive_skills`` (``LocalOuterGrowthService.get/save_passive_skills`` — protobuf blob)
- ``character_passive_plans`` (``PassiveSkillTreeService`` — legacy JSON plans read by battle)

Design & Client-Evidence Boundaries
-----------------------------------
1. **No fabricated talent points**:
   - ``CharacterLevel.tbl32`` (89 rows, levels 1..89) has ``rewardTalentPointNum = 0`` and
     ``maxBuyTalentPointNum = 0`` on every row. Default level talent points MUST come from
     ``CHARACTER_LEVEL_CATALOG`` (yielding ``0``), never an invented 1/level or 10-point default.
   - ``VipLevel.tbl32`` defines ``addTalentPoint``: VIP 1 -> 0, VIP 2 -> 1, VIP 3..6 -> 2,
     VIP 7 -> 3 (VIP 0 / unknown -> 0).
2. **No invented native edit protocol**:
   - ``EngineCore.dll`` contains only the protobuf schema descriptors for
     ``PassiveSkillBinary``, ``PassiveSkillPlan``, and ``PassiveSkillSeriaData``; no native
     client Lua UI or C2S edit opcode exists in the inspected client bundle.
   - ``StatusBase`` 1000..1012 are not all passive talents (1000..1001 are family buffs,
     1002 is shield absorb count, 1003..1009 & 1012 are timed speed buffs, 1010..1011 are
     stun debuffs). Any battle modifier mapping on those IDs is a local compatibility layer.
3. **Preservation & Conflict Policy (``PASSIVE_STORAGE_CONFLICT_POLICY``)**:
   - Canonical authority: valid ``character_passive_skills.plan_blob`` (``PassiveSkillBinaryProto``),
     which preserves all metadata (``level_add_talent_point_num``, ``vip_add_talent_point_num``,
     ``bought_talent_point_num``, ``select_plan_index``, ``version_num``), arbitrary plan counts,
     and unknown skill IDs.
   - Atomic dual-write: every mutation (``save_proto``, ``save_plan``, ``switch_plan``) runs in a
     single ``BEGIN IMMEDIATE`` SQLite transaction updating both ``character_passive_skills`` and
     ``character_passive_plans``, rolling back both tables on any error.
   - Pre-unification divergence policy:
     * If ``character_passive_skills`` decodes validly and contains at least one allocated skill
       (or ``character_passive_plans`` has no allocated skills), ``character_passive_skills`` wins.
     * If ``character_passive_skills`` decodes validly with zero allocated skills across all plans
       while ``character_passive_plans`` contains allocated legacy JSON skills, legacy JSON plans
       and ``active_plan`` are adopted while preserving the protobuf row's metadata.
     * If ``character_passive_skills`` is absent or undecodable, valid legacy JSON from
       ``character_passive_plans`` is loaded with table-derived talent point defaults.
"""
from __future__ import annotations

import contextlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Final, Iterable, Mapping

try:
    from server.myhero_progression_economy_catalog import (
        CHARACTER_LEVEL_CATALOG,
        VIP_LEVEL_CATALOG,
    )
    from server.myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
        USER_DATA_VERSION_NUM,
    )
except ModuleNotFoundError:
    from myhero_progression_economy_catalog import (
        CHARACTER_LEVEL_CATALOG,
        VIP_LEVEL_CATALOG,
    )
    from myhero_proto_codec import (
        PassiveSkillBinaryProto,
        PassiveSkillPlanProto,
        PassiveSkillSeriaDataProto,
        USER_DATA_VERSION_NUM,
    )


PASSIVE_STORAGE_CONFLICT_POLICY: Final[str] = "protobuf_authoritative_with_empty_stub_legacy_fallback"
DEFAULT_TREE_PLAN_SLOTS: Final[int] = 3


def level_talent_points(level: int) -> int:
    """Return talent points granted by ``CharacterLevel.tbl32`` up to ``level``.

    All 89 rows of native ``CharacterLevel`` have ``rewardTalentPointNum = 0``, so this
    returns ``0`` for every level without inventing synthetic per-level grants.
    """
    lvl = int(level)
    if lvl <= 0:
        return 0
    return sum(
        int(entry.reward_talent_point_num)
        for lid, entry in CHARACTER_LEVEL_CATALOG.items()
        if lid <= lvl
    )


def vip_talent_points(vip_level: int) -> int:
    """Return talent points granted by ``VipLevel.tbl32`` (``addTalentPoint``)."""
    entry = VIP_LEVEL_CATALOG.get(int(vip_level))
    return int(entry.add_talent_point) if entry is not None else 0


def default_passive_skill_binary(
    *,
    level: int = 1,
    vip_level: int = 0,
    plan_count: int = 1,
) -> PassiveSkillBinaryProto:
    """Build a table-backed default ``PassiveSkillBinaryProto`` with zero fabricated grants."""
    slots = max(1, int(plan_count))
    return PassiveSkillBinaryProto(
        level_add_talent_point_num=level_talent_points(level),
        vip_add_talent_point_num=vip_talent_points(vip_level),
        bought_talent_point_num=0,
        select_plan_index=0,
        passive_skill_plan=tuple(PassiveSkillPlanProto(passive_skill_data=()) for _ in range(slots)),
        version_num=USER_DATA_VERSION_NUM,
    )


def _has_allocated_skills_proto(proto: PassiveSkillBinaryProto) -> bool:
    return any(
        entry.talent_point > 0
        for plan in proto.passive_skill_plan
        for entry in plan.passive_skill_data
    )


def _parse_legacy_plans_row(active_plan_raw: int, plans_json_raw: str | None) -> tuple[int, dict[int, dict[int, int]]] | None:
    try:
        parsed = json.loads(plans_json_raw or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    plans: dict[int, dict[int, int]] = {}
    for k, v in parsed.items():
        try:
            idx = int(k)
        except (TypeError, ValueError):
            continue
        # Avoid expanding corrupt sparse indices into an enormous dense tuple.
        # A normal mirror has an explicit JSON key for every slot.
        if idx < 0 or idx >= max(4096, len(parsed)) or not isinstance(v, dict):
            continue
        entries: dict[int, int] = {}
        for sk, pt in v.items():
            try:
                sid = int(sk)
                pts = int(pt)
            except (TypeError, ValueError):
                continue
            if 0 <= sid <= 0xffffffff and 0 < pts <= 0xffffffff:
                entries[sid] = pts
        plans[idx] = entries
    try:
        active = max(0, int(active_plan_raw))
    except (TypeError, ValueError):
        active = 0
    if active >= max(DEFAULT_TREE_PLAN_SLOTS, max(plans, default=-1) + 1):
        active = 0
    return active, plans


def _legacy_plans_to_proto(
    active_plan: int,
    plans: Mapping[int, Mapping[int, int]],
    *,
    level_points: int,
    vip_points: int,
    bought_points: int = 0,
    version_num: int | None = USER_DATA_VERSION_NUM,
    min_plan_count: int = DEFAULT_TREE_PLAN_SLOTS,
) -> PassiveSkillBinaryProto:
    max_idx = max([active_plan, *plans.keys()], default=-1)
    total_plans = max(min_plan_count, max_idx + 1)
    plan_protos = tuple(
        PassiveSkillPlanProto(
            passive_skill_data=tuple(
                PassiveSkillSeriaDataProto(skill_id=sid, talent_point=pts)
                for sid, pts in sorted(plans.get(idx, {}).items())
                if sid >= 0 and pts > 0
            )
        )
        for idx in range(total_plans)
    )
    return PassiveSkillBinaryProto(
        level_add_talent_point_num=level_points,
        vip_add_talent_point_num=vip_points,
        bought_talent_point_num=bought_points,
        select_plan_index=active_plan,
        passive_skill_plan=plan_protos,
        version_num=version_num,
    )


def _proto_to_plans_json(binary: PassiveSkillBinaryProto) -> tuple[int, str]:
    active = max(0, int(binary.select_plan_index or 0))
    plans_map: dict[str, dict[str, int]] = {}
    for idx, plan in enumerate(binary.passive_skill_plan):
        skill_map: dict[str, int] = {}
        for entry in plan.passive_skill_data:
            if entry.talent_point > 0:
                skill_map[str(int(entry.skill_id))] = int(entry.talent_point)
        plans_map[str(idx)] = skill_map
    return active, json.dumps(plans_map, sort_keys=True)


class UnifiedPassiveSkillStore:
    """Atomic, unified SQLite persistence shared by outer-growth and battle services."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.ensure_schema()

    @contextlib.contextmanager
    def _connect(self, *, write: bool = False):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            # Both representations must come from the same SQLite snapshot.
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def ensure_schema(self) -> None:
        with self._connect(write=True) as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS character_passive_skills (
                    char_id INTEGER PRIMARY KEY,
                    plan_blob BLOB NOT NULL,
                    select_plan_index INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS character_passive_plans (
                    char_id INTEGER PRIMARY KEY,
                    active_plan INTEGER NOT NULL DEFAULT 0,
                    plans_json TEXT NOT NULL DEFAULT '{}'
                )"""
            )

    @staticmethod
    def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        ).fetchone()
        return row is not None

    def _read_canonical_in_conn(
        self,
        conn: sqlite3.Connection,
        char_id: int,
        *,
        level: int = 1,
        vip_level: int = 0,
    ) -> tuple[PassiveSkillBinaryProto | None, str]:
        """Return ``(canonical_proto_or_None, source_tag)`` following the conflict policy."""
        cid = int(char_id)
        proto_obj: PassiveSkillBinaryProto | None = None
        if self._table_exists(conn, "character_passive_skills"):
            row = conn.execute(
                "SELECT plan_blob, select_plan_index FROM character_passive_skills WHERE char_id=?",
                (cid,),
            ).fetchone()
            if row is not None:
                try:
                    proto_obj = PassiveSkillBinaryProto.decode(bytes(row["plan_blob"]))
                except (ValueError, TypeError):
                    proto_obj = None

        legacy_obj: tuple[int, dict[int, dict[int, int]]] | None = None
        if self._table_exists(conn, "character_passive_plans"):
            prow = conn.execute(
                "SELECT active_plan, plans_json FROM character_passive_plans WHERE char_id=?",
                (cid,),
            ).fetchone()
            if prow is not None:
                legacy_obj = _parse_legacy_plans_row(prow["active_plan"], prow["plans_json"])

        legacy_has_skills = bool(
            legacy_obj is not None and any(bool(s) for s in legacy_obj[1].values())
        )

        if proto_obj is not None:
            if _has_allocated_skills_proto(proto_obj) or not legacy_has_skills:
                return proto_obj, "protobuf"
            assert legacy_obj is not None
            legacy_active, legacy_plans = legacy_obj
            adopted = _legacy_plans_to_proto(
                legacy_active,
                legacy_plans,
                level_points=(
                    level_talent_points(level)
                    if proto_obj.level_add_talent_point_num is None
                    else int(proto_obj.level_add_talent_point_num)
                ),
                vip_points=(
                    vip_talent_points(vip_level)
                    if proto_obj.vip_add_talent_point_num is None
                    else int(proto_obj.vip_add_talent_point_num)
                ),
                bought_points=int(proto_obj.bought_talent_point_num or 0),
                version_num=proto_obj.version_num,
                min_plan_count=max(len(proto_obj.passive_skill_plan), DEFAULT_TREE_PLAN_SLOTS),
            )
            return adopted, "legacy_json_over_empty_protobuf"

        if legacy_obj is not None:
            legacy_active, legacy_plans = legacy_obj
            converted = _legacy_plans_to_proto(
                legacy_active,
                legacy_plans,
                level_points=level_talent_points(level),
                vip_points=vip_talent_points(vip_level),
                bought_points=0,
                version_num=USER_DATA_VERSION_NUM,
                min_plan_count=DEFAULT_TREE_PLAN_SLOTS,
            )
            return converted, "legacy_json"

        return None, "default"

    @staticmethod
    def _write_dual_in_conn(
        conn: sqlite3.Connection,
        char_id: int,
        binary: PassiveSkillBinaryProto,
        *,
        now_sec: int | None = None,
    ) -> None:
        cid = int(char_id)
        raw = binary.encode()
        active, plans_json = _proto_to_plans_json(binary)
        ts = int(time.time()) if now_sec is None else int(now_sec)
        conn.execute(
            """
            INSERT INTO character_passive_skills(char_id, plan_blob, select_plan_index, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(char_id) DO UPDATE SET
                plan_blob=excluded.plan_blob,
                select_plan_index=excluded.select_plan_index,
                updated_at=excluded.updated_at
            """,
            (cid, raw, active, ts),
        )
        conn.execute(
            """
            INSERT INTO character_passive_plans(char_id, active_plan, plans_json)
            VALUES (?, ?, ?)
            ON CONFLICT(char_id) DO UPDATE SET
                active_plan=excluded.active_plan,
                plans_json=excluded.plans_json
            """,
            (cid, active, plans_json),
        )

    def get_proto(
        self,
        char_id: int,
        *,
        level: int = 1,
        vip_level: int = 0,
        default_plan_count: int = 1,
    ) -> PassiveSkillBinaryProto:
        with self._connect(write=False) as conn:
            canonical, _ = self._read_canonical_in_conn(conn, char_id, level=level, vip_level=vip_level)
        if canonical is not None:
            return canonical
        return default_passive_skill_binary(
            level=level,
            vip_level=vip_level,
            plan_count=default_plan_count,
        )

    def save_proto(self, char_id: int, binary: PassiveSkillBinaryProto) -> PassiveSkillBinaryProto:
        if not isinstance(binary, PassiveSkillBinaryProto):
            raise TypeError(f"expected PassiveSkillBinaryProto, got {type(binary).__name__}")
        if not 0 <= (binary.select_plan_index or 0) < max(1, len(binary.passive_skill_plan)):
            raise ValueError(f"invalid select_plan_index: {binary.select_plan_index}")
        # Validate wire encoding before starting the write transaction.
        binary.encode()
        with self._connect(write=True) as conn:
            self._write_dual_in_conn(conn, char_id, binary)
        return binary

    def get_plans(self, char_id: int) -> tuple[int, dict[int, dict[int, int]]]:
        with self._connect(write=False) as conn:
            canonical, _ = self._read_canonical_in_conn(conn, char_id)
        if canonical is None:
            return 0, {idx: {} for idx in range(DEFAULT_TREE_PLAN_SLOTS)}
        active = max(0, int(canonical.select_plan_index or 0))
        plans: dict[int, dict[int, int]] = {}
        for idx, plan in enumerate(canonical.passive_skill_plan):
            slot: dict[int, int] = {}
            for entry in plan.passive_skill_data:
                if entry.talent_point > 0:
                    slot[int(entry.skill_id)] = int(entry.talent_point)
            plans[idx] = slot
        for idx in range(DEFAULT_TREE_PLAN_SLOTS):
            plans.setdefault(idx, {})
        return active, plans

    def save_plan(
        self,
        char_id: int,
        plan_index: int,
        skills: Mapping[int, int],
        *,
        set_active: bool = True,
        known_skill_ids: Iterable[int] | None = None,
        max_known_points: int = 5,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        idx = int(plan_index)
        known_set = frozenset(int(x) for x in known_skill_ids) if known_skill_ids is not None else frozenset()
        cleaned_entries: list[PassiveSkillSeriaDataProto] = []
        for raw_sid, raw_pts in sorted((int(k), int(v)) for k, v in skills.items()):
            if raw_sid < 0:
                raise ValueError(f"invalid passive skill_id: {raw_sid}")
            if raw_pts < 0:
                raise ValueError(f"invalid negative talent_point for skill {raw_sid}: {raw_pts}")
            pts = min(max_known_points, raw_pts) if raw_sid in known_set else raw_pts
            if pts > 0:
                cleaned_entries.append(PassiveSkillSeriaDataProto(skill_id=raw_sid, talent_point=pts))

        with self._connect(write=True) as conn:
            existing, _ = self._read_canonical_in_conn(conn, char_id, level=level, vip_level=vip_level)
            if existing is None:
                base = default_passive_skill_binary(
                    level=level,
                    vip_level=vip_level,
                    plan_count=DEFAULT_TREE_PLAN_SLOTS,
                )
            else:
                base = existing

            max_allowed = max(DEFAULT_TREE_PLAN_SLOTS, len(base.passive_skill_plan))
            if not (0 <= idx < max_allowed):
                raise ValueError(f"invalid passive plan index: {idx}")

            plans_list = list(base.passive_skill_plan)
            while len(plans_list) <= idx:
                plans_list.append(PassiveSkillPlanProto(passive_skill_data=()))
            if existing is None:
                while len(plans_list) < DEFAULT_TREE_PLAN_SLOTS:
                    plans_list.append(PassiveSkillPlanProto(passive_skill_data=()))

            # The compatibility editor cannot enumerate unknown skills. Keep
            # opaque entries unless the caller supplied that ID (zero removes it).
            if known_skill_ids is not None:
                supplied = {int(key) for key in skills}
                cleaned_entries.extend(
                    e for e in plans_list[idx].passive_skill_data
                    if e.skill_id not in known_set and e.skill_id not in supplied
                )
            plans_list[idx] = PassiveSkillPlanProto(passive_skill_data=tuple(cleaned_entries))
            active = idx if set_active else max(0, int(base.select_plan_index or 0))
            updated = PassiveSkillBinaryProto(
                level_add_talent_point_num=base.level_add_talent_point_num,
                vip_add_talent_point_num=base.vip_add_talent_point_num,
                bought_talent_point_num=base.bought_talent_point_num,
                select_plan_index=active,
                passive_skill_plan=tuple(plans_list),
                version_num=base.version_num,
            )
            self._write_dual_in_conn(conn, char_id, updated)
            return updated

    def switch_plan(
        self,
        char_id: int,
        plan_index: int,
        *,
        level: int = 1,
        vip_level: int = 0,
    ) -> PassiveSkillBinaryProto:
        idx = int(plan_index)
        with self._connect(write=True) as conn:
            existing, _ = self._read_canonical_in_conn(conn, char_id, level=level, vip_level=vip_level)
            if existing is None:
                base = default_passive_skill_binary(
                    level=level,
                    vip_level=vip_level,
                    plan_count=DEFAULT_TREE_PLAN_SLOTS,
                )
            else:
                base = existing

            max_allowed = max(DEFAULT_TREE_PLAN_SLOTS, len(base.passive_skill_plan))
            if not (0 <= idx < max_allowed):
                raise ValueError(f"invalid passive plan index: {idx}")

            plans_list = list(base.passive_skill_plan)
            while len(plans_list) <= idx:
                plans_list.append(PassiveSkillPlanProto(passive_skill_data=()))

            updated = PassiveSkillBinaryProto(
                level_add_talent_point_num=base.level_add_talent_point_num,
                vip_add_talent_point_num=base.vip_add_talent_point_num,
                bought_talent_point_num=base.bought_talent_point_num,
                select_plan_index=idx,
                passive_skill_plan=tuple(plans_list),
                version_num=base.version_num,
            )
            self._write_dual_in_conn(conn, char_id, updated)
            return updated


__all__ = [
    "DEFAULT_TREE_PLAN_SLOTS",
    "PASSIVE_STORAGE_CONFLICT_POLICY",
    "UnifiedPassiveSkillStore",
    "default_passive_skill_binary",
    "level_talent_points",
    "vip_talent_points",
]
