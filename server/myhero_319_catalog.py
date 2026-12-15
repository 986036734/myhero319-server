"""Read-only 3.19 full 76-table .tbl32 catalog loader with frozen SHA-256 and FK integrity checks.

Evidence basis:
- artifacts/myhero_319_baseline/resource/table/*.tbl32 (76 tables, 8,639 rows)
- artifacts/myhero_319_baseline/resource/table/tbl32.7z (pinned SHA-256 from BASELINE_FREEZE.json)
- EV-0024 / GAP-0010: 3.19 LoginSignReward ID 0 uses item 9401 (2013 used 9994 which does not exist in 3.19)
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
from pathlib import Path
from typing import Any

from tools.recover_myhero_level_cap import parse_tblx_rows

ROOT = Path(__file__).resolve().parents[1]
TABLES_319_DIR = ROOT / "artifacts/myhero_319_baseline/resource/table"
PINNED_TBL32_7Z_SHA256 = "8090964fe1d6df7b0c1042713e3ecb92928ba90b77a4274e76b73f266fdca683"
EXPECTED_TABLE_COUNT = 76
EXPECTED_TOTAL_ROWS = 8639


@dataclass(frozen=True)
class FKIssue:
    rule: str
    source_table: str
    source_key: Any
    target_table: str
    missing_id: int


@dataclass(frozen=True)
class CatalogIntegrityReport:
    table_count: int
    total_rows: int
    tbl32_7z_sha256_ok: bool
    checks_run: tuple[str, ...]
    issues: tuple[FKIssue, ...]
    non_room_scene_modes: tuple[tuple[int, int, str], ...]
    version_guards_ok: bool

    @property
    def ok(self) -> bool:
        return (
            self.table_count == EXPECTED_TABLE_COUNT
            and self.total_rows == EXPECTED_TOTAL_ROWS
            and self.tbl32_7z_sha256_ok
            and self.version_guards_ok
            and len(self.issues) == 0
        )


def _split_ints(value: Any, sep: str = ";") -> tuple[int, ...]:
    if value is None:
        return ()
    out = []
    for part in str(value).split(sep):
        part = part.strip()
        if not part or part.lower() == "null":
            continue
        out.append(int(part))
    return tuple(out)


def _parse_item_list_ids(value: Any) -> tuple[int, ...]:
    """Parse 'itemId-num-bind-overdue;...' format used in LoginSignReward.itemList."""
    if not value:
        return ()
    out = []
    for entry in str(value).split(";"):
        entry = entry.strip()
        if not entry or entry.lower() == "null":
            continue
        first = entry.split("-", 1)[0].strip()
        if first and first.isdigit():
            val = int(first)
            if val > 0:
                out.append(val)
    return tuple(out)


class TableCatalog319:
    """Authoritative read-only loader for all 76 3.19 .tbl32 tables."""

    def __init__(self, directory: Path = TABLES_319_DIR, *, verify_archive_hash: bool = True):
        self.directory = Path(directory)
        self.tables: dict[str, dict[str, Any]] = {}
        self._by_id_cache: dict[str, dict[int, dict[str, Any]]] = {}

        self.tbl32_7z_sha256_ok = True
        archive_path = self.directory / "tbl32.7z"
        if verify_archive_hash and archive_path.exists():
            actual = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            self.tbl32_7z_sha256_ok = (actual == PINNED_TBL32_7Z_SHA256)
            if not self.tbl32_7z_sha256_ok:
                raise ValueError(
                    f"3.19 tbl32.7z SHA-256 mismatch: expected {PINNED_TBL32_7Z_SHA256}, got {actual}"
                )

        tbl_paths = sorted(self.directory.glob("*.tbl32"))
        for path in tbl_paths:
            parsed = parse_tblx_rows(path.read_bytes())
            self.tables[path.stem] = parsed

    @property
    def table_count(self) -> int:
        return len(self.tables)

    @property
    def total_rows(self) -> int:
        return sum(len(t["rows"]) for t in self.tables.values())

    def rows(self, table_name: str) -> list[dict[str, Any]]:
        return self.tables[table_name]["rows"]

    def fields(self, table_name: str) -> list[dict[str, Any]]:
        return self.tables[table_name]["fields"]

    def by_id(self, table_name: str) -> dict[int, dict[str, Any]]:
        if table_name not in self._by_id_cache:
            rows = self.rows(table_name)
            if not rows:
                self._by_id_cache[table_name] = {}
            else:
                pk = "ID" if "ID" in rows[0] else ("id" if "id" in rows[0] else None)
                if pk is None:
                    raise KeyError(f"Table {table_name} has no ID/id column")
                self._by_id_cache[table_name] = {int(r[pk]): r for r in rows}
        return self._by_id_cache[table_name]

    def validate_integrity(self) -> CatalogIntegrityReport:
        """Run startup FK checks across core 3.19 tables and guard against 2013 ID leakage."""
        game_maps = self.by_id("GameMap")
        game_modes = self.by_id("GameMode")
        items = self.by_id("ItemBase")
        npcs = self.by_id("NpcBase")
        statuses = self.by_id("StatusBase")

        issues: list[FKIssue] = []
        checks = (
            "GameMode.MapIDList -> GameMap.ID",
            "GameMap.ModeType -> GameMode.ID",
            "LoginSignReward.itemList -> ItemBase.id",
            "ShopItem.itemBaseID -> ItemBase.id",
            "SceneObj.baseNpcID -> NpcBase.ID",
            "SceneObj.baseItemID -> ItemBase.id",
            "Suite.groupList -> ItemBase.id",
            "Suite.buffIDList -> StatusBase.ID",
        )

        # 1. GameMode.MapIDList -> GameMap.ID (also collect room-selectable map IDs)
        room_listed_maps: set[int] = set()
        for mode_id, mode in game_modes.items():
            for mid in _split_ints(mode.get("MapIDList")):
                if mid > 0:
                    room_listed_maps.add(mid)
                    if mid not in game_maps:
                        issues.append(FKIssue("GameMode.MapIDList", "GameMode", mode_id, "GameMap", mid))

        # 2. GameMap.ModeType -> GameMode.ID
        # Room-selectable maps must reference a valid GameMode row; special non-room scenes
        # (e.g. prepare rooms 201..203 ModeType=3, cake rest 301 ModeType=4, tutorial 801..805)
        # use scene-mode enums outside GameMode and are recorded transparently.
        non_room_scene_modes: list[tuple[int, int, str]] = []
        for map_id, mrow in sorted(game_maps.items()):
            mt = int(mrow.get("ModeType", 0) or 0)
            if mt > 0 and mt not in game_modes:
                if map_id in room_listed_maps:
                    issues.append(FKIssue("GameMap.ModeType", "GameMap", map_id, "GameMode", mt))
                else:
                    non_room_scene_modes.append((map_id, mt, str(mrow.get("strFileName", ""))))

        # 3. LoginSignReward.itemList -> ItemBase.id
        for row in self.rows("LoginSignReward"):
            for item_id in _parse_item_list_ids(row.get("itemList")):
                if item_id not in items:
                    issues.append(FKIssue("LoginSignReward.itemList", "LoginSignReward", row["ID"], "ItemBase", item_id))

        # 4. ShopItem.itemBaseID -> ItemBase.id
        for row in self.rows("ShopItem"):
            iid = int(row.get("itemBaseID", 0) or 0)
            if iid > 0 and iid not in items:
                issues.append(FKIssue("ShopItem.itemBaseID", "ShopItem", row["ID"], "ItemBase", iid))

        # 5 & 6. SceneObj.baseNpcID -> NpcBase.ID, baseItemID -> ItemBase.id
        for row in self.rows("SceneObj"):
            nid = int(row.get("baseNpcID", 0) or 0)
            iid = int(row.get("baseItemID", 0) or 0)
            if nid > 0 and nid not in npcs:
                issues.append(FKIssue("SceneObj.baseNpcID", "SceneObj", row["id"], "NpcBase", nid))
            if iid > 0 and iid not in items:
                issues.append(FKIssue("SceneObj.baseItemID", "SceneObj", row["id"], "ItemBase", iid))

        # 7 & 8. Suite.groupList -> ItemBase.id, buffIDList -> StatusBase.ID
        for row in self.rows("Suite"):
            for iid in _split_ints(row.get("groupList")):
                if iid > 0 and iid not in items:
                    issues.append(FKIssue("Suite.groupList", "Suite", row["ID"], "ItemBase", iid))
            for bid in _split_ints(row.get("buffIDList")):
                if bid > 0 and bid not in statuses:
                    issues.append(FKIssue("Suite.buffIDList", "Suite", row["ID"], "StatusBase", bid))

        # Explicit 3.19 vs 2013 contamination guard (EV-0024 / GAP-0010):
        # 3.19 LoginSignReward ID 0 MUST contain 9401, and 2013-only ID 9994 MUST NOT be in 3.19 ItemBase.
        sign0 = self.by_id("LoginSignReward").get(0, {})
        sign0_items = _parse_item_list_ids(sign0.get("itemList"))
        version_guards_ok = (9401 in sign0_items) and (9401 in items) and (9994 not in items)

        return CatalogIntegrityReport(
            table_count=self.table_count,
            total_rows=self.total_rows,
            tbl32_7z_sha256_ok=self.tbl32_7z_sha256_ok,
            checks_run=checks,
            issues=tuple(issues),
            non_room_scene_modes=tuple(non_room_scene_modes),
            version_guards_ok=version_guards_ok,
        )


@lru_cache(maxsize=1)
def default_catalog319() -> TableCatalog319:
    cat = TableCatalog319()
    report = cat.validate_integrity()
    if not report.ok:
        raise ValueError(
            f"3.19 table catalog integrity check failed: tables={report.table_count}, "
            f"rows={report.total_rows}, issues={len(report.issues)}, vguard={report.version_guards_ok}"
        )
    return cat
