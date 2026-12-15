#!/usr/bin/env python3
"""Stage MyHero effect scripts as loose ``.effect`` candidates (read-only, dry-run default).

Why this exists
---------------
The v3 ``Resource.data`` + ``Data.index.txt`` pair carries an empty suffix/name table, so
``ResourceGroupManager`` can no longer name the 6426 records for group ``General``. The
engine's script pass therefore never reports ``Parsing script <name>.effect`` for the 325
packaged effect scripts, ``EffectManager::createEffectTemplate`` is never called for them,
and every effect lookup degrades to the ``Effect_Error`` fallback (absent in this data set).

``EngineCore.dll`` (legacy build, SHA-256 ``38031b8f...``) shows that effect scripts are
discovered through an ``Ogre::ScriptLoader`` (``EffectScriptParser``, vtable ``0x108797cc``)
that advertises the patterns ``*.effect`` and ``*.skill`` and dispatches on the *resource
name* suffix (``endsWith`` at ``0x1019d7dd`` against ``".effect"`` @ ``0x10879154``). Templates
are keyed by the internal ``effect <name>`` declaration that the parser feeds to
``EffectManager::createEffectTemplate`` (``0x10188700``), not by the file base name. A verbatim
loose copy whose name ends in ``.effect`` is therefore rediscovered by the existing pass.

What this tool does
-------------------
Decode the paired archive, keep the effect-script records (optionally ``.skill``), classify
their tails read-only, recover the original file name from the internal template name with a
dual CRC-32 probe against the record key, hash the bytes and, only with ``--apply``, write the
payloads byte-for-byte into a fresh candidate directory next to a manifest.

What this tool never does
-------------------------
No payload rewriting, no fabricated members, no script execution, no resource pack or index
edits, and no overwriting of an existing file or manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.build_myhero_data_index import parse_data_index
from tools.extract_myhero_resources import (
    IndexRecord,
    detect_content_type,
    parse_archive_index,
    parse_lzma1_props,
    write_bytes_no_overwrite,
)

SCHEMA_VERSION = 1
DEFAULT_ARCHIVE = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "Resource.data"
DEFAULT_INDEX = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "Data.index.txt"
DEFAULT_CANDIDATE_ROOT = REPO_ROOT / "artifacts" / "myhero_loose_effect_candidates_v1"
SCRIPT_SUBDIR = Path("resource") / "Effect" / "effect"
QUARANTINE_SUBDIR = Path("quarantine")
MANIFEST_NAME = "manifest.json"

EFFECT_SUFFIX = ".effect"
SKILL_SUFFIX = ".skill"
DECLARATION_KEYWORDS = ("effect", "skill", "magic")
QUARANTINE_REASONS = frozenset({"ambiguous_internal_name"})
SAFE_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
MAX_BASE_NAME = 96

EXIT_OK = 0
EXIT_MISSING_INPUT = 2
EXIT_REFUSED = 3
EXIT_NOTHING = 4


class StageError(RuntimeError):
    """Raised when the staging request cannot be honoured."""


@dataclass(frozen=True)
class ScriptRecord:
    """One decoded archive record that carries script text."""

    record_id: int
    key_hi: int
    key_lo: int
    c3_uncompressed_size: int
    c4_logical_stored_size: int
    is_compressed: bool
    tail4: int
    payload: bytes
    templates: tuple[str, ...]
    declarations: tuple[str, ...] = ()
    ambiguous_declarations: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.key_hi:08x}:{self.key_lo:08x}"

    @property
    def source_sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    @property
    def suffix(self) -> str:
        # Skill and effect templates have separate loader namespaces. Their
        # internal names intentionally overlap (e.g. Tussle_guard).
        return SKILL_SUFFIX if any(d.startswith('skill ') for d in self.declarations) else EFFECT_SUFFIX


@dataclass
class StageEntry:
    """A script record plus its export decision."""

    record: ScriptRecord
    name_basis: str
    output_name: str
    derived_reason: str | None = None
    quarantined: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def output_relpath(self) -> str:
        if self.quarantined:
            return (QUARANTINE_SUBDIR / self.output_name).as_posix()
        return (SCRIPT_SUBDIR / self.output_name).as_posix()

    def to_manifest_dict(self) -> dict[str, Any]:
        rec = self.record
        return {
            "record_id": rec.record_id,
            "key": rec.key,
            "key_hi": f"0x{rec.key_hi:08x}",
            "key_lo": f"0x{rec.key_lo:08x}",
            "compression": "lzma" if rec.is_compressed else "stored",
            "tail4": f"0x{rec.tail4:08x}",
            "logical_length": rec.c3_uncompressed_size,
            "decoded_length": len(rec.payload),
            "source_sha256": rec.source_sha256,
            "out_sha256": rec.source_sha256,
            "byte_transform": "none",
            "template_names": list(rec.templates),
            "name_basis": self.name_basis,
            "derived_reason": self.derived_reason,
            "quarantined": self.quarantined,
            "output_relpath": self.output_relpath,
            "warnings": self.warnings,
        }


@dataclass
class StagePlan:
    archive: Path
    index: Path
    entries: list[StageEntry]
    skipped_by_type: dict[str, int]
    archive_sha256: str
    archive_size: int
    index_sha256: str
    index_size: int
    index_name_count: int
    scanned_records: int

    @property
    def total_bytes(self) -> int:
        return sum(len(e.record.payload) for e in self.entries)

    @property
    def verified_entries(self) -> list[StageEntry]:
        return [e for e in self.entries if e.name_basis == "internal_name_dual_crc"]

    @property
    def derived_entries(self) -> list[StageEntry]:
        return [e for e in self.entries if e.name_basis != "internal_name_dual_crc"]


def dual_crc(name: str) -> tuple[int, int]:
    """Return the (lower-case CRC-32, upper-case CRC-32) pair the archive keys use."""
    raw = name.encode("utf-8")
    return zlib.crc32(raw.lower()) & 0xFFFFFFFF, zlib.crc32(raw.upper()) & 0xFFFFFFFF


def _skip_comment(data: bytes, index: int) -> int:
    if data.startswith(b"//", index):
        end = data.find(b"\n", index)
        return len(data) if end < 0 else end + 1
    if data.startswith(b"/*", index):
        end = data.find(b"*/", index + 2)
        return len(data) if end < 0 else end + 2
    return index


def _skip_literal(data: bytes, index: int) -> int:
    quote = data[index]
    index += 1
    while index < len(data):
        char = data[index]
        if char == 0x5C:  # backslash
            index += 2
            continue
        if char == quote:
            return index + 1
        index += 1
    return index


def _read_word(data: bytes, index: int) -> tuple[bytes, int]:
    start = index
    while index < len(data) and (
        data[index : index + 1].isalnum() or data[index] in (0x5F, 0x2D, 0x2E)
    ):
        index += 1
    return data[start:index], index


def scan_declarations(data: bytes, keywords: Iterable[str] = DECLARATION_KEYWORDS) -> list[dict[str, Any]]:
    """Collect brace-depth-0 ``<keyword> <name> {`` declarations with their trailing tokens.

    Comment text, string literals and nested blocks are skipped so a member named ``effect``
    inside an ``element`` block is never mistaken for a template declaration.
    """
    wanted = {word.encode("ascii") for word in keywords}
    declarations: list[dict[str, Any]] = []
    depth = 0
    index = 0
    length = len(data)
    while index < length:
        char = data[index]
        if char in (0x22, 0x27):  # ' or "
            index = _skip_literal(data, index)
            continue
        if char == 0x2F:  # '/'
            next_index = _skip_comment(data, index)
            if next_index != index:
                index = next_index
                continue
        if char == 0x7B:  # '{'
            depth += 1
            index += 1
            continue
        if char == 0x7D:  # '}'
            depth = max(0, depth - 1)
            index += 1
            continue
        if depth == 0 and (data[index : index + 1].isalpha()):
            word, after_word = _read_word(data, index)
            if word in wanted:
                cursor = after_word
                while cursor < length and data[cursor : cursor + 1].isspace():
                    cursor += 1
                name, after_name = _read_word(data, cursor)
                tail = after_name
                while tail < length and data[tail : tail + 1].isspace():
                    tail += 1
                extra = b""
                if name and tail < length and data[tail] != 0x7B:
                    line_end = data.find(b"\n", tail)
                    line_end = length if line_end < 0 else line_end
                    extra = data[tail:line_end].strip()
                has_brace = tail < length and data[tail] == 0x7B
                declarations.append(
                    {
                        "keyword": word.decode("ascii"),
                        "name": name.decode("latin-1"),
                        "extra_tokens": extra.decode("latin-1"),
                        "has_brace": has_brace,
                    }
                )
                index = after_name
                continue
            index = after_word
            continue
        index += 1
    return declarations


def extract_top_level_declarations(data: bytes, keywords: Iterable[str] = DECLARATION_KEYWORDS) -> list[str]:
    """Return unambiguous ``<keyword> <name>`` declarations that sit at brace depth 0."""
    return [
        f"{item['keyword']} {item['name']}"
        for item in scan_declarations(data, keywords)
        if item["has_brace"] and item["name"] and not item["extra_tokens"]
    ]


def classify_script(data: bytes) -> dict[str, Any]:
    """Read-only tail/syntax classification; the payload itself is never modified."""
    depth = 0
    index = 0
    length = len(data)
    while index < length:
        char = data[index]
        if char in (0x22, 0x27):
            index = _skip_literal(data, index)
            continue
        if char == 0x2F:
            next_index = _skip_comment(data, index)
            if next_index != index:
                index = next_index
                continue
        if char == 0x7B:
            depth += 1
        elif char == 0x7D:
            depth -= 1
            if depth < 0:
                break
        index += 1
    stripped = data.rstrip()
    return {
        "brace_balance": depth,
        "endswith_close_brace_after_ws": stripped.endswith(b"}"),
        "trailing_whitespace_bytes": len(data) - len(stripped),
        "ends_with_crlf": data.endswith(b"\r\n"),
        "first_byte": data[0] if data else None,
    }


def decode_record(fh: BinaryIO, record: IndexRecord, tail4: int) -> bytes:
    """Decode one record verbatim; ``tail4`` comes from the paired ``Data.index.txt`` entry."""
    fh.seek(record.c5_payload_offset)
    disk = fh.read(record.c4_logical_stored_size - 4)
    if len(disk) != record.c4_logical_stored_size - 4:
        raise StageError(f"record {record.record_id}: short read at payload offset {record.c5_payload_offset}")
    stream = disk + struct.pack("<I", tail4)
    if not record.is_compressed:
        return stream
    try:
        filters = [parse_lzma1_props(stream[:5])]
    except Exception as exc:  # noqa: BLE001 - surface the container error verbatim
        raise StageError(f"record {record.record_id}: bad LZMA props ({exc})") from exc
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    try:
        data = decompressor.decompress(stream[5:], max_length=record.c3_uncompressed_size)
    except lzma.LZMAError as exc:
        raise StageError(f"record {record.record_id}: LZMA decode failed ({exc})") from exc
    if len(data) != record.c3_uncompressed_size:
        raise StageError(
            f"record {record.record_id}: decoded {len(data)} bytes, "
            f"logical length is {record.c3_uncompressed_size}"
        )
    return data


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_safe_base_name(name: str) -> bool:
    if not name or len(name) > MAX_BASE_NAME or name.startswith("."):
        return False
    if name.lower() in {"con", "prn", "aux", "nul"}:
        return False
    return all(char in SAFE_NAME_CHARS for char in name)


def _derived_name(record: ScriptRecord) -> str:
    return f"derived_{record.record_id:05d}_{record.key_hi:08x}_{record.key_lo:08x}{record.suffix}"


def build_plan(
    archive: Path,
    index: Path,
    *,
    include_skill: bool = False,
    include_quarantined: bool = False,
    limit: int | None = None,
) -> StagePlan:
    """Decode the pair and decide, per effect record, the output name and hashes."""
    if not archive.is_file():
        raise FileNotFoundError(f"archive not found: {archive}")
    if not index.is_file():
        raise FileNotFoundError(f"index not found: {index}")

    parsed = parse_data_index(index.read_bytes())
    entries = parsed.document.entries
    name_count = len(parsed.document.names)

    with archive.open("rb") as fh:
        info, records, _ = parse_archive_index(fh, archive)
        if len(records) != len(entries):
            raise StageError(
                f"record/index count mismatch: {len(records)} records vs {len(entries)} index entries"
            )
        script_records: list[ScriptRecord] = []
        skipped_counts: dict[str, int] = {}
        for record, entry in zip(records, entries):
            payload = decode_record(fh, record, entry.tail4)
            declarations = scan_declarations(payload)
            templates = extract_top_level_declarations(payload)
            kind, _extension = detect_content_type(payload)
            if kind != "effect_script" and not (include_skill and kind == "skill_script"):
                skipped_counts[kind] = skipped_counts.get(kind, 0) + 1
                continue
            template_names = tuple(
                declaration.split(" ", 1)[1]
                for declaration in templates
                if declaration.split(" ", 1)[0] == "effect"
                or (include_skill and declaration.split(" ", 1)[0] == "skill")
            )
            ambiguous = tuple(
                f"{item['keyword']} {item['name']} {item['extra_tokens']}".strip()
                for item in declarations
                if item["extra_tokens"]
            )
            script_records.append(
                ScriptRecord(
                    record_id=record.record_id,
                    key_hi=record.c0_key_hi,
                    key_lo=record.c1_key_lo,
                    c3_uncompressed_size=record.c3_uncompressed_size,
                    c4_logical_stored_size=record.c4_logical_stored_size,
                    is_compressed=record.is_compressed,
                    tail4=entry.tail4,
                    payload=payload,
                    templates=template_names,
                    declarations=tuple(
                        f"{item['keyword']} {item['name']}" for item in declarations
                    ),
                    ambiguous_declarations=ambiguous,
                )
            )
            if limit is not None and len(script_records) >= limit:
                break

    counts: dict[tuple[str, str], int] = {}
    for record in script_records:
        for template in record.templates:
            key = (record.suffix, template)
            counts[key] = counts.get(key, 0) + 1

    wanted: list[StageEntry] = []
    for record in script_records:
        warnings: list[str] = []
        suffix = record.suffix
        candidate = f"{record.templates[0]}{suffix}" if record.templates else ""
        basis = "derived_record_key"
        reason: str | None = "no_internal_name"
        if len(record.templates) > 1:
            warnings.append("multiple_templates_in_one_file")
        if record.ambiguous_declarations:
            reason = "ambiguous_internal_name"
            warnings.append(
                "declaration_name_ambiguous: " + "; ".join(record.ambiguous_declarations[:3])
            )
        if candidate and reason != "ambiguous_internal_name":
            if not _is_safe_base_name(record.templates[0]):
                reason = "unsafe_internal_name"
            elif counts.get((suffix, record.templates[0]), 0) > 1:
                reason = "duplicate_template_name"
                warnings.append("template_name_declared_in_multiple_records")
            else:
                expected_key = dual_crc(candidate)
                if expected_key == (record.key_hi, record.key_lo):
                    basis = "internal_name_dual_crc"
                    reason = None
                else:
                    reason = "dual_crc_mismatch"
                    warnings.append(
                        "derived_name_used: dual CRC of "
                        f"{candidate!r} is {expected_key[0]:08x}:{expected_key[1]:08x}, "
                        f"record key is {record.key_hi:08x}:{record.key_lo:08x}"
                    )
        out_name = candidate if reason is None else _derived_name(record)
        quarantined = reason in QUARANTINE_REASONS and not include_quarantined
        if quarantined:
            warnings.append("quarantined_not_mounted")
        wanted.append(
            StageEntry(
                record=record,
                name_basis=basis,
                output_name=out_name,
                derived_reason=reason,
                quarantined=quarantined,
                warnings=warnings,
            )
        )

    seen: dict[str, int] = {}
    for item in wanted:
        seen[item.output_name] = seen.get(item.output_name, 0) + 1
    for item in wanted:
        if seen[item.output_name] > 1:
            item.output_name = _derived_name(item.record)
            item.name_basis = "derived_record_key"
            item.derived_reason = "duplicate_output_name"
            item.warnings.append("output_name_collision_resolved_by_derived_name")

    return StagePlan(
        archive=archive,
        index=index,
        entries=wanted,
        skipped_by_type=skipped_counts,
        archive_sha256=_sha256_file(archive),
        archive_size=archive.stat().st_size,
        index_sha256=_sha256_file(index),
        index_size=index.stat().st_size,
        index_name_count=name_count,
        scanned_records=len(records),
    )


def build_manifest(plan: StagePlan, *, applied: bool) -> dict[str, Any]:
    by_basis: dict[str, int] = {}
    for entry in plan.entries:
        by_basis[entry.name_basis] = by_basis.get(entry.name_basis, 0) + 1
    quarantined = [entry for entry in plan.entries if entry.quarantined]
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "myhero_loose_effect_candidate_manifest",
        "applied": applied,
        "policy": {
            "source_access": "read-only",
            "byte_transform": "none",
            "script_execution": "never",
            "overwrite": "refused",
            "resource_pack_edit": "none",
            "fabricated_content": "none",
        },
        "layout": {
            "mount_dir": SCRIPT_SUBDIR.as_posix(),
            "quarantine_dir": QUARANTINE_SUBDIR.as_posix(),
            "mount_rule": "only files under mount_dir belong in the client resource tree",
        },
        "archive": {
            "resource_data": str(plan.archive),
            "resource_data_sha256": plan.archive_sha256,
            "resource_data_size": plan.archive_size,
            "data_index": str(plan.index),
            "data_index_sha256": plan.index_sha256,
            "data_index_size": plan.index_size,
            "scanned_records": plan.scanned_records,
            "index_name_count": plan.index_name_count,
        },
        "counts": {
            "scripts": len(plan.entries),
            "mountable": len(plan.entries) - len(quarantined),
            "quarantined": len(quarantined),
            "total_bytes": plan.total_bytes,
            "by_name_basis": by_basis,
            "skipped": sum(plan.skipped_by_type.values()),
            "skipped_by_type": dict(sorted(plan.skipped_by_type.items())),
        },
        "quarantine": [
            {
                "record_id": entry.record.record_id,
                "key": entry.record.key,
                "reason": entry.derived_reason,
                "output_relpath": entry.output_relpath,
                "declarations": list(entry.record.ambiguous_declarations),
            }
            for entry in quarantined
        ],
        "scripts": [entry.to_manifest_dict() for entry in plan.entries],
    }


def apply_plan(plan: StagePlan, candidate_root: Path, manifest_path: Path) -> dict[str, Any]:
    """Write the planned payloads and the manifest; never overwrite anything."""
    if not plan.entries:
        raise StageError("nothing to stage")
    if manifest_path.exists():
        raise StageError(f"refusing to overwrite existing manifest: {manifest_path}")
    if candidate_root.exists():
        if not candidate_root.is_dir():
            raise StageError(f"candidate root exists and is not a directory: {candidate_root}")
        if any(candidate_root.iterdir()):
            raise StageError(f"refusing to reuse a non-empty candidate root: {candidate_root}")

    (candidate_root / SCRIPT_SUBDIR).mkdir(parents=True, exist_ok=True)
    for entry in plan.entries:
        target = candidate_root / (
            QUARANTINE_SUBDIR if entry.quarantined else SCRIPT_SUBDIR
        ) / entry.output_name
        target.parent.mkdir(parents=True, exist_ok=True)
        write_bytes_no_overwrite(target, entry.record.payload)

    manifest = build_manifest(plan, applied=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    write_bytes_no_overwrite(
        manifest_path, json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8") + b"\n"
    )
    return manifest


def verify_candidate_tree(manifest_path: Path) -> dict[str, Any]:
    """Re-hash an existing candidate tree against its manifest."""
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    root = manifest_path.parent
    problems: list[str] = []
    checked = 0
    for item in manifest.get("scripts", []):
        relpath = item["output_relpath"]
        target = root / Path(relpath)
        if not target.is_file():
            problems.append(f"missing file: {relpath}")
            continue
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if digest != item["out_sha256"]:
            problems.append(f"hash mismatch: {relpath}")
            continue
        if target.stat().st_size != item["decoded_length"]:
            problems.append(f"length mismatch: {relpath}")
            continue
        checked += 1
    return {
        "manifest": str(manifest_path),
        "scripts_in_manifest": len(manifest.get("scripts", [])),
        "verified": checked,
        "problems": problems,
        "ok": not problems and checked == len(manifest.get("scripts", [])),
    }


def _print_plan(plan: StagePlan, limit: int = 12) -> None:
    print(f"archive : {plan.archive} ({plan.archive_size} bytes)")
    print(f"index   : {plan.index} ({plan.index_size} bytes, names={plan.index_name_count})")
    print(f"records : scanned={plan.scanned_records} selected={len(plan.entries)} bytes={plan.total_bytes}")
    verified = plan.verified_entries
    derived = plan.derived_entries
    quarantined = [entry for entry in plan.entries if entry.quarantined]
    print(f"names   : dual_crc_verified={len(verified)} derived={len(derived)} quarantined={len(quarantined)}")
    for entry in plan.entries[:limit]:
        templates = ",".join(entry.record.templates) or "-"
        print(
            f"  rec {entry.record.record_id:5d} key={entry.record.key} "
            f"len={entry.record.c3_uncompressed_size:6d} {entry.name_basis:24s} "
            f"{entry.output_name:48s} templates={templates}"
        )
    if len(plan.entries) > limit:
        print(f"  ... {len(plan.entries) - limit} more")
    for entry in derived[:limit]:
        print(f"  derived: rec {entry.record.record_id} reason={entry.derived_reason}")
    for entry in quarantined[:limit]:
        print(
            f"  quarantine: rec {entry.record.record_id} reason={entry.derived_reason} "
            f"declarations={'; '.join(entry.record.ambiguous_declarations)}"
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stage loose MyHero .effect candidates from a paired Resource.data/Data.index.txt (read-only)."
    )
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE, help="paired Resource.data")
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="paired Data.index.txt")
    parser.add_argument(
        "--candidate-root",
        type=Path,
        default=DEFAULT_CANDIDATE_ROOT,
        help="candidate directory root; scripts go to <root>/resource/Effect/effect",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: <candidate-root>/{MANIFEST_NAME})",
    )
    parser.add_argument("--limit", type=int, default=None, help="stage at most N scripts")
    parser.add_argument("--include-skill", action="store_true", help="also stage .skill scripts")
    parser.add_argument(
        "--include-quarantined",
        action="store_true",
        help="also place ambiguous-declaration scripts in the mount directory (default: quarantine only)",
    )
    parser.add_argument("--apply", action="store_true", help="write candidates (default: dry run)")
    parser.add_argument(
        "--verify",
        type=Path,
        default=None,
        metavar="MANIFEST",
        help="re-verify an existing candidate tree against its manifest and exit",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress the plan listing")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.verify is not None:
        try:
            result = verify_candidate_tree(args.verify)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_MISSING_INPUT
        print(json.dumps(result, indent=1))
        return EXIT_OK if result["ok"] else EXIT_REFUSED

    try:
        plan = build_plan(
            args.archive,
            args.index,
            include_skill=args.include_skill,
            include_quarantined=args.include_quarantined,
            limit=args.limit,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_MISSING_INPUT
    except StageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_MISSING_INPUT

    if not plan.entries:
        print("error: no script records matched", file=sys.stderr)
        return EXIT_NOTHING

    if not args.quiet:
        _print_plan(plan)

    manifest_path = args.manifest or (args.candidate_root / MANIFEST_NAME)
    if not args.apply:
        print("dry run: nothing written (pass --apply to stage)")
        print(f"would write {len(plan.entries)} files under {args.candidate_root / SCRIPT_SUBDIR}")
        print(f"would write manifest {manifest_path}")
        return EXIT_OK

    try:
        manifest = apply_plan(plan, args.candidate_root, manifest_path)
    except (StageError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_REFUSED

    print(f"wrote {manifest['counts']['scripts']} scripts -> {args.candidate_root / SCRIPT_SUBDIR}")
    print(f"wrote manifest {manifest_path}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())

