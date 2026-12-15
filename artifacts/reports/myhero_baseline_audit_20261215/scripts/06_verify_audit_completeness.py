#!/usr/bin/env python3
"""Automated completeness and read-only integrity verifier for myhero_baseline_audit_20261215."""

import csv
import os
import subprocess
import sys

ROOT = r"C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a"
AUDIT = os.path.join(ROOT, r"artifacts\reports\myhero_baseline_audit_20261215")

REQUIRED_FILES = [
    "README.md",
    r"01_file_inventory\01_inventory_summary.md",
    r"01_file_inventory\file_inventory_all_versions.csv",
    r"01_file_inventory\archive_members_expanded.csv",
    r"01_file_inventory\cross_version_dedup_summary.csv",
    r"01_file_inventory\unobtained_sources.md",
    r"02_feature_matrix\02_feature_matrix_and_deps.md",
    r"02_feature_matrix\feature_matrix.csv",
    r"03_data_and_code\table_field_dictionary.csv",
    r"03_data_and_code\table_records_index.csv",
    r"03_data_and_code\ini_config_line_by_line.csv",
    r"03_data_and_code\lua_code_blocks_index.csv",
    r"03_data_and_code\native_binary_symbols_index.csv",
    r"03_data_and_code\developer_comments_audit.csv",
    r"03_data_and_code\03_developer_comments_and_notes.md",
    r"04_chains_and_evidence\04_sample_chains.md",
    r"04_chains_and_evidence\04_all_chains_catalog.md",
    r"04_chains_and_evidence\04_evidence_ledger.md",
    r"04_chains_and_evidence\evidence_ledger.csv",
    r"05_fault_baseline_and_gaps\05_fault_samples_and_triage.md",
    r"05_fault_baseline_and_gaps\05_gaps_summary.md",
    r"05_fault_baseline_and_gaps\gaps_and_unknowns.csv",
    r"06_roadmap\06_refactor_and_acceptance_roadmap.md",
]

failures = []

def check(cond, msg):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {msg}")
    if not cond:
        failures.append(msg)

# 1. File presence & non-empty
missing = []
empty = []
for rel in REQUIRED_FILES:
    p = os.path.join(AUDIT, rel)
    if not os.path.exists(p):
        missing.append(rel)
    elif os.path.getsize(p) == 0:
        empty.append(rel)
check(len(missing) == 0 and len(empty) == 0, f"All {len(REQUIRED_FILES)} deliverable files exist and are non-empty (missing={missing}, empty={empty})")

def read_csv(rel):
    p = os.path.join(AUDIT, rel)
    with open(p, "r", encoding="utf-8-sig", newline="") as fp:
        reader = csv.DictReader(fp)
        return reader.fieldnames, list(reader)

# 2. Deliverable 1: inventory checks
_, inv_rows = read_csv(r"01_file_inventory\file_inventory_all_versions.csv")
status_col = "status" if "status" in inv_rows[0] else [k for k in inv_rows[0] if "status" in k.lower()][0]
bad_inv = [r for r in inv_rows if r[status_col] in ("格式未识别", "读取失败")]
check(len(inv_rows) == 11696, f"file_inventory_all_versions.csv rows == 11696 (got {len(inv_rows)})")
check(len(bad_inv) == 0, f"file_inventory_all_versions.csv has 0 unknown/failed rows (got {len(bad_inv)})")

_, arc_rows = read_csv(r"01_file_inventory\archive_members_expanded.csv")
check(len(arc_rows) == 6577, f"archive_members_expanded.csv rows == 6577 (got {len(arc_rows)})")

_, dedup_rows = read_csv(r"01_file_inventory\cross_version_dedup_summary.csv")
check(len(dedup_rows) == 125, f"cross_version_dedup_summary.csv rows == 125 (got {len(dedup_rows)})")

# 3. Deliverable 2: feature matrix
_, fm_rows = read_csv(r"02_feature_matrix\feature_matrix.csv")
check(len(fm_rows) == 36, f"feature_matrix.csv rows == 36 (got {len(fm_rows)})")

# 4. Deliverable 3: data, code, symbols, comments
_, tf_rows = read_csv(r"03_data_and_code\table_field_dictionary.csv")
check(len(tf_rows) == 579, f"table_field_dictionary.csv rows == 579 (got {len(tf_rows)})")

_, tr_rows = read_csv(r"03_data_and_code\table_records_index.csv")
check(len(tr_rows) == 8639, f"table_records_index.csv rows == 8639 (got {len(tr_rows)})")

_, ini_rows = read_csv(r"03_data_and_code\ini_config_line_by_line.csv")
check(len(ini_rows) == 2056, f"ini_config_line_by_line.csv rows == 2056 (got {len(ini_rows)})")

_, lua_rows = read_csv(r"03_data_and_code\lua_code_blocks_index.csv")
check(len(lua_rows) == 2779, f"lua_code_blocks_index.csv rows == 2779 (got {len(lua_rows)})")
# Verify 100% Lua line coverage across 150 files
lua_files = {}
for r in lua_rows:
    f = r["file"]
    s = int(r["line_start"])
    e = int(r["line_end"])
    lua_files.setdefault(f, []).append((s, e))
covered_lines = 0
gaps_in_lua = 0
for f, spans in lua_files.items():
    spans.sort()
    prev_end = 0
    for s, e in spans:
        if s != prev_end + 1:
            gaps_in_lua += 1
        covered_lines += (e - s + 1)
        prev_end = e
check(len(lua_files) == 150 and covered_lines == 55132 and gaps_in_lua == 0,
      f"Lua coverage == 150 files / 55132 lines / 0 gaps (got {len(lua_files)} files, {covered_lines} lines, {gaps_in_lua} gaps)")

_, sym_rows = read_csv(r"03_data_and_code\native_binary_symbols_index.csv")
check(len(sym_rows) == 1085, f"native_binary_symbols_index.csv rows == 1085 (got {len(sym_rows)})")

_, cmt_rows = read_csv(r"03_data_and_code\developer_comments_audit.csv")
check(len(cmt_rows) == 2668, f"developer_comments_audit.csv rows == 2668 (got {len(cmt_rows)})")

# 5. Deliverable 4: evidence ledger
_, ev_rows = read_csv(r"04_chains_and_evidence\evidence_ledger.csv")
ev_ids = [r["evidence_id"] for r in ev_rows]
check(len(ev_rows) == 39 and len(set(ev_ids)) == 39, f"evidence_ledger.csv has 39 unique EV IDs (got {len(ev_rows)})")

# 6. Deliverable 5: gaps ledger + no placeholders
_, gap_rows = read_csv(r"05_fault_baseline_and_gaps\gaps_and_unknowns.csv")
gap_ids = [r["gap_id"] for r in gap_rows]
check(len(gap_rows) == 18 and len(set(gap_ids)) == 18, f"gaps_and_unknowns.csv has 18 unique GAP IDs (got {len(gap_rows)})")

triage_txt = open(os.path.join(AUDIT, r"05_fault_baseline_and_gaps\05_fault_samples_and_triage.md"), encoding="utf-8").read()
check("待 verifier" not in triage_txt and "TODO" not in triage_txt, "05_fault_samples_and_triage.md has no leftover placeholders")

# 7. Read-only compliance check: 0 MyHeroes.exe running
proc = subprocess.run(["tasklist", "/FI", "IMAGENAME eq MyHeroes.exe"], capture_output=True, text=True)
check("MyHeroes.exe" not in proc.stdout, "0 MyHeroes.exe client processes running (read-only boundary respected)")

# 8. Verify key client originals SHA-256 unchanged
import hashlib
def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

expected_hashes = {
    r"artifacts\myhero_319_baseline\MyHeroes.exe": "6150d1fa556aeff7dc1046fe8dbd8258241bbe2557b9e378a282fd44b8ee600e",
    r"artifacts\myhero_319_baseline\EngineCore.dll": "1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac",
    r"artifacts\myhero_319_baseline\config.ini": "ee1c064188efdc29e7aeb64cc3f6bbe3bdba30b6bf4499f249529fe8227e7b1f",
    r"artifacts\myhero_original_baseline_v3\MyHeroes.exe": "e15a08e25cc30f85abc047d1b92f9179ba57affd7e85fe64a196faaffafb0eef",
}
hash_ok = all(sha256(os.path.join(ROOT, rel)) == h for rel, h in expected_hashes.items())
check(hash_ok, "All pinned client originals SHA-256 hashes unchanged (100% read-only)")

print("\n=== SUMMARY ===")
if failures:
    print(f"VERIFICATION FAILED ({len(failures)} issues):")
    for f in failures:
        print(f"  - {f}")
    sys.exit(1)
else:
    print("ALL VERIFICATION CHECKS PASSED (100% complete & read-only compliant).")
