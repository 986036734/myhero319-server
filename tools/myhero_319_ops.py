"""P7 Operations Tooling for MyHero 3.19 Private Nostalgia Server (<100 invited players).

Provides:
1. Online SQLite WAL hot backup (`backup_sqlite_db`) with `PRAGMA integrity_check` & SHA-256 manifest.
2. Invite-only whitelist management (`InviteWhitelist319`, hard cap <= 100 invited accounts).
3. CLI commands: `backup`, `whitelist-add`, `whitelist-remove`, `whitelist-list`, `health`.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import sqlite3
import sys

MAX_INVITED_PLAYERS = 99  # Strictly < 100 invited old players per project policy


class InviteWhitelist319:
    """SQLite-backed invite-only whitelist enforcing the <100 invited players ceiling."""

    def __init__(self, database: Path, max_players: int = MAX_INVITED_PLAYERS):
        self.path = Path(database)
        self.max_players = min(MAX_INVITED_PLAYERS, max(1, max_players))
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        return closing(conn)

    def _init_schema(self) -> None:
        with self._connect() as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS invite_whitelist_319 (
                    account TEXT PRIMARY KEY COLLATE NOCASE,
                    note TEXT NOT NULL DEFAULT '',
                    added_at TEXT NOT NULL
                )
                """
            )

    def count(self) -> int:
        with self._connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM invite_whitelist_319").fetchone()[0])

    def is_allowed(self, account: str) -> bool:
        with self._connect() as db:
            row = db.execute(
                "SELECT 1 FROM invite_whitelist_319 WHERE account=?",
                (account.strip(),),
            ).fetchone()
            return row is not None

    def add(self, account: str, note: str = "") -> None:
        acct = account.strip()
        if not acct:
            raise ValueError("empty account")
        with self._connect() as db, db:
            existing = db.execute("SELECT 1 FROM invite_whitelist_319 WHERE account=?", (acct,)).fetchone()
            if existing is None:
                cur = int(db.execute("SELECT COUNT(*) FROM invite_whitelist_319").fetchone()[0])
                if cur >= self.max_players:
                    raise ValueError(f"invite whitelist cap reached ({self.max_players} < 100 players)")
                db.execute(
                    "INSERT INTO invite_whitelist_319(account, note, added_at) VALUES (?,?,?)",
                    (acct, note, datetime.now(timezone.utc).isoformat()),
                )

    def remove(self, account: str) -> bool:
        with self._connect() as db, db:
            cur = db.execute("DELETE FROM invite_whitelist_319 WHERE account=?", (account.strip(),))
            return cur.rowcount > 0

    def list_all(self) -> list[tuple[str, str, str]]:
        with self._connect() as db:
            return [
                (str(r[0]), str(r[1]), str(r[2]))
                for r in db.execute(
                    "SELECT account, note, added_at FROM invite_whitelist_319 ORDER BY added_at"
                ).fetchall()
            ]


def backup_sqlite_db(source_db: Path, backup_dir: Path, *, keep: int = 14) -> dict[str, str]:
    """Perform a consistent SQLite WAL hot backup while the server is live."""
    src_path = Path(source_db)
    dst_dir = Path(backup_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dst_path = dst_dir / f"{src_path.stem}_{stamp}.sqlite3"
    src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=15.0)
    dst_conn = sqlite3.connect(dst_path)
    try:
        src_conn.backup(dst_conn)
        check = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(check).lower() != "ok":
            raise RuntimeError(f"backup integrity_check failed: {check}")
    finally:
        dst_conn.close()
        src_conn.close()

    digest = hashlib.sha256(dst_path.read_bytes()).hexdigest()
    # Prune old backups past `keep`
    existing = sorted(dst_dir.glob(f"{src_path.stem}_*.sqlite3"))
    for old in existing[:-keep] if keep > 0 else ():
        old.unlink(missing_ok=True)
    return {
        "backup_path": str(dst_path),
        "sha256": digest,
        "size_bytes": str(dst_path.stat().st_size),
        "integrity": "ok",
    }


def check_ports(host: str, ports: tuple[int, ...] = (17319, 17320, 18319), timeout: float = 2.0) -> dict[int, bool]:
    results: dict[int, bool] = {}
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                results[port] = True
        except OSError:
            results[port] = False
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MyHero 3.19 P7 Operations Tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup", help="Consistent online SQLite WAL hot backup")
    p_bak.add_argument("--db", required=True, type=Path)
    p_bak.add_argument("--out-dir", required=True, type=Path)
    p_bak.add_argument("--keep", type=int, default=14)

    p_add = sub.add_parser("whitelist-add", help="Add an invited account (<100 cap)")
    p_add.add_argument("--db", required=True, type=Path)
    p_add.add_argument("account")
    p_add.add_argument("--note", default="")

    p_rm = sub.add_parser("whitelist-remove", help="Remove an invited account")
    p_rm.add_argument("--db", required=True, type=Path)
    p_rm.add_argument("account")

    p_ls = sub.add_parser("whitelist-list", help="List invited accounts")
    p_ls.add_argument("--db", required=True, type=Path)

    p_hl = sub.add_parser("health", help="Check TCP reachability of login/game/http ports")
    p_hl.add_argument("--host", default="127.0.0.1")

    args = parser.parse_args(argv)
    if args.cmd == "backup":
        info = backup_sqlite_db(args.db, args.out_dir, keep=args.keep)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "whitelist-add":
        wl = InviteWhitelist319(args.db)
        wl.add(args.account, args.note)
        print(f"added {args.account} ({wl.count()}/{wl.max_players})")
        return 0
    if args.cmd == "whitelist-remove":
        wl = InviteWhitelist319(args.db)
        removed = wl.remove(args.account)
        print(f"removed={removed} ({wl.count()}/{wl.max_players})")
        return 0
    if args.cmd == "whitelist-list":
        wl = InviteWhitelist319(args.db)
        for acct, note, ts in wl.list_all():
            print(f"{acct}\t{note}\t{ts}")
        print(f"total={wl.count()}/{wl.max_players}")
        return 0
    if args.cmd == "health":
        res = check_ports(args.host)
        print(json.dumps(res, indent=2))
        return 0 if all(res.values()) else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
