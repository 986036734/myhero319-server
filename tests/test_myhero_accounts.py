"""Tests for server.myhero_accounts against real, temporary SQLite databases.

Covers registration and login verification through the public API, wrong and
unknown credentials, malformed input, reopening an existing database, duplicate
accounts that differ only by case, the on-disk record format (no plaintext
password, no bare MD5), and duplicate/parallel registration and verification
from many threads as a ThreadingHTTPServer would issue them.
"""

from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from server.myhero_accounts import AccountExistsError, AccountStore


def _client_md5(password: str) -> str:
    """Return what the legacy client sends: lowercase ASCII hex MD5 of the password."""
    return hashlib.md5(password.encode("ascii")).hexdigest()


class AccountStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="myhero_accounts_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "accounts.db"
        self.store = AccountStore(self.db_path)

    def _query(self, sql: str, parameters: tuple = ()) -> list[tuple]:
        connection = sqlite3.connect(self.db_path)
        try:
            return connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()

    def _count_rows(self) -> int:
        return int(self._query("SELECT COUNT(*) FROM accounts")[0][0])

    def _database_files(self) -> list[Path]:
        return sorted(self.db_path.parent.glob(self.db_path.name + "*"))

    def test_register_returns_increasing_user_ids(self) -> None:
        first = self.store.register("Alpha_1", "hunter22")
        second = self.store.register("Beta_2", "hunter23")
        self.assertGreaterEqual(first, 1)
        self.assertGreater(second, first)
        self.assertEqual(self._count_rows(), 2)

    def test_verify_accepts_only_the_registered_password(self) -> None:
        self.store.register("Login_User", "correct-horse")
        self.assertTrue(self.store.verify_md5("Login_User", _client_md5("correct-horse")))
        self.assertFalse(self.store.verify_md5("Login_User", _client_md5("correct-horsE")))
        self.assertFalse(self.store.verify_md5("Login_User", _client_md5("wrong-password")))

    def test_verify_rejects_unknown_account(self) -> None:
        self.store.register("Known_User", "known-password")
        self.assertFalse(self.store.verify_md5("Unknown_User", _client_md5("known-password")))

    def test_account_lookup_is_case_insensitive(self) -> None:
        self.store.register("Player_One", "case-pass")
        password_md5 = _client_md5("case-pass")
        for spelling in ("Player_One", "player_one", "PLAYER_ONE", "pLaYeR_oNe"):
            with self.subTest(spelling=spelling):
                self.assertTrue(self.store.verify_md5(spelling, password_md5))

    def test_account_is_stored_in_canonical_lowercase(self) -> None:
        self.store.register("MiXeD_CaSe", "canonical1")
        stored = [row[0] for row in self._query("SELECT account FROM accounts")]
        self.assertEqual(stored, ["mixed_case"])

    def test_duplicate_registration_is_rejected_case_insensitively(self) -> None:
        user_id = self.store.register("Taken_Name", "first-pass")
        for duplicate in ("Taken_Name", "taken_name", "TAKEN_NAME"):
            with self.subTest(duplicate=duplicate):
                with self.assertRaises(AccountExistsError):
                    self.store.register(duplicate, "second-pass")
        self.assertEqual(self._count_rows(), 1)
        self.assertEqual(self._query("SELECT id FROM accounts"), [(user_id,)])

    def test_duplicate_registration_never_replaces_the_existing_password(self) -> None:
        self.store.register("Keep_Pass", "original-pass")
        before = self._query("SELECT id, account, salt, verifier, iterations FROM accounts")
        with self.assertRaises(AccountExistsError):
            self.store.register("keep_pass", "replacement-pass")
        after = self._query("SELECT id, account, salt, verifier, iterations FROM accounts")
        self.assertEqual(before, after)
        self.assertTrue(self.store.verify_md5("keep_pass", _client_md5("original-pass")))
        self.assertFalse(self.store.verify_md5("keep_pass", _client_md5("replacement-pass")))

    def test_registration_survives_reopening_the_database(self) -> None:
        user_id = self.store.register("Persist_Me", "persist-pass")
        reopened = AccountStore(self.db_path)
        self.assertTrue(reopened.verify_md5("PERSIST_ME", _client_md5("persist-pass")))
        self.assertFalse(reopened.verify_md5("PERSIST_ME", _client_md5("persist-pasS")))
        another = AccountStore(self.db_path)
        self.assertTrue(another.verify_md5("persist_me", _client_md5("persist-pass")))
        self.assertEqual(self._query("SELECT id FROM accounts"), [(user_id,)])

    def test_invalid_accounts_are_rejected(self) -> None:
        invalid = (
            "",
            "ab",
            "a" * 16,
            "has space",
            "has-dash",
            "has.dot",
            "has\nnewline",
            "nönAscii",
            "中文账号",
            "ab@",
            None,
            12345,
            b"bytes_account",
        )
        for account in invalid:
            with self.subTest(account=account):
                with self.assertRaises(ValueError):
                    self.store.register(account, "valid-pass")  # type: ignore[arg-type]
        self.assertEqual(self._count_rows(), 0)

    def test_invalid_passwords_are_rejected(self) -> None:
        invalid = (
            "",
            "12345",
            "a" * 33,
            "has space",
            "tab\tchar",
            "line\nbreak",
            "nonascii-passwörd",
            None,
            b"bytespass",
        )
        for password in invalid:
            with self.subTest(password=password):
                with self.assertRaises(ValueError):
                    self.store.register("Valid_Account", password)  # type: ignore[arg-type]
        self.assertEqual(self._count_rows(), 0)
        self.assertGreaterEqual(self.store.register("Valid_Account", "valid-pass"), 1)

    def test_boundary_lengths_and_characters_are_accepted(self) -> None:
        cases = (
            ("abc", "!!!!!!"),
            ("a" * 15, "~" * 32),
            ("A_9", "Pa$$w0rd"),
        )
        for account, password in cases:
            with self.subTest(account=account):
                self.store.register(account, password)
                self.assertTrue(self.store.verify_md5(account.lower(), _client_md5(password)))

    def test_verify_returns_false_for_malformed_input(self) -> None:
        self.store.register("Malformed_User", "malformed-pass")
        good = _client_md5("malformed-pass")
        bad_md5 = (
            "",
            "0" * 31,
            "0" * 33,
            good[:-1] + "g",
            " " + good[1:],
            None,
            12345,
            b"0" * 32,
        )
        for value in bad_md5:
            with self.subTest(md5=value):
                self.assertFalse(
                    self.store.verify_md5("Malformed_User", value)  # type: ignore[arg-type]
                )
        for account in ("", "ab", "a" * 16, "bad name", None, b"account"):
            with self.subTest(account=account):
                self.assertFalse(self.store.verify_md5(account, good))  # type: ignore[arg-type]

    def test_uppercase_md5_hex_is_accepted(self) -> None:
        self.store.register("Hex_Case", "hex-case-pass")
        md5_hex = _client_md5("hex-case-pass")
        self.assertTrue(self.store.verify_md5("Hex_Case", md5_hex.upper()))
        self.assertTrue(self.store.verify_md5("Hex_Case", md5_hex))

    def test_stored_record_is_a_salted_pbkdf2_verifier(self) -> None:
        password = "Secret-Pass99"
        self.store.register("Verifier_Probe", password)
        rows = self._query(
            "SELECT account, salt, verifier, iterations, created_at FROM accounts"
        )
        self.assertEqual(len(rows), 1)
        account, salt, verifier, iterations, created_at = rows[0]
        self.assertEqual(account, "verifier_probe")
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(verifier), 32)
        self.assertEqual(iterations, 200_000)
        self.assertRegex(created_at, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
        expected = hashlib.pbkdf2_hmac(
            "sha256",
            _client_md5(password).encode("ascii"),
            salt,
            iterations,
            dklen=32,
        )
        self.assertEqual(verifier, expected)
        wrong = hashlib.pbkdf2_hmac(
            "sha256", _client_md5("another-pass").encode("ascii"), salt, iterations, dklen=32
        )
        self.assertNotEqual(verifier, wrong)

        self.store.register("Verifier_2", password)
        salts = [row[0] for row in self._query("SELECT salt FROM accounts")]
        self.assertEqual(len(set(salts)), 2)

    def test_database_holds_neither_password_nor_md5(self) -> None:
        account = "disk_scan_probe"
        password = "Sup3r-Secret-Pass!"
        password_md5 = _client_md5(password)
        self.store.register(account, password)

        blobs = b"".join(path.read_bytes() for path in self._database_files())
        self.assertIn(account.encode("ascii"), blobs)
        self.assertNotIn(password.encode("ascii"), blobs)
        self.assertNotIn(password_md5.encode("ascii"), blobs)
        self.assertNotIn(password_md5.upper().encode("ascii"), blobs)
        self.assertNotIn(bytes.fromhex(password_md5), blobs)

        needles = (password.encode("ascii"), password_md5.encode("ascii"))
        rows = self._query(
            "SELECT account, salt, verifier, iterations, created_at FROM accounts"
        )
        for row in rows:
            for value in row:
                cell = value if isinstance(value, bytes) else str(value).encode("ascii")
                for needle in needles:
                    self.assertNotIn(needle, cell)

    def test_parent_directories_are_created(self) -> None:
        nested = Path(self._tmp.name) / "var" / "lib" / "myhero" / "accounts.db"
        store = AccountStore(nested)
        self.assertGreaterEqual(store.register("nested_user", "nested-pass"), 1)
        self.assertTrue(nested.is_file())
        self.assertTrue(store.verify_md5("nested_user", _client_md5("nested-pass")))

    def test_non_file_database_paths_are_rejected(self) -> None:
        for bad_path in (":memory:", "file::memory:?cache=shared", "", "."):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(ValueError):
                    AccountStore(bad_path)

    def test_concurrent_registration_of_one_account_creates_one_row(self) -> None:
        thread_count = 6
        barrier = threading.Barrier(thread_count)
        lock = threading.Lock()
        successes: list[int] = []
        errors: list[BaseException] = []

        def attempt(index: int) -> None:
            barrier.wait(timeout=30)
            try:
                user_id = self.store.register("Race_Account", f"race-pass-{index}")
            except BaseException as error:  # noqa: BLE001 - asserted below
                with lock:
                    errors.append(error)
                return
            with lock:
                successes.append(user_id)

        threads = [
            threading.Thread(target=attempt, args=(index,)) for index in range(thread_count)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(successes) + len(errors), thread_count)
        for error in errors:
            self.assertIsInstance(error, AccountExistsError, msg=repr(error))
        self.assertEqual(len(successes), 1)
        self.assertEqual(self._count_rows(), 1)
        matched = [
            password
            for password in (f"race-pass-{index}" for index in range(thread_count))
            if self.store.verify_md5("race_account", _client_md5(password))
        ]
        self.assertEqual(len(matched), 1)

    def test_concurrent_verification_is_consistent(self) -> None:
        self.store.register("Threaded_User", "threaded-pass")
        good_md5 = _client_md5("threaded-pass")
        bad_md5 = _client_md5("threaded-past")
        worker_count = 6
        barrier = threading.Barrier(worker_count)
        results: list[tuple[bool, bool]] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait(timeout=30)
            outcome = (
                self.store.verify_md5("THREADED_USER", good_md5),
                self.store.verify_md5("threaded_user", bad_md5),
            )
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=worker) for _ in range(worker_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(results), worker_count)
        for accepted, rejected in results:
            self.assertIs(accepted, True)
            self.assertIs(rejected, False)


if __name__ == "__main__":
    unittest.main()
