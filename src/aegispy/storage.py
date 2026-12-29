"""SQLite persistent state (proposal Section VII): nonce consumption,
revocation, cumulative egress accounting, and audit entries survive
restarts for the single-host prototype. Fail closed on storage errors:
callers treat exceptions as denial.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path


class SQLiteStateStore:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS consumed_nonces(
                    nonce TEXT PRIMARY KEY, consumed_at REAL);
                CREATE TABLE IF NOT EXISTS revoked_nonces(
                    nonce TEXT PRIMARY KEY, revoked_at REAL);
                CREATE TABLE IF NOT EXISTS egress_usage(
                    session_id TEXT PRIMARY KEY, bytes_used INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS audit_entries(
                    idx INTEGER PRIMARY KEY, timestamp REAL NOT NULL,
                    event TEXT NOT NULL, prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions(
                    session_id TEXT PRIMARY KEY, revoked INTEGER NOT NULL DEFAULT 0);
                """)

    # --- nonces: atomic consume via PRIMARY KEY insert --------------------
    def consume_nonce(self, nonce: str, ts: float) -> bool:
        """True if newly consumed; False if replay/revoked. Atomic."""
        with self._lock:
            if self._db.execute("SELECT 1 FROM revoked_nonces WHERE nonce=?",
                                (nonce,)).fetchone():
                return False
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO consumed_nonces VALUES (?,?)", (nonce, ts))
                return True
            except sqlite3.IntegrityError:
                return False

    def is_consumed(self, nonce: str) -> bool:
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM consumed_nonces WHERE nonce=?",
                (nonce,)).fetchone() is not None

    def revoke_nonce(self, nonce: str, ts: float) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO revoked_nonces VALUES (?,?)",
                             (nonce, ts))

    def is_revoked(self, nonce: str) -> bool:
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM revoked_nonces WHERE nonce=?",
                (nonce,)).fetchone() is not None

    # --- session revocation -------------------------------------------------
    def revoke_session(self, session_id: str) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO sessions VALUES (?,1) ON CONFLICT(session_id) "
                "DO UPDATE SET revoked=1", (session_id,))

    def session_revoked(self, session_id: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT revoked FROM sessions WHERE session_id=?",
                (session_id,)).fetchone()
        return bool(row and row["revoked"])

    # --- egress accounting ----------------------------------------------------
    def egress_used(self, session_id: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT bytes_used FROM egress_usage WHERE session_id=?",
                (session_id,)).fetchone()
        return int(row["bytes_used"]) if row else 0

    def charge_egress(self, session_id: str, amount: int, budget: int) -> bool:
        """Atomically charge if within budget. False = would exceed."""
        with self._lock:
            used = self.egress_used(session_id)
            if used + amount > budget:
                return False
            with self._db:
                self._db.execute(
                    "INSERT INTO egress_usage VALUES (?,?) "
                    "ON CONFLICT(session_id) DO UPDATE SET "
                    "bytes_used=bytes_used+excluded.bytes_used",
                    (session_id, amount))
            return True

    # --- audit persistence ------------------------------------------------------
    def append_audit(self, index: int, timestamp: float, event: dict,
                     prev_hash: str, entry_hash: str) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO audit_entries VALUES (?,?,?,?,?)",
                (index, timestamp, json.dumps(event, sort_keys=True),
                 prev_hash, entry_hash))

    def load_audit(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM audit_entries ORDER BY idx").fetchall()
        return [{"index": r["idx"], "timestamp": r["timestamp"],
                 "event": json.loads(r["event"]), "prev_hash": r["prev_hash"],
                 "entry_hash": r["entry_hash"]} for r in rows]
