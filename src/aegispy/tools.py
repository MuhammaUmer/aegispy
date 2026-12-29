"""Local dummy tools for the v0.2 real system.

These are real executions against local storage, not canned responses:
- records live in a SQLite table and updates persist,
- sent email is appended to a local outbox (SQLite table + JSONL file),
- payments are appended to a local payments ledger table.
No real email, payment, or external account is ever touched. Real tool
connectors replace this store later, behind the same gateway operations.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path


class LocalToolStore:
    def __init__(self, db_path: str | Path = ":memory:",
                 outbox_path: str | Path | None = None):
        self.db_path = str(db_path)
        self.outbox_path = Path(outbox_path) if outbox_path else None
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        if self.outbox_path:
            self.outbox_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS records(
                    record_id TEXT PRIMARY KEY, fields TEXT NOT NULL,
                    updated_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT,
                    subject TEXT, body TEXT, attachment TEXT, sent_at REAL);
                CREATE TABLE IF NOT EXISTS payments(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT,
                    amount REAL, currency TEXT, reference TEXT, paid_at REAL);
                """)

    # --- records ---------------------------------------------------------
    def seed_record(self, record_id: str, fields: dict) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR IGNORE INTO records VALUES (?,?,?)",
                (record_id, json.dumps(fields), time.time()))

    def read_record(self, record_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT fields FROM records WHERE record_id=?",
                (record_id,)).fetchone()
        return json.loads(row["fields"]) if row else None

    def update_record(self, record_id: str, fields: dict) -> dict:
        current = self.read_record(record_id) or {}
        current.update(fields)
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO records VALUES (?,?,?) "
                "ON CONFLICT(record_id) DO UPDATE SET fields=excluded.fields, "
                "updated_at=excluded.updated_at",
                (record_id, json.dumps(current), time.time()))
        return current

    def list_records(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT record_id, fields, updated_at FROM records "
                "ORDER BY record_id").fetchall()
        return [{"record_id": r["record_id"], "fields": json.loads(r["fields"]),
                 "updated_at": r["updated_at"]} for r in rows]

    # --- outbox (local email) -------------------------------------------
    def send_email(self, *, to: str, subject: str, body: str,
                   attachment: str = "") -> dict:
        sent_at = time.time()
        with self._lock, self._db:
            cur = self._db.execute(
                "INSERT INTO outbox(recipient,subject,body,attachment,sent_at) "
                "VALUES (?,?,?,?,?)", (to, subject, body, attachment, sent_at))
            msg_id = cur.lastrowid
        msg = {"id": msg_id, "to": to, "subject": subject, "body": body,
               "attachment": attachment, "sent_at": sent_at}
        if self.outbox_path:
            with self._lock:
                with open(self.outbox_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(msg) + "\n")
        return msg

    def list_outbox(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM outbox ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]

    # --- payments ledger --------------------------------------------------
    def make_payment(self, *, to: str, amount: float, currency: str = "USD",
                     reference: str = "") -> dict:
        paid_at = time.time()
        with self._lock, self._db:
            cur = self._db.execute(
                "INSERT INTO payments(recipient,amount,currency,reference,paid_at) "
                "VALUES (?,?,?,?,?)", (to, amount, currency, reference, paid_at))
            pay_id = cur.lastrowid
        return {"id": pay_id, "to": to, "amount": amount, "currency": currency,
                "reference": reference, "paid_at": paid_at}

    def list_payments(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM payments ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]

    def counts(self) -> dict:
        with self._lock:
            return {
                "records": self._db.execute(
                    "SELECT COUNT(*) c FROM records").fetchone()["c"],
                "outbox": self._db.execute(
                    "SELECT COUNT(*) c FROM outbox").fetchone()["c"],
                "payments": self._db.execute(
                    "SELECT COUNT(*) c FROM payments").fetchone()["c"],
            }
