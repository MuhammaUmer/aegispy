"""Tamper-evident audit log: SHA-256 hash chain + Ed25519 signed checkpoints."""
from __future__ import annotations

import base64
import hashlib
import threading
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from .models import canonical_json

GENESIS = "0" * 64


@dataclass
class AuditEntry:
    index: int
    timestamp: float
    event: dict
    prev_hash: str
    entry_hash: str = ""

    def compute_hash(self) -> str:
        return hashlib.sha256(canonical_json({
            "index": self.index, "timestamp": self.timestamp,
            "event": self.event, "prev_hash": self.prev_hash})).hexdigest()


@dataclass
class Checkpoint:
    count: int
    head_hash: str
    signature: str  # base64 Ed25519 over count+head


class AuditLog:
    def __init__(self, signing_key: Ed25519PrivateKey | None = None,
                 store=None):
        self.__key = signing_key or Ed25519PrivateKey.generate()
        self.entries: list[AuditEntry] = []
        self._lock = threading.Lock()
        self.store = store  # SQLiteStateStore: chain persists across restarts
        if store is not None:
            for row in store.load_audit():
                self.entries.append(AuditEntry(
                    row["index"], row["timestamp"], row["event"],
                    row["prev_hash"], row["entry_hash"]))

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.__key.public_key()

    def append(self, event: dict) -> AuditEntry:
        with self._lock:
            prev = self.entries[-1].entry_hash if self.entries else GENESIS
            entry = AuditEntry(len(self.entries), time.time(), dict(event), prev)
            entry.entry_hash = entry.compute_hash()
            self.entries.append(entry)
            if self.store is not None:
                self.store.append_audit(entry.index, entry.timestamp,
                                        entry.event, entry.prev_hash,
                                        entry.entry_hash)
            return entry

    def verify_chain(self) -> tuple[bool, int | None]:
        """(valid, first_bad_index). Any edit/reorder/delete breaks the chain."""
        prev = GENESIS
        for i, entry in enumerate(self.entries):
            if entry.index != i or entry.prev_hash != prev \
                    or entry.entry_hash != entry.compute_hash():
                return False, i
            prev = entry.entry_hash
        return True, None

    def checkpoint(self) -> Checkpoint:
        head = self.entries[-1].entry_hash if self.entries else GENESIS
        msg = canonical_json({"count": len(self.entries), "head_hash": head})
        sig = base64.b64encode(self.__key.sign(msg)).decode()
        return Checkpoint(len(self.entries), head, sig)

    def verify_checkpoint(self, cp: Checkpoint,
                          public_key: Ed25519PublicKey | None = None) -> bool:
        head = self.entries[-1].entry_hash if self.entries else GENESIS
        if cp.count != len(self.entries) or cp.head_hash != head:
            return False
        valid, _ = self.verify_chain()  # a checkpoint over a tampered chain is worthless
        if not valid:
            return False
        msg = canonical_json({"count": cp.count, "head_hash": cp.head_hash})
        try:
            (public_key or self.public_key).verify(base64.b64decode(cp.signature), msg)
            return True
        except (InvalidSignature, Exception):
            return False
