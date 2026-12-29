"""Authorization: Ed25519 payload-bound, single-use scoped capabilities.

A capability binds agent, session, policy version, operation, destination,
payload SHA-256 digest, nonce and expiry, signed by the security kernel.
The agent runtime never holds the signing key. Nonces are consumed
atomically (lock + set) so replay fails even under concurrency.
Delegation is attenuation-only: a child scope must be a subset of the parent.
"""
from __future__ import annotations

import base64
import secrets
import threading
import time
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from .models import canonical_json


@dataclass(frozen=True)
class Capability:
    agent_id: str
    session_id: str
    policy_version: str
    operation: str
    destination: str
    payload_digest: str
    scope: frozenset[str]
    nonce: str
    expires_at: float
    signature: str = ""  # base64 Ed25519 over the fields above

    def _signed_bytes(self) -> bytes:
        return canonical_json({
            "agent_id": self.agent_id, "session_id": self.session_id,
            "policy_version": self.policy_version, "operation": self.operation,
            "destination": self.destination, "payload_digest": self.payload_digest,
            "scope": sorted(self.scope), "nonce": self.nonce,
            "expires_at": self.expires_at,
        })


class CapabilityError(Exception):
    pass


class CapabilityAuthority:
    def __init__(self, private_key: Ed25519PrivateKey | None = None,
                 store=None):
        self.__key = private_key or Ed25519PrivateKey.generate()
        self._consumed: set[str] = set()
        self._revoked: set[str] = set()
        self._revoked_sessions: set[str] = set()
        self._lock = threading.Lock()
        # Optional SQLiteStateStore: nonce/revocation survive restarts
        # (proposal VI-B: atomic consumption in local persistent state).
        self.store = store

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.__key.public_key()

    def issue(self, *, agent_id, session_id, policy_version, operation,
              destination, payload_digest, scope, ttl_seconds=300,
              parent: Capability | None = None) -> Capability:
        scope = frozenset(scope)
        if parent is not None:
            # Attenuation: child can only ever receive a subset of the parent.
            if not scope.issubset(parent.scope):
                raise CapabilityError("attenuation violation: child scope exceeds parent")
            if operation not in parent.scope:
                raise CapabilityError("attenuation violation: operation outside parent scope")
            if time.time() > parent.expires_at:
                raise CapabilityError("parent capability expired")
        cap = Capability(agent_id, session_id, policy_version, operation,
                         destination, payload_digest, scope,
                         nonce=secrets.token_hex(16),
                         expires_at=time.time() + ttl_seconds)
        sig = base64.b64encode(self.__key.sign(cap._signed_bytes())).decode()
        return replace(cap, signature=sig)

    def verify_signature(self, cap: Capability) -> bool:
        try:
            self.public_key.verify(base64.b64decode(cap.signature), cap._signed_bytes())
            return True
        except (InvalidSignature, Exception):
            return False

    def check_binding(self, cap: Capability, *, agent_id, session_id,
                      policy_version, operation, destination) -> str | None:
        """Return a failure reason, or None if the binding is valid."""
        if not self.verify_signature(cap):
            return "invalid capability signature"
        if time.time() > cap.expires_at:
            return "capability expired"
        with self._lock:
            if cap.nonce in self._revoked or (
                    self.store is not None and self.store.is_revoked(cap.nonce)):
                return "capability revoked"
            if cap.session_id in self._revoked_sessions or (
                    self.store is not None
                    and self.store.session_revoked(cap.session_id)):
                return "session revoked"
        if cap.agent_id != agent_id:
            return "capability bound to a different agent"
        if cap.session_id != session_id:
            return "capability bound to a different session"
        if cap.policy_version != policy_version:
            return "capability bound to a stale policy version"
        if cap.operation != operation:
            return "capability bound to a different operation"
        if cap.destination != destination:
            return "capability bound to a different destination"
        if operation not in cap.scope:
            return "operation outside capability scope"
        return None

    def consume_nonce(self, cap: Capability) -> bool:
        """Atomically consume the nonce. False means replay."""
        if self.store is not None:
            return self.store.consume_nonce(cap.nonce, time.time())
        with self._lock:
            if cap.nonce in self._consumed or cap.nonce in self._revoked:
                return False
            self._consumed.add(cap.nonce)
            return True

    def revoke(self, cap: Capability) -> None:
        with self._lock:
            self._revoked.add(cap.nonce)
        if self.store is not None:
            self.store.revoke_nonce(cap.nonce, time.time())

    def revoke_session(self, session_id: str) -> None:
        """Session revocation (proposal VI-B): every capability bound to
        this session stops verifying, immediately."""
        with self._lock:
            self._revoked_sessions.add(session_id)
        if self.store is not None:
            self.store.revoke_session(session_id)
