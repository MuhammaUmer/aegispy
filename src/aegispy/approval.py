"""Payload-bound human approval (proposal Sections VI-E, V).

Approval is granted for one exact operation, destination, payload digest
(including attachments/side effects inside the payload), session and
policy version, with an expiry. Any change after approval invalidates it
— approve-then-tamper cannot execute. Approvals are single-use.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass


@dataclass
class Approval:
    approval_id: str
    agent_id: str
    operation: str
    destination: str
    payload_digest: str
    status: str = "pending"  # pending|approved|rejected|consumed|invalidated|expired
    approver: str | None = None
    session_id: str = ""
    policy_version: str = "v1"
    expires_at: float = 0.0
    created_at: float = 0.0


class ApprovalManager:
    def __init__(self, ttl_seconds: float = 3600):
        self._approvals: dict[str, Approval] = {}
        self._lock = threading.Lock()
        self.ttl_seconds = ttl_seconds

    def request(self, *, agent_id, operation, destination, payload_digest,
                session_id="", policy_version="v1",
                ttl_seconds: float | None = None) -> Approval:
        now = time.time()
        ap = Approval(secrets.token_hex(8), agent_id, operation, destination,
                      payload_digest, session_id=session_id,
                      policy_version=policy_version,
                      expires_at=now + (ttl_seconds if ttl_seconds is not None
                                        else self.ttl_seconds),
                      created_at=now)
        with self._lock:
            self._approvals[ap.approval_id] = ap
        return ap

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            return self._approvals.get(approval_id)

    def approve(self, approval_id: str, approver: str) -> Approval:
        with self._lock:
            ap = self._approvals[approval_id]
            if ap.status != "pending":
                raise ValueError(f"approval not pending: {ap.status}")
            if time.time() > ap.expires_at:
                ap.status = "expired"
                raise ValueError("approval expired before decision")
            ap.status, ap.approver = "approved", approver
            return ap

    def reject(self, approval_id: str, approver: str) -> Approval:
        with self._lock:
            ap = self._approvals[approval_id]
            ap.status, ap.approver = "rejected", approver
            return ap

    def consume_for(self, approval_id: str | None, *, payload_digest: str,
                    operation: str | None = None, destination: str | None = None,
                    session_id: str | None = None,
                    policy_version: str | None = None) -> str | None:
        """Return failure reason, or None and consume the approval."""
        if not approval_id:
            return "human approval required but not provided"
        with self._lock:
            ap = self._approvals.get(approval_id)
            if ap is None:
                return "unknown approval"
            if ap.status == "rejected":
                return "approval rejected by human"
            if ap.status != "approved":
                return f"approval not in approved state: {ap.status}"
            if time.time() > ap.expires_at:
                ap.status = "expired"
                return "approval expired"
            if ap.payload_digest != payload_digest:
                ap.status = "invalidated"
                return "payload changed after approval: approval invalidated"
            for field_name, given, bound in (
                    ("operation", operation, ap.operation),
                    ("destination", destination, ap.destination),
                    ("session", session_id, ap.session_id),
                    ("policy version", policy_version, ap.policy_version)):
                if given is not None and bound and given != bound:
                    ap.status = "invalidated"
                    return (f"{field_name} changed after approval: "
                            f"approval invalidated")
            ap.status = "consumed"
            return None
