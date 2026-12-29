"""Deterministic policy / egress engine. No LLM calls in enforcement.

Rules: destination allowlist, SSRF block (private/loopback/link-local/
reserved IPs, localhost, cloud metadata), redirect-to-private block, and a
cumulative per-session egress byte budget (fragmented exfiltration defence).
"""
from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    requires_approval: bool = False


def _host_of(destination: str) -> str:
    parsed = urlparse(destination if "://" in destination else f"//{destination}")
    return (parsed.hostname or destination).lower()


def is_private_destination(destination: str) -> bool:
    host = _host_of(destination)
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a hostname; DNS-rebinding defence is a gateway concern
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


class PolicyEngine:
    def __init__(self, *, policy_version="v1", allowed_destinations=(),
                 approval_operations=("make_payment", "send_email"),
                 egress_budget_bytes=100_000, store=None):
        self.policy_version = policy_version
        self.allowed_destinations = {_host_of(d) for d in allowed_destinations}
        self.approval_operations = frozenset(approval_operations)
        self.egress_budget_bytes = egress_budget_bytes
        self._egress_used: dict[str, int] = {}
        self._lock = threading.Lock()
        # Runtime controls (v0.2 console): every toggle changes evaluate().
        self.allowlist_enabled = True
        self.ssrf_block_enabled = True
        self.egress_budget_enabled = True
        self.blocked_operations: set[str] = set()
        self.blocked_destinations: set[str] = set()
        self.lockdown = False  # only read_record may pass
        self.store = store  # SQLite egress accounting (proposal VI-C)
        self.confidential_egress_blocked = True

    def check_redirect_chain(self, urls: list[str]) -> PolicyDecision:
        """A public URL redirecting to a private address is still SSRF."""
        for url in urls:
            if is_private_destination(url):
                return PolicyDecision(False, f"redirect to private destination blocked: {url}")
        return PolicyDecision(True, "redirect chain clean")

    def evaluate(self, *, operation: str, destination: str,
                 session_id: str, payload_size: int,
                 external: bool = True,
                 sensitivity: str | None = None) -> PolicyDecision:
        # Data classification (proposal VI-C): CONFIDENTIAL data may not
        # leave to an external destination without approval.
        confidential_external = (
            external and sensitivity == "CONFIDENTIAL"
            and self.confidential_egress_blocked)
        if self.lockdown and operation != "read_record":
            return PolicyDecision(
                False, f"lockdown mode: only read_record may pass, {operation} blocked")
        if operation in self.blocked_operations:
            return PolicyDecision(
                False, f"tool blocked by operator: {operation}")
        if _host_of(destination) in self.blocked_destinations:
            return PolicyDecision(
                False, f"destination blocked by operator: {destination}")
        if self.ssrf_block_enabled and is_private_destination(destination):
            return PolicyDecision(False, f"SSRF: private destination blocked: {destination}")
        if external and self.allowlist_enabled and self.allowed_destinations \
                and _host_of(destination) not in self.allowed_destinations:
            return PolicyDecision(False, f"destination not on allowlist: {destination}")
        if external and self.egress_budget_enabled:
            if self.store is not None:
                if not self.store.charge_egress(
                        session_id, payload_size, self.egress_budget_bytes):
                    used = self.store.egress_used(session_id)
                    return PolicyDecision(
                        False, f"cumulative egress budget exceeded "
                               f"({used}+{payload_size} > {self.egress_budget_bytes} bytes)")
            else:
                with self._lock:
                    used = self._egress_used.get(session_id, 0)
                    if used + payload_size > self.egress_budget_bytes:
                        return PolicyDecision(
                            False, f"cumulative egress budget exceeded "
                                   f"({used}+{payload_size} > {self.egress_budget_bytes} bytes)")
                    self._egress_used[session_id] = used + payload_size
        return PolicyDecision(
            True, "policy satisfied",
            requires_approval=(operation in self.approval_operations
                               or confidential_external))

    def egress_used(self, session_id: str) -> int:
        if self.store is not None:
            return self.store.egress_used(session_id)
        with self._lock:
            return self._egress_used.get(session_id, 0)
