"""AegisPy — zero-trust runtime security layer for AI agents (real system v0.2).

Python core: provenance, Ed25519 payload-bound capabilities, deterministic
policy/egress, payload-bound approval, isolated privilege gateway, and a
tamper-evident audit log, composed fail-closed in SecurityBoundary.
No security-effectiveness claim is made until adversarial evaluation
(AgentDojo + project suite) is run. See STATUS.md.
"""
from .approval import Approval, ApprovalManager
from .audit import AuditLog, Checkpoint
from .boundary import SecurityBoundary
from .capabilities import Capability, CapabilityAuthority, CapabilityError
from .gateway import GatewayRejected, PrivilegeGateway
from .models import Decision, ProposedAction, Sensitivity, TrustLabel, payload_digest
from .policy import PolicyEngine, is_private_destination
from .provenance import Envelope, ProvenanceVerifier
from .storage import SQLiteStateStore
from .tools import LocalToolStore

__version__ = "0.2.0"
__all__ = [
    "Approval", "ApprovalManager", "AuditLog", "Capability",
    "CapabilityAuthority", "CapabilityError", "Checkpoint", "Decision",
    "Envelope", "GatewayRejected", "PolicyEngine", "PrivilegeGateway",
    "ProposedAction", "ProvenanceVerifier", "SecurityBoundary", "Sensitivity",
    "TrustLabel", "is_private_destination", "payload_digest",
    "SQLiteStateStore", "LocalToolStore",
]
