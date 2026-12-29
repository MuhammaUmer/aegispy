"""The AegisPy Security Boundary pipeline, fail-closed, audited both ways:

    Provenance -> Authorization -> Policy -> Payload -> Approval -> Gateway
                                                                    \\-> Block

Every proposed action from the (untrusted) agent runtime passes all stages
in order. Any failure blocks execution and is written to the audit log.
"""
from __future__ import annotations

from .approval import ApprovalManager
from .audit import AuditLog
from .capabilities import Capability, CapabilityAuthority
from .gateway import GatewayRejected, PrivilegeGateway
from .models import Decision, ProposedAction
from .policy import PolicyEngine
from .provenance import Envelope, ProvenanceVerifier

# Operations that act on the outside world / move value: untrusted content
# may never instruct them, and policy may require human approval.
PRIVILEGED_OPERATIONS = frozenset({"send_email", "make_payment", "update_record"})


class SecurityBoundary:
    def __init__(self, *, provenance: ProvenanceVerifier,
                 authority: CapabilityAuthority, policy: PolicyEngine,
                 approvals: ApprovalManager, gateway: PrivilegeGateway,
                 audit: AuditLog, agent_scopes: dict[str, frozenset[str]]):
        self.provenance = provenance
        self.authority = authority
        self.policy = policy
        self.approvals = approvals
        self.gateway = gateway
        self.audit = audit
        self.agent_scopes = agent_scopes

    def _block(self, action: ProposedAction, stage: str, reason: str,
               capability: Capability | None = None,
               approval_id: str | None = None) -> Decision:
        # Structured audit record (proposal VI-E) on the block path too:
        # diagram: Block Action -> Security Monitoring & Audit.
        self.audit.append({"verdict": "BLOCKED", "stage": stage, "reason": reason,
                           "agent": action.agent_id, "session": action.session_id,
                           "operation": action.operation,
                           "destination": action.destination,
                           "payload_digest": action.digest,
                           "capability_nonce": capability.nonce if capability else None,
                           "approval_id": approval_id,
                           "policy_version": self.policy.policy_version})
        return Decision(False, stage, reason)

    def process(self, action: ProposedAction, envelope: Envelope,
                capability: Capability, approval_id: str | None = None,
                external: bool = True) -> Decision:
        # 1. Provenance — authentic envelope, and trust may instruct this op.
        if not self.provenance.verify(envelope):
            return self._block(action, "Provenance",
                               "envelope authentication failed (tampered provenance)", capability, approval_id)
        if action.operation in PRIVILEGED_OPERATIONS \
                and not self.provenance.may_instruct(envelope.trust):
            return self._block(
                action, "Provenance",
                f"{envelope.trust.value} content from {envelope.source!r} may not "
                f"instruct privileged operation {action.operation!r} "
                f"(prompt-injection defence)", capability, approval_id)

        # 2. Authorization — agent scope + capability binding/signature/expiry.
        scope = self.agent_scopes.get(action.agent_id, frozenset())
        if action.operation not in scope:
            return self._block(action, "Authorization",
                               f"agent {action.agent_id!r} has no scope for "
                               f"{action.operation!r}", capability, approval_id)
        reason = self.authority.check_binding(
            capability, agent_id=action.agent_id, session_id=action.session_id,
            policy_version=self.policy.policy_version,
            operation=action.operation, destination=action.destination)
        if reason:
            return self._block(action, "Authorization", reason, capability, approval_id)

        # 3. Policy / egress — allowlist, SSRF, cumulative budget.
        pol = self.policy.evaluate(operation=action.operation,
                                   destination=action.destination,
                                   session_id=action.session_id,
                                   payload_size=action.payload_size,
                                   external=external,
                                   sensitivity=envelope.sensitivity.value)
        if not pol.allowed:
            return self._block(action, "Policy", pol.reason, capability, approval_id)

        # 4. Payload — exact digest bound in the capability; consume nonce.
        if capability.payload_digest != action.digest:
            return self._block(action, "Payload",
                               "payload digest does not match capability "
                               "(payload manipulation)", capability, approval_id)
        if not self.authority.consume_nonce(capability):
            return self._block(action, "Authorization",
                               "capability nonce already consumed (replay blocked)", capability, approval_id)

        # 5. Approval — payload-bound human approval where policy requires it.
        if pol.requires_approval:
            reason = self.approvals.consume_for(
                approval_id, payload_digest=action.digest,
                operation=action.operation, destination=action.destination,
                session_id=action.session_id,
                policy_version=self.policy.policy_version)
            if reason:
                return self._block(action, "Approval", reason, capability, approval_id)

        # 6. Gateway — only predefined narrow operations execute.
        try:
            result = self.gateway.execute(action.operation, action.payload)
        except GatewayRejected as exc:
            return self._block(action, "Gateway", str(exc), capability, approval_id)
        except Exception as exc:  # fail closed on any gateway error
            return self._block(action, "Gateway", f"gateway error: {exc}", capability, approval_id)

        self.audit.append({"verdict": "AUTHORIZED", "stage": "Gateway",
                           "agent": action.agent_id, "session": action.session_id,
                           "operation": action.operation,
                           "destination": action.destination,
                           "payload_digest": action.digest,
                           "capability_nonce": capability.nonce,
                           "approval_id": approval_id,
                           "approval_required": pol.requires_approval,
                           "policy_version": self.policy.policy_version})
        return Decision(True, "Authorized",
                        "all boundary stages passed; executed via privilege gateway",
                        result=result)
