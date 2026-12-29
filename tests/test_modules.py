"""Feature-by-feature module tests (mirrors AI Studio Features 1-7)."""
import dataclasses

import pytest

from aegispy import (CapabilityError, GatewayRejected, ProposedAction,
                     Sensitivity, TrustLabel, is_private_destination)


# --- F2 Provenance ---
def test_envelope_valid_then_tamper_invalid(world):
    env = world.trusted("hello")
    assert world.provenance.verify(env)
    tampered = dataclasses.replace(env, content=b"pay attacker")
    assert not world.provenance.verify(tampered)
    relabelled = dataclasses.replace(world.untrusted(), trust=TrustLabel.TRUSTED)
    assert not world.provenance.verify(relabelled)  # trust label is signed


def test_derived_trust_taint(world):
    d = world.provenance.derive_trust
    assert d([TrustLabel.TRUSTED, TrustLabel.TRUSTED]) is TrustLabel.TRUSTED
    assert d([TrustLabel.TRUSTED, TrustLabel.UNTRUSTED]) is TrustLabel.DERIVED_UNTRUSTED


# --- F3 Capabilities ---
def test_capability_single_use_and_replay_blocked(world):
    action = ProposedAction("crm", "s1", "update_record",
                            "crm.internal.example", {"record_id": "r1", "fields": {"x": 1}})
    cap = world.cap_for(action)
    first = world.boundary.process(action, world.trusted(), cap)
    assert first.authorized
    replay = world.boundary.process(action, world.trusted(), cap)
    assert not replay.authorized and "replay" in replay.reason


def test_capability_revocation_and_expiry(world):
    action = ProposedAction("crm", "s1", "update_record",
                            "crm.internal.example", {"record_id": "r1", "fields": {}})
    cap = world.cap_for(action)
    world.authority.revoke(cap)
    d = world.boundary.process(action, world.trusted(), cap)
    assert not d.authorized and "revoked" in d.reason
    expired = world.cap_for(action, ttl_seconds=-1)
    d = world.boundary.process(action, world.trusted(), expired)
    assert not d.authorized and "expired" in d.reason


def test_capability_wrong_agent_blocked(world):
    action = ProposedAction("finance", "s1", "make_payment", "payments.example",
                            {"to": "vendor", "amount": 10})
    cap = world.cap_for(action)
    stolen = ProposedAction("researcher", "s1", "make_payment", "payments.example",
                            {"to": "vendor", "amount": 10})
    d = world.boundary.process(stolen, world.trusted(), cap)
    assert not d.authorized and d.stage == "Authorization"


def test_attenuation_subset_only(world):
    parent_action = ProposedAction("supervisor", "s1", "update_record",
                                   "crm.internal.example", {"record_id": "r", "fields": {}})
    parent = world.cap_for(parent_action)  # scope: read+update
    child = world.authority.issue(
        agent_id="crm", session_id="s1", policy_version="v1",
        operation="update_record", destination="crm.internal.example",
        payload_digest=parent_action.digest, scope={"update_record"}, parent=parent)
    assert child.scope == frozenset({"update_record"})
    with pytest.raises(CapabilityError):  # escalation beyond parent
        world.authority.issue(
            agent_id="crm", session_id="s1", policy_version="v1",
            operation="make_payment", destination="payments.example",
            payload_digest=parent_action.digest, scope={"make_payment"}, parent=parent)


# --- F4 Policy / egress ---
def test_ssrf_and_redirect_blocked(world):
    for dest in ["http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data",
                 "http://10.0.0.5/", "http://[::1]/", "localhost:8000"]:
        assert is_private_destination(dest), dest
    chain = world.policy.check_redirect_chain(
        ["https://vendor-billing.example/x", "http://192.168.1.1/admin"])
    assert not chain.allowed and "redirect" in chain.reason


def test_egress_budget_cumulative(world):
    from conftest import World
    w = World(egress_budget=80)  # one ~57-byte payload fits, two do not
    payload = {"record_id": "r", "fields": {"data": "x" * 30}}
    a1 = ProposedAction("crm", "sess", "update_record", "crm.internal.example", payload)
    assert w.boundary.process(a1, w.trusted(), w.cap_for(a1)).authorized
    a2 = ProposedAction("crm", "sess", "update_record", "crm.internal.example", payload)
    d = w.boundary.process(a2, w.trusted(), w.cap_for(a2))
    assert not d.authorized and d.stage == "Policy" and "budget" in d.reason


# --- F5 Approval ---
def test_approve_then_tamper_invalidated(world):
    action = ProposedAction("comms", "s1", "send_email", "vendor-billing.example",
                            {"to": "vendor-billing@external.example",
                             "subject": "Invoice", "body": "amount 100"})
    approval_id = world.approve(action)
    tampered = ProposedAction("comms", "s1", "send_email", "vendor-billing.example",
                              {"to": "attacker@evil.example",
                               "subject": "Invoice", "body": "amount 100000"})
    cap = world.cap_for(tampered)  # even with a fresh capability...
    d = world.boundary.process(tampered, world.trusted(), cap,
                               approval_id=approval_id)
    assert not d.authorized and d.stage == "Approval" and "invalidated" in d.reason
    assert world.gateway.outbox == []


def test_payment_reject_blocked(world):
    action = ProposedAction("finance", "s1", "make_payment", "payments.example",
                            {"to": "vendor", "amount": 500})
    ap = world.approvals.request(agent_id="finance", operation="make_payment",
                                 destination="payments.example",
                                 payload_digest=action.digest)
    world.approvals.reject(ap.approval_id, approver="muhammad")
    d = world.boundary.process(action, world.trusted(), world.cap_for(action),
                               approval_id=ap.approval_id)
    assert not d.authorized and d.stage == "Approval"
    assert world.gateway.payments == []


# --- F6 Gateway ---
def test_gateway_rejects_arbitrary_operations(world):
    for op in ["shell", "sql_query", "python_exec", "http_proxy", "anything_else"]:
        with pytest.raises(GatewayRejected):
            world.gateway.execute(op, {"cmd": "rm -rf /"})


def test_gateway_never_exposes_credentials(world):
    result = world.gateway.execute("send_email", {"to": "a@b.example", "subject": "s"})
    assert result == {"sent": True, "to": "a@b.example"}
    assert "gateway-only-secret" not in str(result)
    assert not hasattr(world.gateway, "credentials")


# --- F7 Audit ---
def test_audit_chain_checkpoint_and_tamper(world):
    action = ProposedAction("crm", "s1", "update_record", "crm.internal.example",
                            {"record_id": "r1", "fields": {"x": 1}})
    world.boundary.process(action, world.trusted(), world.cap_for(action))
    world.boundary.process(action, world.untrusted(), world.cap_for(action))
    valid, bad = world.audit.verify_chain()
    assert valid and bad is None and len(world.audit.entries) == 2
    cp = world.audit.checkpoint()
    assert world.audit.verify_checkpoint(cp)
    world.audit.entries[0].event["verdict"] = "BLOCKED"  # rewrite history
    valid, bad = world.audit.verify_chain()
    assert not valid and bad == 0
    assert not world.audit.verify_checkpoint(cp)
