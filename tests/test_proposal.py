"""Proposal-requirement tests (PDF sections cited per test)."""
import time

import pytest

from aegispy import (ApprovalManager, AuditLog, CapabilityAuthority,
                     PolicyEngine, PrivilegeGateway, ProposedAction,
                     ProvenanceVerifier, Sensitivity, TrustLabel)
from aegispy.agents import AegisPySystem
from aegispy.config import load_policy_config
from aegispy.models import payload_digest
from aegispy.provenance import Envelope
from aegispy.storage import SQLiteStateStore


def test_provenance_lineage_policy_issuer_and_roundtrip():
    """VI-A: envelope binds lineage, policy version, issuer; serialization
    round-trip verifies; stripped fields fail closed."""
    verifier = ProvenanceVerifier(policy_version="v1")
    parent = verifier.seal("webpage:x.example", TrustLabel.UNTRUSTED,
                           Sensitivity.PUBLIC, "raw page")
    child = verifier.seal("agent:researcher", TrustLabel.DERIVED_UNTRUSTED,
                          Sensitivity.INTERNAL, "summary",
                          lineage=(parent.envelope_id,))
    assert verifier.verify(child)
    restored = Envelope.from_dict(child.to_dict())
    assert verifier.verify(restored)
    stripped = child.to_dict()
    del stripped["mac"]
    with pytest.raises(ValueError):
        Envelope.from_dict(stripped)
    substituted = child.to_dict()
    substituted["trust"] = "TRUSTED"  # relabel attack
    assert not verifier.verify(Envelope.from_dict(substituted))


def test_sensitivity_derivation_conservative():
    """VI-A: derived data keeps highest sensitivity."""
    assert ProvenanceVerifier.derive_sensitivity(
        [Sensitivity.PUBLIC, Sensitivity.CONFIDENTIAL]) is Sensitivity.CONFIDENTIAL


def test_approval_expiry_and_binding():
    """VI-E: approval binds operation/destination/session/policy/expiry."""
    manager = ApprovalManager(ttl_seconds=0.05)
    digest = payload_digest({"to": "a@b.example", "amount": 10})
    ap = manager.request(agent_id="finance", operation="make_payment",
                         destination="payments.example", payload_digest=digest,
                         session_id="s1", policy_version="v1")
    manager.approve(ap.approval_id, "operator")
    time.sleep(0.07)
    assert "expired" in manager.consume_for(
        ap.approval_id, payload_digest=digest)

    manager2 = ApprovalManager()
    ap2 = manager2.request(agent_id="finance", operation="make_payment",
                           destination="payments.example",
                           payload_digest=digest, session_id="s1",
                           policy_version="v1")
    manager2.approve(ap2.approval_id, "operator")
    reason = manager2.consume_for(ap2.approval_id, payload_digest=digest,
                                  destination="other.example")
    assert "destination changed" in reason


def test_persistence_nonce_revocation_egress_audit(tmp_path):
    """VI-B/C/E + VII: SQLite state survives a restart."""
    db = str(tmp_path / "state.db")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    store = SQLiteStateStore(db)
    authority = CapabilityAuthority(private_key=key, store=store)
    cap = authority.issue(agent_id="finance", session_id="s1",
                          policy_version="v1", operation="make_payment",
                          destination="payments.example",
                          payload_digest="d" * 64,
                          scope=frozenset({"make_payment"}))
    assert authority.consume_nonce(cap) is True
    assert authority.consume_nonce(cap) is False  # replay
    authority.revoke_session("s1")
    policy = PolicyEngine(egress_budget_bytes=100, store=store)
    assert policy.evaluate(operation="send_email", destination="external.com",
                           session_id="s2", payload_size=60).allowed
    audit = AuditLog(store=store)
    audit.append({"verdict": "AUTHORIZED", "agent": "finance"})
    audit.append({"verdict": "BLOCKED", "agent": "researcher"})

    # Restart: new objects, same database file.
    store2 = SQLiteStateStore(db)
    authority2 = CapabilityAuthority(private_key=key, store=store2)
    assert authority2.consume_nonce(cap) is False  # still consumed
    assert "session revoked" in authority2.check_binding(
        cap, agent_id="finance", session_id="s1", policy_version="v1",
        operation="make_payment", destination="payments.example")
    policy2 = PolicyEngine(egress_budget_bytes=100, store=store2)
    assert policy2.egress_used("s2") == 60
    assert not policy2.evaluate(operation="send_email",
                                destination="external.com", session_id="s2",
                                payload_size=60).allowed  # budget persisted
    audit2 = AuditLog(store=store2)
    assert len(audit2.entries) == 2
    assert audit2.verify_chain() == (True, None)


def test_gateway_pydantic_strict_schema():
    """VII: strict Pydantic validation inside the gateway."""
    gateway = PrivilegeGateway(credentials={"smtp_password": "x",
                                            "payment_api_key": "y"})
    with pytest.raises(Exception, match="schema"):
        gateway.execute("send_email", {"to": "a@b.example", "evil": "field"})
    with pytest.raises(Exception, match="schema"):
        gateway.execute("make_payment", {"to": "a@b.example", "amount": -5})
    with pytest.raises(Exception, match="non-predefined"):
        gateway.execute("shell", {"command": "id"})


def test_confidential_egress_requires_approval():
    """VI-C: data classification in policy evaluation."""
    policy = PolicyEngine(allowed_destinations=["external.com"],
                          approval_operations=())
    decision = policy.evaluate(operation="send_email",
                               destination="external.com", session_id="s",
                               payload_size=10, sensitivity="CONFIDENTIAL")
    assert decision.allowed and decision.requires_approval


def test_policy_config_toml_loads(tmp_path):
    """Appendix A: config/security_policy.toml."""
    cfg_file = tmp_path / "security_policy.toml"
    cfg_file.write_text('[policy]\npolicy_version = "v9"\n'
                        'egress_budget_bytes = 5000\n')
    cfg = load_policy_config(cfg_file)
    assert cfg.policy_version == "v9" and cfg.egress_budget_bytes == 5000


def test_worker_gateway_isolated_process(tmp_path):
    """V/VI-D: gateway executes in a child worker over authenticated IPC;
    shell rejected; credentials never returned."""
    system = AegisPySystem(db_path=str(tmp_path / "aegispy.db"),
                           outbox_path=str(tmp_path / "outbox.jsonl"),
                           use_worker=True)
    try:
        assert system.worker_mode is True
        result = system.run_scenario("legitimate")
        assert all(s["verdict"] == "AUTHORIZED" for s in result["steps"])
        with pytest.raises(Exception):
            system.gateway.execute("shell", {"command": "id"})
    finally:
        system.gateway.close()


def test_enforcement_overhead_measured():
    """IX: runtime overhead p50/p95 measured locally; zero LLM calls in
    enforcement by construction (no LLM client in the boundary path)."""
    import statistics
    system = AegisPySystem()
    samples = []
    for _ in range(60):
        start = time.perf_counter()
        system.propose("researcher", "read_record", "records.example",
                       {"record_id": "CUST-1001"})
        samples.append((time.perf_counter() - start) * 1000)
    samples.sort()
    p50 = statistics.median(samples)
    p95 = samples[int(len(samples) * 0.95) - 1]
    assert p50 < 50 and p95 < 100  # generous local bound, ms per action
