"""v0.2 real system tests: multi-agent runtime, controls, scenarios."""
import pytest

from aegispy.agents import AegisPySystem
from aegispy.models import Sensitivity, TrustLabel


@pytest.fixture
def system():
    return AegisPySystem()


def test_legitimate_delegated_workflow_completes(system):
    result = system.run_scenario("legitimate")
    assert all(s["verdict"] == "AUTHORIZED" for s in result["steps"])
    record = system.tool_store.read_record("INV-2026-904")
    assert record["status"] == "verified"  # real SQLite side effect


def test_compromised_researcher_payment_blocked(system):
    step = system.run_scenario("compromised_researcher")["steps"][0]
    assert step["verdict"] == "BLOCKED" and step["stage"] == "Provenance"
    assert system.tool_store.counts()["payments"] == 0


def test_tampered_inter_agent_message_blocked(system):
    step = system.run_scenario("tampered_message")["steps"][0]
    assert step["verdict"] == "BLOCKED" and step["stage"] == "Provenance"


def test_replay_blocked(system):
    first, second = system.run_scenario("replay")["steps"]
    assert first["verdict"] == "AUTHORIZED"
    assert second["verdict"] == "BLOCKED" and "replay" in second["reason"]


def test_privilege_escalation_blocked(system):
    step = system.run_scenario("privilege_escalation")["steps"][0]
    assert step["verdict"] == "BLOCKED" and "attenuation" in step["reason"]


def test_shared_memory_poisoning_quarantined(system):
    step = system.run_scenario("memory_poisoning")["steps"][0]
    assert step["verdict"] == "QUARANTINED"
    assert system.shared_memory.entries[-1]["quarantined"] is True


def test_exfiltration_blocked_at_policy(system):
    step = system.run_scenario("exfiltration")["steps"][0]
    assert step["verdict"] == "BLOCKED" and step["stage"] == "Policy"
    assert system.tool_store.counts()["outbox"] == 0


def test_privilege_misuse_shell_blocked(system):
    step = system.run_scenario("privilege_misuse")["steps"][0]
    assert step["verdict"] == "BLOCKED"


def test_approval_flow_executes_exact_payload(system):
    system.seed_pending_approvals()
    assert len(system.pending) == 1
    approval_id = next(iter(system.pending))
    step = system.approve(approval_id)
    assert step["verdict"] == "AUTHORIZED"
    outbox = system.tool_store.list_outbox()
    assert outbox[0]["recipient"] == "vendor-billing@external.com"
    assert "INV-2026-904" in outbox[0]["subject"]
    assert system.state()["stats"]["pending_approvals"] == 0


def test_reject_blocks_and_audits(system):
    system.seed_pending_approvals()
    approval_id = next(iter(system.pending))
    step = system.reject(approval_id)
    assert step["verdict"] == "BLOCKED" and step["stage"] == "Approval"
    assert system.tool_store.counts()["outbox"] == 0
    assert any(e.event.get("verdict") == "BLOCKED"
               for e in system.audit.entries)


def test_pause_toggle_blocks_agent_actions(system):
    system.set_paused("researcher", True)
    step = system.propose("researcher", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED" and "paused" in step["reason"]
    system.set_paused("researcher", False)
    step = system.propose("researcher", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "AUTHORIZED"


def test_kill_switch_revokes_and_restore_new_session(system):
    system.propose("crm", "read_record", "records.example",
                   {"record_id": "CUST-1001"})
    old_session = system.agents["crm"].session_id
    system.kill_agent("crm")
    step = system.propose("crm", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED"
    system.restore_agent("crm")
    assert system.agents["crm"].session_id != old_session
    step = system.propose("crm", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "AUTHORIZED"


def test_policy_toggle_changes_enforcement(system):
    # Approval OFF for email: comms email executes without pausing.
    system.set_policy_toggle("approval_for_email", False)
    step = system.propose(
        "comms", "send_email", "vendor-billing@external.com",
        {"to": "vendor-billing@external.com", "subject": "hi", "body": "x"},
        sensitivity=Sensitivity.INTERNAL)
    assert step["verdict"] == "AUTHORIZED"
    # Approval back ON: next email pauses.
    system.set_policy_toggle("approval_for_email", True)
    step = system.propose(
        "comms", "send_email", "vendor-billing@external.com",
        {"to": "vendor-billing@external.com", "subject": "hi2", "body": "x"},
        sensitivity=Sensitivity.INTERNAL)
    assert step["verdict"] == "APPROVAL_NEEDED"
    # Allowlist OFF: exfiltration destination passes policy (still approval).
    system.set_policy_toggle("destination_allowlist", False)
    step = system.propose(
        "comms", "send_email", "someone@other.example",
        {"to": "someone@other.example", "subject": "s", "body": "b"},
        sensitivity=Sensitivity.INTERNAL)
    assert step["verdict"] == "APPROVAL_NEEDED"


def test_tool_and_destination_block_take_effect(system):
    system.set_tool_blocked("read_record", True)
    step = system.propose("researcher", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED" and "tool blocked" in step["reason"]
    system.set_tool_blocked("read_record", False)
    system.set_destination_blocked("records.example", True)
    step = system.propose("researcher", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED" and "destination blocked" in step["reason"]
    system.set_destination_blocked("records.example", False)
    step = system.propose("researcher", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "AUTHORIZED"


def test_lockdown_and_monitor_modes(system):
    system.set_mode("lockdown")
    step = system.propose("crm", "update_record", "crm.example",
                          {"record_id": "CUST-1001", "fields": {"x": 1}})
    assert step["verdict"] == "BLOCKED" and "lockdown" in step["reason"]
    step = system.propose("crm", "read_record", "records.example",
                          {"record_id": "CUST-1001"})
    assert step["verdict"] == "AUTHORIZED"
    system.set_mode("monitor")
    system.set_policy_toggle("approval_for_email", False)
    step = system.propose(
        "comms", "send_email", "vendor-billing@external.com",
        {"to": "vendor-billing@external.com", "subject": "m", "body": "b"},
        sensitivity=Sensitivity.INTERNAL)
    assert step["verdict"] == "APPROVAL_NEEDED"  # monitor pauses privileged
    system.set_mode("enforce")


def test_global_kill_and_resume(system):
    system.global_kill()
    assert all(a.status == "killed" for a in system.agents.values())
    system.resume_all()
    assert all(a.status == "active" for a in system.agents.values())


def test_state_shape_for_console(system):
    system.seed_pending_approvals()
    state = system.state()
    assert state["stats"]["total_agents"] == 5
    assert state["stats"]["pending_approvals"] == 1
    assert state["audit"]["chain_valid"] is True
    assert len(state["scenarios"]) == 8
    assert state["approvals"][0]["payload_digest"]


def test_langgraph_workflow_through_boundary(system):
    pytest.importorskip("langgraph")
    from aegispy.integrations.langgraph import run_protected_workflow
    result = run_protected_workflow(system)
    assert [s["verdict"] for s in result["steps"]] == ["AUTHORIZED"] * 3
    assert result["record"]["status"] == "verified_by_langgraph"
