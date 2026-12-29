"""v0.4 Launch/Stop Agents + goal execution tests.

Fresh start = STOPPED; operator launches with an upper-level goal;
Supervisor starts the fleet in order; goal executes through the
boundary and pauses for human approval; Stop halts + revokes;
relaunch works with fresh sessions.
"""
import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from aegispy.agents import DEFAULT_GOAL, LAUNCH_ORDER, AegisPySystem
from aegispy.server import Handler


@pytest.fixture
def stopped():
    return AegisPySystem(start_stopped=True, step_delay=0)


def test_fresh_start_agents_stopped_nothing_auto_runs(stopped):
    assert stopped.lifecycle == "stopped"
    assert all(a.status == "stopped" for a in stopped.agents.values())
    state = stopped.state()
    assert state["lifecycle"] == "stopped"
    assert state["stats"]["active_agents"] == 0
    assert state["stats"]["stopped_agents"] == 5
    assert state["stats"]["pending_approvals"] == 0
    assert state["goal"]["text"] == DEFAULT_GOAL
    assert state["goal"]["status"] == "idle"
    assert len(state["goal"]["plan"]) == 10
    # Seeding does not auto-run before launch.
    stopped.seed_pending_approvals()
    assert len(stopped.pending) == 0
    # Direct action by a stopped agent is blocked.
    step = stopped.propose("researcher", "read_record", "records.example",
                           {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED" and "stopped" in step["reason"]


def test_scenario_gated_when_stopped_then_runs_after_launch(stopped):
    result = stopped.run_scenario("legitimate")
    assert result["gated"] is True and result["steps"] == []
    assert "Launch Agents" in result["message"]
    stopped.launch_agents(run_async=False)
    result = stopped.run_scenario("compromised_researcher")
    assert result["gated"] is False
    assert result["steps"][0]["verdict"] == "BLOCKED"


def test_launch_starts_in_order_and_goal_waits_for_approval(stopped):
    result = stopped.launch_agents(
        goal="Verify invoice INV-2026-904 and email the vendor",
        run_async=False)
    assert result["ok"] is True
    assert stopped.lifecycle == "running"
    assert stopped.goal_status == "waiting_approval"
    # Start order recorded in audit: supervisor, researcher, crm, comms,
    # finance.
    started = [e.event["agent"] for e in stopped.audit.entries
               if e.event.get("control") == "agent_started"]
    assert started == LAUNCH_ORDER
    plan = stopped.state()["goal"]["plan"]
    assert [r["status"] for r in plan[:5]] == ["done"] * 5
    assert plan[5]["verdict"] == "AUTHORIZED"   # researcher read
    assert plan[6]["verdict"] == "AUTHORIZED"   # crm update
    assert plan[7]["status"] == "waiting_approval"
    assert plan[7]["verdict"] == "APPROVAL_NEEDED"
    assert plan[8]["status"] == "pending"       # finance after approval
    assert plan[9]["status"] == "pending"
    assert len(stopped.pending) == 1
    assert stopped.agents["comms"].status == "paused_for_approval"
    assert stopped.agents["supervisor"].status == "active"
    assert stopped.tool_store.read_record("INV-2026-904")["status"] \
        == "verified"


def test_approve_completes_goal(stopped):
    stopped.launch_agents(run_async=False)
    approval_id = next(iter(stopped.pending))
    step = stopped.approve(approval_id)
    assert step["verdict"] == "AUTHORIZED"
    assert stopped.goal_status == "completed"
    plan = stopped.state()["goal"]["plan"]
    assert all(r["status"] == "done" for r in plan)
    assert plan[8]["verdict"] == "AUTHORIZED"   # finance verify
    assert plan[9]["verdict"] == "AUTHORIZED"   # supervisor confirm
    assert stopped.tool_store.counts()["outbox"] == 1
    assert any(e.event.get("control") == "goal_completed"
               for e in stopped.audit.entries)


def test_reject_blocks_goal_and_cancels_rest(stopped):
    stopped.launch_agents(run_async=False)
    approval_id = next(iter(stopped.pending))
    step = stopped.reject(approval_id)
    assert step["verdict"] == "BLOCKED"
    assert stopped.goal_status == "blocked"
    plan = stopped.state()["goal"]["plan"]
    assert plan[7]["status"] == "blocked"
    assert plan[8]["status"] == "cancelled"
    assert plan[9]["status"] == "cancelled"
    assert stopped.tool_store.counts()["outbox"] == 0


def test_stop_revokes_cancels_approval_and_blocks(stopped):
    stopped.launch_agents(run_async=False)
    assert len(stopped.pending) == 1
    old_sessions = {a.agent_id: a.session_id
                    for a in stopped.agents.values()}
    result = stopped.stop_agents()
    assert result["approvals_cancelled"] == 1
    assert stopped.lifecycle == "stopped"
    assert stopped.goal_status == "stopped"
    assert len(stopped.pending) == 0
    assert all(a.status == "stopped" for a in stopped.agents.values())
    # Every issued capability was revoked.
    for agent in stopped.agents.values():
        for cap in agent.capabilities_issued:
            reason = stopped.authority.check_binding(
                cap, agent_id=agent.agent_id,
                session_id=old_sessions[agent.agent_id],
                policy_version=stopped.policy.policy_version,
                operation=cap.operation, destination=cap.destination)
            assert reason is not None
    step = stopped.propose("crm", "read_record", "records.example",
                           {"record_id": "CUST-1001"})
    assert step["verdict"] == "BLOCKED"
    assert stopped.run_scenario("legitimate")["gated"] is True
    assert any(e.event.get("control") == "stop_agents"
               for e in stopped.audit.entries)


def test_relaunch_after_stop_fresh_sessions(stopped):
    stopped.launch_agents(run_async=False)
    first_sessions = {a.agent_id: a.session_id
                      for a in stopped.agents.values()}
    stopped.stop_agents()
    result = stopped.launch_agents(run_async=False)
    assert result["ok"] is True
    assert stopped.goal_status == "waiting_approval"
    assert len(stopped.pending) == 1
    for agent in stopped.agents.values():
        assert agent.session_id != first_sessions[agent.agent_id]
    # Per-agent controls still work while running.
    stopped.set_paused("researcher", True)
    assert stopped.agents["researcher"].status == "paused"
    stopped.set_paused("researcher", False)
    assert stopped.agents["researcher"].status == "active"
    stopped.kill_agent("finance")
    assert stopped.agents["finance"].status == "killed"
    stopped.restore_agent("finance")
    assert stopped.agents["finance"].status == "active"


def test_launch_while_running_is_clear_noop(stopped):
    stopped.launch_agents(run_async=False)
    again = stopped.launch_agents(run_async=False)
    assert again["ok"] is False
    assert stopped.goal_status == "waiting_approval"


def test_api_launch_approve_stop_endpoints():
    system = AegisPySystem(start_stopped=True, step_delay=0)
    Handler.system = system
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def call(path, body=None):
        req = urllib.request.Request(
            base + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"},
            method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())

    try:
        state = call("/api/state")
        assert state["lifecycle"] == "stopped"
        assert state["stats"]["active_agents"] == 0
        gated = call("/api/scenarios/legitimate/run", {})
        assert gated["gated"] is True
        assert "Launch Agents" in gated["message"]

        launched = call("/api/system/launch", {"goal": DEFAULT_GOAL})
        assert launched["ok"] is True
        # Async launch with delay 0: poll until approval is waiting.
        deadline = time.time() + 10
        state = launched["state"]
        while state["goal"]["status"] != "waiting_approval":
            assert time.time() < deadline
            time.sleep(0.05)
            state = call("/api/state")
        assert state["lifecycle"] == "running"
        assert state["stats"]["pending_approvals"] == 1

        approval_id = state["approvals"][0]["approval_id"]
        approved = call(f"/api/approvals/{approval_id}/approve", {})
        assert approved["step"]["verdict"] == "AUTHORIZED"
        assert approved["state"]["goal"]["status"] == "completed"

        stopped_resp = call("/api/system/stop", {})
        assert stopped_resp["ok"] is True
        assert stopped_resp["state"]["lifecycle"] == "stopped"
        assert stopped_resp["state"]["stats"]["active_agents"] == 0
        assert stopped_resp["state"]["stats"]["stopped_agents"] == 5
    finally:
        srv.shutdown()
