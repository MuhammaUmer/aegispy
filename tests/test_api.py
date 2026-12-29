"""Live server endpoint/control tests (stdlib http.server + urllib)."""
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from aegispy.agents import AegisPySystem
from aegispy.server import Handler


@pytest.fixture(scope="module")
def base_url(tmp_path_factory):
    system = AegisPySystem()
    system.seed_pending_approvals()
    Handler.system = system
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def call(base, path, body=None):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
        method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, resp.read().decode()


def test_frontend_served_zero_dropdowns(base_url):
    status, html = call(base_url, "/")
    assert status == 200
    assert "Agent Fleet" in html and "Approval Inbox" in html
    assert "<select" not in html.lower()  # zero dropdowns, final rule
    assert "Prototype — local Python core, dummy tools" in html


def test_state_and_health(base_url):
    _, body = call(base_url, "/api/health")
    assert json.loads(body)["ok"] is True
    _, body = call(base_url, "/api/state")
    state = json.loads(body)
    assert state["stats"]["total_agents"] == 5
    assert state["stats"]["pending_approvals"] == 1


def test_scenario_endpoints_legit_and_attack(base_url):
    _, body = call(base_url, "/api/scenarios/legitimate/run", {})
    data = json.loads(body)
    assert all(s["verdict"] == "AUTHORIZED" for s in data["steps"])
    _, body = call(base_url, "/api/scenarios/compromised_researcher/run", {})
    data = json.loads(body)
    assert data["steps"][0]["verdict"] == "BLOCKED"
    assert data["state"]["stats"]["threats_blocked"] >= 1


def test_approve_endpoint_executes_and_audits(base_url):
    _, body = call(base_url, "/api/state")
    approval_id = json.loads(body)["approvals"][0]["approval_id"]
    _, body = call(base_url, f"/api/approvals/{approval_id}/approve", {})
    data = json.loads(body)
    assert data["step"]["verdict"] == "AUTHORIZED"
    assert data["state"]["tools"]["counts"]["outbox"] == 1
    _, body = call(base_url, "/api/audit")
    audit = json.loads(body)
    assert audit["chain_valid"] is True
    assert any(e["event"].get("verdict") == "AUTHORIZED"
               for e in audit["entries"])


def test_pause_policy_tool_mode_controls(base_url):
    _, body = call(base_url, "/api/agents/researcher/pause", {"paused": True})
    assert json.loads(body)["status"] == "paused"
    _, body = call(base_url, "/api/agents/researcher/pause", {"paused": False})
    assert json.loads(body)["status"] == "active"
    _, body = call(base_url, "/api/policies/approval_for_email",
                   {"enabled": False})
    assert json.loads(body)["policies"]["approval_for_email"] is False
    _, body = call(base_url, "/api/policies/approval_for_email",
                   {"enabled": True})
    assert json.loads(body)["policies"]["approval_for_email"] is True
    _, body = call(base_url, "/api/tools/read_record/block", {"blocked": True})
    tools = json.loads(body)["state"]["tools"]["operations"]
    assert [t for t in tools if t["operation"] == "read_record"][0]["blocked"]
    call(base_url, "/api/tools/read_record/block", {"blocked": False})
    _, body = call(base_url, "/api/mode", {"mode": "lockdown"})
    assert json.loads(body)["mode"] == "lockdown"
    _, body = call(base_url, "/api/mode", {"mode": "enforce"})
    assert json.loads(body)["mode"] == "enforce"
    _, body = call(base_url, "/api/destinations/block",
                   {"destination": "records.example", "blocked": True})
    dests = json.loads(body)["state"]["tools"]["destinations"]
    assert [d for d in dests if d["destination"] == "records.example"][0]["blocked"]
    call(base_url, "/api/destinations/block",
         {"destination": "records.example", "blocked": False})


def test_reject_endpoint_blocks(base_url):
    # Create a fresh pending approval via scenario-independent path:
    # reset would change Handler.system; instead use policy-approved email
    # through a new pending seeded on the live system object.
    Handler.system.seed_pending_approvals()
    _, body = call(base_url, "/api/state")
    approvals = json.loads(body)["approvals"]
    assert approvals, "expected a pending approval to reject"
    approval_id = approvals[0]["approval_id"]
    _, body = call(base_url, f"/api/approvals/{approval_id}/reject", {})
    data = json.loads(body)
    assert data["step"]["verdict"] == "BLOCKED"
    assert data["step"]["stage"] == "Approval"
