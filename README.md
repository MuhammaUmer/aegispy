# AegisPy — Zero-Trust Runtime Security for AI Agents

**Author:** Muhammad Umer — BS Cyber Security, COMSATS University Islamabad
**Status:** Working prototype (v0.4), not production-deployed.

## Problem
AI agents can call tools, read data, and act autonomously. A single prompt
injection or compromised tool can turn that power against the owner.
AegisPy sits between the agent and its tools as a zero-trust runtime layer:
every action is checked against policy, capability limits, and approval rules
before it executes, and everything is audit-logged.

## Features
- Policy engine with capability-based tool permissions
- Human approval gateway for sensitive actions
- Provenance tracking and tamper-evident audit log
- Isolation boundaries between agent, tools, and data
- LangGraph integration and a local demo server with web UI
- Test suite covering attack scenarios (prompt injection, privilege escalation)

## Tech
Python 3.11+, LangGraph, TOML security policy, pytest.

## Run
```bash
pip install -r requirements.txt
python launch.py
pytest tests/
```

## Honest status
Prototype developed and demo-tested locally. Not deployed in production;
hardening, external audit, and load testing are future work.

---

# AegisPy — Demo System v0.4 (Python)

Zero-trust runtime security layer for AI agents, built locally in Python
according to the AegisPy proposal (Muhammad Umer, COMSATS, v1.0,
7 Dec 2026) and architecture diagram. No Google AI / AI Studio anywhere:
backend, agents and enforcement are Python; the frontend is plain
HTML/CSS/JS served by the Python server (no TypeScript, no build step).

Flow for every action: User/Business Request -> AI Agent (LangGraph) ->
Proposed Action -> AegisPy Security Boundary [Provenance Verification ->
Authorization Check -> Policy Engine -> Payload Check -> Approval if
required] -> Authorized? Yes -> Isolated Privilege Gateway -> Protected
Tool/API/Database -> Security Monitoring & Audit; No -> Block Action ->
Security Monitoring & Audit.

## Run it (one command)
Windows: double-click `start.bat`
Linux/macOS: `./start.sh`
Browser opens by itself only after the server answers its health
check (usually http://127.0.0.1:8765; if that port is busy the next
free port is used and printed clearly).

start.bat creates `.venv` and installs `cryptography` + `pydantic`
ONLY if missing, so the second run is fast and works offline.
LangGraph is OPTIONAL and is not installed by default; the full demo
works without it and its Test Lab button shows a clear message.
Install it only before demo day via `install-langgraph.bat`.
Preflight before the demo: double-click `check-demo.bat`
(or `python check_demo.py`) - prints plain PASS/FAIL.
Live demo flow, click order, teacher Q&A and emergency fallback:
`DEMO-SCRIPT.md`. Manual equivalent:
`PYTHONPATH=src python -m aegispy.server`
Gateway in isolated worker process: set `AEGISPY_WORKER=1` first.

## Demo flow (v0.4)
Fresh start: the fleet is STOPPED and nothing auto-runs. The operator
sets an upper-level goal on the Agent Fleet page and presses
**Launch Agents**. The Supervisor starts Researcher, CRM/Ops, Comms
and Finance one by one, the goal executes step by step (visible
10-step plan), sensitive email pauses for human approval, Approve
completes the goal, Reject cancels the rest. **Stop Agents** halts
the fleet, cancels any pending approval and revokes access; launch
again for a fresh run. Test Lab scenarios are gated while stopped
with a clear message. The frontend uses plain business language
(Allowed / Blocked / Approval needed); technical detail stays in
the code, REQUIREMENTS-CHECKLIST.md and CODE-TRAIL-for-Mam.md.

## What is real here
- 5-agent fleet (Supervisor, Researcher, Finance, CRM/Ops, Comms)
  executing step by step; every inter-agent message provenance-sealed,
  every tool action through the boundary.
- HMAC-SHA256 provenance envelopes (trust labels, sensitivity, lineage),
  Ed25519 payload-bound single-use capabilities, deterministic
  policy/egress (allowlist, SSRF, cumulative budget), payload-bound
  approval with expiry, narrow gateway operations only, hash-chained
  audit with Ed25519 signed checkpoints — persisted in SQLite.
- Authorized actions execute against local dummy tools: SQLite records,
  local email outbox (`data/outbox.jsonl`), local payments ledger.
  No real email, payment, or account is connected.
- Console with left sidebar (Agent Fleet, Approval Inbox, Live Activity,
  Test Lab, Security Policies, Compliance & Audit, Connected Tools,
  Settings), zero dropdowns, every control wired to the API: pause,
  kill + revocation, quarantine, revoke capability, approve/reject,
  block tool/destination, Monitor/Enforce/Lockdown, global kill.
- LangGraph integration: Test Lab button runs a real LangGraph graph
  whose nodes act only through the boundary.

## Tests
`PYTHONPATH=src python -m pytest -q` — 68 tests (core modules, attacks,
multi-agent system, proposal requirements, live API endpoints,
demo hardening, launch/stop + goal execution). Without LangGraph:
67 passed, 1 optional skipped. Preflight: `python check_demo.py`
-> PASS 8/8.
See `REQUIREMENTS-CHECKLIST.md` and `STATUS.md` for the honest
requirement-by-requirement map. No security-effectiveness claim is made:
AgentDojo evaluation is still pending (proposal Section IX).

## Layout
`src/aegispy/` core + agents + server + integrations/langgraph.py,
`frontend/index.html`, `config/security_policy.toml`, `tests/`,
`examples/protected_agent.py`, `docs/` (threat model, deployment,
evaluation).
