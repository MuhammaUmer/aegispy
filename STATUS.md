# AegisPy — STATUS (v0.4 demo system, 26 Dec 2026)

Built locally in Python per Muhammad's direction: no Google AI anywhere.
Backend, multi-agent runtime and enforcement are Python; frontend is
plain HTML/CSS/JS served by the Python server. Requirements source:
proposal PDF (v1.0, 7 Dec 2026) + architecture diagram — full map in
REQUIREMENTS-CHECKLIST.md.

## Proven (tested)
Command: `PYTHONPATH=src python -m pytest -q` -> **67 passed,
1 skipped** in a venv WITHOUT LangGraph (the skipped test is the
optional LangGraph workflow; with LangGraph installed v0.2 ran
55/55 core+system and the same LangGraph test passed).
Python 3.12 sandbox venv; cryptography 51.0.1, pydantic 2.14.4,
pytest 9.2.0. Demo hardening added 4 tests: no-LangGraph endpoint
degradation, port fallback, start.bat safety rules, preflight.
v0.4 added 9 launch/stop tests (tests/test_launch_stop.py).

Launch/Stop + goal execution (v0.4): fresh server start is STOPPED
(nothing auto-runs, no seeded approval). Operator sets an
upper-level goal and presses Launch Agents; Supervisor starts
Researcher, CRM/Ops, Comms, Finance in order (sealed delegation
messages, audit + activity per start), then goal steps execute
through the boundary with attenuated delegation where the scope
allows: Researcher read AUTHORIZED, CRM update AUTHORIZED, Comms
email APPROVAL_NEEDED (approval card), Finance + Supervisor verify
only after Approve -> goal completed; Reject -> goal blocked,
remaining steps cancelled. Stop Agents halts execution, cancels
pending approval, revokes all capabilities/sessions, fleet STOPPED;
relaunch uses fresh sessions. Scenarios gated while stopped with
"Agents stopped hain, pehle Launch Agents dabao". Step delay
configurable (0.7s default, 0 in tests), launch runs in a
background thread, frontend polls state every second. Frontend
simplified to plain business language (Allowed / Blocked /
Approval needed, simple scenario cards, no technical jargon in
visible UI); technical detail remains in code, checklist and
CODE-TRAIL-for-Mam.md (now in the zip).

Demo hardening (v0.3): LangGraph optional via install-langgraph.bat
only, no pip --upgrade, dependencies installed only if missing,
launch.py waits for /api/health before opening the browser and
falls back to the next free port, check_demo.py preflight,
DEMO-SCRIPT.md with click order and emergency fallback.

Per area: core modules + attacks 22, multi-agent system + controls 18,
proposal requirements (provenance lineage/strip, approval expiry/binding,
SQLite persistence across restart, Pydantic schemas, worker process,
overhead) 9, live API endpoints/controls/zero-dropdown frontend 6.

- Diagram flow end to end: request -> agent -> proposed action ->
  Provenance -> Authorization -> Policy -> Payload -> Approval ->
  gateway -> local tool -> audit; block -> audit. Both paths audited.
- Scenarios live: legitimate delegated workflow completes (real SQLite
  update); prompt injection, tampered message, replay, privilege
  escalation, exfiltration, shell misuse BLOCKED at correct stage;
  shared-memory poisoning QUARANTINED. Attack steps 7/7, benign 3/3
  (project suite only — docs/EVALUATION.md).
- Approval: payload-locked card; Approve executes exact payload into
  local outbox; Reject blocks at Approval; expiry/binding invalidation.
- Controls all wired + API-tested: pause/resume, kill + capability and
  session revocation, quarantine, revoke capability, block tool,
  block destination, policy toggles changing enforcement,
  Monitor/Enforce/Lockdown, global kill/resume.
- LangGraph: real StateGraph workflow through the boundary, tested.
- Gateway worker mode: child process, authenticated IPC, timeouts,
  restricted env, strict schemas — tested.
- Persistence: nonces, revocation, egress, audit chain survive restart
  (SQLite). Overhead p50 0.391 ms / p95 0.465 ms / p99 0.658 ms per
  action locally; zero LLM calls in enforcement.

## Not proven / pending (honest)
- **AgentDojo benchmark** — not run; no effectiveness claim.
- Unprotected-vs-protected LangGraph baseline and CaMeL comparison.
- Real tools/accounts — local dummy tools only (SQLite records, outbox
  file, payments ledger). No real email/payment/account connected.
- OS-level isolation: separate OS user, filesystem/network restrictions,
  DNS-rebinding resolution pinning — deployment controls, documented.
- External anchoring of audit checkpoints; key management/rotation;
  multi-tenancy; CrewAI (only after LangGraph evaluation, per proposal).
- Per-field provenance and explicit declassification workflow.
- Windows laptop run of v0.4: start.bat written to his rules and
  zip fresh-extract tested in sandbox; v0.3 already ran on his
  laptop (LangGraph workflow verified in his screenshot); v0.4
  first run + rehearsal on his laptop still his.

No publish/deploy/share/payment/account connection was done.
