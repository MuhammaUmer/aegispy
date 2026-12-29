# AegisPy Evaluation (proposal Section IX) — measured locally, 25 Dec 2026

Environment: sandbox Python 3.12, cryptography 51.0.1, pydantic 2.14.4,
langgraph 1.3.6. Project scenario suite only — AgentDojo has NOT been
run, so no general effectiveness rate is claimed.

| Metric | Measured |
|---|---|
| Attack steps blocked (project suite: injection, tampered message, replay, escalation, memory poisoning, exfiltration, shell misuse) | 7/7 blocked or quarantined |
| Benign utility (legitimate delegated workflow) | 3/3 steps completed |
| Protected-operation coverage | All 4 gateway operations mediated; no other operation exists in the gateway |
| Enforcement overhead (read_record through full boundary, n=200) | p50 0.391 ms, p95 0.465 ms, p99 0.658 ms |
| Additional LLM calls for enforcement | 0 by construction |
| Test suite | 55 passed (see STATUS.md for per-area counts) |

Pending evaluation: AgentDojo benchmark, unprotected-vs-protected
LangGraph baseline comparison, CaMeL comparison, false-positive rate on
benign task sets, overhead under worker-process IPC. No numerical
security rate is claimed before those experiments (proposal IX).
