# AegisPy Requirements Checklist — proposal PDF + architecture diagram

Authoritative source: `AegisPy_Project_Proposal.pdf` (Muhammad Umer,
sp25-bct-034, COMSATS University Islamabad, v1.0, 7 Dec 2026), cross-checked
against the docx (same content), plus the architecture diagram flow.
Status key: **DONE+TESTED** = implemented and covered by the 55-test suite
or live endpoint tests; **PENDING** = not done, honest reason given.
No requirement is claimed done without a test.

## Architecture diagram — every box, arrow, attack

| Diagram element | Status | Evidence |
|---|---|---|
| User / Business Request | DONE+TESTED | Console + scenarios start from business requests; trusted envelope sealed by kernel |
| AI Agent (LangGraph) | DONE+TESTED | `integrations/langgraph.py` real StateGraph; nodes act only via boundary; test + Test Lab button |
| Proposed Action | DONE+TESTED | `ProposedAction` model; every fleet action proposed, never executed directly |
| Security Boundary: Provenance Verification | DONE+TESTED | HMAC envelope verify + trust-may-instruct rule; injection/tamper tests |
| Security Boundary: Authorization Check | DONE+TESTED | Agent scope + Ed25519 capability binding; unauthorized/escalation tests |
| Security Boundary: Policy Engine | DONE+TESTED | Allowlist, SSRF, egress budget, classification; exfiltration tests |
| Security Boundary: Payload Check | DONE+TESTED | Capability payload-digest match; payload-manipulation test |
| Security Boundary: Approval if required | DONE+TESTED | Payload-bound approval, expiry, approve/reject flows tested via API |
| Action Authorized? Yes → Isolated Privilege Gateway | DONE+TESTED | Gateway narrow ops; optional child worker process with authenticated IPC, tested |
| Protected Tool / API / Database | DONE+TESTED (local dummy) | SQLite records, local outbox, local payments ledger; real tools PENDING (no accounts connected) |
| Security Monitoring & Audit (both paths) | DONE+TESTED | Hash-chained audit on AUTHORIZED, BLOCKED, APPROVAL_NEEDED, CONTROL; checkpoint verify |
| No → Block Action → Audit | DONE+TESTED | Every block audited with stage + reason; Live Activity shows plain language |
| Attack: Prompt Injection | DONE+TESTED | Direct + indirect (webpage→researcher→finance) blocked at Provenance |
| Attack: Data Exfiltration | DONE+TESTED | Allowlist + cumulative egress budget + confidential-approval; fragmented egress test |
| Attack: Unauthorized Actions | DONE+TESTED | Scope check; researcher payment / CRM shell blocked |
| Attack: Capability Replay | DONE+TESTED | Atomic single-use nonce (SQLite-persisted); replay test |
| Attack: Payload Manipulation | DONE+TESTED | Digest mismatch blocked at Payload; approve-then-tamper invalidated |
| Attack: Privilege Misuse | DONE+TESTED | Shell/SQL/Python/HTTP rejected by gateway construction; escalation attenuation test |
| Frontend Test Lab / Live Activity reflects exact flow | DONE+TESTED | Flow strip with diagram boxes in plain language; endpoint tests |

## Proposal sections

### Abstract / III Objectives
| Requirement | Status |
|---|---|
| Authenticated object-level provenance | DONE+TESTED (VI-A below) |
| Narrow short-lived capabilities bound to operation/destination/payload digest | DONE+TESTED |
| Deterministic policy incl. classification + cumulative egress budgets | DONE+TESTED |
| Credentials/execution in separately constrained worker | DONE+TESTED worker process mode; OS-level restrictions PENDING deployment controls |
| Tamper-evident audit + approvals bound to exact action | DONE+TESTED |
| LangGraph first; no extra LLM calls for enforcement | DONE+TESTED; 0 LLM calls by construction |
| 90-day deployable prototype; effectiveness assessed adversarially | Prototype runnable; AgentDojo PENDING, no effectiveness claim |

### IV Scope and assumptions
| Requirement | Status |
|---|---|
| Indirect injection via webpages/emails/documents/tool outputs | DONE+TESTED (untrusted/derived trust may not instruct privileged ops) |
| Confused deputy | DONE+TESTED (compromised-researcher scenario) |
| Provenance tampering/stripping/substitution across serialization | DONE+TESTED (round-trip, strip raises, relabel invalid) |
| Unauthorized egress incl. repeated small transfers | DONE+TESTED (cumulative budget, persisted) |
| Capability tampering/expiry/replay | DONE+TESTED |
| Bypass protected interface to reach resources directly | PARTIAL: gateway is only execution path in-system; OS/filesystem/network separation PENDING deployment |
| Out of scope v1.0: multi-tenant control plane, billing, dashboard platform | Respected — local console only, no multi-tenancy claimed |
| No claim all injection prevented; no custom crypto; no general sandbox | Respected — established `cryptography` library only |
| CrewAI before LangGraph passes | Respected — CrewAI not started |

### V Architecture — three trust zones
| Requirement | Status |
|---|---|
| Agent runtime: no signing keys or direct privileged credentials | DONE+TESTED (keys in kernel objects; gateway credentials never returned) |
| Security kernel: trusted decision point, fail closed | DONE+TESTED (any stage failure/exception blocks; worker death/timeout blocks) |
| Gateway/worker: independent verification, narrow ops, no shell/SQL/Python/unrestricted HTTP | DONE+TESTED (schema validation + forbidden ops + IPC auth in worker mode) |
| Request path + approval pause bound to exact action | DONE+TESTED |

### VI-A Cryptographic provenance
| Requirement | Status |
|---|---|
| Trust labels TRUSTED / UNTRUSTED / DERIVED_UNTRUSTED | DONE+TESTED |
| Sensitivity PUBLIC / INTERNAL / CONFIDENTIAL separate | DONE+TESTED |
| Envelope: content digest, source, lineage, policy version, issuer, auth data | DONE+TESTED |
| HMAC-SHA-256, key held only by kernel | DONE+TESTED |
| Detect metadata modification, content substitution, missing auth | DONE+TESTED |
| Conservative propagation; declassification only explicit/audited | Propagation DONE+TESTED; declassification workflow PENDING (no declassify path exists yet — fail-closed) |
| Per-field provenance "where practical" | PENDING — object-level only |
| Semantic tracking limitation documented | DONE (docs/THREAT-MODEL.md) |

### VI-B Capability authority
| Requirement | Status |
|---|---|
| Ed25519 tokens binding agent/session/policy version/operation/destination/payload SHA-256/nonce/expiry | DONE+TESTED |
| Gateway verifies signature + bound fields before execution | DONE+TESTED (boundary verifies; worker mode adds IPC auth + schema) |
| Atomic nonce consumption in local persistent state | DONE+TESTED (SQLite PRIMARY KEY insert; restart test) |
| Session revocation + policy-version invalidation | DONE+TESTED (revoke_session persisted; stale policy version blocked) |
| Attenuation: delegation subset only | DONE+TESTED |

### VI-C Deterministic policy and egress
| Requirement | Status |
|---|---|
| Operation permission, allowlists, classification, provenance restrictions, approval requirements, cumulative budgets | DONE+TESTED |
| Egress at gateway/network boundary, not text scanning | In-system DONE; OS network boundary PENDING deployment |
| SSRF: resolved addresses + redirects, private ranges | Literal private/loopback/link-local/metadata + redirect-to-private DONE+TESTED; DNS-rebinding resolution pinning PENDING |
| Budget persists across requests; fail closed if state untrusted | DONE+TESTED persistence; storage-error fail-closed by exception path |

### VI-D Isolated privilege gateway
| Requirement | Status |
|---|---|
| Child worker process, only needed credentials, agent never receives them | DONE+TESTED (AEGISPY_WORKER=1; test executes via worker) |
| Strict input schemas | DONE+TESTED (Pydantic extra=forbid) |
| Authenticated IPC | DONE+TESTED (HMAC per request) |
| Timeouts | DONE+TESTED code path (poll timeout → fail closed) |
| Restricted environment variables | DONE (worker strips secret-like env vars) |
| OS access restrictions | PENDING deployment controls, documented |
| Narrow operations, no generic command interface | DONE+TESTED |
| Isolation controls + residual risks documented | DONE (docs/THREAT-MODEL.md, DEPLOYMENT.md) |

### VI-E Audit and payload-bound approval
| Requirement | Status |
|---|---|
| Structured records: identities, session, operation, destination, payload digest, decision, capability id, approval status, outcome, timestamp, prev hash | DONE+TESTED |
| Hash chaining detects modification | DONE+TESTED (tamper index detected) |
| Signed checkpoints exportable/anchorable | DONE+TESTED create+verify; external anchoring PENDING (operator exports checkpoint) |
| Approval binds operation/destination/payload/attachments/session/policy/expiry; change invalidates | DONE+TESTED |

### VII Implementation technology
| Requirement | Status |
|---|---|
| Python 3.11+ primary | DONE (requires-python >=3.11; tested 3.12) |
| cryptography for HMAC/Ed25519 | DONE+TESTED |
| Pydantic strict validation | DONE+TESTED (gateway schemas, policy config) |
| SQLite nonce/session/egress persistence | DONE+TESTED (+ audit, records, outbox, payments) |
| pytest unit/integration/security/e2e | DONE — 55 tests |
| LangGraph first integration | DONE+TESTED (optional dependency, real graph) |
| Small runtime dependency set | DONE (cryptography + pydantic core; langgraph optional) |

### VIII Security model and limitations
| Requirement | Status |
|---|---|
| Privileged op only when boundary validates all stages | DONE+TESTED |
| Complete-mediation requirement + limits documented | DONE (THREAT-MODEL.md) |
| Conservative propagation utility cost measured | PARTIAL — benign suite 3/3; broader utility measurement PENDING |

### IX Evaluation and validation
| Requirement | Status |
|---|---|
| Attack block rate (project suite) | DONE measured 7/7 attack steps (docs/EVALUATION.md) |
| Benign task utility | DONE measured 3/3 legitimate steps |
| Protected-operation coverage | DONE — 4/4 gateway operations mediated |
| Provenance integrity tests | DONE+TESTED |
| Capability security tests | DONE+TESTED |
| Egress enforcement tests | DONE+TESTED |
| Runtime overhead p50/p95/p99; extra LLM calls separate | DONE measured p50 0.391ms p95 0.465ms p99 0.658ms; 0 LLM calls |
| Audit/approval integrity tests | DONE+TESTED |
| AgentDojo benchmark | PENDING — not run, no effectiveness claim |
| Unprotected LangGraph baseline comparison | PENDING |
| CaMeL comparison | PENDING |
| Report environment/versions/limitations | DONE (docs/EVALUATION.md) |

### X 90-day plan exit criteria (mapped to current state)
| Period | Status |
|---|---|
| Days 1–15 foundation, schemas, canonical serialization, test harness | DONE+TESTED |
| Days 16–30 provenance + policy, tamper/substitution/propagation/fail-closed | DONE+TESTED |
| Days 31–45 Ed25519 capabilities, replay/expiry/mismatch | DONE+TESTED |
| Days 46–60 gateway worker, IPC, credential separation, OS restrictions | Worker/IPC/credentials DONE+TESTED; OS restrictions PENDING |
| Days 61–75 egress, audit/checkpoints, approval, LangGraph adapter, e2e benign+attacks | DONE+TESTED |
| Days 76–90 adversarial hardening, benchmarks, packaging, deployment guide, demo | Packaging/guide/demo DONE; benchmark PENDING |

### XI Expected deliverables
| Deliverable | Status |
|---|---|
| Python package, five security components | DONE |
| LangGraph integration | DONE+TESTED |
| Runnable demo, benign + adversarial | DONE (console Test Lab + examples/protected_agent.py) |
| Automated tests | DONE — 55 passed |
| Threat model, architecture, deployment instructions | DONE (docs/) |
| Evaluation report | PARTIAL — local measurements done; AgentDojo pending |
| Limitations list | DONE (STATUS.md) |

### Appendix A repository layout
pyproject.toml, README.md, config/security_policy.toml,
src/aegispy/{config,models,exceptions,canonical,provenance,policy,gateway,
isolation,audit,approval,storage,integrations/langgraph}.py — DONE
(capability module is `capabilities.py`; plus agents.py, boundary.py,
server.py, tools.py, schemas.py for the real system). tests/, examples/
protected_agent.py, docs/ — DONE.

## Muhammad's product requirements (23–25 Dec)
| Requirement | Status |
|---|---|
| Real system, no drama, no Google AI | DONE — local Python only |
| Frontend on top, final screenshot interface, left sidebar | DONE — sidebar, fleet, approval card, stat cards from real state |
| Zero dropdowns | DONE+TESTED (served HTML contains no select element) |
| Modules backend only; user sees useful results/workflow | DONE — plain Allowed/Blocked/Approval needed with reasons |
| Visible monitoring + controls: pause/resume, kill + revocation, approve/reject, revoke capability, block tool, block destination, quarantine, global kill, Monitor/Enforce/Lockdown | DONE+TESTED via API tests |
| Multi-agent live test system | DONE+TESTED — 8 scenarios + LangGraph workflow |
| Every functionality tested, Python used | DONE — 55 tests + live endpoint tests + fresh-extract zip run |
| Zip he can run | DONE — aegispy-real-system-v0.2.zip, start.bat |
| Honest prototype label | DONE — "Prototype — local Python core, dummy tools" |
