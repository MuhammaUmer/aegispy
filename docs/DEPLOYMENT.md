# AegisPy Deployment (local prototype)

## Run
Windows: double-click `start.bat` (creates .venv, installs
cryptography + pydantic, then LangGraph, starts the console and opens
http://127.0.0.1:8765). Linux/macOS: `./start.sh`.
Manual: `PYTHONPATH=src python -m aegispy.server`

## Configuration
`config/security_policy.toml` — policy version, destination allowlist,
approval operations, egress budget, capability/approval TTLs.
Environment: `AEGISPY_PORT` (default 8765), `AEGISPY_DATA_DIR`
(default `data/`), `AEGISPY_WORKER=1` runs the gateway in its isolated
child worker process with authenticated IPC and timeouts.

## Data
`data/aegispy.db` (SQLite: records, outbox, payments, nonces, revocation,
egress accounting, audit chain) and `data/outbox.jsonl` (sent local
email). Delete `data/` to reset. No real email, payment, or account is
connected; tools are local dummy tools behind the gateway.

## Hardening before real tools (not done yet)
Separate OS user for the worker, filesystem permissions denying the agent
process access to gateway credentials/data, network egress policy at the
OS boundary, DNS resolution pinning in the gateway, key management and
rotation, external anchoring of audit checkpoints, multi-tenancy.
