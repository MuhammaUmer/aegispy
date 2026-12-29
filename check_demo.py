"""Preflight check before the live demo. Prints plain PASS/FAIL.

Run:  python check_demo.py     (or double-click check-demo.bat)
Checks Python version, required imports, LangGraph optional status,
boundary allow + block self-test, approval flow, audit chain,
and zero dropdowns in the frontend. Exit code 0 only if all PASS.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" +
          (f"  - {detail}" if detail else ""))


def main() -> int:
    print("AegisPy demo preflight check")
    print("----------------------------")
    v = sys.version_info
    check("Python 3.11 ya newer", v >= (3, 11),
          f"found {v.major}.{v.minor}.{v.micro}")
    for mod in ("cryptography", "pydantic"):
        try:
            __import__(mod)
            check(f"import {mod}", True)
        except Exception as exc:
            check(f"import {mod}", False,
                  f"{exc} - start.bat chalao, wo install kar dega")
    try:
        import langgraph  # noqa: F401
        print("INFO  LangGraph installed hai - Test Lab button chalega")
    except Exception:
        print("INFO  LangGraph installed nahi hai - koi masla nahi, "
              "core demo pura chalta hai, button saaf message dega")

    html = (ROOT / "frontend" / "index.html").read_text(
        encoding="utf-8", errors="ignore")
    check("Frontend zero dropdown", "<select" not in html.lower())

    try:
        from aegispy.agents import AegisPySystem
        with tempfile.TemporaryDirectory() as tmp:
            system = AegisPySystem(
                db_path=f"{tmp}/check.db",
                outbox_path=f"{tmp}/outbox.jsonl",
                start_stopped=True, step_delay=0)
            # Same as demo: fresh start stopped, Launch Agents first.
            system.launch_agents(run_async=False)
            legit = system.run_scenario("legitimate")["steps"]
            check("Boundary ALLOW legitimate workflow",
                  all(s["verdict"] == "AUTHORIZED" for s in legit),
                  ", ".join(s["verdict"] for s in legit))
            attack = system.run_scenario(
                "compromised_researcher")["steps"]
            check("Boundary BLOCK prompt-injection payment",
                  attack[0]["verdict"] == "BLOCKED",
                  f"stage={attack[0]['stage']}")
            system.seed_pending_approvals()
            approval_id = next(iter(system.pending))
            step = system.approve(approval_id)
            check("Approval approve exact payload executes",
                  step["verdict"] == "AUTHORIZED")
            valid, _ = system.audit.verify_chain()
            check("Audit hash chain valid", valid,
                  f"{len(system.audit.entries)} entries")
    except Exception as exc:
        check("Boundary self-test", False, repr(exc))

    failed = [n for n, ok, _ in results if not ok]
    print("----------------------------")
    if failed:
        print(f"RESULT: FAIL - {len(failed)} check fail: "
              + ", ".join(failed))
        print("Demo se pehle ye fix karo. start.bat ek dafa chalao "
              "taake dependencies install ho jayein, phir ye check "
              "dobara chalao.")
        return 1
    print(f"RESULT: PASS - {len(results)}/{len(results)} checks pass. "
          "Demo ke liye tayyar ho.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
