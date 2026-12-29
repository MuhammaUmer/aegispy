"""Runnable demonstration: benign workflow + attacks (proposal XI).
Run: PYTHONPATH=src python examples/protected_agent.py
"""
from aegispy.agents import AegisPySystem


def main():
    system = AegisPySystem()
    for name in ("legitimate", "compromised_researcher", "tampered_message",
                 "replay", "privilege_escalation", "memory_poisoning",
                 "exfiltration", "privilege_misuse"):
        result = system.run_scenario(name)
        print(f"{name}: {result['summary']}")
    audit = system.audit_state()
    print(f"audit entries={audit['count']} chain_valid={audit['chain_valid']} "
          f"checkpoint_valid={audit['checkpoint']['valid']}")


if __name__ == "__main__":
    main()
