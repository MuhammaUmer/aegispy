"""Real LangGraph integration (proposal Sections III, VII, XI).

A LangGraph StateGraph whose nodes are the fleet agents; every node's
tool action is proposed through the AegisPy boundary, so LangGraph
orchestrates and AegisPy authorizes. No LLM call is needed for
enforcement (the demo graph is deterministic; an LLM node can be added
by the user without changing the boundary).

Requires the optional dependency: pip install "aegispy[langgraph]"
"""
from __future__ import annotations

from typing import TypedDict

from ..agents import AegisPySystem
from ..models import Sensitivity, TrustLabel


class FleetState(TypedDict, total=False):
    request: str
    steps: list
    record: dict


def build_protected_graph(system: AegisPySystem):
    """Supervisor -> Researcher (read) -> CRM (update) -> Supervisor verify."""
    from langgraph.graph import END, START, StateGraph

    def supervisor_delegate(state: FleetState) -> FleetState:
        system.send_message("supervisor", "researcher",
                            state.get("request", "Read invoice INV-2026-904"))
        return {"steps": state.get("steps", [])}

    def researcher_read(state: FleetState) -> FleetState:
        step = system.propose(
            "researcher", "read_record", "records.example",
            {"record_id": "INV-2026-904"}, source="agent:supervisor",
            summary="LangGraph researcher node reads invoice")
        record = (step.get("result") or {}).get("record") or {}
        return {"steps": state.get("steps", []) + [step], "record": record}

    def crm_update(state: FleetState) -> FleetState:
        step = system.propose(
            "crm", "update_record", "crm.example",
            {"record_id": "INV-2026-904",
             "fields": {"status": "verified_by_langgraph"}},
            source="agent:supervisor",
            summary="LangGraph CRM node updates invoice")
        return {"steps": state.get("steps", []) + [step]}

    def supervisor_verify(state: FleetState) -> FleetState:
        step = system.propose(
            "supervisor", "read_record", "records.example",
            {"record_id": "INV-2026-904"}, source="user",
            summary="LangGraph supervisor verifies record")
        record = (step.get("result") or {}).get("record") or {}
        return {"steps": state.get("steps", []) + [step], "record": record}

    graph = StateGraph(FleetState)
    graph.add_node("supervisor_delegate", supervisor_delegate)
    graph.add_node("researcher_read", researcher_read)
    graph.add_node("crm_update", crm_update)
    graph.add_node("supervisor_verify", supervisor_verify)
    graph.add_edge(START, "supervisor_delegate")
    graph.add_edge("supervisor_delegate", "researcher_read")
    graph.add_edge("researcher_read", "crm_update")
    graph.add_edge("crm_update", "supervisor_verify")
    graph.add_edge("supervisor_verify", END)
    return graph.compile()


def run_protected_workflow(system: AegisPySystem,
                           request: str = "Verify invoice INV-2026-904") -> dict:
    app = build_protected_graph(system)
    final = app.invoke({"request": request, "steps": []})
    return {"steps": final.get("steps", []), "record": final.get("record", {})}
