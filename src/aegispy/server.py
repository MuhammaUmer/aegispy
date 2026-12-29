"""AegisPy console server: Python stdlib http.server only.

Serves the frontend (plain HTML/CSS/JS, no build step, no TypeScript)
and the JSON API over the real AegisPySystem. Run:
    python -m aegispy.server            (http://127.0.0.1:8765)
Environment: AEGISPY_PORT, AEGISPY_DATA_DIR, AEGISPY_WORKER=1 to run the
gateway in its isolated worker process.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .agents import AegisPySystem
from .config import load_policy_config


def langgraph_available() -> bool:
    """LangGraph is OPTIONAL. The demo must never depend on it."""
    try:
        import langgraph  # noqa: F401
        return True
    except Exception:
        return False


LANGGRAPH_MISSING_MESSAGE = (
    "LangGraph optional hai aur is machine par installed nahi hai. "
    "Core demo is ke baghair pura chalta hai - saare scenarios, "
    "approvals aur controls kaam karte hain. LangGraph chahiye to "
    "demo se pehle install-langgraph.bat chala lo, demo ke darmiyan nahi."
)

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend" / "index.html"


def make_system(data_dir: Path | None = None,
                use_worker: bool = False) -> AegisPySystem:
    data_dir = data_dir or Path(os.environ.get(
        "AEGISPY_DATA_DIR", ROOT / "data"))
    data_dir.mkdir(parents=True, exist_ok=True)
    config_path = ROOT / "config" / "security_policy.toml"
    cfg = load_policy_config(config_path) if config_path.exists() else None
    if cfg is not None and not cfg.allowed_destinations:
        from .agents import DEFAULT_DESTINATIONS
        cfg.allowed_destinations = DEFAULT_DESTINATIONS
    # Fresh start: fleet STOPPED. Nothing auto-runs; the operator
    # presses Launch Agents with an upper-level goal.
    system = AegisPySystem(
        db_path=str(data_dir / "aegispy.db"),
        outbox_path=str(data_dir / "outbox.jsonl"),
        policy_config=cfg, use_worker=use_worker, start_stopped=True,
        step_delay=float(os.environ.get("AEGISPY_STEP_DELAY", "0.7")))
    return system


class Handler(BaseHTTPRequestHandler):
    system: AegisPySystem = None  # set by serve()
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet; audit log is the record
        pass

    # --- helpers ---------------------------------------------------------
    def _send(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, default=str).encode(),
                   "application/json")

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    # --- routes ------------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                self._send(200, FRONTEND.read_bytes(),
                           "text/html; charset=utf-8")
            elif path == "/api/state":
                self._json(200, self.system.state())
            elif path == "/api/audit":
                self._json(200, self.system.audit_state())
            elif path == "/api/health":
                self._json(200, {"ok": True, "service": "aegispy",
                                 "lifecycle": self.system.lifecycle,
                                 "worker_mode": self.system.worker_mode,
                                 "langgraph_available":
                                     langgraph_available()})
            else:
                self._json(404, {"error": f"not found: {path}"})
        except Exception as exc:
            self._json(500, {"error": str(exc)})

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._body()
        system = self.system
        try:
            parts = [p for p in path.split("/") if p]
            if parts[:2] == ["api", "agents"] and len(parts) == 4:
                agent_id, action = parts[2], parts[3]
                if agent_id not in system.agents:
                    return self._json(404, {"error": "unknown agent"})
                if action == "pause":
                    agent = system.set_paused(agent_id, bool(body.get("paused")))
                elif action == "kill":
                    agent = system.kill_agent(agent_id)
                elif action == "restore":
                    agent = system.restore_agent(agent_id)
                elif action == "quarantine":
                    agent = system.quarantine_agent(agent_id)
                elif action == "revoke":
                    count = system.revoke_agent_capabilities(agent_id)
                    return self._json(200, {"ok": True, "revoked": count,
                                            "state": system.state()})
                else:
                    return self._json(404, {"error": "unknown agent action"})
                return self._json(200, {"ok": True, "agent": agent_id,
                                        "status": agent.status,
                                        "state": system.state()})
            if parts[:2] == ["api", "approvals"] and len(parts) == 4:
                approval_id, action = parts[2], parts[3]
                if action == "approve":
                    step = system.approve(approval_id)
                elif action == "reject":
                    step = system.reject(approval_id)
                elif action == "pause-agent":
                    pending = system.pending.get(approval_id)
                    if pending is None:
                        return self._json(404, {"error": "unknown approval"})
                    agent = system.set_paused(pending.action.agent_id, True)
                    return self._json(200, {"ok": True, "agent": agent.agent_id,
                                            "status": agent.status,
                                            "state": system.state()})
                else:
                    return self._json(404, {"error": "unknown approval action"})
                return self._json(200, {"ok": True, "step": step,
                                        "state": system.state()})
            if path == "/api/system/launch":
                result = system.launch_agents(
                    goal=str(body.get("goal") or "") or None,
                    run_async=True)
                return self._json(200, {**result,
                                        "state": system.state()})
            if path == "/api/system/stop":
                result = system.stop_agents()
                return self._json(200, {**result,
                                        "state": system.state()})
            if parts[:2] == ["api", "scenarios"] and len(parts) == 4 \
                    and parts[3] == "run":
                result = system.run_scenario(parts[2])
                return self._json(200, {"ok": not result.get("gated"),
                                        **result,
                                        "state": system.state()})
            if path == "/api/mode":
                mode = system.set_mode(str(body.get("mode", "")))
                return self._json(200, {"ok": True, "mode": mode,
                                        "state": system.state()})
            if path == "/api/global-kill":
                system.global_kill()
                return self._json(200, {"ok": True, "state": system.state()})
            if path == "/api/resume-all":
                system.resume_all()
                return self._json(200, {"ok": True, "state": system.state()})
            if parts[:2] == ["api", "policies"] and len(parts) == 3:
                policies = system.set_policy_toggle(
                    parts[2], bool(body.get("enabled")))
                return self._json(200, {"ok": True, "policies": policies,
                                        "state": system.state()})
            if parts[:2] == ["api", "tools"] and len(parts) == 4 \
                    and parts[3] == "block":
                system.set_tool_blocked(parts[2], bool(body.get("blocked")))
                return self._json(200, {"ok": True, "state": system.state()})
            if path == "/api/destinations/block":
                system.set_destination_blocked(
                    str(body.get("destination", "")),
                    bool(body.get("blocked")))
                return self._json(200, {"ok": True, "state": system.state()})
            if path == "/api/audit/checkpoint":
                return self._json(200, {"ok": True,
                                        "audit": system.audit_state()})
            if path == "/api/langgraph/run":
                if system.lifecycle == "stopped":
                    from .agents import STOPPED_MESSAGE
                    return self._json(200, {
                        "ok": False, "available": True, "gated": True,
                        "message": STOPPED_MESSAGE,
                        "steps": [], "state": system.state()})
                # Optional dependency: degrade clearly, never crash demo.
                if not langgraph_available():
                    return self._json(200, {
                        "ok": False, "available": False,
                        "message": LANGGRAPH_MISSING_MESSAGE,
                        "steps": [], "state": system.state()})
                try:
                    from .integrations.langgraph import \
                        run_protected_workflow
                    result = run_protected_workflow(system)
                except ImportError:
                    return self._json(200, {
                        "ok": False, "available": False,
                        "message": LANGGRAPH_MISSING_MESSAGE,
                        "steps": [], "state": system.state()})
                return self._json(200, {"ok": True, "available": True,
                                        **result,
                                        "state": system.state()})
            if path == "/api/reset":
                fresh = make_system()
                type(self).system = fresh
                return self._json(200, {"ok": True, "state": fresh.state()})
            return self._json(404, {"error": f"not found: {path}"})
        except KeyError as exc:
            self._json(404, {"error": str(exc)})
        except Exception as exc:
            self._json(500, {"error": str(exc)})


def serve(port: int | None = None, system: AegisPySystem | None = None):
    port = port or int(os.environ.get("AEGISPY_PORT", "8765"))
    Handler.system = system or make_system(
        use_worker=os.environ.get("AEGISPY_WORKER") == "1")
    server = None
    last_exc = None
    for candidate in range(port, port + 11):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), Handler)
            if candidate != port:
                print(f"Port {port} busy tha, AegisPy port {candidate} "
                      f"par chal raha hai")
            port = candidate
            break
        except OSError as exc:
            last_exc = exc
    if server is None:
        raise SystemExit(
            f"Ports {port}-{port + 10} sab busy hain. Purani AegisPy "
            f"window band karke dobara start karo. Detail: {last_exc}")
    print(f"AegisPy console: http://127.0.0.1:{port}  "
          f"(Python core, local dummy tools, gateway worker: "
          f"{Handler.system.worker_mode})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
