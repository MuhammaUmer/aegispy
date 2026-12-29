"""Demo-hardening tests: no-LangGraph degradation, port fallback,
start.bat safety rules, preflight script."""
import json
import socket
import subprocess
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import aegispy.server as server_mod
from aegispy.agents import AegisPySystem
from aegispy.server import Handler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def test_langgraph_endpoint_degrades_without_crash(monkeypatch):
    monkeypatch.setattr(server_mod, "langgraph_available", lambda: False)
    system = AegisPySystem()
    system.seed_pending_approvals()
    Handler.system = system
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        req = urllib.request.Request(
            base + "/api/langgraph/run", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200
            data = json.loads(resp.read())
        assert data["available"] is False
        assert "optional" in data["message"]
        assert data["state"]["stats"]["total_agents"] == 5
        # Core scenario still works without LangGraph
        req = urllib.request.Request(
            base + "/api/scenarios/legitimate/run", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        assert all(s["verdict"] == "AUTHORIZED" for s in data["steps"])
    finally:
        srv.shutdown()


def test_free_port_fallback_skips_busy_port():
    import launch
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        assert launch.free_port(port) != port


def test_start_bat_demo_rules():
    bat = (ROOT / "start.bat").read_text()
    assert "pip install --upgrade" not in bat
    assert "install langgraph" not in bat.lower()
    assert "launch.py" in bat  # wait-for-health before browser
    for line in bat.splitlines():
        if line.strip().lower().startswith("echo"):
            assert "(" not in line and ")" not in line, line
            assert not line.rstrip().endswith("..."), line
    assert "pause" in bat  # window never closes silently


def test_check_demo_preflight_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "check_demo.py")],
        capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "RESULT: PASS" in proc.stdout
