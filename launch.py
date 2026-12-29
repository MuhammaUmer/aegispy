"""Demo-safe launcher: start server, WAIT for health, then open browser.

Fixes the browser-open race (browser opening before server is ready)
and port conflicts (falls back to next free port with a clear message).
Run by start.bat / start.sh. Ctrl+C stops.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))


def free_port(start: int) -> int | None:
    for port in range(start, start + 11):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return None


def wait_health(port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/health",
                    timeout=2) as resp:
                if json.loads(resp.read()).get("ok"):
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def main() -> int:
    wanted = int(os.environ.get("AEGISPY_PORT", "8765"))
    port = free_port(wanted)
    if port is None:
        print(f"FAIL: ports {wanted}-{wanted + 10} sab busy hain.")
        print("Purani AegisPy window band karo, phir start dobara chalao.")
        return 1
    if port != wanted:
        print(f"Note: port {wanted} busy tha, AegisPy port {port} par "
              f"chalega.")
    from aegispy.server import serve
    thread = threading.Thread(target=serve, kwargs={"port": port},
                              daemon=True)
    thread.start()
    if not wait_health(port):
        print("FAIL: server 30 second mein ready nahi hua.")
        print("check_demo.py chalao aur error parho.")
        return 1
    url = f"http://127.0.0.1:{port}"
    print(f"AegisPy ready hai: {url}", flush=True)
    print("Browser khul raha hai. Band karne ke liye is window mein "
          "Ctrl+C dabao.", flush=True)
    if os.environ.get("AEGISPY_NO_BROWSER") != "1":
        webbrowser.open(url)
    try:
        while thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("AegisPy band ho gaya.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
