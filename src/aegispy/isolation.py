"""Isolated privilege gateway worker process (proposal Sections V, VI-D).

The gateway runs in a child worker process holding only its own
credentials. The kernel talks to it over authenticated IPC (HMAC-SHA256
over each request, key known only to kernel+worker), with a timeout,
a restricted environment, and strict Pydantic schemas inside the worker.
A child process alone is not a complete sandbox — OS restrictions
(filesystem permissions, network policy, separate OS user) are deployment
controls documented in docs/DEPLOYMENT.md, not claimed here.
"""
from __future__ import annotations

import hashlib
import hmac
import multiprocessing as mp
import os
import secrets

from .gateway import GatewayRejected, PrivilegeGateway
from .models import canonical_json
from .tools import LocalToolStore


def _request_mac(key: bytes, operation: str, payload: dict) -> str:
    return hmac.new(key, canonical_json(
        {"operation": operation, "payload": payload}),
        hashlib.sha256).hexdigest()


def _worker_main(conn, credentials: dict, db_path: str, outbox_path: str,
                 ipc_key: bytes):
    # Restricted environment: drop anything that looks like a secret the
    # worker does not need (proposal VI-D).
    for name in list(os.environ):
        if any(tok in name.upper() for tok in
               ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")):
            os.environ.pop(name, None)
    store = LocalToolStore(db_path, outbox_path or None)
    gateway = PrivilegeGateway(credentials=credentials, tool_store=store)
    try:
        while True:
            msg = conn.recv()
            if msg is None:  # shutdown
                break
            operation, payload, mac = msg["operation"], msg["payload"], msg["mac"]
            expected = _request_mac(ipc_key, operation, payload)
            if not hmac.compare_digest(expected, mac):
                conn.send({"ok": False,
                           "error": "gateway IPC authentication failed"})
                continue
            try:
                result = gateway.execute(operation, payload)
                conn.send({"ok": True, "result": result})
            except GatewayRejected as exc:
                conn.send({"ok": False, "error": str(exc)})
            except Exception as exc:  # fail closed, report, keep worker alive
                conn.send({"ok": False, "error": f"gateway error: {exc}"})
    except EOFError:
        pass
    finally:
        conn.close()


class WorkerGateway:
    """Same execute()/operations interface as PrivilegeGateway, but every
    operation executes in the child worker process. Credentials are passed
    to the worker at spawn and never held by the agent runtime."""

    def __init__(self, *, credentials: dict, db_path: str,
                 outbox_path: str = "", timeout_seconds: float = 10.0):
        self._ipc_key = secrets.token_bytes(32)
        self.timeout_seconds = timeout_seconds
        ctx = mp.get_context("spawn")
        self._conn, child_conn = ctx.Pipe()
        self._proc = ctx.Process(
            target=_worker_main,
            args=(child_conn, credentials, db_path, outbox_path, self._ipc_key),
            daemon=True, name="aegispy-gateway-worker")
        self._proc.start()
        child_conn.close()

    @property
    def operations(self) -> frozenset[str]:
        return frozenset({"send_email", "update_record", "read_record",
                          "make_payment"})

    @property
    def alive(self) -> bool:
        return self._proc.is_alive()

    def execute(self, operation: str, payload: dict):
        if not self._proc.is_alive():
            raise GatewayRejected("gateway worker process is not running "
                                  "(fail closed)")
        self._conn.send({"operation": operation, "payload": payload,
                         "mac": _request_mac(self._ipc_key, operation, payload)})
        if not self._conn.poll(self.timeout_seconds):
            raise GatewayRejected("gateway worker timeout (fail closed)")
        reply = self._conn.recv()
        if not reply.get("ok"):
            raise GatewayRejected(reply.get("error", "gateway rejected"))
        return reply["result"]

    def close(self) -> None:
        try:
            if self._proc.is_alive():
                self._conn.send(None)
                self._proc.join(timeout=3)
                if self._proc.is_alive():
                    self._proc.terminate()
        except Exception:
            pass
