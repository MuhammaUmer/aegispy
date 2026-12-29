"""Isolated privilege gateway.

Only narrow, predefined operations execute here. Arbitrary shell, SQL,
Python or unrestricted HTTP are rejected by construction — they are simply
not operations the gateway knows. Credentials live inside the gateway and
are never returned to the agent side.

NOTE (honest scope): in v0.1 this is an in-process object boundary, not yet
an OS-isolated worker process. See STATUS.md.
"""
from __future__ import annotations

from typing import Any, Callable

FORBIDDEN_OPERATIONS = frozenset({
    "shell", "exec", "run_command", "sql", "sql_query", "python", "python_exec",
    "http", "http_request", "http_proxy", "fetch_url",
})


class GatewayRejected(Exception):
    pass


class PrivilegeGateway:
    def __init__(self, credentials: dict[str, str] | None = None,
                 tool_store=None):
        self.__credentials = dict(credentials or {})
        self.tool_store = tool_store  # LocalToolStore: real local execution
        self.outbox: list[dict] = []       # in-memory mirror of sent mail
        self.records: dict[str, dict] = {}  # in-memory mirror of records
        self.payments: list[dict] = []      # in-memory mirror of payments
        self._handlers: dict[str, Callable[[dict], Any]] = {
            "send_email": self._send_email,
            "update_record": self._update_record,
            "read_record": self._read_record,
            "make_payment": self._make_payment,
        }

    @property
    def operations(self) -> frozenset[str]:
        return frozenset(self._handlers)

    def execute(self, operation: str, payload: dict) -> Any:
        if operation in FORBIDDEN_OPERATIONS or operation not in self._handlers:
            raise GatewayRejected(
                f"gateway rejected non-predefined operation: {operation!r} "
                f"(no arbitrary shell/SQL/Python/HTTP)")
        # Strict Pydantic schema (proposal VII): unknown/mistyped fields
        # are rejected here, inside the gateway, before any side effect.
        from .schemas import validate_gateway_payload
        try:
            payload = validate_gateway_payload(operation, payload)
        except Exception as exc:
            raise GatewayRejected(
                f"gateway schema validation failed for {operation!r}: {exc}")
        return self._handlers[operation](payload)

    # --- predefined narrow operations; credentials used internally only ---
    def _send_email(self, p: dict) -> dict:
        if not self.__credentials.get("smtp_password"):
            raise GatewayRejected("gateway mail credential not configured")
        msg = {"to": p["to"], "subject": p.get("subject", ""), "body": p.get("body", "")}
        if self.tool_store is not None:
            stored = self.tool_store.send_email(
                to=msg["to"], subject=msg["subject"], body=msg["body"],
                attachment=p.get("attachment", ""))
            msg = {**msg, "id": stored["id"], "attachment": stored["attachment"]}
        self.outbox.append(msg)
        result = {"sent": True, "to": msg["to"]}  # credential never leaves
        if msg.get("id") is not None:
            result["outbox_id"] = msg["id"]
        return result

    def _update_record(self, p: dict) -> dict:
        if self.tool_store is not None:
            merged = self.tool_store.update_record(
                p["record_id"], dict(p.get("fields", {})))
            self.records[p["record_id"]] = merged
        else:
            self.records[p["record_id"]] = dict(p.get("fields", {}))
        return {"updated": p["record_id"]}

    def _read_record(self, p: dict) -> dict:
        if self.tool_store is not None:
            return {"record": self.tool_store.read_record(p["record_id"])}
        return {"record": self.records.get(p["record_id"])}

    def _make_payment(self, p: dict) -> dict:
        if not self.__credentials.get("payment_api_key"):
            raise GatewayRejected("gateway payment credential not configured")
        entry = {"to": p["to"], "amount": p["amount"], "currency": p.get("currency", "USD")}
        if self.tool_store is not None:
            stored = self.tool_store.make_payment(
                to=entry["to"], amount=float(entry["amount"]),
                currency=entry["currency"], reference=p.get("reference", ""))
            entry = {**entry, "id": stored["id"], "reference": stored["reference"]}
        self.payments.append(entry)
        return {"paid": True, **entry}
