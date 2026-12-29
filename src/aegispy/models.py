"""Shared models for the AegisPy security boundary."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrustLabel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    DERIVED_UNTRUSTED = "DERIVED_UNTRUSTED"


class Sensitivity(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def payload_digest(payload: Any) -> str:
    """SHA-256 digest of the exact canonical payload."""
    if isinstance(payload, (bytes, bytearray)):
        data = bytes(payload)
    else:
        data = canonical_json(payload)
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ProposedAction:
    agent_id: str
    session_id: str
    operation: str
    destination: str
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def digest(self) -> str:
        return payload_digest(self.payload)

    @property
    def payload_size(self) -> int:
        return len(canonical_json(self.payload))


@dataclass
class Decision:
    authorized: bool
    stage: str  # Provenance|Authorization|Policy|Payload|Approval|Gateway|Authorized
    reason: str
    result: Any = None

    @property
    def verdict(self) -> str:
        return "AUTHORIZED" if self.authorized else "BLOCKED"
