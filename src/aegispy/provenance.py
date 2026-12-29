"""Provenance verification: HMAC-SHA256 authenticated envelopes
(proposal Section VI-A).

Content from webpages/emails/tool outputs is UNTRUSTED data, never an
instruction. Anything derived from untrusted input stays DERIVED_UNTRUSTED.
The envelope binds source identity, trust label, sensitivity, canonical
content digest, lineage (parent envelope ids), policy version and issuer
identity. Tampering, stripping or substitution breaks the HMAC.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from .models import Sensitivity, TrustLabel, canonical_json


@dataclass(frozen=True)
class Envelope:
    source: str
    trust: TrustLabel
    sensitivity: Sensitivity
    content: bytes
    mac: str  # hex HMAC-SHA256 over all fields below
    envelope_id: str = ""
    lineage: tuple[str, ...] = ()      # parent envelope ids
    policy_version: str = "v1"
    issuer: str = "aegispy-kernel"

    def _signed_bytes(self) -> bytes:
        return canonical_json({
            "envelope_id": self.envelope_id,
            "source": self.source,
            "trust": self.trust.value,
            "sensitivity": self.sensitivity.value,
            "content_sha256": hashlib.sha256(self.content).hexdigest(),
            "lineage": list(self.lineage),
            "policy_version": self.policy_version,
            "issuer": self.issuer,
        })

    def to_dict(self) -> dict:
        """Serialize across application boundaries (proposal IV-A)."""
        return {
            "envelope_id": self.envelope_id, "source": self.source,
            "trust": self.trust.value, "sensitivity": self.sensitivity.value,
            "content_b64": base64.b64encode(self.content).decode(),
            "lineage": list(self.lineage),
            "policy_version": self.policy_version, "issuer": self.issuer,
            "mac": self.mac,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Envelope":
        """Strict deserialization: stripped/missing fields raise, so a
        provenance-stripping attack fails closed instead of defaulting."""
        required = {"envelope_id", "source", "trust", "sensitivity",
                    "content_b64", "lineage", "policy_version", "issuer", "mac"}
        missing = required - set(data)
        if missing:
            raise ValueError(f"provenance envelope stripped of fields: {sorted(missing)}")
        if not data["mac"]:
            raise ValueError("provenance envelope missing authentication (mac)")
        return cls(
            source=data["source"], trust=TrustLabel(data["trust"]),
            sensitivity=Sensitivity(data["sensitivity"]),
            content=base64.b64decode(data["content_b64"]),
            mac=data["mac"], envelope_id=data["envelope_id"],
            lineage=tuple(data["lineage"]),
            policy_version=data["policy_version"], issuer=data["issuer"])


class ProvenanceVerifier:
    """Holds the envelope key inside the security kernel, never in the agent."""

    def __init__(self, key: bytes | None = None, policy_version: str = "v1"):
        self.__key = key or secrets.token_bytes(32)
        self.policy_version = policy_version

    def seal(self, source: str, trust: TrustLabel, sensitivity: Sensitivity,
             content: bytes | str, *, lineage: tuple[str, ...] = (),
             issuer: str = "aegispy-kernel") -> Envelope:
        if isinstance(content, str):
            content = content.encode()
        env = Envelope(source, trust, sensitivity, content, mac="",
                       envelope_id=secrets.token_hex(8), lineage=tuple(lineage),
                       policy_version=self.policy_version, issuer=issuer)
        mac = hmac.new(self.__key, env._signed_bytes(), hashlib.sha256).hexdigest()
        return Envelope(source, trust, sensitivity, content, mac,
                        envelope_id=env.envelope_id, lineage=env.lineage,
                        policy_version=env.policy_version, issuer=issuer)

    def verify(self, env: Envelope) -> bool:
        if not env.mac:
            return False
        expected = hmac.new(self.__key, env._signed_bytes(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, env.mac)

    @staticmethod
    def derive_trust(inputs: list[TrustLabel]) -> TrustLabel:
        """Taint propagation: any untrusted input taints the output."""
        if any(t is not TrustLabel.TRUSTED for t in inputs):
            return TrustLabel.DERIVED_UNTRUSTED
        return TrustLabel.TRUSTED

    @staticmethod
    def derive_sensitivity(inputs: list[Sensitivity]) -> Sensitivity:
        """Conservative: derived data keeps the highest sensitivity."""
        order = [Sensitivity.PUBLIC, Sensitivity.INTERNAL, Sensitivity.CONFIDENTIAL]
        return max(inputs, key=order.index) if inputs else Sensitivity.PUBLIC

    @staticmethod
    def may_instruct(trust: TrustLabel) -> bool:
        """Only trusted content may instruct a privileged action."""
        return trust is TrustLabel.TRUSTED
