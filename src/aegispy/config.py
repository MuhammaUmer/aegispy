"""Security policy configuration (proposal Appendix A:
config/security_policy.toml). Loaded with stdlib tomllib; validated
strictly so a malformed policy fails closed at startup, not silently."""
from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class SecurityPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_version: str = "v1"
    allowed_destinations: list[str] = Field(default_factory=list)
    approval_operations: list[str] = Field(
        default_factory=lambda: ["make_payment", "send_email"])
    egress_budget_bytes: int = Field(default=100_000, gt=0)
    capability_ttl_seconds: int = Field(default=300, gt=0)
    approval_ttl_seconds: int = Field(default=3600, gt=0)


def load_policy_config(path: str | Path | None = None) -> SecurityPolicyConfig:
    if path is None:
        return SecurityPolicyConfig()
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    return SecurityPolicyConfig.model_validate(data.get("policy", data))
