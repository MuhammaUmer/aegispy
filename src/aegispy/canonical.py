"""Canonical serialization (proposal Appendix A): one byte representation
for every signed/hashed object, so digests are stable across processes."""
from .models import canonical_json, payload_digest

__all__ = ["canonical_json", "payload_digest"]
