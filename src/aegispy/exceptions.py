"""AegisPy exceptions (proposal Appendix A)."""
from .capabilities import CapabilityError
from .gateway import GatewayRejected


class AegisPyError(Exception):
    """Base class for AegisPy errors."""


class ProvenanceError(AegisPyError):
    """Envelope missing, stripped, substituted, or authentication failed."""


class PolicyError(AegisPyError):
    """Policy configuration or evaluation failure (fail closed)."""


__all__ = ["AegisPyError", "CapabilityError", "GatewayRejected",
           "PolicyError", "ProvenanceError"]
