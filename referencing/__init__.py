"""
Cross-specification, implementation-agnostic JSON referencing.
"""

from referencing._core import Anchor, Registry, Resource, Specification
from referencing.authorization import (
    AuthorizationLedger,
    ChainTrace,
    fingerprint,
    trace_chain,
)
from referencing.policy import Policy

__all__ = [
    "Anchor",
    "AuthorizationLedger",
    "ChainTrace",
    "Policy",
    "Registry",
    "Resource",
    "Specification",
    "fingerprint",
    "trace_chain",
]
