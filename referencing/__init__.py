"""
Cross-specification, implementation-agnostic JSON referencing.
"""

from referencing._core import Anchor, Registry, Resource, Specification
from referencing.attestation import (
    AcceptanceReport,
    Attestation,
    AttestationKind,
    EntryVerdict,
    FrozenDelivery,
    Ledger,
    Receipt,
    Source,
    SourceStatus,
    canonical_digest,
)

__all__ = [
    "AcceptanceReport",
    "Anchor",
    "Attestation",
    "AttestationKind",
    "EntryVerdict",
    "FrozenDelivery",
    "Ledger",
    "Receipt",
    "Registry",
    "Resource",
    "Source",
    "SourceStatus",
    "Specification",
    "canonical_digest",
]
