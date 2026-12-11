"""Auditable release promotion ledger.

The ledger tracks *artifacts* by their content identity (a SHA-256 digest),
not by a version label string.  The same version label may name several
different builds; each build is a distinct good with its own approval chain.

Invariants enforced by this module:

* Approval is bound to a concrete content digest.  An approval for one build
  can never be reused to promote a different build that happens to carry the
  same version label.
* Promotion requires a *valid* approval for the exact digest being promoted:
  the signing authority must be registered and the evidence chain must be
  complete.  Every failed attempt is recorded as a rejected promotion, so the
  number of erroneous promotions stays zero.
* A release number (the version label) can be bound to only one digest, ever.
  Re-delivery of the same digest is idempotent; a re-package with the same
  label but a different digest is a separate good.
* Late or stale receipts are journaled but never mutate the official channel
  state; in particular they cannot downgrade a published release.
* Every state change is written to an append-only JSONL journal first.  The
  ledger can be rebuilt from that journal, which makes the history
  independently replayable and auditable.
* All writes are serialized by a single lock, so concurrent promotions and
  rollbacks linearize and remain replayable.
"""

from __future__ import annotations

from release_ledger.identity import content_digest
from release_ledger.ledger import ReleaseLedger
from release_ledger.model import (
    Approval,
    CandidateStatus,
    CandidateView,
    LedgerError,
    Receipt,
    ReceiptOutcome,
    RejectionReason,
    Release,
    ReleaseStatus,
)

__all__ = [
    "Approval",
    "CandidateStatus",
    "CandidateView",
    "LedgerError",
    "Receipt",
    "ReceiptOutcome",
    "RejectionReason",
    "Release",
    "ReleaseLedger",
    "ReleaseStatus",
    "content_digest",
]
