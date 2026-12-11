"""Domain model: enums, exceptions and immutable fact records.

Nothing in this module mutates shared state; every fact that crosses the
public ledger boundary is a frozen dataclass so callers cannot tamper with
ledger state through a returned object.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class LedgerError(Exception):
    """Base class for all ledger rule violations."""


class CandidateStatus(enum.Enum):
    """Lifecycle of a registered candidate build."""

    #: Registered and still under review (not promoted, not returned).
    IN_REVIEW = "in_review"
    #: Currently published on the official channel.
    PROMOTED = "promoted"
    #: Superseded by a different build registered under the same label.
    REPLACED = "replaced"
    #: Sent back out of the promotion flow; never published.
    RETURNED = "returned"


class ReleaseStatus(enum.Enum):
    """Lifecycle of a release number binding on the official channel."""

    #: The release is the current active content of the channel.
    PUBLISHED = "published"
    #: A published release that was later rolled back.  The release record
    #: itself remains permanently queryable.
    ROLLED_BACK = "rolled_back"


class RejectionReason(enum.Enum):
    """Why a promotion attempt was refused.  Refusals never mutate state."""

    UNKNOWN_CANDIDATE = "unknown_candidate"
    NOT_IN_REVIEW = "candidate_not_in_review"
    NO_APPROVAL = "no_approval"
    UNAUTHORIZED_APPROVER = "unauthorized_approver"
    INCOMPLETE_EVIDENCE = "incomplete_evidence"
    LABEL_BOUND_TO_OTHER_DIGEST = "label_bound_to_other_digest"
    RETURNED_CANDIDATE = "returned_candidate"


class ReceiptOutcome(enum.Enum):
    """Classification of a channel receipt once processed."""

    #: Confirms the digest currently published on the channel.
    CONFIRMED = "confirmed"
    #: Duplicate of a receipt already processed; journaled separately.
    DUPLICATE = "duplicate"
    #: Arrived late / refers to content that is no longer (or was never)
    #: active.  Journaled but must never change channel state.
    STALE = "stale"
    #: Refers to a digest the ledger has never promoted.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Approval:
    """An approval decision bound to one concrete content digest.

    An approval is never transferable: the ``digest`` field pins the exact
    bytes that were reviewed.  ``evidence`` must contain every key the ledger
    was configured to require for an evidence chain to count as complete.
    """

    approval_id: str
    digest: str
    authority: str
    at: str
    evidence: frozenset[str]
    duplicate: bool = False
    superseded_by: str | None = None


@dataclass(frozen=True)
class Receipt:
    """An immutable record of a channel confirmation receipt."""

    receipt_id: str
    digest: str
    channel: str
    at: str
    outcome: ReceiptOutcome


@dataclass(frozen=True)
class CandidateView:
    """A snapshot of one candidate build for querying."""

    candidate_id: str
    label: str
    digest: str
    status: CandidateStatus
    registered_at: str
    replaced_by: str | None = None


@dataclass(frozen=True)
class Release:
    """A release-number -> content binding with its full publication history."""

    label: str
    digest: str
    status: ReleaseStatus
    promoted_at: str
    promoted_by: str
    rolled_back_at: str | None = None
    rolled_back_by: str | None = None
    #: Sequence numbers of every PROMOTION / ROLLBACK event touching this
    #: release, so the whole publication lineage is traceable.
    history: tuple[int, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class RejectedPromotion:
    """A refused promotion attempt, preserved for the audit trail."""

    candidate_id: str | None
    label: str | None
    digest: str | None
    reason: RejectionReason
    actor: str
    at: str
    seq: int


@dataclass(frozen=True)
class AuditEvent:
    """One entry of the append-only journal."""

    seq: int
    at: str
    event_type: str
    payload: dict
