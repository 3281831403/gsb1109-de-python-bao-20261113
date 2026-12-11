"""The release promotion ledger and its state machine."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from release_ledger.journal import Journal
from release_ledger.model import (
    Approval,
    AuditEvent,
    CandidateStatus,
    CandidateView,
    LedgerError,
    Receipt,
    ReceiptOutcome,
    RejectedPromotion,
    RejectionReason,
    Release,
    ReleaseStatus,
)

#: Default evidence keys required for an evidence chain to be complete.
DEFAULT_REQUIRED_EVIDENCE = frozenset(
    {"provenance", "vulnerability_scan", "test_report", "signing_cert"}
)


class UnknownCandidateError(LedgerError):
    """Raised when an operation references an unregistered candidate."""


class StateError(LedgerError):
    """Raised when an operation is invalid in the current state."""


class PromotionRejectedError(LedgerError):
    """Raised when a promotion violates an approval or binding rule."""

    def __init__(self, reason: RejectionReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass
class _Candidate:
    candidate_id: str
    label: str
    digest: str
    status: CandidateStatus
    registered_at: str
    replaced_by: str | None = None


@dataclass
class _ReleaseState:
    label: str
    digest: str
    candidate_id: str
    status: ReleaseStatus
    promoted_at: str
    promoted_by: str
    rolled_back_at: str | None = None
    rolled_back_by: str | None = None
    history: list[int] = field(default_factory=list)


class ReleaseLedger:
    """Content-addressed, journal-backed promotion ledger.

    All mutating methods are serialized by a single lock, so concurrent
    promotions and rollbacks produce a linearizable history.  Replaying the
    journal reconstructs the exact state, which makes parallel writes
    independently verifiable.
    """

    def __init__(
        self,
        journal_path: str | Path | None = None,
        required_evidence: frozenset[str] | set[str] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._journal = Journal(journal_path)
        self._required_evidence = (
            frozenset(required_evidence)
            if required_evidence is not None
            else DEFAULT_REQUIRED_EVIDENCE
        )
        # Mutable state, rebuilt exclusively from journal events.
        self._authorities: dict[str, str] = {}
        self._candidates: dict[str, _Candidate] = {}
        # One digest may back several candidates (same content registered
        # under different release numbers), so the index is one-to-many.
        self._digest_index: dict[str, list[str]] = {}
        self._label_owner: dict[str, str] = {}
        self._approvals: dict[str, Approval] = {}
        self._approval_by_digest: dict[str, list[str]] = {}
        self._releases: dict[str, _ReleaseState] = {}
        self._active_digest: str | None = None
        self._receipts: dict[str, Receipt] = {}
        self._receipt_entries: list[Receipt] = []
        self._rejected: list[RejectedPromotion] = []
        self._counters = {
            "redeliveries": 0,
            "repackages": 0,
            "late_receipts": 0,
            "duplicate_approvals": 0,
            "duplicate_receipts": 0,
            "rejected_promotions": 0,
            "rejected_approvals": 0,
            "rollbacks": 0,
        }
        self._rejected_approvals: list[dict[str, Any]] = []
        self._replay()

    # ------------------------------------------------------------------
    # Time / journal helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _emit(self, event_type: str, payload: dict[str, Any]) -> AuditEvent:
        event = self._journal.append(
            self._journal.next_seq, self._now(), event_type, payload
        )
        # Apply immediately so in-memory state mirrors the journal; on
        # startup the same events are applied again via replay.
        self._apply(event)
        return event

    def _replay(self) -> None:
        for event in self._journal.events:
            self._apply(event)

    def _apply(self, event: AuditEvent) -> None:
        etype = event.event_type
        payload = event.payload
        seq = event.seq

        if etype == "AUTHORITY_REGISTERED":
            self._authorities[payload["authority"]] = payload["registered_at"]

        elif etype == "CANDIDATE_REGISTERED":
            candidate = _Candidate(
                candidate_id=payload["candidate_id"],
                label=payload["label"],
                digest=payload["digest"],
                status=CandidateStatus.IN_REVIEW,
                registered_at=payload["at"],
            )
            self._candidates[candidate.candidate_id] = candidate
            self._digest_index.setdefault(candidate.digest, []).append(
                candidate.candidate_id
            )
            self._label_owner.setdefault(payload["label"], candidate.candidate_id)

        elif etype == "CANDIDATE_REDELIVERED":
            self._counters["redeliveries"] += 1

        elif etype == "CANDIDATE_REPACKAGED":
            old_id = payload["old_candidate_id"]
            new_id = payload["candidate_id"]
            old = self._candidates[old_id]
            old.status = CandidateStatus.REPLACED
            old.replaced_by = new_id
            self._candidates[new_id] = _Candidate(
                candidate_id=new_id,
                label=payload["label"],
                digest=payload["digest"],
                status=CandidateStatus.IN_REVIEW,
                registered_at=payload["at"],
            )
            self._digest_index.setdefault(payload["digest"], []).append(new_id)
            self._label_owner[payload["label"]] = new_id
            self._counters["repackages"] += 1

        elif etype == "APPROVAL_RECORDED":
            approval = Approval(
                approval_id=payload["approval_id"],
                digest=payload["digest"],
                authority=payload["authority"],
                at=payload["at"],
                evidence=frozenset(payload["evidence"]),
                duplicate=payload["duplicate"],
                superseded_by=payload.get("superseded_by"),
            )
            self._approvals[approval.approval_id] = approval
            self._approval_by_digest.setdefault(approval.digest, []).append(
                approval.approval_id
            )
            if approval.duplicate:
                self._counters["duplicate_approvals"] += 1

        elif etype == "APPROVAL_REJECTED":
            self._rejected_approvals.append(dict(payload))
            self._counters["rejected_approvals"] += 1

        elif etype == "PROMOTION_REJECTED":
            self._rejected.append(
                RejectedPromotion(
                    candidate_id=payload.get("candidate_id"),
                    label=payload.get("label"),
                    digest=payload.get("digest"),
                    reason=RejectionReason(payload["reason"]),
                    actor=payload["actor"],
                    at=payload["at"],
                    seq=seq,
                )
            )
            self._counters["rejected_promotions"] += 1

        elif etype == "PROMOTED":
            candidate = self._candidates[payload["candidate_id"]]
            candidate.status = CandidateStatus.PROMOTED
            release = _ReleaseState(
                label=payload["label"],
                digest=payload["digest"],
                candidate_id=payload["candidate_id"],
                status=ReleaseStatus.PUBLISHED,
                promoted_at=payload["at"],
                promoted_by=payload["actor"],
                history=[seq],
            )
            self._releases[payload["label"]] = release
            self._active_digest = payload["digest"]

        elif etype == "ROLLED_BACK":
            release = self._releases[payload["label"]]
            release.status = ReleaseStatus.ROLLED_BACK
            release.rolled_back_at = payload["at"]
            release.rolled_back_by = payload["actor"]
            release.history.append(seq)
            self._candidates[release.candidate_id].status = CandidateStatus.RETURNED
            self._active_digest = None
            self._counters["rollbacks"] += 1

        elif etype == "CANDIDATE_RETURNED":
            self._candidates[payload["candidate_id"]].status = CandidateStatus.RETURNED

        elif etype == "RECEIPT_PROCESSED":
            receipt = Receipt(
                receipt_id=payload["receipt_id"],
                digest=payload["digest"],
                channel=payload["channel"],
                at=payload["at"],
                outcome=ReceiptOutcome(payload["outcome"]),
            )
            self._receipts[receipt.receipt_id] = receipt
            self._receipt_entries.append(receipt)
            if receipt.outcome is ReceiptOutcome.DUPLICATE:
                self._counters["duplicate_receipts"] += 1
            if payload.get("late"):
                self._counters["late_receipts"] += 1

        else:  # pragma: no cover - defensive, unknown events are a bug
            msg = f"unknown journal event type: {etype}"
            raise ValueError(msg)

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------
    def register_authority(self, authority: str) -> AuditEvent:
        """Register an authority permitted to sign approvals."""
        with self._lock:
            if authority in self._authorities:
                return next(
                    event
                    for event in self._journal.events
                    if event.event_type == "AUTHORITY_REGISTERED"
                    and event.payload["authority"] == authority
                )
            return self._emit(
                "AUTHORITY_REGISTERED",
                {"authority": authority, "registered_at": self._now()},
            )

    def register_candidate(
        self, label: str, digest: str, candidate_id: str | None = None
    ) -> str:
        """Register a build of ``label`` with content identity ``digest``.

        Returns the candidate id.  Re-registering the exact same
        label+digest pair is a *re-delivery*: it is journaled but does not
        create a new good.  Registering a new digest under a label that
        already owns an in-review candidate is a *re-package*: the old
        candidate becomes ``REPLACED`` and the new one stays independently
        queryable.  Labels equal in name are never treated as equal goods.
        """
        with self._lock:
            candidate_id = candidate_id or f"cand-{uuid.uuid4().hex[:12]}"
            # Re-delivery: identical content under an identical label.
            for candidate in self._candidates.values():
                if candidate.label == label and candidate.digest == digest:
                    self._emit(
                        "CANDIDATE_REDELIVERED",
                        {
                            "candidate_id": candidate.candidate_id,
                            "label": label,
                            "digest": digest,
                            "at": self._now(),
                        },
                    )
                    return candidate.candidate_id

            # Re-package: same label, different bytes => different good.
            old_id = self._label_owner.get(label)
            if old_id is not None:
                old = self._candidates[old_id]
                if old.status in (
                    CandidateStatus.IN_REVIEW,
                    CandidateStatus.REPLACED,
                ):
                    self._emit(
                        "CANDIDATE_REPACKAGED",
                        {
                            "label": label,
                            "old_candidate_id": old_id,
                            "candidate_id": candidate_id,
                            "old_digest": old.digest,
                            "digest": digest,
                            "at": self._now(),
                        },
                    )
                    return candidate_id
                # Label is already bound to a published/rolled-back release.
                # The release number cannot be rebound to other content.
                msg = (
                    f"label {label!r} is already bound to digest "
                    f"{old.digest!r} via a release and cannot be rebound"
                )
                raise StateError(msg)

            self._emit(
                "CANDIDATE_REGISTERED",
                {
                    "candidate_id": candidate_id,
                    "label": label,
                    "digest": digest,
                    "at": self._now(),
                },
            )
            return candidate_id

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------
    def record_approval(
        self,
        digest: str,
        authority: str,
        evidence: set[str] | frozenset[str],
        approval_id: str | None = None,
    ) -> Approval:
        """Record an approval for the exact content ``digest``.

        Approvals are content-scoped: an approval recorded against digest A
        never authorizes digest B, even if both carry the same version
        label.  A second approval for the same digest is a duplicate
        sign-off: it is journaled separately and flagged, never counted as
        new authority.
        """
        with self._lock:
            approval_id = approval_id or f"appr-{uuid.uuid4().hex[:12]}"
            candidates_for_digest = self._digest_index.get(digest)
            candidate_id = candidates_for_digest[0] if candidates_for_digest else None
            if candidate_id is None:
                self._emit(
                    "APPROVAL_REJECTED",
                    {
                        "approval_id": approval_id,
                        "digest": digest,
                        "candidate_id": None,
                        "authority": authority,
                        "reason": "unknown_digest",
                        "at": self._now(),
                    },
                )
                raise UnknownCandidateError(
                    f"no registered candidate with digest {digest!r}"
                )
            if authority not in self._authorities:
                # A well-formed document from an unregistered authority is
                # not authorization: it is kept out of the approval set but
                # preserved in the journal as a separately classified
                # authorization failure.
                self._emit(
                    "APPROVAL_REJECTED",
                    {
                        "approval_id": approval_id,
                        "digest": digest,
                        "candidate_id": candidate_id,
                        "authority": authority,
                        "reason": "unauthorized_authority",
                        "at": self._now(),
                    },
                )
                raise LedgerError(f"authority {authority!r} is not registered to sign")

            existing = self._approval_by_digest.get(digest, [])
            duplicate = bool(existing)
            superseded_by = None
            if duplicate:
                superseded_by = existing[-1]

            self._emit(
                "APPROVAL_RECORDED",
                {
                    "approval_id": approval_id,
                    "digest": digest,
                    "candidate_id": candidate_id,
                    "authority": authority,
                    "evidence": sorted(evidence),
                    "duplicate": duplicate,
                    "superseded_by": superseded_by,
                    "at": self._now(),
                },
            )
            return self._approvals[approval_id]

    # ------------------------------------------------------------------
    # Promotion
    # ------------------------------------------------------------------
    def _reject(
        self,
        reason: RejectionReason,
        message: str,
        candidate: _Candidate | None,
        actor: str,
    ) -> PromotionRejectedError:
        self._emit(
            "PROMOTION_REJECTED",
            {
                "candidate_id": candidate.candidate_id if candidate else None,
                "label": candidate.label if candidate else None,
                "digest": candidate.digest if candidate else None,
                "reason": reason.value,
                "actor": actor,
                "at": self._now(),
            },
        )
        return PromotionRejectedError(reason, message)

    def _valid_approval_for(self, digest: str) -> Approval | None:
        """Return a valid approval for ``digest`` or ``None``.

        Validity means: registered authority *and* a complete evidence
        chain.  A well-formed approval lacking evidence does not authorize.
        """
        for approval_id in self._approval_by_digest.get(digest, []):
            approval = self._approvals[approval_id]
            if (
                approval.authority in self._authorities
                and self._required_evidence.issubset(approval.evidence)
            ):
                return approval
        return None

    def _unauthorized_approval_for(self, digest: str) -> bool:
        return bool(self._approval_by_digest.get(digest))

    def promote(self, candidate_id: str, actor: str) -> Release:
        """Promote a candidate to the official channel.

        Promotion succeeds only when the *exact digest* of the candidate
        carries its own valid approval.  Approval recorded against a
        different build of the same version label is never inherited.  Any
        refusal is journaled as a rejected promotion and raises
        :class:`PromotionRejectedError`; no state changes on refusal.
        """
        with self._lock:
            candidate = self._candidates.get(candidate_id)
            if candidate is None:
                raise self._reject(
                    RejectionReason.UNKNOWN_CANDIDATE,
                    f"unknown candidate {candidate_id!r}",
                    None,
                    actor,
                )

            if candidate.status is CandidateStatus.RETURNED:
                raise self._reject(
                    RejectionReason.RETURNED_CANDIDATE,
                    f"candidate {candidate_id!r} was returned and cannot be promoted",
                    candidate,
                    actor,
                )
            if candidate.status is not CandidateStatus.IN_REVIEW:
                raise self._reject(
                    RejectionReason.NOT_IN_REVIEW,
                    f"candidate {candidate_id!r} is not in review "
                    f"(status={candidate.status.value})",
                    candidate,
                    actor,
                )

            # Release-number integrity: a label already bound through a
            # release cannot be rebound to a different digest.
            existing_release = self._releases.get(candidate.label)
            if (
                existing_release is not None
                and existing_release.digest != candidate.digest
            ):
                raise self._reject(
                    RejectionReason.LABEL_BOUND_TO_OTHER_DIGEST,
                    f"release number {candidate.label!r} is already bound "
                    f"to {existing_release.digest!r}",
                    candidate,
                    actor,
                )

            approval_ids = self._approval_by_digest.get(candidate.digest, [])
            if not approval_ids:
                raise self._reject(
                    RejectionReason.NO_APPROVAL,
                    f"no approval recorded for digest {candidate.digest!r}",
                    candidate,
                    actor,
                )

            valid = self._valid_approval_for(candidate.digest)
            if valid is None:
                # Approvals exist but none authorizes this content.
                reason = (
                    RejectionReason.INCOMPLETE_EVIDENCE
                    if self._unauthorized_approval_for(candidate.digest)
                    else RejectionReason.NO_APPROVAL
                )
                raise self._reject(
                    reason,
                    f"no valid approval for digest {candidate.digest!r}: "
                    "evidence chain incomplete or authority invalid",
                    candidate,
                    actor,
                )

            # Idempotent re-delivery: same digest already published under
            # this label is not a new release.
            if (
                existing_release is not None
                and existing_release.digest == candidate.digest
            ):
                return self._to_release(existing_release)

            self._emit(
                "PROMOTED",
                {
                    "candidate_id": candidate_id,
                    "label": candidate.label,
                    "digest": candidate.digest,
                    "approval_id": valid.approval_id,
                    "authority": valid.authority,
                    "actor": actor,
                    "at": self._now(),
                },
            )
            return self._to_release(self._releases[candidate.label])

    # ------------------------------------------------------------------
    # Channel receipts
    # ------------------------------------------------------------------
    def process_receipt(
        self,
        receipt_id: str,
        digest: str,
        channel: str,
        at: str | None = None,
    ) -> Receipt:
        """Process an asynchronous channel confirmation receipt.

        Receipts are confirmations, never commands.  A receipt that does not
        match the currently published digest is classified ``STALE`` (or
        ``UNKNOWN``) and is journaled without touching channel state, so a
        late old receipt cannot downgrade an official release.  Duplicate
        receipts are journaled as duplicates.
        """
        with self._lock:
            if receipt_id in self._receipts:
                existing = self._receipts[receipt_id]
                at = at or self._now()
                self._emit(
                    "RECEIPT_PROCESSED",
                    {
                        "receipt_id": receipt_id,
                        "digest": existing.digest,
                        "channel": existing.channel,
                        "at": at,
                        "outcome": ReceiptOutcome.DUPLICATE.value,
                        "late": False,
                    },
                )
                return Receipt(
                    receipt_id=receipt_id,
                    digest=existing.digest,
                    channel=existing.channel,
                    at=at,
                    outcome=ReceiptOutcome.DUPLICATE,
                )

            at = at or self._now()
            late = False
            if self._active_digest is None:
                outcome = ReceiptOutcome.STALE
                late = True
            elif digest == self._active_digest:
                outcome = ReceiptOutcome.CONFIRMED
            elif digest in self._digest_index:
                outcome = ReceiptOutcome.STALE
                late = True
            else:
                outcome = ReceiptOutcome.UNKNOWN
                late = True

            self._emit(
                "RECEIPT_PROCESSED",
                {
                    "receipt_id": receipt_id,
                    "digest": digest,
                    "channel": channel,
                    "at": at,
                    "outcome": outcome.value,
                    "late": late,
                },
            )
            return self._receipts[receipt_id]

    # ------------------------------------------------------------------
    # Rollback / return
    # ------------------------------------------------------------------
    def rollback(self, label: str, actor: str) -> Release:
        """Roll back a published release.

        The release record is preserved with ``ROLLED_BACK`` status and its
        full history, so an approved release remains queryable after the
        drill.  The official channel pointer is cleared; a late receipt
        still cannot republish anything.
        """
        with self._lock:
            release = self._releases.get(label)
            if release is None:
                raise StateError(f"no release with label {label!r}")
            if release.status is not ReleaseStatus.PUBLISHED:
                raise StateError(
                    f"release {label!r} is not published "
                    f"(status={release.status.value})"
                )
            self._emit(
                "ROLLED_BACK",
                {
                    "label": label,
                    "digest": release.digest,
                    "candidate_id": release.candidate_id,
                    "actor": actor,
                    "at": self._now(),
                },
            )
            return self._to_release(self._releases[label])

    def return_candidate(self, candidate_id: str, actor: str) -> CandidateView:
        """Send an in-review candidate back out of the promotion flow."""
        with self._lock:
            candidate = self._candidates.get(candidate_id)
            if candidate is None:
                raise UnknownCandidateError(f"unknown candidate {candidate_id!r}")
            if candidate.status is not CandidateStatus.IN_REVIEW:
                raise StateError(
                    f"candidate {candidate_id!r} cannot be returned from "
                    f"status {candidate.status.value}"
                )
            self._emit(
                "CANDIDATE_RETURNED",
                {
                    "candidate_id": candidate_id,
                    "label": candidate.label,
                    "digest": candidate.digest,
                    "actor": actor,
                    "at": self._now(),
                },
            )
            return self._to_candidate(self._candidates[candidate_id])

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    @staticmethod
    def _to_release(release: _ReleaseState) -> Release:
        return Release(
            label=release.label,
            digest=release.digest,
            status=release.status,
            promoted_at=release.promoted_at,
            promoted_by=release.promoted_by,
            rolled_back_at=release.rolled_back_at,
            rolled_back_by=release.rolled_back_by,
            history=tuple(release.history),
        )

    @staticmethod
    def _to_candidate(candidate: _Candidate) -> CandidateView:
        return CandidateView(
            candidate_id=candidate.candidate_id,
            label=candidate.label,
            digest=candidate.digest,
            status=candidate.status,
            registered_at=candidate.registered_at,
            replaced_by=candidate.replaced_by,
        )

    def get_candidate(self, candidate_id: str) -> CandidateView:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
            if candidate is None:
                raise UnknownCandidateError(f"unknown candidate {candidate_id!r}")
            return self._to_candidate(candidate)

    def get_candidate_by_digest(self, digest: str) -> CandidateView:
        with self._lock:
            candidates_for_digest = self._digest_index.get(digest)
            if not candidates_for_digest:
                raise UnknownCandidateError(f"no candidate with digest {digest!r}")
            return self._to_candidate(self._candidates[candidates_for_digest[0]])

    def get_candidates_by_digest(self, digest: str) -> tuple[CandidateView, ...]:
        """Every candidate carrying this content identity (any label)."""
        with self._lock:
            return tuple(
                self._to_candidate(self._candidates[candidate_id])
                for candidate_id in self._digest_index.get(digest, [])
            )

    def list_candidates(
        self, status: CandidateStatus | None = None
    ) -> tuple[CandidateView, ...]:
        """List candidates, optionally filtered by lifecycle status."""
        with self._lock:
            return tuple(
                self._to_candidate(candidate)
                for candidate in self._candidates.values()
                if status is None or candidate.status is status
            )

    def get_active_release(self) -> Release | None:
        """The release currently published on the official channel, if any."""
        with self._lock:
            if self._active_digest is None:
                return None
            for release in self._releases.values():
                if (
                    release.digest == self._active_digest
                    and release.status is ReleaseStatus.PUBLISHED
                ):
                    return self._to_release(release)
            return None  # pragma: no cover - defensive

    def get_release(self, label: str) -> Release:
        """Look up a release by its release number (even after rollback)."""
        with self._lock:
            release = self._releases.get(label)
            if release is None:
                raise StateError(f"no release with label {label!r}")
            return self._to_release(release)

    def list_releases(self, status: ReleaseStatus | None = None) -> tuple[Release, ...]:
        with self._lock:
            return tuple(
                self._to_release(release)
                for release in self._releases.values()
                if status is None or release.status is status
            )

    def get_approvals_for_digest(self, digest: str) -> tuple[Approval, ...]:
        with self._lock:
            return tuple(
                self._approvals[approval_id]
                for approval_id in self._approval_by_digest.get(digest, [])
            )

    def get_receipts(self) -> tuple[Receipt, ...]:
        """All receipt entries in processing order, duplicates included."""
        with self._lock:
            return tuple(self._receipt_entries)

    def get_rejected_promotions(self) -> tuple[RejectedPromotion, ...]:
        """Every refused promotion attempt with its reason and event seq."""
        with self._lock:
            return tuple(self._rejected)

    def get_rejected_approvals(self) -> tuple[dict[str, Any], ...]:
        """Every refused approval attempt (e.g. unauthorized authority)."""
        with self._lock:
            return tuple(self._rejected_approvals)

    def audit_events(self) -> tuple[AuditEvent, ...]:
        """The full append-only journal in order."""
        with self._lock:
            return self._journal.events

    def stats(self) -> dict[str, int]:
        """Counters used to verify the drills' invariants."""
        with self._lock:
            stats = dict(self._counters)
            stats["erroneous_promotions"] = self._count_erroneous_promotions()
            return stats

    def _count_erroneous_promotions(self) -> int:
        """A promotion is erroneous iff no valid approval existed for the
        promoted digest at its point in history.  Replay order makes this
        check exact; under the enforced invariants it is always zero."""
        count = 0
        known_approvals: dict[str, list[Approval]] = {}
        for event in self._journal.events:
            if event.event_type == "APPROVAL_RECORDED":
                approval = Approval(
                    approval_id=event.payload["approval_id"],
                    digest=event.payload["digest"],
                    authority=event.payload["authority"],
                    at=event.payload["at"],
                    evidence=frozenset(event.payload["evidence"]),
                    duplicate=event.payload["duplicate"],
                    superseded_by=event.payload.get("superseded_by"),
                )
                known_approvals.setdefault(approval.digest, []).append(approval)
            elif event.event_type == "PROMOTED":
                digest = event.payload["digest"]
                authority = event.payload["authority"]
                if authority not in self._authorities:
                    count += 1
                    continue
                valid = any(
                    self._required_evidence.issubset(approval.evidence)
                    for approval in known_approvals.get(digest, [])
                )
                if not valid:
                    count += 1
        return count

    def trace_release(self, label: str) -> dict[str, Any]:
        """Trace a release number back to content identity and full lineage.

        Returns the release binding, every approval recorded for the bound
        digest (with validity classification and source authority), all
        channel receipts touching that digest, and the ordered journal
        events.  This is the acceptance record: from a release number one
        can recover the real content identity, each approval's valid
        source, and the effect of late receipts and duplicate sign-offs.
        """
        with self._lock:
            release = self._releases.get(label)
            if release is None:
                raise StateError(f"no release with label {label!r}")
            approvals = []
            for approval_id in self._approval_by_digest.get(release.digest, []):
                approval = self._approvals[approval_id]
                approvals.append(
                    {
                        "approval_id": approval.approval_id,
                        "authority": approval.authority,
                        "authority_registered": (
                            approval.authority in self._authorities
                        ),
                        "at": approval.at,
                        "evidence": sorted(approval.evidence),
                        "evidence_complete": self._required_evidence.issubset(
                            approval.evidence
                        ),
                        "duplicate": approval.duplicate,
                        "superseded_by": approval.superseded_by,
                        "valid": (
                            approval.authority in self._authorities
                            and self._required_evidence.issubset(approval.evidence)
                        ),
                    }
                )
            receipts = [
                {
                    "receipt_id": receipt.receipt_id,
                    "channel": receipt.channel,
                    "at": receipt.at,
                    "outcome": receipt.outcome.value,
                }
                for receipt in self._receipt_entries
                if receipt.digest == release.digest
            ]
            lineage = [
                {
                    "seq": event.seq,
                    "at": event.at,
                    "event_type": event.event_type,
                    "payload": event.payload,
                }
                for event in self._journal.events
                if event.payload.get("label") == label
                or event.payload.get("digest") == release.digest
            ]
            return {
                "label": label,
                "digest": release.digest,
                "status": release.status.value,
                "promoted_at": release.promoted_at,
                "promoted_by": release.promoted_by,
                "rolled_back_at": release.rolled_back_at,
                "rolled_back_by": release.rolled_back_by,
                "approvals": approvals,
                "receipts": receipts,
                "lineage": lineage,
            }
