"""Approval validity and promotion rules."""

from __future__ import annotations

import pytest
from release_ledger_support import FULL_EVIDENCE, PARTIAL_EVIDENCE

from release_ledger import (
    CandidateStatus,
    ReleaseStatus,
    content_digest,
)
from release_ledger.ledger import (
    PromotionRejectedError,
    UnknownCandidateError,
)
from release_ledger.model import RejectionReason


def _register_two_builds(ledger):
    """Two different builds carrying the same version label."""
    digest_a = content_digest(b"build A bytes")
    digest_b = content_digest(b"build B bytes")
    candidate_a = ledger.register_candidate("2.0.0", digest_a)
    candidate_b = ledger.register_candidate("2.0.0", digest_b)
    return digest_a, digest_b, candidate_a, candidate_b


def test_approval_is_bound_to_digest_and_cannot_be_reused(ledger, authority):
    digest_a, _digest_b, _candidate_a, candidate_b = _register_two_builds(ledger)
    # Build A gets a well-formed, complete approval.
    ledger.record_approval(digest_a, authority, FULL_EVIDENCE)

    # Build B must not inherit build A's approval merely by sharing a label.
    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote(candidate_b, "operator")
    assert exc.value.reason is RejectionReason.NO_APPROVAL
    assert ledger.get_active_release() is None
    assert ledger.stats()["rejected_promotions"] == 1
    assert ledger.stats()["erroneous_promotions"] == 0


def test_incomplete_evidence_on_otherwise_approved_in_review_build(ledger, authority):
    # Single build (no repackage), so it stays IN_REVIEW and the rejection
    # reason is specifically the broken evidence chain.
    digest = content_digest(b"single weak build")
    candidate = ledger.register_candidate("2.5.0", digest)
    ledger.record_approval(digest, authority, PARTIAL_EVIDENCE)

    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote(candidate, "operator")
    assert exc.value.reason is RejectionReason.INCOMPLETE_EVIDENCE
    assert ledger.get_candidate(candidate).status is CandidateStatus.IN_REVIEW
    assert ledger.stats()["erroneous_promotions"] == 0


def test_promotion_requires_complete_evidence_chain(ledger, authority):
    digest = content_digest(b"some bytes")
    candidate = ledger.register_candidate("3.1.0", digest)
    ledger.record_approval(digest, authority, PARTIAL_EVIDENCE)

    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote(candidate, "operator")
    assert exc.value.reason is RejectionReason.INCOMPLETE_EVIDENCE
    # The well-formed but insufficient approval stays queryable, flagged
    # invalid rather than silently authorizing.
    approvals = ledger.get_approvals_for_digest(digest)
    assert len(approvals) == 1
    assert ledger.stats()["erroneous_promotions"] == 0


def test_unregistered_authority_cannot_record_approval(ledger):
    digest = content_digest(b"some bytes")
    ledger.register_candidate("3.1.0", digest)
    with pytest.raises(Exception):  # noqa: B017 - ledger rule error
        ledger.record_approval(digest, "imposter", FULL_EVIDENCE)
    assert ledger.get_approvals_for_digest(digest) == ()
    # The authorization failure is separately journaled and counted, even
    # though it never entered the approval set.
    rejected = ledger.get_rejected_approvals()
    assert len(rejected) == 1
    assert rejected[0]["reason"] == "unauthorized_authority"
    assert rejected[0]["authority"] == "imposter"
    assert rejected[0]["digest"] == digest
    assert ledger.stats()["rejected_approvals"] == 1
    assert ledger.stats()["erroneous_promotions"] == 0


def test_successful_promotion_publishes_exact_content(ledger, authority):
    digest = content_digest(b"release bytes")
    candidate = ledger.register_candidate("4.0.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)

    release = ledger.promote(candidate, "operator")

    assert release.status is ReleaseStatus.PUBLISHED
    assert release.digest == digest
    active = ledger.get_active_release()
    assert active is not None
    assert active.label == "4.0.0"
    assert active.digest == digest
    assert ledger.get_candidate(candidate).status is CandidateStatus.PROMOTED
    assert ledger.stats()["erroneous_promotions"] == 0


def test_duplicate_signoff_is_flagged_not_counted_as_authority(
    ledger, authority, other_authority
):
    digest = content_digest(b"twice approved bytes")
    candidate = ledger.register_candidate("5.0.0", digest)
    first = ledger.record_approval(digest, authority, FULL_EVIDENCE)
    second = ledger.record_approval(digest, other_authority, FULL_EVIDENCE)

    assert first.duplicate is False
    assert second.duplicate is True
    assert second.superseded_by == first.approval_id
    assert ledger.stats()["duplicate_approvals"] == 1
    # One valid approval is enough; the duplicate neither helps nor blocks.
    release = ledger.promote(candidate, "operator")
    assert release.status is ReleaseStatus.PUBLISHED


def test_approval_against_unknown_digest_is_rejected(ledger, authority):
    with pytest.raises(UnknownCandidateError):
        ledger.record_approval("sha256:deadbeef", authority, FULL_EVIDENCE)
    rejected = ledger.get_rejected_approvals()
    assert len(rejected) == 1
    assert rejected[0]["reason"] == "unknown_digest"
    assert ledger.stats()["rejected_approvals"] == 1


def test_returned_candidate_cannot_be_promoted(ledger, authority):
    digest = content_digest(b"returned bytes")
    candidate = ledger.register_candidate("6.0.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)
    ledger.return_candidate(candidate, "reviewer")

    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote(candidate, "operator")
    assert exc.value.reason is RejectionReason.RETURNED_CANDIDATE
    assert ledger.stats()["erroneous_promotions"] == 0


def test_rejected_promotion_mutates_nothing(ledger, authority):
    digest_a, _digest_b, _, candidate_b = _register_two_builds(ledger)
    ledger.record_approval(digest_a, authority, FULL_EVIDENCE)

    with pytest.raises(PromotionRejectedError):
        ledger.promote(candidate_b, "operator")

    # Candidate B is still in review, nothing was published.
    assert ledger.get_candidate(candidate_b).status is (CandidateStatus.IN_REVIEW)
    assert ledger.get_active_release() is None


def test_promote_unknown_candidate_is_recorded_as_rejection(ledger):
    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote("cand-does-not-exist", "operator")
    assert exc.value.reason is RejectionReason.UNKNOWN_CANDIDATE
    rejected = ledger.get_rejected_promotions()
    assert len(rejected) == 1
    assert rejected[0].reason is RejectionReason.UNKNOWN_CANDIDATE


def test_double_promotion_is_linearized_not_duplicated(ledger, authority):
    digest = content_digest(b"once only")
    candidate = ledger.register_candidate("7.0.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)
    first = ledger.promote(candidate, "operator")
    # The candidate is no longer in review; a second attempt is refused.
    with pytest.raises(PromotionRejectedError) as exc:
        ledger.promote(candidate, "operator")
    assert exc.value.reason is RejectionReason.NOT_IN_REVIEW
    assert len(ledger.list_releases()) == 1
    assert first.digest == digest
