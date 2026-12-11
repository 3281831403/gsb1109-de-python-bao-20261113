"""Content identity, redelivery and repackage rules."""

from __future__ import annotations

import pytest
from release_ledger_support import FULL_EVIDENCE

from release_ledger import CandidateStatus, ReleaseLedger, content_digest
from release_ledger.ledger import StateError


def test_digest_is_content_derived_and_stable() -> None:
    assert content_digest(b"build A") == content_digest(b"build A")
    assert content_digest(b"build A") != content_digest(b"build B")
    assert content_digest(b"build A").startswith("sha256:")


def test_same_label_different_digest_are_different_goods(
    ledger: ReleaseLedger,
) -> None:
    digest_a = content_digest(b"build A")
    digest_b = content_digest(b"build B")

    first = ledger.register_candidate("1.2.0", digest_a)
    second = ledger.register_candidate("1.2.0", digest_b)

    assert first != second
    old = ledger.get_candidate(first)
    new = ledger.get_candidate(second)
    assert old.status is CandidateStatus.REPLACED
    assert old.replaced_by == second
    assert new.status is CandidateStatus.IN_REVIEW
    # Both goods remain independently queryable; the label string is not
    # treated as identity.
    assert ledger.get_candidate_by_digest(digest_a).candidate_id == first
    assert ledger.get_candidate_by_digest(digest_b).candidate_id == second
    assert ledger.stats()["repackages"] == 1


def test_redelivery_same_content_is_idempotent_and_separately_journaled(
    ledger: ReleaseLedger,
) -> None:
    digest = content_digest(b"same bytes")
    first = ledger.register_candidate("1.2.0", digest)
    second = ledger.register_candidate("1.2.0", digest)

    assert first == second
    assert len(ledger.list_candidates()) == 1
    assert ledger.stats()["redeliveries"] == 1
    event_types = [event.event_type for event in ledger.audit_events()]
    assert event_types.count("CANDIDATE_REDELIVERED") == 1


def test_label_bound_by_a_release_cannot_be_rebound_to_new_content(
    ledger: ReleaseLedger, authority: str
) -> None:
    digest_a = content_digest(b"build A")
    candidate = ledger.register_candidate("1.2.0", digest_a)
    ledger.record_approval(digest_a, authority, FULL_EVIDENCE)
    ledger.promote(candidate, "operator")

    digest_b = content_digest(b"build B")
    with pytest.raises(StateError):
        ledger.register_candidate("1.2.0", digest_b)


def test_same_content_under_two_labels_keeps_both_candidates(
    ledger: ReleaseLedger, authority: str
) -> None:
    # Identical bytes published under two different release numbers: both
    # candidates must survive, and each release must roll back its own
    # candidate rather than a digest-index collision.
    digest = content_digest(b"identical payload")
    first = ledger.register_candidate("6.1.0", digest)
    second = ledger.register_candidate("6.2.0", digest)

    assert first != second
    by_digest = ledger.get_candidates_by_digest(digest)
    assert {view.candidate_id for view in by_digest} == {first, second}
    # The single-content lookup still resolves deterministically.
    assert ledger.get_candidate_by_digest(digest).candidate_id == first

    ledger.record_approval(digest, authority, FULL_EVIDENCE)
    ledger.promote(first, "operator")
    ledger.rollback("6.1.0", "operator")

    assert ledger.get_candidate(first).status is CandidateStatus.RETURNED
    # The second, never-promoted candidate is untouched.
    assert ledger.get_candidate(second).status is CandidateStatus.IN_REVIEW
    release = ledger.get_release("6.1.0")
    assert release.digest == digest
    assert release.status.value == "rolled_back"
    assert ledger.stats()["erroneous_promotions"] == 0
