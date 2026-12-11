"""Channel receipts and rollback semantics."""

from __future__ import annotations

import pytest
from release_ledger_support import FULL_EVIDENCE

from release_ledger import (
    ReceiptOutcome,
    ReleaseStatus,
    content_digest,
)
from release_ledger.ledger import StateError
from release_ledger.model import CandidateStatus


def _publish(ledger, authority, label="8.0.0", payload=b"published bytes"):
    digest = content_digest(payload)
    candidate = ledger.register_candidate(label, digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)
    ledger.promote(candidate, "operator")
    return digest, candidate


def test_normal_receipt_confirms_active_release(ledger, authority):
    digest, _ = _publish(ledger, authority)
    receipt = ledger.process_receipt("rcpt-1", digest, "pypi")
    assert receipt.outcome is ReceiptOutcome.CONFIRMED
    # A confirmation never changes the published binding.
    assert ledger.get_active_release().digest == digest


def test_late_receipt_for_old_content_is_stale_and_does_not_downgrade(
    ledger, authority
):
    digest, _ = _publish(ledger, authority, label="9.0.0", payload=b"new")
    old_digest = content_digest(b"older build that was never published")
    ledger.register_candidate("9.0.0-old", old_digest)

    receipt = ledger.process_receipt("rcpt-late", old_digest, "pypi")

    assert receipt.outcome is ReceiptOutcome.STALE
    assert ledger.get_active_release().digest == digest
    assert ledger.stats()["late_receipts"] == 1


def test_unknown_digest_receipt_is_unknown_but_journaled(ledger):
    # No release at all: a late receipt cannot publish or downgrade anything.
    receipt = ledger.process_receipt("rcpt-x", "sha256:unknown", "pypi")
    assert receipt.outcome in (
        ReceiptOutcome.UNKNOWN,
        ReceiptOutcome.STALE,
    )
    assert ledger.get_active_release() is None
    assert len(ledger.get_receipts()) == 1


def test_duplicate_receipt_is_separately_recorded(ledger, authority):
    digest, _ = _publish(ledger, authority)
    first = ledger.process_receipt("rcpt-dup", digest, "pypi")
    second = ledger.process_receipt("rcpt-dup", digest, "pypi")
    assert first.outcome is ReceiptOutcome.CONFIRMED
    assert second.outcome is ReceiptOutcome.DUPLICATE
    assert ledger.stats()["duplicate_receipts"] == 1


def test_receipt_after_rollback_cannot_republish(ledger, authority):
    digest, _ = _publish(ledger, authority, label="10.0.0")
    ledger.rollback("10.0.0", "incident-commander")

    receipt = ledger.process_receipt("rcpt-after-rb", digest, "pypi")
    assert receipt.outcome is ReceiptOutcome.STALE
    assert ledger.get_active_release() is None


def test_rollback_keeps_approved_release_queryable(ledger, authority):
    digest, candidate = _publish(ledger, authority, label="11.0.0")
    ledger.rollback("11.0.0", "incident-commander")

    release = ledger.get_release("11.0.0")
    assert release.status is ReleaseStatus.ROLLED_BACK
    assert release.digest == digest
    assert release.rolled_back_by == "incident-commander"
    # Promotion and rollback are both in the permanent history.
    assert len(release.history) == 2
    assert ledger.get_candidate(candidate).status is CandidateStatus.RETURNED
    # Rolled-back releases are listed separately from active ones.
    assert ledger.list_releases(ReleaseStatus.PUBLISHED) == ()
    rolled_back = ledger.list_releases(ReleaseStatus.ROLLED_BACK)
    assert len(rolled_back) == 1
    assert ledger.stats()["rollbacks"] == 1


def test_cannot_roll_back_twice(ledger, authority):
    _publish(ledger, authority, label="12.0.0")
    ledger.rollback("12.0.0", "incident-commander")
    with pytest.raises(StateError):
        ledger.rollback("12.0.0", "incident-commander")
    assert ledger.stats()["rollbacks"] == 1
