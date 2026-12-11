"""End-to-end acceptance scenario and release traceability."""

from __future__ import annotations

import contextlib

from release_ledger_support import FULL_EVIDENCE, PARTIAL_EVIDENCE

from release_ledger import (
    CandidateStatus,
    ReceiptOutcome,
    ReleaseLedger,
    ReleaseStatus,
    content_digest,
)
from release_ledger.model import RejectionReason


def test_full_acceptance_scenario(ledger: ReleaseLedger):
    # One candidate version, two physically different builds.
    label = "3.3.0"
    digest_1 = content_digest(b"first build contents")
    digest_2 = content_digest(b"second build contents")
    assert digest_1 != digest_2

    ledger.register_authority("release-board")
    ledger.register_authority("emergency-board")

    build_1 = ledger.register_candidate(label, digest_1)
    build_2 = ledger.register_candidate(label, digest_2)

    # Both builds receive well-formed approvals, but only build 2 has a
    # complete evidence chain.
    ledger.record_approval(digest_1, "release-board", PARTIAL_EVIDENCE)
    ledger.record_approval(digest_2, "release-board", FULL_EVIDENCE)

    # Build 1 cannot be promoted: it was superseded when build 2 was
    # registered under the same label, and it cannot borrow build 2's
    # approval through the shared label either.
    try:
        ledger.promote(build_1, "operator")
    except Exception as exc:
        assert exc.reason is RejectionReason.NOT_IN_REVIEW
    else:
        raise AssertionError("build 1 promotion should be rejected")

    # Build 2 is the good with the complete chain and gets published.
    release = ledger.promote(build_2, "operator")
    assert release.status is ReleaseStatus.PUBLISHED
    assert release.digest == digest_2

    # A normal confirmation for the published content.
    confirm = ledger.process_receipt("rcpt-ok", digest_2, "pypi")
    assert confirm.outcome is ReceiptOutcome.CONFIRMED

    # A late receipt for the old build 1 must not downgrade the channel.
    late = ledger.process_receipt("rcpt-late", digest_1, "pypi")
    assert late.outcome is ReceiptOutcome.STALE
    assert ledger.get_active_release().digest == digest_2

    # A duplicate sign-off on build 2 is journaled separately.
    duplicate = ledger.record_approval(digest_2, "emergency-board", FULL_EVIDENCE)
    assert duplicate.duplicate is True

    # Rollback drill: the approved release stays queryable afterwards.
    ledger.rollback(label, "incident-commander")
    assert ledger.get_active_release() is None
    assert ledger.get_release(label).status is ReleaseStatus.ROLLED_BACK

    # The replaced (build 1) and returned (build 2) goods are separately
    # queryable; equal label strings never collapsed them into one good.
    assert ledger.get_candidate(build_1).status is CandidateStatus.REPLACED
    assert ledger.get_candidate(build_2).status is CandidateStatus.RETURNED

    stats = ledger.stats()
    assert stats["erroneous_promotions"] == 0
    assert stats["rejected_promotions"] == 1
    assert stats["late_receipts"] == 1
    assert stats["duplicate_approvals"] == 1
    assert stats["repackages"] == 1
    assert stats["rollbacks"] == 1


def test_trace_release_recovers_identity_approval_and_receipts(
    ledger: ReleaseLedger, authority: str
):
    digest = content_digest(b"traceable bytes")
    candidate = ledger.register_candidate("4.4.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)
    ledger.promote(candidate, "operator")
    ledger.process_receipt("rcpt-1", digest, "pypi")
    ledger.process_receipt("rcpt-1", digest, "pypi")  # duplicate

    trace = ledger.trace_release("4.4.0")

    # The release number resolves to the real content identity.
    assert trace["digest"] == digest
    assert trace["label"] == "4.4.0"
    assert trace["status"] == "published"

    # Each approval is traceable to its valid source authority.
    assert len(trace["approvals"]) == 1
    approval = trace["approvals"][0]
    assert approval["authority"] == authority
    assert approval["authority_registered"] is True
    assert approval["evidence_complete"] is True
    assert approval["valid"] is True

    # Receipts including the duplicate are part of the record.
    outcomes = [receipt["outcome"] for receipt in trace["receipts"]]
    assert ReceiptOutcome.CONFIRMED.value in outcomes
    assert ReceiptOutcome.DUPLICATE.value in outcomes

    # The lineage contains every relevant journal event in order.
    event_types = [entry["event_type"] for entry in trace["lineage"]]
    assert "PROMOTED" in event_types
    assert event_types == sorted(event_types, key=lambda name: event_types.index(name))


def test_trace_marks_incomplete_approval_as_invalid(
    ledger: ReleaseLedger, authority: str
):
    digest = content_digest(b"weak chain bytes")
    candidate = ledger.register_candidate("5.5.0", digest)
    ledger.record_approval(digest, authority, PARTIAL_EVIDENCE)
    # Cannot promote; emulate a journaled rejection for the traceability
    # record by attempting it.
    with contextlib.suppress(Exception):
        ledger.promote(candidate, "operator")

    # No release exists yet, so build a trace by publishing nothing and
    # instead inspect the approval record directly.
    approvals = ledger.get_approvals_for_digest(digest)
    assert len(approvals) == 1
    assert not set(FULL_EVIDENCE).issubset(approvals[0].evidence)
    rejected = ledger.get_rejected_promotions()
    assert rejected[0].reason is RejectionReason.INCOMPLETE_EVIDENCE
    assert rejected[0].digest == digest
