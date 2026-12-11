"""Journal persistence and replay equivalence."""

from __future__ import annotations

import contextlib
import json

from release_ledger_support import FULL_EVIDENCE

from release_ledger import (
    CandidateStatus,
    ReleaseLedger,
    ReleaseStatus,
    content_digest,
)


def _exercise(ledger: ReleaseLedger) -> tuple[str, str, str]:
    ledger.register_authority("release-board")
    digest_a = content_digest(b"replay build A")
    digest_b = content_digest(b"replay build B")
    candidate_a = ledger.register_candidate("1.0.0", digest_a)
    # Re-package: same label, different digest.
    candidate_b = ledger.register_candidate("1.0.0", digest_b)
    ledger.record_approval(digest_b, "release-board", FULL_EVIDENCE)
    # Duplicate sign-off.
    ledger.record_approval(digest_b, "release-board", FULL_EVIDENCE)
    # An authorization failure, separately journaled.
    with contextlib.suppress(Exception):
        ledger.record_approval(digest_b, "imposter-board", FULL_EVIDENCE)
    ledger.promote(candidate_b, "operator")
    # Normal then stale (late) receipts.
    ledger.process_receipt("rcpt-ok", digest_b, "pypi")
    ledger.process_receipt("rcpt-late", digest_a, "pypi")
    ledger.rollback("1.0.0", "incident-commander")
    # A rejected promotion attempt on the returned candidate.
    with contextlib.suppress(Exception):
        ledger.promote(candidate_b, "operator")
    # Re-delivery of the still-in-review replaced build's content.
    ledger.register_candidate("1.0.0", digest_a)
    return digest_a, digest_b, candidate_a


def test_replay_reconstructs_identical_state(tmp_path):
    journal_path = tmp_path / "ledger.jsonl"
    original = ReleaseLedger(journal_path)
    digest_a, digest_b, candidate_a = _exercise(original)

    replayed = ReleaseLedger(journal_path)

    assert replayed.stats() == original.stats()
    assert replayed.stats()["erroneous_promotions"] == 0
    assert replayed.stats()["repackages"] == 1
    assert replayed.stats()["redeliveries"] == 1
    assert replayed.stats()["late_receipts"] == 1
    assert replayed.stats()["duplicate_approvals"] == 1
    assert replayed.stats()["rejected_approvals"] == 1
    assert replayed.get_rejected_approvals()[0]["reason"] == ("unauthorized_authority")
    assert replayed.stats()["rollbacks"] == 1

    assert replayed.get_candidate(candidate_a).status is (CandidateStatus.REPLACED)
    release = replayed.get_release("1.0.0")
    assert release.status is ReleaseStatus.ROLLED_BACK
    assert release.digest == digest_b
    assert replayed.get_active_release() is None

    # Approvals remain content-scoped after replay.
    approvals = replayed.get_approvals_for_digest(digest_b)
    assert len(approvals) == 2
    assert approvals[1].duplicate is True
    assert replayed.get_approvals_for_digest(digest_a) == ()

    assert len(replayed.get_rejected_promotions()) == 1
    # The journal itself is byte-for-byte identical in event count.
    assert len(replayed.audit_events()) == len(original.audit_events())


def test_journal_is_append_only_jsonl(tmp_path):
    journal_path = tmp_path / "ledger.jsonl"
    ledger = ReleaseLedger(journal_path)
    ledger.register_authority("release-board")
    digest = content_digest(b"persisted bytes")
    candidate = ledger.register_candidate("2.1.0", digest)
    ledger.record_approval(digest, "release-board", FULL_EVIDENCE)
    ledger.promote(candidate, "operator")

    lines = journal_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4  # authority, candidate, approval, promotion
    records = [json.loads(line) for line in lines]
    for record in records:
        assert {"seq", "at", "event_type", "payload"} <= record.keys()
    seq_values = [record["seq"] for record in records]
    assert seq_values == list(range(4))
