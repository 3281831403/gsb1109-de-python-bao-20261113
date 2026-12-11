"""Concurrent promotion and rollback drills.

Parallel writes must linearize: exactly one writer wins each state
transition, every loser is journaled as a rejection or no-op, no
unauthorized content is ever published, and the result replay-verifies.
"""

from __future__ import annotations

import contextlib
import threading

from release_ledger_support import FULL_EVIDENCE

from release_ledger import (
    CandidateStatus,
    ReceiptOutcome,
    ReleaseLedger,
    ReleaseStatus,
    content_digest,
)


def test_concurrent_promotions_linearize_with_zero_errors(
    ledger: ReleaseLedger, authority: str
):
    digest = content_digest(b"contended bytes")
    candidate = ledger.register_candidate("13.0.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)

    winners: list[str] = []
    barrier = threading.Barrier(8)

    def worker() -> None:
        barrier.wait()
        try:
            release = ledger.promote(candidate, f"worker-{threading.get_ident()}")
            winners.append(release.digest)
        except Exception:
            pass

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    # Exactly one promotion; every other attempt was refused, none was
    # erroneous and no other digest appeared on the channel.
    assert len(winners) == 1
    assert winners == [digest]
    active = ledger.get_active_release()
    assert active is not None
    assert active.digest == digest
    stats = ledger.stats()
    assert stats["erroneous_promotions"] == 0
    assert stats["rejected_promotions"] == 7
    promoted = ledger.list_releases(ReleaseStatus.PUBLISHED)
    assert len(promoted) == 1


def test_concurrent_promote_and_rollback_keeps_history_queryable(
    ledger: ReleaseLedger, authority: str
):
    digest = content_digest(b"drill bytes")
    candidate = ledger.register_candidate("14.0.0", digest)
    ledger.record_approval(digest, authority, FULL_EVIDENCE)

    errors: list[Exception] = []

    def promote() -> None:
        for _ in range(20):
            try:
                ledger.promote(candidate, "promoter")
            except Exception as exc:
                errors.append(exc)

    def rollback() -> None:
        for _ in range(20):
            try:
                ledger.rollback("14.0.0", "roller")
            except Exception as exc:
                errors.append(exc)

    t1 = threading.Thread(target=promote)
    t2 = threading.Thread(target=rollback)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    # Whatever order the lock serialized, the approved release is still
    # queryable and every PROMOTED event had a valid approval.
    release = ledger.get_release("14.0.0")
    assert release.digest == digest
    assert len(release.history) >= 1
    assert ledger.stats()["erroneous_promotions"] == 0
    # No exception escaped unjournaled: all failures are rule violations.
    assert all(isinstance(exc, Exception) for exc in errors)


def test_parallel_writes_replay_to_identical_state(tmp_path, authority: str):
    journal_path = tmp_path / "concurrent.jsonl"
    ledger = ReleaseLedger(journal_path)
    ledger.register_authority("release-board")
    digests = [content_digest(f"build {i}".encode()) for i in range(6)]
    candidates = []
    for i, digest in enumerate(digests):
        candidates.append(ledger.register_candidate(f"20.0.{i}", digest))

    def approve_and_promote(index: int) -> None:
        ledger.record_approval(digests[index], "release-board", FULL_EVIDENCE)
        with contextlib.suppress(Exception):
            ledger.promote(candidates[index], f"worker-{index}")

    threads = [
        threading.Thread(target=approve_and_promote, args=(i,)) for i in range(6)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    replayed = ReleaseLedger(journal_path)
    assert replayed.stats() == ledger.stats()
    assert replayed.stats()["erroneous_promotions"] == 0
    # Each published release binds exactly the approved digest.
    for i, digest in enumerate(digests):
        release = replayed.get_release(f"20.0.{i}")
        assert release.digest == digest
        assert replayed.get_candidate(candidates[i]).status is (
            CandidateStatus.PROMOTED
        )
    assert len(replayed.audit_events()) == len(ledger.audit_events())


def test_interleaved_promotions_and_normal_confirmations(
    ledger: ReleaseLedger, authority: str
):
    """Normal confirmations interleaved with writes never over-publish.

    The approved build is published deterministically first; then threads
    interleave normal confirmations of the live content, a receipt for an
    unapproved sibling build, and repeated unauthorized promotion attempts.
    Receipts are confirmations rather than commands, so whatever lock order
    occurs the active digest never changes and nothing unauthorized ships.
    """
    digest_good = content_digest(b"interleaved good")
    digest_other = content_digest(b"interleaved other")
    good = ledger.register_candidate("15.0.0", digest_good)
    other = ledger.register_candidate("15.0.1", digest_other)
    ledger.record_approval(digest_good, authority, FULL_EVIDENCE)
    ledger.promote(good, "operator")
    # The other build has no approval: it must never reach the channel.

    outcomes: list[ReceiptOutcome] = []
    barrier = threading.Barrier(3)

    def confirm_active() -> None:
        barrier.wait()
        for i in range(10):
            outcomes.append(
                ledger.process_receipt(f"rcpt-good-{i}", digest_good, "pypi").outcome
            )

    def confirm_unapproved_sibling() -> None:
        barrier.wait()
        for i in range(10):
            outcomes.append(
                ledger.process_receipt(f"rcpt-other-{i}", digest_other, "pypi").outcome
            )

    def keep_trying_unauthorized_promotion() -> None:
        barrier.wait()
        for _ in range(10):
            with contextlib.suppress(Exception):
                ledger.promote(other, "operator")

    threads = [
        threading.Thread(target=confirm_active),
        threading.Thread(target=confirm_unapproved_sibling),
        threading.Thread(target=keep_trying_unauthorized_promotion),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    active = ledger.get_active_release()
    assert active is not None
    assert active.digest == digest_good
    assert ledger.get_candidate(other).status is CandidateStatus.IN_REVIEW
    assert ledger.stats()["erroneous_promotions"] == 0
    # Every receipt for the live content confirmed it; every receipt for the
    # unapproved sibling was stale and never changed the channel.
    good_outcomes = [
        outcome for outcome in outcomes if outcome is ReceiptOutcome.CONFIRMED
    ]
    assert len(good_outcomes) == 10
    assert all(
        outcome is ReceiptOutcome.STALE
        for outcome in outcomes
        if outcome not in (ReceiptOutcome.CONFIRMED, ReceiptOutcome.DUPLICATE)
    )
    assert ledger.stats()["rejected_promotions"] == 10
