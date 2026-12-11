"""Runnable audit demo: ``python -m release_ledger``.

Reproduces the narrative from the acceptance criteria and prints the
audit record: two builds of one candidate version, approval validity,
a late stale receipt, a duplicate sign-off, promotion/rollback and the
final counters proving zero erroneous promotions.
"""

from __future__ import annotations

import contextlib

from release_ledger import (
    CandidateStatus,
    ReceiptOutcome,
    ReleaseLedger,
    ReleaseStatus,
    content_digest,
)
from release_ledger.ledger import DEFAULT_REQUIRED_EVIDENCE

FULL_EVIDENCE = set(DEFAULT_REQUIRED_EVIDENCE)
PARTIAL_EVIDENCE = {"provenance", "test_report"}


def run() -> dict:
    ledger = ReleaseLedger()
    ledger.register_authority("release-board")
    ledger.register_authority("emergency-board")

    label = "3.3.0"
    digest_1 = content_digest(b"first build contents")
    digest_2 = content_digest(b"second build contents")
    build_1 = ledger.register_candidate(label, digest_1)
    build_2 = ledger.register_candidate(label, digest_2)

    ledger.record_approval(digest_1, "release-board", PARTIAL_EVIDENCE)
    ledger.record_approval(digest_2, "release-board", FULL_EVIDENCE)
    # A well-formed sign-off from an unregistered authority: refused and
    # journaled separately as an authorization failure.
    with contextlib.suppress(Exception):
        ledger.record_approval(digest_2, "forged-board", FULL_EVIDENCE)

    rejection = None
    try:
        ledger.promote(build_1, "operator")
    except Exception as exc:
        rejection = exc

    release = ledger.promote(build_2, "operator")
    ledger.process_receipt("rcpt-ok", digest_2, "pypi")
    late = ledger.process_receipt("rcpt-late", digest_1, "pypi")
    ledger.record_approval(digest_2, "emergency-board", FULL_EVIDENCE)
    ledger.rollback(label, "incident-commander")

    return {
        "ledger": ledger,
        "label": label,
        "digest_1": digest_1,
        "digest_2": digest_2,
        "build_1": build_1,
        "build_2": build_2,
        "rejection": rejection,
        "release": release,
        "late_receipt": late,
    }


def main() -> None:
    result = run()
    ledger: ReleaseLedger = result["ledger"]

    print("=== Release promotion audit record ===")
    print(f"release number      : {result['label']}")
    print(f"build 1 digest      : {result['digest_1']}")
    print(f"build 2 digest      : {result['digest_2']}")
    print(
        "build 1 final state :",
        ledger.get_candidate(result["build_1"]).status.value,
    )
    print(
        "build 2 final state :",
        ledger.get_candidate(result["build_2"]).status.value,
    )
    print("build-1 rejection   :", result["rejection"].reason.value)
    print("late receipt outcome:", result["late_receipt"].outcome.value)
    release = ledger.get_release(result["label"])
    print("release final state :", release.status.value)
    print("release history seq :", list(release.history))
    print()
    print("=== trace_release ===")
    trace = ledger.trace_release(result["label"])
    for approval in trace["approvals"]:
        print(
            f"approval {approval['approval_id']} by {approval['authority']} "
            f"valid={approval['valid']} duplicate={approval['duplicate']}"
        )
    for receipt in trace["receipts"]:
        print(f"receipt {receipt['receipt_id']} -> {receipt['outcome']}")
    print()
    print("=== rejected approvals (authorization failures) ===")
    for entry in ledger.get_rejected_approvals():
        print(
            f"{entry['approval_id']} authority={entry['authority']} "
            f"reason={entry['reason']}"
        )
    print()
    print("=== counters ===")
    for name, value in sorted(ledger.stats().items()):
        print(f"{name:24}: {value}")
    print()
    print("=== journal ===")
    for event in ledger.audit_events():
        print(f"{event.seq:3} {event.event_type}")

    assert ledger.stats()["erroneous_promotions"] == 0
    assert ledger.stats()["rejected_approvals"] == 1
    assert release.status is ReleaseStatus.ROLLED_BACK
    assert result["late_receipt"].outcome is ReceiptOutcome.STALE
    assert ledger.get_candidate(result["build_1"]).status is CandidateStatus.REPLACED


if __name__ == "__main__":
    main()
