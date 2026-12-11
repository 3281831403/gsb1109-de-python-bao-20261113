# Release Promotion Ledger

An auditable ledger for promoting build candidates to an official release
channel. It exists to make three things impossible to confuse:

1. **Content identity vs. a label string.** A good is identified by the
   SHA-256 of its bytes (`release_ledger.identity.content_digest`). Two
   builds carrying the same version label are different goods.
2. **An approval vs. the content it reviewed.** Every approval is bound to a
   digest. An approval for build A never authorizes build B, even when both
   are labeled with the same version.
3. **A receipt vs. a command.** Channel receipts are confirmations. A late
   receipt for stale content is journaled as `STALE` and can never downgrade
   or republish the official channel.

## Invariants and where they are enforced

| Invariant | Enforcement | Test |
| --- | --- | --- |
| Approval cannot be reused across same-label builds | `ReleaseLedger.promote` looks up approvals only for the candidate's own digest | `test_approval_is_bound_to_digest_and_cannot_be_reused` |
| Promotion requires registered authority + complete evidence chain | `_valid_approval_for` | `test_promotion_requires_complete_evidence_chain` |
| Refused promotions are journaled, never applied | `PROMOTION_REJECTED` event, `get_rejected_promotions` | `test_rejected_promotion_mutates_nothing` |
| Erroneous promotions always count to zero | `stats()["erroneous_promotions"]`, recomputed by journal replay | every drill test asserts it |
| Re-delivery vs. re-package are separate | `CANDIDATE_REDELIVERED` / `CANDIDATE_REPACKAGED`, separate counters | `test_redelivery_*`, `test_same_label_different_digest_*` |
| Missing authorization is separately auditable | `APPROVAL_REJECTED` event, `get_rejected_approvals` | `test_unregistered_authority_*` |
| Late/duplicate receipts never change channel state | `process_receipt` classifies `CONFIRMED/STALE/DUPLICATE/UNKNOWN` | `test_late_receipt_*`, `test_duplicate_receipt_*` |
| Approved release stays queryable after rollback | rollback sets `ROLLED_BACK`, keeps `history` | `test_rollback_keeps_approved_release_queryable` |
| Replaced vs. in-review goods are separately queryable | `CandidateStatus`, `list_candidates(status=...)` | `test_full_acceptance_scenario` |
| Concurrent writes linearize and replay-verify | single `threading.Lock`, append-only JSONL journal | `test_concurrency.py` |

## Journaling and replay

Every state transition is first appended to an append-only JSONL journal
(`seq`, `at`, `event_type`, `payload`), then applied to in-memory state.
Constructing `ReleaseLedger(journal_path)` replays the file and reconstructs
identical state, including all counters — so any history is independently
verifiable rather than trusted.

## Demo

```
PYTHONPATH=src python3 -m release_ledger
```

Walks two builds of one candidate version, an incomplete evidence chain, an
unauthorized sign-off attempt, a promotion, a late stale receipt, a
duplicate sign-off, and a rollback, then prints the trace record and the
counters (including `erroneous_promotions: 0`).
