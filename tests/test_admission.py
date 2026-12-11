from datetime import datetime, timedelta, timezone

import pytest

from semver import AdmissionLedger, Artifact, PermitReceipt, RevocationReceipt
from semver.admission import (
    OUTCOME_ADMITTED,
    OUTCOME_DENIED,
    OUTCOME_UNVERIFIABLE,
    PERMIT_CONFIRMED,
    PERMIT_DISPUTED,
    PERMIT_UNKNOWN,
    REASON_BUILD_MISMATCH,
    REASON_OUT_OF_RANGE,
    REASON_OUTSIDE_WINDOW,
    REASON_PRERELEASE_NOT_ALLOWED,
    REASON_REVOKED,
    REASON_SOURCE_MISMATCH,
    REASON_UNCONFIRMED,
    RECEIPT_ADDED,
    RECEIPT_CONFLICT,
    RECEIPT_DUPLICATE,
    STATUS_APPLIED,
    AdmissionDecision,
    ReleaseExemption,
    ReleaseGate,
    Version,
    VersionRange,
)

UTC = timezone.utc


def dt(year, month, day, hour=12):
    return datetime(year, month, day, hour, tzinfo=UTC)


UPLOAD = dt(2026, 11, 2)
TODAY = dt(2026, 11, 14)


def make_clause(**overrides):
    defaults = {
        "id": "EX-1",
        "source": "partner-a",
        "version_range": ">=1.2.0 <2.0.0",
        "effective_from": dt(2026, 11, 1),
        "effective_until": dt(2026, 11, 6),
    }
    defaults.update(overrides)
    return ReleaseExemption(**defaults)


def make_permit(**overrides):
    defaults = {
        "receipt_id": "R-1",
        "clause_id": "EX-1",
        "source": "partner-a",
        "version_range": ">=1.2.0 <2.0.0",
        "effective_from": dt(2026, 11, 1),
        "effective_until": dt(2026, 11, 6),
        "build": None,
        "prereleases_allowed": False,
        "received_at": dt(2026, 11, 1),
    }
    defaults.update(overrides)
    return PermitReceipt(**defaults)


@pytest.fixture
def stable_artifact():
    return Artifact(source="partner-a", version=Version.parse("1.4.2"))


class TestVersionRange:
    def test_membership_inside_and_outside(self):
        rng = VersionRange(">=1.2.0 <2.0.0")
        assert rng.contains(Version.parse("1.4.2")) is True
        assert rng.contains(Version.parse("2.0.0")) is False
        assert rng.contains(Version.parse("1.1.9")) is False

    def test_all_comparators_must_match(self):
        rng = VersionRange(">=1.0.0 <2.0.0 !=1.5.0")
        assert rng.contains(Version.parse("1.4.0")) is True
        assert rng.contains(Version.parse("1.5.0")) is False

    def test_prerelease_is_not_promoted_by_numeric_membership(self):
        rng = VersionRange(">=1.0.0 <2.0.0")
        prerelease = Version.parse("1.4.2-rc.1")
        matched, reason = rng.membership(prerelease, allow_prerelease=False)
        assert matched is False
        assert reason == REASON_PRERELEASE_NOT_ALLOWED
        assert rng.contains(prerelease) is False

    def test_prerelease_admitted_only_when_explicitly_allowed(self):
        rng = VersionRange(">=1.0.0 <2.0.0")
        prerelease = Version.parse("1.4.2-rc.1")
        assert rng.contains(prerelease, allow_prerelease=True) is True
        outside = Version.parse("3.0.0-rc.1")
        assert rng.contains(outside, allow_prerelease=True) is False

    @pytest.mark.parametrize("expression", ["", "   ", "1.2.0", "~1.2.0", ">=nope"])
    def test_invalid_expression_raises(self, expression):
        with pytest.raises(ValueError):
            VersionRange(expression)


class TestReleaseExemption:
    def test_string_range_is_parsed(self):
        clause = make_clause()
        assert isinstance(clause.range, VersionRange)
        assert clause.range.expression == ">=1.2.0 <2.0.0"

    def test_naive_datetime_rejected(self):
        naive = datetime(2026, 11, 1)
        with pytest.raises(ValueError):
            make_clause(effective_from=naive)
        with pytest.raises(ValueError):
            make_clause(revoked_at=naive)

    def test_window_end_must_be_after_start(self):
        with pytest.raises(ValueError):
            make_clause(effective_until=dt(2026, 10, 31))

    def test_validity_window_boundaries(self):
        clause = make_clause()
        assert clause.is_active(dt(2026, 11, 1)) is True
        assert clause.is_active(dt(2026, 11, 5, 23)) is True
        assert clause.is_active(dt(2026, 11, 6)) is False

    def test_revocation_is_inclusive_and_derived_not_mutated(self):
        clause = make_clause()
        revoked = clause.with_revocation(dt(2026, 11, 3))
        assert clause.revoked_at is None
        assert revoked.is_revoked(dt(2026, 11, 3)) is True
        assert revoked.is_revoked(dt(2026, 11, 2, 23)) is False

    def test_records_are_frozen(self):
        clause = make_clause()
        with pytest.raises(AttributeError):
            clause.source = "partner-b"  # type: ignore[misc]


class TestReleaseGate:
    def test_admission_names_the_clause_in_force(self, stable_artifact):
        gate = ReleaseGate((make_clause(),))
        decision = gate.reconstruct(stable_artifact, UPLOAD)
        assert isinstance(decision, AdmissionDecision)
        assert decision.admitted is True
        assert decision.clause_id == "EX-1"
        assert decision.applied_entry.status == STATUS_APPLIED

    def test_denied_after_validity_window(self, stable_artifact):
        gate = ReleaseGate((make_clause(),))
        decision = gate.reconstruct(stable_artifact, dt(2026, 11, 9))
        assert decision.outcome == OUTCOME_DENIED
        assert decision.reasons == (REASON_OUTSIDE_WINDOW,)

    def test_approval_lasting_a_few_business_days_uses_exclusive_end(self):
        clause = make_clause(
            effective_from=dt(2026, 11, 2),
            effective_until=dt(2026, 11, 5),
        )
        gate = ReleaseGate((clause,))
        artifact = Artifact("partner-a", Version.parse("1.4.2"))
        assert gate.reconstruct(artifact, dt(2026, 11, 4)).admitted is True
        assert gate.reconstruct(artifact, dt(2026, 11, 5)).admitted is False

    def test_clause_is_source_specific(self):
        gate = ReleaseGate((make_clause(),))
        other = Artifact(source="partner-b", version=Version.parse("1.4.2"))
        decision = gate.reconstruct(other, UPLOAD)
        assert decision.reasons == (REASON_SOURCE_MISMATCH,)

    def test_version_outside_range_is_denied(self):
        gate = ReleaseGate((make_clause(),))
        decision = gate.reconstruct(
            Artifact("partner-a", Version.parse("2.1.0")), UPLOAD
        )
        assert decision.reasons == (REASON_OUT_OF_RANGE,)

    def test_prerelease_not_admitted_just_because_number_is_in_range(self):
        gate = ReleaseGate((make_clause(),))
        artifact = Artifact("partner-a", Version.parse("1.4.2-rc.3"))
        assert gate.reconstruct(artifact, UPLOAD).reasons == (
            REASON_PRERELEASE_NOT_ALLOWED,
        )

    def test_prerelease_requires_dedicated_permission(self):
        gate = ReleaseGate((make_clause(prereleases_allowed=True),))
        artifact = Artifact("partner-a", Version.parse("1.4.2-rc.3"))
        assert gate.reconstruct(artifact, UPLOAD).admitted is True

    def test_build_scoped_clause_does_not_admit_other_artifacts(self):
        gate = ReleaseGate((make_clause(build="build.42"),))
        assert gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2+build.99")), UPLOAD
        ).reasons == (REASON_BUILD_MISMATCH,)
        assert gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD
        ).reasons == (REASON_BUILD_MISMATCH,)
        admitted = gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2+build.42")), UPLOAD
        )
        assert admitted.admitted is True
        assert admitted.clause_id == "EX-1"

    def test_build_metadata_never_changes_precedence(self):
        gate = ReleaseGate((make_clause(build="build.42"),))
        first = Artifact("partner-a", Version.parse("1.4.2+build.42"))
        second = Artifact("partner-a", Version.parse("1.4.2+build.42.1"))
        assert gate.reconstruct(first, UPLOAD).admitted is True
        assert gate.reconstruct(second, UPLOAD).admitted is False

    def test_backdated_revocation_differs_between_the_two_views(self):
        clause = make_clause(
            revoked_at=dt(2026, 11, 1),
            revocation_recorded_at=dt(2026, 11, 10),
        )
        gate = ReleaseGate((clause,), now_factory=lambda: TODAY)
        artifact = Artifact("partner-a", Version.parse("1.4.2"))

        at_upload = gate.reconstruct(artifact, UPLOAD)
        assert at_upload.admitted is True
        assert at_upload.applied_entry.revoked_at is None
        assert at_upload.applied_entry.revocation_recorded_at == dt(2026, 11, 10)

        today = gate.evaluate_today(artifact)
        assert today.reasons == (REASON_REVOKED,)
        assert today.trace[0].revoked_at == dt(2026, 11, 1)

    def test_reevaluate_with_completed_records_flips_the_verdict(self):
        clause = make_clause(
            revoked_at=dt(2026, 11, 1),
            revocation_recorded_at=dt(2026, 11, 10),
        )
        gate = ReleaseGate((clause,), now_factory=lambda: TODAY)
        artifact = Artifact("partner-a", Version.parse("1.4.2"))
        assert gate.reconstruct(artifact, UPLOAD).admitted is True
        reviewed = gate.reevaluate(artifact, UPLOAD)
        assert reviewed.decision_at == UPLOAD
        assert reviewed.knowledge_at == TODAY
        assert reviewed.reasons == (REASON_REVOKED,)
        cutoff = gate.reevaluate(artifact, UPLOAD, knowledge_at=dt(2026, 11, 5))
        assert cutoff.admitted is True

    def test_backfilled_clause_invisible_at_upload_visible_today(self):
        clause = make_clause(known_at=dt(2026, 11, 10))
        gate = ReleaseGate((clause,), now_factory=lambda: TODAY)
        artifact = Artifact("partner-a", Version.parse("1.4.2"))
        at_upload = gate.reconstruct(artifact, UPLOAD)
        assert at_upload.admitted is False
        assert at_upload.trace == ()
        today = gate.reevaluate(artifact, UPLOAD)
        assert today.admitted is True

    def test_trace_covers_every_visible_skipped_clause(self):
        clauses = (
            make_clause(id="EX-wrong-source", source="partner-b"),
            make_clause(id="EX-expired", effective_until=dt(2026, 11, 2)),
            make_clause(id="EX-good", effective_from=dt(2026, 11, 2)),
        )
        gate = ReleaseGate(clauses)
        decision = gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD
        )
        assert decision.clause_id == "EX-good"
        assert [entry.clause_id for entry in decision.trace] == [
            "EX-expired",
            "EX-wrong-source",
            "EX-good",
        ]
        assert decision.trace[0].reason == REASON_OUTSIDE_WINDOW
        assert decision.trace[1].reason == REASON_SOURCE_MISMATCH
        assert decision.trace[2].status == STATUS_APPLIED

    def test_first_matching_clause_short_circuits_remaining_trace(self):
        gate = ReleaseGate((make_clause(id="EX-first"), make_clause(id="EX-second")))
        decision = gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD
        )
        assert decision.clause_id == "EX-first"
        assert [entry.clause_id for entry in decision.trace] == ["EX-first"]

    def test_duplicate_clause_ids_rejected(self):
        with pytest.raises(ValueError):
            ReleaseGate((make_clause(), make_clause()))

    def test_evaluate_requires_aware_moment(self, stable_artifact):
        gate = ReleaseGate((make_clause(),))
        with pytest.raises(ValueError):
            gate.evaluate(stable_artifact, datetime(2026, 11, 2))

    def test_from_mappings_accepts_iso8601_and_rejects_naive_strings(self):
        gate = ReleaseGate.from_mappings(
            (
                {
                    "id": "EX-iso",
                    "source": "partner-a",
                    "version_range": ">=1.0.0 <2.0.0",
                    "effective_from": "2026-11-01T00:00:00+00:00",
                    "effective_until": "2026-11-06T00:00:00+00:00",
                },
            )
        )
        assert (
            gate.reconstruct(
                Artifact("partner-a", Version.parse("1.4.2")), UPLOAD
            ).admitted
            is True
        )
        with pytest.raises(ValueError):
            ReleaseGate.from_mappings(
                (
                    {
                        "id": "EX-naive",
                        "source": "partner-a",
                        "version_range": ">=1.0.0",
                        "effective_from": "2026-11-01T00:00:00",
                    },
                )
            )

    def test_unconfirmed_clause_leaves_the_decision_unverifiable(self):
        gate = ReleaseGate((make_clause(confirmed=False),))
        decision = gate.reconstruct(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD
        )
        assert decision.admitted is False
        assert decision.outcome == OUTCOME_UNVERIFIABLE
        assert decision.reasons == (REASON_UNCONFIRMED,)
        assert any(REASON_UNCONFIRMED in item for item in decision.unverifiable)

    def test_unconfirmed_clause_that_cannot_apply_is_a_plain_denial(self):
        gate = ReleaseGate((make_clause(confirmed=False),))
        decision = gate.reconstruct(
            Artifact("partner-b", Version.parse("1.4.2")), UPLOAD
        )
        assert decision.outcome == OUTCOME_DENIED
        assert decision.unverifiable == ()

    def test_explain_is_auditable(self, stable_artifact):
        gate = ReleaseGate((make_clause(),))
        text = gate.reconstruct(stable_artifact, UPLOAD).explain()
        assert "ADMITTED" in text
        assert "EX-1" in text
        denied = gate.reconstruct(
            Artifact("partner-b", Version.parse("1.4.2")), UPLOAD
        ).explain()
        assert "DENIED" in denied
        assert REASON_SOURCE_MISMATCH in denied


class TestAdmissionLedger:
    def test_original_permit_receipt_is_quoted_back(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is True
        assert record.receipt_id == "R-1"
        assert record.clause_id == "EX-1"
        assert record.revision == ledger.revision
        assert record.outcome == OUTCOME_ADMITTED

    def test_duplicate_receipt_is_recorded_once(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        assert ledger.add_permit(make_permit()) == RECEIPT_ADDED
        assert ledger.add_permit(make_permit()) == RECEIPT_DUPLICATE
        assert ledger.duplicate_receipts == ("R-1",)
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is True
        assert len(ledger.snapshot().exemptions) == 1

    def test_same_approval_under_another_identifier_is_a_duplicate(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        reissued = make_permit(receipt_id="R-1-copy")
        assert ledger.add_permit(reissued) == RECEIPT_DUPLICATE
        assert ledger.permit_status("EX-1") == PERMIT_CONFIRMED
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.receipt_id == "R-1"

    def test_conflicting_receipts_block_the_clause(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        conflicting = make_permit(version_range=">=1.2.0 <3.0.0")
        assert ledger.add_permit(conflicting) == RECEIPT_CONFLICT
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.outcome == OUTCOME_UNVERIFIABLE
        assert record.reasons == (REASON_UNCONFIRMED,)
        assert ledger.conflicting_receipts == ("R-1",)
        assert ledger.permit_status("EX-1") == PERMIT_DISPUTED
        assert ledger.permit_status("EX-missing") == PERMIT_UNKNOWN

    def test_original_permit_is_returned_for_a_confirmed_clause(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        permit = ledger.original_permit("EX-1")
        assert permit is not None
        assert permit.receipt_id == "R-1"
        assert permit.received_at == dt(2026, 11, 1)
        assert ledger.permit_status("EX-1") == PERMIT_CONFIRMED

    def test_same_approval_arriving_late_keeps_the_first_receipt(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        late_copy = make_permit(receipt_id="R-1-late", received_at=dt(2026, 11, 9))
        assert ledger.add_permit(late_copy) == RECEIPT_DUPLICATE
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is True
        assert record.receipt_id == "R-1"

    def test_late_permit_is_invisible_at_the_upload_moment(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit(received_at=dt(2026, 11, 10)))
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is False
        assert record.outcome == OUTCOME_DENIED
        rechecked = ledger.recheck(record)
        assert rechecked.admitted is True
        assert rechecked.clause_id == "EX-1"

    def test_late_revocation_keeps_its_arrival_time(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is True
        revocation = RevocationReceipt(
            receipt_id="V-1",
            clause_id="EX-1",
            revoked_at=dt(2026, 11, 1),
            received_at=dt(2026, 11, 10),
        )
        assert ledger.add_revocation(revocation) == RECEIPT_ADDED
        assert ledger.add_revocation(revocation) == RECEIPT_DUPLICATE
        assert ledger.recheck(record).reasons == (REASON_REVOKED,)
        assert ledger.recheck(record, knowledge_at=dt(2026, 11, 5)).admitted is True
        assert ledger.reopened(record) is True
        # The recorded upload-time verdict keeps its original evidence.
        assert record.admitted is True

    def test_revocation_for_unknown_clause_does_not_invent_a_permit(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_revocation(
            RevocationReceipt(
                receipt_id="V-1",
                clause_id="EX-unknown",
                revoked_at=dt(2026, 11, 1),
                received_at=dt(2026, 11, 2),
            )
        )
        record = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert record.admitted is False
        assert ledger.snapshot().exemptions == ()

    def test_verify_does_not_append_history(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        decision = ledger.verify(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert decision.admitted is True
        assert ledger.records() == ()

    def test_frozen_snapshot_is_used_for_one_verification(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        snapshot = ledger.snapshot()
        revision = snapshot.revision
        ledger.add_permit(
            make_permit(
                receipt_id="R-2",
                clause_id="EX-2",
                source="partner-b",
            )
        )
        record = ledger.decide(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD, gate=snapshot
        )
        assert record.admitted is True
        assert record.revision == revision
        assert record.receipt_id == "R-1"

    def test_overlapping_approvals_name_the_single_clause_applied(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(
            make_permit(
                receipt_id="R-broad",
                clause_id="EX-broad",
                version_range=">=1.0.0 <3.0.0",
            )
        )
        ledger.add_permit(
            make_permit(
                receipt_id="R-build",
                clause_id="EX-build",
                version_range=">=1.2.0 <2.0.0",
                build="build.42",
            )
        )
        plain = ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        assert plain.clause_id == "EX-broad"
        assert plain.receipt_id == "R-broad"
        scoped = ledger.decide(
            Artifact("partner-a", Version.parse("1.4.2+build.42")), UPLOAD
        )
        assert scoped.clause_id == "EX-broad"
        assert scoped.receipt_id == "R-broad"

    def test_range_and_source_names_alone_do_not_grant(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit(source="partner-a"))
        same_name = ledger.decide(Artifact("partner-a", Version.parse("1.9.9")), UPLOAD)
        assert same_name.admitted is True
        assert same_name.receipt_id == "R-1"
        other_name = ledger.decide(
            Artifact("partner-A", Version.parse("1.4.2")), UPLOAD
        )
        assert other_name.reasons == (REASON_SOURCE_MISMATCH,)

    def test_audit_is_bounded_by_source_and_window(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        for offset in range(30):
            ledger.decide(
                Artifact("partner-a", Version.parse("1.4.2")),
                dt(2026, 11, 2, 1) + timedelta(days=offset),
            )
        for offset in range(500):
            ledger.decide(
                Artifact("partner-other", Version.parse("1.4.2")),
                dt(2026, 11, 2, 1) + timedelta(minutes=offset),
            )
        page = ledger.audit(
            "partner-a",
            window_start=dt(2026, 11, 5),
            window_end=dt(2026, 11, 9),
            limit=2,
        )
        assert page.staged == 2
        assert page.scanned == 4
        assert all(entry.source == "partner-a" for entry in page.records)
        assert all(
            dt(2026, 11, 5) <= entry.uploaded_at < dt(2026, 11, 9)
            for entry in page.records
        )
        assert page.next_cursor is not None

        second = ledger.audit(
            "partner-a",
            window_start=dt(2026, 11, 5),
            window_end=dt(2026, 11, 9),
            cursor=page.next_cursor,
            limit=10,
        )
        assert second.staged == 2
        assert second.next_cursor is None
        assert [entry.uploaded_at for entry in page.records + second.records] == sorted(
            entry.uploaded_at for entry in page.records + second.records
        )

    def test_audit_unknown_source_reads_nothing(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), UPLOAD)
        page = ledger.audit("partner-b")
        assert page.records == ()
        assert page.scanned == 0

    def test_audit_rejects_reversed_window(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        with pytest.raises(ValueError):
            ledger.audit(
                "partner-a",
                window_start=dt(2026, 11, 9),
                window_end=dt(2026, 11, 5),
            )

    def test_audit_orders_out_of_order_uploads_by_moment(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        days = [dt(2026, 11, 6), dt(2026, 11, 2), dt(2026, 11, 4), dt(2026, 11, 3)]
        for moment in days:
            ledger.decide(Artifact("partner-a", Version.parse("1.4.2")), moment)
        page = ledger.audit("partner-a")
        moments = [entry.uploaded_at for entry in page.records]
        assert moments == sorted(moments)
        assert moments == [
            dt(2026, 11, 2),
            dt(2026, 11, 3),
            dt(2026, 11, 4),
            dt(2026, 11, 6),
        ]

    def test_audit_pagination_covers_every_record_once(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        for offset in range(9):
            ledger.decide(
                Artifact("partner-a", Version.parse("1.4.2")),
                dt(2026, 11, 2) + timedelta(hours=offset),
            )
        seen = []
        cursor = None
        while True:
            page = ledger.audit("partner-a", limit=2, cursor=cursor)
            seen.extend(entry.uploaded_at for entry in page.records)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert len(seen) == 9
        assert seen == sorted(seen)
        assert len(set(seen)) == 9

    def test_large_unrelated_history_does_not_enlarge_the_local_read(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        for offset in range(2000):
            ledger.decide(
                Artifact("partner-noise", Version.parse("1.4.2")),
                dt(2026, 11, 1) + timedelta(minutes=offset),
            )
        for offset in range(3):
            ledger.decide(
                Artifact("partner-a", Version.parse("1.4.2")),
                dt(2026, 11, 2) + timedelta(hours=offset),
            )
        page = ledger.audit(
            "partner-a",
            window_start=dt(2026, 11, 2),
            window_end=dt(2026, 11, 3),
        )
        assert page.scanned == 3
        assert page.staged == 3
        assert all(entry.source == "partner-a" for entry in page.records)

    def test_snapshot_isolated_from_concurrent_updates(self):
        ledger = AdmissionLedger(now_factory=lambda: TODAY)
        ledger.add_permit(make_permit())
        gate = ledger.snapshot()
        revocation = RevocationReceipt(
            receipt_id="V-1",
            clause_id="EX-1",
            revoked_at=dt(2026, 11, 1),
            received_at=dt(2026, 11, 10),
        )
        ledger.add_revocation(revocation)
        decision = ledger.verify(
            Artifact("partner-a", Version.parse("1.4.2")), UPLOAD, gate=gate
        )
        assert decision.admitted is True
        assert ledger.snapshot().revision > gate.revision
