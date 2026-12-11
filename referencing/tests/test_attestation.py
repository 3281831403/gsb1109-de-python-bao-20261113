"""
Tests for attested source management (withdrawal, mirrors, receipts).
"""

import pytest

from referencing import (
    Attestation,
    AttestationKind,
    Ledger,
    Receipt,
    Source,
    SourceStatus,
    canonical_digest,
    exceptions,
)

LOGICAL = "urn:dict:prices"
ORIGIN = "https://origin.example/dict"
MIRROR_A = "https://mirror-a.example/dict"
MIRROR_B = "https://mirror-b.example/other/path/dict"

GOOD = {"term1": 1, "term2": 2, "shared": "ok"}


def source(path, contents, logical=LOGICAL):
    return Source(logical=logical, path=path, contents=contents)


def full_attestation(path, contents, logical=LOGICAL):
    return Attestation.full(logical, path, canonical_digest(contents))


def build_ledger():
    origin = source(ORIGIN, GOOD)
    # Same logical name, but *different* contents than the approved original.
    mirror_a = source(MIRROR_A, {"term1": 1, "term2": 999, "shared": "ok"})
    # A different path whose contents actually match the approved document.
    mirror_b = source(MIRROR_B, dict(GOOD))
    ledger = Ledger().register_many([origin, mirror_a, mirror_b])
    return (
        ledger
        # The origin and the path-different mirror are properly attested.
        .attest(full_attestation(ORIGIN, GOOD))
        .attest(full_attestation(MIRROR_B, GOOD))
        # Mirror A claims the original digest despite serving other bytes.
        .attest(Attestation.full(LOGICAL, MIRROR_A, canonical_digest(GOOD)))
    )


class TestDigest:
    def test_digest_is_stable_across_key_order(self):
        assert canonical_digest({"a": 1, "b": 2}) == canonical_digest(
            {"b": 2, "a": 1},
        )

    def test_different_contents_have_different_digests(self):
        assert canonical_digest({"a": 1}) != canonical_digest({"a": 2})

    def test_digest_is_a_hex_string(self):
        assert isinstance(canonical_digest({}), str)
        assert len(canonical_digest({})) == 64


class TestCompetition:
    def test_same_name_mirror_with_other_content_is_not_adopted(self):
        ledger = build_ledger()
        with pytest.raises(exceptions.AttestationMismatch) as exc:
            ledger.authenticated_read(MIRROR_A)
        assert exc.value.ref == MIRROR_A
        assert exc.value.actual != exc.value.expected

    def test_attested_mirror_at_a_different_path_is_adopted(self):
        ledger = build_ledger()
        delivery = ledger.authenticated_read(MIRROR_B)
        assert delivery.contents == GOOD
        assert delivery.source == MIRROR_B
        assert delivery.receipt.matched

    def test_receipt_records_local_read_and_expected_basis(self):
        ledger = build_ledger()
        receipt = ledger.read(MIRROR_B)
        assert isinstance(receipt, Receipt)
        assert receipt.matched
        assert receipt.actual_digest == canonical_digest(GOOD)
        assert receipt.expected_digest == canonical_digest(GOOD)

    def test_mismatching_receipt_is_returned_by_plain_read(self):
        ledger = build_ledger()
        receipt = ledger.read(MIRROR_A)
        assert not receipt.matched
        assert receipt.actual_digest != receipt.expected_digest

    def test_no_attestation_means_unauthenticated(self):
        bare = Ledger().register(source(ORIGIN, GOOD))
        with pytest.raises(exceptions.UnauthenticatedSource):
            bare.authenticated_read(ORIGIN)
        # The plain local read still works and simply does not match.
        assert not bare.read(ORIGIN).matched

    def test_unknown_source_read(self):
        with pytest.raises(exceptions.NoSuchResource):
            Ledger().read("https://nope.example")
        with pytest.raises(exceptions.NoSuchResource):
            Ledger().authenticated_read("https://nope.example")


class TestWithdrawal:
    def test_withdrawal_blocks_new_authenticated_reads(self):
        ledger = build_ledger().withdraw(ORIGIN)
        assert ledger.is_withdrawn(ORIGIN)
        with pytest.raises(exceptions.UnauthenticatedSource):
            ledger.authenticated_read(ORIGIN)

    def test_late_withdrawal_preserves_frozen_delivery(self):
        ledger = build_ledger()
        delivery = ledger.authenticated_read(ORIGIN)
        # The withdrawal arrives only after the delivery was frozen.
        later = ledger.withdraw(ORIGIN)
        assert delivery.recheck()
        assert delivery.contents == GOOD
        assert delivery.attestation.digest == canonical_digest(GOOD)
        assert delivery.receipt.matched
        # The frozen record is independent of the later ledger state.
        assert later.is_withdrawn(ORIGIN)
        assert delivery.source == ORIGIN

    def test_withdraw_unknown_source(self):
        with pytest.raises(exceptions.NoSuchResource):
            Ledger().withdraw(ORIGIN)

    def test_other_sources_are_not_blocked_by_a_withdrawal(self):
        ledger = build_ledger().withdraw(ORIGIN)
        delivery = ledger.authenticated_read(MIRROR_B)
        assert delivery.contents == GOOD


class TestRedirect:
    def test_redirect_serves_the_new_source(self):
        origin = source(ORIGIN, GOOD)
        mirror = source(MIRROR_B, dict(GOOD))
        ledger = (
            Ledger()
            .register_many([origin, mirror])
            .attest(full_attestation(ORIGIN, GOOD))
            .attest(full_attestation(MIRROR_B, GOOD))
            .withdraw(ORIGIN)
            .redirect(ORIGIN, MIRROR_B)
        )
        # Reading the withdrawn origin now transparently uses the mirror.
        assert ledger.effective_source(ORIGIN) == MIRROR_B
        delivery = ledger.authenticated_read(ORIGIN)
        assert delivery.source == MIRROR_B
        assert delivery.contents == GOOD

    def test_redirect_requires_a_registered_target(self):
        ledger = Ledger().register(source(ORIGIN, GOOD))
        with pytest.raises(exceptions.NoSuchResource):
            ledger.redirect(ORIGIN, MIRROR_B)

    def test_self_redirect_is_a_cycle(self):
        ledger = build_ledger()
        with pytest.raises(exceptions.CircularSourceSwitch):
            ledger.redirect(ORIGIN, ORIGIN)

    def test_two_node_cycle_is_rejected(self):
        ledger = build_ledger()
        staged = ledger.redirect(ORIGIN, MIRROR_A)
        with pytest.raises(exceptions.CircularSourceSwitch):
            staged.redirect(MIRROR_A, ORIGIN)

    def test_three_node_cycle_is_rejected(self):
        ledger = build_ledger()
        staged = ledger.redirect(ORIGIN, MIRROR_A).redirect(MIRROR_A, MIRROR_B)
        with pytest.raises(exceptions.CircularSourceSwitch):
            staged.redirect(MIRROR_B, ORIGIN)

    def test_chain_resolves_to_terminal_source(self):
        ledger = build_ledger()
        chained = ledger.redirect(ORIGIN, MIRROR_A).redirect(
            MIRROR_A,
            MIRROR_B,
        )
        assert chained.effective_source(ORIGIN) == MIRROR_B
        assert chained.effective_source(MIRROR_B) == MIRROR_B


class TestPartialAndFullAttestation:
    def test_partial_attestation_covers_only_named_terms(self):
        contents = {"term1": 1, "term2": 2, "secret": "x"}
        src = source(ORIGIN, contents)
        ledger = (
            Ledger()
            .register(src)
            .attest(Attestation.partial(LOGICAL, ORIGIN, ["term1", "term2"]))
        )
        receipt = ledger.read(ORIGIN)
        assert receipt.matched
        assert set(receipt.terms) == {"term1", "term2"}
        delivery = ledger.authenticated_read(ORIGIN)
        assert delivery.attestation.kind is AttestationKind.PARTIAL
        assert not delivery.attestation.is_full()

    def test_partial_attestation_fails_when_a_term_is_missing(self):
        src = source(ORIGIN, {"term1": 1})
        ledger = (
            Ledger()
            .register(src)
            .attest(Attestation.partial(LOGICAL, ORIGIN, ["term1", "term2"]))
        )
        assert not ledger.read(ORIGIN).matched
        with pytest.raises(exceptions.UnauthenticatedSource):
            ledger.authenticated_read(ORIGIN)

    def test_full_attestation_binds_the_whole_document(self):
        src = source(ORIGIN, GOOD)
        ledger = (
            Ledger()
            .register(src)
            .attest(full_attestation(ORIGIN, GOOD))
        )
        attestation = ledger.attestation_for(ORIGIN)
        assert attestation.is_full()
        assert attestation.digest == canonical_digest(GOOD)
        assert not attestation.terms

    def test_two_kinds_coexist_for_different_sources(self):
        full_src = source(ORIGIN, GOOD)
        partial_src = source(MIRROR_B, {"term1": 1, "other": 2})
        ledger = (
            Ledger()
            .register_many([full_src, partial_src])
            .attest(full_attestation(ORIGIN, GOOD))
            .attest(Attestation.partial(LOGICAL, MIRROR_B, ["term1"]))
        )
        assert ledger.authenticated_read(ORIGIN).attestation.is_full()
        partial = ledger.authenticated_read(MIRROR_B)
        assert partial.attestation.kind is AttestationKind.PARTIAL


class TestAcceptance:
    def test_three_categories_are_all_visible(self):
        # Withdraw the origin; the good mirror keeps the resource alive, the
        # bad one waits for a new attestation, and nothing is fully orphaned.
        ledger = build_ledger().withdraw(ORIGIN)
        report = ledger.acceptance(LOGICAL)

        assert report.available == (MIRROR_B,)
        assert report.pending == (MIRROR_A, ORIGIN)
        assert report.orphaned == ()

    def test_all_three_categories_coexist_in_one_report(self):
        # Available: the path-different good mirror.
        # Pending: the withdrawn origin (an ingested source awaiting a new
        # attestation).
        # Orphaned: an attested entry whose source was never ingested.
        ghost = "https://ghost.example/never-ingested"
        ledger = (
            build_ledger()
            .withdraw(ORIGIN)
            .attest(full_attestation(ghost, GOOD))
        )
        report = ledger.acceptance(LOGICAL)

        assert report.available == (MIRROR_B,)
        assert report.pending == (MIRROR_A, ORIGIN)
        assert report.orphaned == (ghost,)

        ghost_verdict = report.verdict_for(ghost)
        assert ghost_verdict.status is SourceStatus.ORPHANED
        assert ghost_verdict.receipt is None
        assert ghost_verdict.attestation is not None
        # The resource as a whole is still served by the healthy mirror.
        assert ledger.serve(LOGICAL).source == MIRROR_B

    def test_withdrawing_every_ingested_source_leaves_only_pending(self):
        ledger = (
            build_ledger()
            .withdraw(ORIGIN)
            .withdraw(MIRROR_B)
        )
        report = ledger.acceptance(LOGICAL)
        assert report.available == ()
        # Every ingested source still exists, so it is pending recovery
        # rather than orphaned; only a non-ingested entry is orphaned.
        assert set(report.pending) == {ORIGIN, MIRROR_A, MIRROR_B}
        assert report.orphaned == ()
        with pytest.raises(exceptions.NoAcceptingSource):
            ledger.serve(LOGICAL)

    def test_attested_but_never_ingested_entry_is_orphaned(self):
        ghost = "https://ghost.example/mirror"
        ledger = Ledger().attest(full_attestation(ghost, GOOD))
        report = ledger.acceptance(LOGICAL)
        assert report.orphaned == (ghost,)
        assert report.available == ()
        assert report.pending == ()
        with pytest.raises(exceptions.NoAcceptingSource):
            ledger.serve(LOGICAL)

    def test_verdict_evidence_is_recheckable(self):
        ledger = build_ledger().withdraw(ORIGIN)
        report = ledger.acceptance(LOGICAL)

        available = report.verdict_for(MIRROR_B)
        assert available.status is SourceStatus.AVAILABLE
        assert available.receipt.matched
        assert available.attestation.digest == canonical_digest(GOOD)

        withdrawn = report.verdict_for(ORIGIN)
        assert withdrawn.status is SourceStatus.PENDING
        assert withdrawn.attestation is not None

        mismatched = report.verdict_for(MIRROR_A)
        assert mismatched.status is SourceStatus.PENDING
        assert mismatched.receipt is not None
        assert not mismatched.receipt.matched

    def test_verdict_for_unknown_source(self):
        report = Ledger().acceptance(LOGICAL)
        with pytest.raises(exceptions.NoSuchResource):
            report.verdict_for(ORIGIN)

    def test_serve_prefers_an_available_entry(self):
        ledger = build_ledger().withdraw(ORIGIN)
        delivery = ledger.serve(LOGICAL)
        assert delivery.source == MIRROR_B

    def test_no_attestation_entry_is_pending_while_a_sibling_works(self):
        rogue = source(MIRROR_A, {"unrelated": True})
        good = source(MIRROR_B, dict(GOOD))
        ledger = (
            Ledger()
            .register_many([rogue, good])
            .attest(full_attestation(MIRROR_B, GOOD))
        )
        report = ledger.acceptance(LOGICAL)
        assert report.available == (MIRROR_B,)
        assert report.pending == (MIRROR_A,)
        assert report.orphaned == ()


class TestImmutability:
    def test_operations_return_new_ledgers(self):
        ledger = Ledger()
        src = source(ORIGIN, GOOD)
        added = ledger.register(src)
        assert ledger is not added
        assert ORIGIN not in tuple(ledger.sources_for(LOGICAL))
        assert added.sources_for(LOGICAL)[0].path == ORIGIN

    def test_attestation_and_withdrawal_do_not_mutate_receiver(self):
        ledger = build_ledger()
        ledger.withdraw(ORIGIN)
        assert not ledger.is_withdrawn(ORIGIN)
        ledger.attest(full_attestation(ORIGIN, GOOD))
        # Re-attesting returns a new ledger; the original is untouched.
        assert ledger.attestation_for(ORIGIN) is not None


class TestFrozenDelivery:
    def test_recheck_detects_tampered_evidence(self):
        ledger = build_ledger()
        delivery = ledger.authenticated_read(ORIGIN)
        tampered = type(delivery)(
            logical=delivery.logical,
            source=delivery.source,
            contents={"term1": 1, "term2": 999},
            attestation=delivery.attestation,
            receipt=delivery.receipt,
        )
        assert not tampered.recheck()

    def test_recheck_partial_delivery(self):
        src = source(ORIGIN, {"term1": 1, "term2": 2})
        ledger = (
            Ledger()
            .register(src)
            .attest(Attestation.partial(LOGICAL, ORIGIN, ["term1", "term2"]))
        )
        delivery = ledger.authenticated_read(ORIGIN)
        assert delivery.recheck()


class TestExceptionEquality:
    def test_exceptions_are_equal_and_hashable(self):
        one = exceptions.UnauthenticatedSource(ref=ORIGIN)
        two = exceptions.UnauthenticatedSource(ref=ORIGIN)
        assert one == two
        assert hash(one) == hash(two)
        assert one in {two}  # noqa: FURB171

        mismatch = exceptions.AttestationMismatch(
            ref=ORIGIN,
            expected="a",
            actual="b",
        )
        assert mismatch != one

        cycle = exceptions.CircularSourceSwitch(
            ref=ORIGIN,
            chain=(ORIGIN, MIRROR_A),
        )
        assert cycle == exceptions.CircularSourceSwitch(
            ref=ORIGIN,
            chain=(ORIGIN, MIRROR_A),
        )

        orphan = exceptions.NoAcceptingSource(ref=LOGICAL)
        assert orphan == exceptions.NoAcceptingSource(ref=LOGICAL)
