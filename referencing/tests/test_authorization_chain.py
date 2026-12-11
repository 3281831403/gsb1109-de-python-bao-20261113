"""
End-to-end acceptance for the authorization-merge scenario.

These tests exercise the real resolution chain described by the task:
original applications -> declared authorization scopes -> resources actually
obtainable, including order independence, undecidable conflicts with both
reasons, alias isolation of rejected resources, and independently queryable
evidence from versions preceding a later withdrawal.
"""

from itertools import permutations

import pytest

from referencing import (
    AuthorizationLedger,
    Registry,
    exceptions,
    fingerprint,
    trace_chain,
)
from referencing.tests.test_core import ID_AND_CHILDREN

HQ = "https://corp.example/schemas/"
REGION = HQ + "regions/east/"
PROJECT = REGION + "projects/alpha/"
OTHER = "https://b.example/"


def resource(contents):
    return ID_AND_CHILDREN.create_resource(contents)


def registry(scopes, *pairs):
    return Registry().with_policy(list(scopes)).with_resources(
        [(uri, resource(contents)) for uri, contents in pairs]
    )


def test_nested_scopes_chain_shows_general_and_specific_rules():
    hq = registry(
        [HQ],
        (REGION + "r1", {"v": "hq"}),
        (REGION + "r2", {"v": "hq"}),
        (PROJECT + "p1", {"v": "hq"}),
    )
    region = registry(
        [REGION],
        (REGION + "r1", {"v": "region"}),
        (PROJECT + "p1", {"v": "region"}),
    )
    project = registry([PROJECT], (PROJECT + "p1", {"v": "project"}))

    for order in permutations([hq, region, project]):
        merged = order[0].combine(*order[1:])

        r1 = trace_chain(merged, REGION + "r1")
        assert r1.status == "served"
        assert r1.winner_contents == {"v": "region"}
        assert r1.authority_scopes == (REGION,)

        r2 = trace_chain(merged, REGION + "r2")
        assert r2.status == "served"
        assert r2.winner_contents == {"v": "hq"}
        assert r2.authority_scopes == (HQ,)  # broad general rule survives

        p1 = trace_chain(merged, PROJECT + "p1")
        assert p1.winner_contents == {"v": "project"}
        assert p1.authority_scopes == (PROJECT,)

        assert merged.blocking_resource_conflicts() == {}


def test_blocked_conflict_chain_retains_both_parties_in_every_order():
    first = registry(["https://a.example/"], ("urn:shared:x", {"v": "A"}))
    second = registry(["https://b.example/"], ("urn:shared:x", {"v": "B"}))

    seen = set()
    for order in permutations([first, second]):
        merged = order[0].combine(order[1])
        chain = trace_chain(merged, "urn:shared:x")
        assert chain.status == "blocked"
        assert len(chain.parties) == 2
        values = {party.contents["v"] for party in chain.parties}
        assert values == {"A", "B"}
        scopes = {party.scopes[0] for party in chain.parties}
        assert scopes == {"https://a.example/", "https://b.example/"}
        seen.add(frozenset((p.source, p.contents["v"]) for p in chain.parties))

        for access in (
            lambda: merged["urn:shared:x"],
            lambda: merged.contents("urn:shared:x"),
            lambda: merged.get_or_retrieve("urn:shared:x"),
            lambda: merged.resolver().lookup("urn:shared:x"),
        ):
            with pytest.raises(exceptions.PendingBlockingConflict):
                access()

    assert len(seen) == 1  # the same conflict evidence in either order


def test_rejected_resource_and_its_aliases_are_not_reachable():
    authorized = registry(
        [HQ], (HQ + "doc", {"anchors": {"official": {"v": "auth"}}})
    ).crawl()
    rogue = registry(
        [OTHER], (HQ + "doc", {"anchors": {"backdoor": {"v": "rogue"}}})
    ).crawl()

    for order in permutations([authorized, rogue]):
        merged = order[0].combine(order[1])
        assert merged.contents(HQ + "doc") == {
            "anchors": {"official": {"v": "auth"}}
        }
        chain = trace_chain(merged, HQ + "doc")
        assert chain.status == "served"
        assert chain.winner_contents["anchors"] == {"official": {"v": "auth"}}

        with pytest.raises(exceptions.NoSuchAnchor):
            merged.anchor(HQ + "doc", "backdoor")
        with pytest.raises(exceptions.Unresolvable):
            merged.resolver().lookup(HQ + "doc#backdoor")

        anchor_chain = trace_chain(merged, HQ + "doc", anchor="backdoor")
        assert anchor_chain.status == "rejected"


def test_rename_cannot_widen_scope_chain():
    region_rename = registry(
        [REGION], (REGION + "pkg", {"ID": HQ + "outside/y", "v": "moved"})
    ).crawl()
    merged = region_rename.combine(Registry().with_policy([HQ]))
    chain = trace_chain(merged, HQ + "outside/y")
    assert chain.status == "absent"
    with pytest.raises(exceptions.NoSuchResource):
        merged.contents(HQ + "outside/y")


def test_late_covering_approval_settles_conflict_both_orders():
    first = registry(["https://a.example/"], ("urn:shared:x", {"v": "A"}))
    second = registry(["https://b.example/"], ("urn:shared:x", {"v": "B"}))
    blocked = first.combine(second)
    covering = registry(["urn:shared:"], ("urn:shared:x", {"v": "C"}))

    for merged in (blocked.combine(covering), covering.combine(blocked)):
        assert merged.contents("urn:shared:x") == {"v": "C"}
        assert merged.blocking_resource_conflicts() == {}
        chain = trace_chain(merged, "urn:shared:x")
        assert chain.status == "served"
        assert chain.winner_contents == {"v": "C"}


def test_ledger_keeps_old_version_evidence_after_late_withdrawal():
    hq = registry([HQ], (REGION + "r1", {"v": "hq"}), (HQ + "common", {"v": "hq"}))
    region = registry([REGION], (REGION + "r1", {"v": "region"}))

    ledger = AuthorizationLedger()
    ledger.add_submission(hq, source="hq-approval")
    ledger.add_submission(region, source="region-approval")

    v1 = ledger.publish(hq, region, label="before-withdrawal")
    assert v1.seq == 1
    assert ledger.evidence(REGION + "r1", version=1).winner_contents == {
        "v": "region"
    }
    assert ledger.evidence(HQ + "common", version=1).winner_contents == {"v": "hq"}

    # A late withdrawal creates a new version; it must not rewrite history.
    v2 = ledger.withdraw(REGION + "r1", label="after-withdrawal")
    assert v2.seq == 2
    with pytest.raises(exceptions.NoSuchResource):
        v2.registry.contents(REGION + "r1")
    assert ledger.fingerprint(version=2) != ledger.fingerprint(version=1)

    # The old version's available evidence remains independently queryable.
    old_chain = ledger.evidence(REGION + "r1", version=1)
    assert old_chain.status == "served"
    assert old_chain.winner_contents == {"v": "region"}
    assert {party.source for party in old_chain.parties} == {"region-approval"}
    # Unrelated entry keeps serving in the new version too.
    assert v2.registry.contents(HQ + "common") == {"v": "hq"}


def test_ledger_reordered_publications_have_equal_evidence():
    hq = registry([HQ], (REGION + "r1", {"v": "hq"}))
    region = registry([REGION], (REGION + "r1", {"v": "region"}))
    rogue_a = registry(["https://a.example/"], ("urn:shared:x", {"v": "A"}))
    rogue_b = registry(["https://b.example/"], ("urn:shared:x", {"v": "B"}))

    ledger = AuthorizationLedger()
    for reg, source in ((hq, "hq"), (region, "region"), (rogue_a, "a"), (rogue_b, "b")):
        ledger.add_submission(reg, source=source)

    fps = set()
    for order in permutations([hq, region, rogue_a, rogue_b]):
        version = ledger.publish(*order, label=f"order-{len(fps)}")
        fps.add(fingerprint(version.registry))
        chain = trace_chain(version.registry, "urn:shared:x")
        assert chain.status == "blocked"
        assert {p.contents["v"] for p in chain.parties} == {"A", "B"}
        assert trace_chain(version.registry, REGION + "r1").winner_contents == {
            "v": "region"
        }

    assert len(fps) == 1  # reordered publication cannot change the resolved scope
