import json

import pytest

from referencing import Anchor, Registry, Resource, Specification, exceptions
from referencing.disclosure import (
    FORMAT,
    DisclosurePackage,
    build_disclosure_package,
    load,
)
from referencing.jsonschema import DRAFT202012

ID_AND_CHILDREN = Specification(
    name="id-and-children",
    id_of=lambda contents: contents.get("ID"),
    subresources_of=lambda contents: contents.get("children", []),
    anchors_in=lambda specification, contents: [
        Anchor(
            name=name,
            resource=specification.create_resource(contents=each),
        )
        for name, each in contents.get("anchors", {}).items()
    ],
    maybe_in_subresource=lambda segments, resolver, subresource: resolver,
)


def opaque_registry(pairs):
    return Registry().with_resources(
        [(uri, Resource.opaque(contents)) for uri, contents in pairs],
    )


class TestDelivery:
    def test_allowed_field_keeps_original_explanation(self):
        entry = "urn:report"
        document = {"revenue": 100, "cost": 42}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        expected = (
            registry.resolver(base_uri=entry)
            .lookup(
                "#/revenue",
            )
            .contents
        )
        assert package.field(entry, "/revenue").explanation == expected
        assert package.explain(entry + "#/revenue") == 100
        assert package.is_disclosable(package.field(entry, "/revenue"))

    def test_forbidden_field_is_pruned_from_surrogate(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100, "cost": 42})])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        assert package.explain(entry + "#/revenue") == 100
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/cost")
        assert "cost" not in package.registry.contents(entry)

    def test_forbidden_field_cannot_be_reached_via_alias(self):
        entry = "urn:report"
        document = {"revenue": 100, "cost": 42, "ledger_copy": 42}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        forbidden = package.forbidden_fields[0]
        assert entry + "#/ledger_copy" in forbidden.aliases
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/ledger_copy")

    def test_allowed_field_lists_its_aliases(self):
        entry = "urn:report"
        document = {"revenue": 100, "revenue_copy": 100, "cost": 42}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        aliases = package.field(entry, "/revenue").aliases
        assert entry + "#/revenue" in aliases
        assert entry + "#/revenue_copy" in aliases
        assert package.explain(entry + "#/revenue") == 100
        # The surrogate serves only the listed field path; an undeclared
        # duplicate location is recorded as alias metadata but never
        # materialized.
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/revenue_copy")
        assert package.registry.contents(entry) == {"revenue": 100}

    def test_nested_and_array_fields(self):
        entry = "urn:report"
        document = {"rows": [{"v": 1}, {"v": 2}], "secret": {"deep": 7}}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/rows/0/v"), (entry, "/rows/1")],
            forbidden=[(entry, "/secret/deep")],
        )

        assert package.explain(entry + "#/rows/0/v") == 1
        assert package.explain(entry + "#/rows/1") == {"v": 2}
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/secret/deep")
        assert package.registry.contents(entry)["rows"] == [
            {"v": 1},
            {"v": 2},
        ]

    def test_nested_allowed_field_inside_allowed_parent(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"outer": {"a": 1, "b": 2}})],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/outer"), (entry, "/outer/a")],
        )

        assert package.explain(entry + "#/outer") == {"a": 1, "b": 2}
        assert package.explain(entry + "#/outer/a") == 1

    def test_surrogates_are_opaque_and_do_not_endorse_the_contract(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100, "cost": 42})])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        surrogate = package.registry[entry]
        assert surrogate._specification is Specification.OPAQUE
        assert surrogate.id() is None
        assert list(surrogate.anchors()) == []
        assert list(surrogate.subresources()) == []
        assert len(package.registry) == 1
        with pytest.raises(exceptions.Unresolvable):
            package.explain("urn:never:published")

    def test_anchor_alias_of_forbidden_field_is_blocked(self):
        entry = "urn:report"
        document = {"anchors": {"ledger": {"cost": 42}}, "revenue": 100}
        resource = ID_AND_CHILDREN.create_resource(document)
        registry = Registry().with_resource(entry, resource)

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/anchors/ledger")],
        )

        forbidden = package.forbidden_fields[0]
        assert entry + "#ledger" in forbidden.aliases
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#ledger")
        assert package.explain(entry + "#/revenue") == 100

    def test_crawled_subresource_uri_alias_is_blocked(self):
        entry = "urn:report"
        child = {"ID": "urn:shared/ledger", "cost": 42}
        root = ID_AND_CHILDREN.create_resource(
            {"ID": entry, "children": [child], "revenue": 100},
        )
        registry = root @ Registry()

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/children/0")],
        )

        forbidden = package.forbidden_fields[0]
        assert "urn:shared/ledger" in forbidden.aliases
        with pytest.raises(exceptions.Unresolvable):
            package.explain("urn:shared/ledger")
        assert "urn:shared/ledger" not in package.registry

    def test_json_schema_resources_are_repackaged_as_opaque(self):
        entry = "urn:schema"
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": entry,
            "title": "report",
            "cost": 42,
        }
        registry = Registry().with_contents([(entry, schema)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/title")],
            forbidden=[(entry, "/cost")],
        )

        assert package.registry[entry]._specification is Specification.OPAQUE
        assert package.explain(entry + "#/title") == "report"
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/cost")
        assert DRAFT202012  # the original dialect is deliberately not kept

    def test_original_registry_is_not_mutated(self):
        entry = "urn:report"
        document = {"revenue": 100, "cost": {"deep": 42}}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost/deep")],
        )

        assert registry.crawl().contents(entry) == document
        assert package.registry.contents(entry) == {"revenue": 100}

    def test_escaped_json_pointer_characters_round_trip(self):
        entry = "urn:report"
        document = {"a/b": {"c~d": 7}, "secret": 1}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/a~1b/c~0d")],
            forbidden=[(entry, "/secret")],
        )

        assert package.explain(entry + "#/a~1b/c~0d") == 7
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry + "#/secret")
        assert package.registry.contents(entry) == {"a/b": {"c~d": 7}}


class TestLimitsOfApproval:
    def test_unapproved_contract_is_never_delivered(self):
        registry = opaque_registry(
            [
                ("urn:approved", {"revenue": 100}),
                ("urn:internal", {"secret": 42}),
            ],
        )

        package = build_disclosure_package(
            registry,
            allowed=[("urn:approved", "/revenue")],
        )

        assert package.entries == ("urn:approved",)
        assert "urn:internal" not in package.registry

    def test_unauthorized_field_in_shared_resource_is_absent(self):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        registry = opaque_registry(
            [
                (entry_a, {"revenue": 100, "cost": 42}),
                (entry_b, {"revenue": 100, "cost": 42}),
            ],
        )

        # Both approved schemes attest the same legal field, but neither
        # authorizes ``cost``.
        package = build_disclosure_package(
            registry,
            allowed=[
                (entry_a, "/revenue"),
                (entry_b, "/revenue"),
            ],
        )

        for entry in (entry_a, entry_b):
            assert package.registry.contents(entry) == {"revenue": 100}
            assert package.explain(entry + "#/revenue") == 100
            with pytest.raises(exceptions.Unresolvable):
                package.explain(entry + "#/cost")

    def test_override_of_the_same_field_is_deduped(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue"), (entry + "#", "/revenue")],
        )

        assert len(package.allowed_fields) == 1
        assert package.entries == (entry,)

    def test_overlapping_allowed_and_forbidden_rejected(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])

        with pytest.raises(ValueError, match="both allowed and forbidden"):
            build_disclosure_package(
                registry,
                allowed=[(entry, "/revenue")],
                forbidden=[(entry, "/revenue")],
            )

    def test_invalid_pointer_rejected(self):
        registry = opaque_registry([("urn:report", {"revenue": 100})])

        with pytest.raises(ValueError, match="must start with '/'"):
            build_disclosure_package(
                registry,
                allowed=[("urn:report", "revenue")],
            )

    def test_missing_field_rejected(self):
        registry = opaque_registry([("urn:report", {"revenue": 100})])

        with pytest.raises(exceptions.Unresolvable):
            build_disclosure_package(
                registry,
                allowed=[("urn:report", "/missing")],
            )
        with pytest.raises(exceptions.Unresolvable):
            build_disclosure_package(
                registry,
                allowed=[("urn:absent", "/revenue")],
            )

    def test_unknown_field_lookup_raises(self):
        registry = opaque_registry([("urn:report", {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[("urn:report", "/revenue")],
        )

        with pytest.raises(KeyError):
            package.field("urn:report", "/missing")


class TestConflicts:
    def test_shared_subresource_conflicts_across_entry_points(self):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        shared = {"ID": "urn:shared/ledger", "revenue": 100, "cost": 42}
        root_a = ID_AND_CHILDREN.create_resource(
            {"ID": entry_a, "children": [dict(shared)]},
        )
        root_b = ID_AND_CHILDREN.create_resource(
            {"ID": entry_b, "children": [dict(shared)]},
        )
        registry = [root_a, root_b] @ Registry()

        package = build_disclosure_package(
            registry,
            allowed=[(entry_a, "/children/0/revenue")],
            forbidden=[(entry_b, "/children/0")],
        )

        assert len(package.conflicts) == 1
        conflict = package.conflicts[0]
        assert set(conflict.entries) == {entry_a, entry_b}
        assert conflict.allowed.entry == entry_a
        assert conflict.forbidden.entry == entry_b
        assert entry_a + "#/children/0" in conflict.shared_aliases
        assert not package.is_disclosable(conflict.allowed)
        assert conflict.authorizations == (
            (entry_a, "/children/0/revenue"),
            (entry_b, "/children/0"),
        )

    def test_conflict_retains_authorizations_and_independent_results(self):
        entry = "urn:report"
        registry = opaque_registry(
            [
                (
                    entry,
                    {
                        "outer": {"allowed": 1, "forbidden": 2},
                        "independent": 9,
                    },
                ),
            ],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/outer/allowed"), (entry, "/independent")],
            forbidden=[(entry, "/outer")],
        )

        assert len(package.conflicts) == 1
        conflict = package.conflicts[0]
        assert conflict.authorizations == (
            (entry, "/outer/allowed"),
            (entry, "/outer"),
        )
        # The independent field survives; the coupled one is withheld.
        assert package.withheld_fields == (
            package.field(entry, "/outer/allowed"),
        )
        assert package.deliverable_fields == (
            package.field(entry, "/independent"),
        )
        assert package.registry.contents(entry) == {"independent": 9}

    def test_parent_child_fields_conflict_within_one_entry(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"outer": {"allowed": 1, "forbidden": 2}})],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/outer/allowed")],
            forbidden=[(entry, "/outer")],
        )

        assert len(package.conflicts) == 1
        assert package.conflicts[0].entries == (entry,)
        assert not package.is_disclosable(
            package.conflicts[0].allowed,
        )

    def test_disjoint_fields_have_no_conflicts(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100, "cost": 42})])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        assert package.conflicts == ()
        assert package.is_disclosable(package.field(entry, "/revenue"))

    def test_separable_leaves_in_shared_subresource_need_not_conflict(self):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        shared = {"revenue": 100, "cost": 42}
        root_a = ID_AND_CHILDREN.create_resource(
            {"ID": entry_a, "children": [dict(shared)]},
        )
        root_b = ID_AND_CHILDREN.create_resource(
            {"ID": entry_b, "children": [dict(shared)]},
        )
        registry = [root_a, root_b] @ Registry()

        package = build_disclosure_package(
            registry,
            allowed=[(entry_a, "/children/0/revenue")],
            forbidden=[(entry_b, "/children/0/cost")],
        )

        assert package.conflicts == ()
        assert package.explain(entry_a + "#/children/0/revenue") == 100
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry_a + "#/children/0/cost")
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry_b + "#/children/0/cost")

    def test_equal_value_across_entries_is_coupled_as_a_conflict(self):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        registry = opaque_registry(
            [(entry_a, {"figure": 99}), (entry_b, {"figure": 99})],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry_a, "/figure")],
            forbidden=[(entry_b, "/figure")],
        )

        assert len(package.conflicts) == 1
        assert set(package.conflicts[0].entries) == {entry_a, entry_b}
        with pytest.raises(exceptions.Unresolvable):
            package.explain(entry_a + "#/figure")


class TestVerify:
    def test_fresh_package_verifies(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "cost": 42})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        verification = package.verify()

        assert verification.ok
        assert verification.checked == 1
        assert verification.boundaries >= 1
        assert all(not each.reaches for each in verification.reachability)

    def test_missing_explanation_is_reported_against_the_entry(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "cost": 42})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        tampered = _with_contents(
            package,
            {entry: {"cost": 42}},
        )
        verification = tampered.verify()

        assert not verification.ok
        assert "missing-explanation" in {
            problem.kind for problem in verification.problems
        }
        assert entry + "#/revenue" in {
            problem.ref
            for problem in verification.problems
            if problem.kind == "missing-explanation"
        }

    def test_accidentally_included_internal_content_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "cost": 42})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )

        tampered = _with_contents(
            package,
            {entry: {"revenue": 100, "cost": 42}},
        )
        verification = tampered.verify()

        assert not verification.ok
        kinds = {problem.kind for problem in verification.problems}
        assert "undeclared-content" in kinds
        assert entry + "#/cost" in {
            problem.ref for problem in verification.problems
        }

    def test_unapproved_contract_in_delivery_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        tampered = _with_contents(
            package,
            {entry: {"revenue": 100}, "urn:internal": {"secret": 1}},
        )
        verification = tampered.verify()

        assert not verification.ok
        assert "undeclared-content" in {
            problem.kind for problem in verification.problems
        }
        assert "urn:internal" in {
            problem.ref for problem in verification.problems
        }

    def test_forbidden_anchor_reachable_is_reported(self):
        entry = "urn:report"
        document = {"anchors": {"ledger": {"cost": 42}}, "revenue": 100}
        resource = ID_AND_CHILDREN.create_resource(document)
        registry = Registry().with_resource(entry, resource)
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/anchors/ledger")],
        )

        # Delivering the whole original contract (with its specification, so
        # anchors remain resolvable) would expose the anchor too.
        tampered = _with_contents(
            package,
            {entry: document},
            specification=ID_AND_CHILDREN,
        )
        verification = tampered.verify()

        assert not verification.ok
        reachable = {
            each.ref for each in verification.reachability if each.reaches
        }
        assert entry + "#ledger" in reachable

    def test_changed_explanation_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        tampered = _with_contents(package, {entry: {"revenue": 999}})
        verification = tampered.verify()

        assert not verification.ok
        assert {problem.kind for problem in verification.problems} == {
            "missing-explanation",
        }

    def test_underscored_verification_of_untouched_package(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        assert package.verify().ok
        assert package.verify().ok  # repeated verification is stable


class TestOfflinePackage:
    def test_dump_load_round_trip_verifies(self, tmp_path):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "cost": {"deep": 42}})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost/deep")],
        )

        path = tmp_path / "package.json"
        package.dump(path)
        loaded = load(path)

        assert loaded.registry.contents(entry) == {"revenue": 100}
        assert loaded.verify().ok

    def test_dump_is_byte_deterministic(self, tmp_path):
        registry = opaque_registry(
            [("urn:report", {"a": 1, "b": 2})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[("urn:report", "/a")],
            forbidden=[("urn:report", "/b")],
        )

        first = tmp_path / "one.json"
        second = tmp_path / "two.json"
        package.dump(first)
        package.dump(second)

        assert first.read_bytes() == second.read_bytes()
        data = json.loads(first.read_text())
        assert data["format"] == FORMAT

    def test_offline_package_does_not_carry_forbidden_values(self, tmp_path):
        registry = opaque_registry(
            [("urn:report", {"public": "ok", "secret": "internal-only"})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[("urn:report", "/public")],
            forbidden=[("urn:report", "/secret")],
        )

        path = tmp_path / "package.json"
        package.dump(path)

        assert "internal-only" not in path.read_text()

    def test_tampered_offline_package_fails_verification(self, tmp_path):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "cost": 42})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/cost")],
        )
        path = tmp_path / "package.json"
        package.dump(path)

        data = json.loads(path.read_text())
        data["entries"][entry] = {"revenue": 100, "cost": 42}
        path.write_text(json.dumps(data))

        verification = load(path).verify()

        assert not verification.ok
        assert entry + "#/cost" in {
            problem.ref for problem in verification.problems
        }

    def test_wrong_format_is_rejected(self, tmp_path):
        path = tmp_path / "package.json"
        path.write_text(json.dumps({"format": "something-else"}))

        with pytest.raises(ValueError, match="Unrecognized"):
            load(path)


class TestBoundedVerification:
    def test_mutually_referencing_contracts_terminate(self, tmp_path):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        registry = opaque_registry(
            [
                (entry_a, {"revenue": 100, "$ref": entry_b}),
                (entry_b, {"revenue": 100, "$ref": entry_a}),
            ],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry_a, "/revenue"), (entry_b, "/revenue")],
            forbidden=[(entry_b, "/$ref")],
        )

        path = tmp_path / "package.json"
        package.dump(path)
        assert load(path).verify().ok

    def test_delivery_strips_self_references(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"revenue": 100, "$ref": entry + "#/revenue"})],
        )

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/$ref")],
        )

        assert package.registry.contents(entry) == {"revenue": 100}
        assert package.verify().ok

    def test_shared_cyclic_subresources_terminate(self):
        entry_a = "urn:org-a/report"
        entry_b = "urn:org-b/report"
        child = {"ID": "urn:shared", "revenue": 100, "$ref": "urn:shared"}
        root_a = ID_AND_CHILDREN.create_resource(
            {"ID": entry_a, "children": [dict(child)]},
        )
        root_b = ID_AND_CHILDREN.create_resource(
            {"ID": entry_b, "children": [dict(child)]},
        )
        registry = [root_a, root_b] @ Registry()

        package = build_disclosure_package(
            registry,
            allowed=[
                (entry_a, "/children/0/revenue"),
                (entry_b, "/children/0/revenue"),
            ],
            forbidden=[(entry_a, "/children/0/$ref")],
        )

        assert package.verify().ok

    def test_anchor_only_alias_is_not_a_pointer_conflict(self):
        entry = "urn:report"
        document = {
            "anchors": {"ledger": {"cost": 42}, "other": {"cost": 43}},
            "revenue": 100,
        }
        resource = ID_AND_CHILDREN.create_resource(document)
        registry = Registry().with_resource(entry, resource)

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
            forbidden=[(entry, "/anchors/ledger")],
        )

        assert package.conflicts == ()
        assert package.explain(entry + "#/revenue") == 100

    def test_allowed_anchor_alias_against_forbidden_pointer(self):
        entry = "urn:report"
        document = {
            "anchors": {"ledger": {"cost": 42}},
            "revenue": 100,
        }
        resource = ID_AND_CHILDREN.create_resource(document)
        registry = Registry().with_resource(entry, resource)

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/anchors/ledger")],
            forbidden=[(entry, "/revenue")],
        )

        # The allowed field is also reachable through a plain-name anchor in
        # the original contract, but the surrogate is opaque, so the anchor
        # alias is recorded metadata and deliberately not materialized.
        assert (
            entry + "#ledger"
            in package.field(
                entry,
                "/anchors/ledger",
            ).aliases
        )
        assert package.explain(entry + "#/anchors/ledger") == {"cost": 42}
        assert package.conflicts == ()

    def test_adjacent_leaves_in_an_array_share_a_container(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"rows": [{"v": 1, "w": 2}]})])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/rows/0/v"), (entry, "/rows/0/w")],
        )

        assert package.registry.contents(entry) == {
            "rows": [{"v": 1, "w": 2}],
        }
        assert package.verify().ok

    def test_identical_leaves_under_different_pointers_are_coupled(self):
        entry = "urn:report"
        document = {"left": {"shared": 1}, "right": {"shared": 1}}
        registry = opaque_registry([(entry, document)])

        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/left/shared")],
            forbidden=[(entry, "/right/shared")],
        )

        # Byte-identical leaves are indistinguishable under any alias, so a
        # delivery of one cannot help but disclose the other. The field is
        # therefore withheld, and nothing about it is delivered.
        assert len(package.conflicts) == 1
        assert package.conflicts[0].shared_aliases == (
            entry + "#/left/shared",
            entry + "#/right/shared",
        )
        assert package.withheld_fields == (
            package.field(entry, "/left/shared"),
        )
        # With nothing deliverable left, the contract is not published at all.
        assert package.entries == ()
        assert package.verify().ok


class TestInternalConsistency:
    def test_unknown_field_is_not_disclosable(self):
        registry = opaque_registry([("urn:report", {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[("urn:report", "/revenue")],
        )
        stray = type(package.field("urn:report", "/revenue"))(
            entry="urn:report",
            pointer="/cost",
            explanation=42,
            aliases=("urn:report#/cost",),
        )

        assert not package.is_disclosable(stray)

    def test_short_recorded_shape_falls_back_to_map(self, tmp_path):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"outer": {"inner": 1}})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/outer/inner")],
        )
        data = json.loads(json.dumps(package.to_dict()))
        for allowed in data["allowed"]:
            allowed["shape"] = []

        path = tmp_path / "package.json"
        path.write_text(json.dumps(data))

        assert load(path).verify().ok

    def test_delivering_extra_array_entries_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"rows": [{"v": 1}]})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/rows/0")],
        )

        tampered = _with_contents(
            package,
            {entry: {"rows": [{"v": 1}, {"v": 2}]}},
        )
        verification = tampered.verify()

        assert not verification.ok
        assert entry + "#/rows/1" in {
            problem.ref for problem in verification.problems
        }

    def test_delivering_missing_array_entries_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry(
            [(entry, {"rows": [{"v": 1}, {"v": 2}]})],
        )
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/rows/0"), (entry, "/rows/1")],
        )

        tampered = _with_contents(package, {entry: {"rows": [{"v": 1}]}})
        verification = tampered.verify()

        assert not verification.ok
        assert entry + "#/rows/1" in {
            problem.ref for problem in verification.problems
        }

    def test_replacing_the_root_with_a_scalar_is_reported(self):
        entry = "urn:report"
        registry = opaque_registry([(entry, {"revenue": 100})])
        package = build_disclosure_package(
            registry,
            allowed=[(entry, "/revenue")],
        )

        tampered = _with_contents(package, {entry: 100})
        verification = tampered.verify()

        assert not verification.ok
        assert entry in {problem.ref for problem in verification.problems}
        assert verification.for_entry(entry) == verification.problems
        assert verification.for_entry("urn:somewhere-else") == ()


def _with_contents(package, contents, specification=Specification.OPAQUE):
    return DisclosurePackage(
        registry=Registry().with_resources(
            [
                (uri, specification.create_resource(contents=each))
                for uri, each in contents.items()
            ],
        ),
        allowed_fields=package.allowed_fields,
        forbidden_fields=package.forbidden_fields,
        conflicts=package.conflicts,
    )
