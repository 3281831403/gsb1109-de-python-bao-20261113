"""
Build and verify field-scoped contract deliveries across trust boundaries.

Two organizations may agree to jointly explain some report fields while each
keeps an internal contract forbidding disclosure of others. This module turns
an internal `Registry` (the *original entry points*) into a second, offline
registry which can be handed over:

* each *allowed* field keeps the exact same explanation it had through the
  original entry point, now served from an opaque surrogate resource;
* each *forbidden* field is unreachable, including every alias (JSON pointer,
  plain-name anchor, crawled subresource URI, or undeclared duplicate
  location) through which it could otherwise be reached -- surrogates carry
  only the listed allowed subtrees, so no undeclared part of the original
  contract is carried over;
* surrogate resources use `Specification.OPAQUE`, so they deliberately expose
  no identifiers, anchors or subresources. A surrogate only attests the
  equivalence of the listed fields -- it cannot endorse the whole original
  contract.

The delivery is limited to the contracts and fields which were approved:
contracts which never appear in an authorization are not published, and
fields which were never declared allowed are never materialized, even when
they live in a shared subresource which also holds an allowed field.

When a shared subresource makes the two requirements mutually impossible, the
conflicting entry points and fields are reported instead of silently leaking
data. Each `Conflict` retains the authorizations (the allowed and forbidden
declarations) which caused it, while `DisclosurePackage.deliverable_fields`
keeps the independent results which can still be handed over. Fields involved
in a conflict are withheld from the surrogate.

`DisclosurePackage.dump` writes the *actual* package -- the delivered bytes
plus the approved materials a reviewer needs -- and `load` reads it back.
`DisclosurePackage.verify` then checks that the bytes reproduce exactly the
approved explanations and carry nothing else, so both a missing explanation
and an accidentally included internal definition are reported against a real
entry point. Verification inspects only a finite set of entry points, field
pointers and aliases and never follows reference chains, so contracts which
refer to one another cannot make it run forever.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from copy import deepcopy
from typing import Any, Generic
from urllib.parse import urldefrag, urljoin
import json

from referencing import exceptions
from referencing._attrs import frozen
from referencing._core import Registry, Specification
from referencing.typing import URI, D

#: A JSON pointer segment, decoded into a key or array index.
Segment = int | str

#: The marker stored in an offline package written by `DisclosurePackage.dump`.
FORMAT = "referencing.disclosure/1"

__all__ = [
    "FORMAT",
    "AliasReachability",
    "Conflict",
    "DisclosurePackage",
    "DisclosureProblem",
    "DisclosureVerification",
    "Field",
    "build_disclosure_package",
    "load",
]


class _Missing:
    """A value which the approved materials do not record."""

    def __repr__(self) -> str:  # pragma: no cover
        return "<missing>"


_MISSING = _Missing()


@frozen
class Field:
    """
    A report field, addressed the same way as in the original registry.

    The field is identified by an entry point URI plus a JSON pointer into the
    resource found there. ``aliases`` lists every reference -- the pointer
    itself, plain-name anchors, crawled subresource URIs and embedded pointer
    paths -- which resolves to the same explanation.

    ``shape`` records the kind of container found at each level from the entry
    point down to the field (``"map"``, ``"seq"``, with the last entry
    describing the field value itself). It is what lets an offline package
    rebuild the approved document structure without trusting the delivered
    bytes.
    """

    entry: URI
    pointer: str
    explanation: Any
    aliases: tuple[URI, ...]
    shape: tuple[str, ...] = ()

    @property
    def ref(self) -> URI:
        """The canonical reference for this field through its entry point."""
        return self.entry + "#" + self.pointer


@frozen
class Conflict:
    """
    A shared subresource coupling an allowed field to a forbidden one.

    The two fields cannot be served simultaneously: exposing the allowed
    explanation would also expose the forbidden node (or vice versa), even
    through an alias.

    ``fields`` holds the allowed field first and the forbidden field second.
    ``shared_aliases`` records every reference through which both fields can
    be reached, and ``authorizations`` retains the declarations which caused
    the clash so the decision can be reviewed.
    """

    entries: tuple[URI, ...]
    fields: tuple[Field, Field]
    shared_aliases: tuple[URI, ...]

    @property
    def allowed(self) -> Field:
        """The allowed field whose delivery caused the conflict."""
        return self.fields[0]

    @property
    def forbidden(self) -> Field:
        """The forbidden field which cannot be withheld independently."""
        return self.fields[1]

    @property
    def authorizations(self) -> tuple[tuple[URI, str], tuple[URI, str]]:
        """The ``(entry, pointer)`` declarations which claim both fields."""
        return (
            (self.allowed.entry, self.allowed.pointer),
            (self.forbidden.entry, self.forbidden.pointer),
        )


@frozen
class AliasReachability:
    """
    Whether a reference into a delivery still reaches its contents.

    ``ref`` is the reference checked, ``reaches`` whether anything is
    reachable there at all, and ``matches_forbidden`` whether that content
    equals a forbidden field's recorded explanation (only determinable when
    the forbidden explanation is part of the approved materials).
    """

    ref: URI
    reaches: bool
    matches_forbidden: bool


@frozen
class DisclosureProblem:
    """
    One way an actual delivery fails to match the approved materials.

    ``kind`` is one of:

    * ``"missing-explanation"`` -- an approved field cannot be reproduced
      through its entry point (or its explanation changed);
    * ``"undeclared-content"`` -- the delivery contains a contract or a node
      which no approval covers;
    * ``"forbidden-reachable"`` -- a forbidden or withheld explanation is
      reachable through one of its aliases.

    ``ref`` identifies the entry point through which the problem was found,
    and ``detail`` is human-readable evidence.
    """

    kind: str
    ref: URI
    detail: str


@frozen
class DisclosureVerification:
    """
    The result of checking an actual delivery against the approvals.

    ``checked`` counts the approved fields examined, ``boundaries`` counts
    forbidden aliases checked, and ``problems`` lists every discrepancy.
    ``ok`` is true only when nothing is wrong.
    """

    checked: int
    boundaries: int
    problems: tuple[DisclosureProblem, ...]
    reachability: tuple[AliasReachability, ...] = ()

    @property
    def ok(self) -> bool:
        """Whether the delivery exactly matches the approved materials."""
        return not self.problems

    def for_entry(self, entry: URI) -> tuple[DisclosureProblem, ...]:
        """Return the problems found through a single entry point."""
        entry = entry.rstrip("#")
        return tuple(
            problem
            for problem in self.problems
            if _entry_of(problem.ref) == entry
        )


@frozen
class DisclosurePackage(Generic[D]):
    """
    The package that may be handed to the other organization.

    ``registry`` contains one opaque surrogate per *published* entry point and
    no retrieval fallback, so any reference not explicitly published is
    unresolvable. Inspect ``conflicts`` before sharing: fields involved in a
    conflict are not considered disclosable, though the independent fields
    listed in ``deliverable_fields`` still are.
    """

    registry: Registry[D]
    allowed_fields: tuple[Field, ...]
    forbidden_fields: tuple[Field, ...]
    conflicts: tuple[Conflict, ...]

    def is_disclosable(self, field: Field) -> bool:
        """
        Return whether the given allowed field survives every conflict check.
        """
        key = (field.entry, field.pointer)
        approved = {(each.entry, each.pointer) for each in self.allowed_fields}
        if key not in approved:
            return False
        return not any(
            key == (each.entry, each.pointer)
            for conflict in self.conflicts
            for each in conflict.fields
        )

    @property
    def deliverable_fields(self) -> tuple[Field, ...]:
        """The allowed fields which can still be handed over independently."""
        return tuple(
            each for each in self.allowed_fields if self.is_disclosable(each)
        )

    @property
    def withheld_fields(self) -> tuple[Field, ...]:
        """The allowed fields withheld because of a conflict."""
        return tuple(
            each
            for each in self.allowed_fields
            if not self.is_disclosable(each)
        )

    @property
    def entries(self) -> tuple[URI, ...]:
        """The entry points present in the delivered registry, sorted."""
        return tuple(sorted(self.registry))

    def field(self, entry: URI, pointer: str) -> Field:
        """
        Return the materialized allowed field at the given entry and pointer.
        """
        for each in self.allowed_fields:
            if each.entry == entry.rstrip("#") and each.pointer == pointer:
                return each
        raise KeyError((entry, pointer))

    def explain(self, ref: URI, base_uri: URI = "") -> Any:
        """
        Explain a reference against the surrogate registry.

        Only published entry points and field-level JSON pointers resolve.
        Anchors, subresource URIs and pruned fields raise `Unresolvable`,
        matching the behavior a counterparty will observe.
        """
        uri, fragment = urldefrag(urljoin(base_uri, ref))
        resolver = self.registry.resolver(base_uri=uri)
        if not fragment:
            return resolver.lookup("#").contents
        return resolver.lookup("#" + fragment).contents

    def reaches(self, ref: URI, base_uri: URI = "") -> bool:
        """
        Whether anything at all is reachable at the given reference.

        Unlike `explain`, failures are reported as a boolean rather than
        raised, which is what a boundary check wants. No reference chain is
        followed, so this always terminates.
        """
        uri, fragment = urldefrag(urljoin(base_uri, ref))
        try:
            resolver = self.registry.resolver(base_uri=uri)
            resolver.lookup("#" + fragment)
        except (exceptions.Unresolvable, TypeError):
            # A surrogate whose contents are not a container cannot host a
            # pointer at all; treat that exactly like an absent reference.
            return False
        return True

    def verify(self) -> DisclosureVerification:
        """
        Check the actual delivery against the approved authorizations.

        Every deliverable field must still be explainable through its entry
        point with contents equal to the original explanation.  The delivered
        document must consist of exactly the approved subtrees -- no extra
        contract, key, index or nested value -- and no forbidden or withheld
        explanation may be reachable through any alias.

        The check inspects only the finite set of approved entry points,
        field pointers and aliases; it never follows references, so
        contracts which refer to one another cannot make it loop.
        """
        deliverable = self.deliverable_fields
        by_entry: dict[URI, list[Field]] = {}
        for field_ in deliverable:
            by_entry.setdefault(field_.entry, []).append(field_)
        approved_entries = set(by_entry)
        published = set(self.registry)

        problems: list[DisclosureProblem] = []
        checked = 0

        problems.extend(
            DisclosureProblem(
                kind="missing-explanation",
                ref=entry,
                detail=f"approved entry point {entry} is not delivered",
            )
            for entry in sorted(approved_entries - published)
        )
        problems.extend(
            DisclosureProblem(
                kind="undeclared-content",
                ref=entry,
                detail=f"entry point {entry} has no authorization",
            )
            for entry in sorted(published - approved_entries)
        )

        for entry in sorted(approved_entries & published):
            fields = by_entry[entry]
            expected = _assemble(fields)

            for kind, ref in _differences(
                self.registry.contents(entry),
                expected,
                entry,
            ):
                problems.append(
                    DisclosureProblem(
                        kind=kind,
                        ref=ref,
                        detail=(
                            f"{ref} is delivered but was never declared "
                            "allowed"
                            if kind == "undeclared-content"
                            else f"{ref} cannot reproduce its approved "
                            "explanation"
                        ),
                    ),
                )

            for field_ in fields:
                checked += 1
                if not self.reaches(field_.ref):
                    problems.append(
                        DisclosureProblem(
                            kind="missing-explanation",
                            ref=field_.ref,
                            detail=(
                                f"approved {field_.entry}#{field_.pointer} "
                                "cannot be reached through its entry point"
                            ),
                        ),
                    )
                    continue
                if _freeze(self.explain(field_.ref)) != _freeze(
                    field_.explanation,
                ):
                    problems.append(
                        DisclosureProblem(
                            kind="missing-explanation",
                            ref=field_.ref,
                            detail=(
                                f"approved {field_.entry}#{field_.pointer} "
                                "reaches different contents"
                            ),
                        ),
                    )

        boundary_refs: set[URI] = set()
        for field_ in (*self.forbidden_fields, *self.withheld_fields):
            boundary_refs.update(field_.aliases)
            boundary_refs.add(field_.ref)

        forbidden_explanations = {
            _freeze(each.explanation)
            for each in self.forbidden_fields
            if each.explanation is not _MISSING
        }

        reachability: list[AliasReachability] = []
        boundaries = 0
        for ref in sorted(boundary_refs):
            boundaries += 1
            reaches = self.reaches(ref)
            matches = False
            if reaches:
                matches = _freeze(self.explain(ref)) in forbidden_explanations
                problems.append(
                    DisclosureProblem(
                        kind="forbidden-reachable",
                        ref=ref,
                        detail=(
                            f"forbidden alias {ref} still resolves"
                            + (" to the forbidden contents" if matches else "")
                        ),
                    ),
                )
            reachability.append(
                AliasReachability(
                    ref=ref,
                    reaches=reaches,
                    matches_forbidden=matches,
                ),
            )

        return DisclosureVerification(
            checked=checked,
            boundaries=boundaries,
            problems=_dedupe_problems(problems),
            reachability=tuple(reachability),
        )

    def to_dict(self) -> dict[str, Any]:
        """
        Return the offline, JSON-serializable package.

        The approved materials (the allowed explanations and container
        shapes, plus the forbidden and withheld *references*) travel alongside
        the delivered resources, so a reviewer can reproduce the expected
        explanations without trusting, and without needing, the delivered
        bytes. Forbidden explanation *values* are deliberately not included.
        """
        fields = [*self.allowed_fields, *self.forbidden_fields]
        index = {
            (each.entry, each.pointer): position
            for position, each in enumerate(fields)
        }
        return {
            "format": FORMAT,
            "entries": {
                entry: self.registry.contents(entry)
                for entry in sorted(self.registry)
            },
            "allowed": [_field_dict(each) for each in self.allowed_fields],
            "forbidden": [
                _field_dict(each, explanation=False)
                for each in self.forbidden_fields
            ],
            "conflicts": [
                {
                    "entries": list(conflict.entries),
                    "fields": [
                        index[(each.entry, each.pointer)]
                        for each in conflict.fields
                    ],
                    "shared_aliases": list(conflict.shared_aliases),
                }
                for conflict in self.conflicts
            ],
        }

    def dump(self, path: Any) -> None:
        """
        Write the package to ``path`` deterministically.

        Serializing the same package twice produces identical bytes.
        """
        from pathlib import Path

        Path(path).write_text(
            json.dumps(
                self.to_dict(),
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )


def load(path: Any) -> DisclosurePackage[Any]:
    """
    Read an offline package written by `DisclosurePackage.dump`.

    The returned package's registry holds the *delivered* bytes, while its
    approved materials come from the recorded manifest. Calling `verify` on
    the result checks that the bytes actually reproduce the approved
    explanations and carry nothing else.
    """
    from pathlib import Path

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("format") != FORMAT:
        raise ValueError(  # noqa: TRY003
            f"Unrecognized disclosure package format: {data.get('format')!r}",
        )

    allowed_fields = tuple(_field_from_dict(each) for each in data["allowed"])
    forbidden_fields = tuple(
        _field_from_dict(each, missing=True) for each in data["forbidden"]
    )
    fields = [*allowed_fields, *forbidden_fields]
    conflicts = tuple(
        Conflict(
            entries=tuple(conflict["entries"]),
            fields=(
                fields[conflict["fields"][0]],
                fields[conflict["fields"][1]],
            ),
            shared_aliases=tuple(conflict["shared_aliases"]),
        )
        for conflict in data.get("conflicts", [])
    )

    registry: Registry[Any] = Registry()
    for uri, contents in data["entries"].items():
        registry = registry.with_resource(
            uri,
            Specification.OPAQUE.create_resource(contents=contents),
        )
    return DisclosurePackage(
        registry=registry,
        allowed_fields=allowed_fields,
        forbidden_fields=forbidden_fields,
        conflicts=conflicts,
    )


def build_disclosure_package(
    registry: Registry[D],
    allowed: Iterable[tuple[URI, str]],
    forbidden: Iterable[tuple[URI, str]] = (),
) -> DisclosurePackage[D]:
    """
    Construct a `DisclosurePackage` from an internal registry.

    ``allowed`` and ``forbidden`` are pairs of ``(entry_point, json_pointer)``.
    Every allowed field must remain explainable through its entry point, while
    every forbidden field -- including any alias leading to it -- must be
    unreachable in the returned package. Fields whose fates are coupled by a
    shared subresource are surfaced as conflicts and withheld.

    Only entry points which carry at least one deliverable allowed field are
    published, so an unrelated contract in the internal registry is never
    delivered.
    """
    crawled = registry.crawl()

    allowed_pairs = _dedupe(allowed)
    forbidden_pairs = _dedupe(forbidden)
    _validate_disjoint(allowed_pairs, forbidden_pairs)
    _validate_present(crawled, allowed_pairs + forbidden_pairs)

    entries = sorted(
        {entry.rstrip("#") for entry, _ in allowed_pairs + forbidden_pairs},
    )

    def materialize(pairs: list[tuple[URI, str]]) -> list[Field]:
        return [
            _field(
                crawled=crawled,
                entries=entries,
                entry=entry,
                pointer=pointer,
            )
            for entry, pointer in pairs
        ]

    allowed_fields = materialize(allowed_pairs)
    forbidden_fields = materialize(forbidden_pairs)

    conflicts = _conflicts(allowed_fields, forbidden_fields)

    conflicted = {
        (each.entry, each.pointer)
        for conflict in conflicts
        for each in conflict.fields
    }
    deliverable_by_entry: dict[URI, list[Field]] = {}
    for field_ in allowed_fields:
        if (field_.entry, field_.pointer) in conflicted:
            continue
        deliverable_by_entry.setdefault(field_.entry, []).append(field_)

    surrogate = Registry()
    for entry, fields in sorted(deliverable_by_entry.items()):
        surrogate = surrogate.with_resource(
            entry,
            Specification.OPAQUE.create_resource(contents=_assemble(fields)),
        )

    return DisclosurePackage(
        registry=surrogate,
        allowed_fields=tuple(allowed_fields),
        forbidden_fields=tuple(forbidden_fields),
        conflicts=tuple(conflicts),
    )


def _field_dict(
    field_: Field,
    *,
    explanation: bool = True,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "entry": field_.entry,
        "pointer": field_.pointer,
        "aliases": list(field_.aliases),
        "shape": list(field_.shape),
    }
    if explanation:
        data["explanation"] = field_.explanation
    return data


def _field_from_dict(
    data: Mapping[str, Any],
    *,
    missing: bool = False,
) -> Field:
    return Field(
        entry=data["entry"],
        pointer=data["pointer"],
        explanation=_MISSING if missing else data["explanation"],
        aliases=tuple(data["aliases"]),
        shape=tuple(data["shape"]),
    )


def _dedupe(
    pairs: Iterable[tuple[URI, str]],
) -> list[tuple[URI, str]]:
    seen: dict[tuple[URI, str], None] = {}
    for entry, pointer in pairs:
        if not pointer.startswith("/"):
            raise ValueError(  # noqa: TRY003
                f"Field pointers must start with '/', got {pointer!r}.",
            )
        seen.setdefault((entry.rstrip("#"), pointer), None)
    return list(seen)


def _validate_disjoint(
    allowed: list[tuple[URI, str]],
    forbidden: list[tuple[URI, str]],
) -> None:
    overlap = set(allowed) & set(forbidden)
    if overlap:
        entry, pointer = next(iter(overlap))
        raise ValueError(  # noqa: TRY003
            f"{entry}#{pointer} is listed as both allowed and forbidden.",
        )


def _validate_present(
    crawled: Registry[D],
    pairs: Sequence[tuple[URI, str]],
) -> None:
    for entry, pointer in pairs:
        crawled.resolver(base_uri=entry).lookup("#" + pointer)


def _field(
    crawled: Registry[D],
    entries: Sequence[URI],
    entry: URI,
    pointer: str,
) -> Field:
    entry = entry.rstrip("#")
    explanation = (
        crawled.resolver(base_uri=entry).lookup("#" + pointer).contents
    )
    aliases = _aliases_for(
        crawled=crawled,
        entries=entries,
        explanation=explanation,
    )
    aliases.add(entry + "#" + pointer)
    segments = _split(pointer)
    return Field(
        entry=entry,
        pointer=pointer,
        explanation=explanation,
        aliases=tuple(sorted(aliases)),
        shape=_shape(crawled[entry].contents, segments),
    )


def _shape(contents: Any, segments: Sequence[Segment]) -> tuple[str, ...]:
    kinds = [_kind(contents)]
    node = contents
    for segment in segments:
        node = _step(node, segment)
        kinds.append(_kind(node))
    return tuple(kinds)


def _kind(value: Any) -> str:
    if isinstance(value, Mapping):
        return "map"
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return "seq"
    return "leaf"


def _aliases_for(
    crawled: Registry[D],
    entries: Sequence[URI],
    explanation: Any,
) -> set[URI]:
    aliases: set[URI] = set()
    target = _freeze(explanation)

    for entry in entries:
        for segments, value in _walk(crawled[entry].contents):
            if segments and _freeze(value) == target:
                aliases.add(_make_ref(entry, segments))

    for uri in crawled:
        resource = crawled[uri]
        if _freeze(resource.contents) == target:
            aliases.add(uri.rstrip("#"))
        for anchor in resource.anchors():
            if _freeze(anchor.resource.contents) == target:
                aliases.add(uri.rstrip("#") + "#" + anchor.name)
    return aliases


def _conflicts(
    allowed_fields: Sequence[Field],
    forbidden_fields: Sequence[Field],
) -> list[Conflict]:
    conflicts: list[Conflict] = []
    for allowed in allowed_fields:
        for forbidden in forbidden_fields:
            shared = _shared_refs(allowed.aliases, forbidden.aliases)
            if not shared:
                continue
            conflicts.append(
                Conflict(
                    entries=tuple(sorted({allowed.entry, forbidden.entry})),
                    fields=(allowed, forbidden),
                    shared_aliases=tuple(shared),
                ),
            )
    return conflicts


def _shared_refs(left: Sequence[URI], right: Sequence[URI]) -> list[URI]:
    shared = set(left) & set(right)
    right_parts = [(each, _ref_parts(each)) for each in right]
    for left_ref in left:
        left_uri, left_segments = _ref_parts(left_ref)
        if left_segments is None:
            continue
        for right_ref, (right_uri, right_segments) in right_parts:
            if right_segments is None or left_uri != right_uri:
                continue
            if _is_prefix(left_segments, right_segments) or _is_prefix(
                right_segments,
                left_segments,
            ):
                shared.update({left_ref, right_ref})
    return sorted(shared)


def _ref_parts(ref: URI) -> tuple[URI, tuple[Segment, ...] | None]:
    uri, fragment = urldefrag(ref)
    if not fragment:
        return uri.rstrip("#"), ()
    if fragment.startswith("/"):
        return uri.rstrip("#"), _split(fragment)
    return uri.rstrip("#"), None


def _is_prefix(
    shorter: Sequence[Segment],
    longer: Sequence[Segment],
) -> bool:
    return tuple(longer[: len(shorter)]) == tuple(shorter)


def _assemble(fields: Sequence[Field]) -> Any:
    """
    Rebuild exactly the document justified by the given approved fields.

    Each field contributes its pointer path and its explanation; nothing else
    is present. Intermediate containers take their kind from the recorded
    ``shape`` (which distinguishes an array index from an object key).

    A field strictly inside another field's pointer is redundant -- the outer
    explanation already contains it -- and is skipped so the outer value is
    preserved exactly.
    """
    fields = _minimal(fields)
    if not fields:  # pragma: no cover - only reachable with no approvals
        return {}
    root = _container_for(_shape_kind(fields[0], 0))
    for field_ in fields:
        node = root
        segments = _split(field_.pointer)
        for depth, segment in enumerate(segments):
            last = depth == len(segments) - 1
            value = (
                deepcopy(field_.explanation)
                if last
                else _container_for(_shape_kind(field_, depth + 1))
            )
            node = _place(node, segment, value)
    return root


def _minimal(fields: Sequence[Field]) -> list[Field]:
    segments = {id(field_): _split(field_.pointer) for field_ in fields}
    kept: list[Field] = []
    for field_ in fields:
        own = segments[id(field_)]
        if any(
            other is not field_
            and len(other_segments) < len(own)
            and _is_prefix(other_segments, own)
            for other in fields
            for other_segments in (segments[id(other)],)
        ):
            continue
        kept.append(field_)
    return kept


def _shape_kind(field_: Field, depth: int) -> str:
    if depth < len(field_.shape):
        return field_.shape[depth]
    return "map"


def _container_for(kind: str) -> Any:
    return [] if kind == "seq" else {}


def _place(node: Any, segment: Segment, value: Any) -> Any:
    if isinstance(node, Mapping):
        if segment not in node:
            node[segment] = value
            return value
        return node[segment]

    index = int(segment)
    while len(node) <= index:
        node.append(None)
    if node[index] is None:
        node[index] = value
        return value
    return node[index]


def _differences(
    actual: Any,
    expected: Any,
    entry: URI,
    segments: tuple[Segment, ...] = (),
) -> Iterator[tuple[str, URI]]:
    """
    Compare a delivered document with the approved one, node by node.

    Yields ``(kind, ref)`` for every extra node (``"undeclared-content"``) and
    every missing or changed node (``"missing-explanation"``).
    """
    if _freeze(actual) == _freeze(expected):
        return

    if isinstance(actual, Mapping) and isinstance(expected, Mapping):
        for key, value in actual.items():
            ref = _make_ref(entry, (*segments, key))
            if key not in expected:
                yield "undeclared-content", ref
            else:
                yield from _differences(
                    value,
                    expected[key],
                    entry,
                    (*segments, key),
                )
        for key in expected:
            if key not in actual:
                yield (
                    "missing-explanation",
                    _make_ref(
                        entry,
                        (*segments, key),
                    ),
                )
        return

    if _is_sequence(actual) and _is_sequence(expected):
        for index, value in enumerate(actual):
            ref = _make_ref(entry, (*segments, index))
            if index >= len(expected):
                yield "undeclared-content", ref
            else:
                yield from _differences(
                    value,
                    expected[index],
                    entry,
                    (*segments, index),
                )
        for index in range(len(expected)):
            if index >= len(actual):
                yield (
                    "missing-explanation",
                    _make_ref(
                        entry,
                        (*segments, index),
                    ),
                )
        return

    yield "missing-explanation", _make_ref(entry, segments)


def _dedupe_problems(
    problems: Iterable[DisclosureProblem],
) -> tuple[DisclosureProblem, ...]:
    seen: dict[tuple[str, URI], DisclosureProblem] = {}
    for problem in problems:
        seen.setdefault((problem.kind, problem.ref), problem)
    return tuple(
        sorted(seen.values(), key=lambda each: (each.kind, each.ref)),
    )


def _entry_of(ref: URI) -> URI:
    return urldefrag(ref)[0].rstrip("#")


def _is_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))


def _walk(
    contents: Any,
    segments: tuple[Segment, ...] = (),
    ancestors: frozenset[int] = frozenset(),
) -> Iterator[tuple[tuple[Segment, ...], Any]]:
    """
    Walk a document, yielding every pointer path and value.

    ``ancestors`` tracks the objects currently being descended through, so a
    (pathological) self-referencing Python structure terminates while a value
    which merely appears twice is still visited at both of its locations.
    """
    yield segments, contents
    if id(contents) in ancestors or not _is_container(contents):
        return
    ancestors = ancestors | {id(contents)}
    if isinstance(contents, Mapping):
        for key, value in contents.items():
            yield from _walk(value, (*segments, key), ancestors)
    else:
        for index, value in enumerate(contents):
            yield from _walk(value, (*segments, index), ancestors)


def _is_container(value: Any) -> bool:
    return isinstance(value, Mapping) or _is_sequence(value)


def _split(pointer: str) -> tuple[Segment, ...]:
    return tuple(
        raw.replace("~1", "/").replace("~0", "~")
        for raw in pointer[1:].split("/")
    )


def _make_pointer(segments: Sequence[Segment]) -> str:
    return "".join(
        "/" + str(segment).replace("~", "~0").replace("/", "~1")
        for segment in segments
    )


def _make_ref(entry: URI, segments: Sequence[Segment]) -> URI:
    if not segments:
        return entry
    return entry + "#" + _make_pointer(segments)


def _freeze(value: Any) -> Any:
    if value is _MISSING:  # pragma: no cover - forbidden values are omitted
        return ("missing",)
    if isinstance(value, Mapping):
        return (
            "map",
            tuple(
                sorted(
                    ((key, _freeze(each)) for key, each in value.items()),
                    key=lambda item: repr(item[0]),
                ),
            ),
        )
    if _is_sequence(value):
        return ("seq", tuple(_freeze(each) for each in value))
    return ("atom", type(value).__name__, value)


def _step(node: Any, segment: Segment) -> Any:
    return node[_index(node, segment)]  # type: ignore[index]


def _index(node: Any, segment: Segment) -> Segment:
    if _is_sequence(node):
        return int(segment)
    return segment
