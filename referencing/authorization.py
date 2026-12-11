"""
Authorization chains and versioned evidence for merged approval packages.

The merge implemented in :mod:`referencing._core` already decides every name
from the actual resolution result.  This module makes the story the acceptance
criteria ask for directly inspectable:

* :func:`trace_chain` reconstructs, for one URI (or ``(URI, anchor)``), the
  real chain from the submitted approval(s), through the declared naming
  ranges (the authorization scope), to the resource that is actually served --
  or the blocking conflict that keeps both parties' reasons;
* :class:`AuthorizationLedger` records immutable submissions and immutable
  merge versions.  A withdrawal or a reordered re-publication creates a new
  version; earlier versions stay queryable on their own, so the evidence
  available before a withdrawal remains independently checkable.

The module is additive: it never changes registry resolution semantics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from attrs import frozen

from referencing.policy import Policy

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from referencing._core import Registry, Resource
    from referencing.typing import URI


@frozen
class Claim:
    """One approval source's contribution to a name."""

    source: str
    scopes: tuple[str, ...]
    covers: bool
    contents: Any = None


@frozen
class ChainTrace:
    """The verifiable chain for one name.

    ``status`` is one of:

    * ``"served"`` -- ``winner_contents`` is what actual resolution returns;
    * ``"blocked"`` -- an undecidable conflict; ``parties`` retains every
      competing approval's reasons;
    * ``"rejected"`` -- every claim was out of the authorized scope and the
      name is not reachable;
    * ``"absent"`` -- nothing was ever submitted for the name.
    """

    name: str
    status: str
    winner_contents: Any = None
    authority_scopes: tuple[str, ...] = ()
    parties: tuple[Claim, ...] = ()
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "winner_contents": self.winner_contents,
            "authority_scopes": list(self.authority_scopes),
            "parties": [
                {
                    "source": party.source,
                    "scopes": list(party.scopes),
                    "covers": party.covers,
                    "contents": party.contents,
                }
                for party in self.parties
            ],
            "reason": self.reason,
        }


def _policy_scopes(policy: Policy | None) -> tuple[str, ...]:
    if policy is None:
        return ()
    return tuple(sorted(str(scope) for scope in policy.scopes))


def trace_chain(
    registry: Registry[Any],
    name: URI,
    *,
    anchor: str | None = None,
    source_of_policy: dict[int, str] | None = None,
) -> ChainTrace:
    """
    Trace the authorization chain behind ``name`` in an actual registry.

    For a resource URI pass ``name=uri``.  For an anchor pass both
    ``name=uri`` and ``anchor=anchor_name``.  ``source_of_policy`` optionally
    maps ``id(policy)`` to a human-readable submission/source label (the
    ledger builds this automatically).
    """
    source_of_policy = source_of_policy or {}
    key: Any = (name, anchor) if anchor is not None else name

    conflict = registry._conflicts.get(key)
    if conflict is not None:
        parties = tuple(
            Claim(
                source=source_of_policy.get(id(policy), f"authority#{id(policy) & 0xffff:x}"),
                scopes=_policy_scopes(policy),
                covers=bool(policy.scopes and policy.covers(name)),
                contents=getattr(value, "contents", value),
            )
            for value, policy in conflict.entries
        )
        return ChainTrace(
            name=f"{name}#{anchor}" if anchor else name,
            status="blocked",
            parties=parties,
            reason=(
                "Two incompatible approval sources claim the same name under "
                "ranges neither orders; the conflict is undecidable and both "
                "parties' definitions are retained."
            ),
        )

    if anchor is not None:
        anchor_value = registry._anchors.get(key)
        if anchor_value is None:
            return ChainTrace(
                name=f"{name}#{anchor}",
                status="rejected" if name in registry._resources else "absent",
                reason="The anchor is not present in the resolved resource.",
            )
        parent = registry._resources.get(name)
        policy = registry._anchor_policies.get(key, registry._policy)
        return ChainTrace(
            name=f"{name}#{anchor}",
            status="served",
            winner_contents=anchor_value.resource.contents,
            authority_scopes=_policy_scopes(policy),
            parties=(
                Claim(
                    source=source_of_policy.get(id(policy), "merged-authority"),
                    scopes=_policy_scopes(policy),
                    covers=bool(policy.scopes and policy.covers(name)),
                    contents=anchor_value.resource.contents,
                ),
            ),
            reason="Anchor resolves through the winning authorized resource.",
        )

    resource = registry._resources.get(name)
    if resource is None:
        if registry._conflicts.get(name) is not None:
            conflict = registry._conflicts.get(name)
            parties = tuple(
                Claim(
                    source=source_of_policy.get(
                        id(policy), f"authority#{id(policy) & 0xffff:x}"
                    ),
                    scopes=_policy_scopes(policy),
                    covers=bool(policy.scopes and policy.covers(name)),
                    contents=getattr(value, "contents", value),
                )
                for value, policy in conflict.entries
            )
            return ChainTrace(
                name=name,
                status="blocked",
                parties=parties,
                reason="Blocking resource conflict retains both approval reasons.",
            )
        return ChainTrace(
            name=name,
            status="absent",
            reason="No retained resource for the name.",
        )

    policy = registry._policies.get(name, registry._policy)
    return ChainTrace(
        name=name,
        status="served",
        winner_contents=resource.contents,
        authority_scopes=_policy_scopes(policy),
        parties=(
            Claim(
                source=source_of_policy.get(id(policy), "merged-authority"),
                scopes=_policy_scopes(policy),
                covers=bool(policy.scopes and policy.covers(name)),
                contents=resource.contents,
            ),
        ),
        reason=(
            "The narrowest covering declared scope supplies the winning "
            "definition; broader general rules survive at their own names."
        ),
    )


def fingerprint(registry: Registry[Any]) -> tuple[Any, ...]:
    """
    A canonical, order-insensitive fingerprint of what a registry actually
    resolves and which conflicts it retains.
    """
    served = tuple(
        sorted(
            (uri, _stable(registry._resources[uri].contents))
            for uri in registry._resources
        )
    )
    resource_conflicts = tuple(
        sorted(
            (
                key,
                tuple(sorted(_stable(entry[0].contents) for entry in conflict.entries)),
            )
            for key, conflict in registry._conflicts.items()
            if isinstance(key, str)
        )
    )
    anchor_conflicts = tuple(
        sorted(
            (
                key,
                tuple(
                    sorted(_stable(entry[0].resource.contents) for entry in conflict.entries)
                ),
            )
            for key, conflict in registry._conflicts.items()
            if isinstance(key, tuple)
        )
    )
    return (served, resource_conflicts, anchor_conflicts)


def _stable(value: Any) -> Any:
    """Best-effort order-independent rendering of JSON-like contents."""
    if isinstance(value, dict):
        return tuple(sorted((str(k), _stable(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_stable(e) for e in value)
    return value


@dataclass(frozen=True)
class Submission:
    """An immutable original application/approval package."""

    seq: int
    source: str
    registry: Registry[Any]
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class MergeVersion:
    """An immutable merged result at a point in the publication history."""

    seq: int
    label: str
    registry: Registry[Any]
    submissions: tuple[int, ...]


class AuthorizationLedger:
    """
    Append-only history of submissions and merged versions.

    Use :meth:`add_submission` to record original approval packages,
    :meth:`publish` to merge a chosen ordered tuple of registries into a new
    immutable version, and :meth:`trace` / :meth:`evidence` to inspect the
    real chain in any retained version -- including versions produced before a
    later withdrawal.
    """

    def __init__(self) -> None:
        self._submissions: list[Submission] = []
        self._versions: list[MergeVersion] = []
        self._policy_sources: dict[int, str] = {}

    def add_submission(
        self, registry: Registry[Any], source: str | None = None
    ) -> Submission:
        seq = len(self._submissions) + 1
        label = source or f"submission-{seq}"
        submission = Submission(
            seq=seq,
            source=label,
            registry=registry,
            scopes=_policy_scopes(registry._policy),
        )
        self._submissions.append(submission)
        self._index_policies(registry, label)
        return submission

    def _index_policies(self, registry: Registry[Any], source: str) -> None:
        self._policy_sources[id(registry._policy)] = source
        for policy in registry._policies.values():
            self._policy_sources.setdefault(id(policy), source)
        for policy in registry._anchor_policies.values():
            self._policy_sources.setdefault(id(policy), source)
        for conflict in registry._conflicts.values():
            for _, policy in conflict.entries:
                self._policy_sources.setdefault(id(policy), source)

    @property
    def submissions(self) -> Sequence[Submission]:
        return tuple(self._submissions)

    @property
    def versions(self) -> Sequence[MergeVersion]:
        return tuple(self._versions)

    def publish(
        self,
        *registries: Registry[Any],
        label: str | None = None,
        submission_seqs: Iterable[int] | None = None,
    ) -> MergeVersion:
        if not registries:
            if submission_seqs is None:
                raise ValueError("publish requires at least one registry")
            chosen = [
                self._submissions[int(seq) - 1].registry for seq in submission_seqs
            ]
        else:
            chosen = list(registries)
        merged = chosen[0].combine(*chosen[1:])
        seq = len(self._versions) + 1
        version = MergeVersion(
            seq=seq,
            label=label or f"version-{seq}",
            registry=merged,
            submissions=tuple(
                sub.seq
                for sub in self._submissions
                if sub.registry in chosen or any(sub.registry is r for r in chosen)
            ),
        )
        self._versions.append(version)
        self._index_policies(merged, version.label)
        return version

    def withdraw(self, uri: URI, *, label: str | None = None) -> MergeVersion:
        """Record a new version in which ``uri`` has been withdrawn."""
        if not self._versions:
            raise ValueError("withdraw requires a published version")
        current = self._versions[-1].registry
        withdrawn = current.remove(uri)
        return self.publish(withdrawn, label=label or f"after-withdraw-{uri}")

    def version(self, seq: int) -> MergeVersion:
        return self._versions[seq - 1]

    def trace(
        self,
        name: URI,
        *,
        version: int | None = None,
        anchor: str | None = None,
    ) -> ChainTrace:
        chosen = self._versions[version - 1] if version is not None else self._versions[-1]
        return trace_chain(
            chosen.registry,
            name,
            anchor=anchor,
            source_of_policy=self._policy_sources,
        )

    def evidence(
        self,
        name: URI,
        *,
        version: int,
        anchor: str | None = None,
    ) -> ChainTrace:
        """Return the independently queryable evidence from an old version."""
        return self.trace(name, version=version, anchor=anchor)

    def fingerprint(self, version: int | None = None) -> tuple[Any, ...]:
        chosen = self._versions[version - 1] if version is not None else self._versions[-1]
        return fingerprint(chosen.registry)
