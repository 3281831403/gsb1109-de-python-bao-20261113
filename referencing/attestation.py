"""
Attested source management for external resources.

This module governs *how* an external resource (a dictionary, a schema, ...)
may be read when its origin can be withdrawn, mirrored, or re-attested.

A *logical* resource is addressed by a stable name, but its bytes may be
served by one of several concrete `Source` objects -- an original origin or a
mirror. Two mechanisms decide whether a concrete source is trustworthy:

* an `Attestation` is an approval document. A *partial* attestation only
  certifies that a named set of business terms are equivalent to the
  approved contract, whereas a *full* attestation certifies an entire
  document, binding it to a content digest;
* a local `Receipt` records the result of actually reading a source and
  reconciling its bytes against what was attested. No authenticated
  conclusion is ever produced without a receipt whose digest matches.

Withdrawal only changes what *new* reads may use. Already frozen
`FrozenDelivery` objects keep both the actual bytes that were delivered and
the approval basis behind them, so historical deliveries remain auditable
even after every source is withdrawn.

The central object is a `Ledger`. It is immutable: every operation that
changes approvals, withdrawals, or redirects returns a new ledger. At
acceptance time `Ledger.acceptance` classifies every entry for a logical
resource into one of three `SourceStatus` categories:

* `SourceStatus.AVAILABLE` -- safe to keep reading, with a matching receipt;
* `SourceStatus.PENDING` -- an ingested entry that must wait for a new
  effective attestation (withdrawn, or attestation absent /
  non-reconcilable), and can recover once one is registered;
* `SourceStatus.ORPHANED` -- an entry with no ingested source behind it, so
  nobody is able to take over even if it is re-approved.

The categories are decided per entry, so a single acceptance report may
contain all three at once. A slow but healthy source never blocks on a
failed one: reads of one source only consult that source's own approval and
receipt.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING
import hashlib
import json

from attrs import evolve
from rpds import HashTrieMap, HashTrieSet

from referencing import exceptions
from referencing._attrs import frozen

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
    from typing import Any



def canonical_digest(contents: Any, *, algorithm: str = "sha256") -> str:
    """
    Compute a stable digest of some (JSON) contents.

    The contents are serialized with sorted keys and no whitespace so that
    two documents which are semantically equal produce the same digest even
    if their original key ordering differed.
    """
    serialized = json.dumps(
        contents,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.new(algorithm, serialized).hexdigest()


class AttestationKind(Enum):
    """
    How much of a document an attestation certifies.
    """

    #: Only the listed business terms are certified equivalent.
    PARTIAL = "partial"
    #: The entire document is certified against its digest.
    FULL = "full"


class SourceStatus(Enum):
    """
    The acceptance category of one concrete source entry.
    """

    #: Safe to keep reading: an effective attestation matches a local read.
    AVAILABLE = "available"
    #: A plausible entry that must wait for a new effective attestation.
    PENDING = "pending"
    #: An entry with no ingested source behind it; nobody can take over.
    ORPHANED = "orphaned"


@frozen
class Attestation:
    """
    An approval document certifying some source contents.

    A *full* attestation (``kind=AttestationKind.FULL``) certifies an entire
    document. Its ``digest`` must equal the digest of the actual contents
    served by the source it approves, and ``terms`` must be empty.

    A *partial* attestation certifies only that the named business ``terms``
    are present and equivalent to the approved contract. It never
    authenticates the whole document, so it carries no digest and content
    reconciliation is performed term by term rather than over the whole
    document.
    """

    logical: str
    source: str
    kind: AttestationKind
    digest: str | None = None
    terms: HashTrieSet[str] = HashTrieSet()

    @classmethod
    def full(cls, logical: str, source: str, digest: str) -> Attestation:
        """
        Create a full-document attestation bound to a content digest.
        """
        return cls(
            logical=logical,
            source=source,
            kind=AttestationKind.FULL,
            digest=digest,
            terms=HashTrieSet(),
        )

    @classmethod
    def partial(
        cls,
        logical: str,
        source: str,
        terms: Iterable[str],
    ) -> Attestation:
        """
        Create a partial attestation covering only the given terms.
        """
        return cls(
            logical=logical,
            source=source,
            kind=AttestationKind.PARTIAL,
            digest=None,
            terms=HashTrieSet(terms),
        )

    def is_full(self) -> bool:
        """
        Whether this attestation certifies an entire document.
        """
        return self.kind is AttestationKind.FULL


@frozen
class Source:
    """
    A concrete location able to serve the contents of a logical resource.
    """

    logical: str
    path: str
    contents: Any

    def actual_digest(self) -> str:
        """
        The digest of the bytes this source actually serves.
        """
        return canonical_digest(self.contents)


@frozen
class Receipt:
    """
    The local evidence produced by reading and verifying one source.

    A receipt is the *local* acceptance record: it captures the digest of the
    bytes actually read, the digest the governing attestation expected, and
    whether the two reconcile. Only a matching receipt can back an
    authenticated read.
    """

    source: str
    actual_digest: str
    expected_digest: str | None
    matched: bool
    terms: HashTrieSet[str] = HashTrieSet()

    @classmethod
    def verified(
        cls,
        source: str,
        actual_digest: str,
        expected_digest: str | None,
        *,
        terms: Iterable[str] = (),
    ) -> Receipt:
        """
        Build a receipt whose local read reconciles with its attestation.
        """
        return cls(
            source=source,
            actual_digest=actual_digest,
            expected_digest=expected_digest,
            matched=True,
            terms=HashTrieSet(terms),
        )

    @classmethod
    def mismatched(
        cls,
        source: str,
        actual_digest: str,
        expected_digest: str | None,
    ) -> Receipt:
        """
        Build a receipt whose local read contradicts its attestation.
        """
        return cls(
            source=source,
            actual_digest=actual_digest,
            expected_digest=expected_digest,
            matched=False,
            terms=HashTrieSet(),
        )


@frozen
class EntryVerdict:
    """
    The acceptance verdict for one concrete source entry, with evidence.
    """

    source: str
    status: SourceStatus
    receipt: Receipt | None
    attestation: Attestation | None
    reason: str


@frozen
class AcceptanceReport:
    """
    The three-way acceptance view of one logical resource.

    Every known entry of the logical resource appears in exactly one of the
    three categories. Each `EntryVerdict` carries the original attestation
    (when one exists) and the local receipt (when a local read was possible),
    so every conclusion can be re-checked against the approval document and
    a fresh local read.
    """

    logical: str
    verdicts: HashTrieMap[str, EntryVerdict]

    def entries(self, status: SourceStatus) -> tuple[str, ...]:
        """
        Return the source paths in the given category, sorted.
        """
        return tuple(
            sorted(
                path
                for path, verdict in self.verdicts.items()
                if verdict.status is status
            ),
        )

    @property
    def available(self) -> tuple[str, ...]:
        """
        Entries that are safe to keep reading.
        """
        return self.entries(SourceStatus.AVAILABLE)

    @property
    def pending(self) -> tuple[str, ...]:
        """
        Entries that must wait for a new effective attestation.
        """
        return self.entries(SourceStatus.PENDING)

    @property
    def orphaned(self) -> tuple[str, ...]:
        """
        Entries with nobody able to take over.
        """
        return self.entries(SourceStatus.ORPHANED)

    def verdict_for(self, source: str) -> EntryVerdict:
        """
        Return the verdict recorded for a concrete source path.
        """
        try:
            return self.verdicts[source]
        except KeyError:
            raise exceptions.NoSuchResource(ref=source) from None

    def __iter__(self) -> Iterator[str]:
        return iter(self.verdicts)


@frozen
class FrozenDelivery:
    """
    An immutable record of a delivery made before later withdrawals.

    It preserves both the actual contents that were delivered and the
    approval basis (the attestation and the matching local receipt) in force
    at delivery time. Withdrawing a source never alters or removes a frozen
    delivery, so historical submissions remain fully auditable.
    """

    logical: str
    source: str
    contents: Any
    attestation: Attestation
    receipt: Receipt

    def recheck(self) -> bool:
        """
        Re-verify the frozen evidence against the delivered contents.

        Returns whether the delivered contents still reconcile with the
        receipt and the attestation recorded at delivery time.
        """
        if not self.receipt.matched:
            return False
        if canonical_digest(self.contents) != self.receipt.actual_digest:
            return False
        if self.attestation.is_full():
            return self.receipt.actual_digest == self.attestation.digest
        return True


@frozen
class Ledger:
    """
    An immutable record of sources, attestations, withdrawals, and redirects.

    Sources are grouped under their stable logical name. Attestations are
    keyed by the concrete source path they approve; a redirect maps one
    concrete path to another source which should serve in its place.

    Every mutating method returns a new `Ledger`, leaving the receiver
    untouched, which means a `FrozenDelivery` and the ledger state that
    produced it can never drift apart.
    """

    _sources: HashTrieMap[str, Source] = HashTrieMap()
    _attestations: HashTrieMap[str, Attestation] = HashTrieMap()
    _withdrawn: HashTrieSet[str] = HashTrieSet()
    _redirects: HashTrieMap[str, str] = HashTrieMap()
    _digest: Callable[[Any], str] = staticmethod(canonical_digest)

    # ------------------------------------------------------------------ #
    # Construction
    # ------------------------------------------------------------------ #
    def register(self, source: Source) -> Ledger:
        """
        Register a concrete source under its logical resource name.
        """
        return evolve(
            self,
            sources=self._sources.insert(source.path, source),
        )

    def register_many(self, sources: Iterable[Source]) -> Ledger:
        """
        Register several concrete sources at once.
        """
        sources_map = self._sources
        for source in sources:
            sources_map = sources_map.insert(source.path, source)
        return evolve(self, sources=sources_map)

    def attest(self, attestation: Attestation) -> Ledger:
        """
        Record an approval document for the concrete source it names.
        """
        return evolve(
            self,
            attestations=self._attestations.insert(
                attestation.source,
                attestation,
            ),
        )

    def withdraw(self, source: str) -> Ledger:
        """
        Mark a concrete source as withdrawn for all future reads.

        Withdrawal is late-safe: it never affects an already frozen delivery.
        """
        if source not in self._sources:
            raise exceptions.NoSuchResource(ref=source)
        return evolve(self, withdrawn=self._withdrawn.insert(source))

    def redirect(self, source: str, target: str) -> Ledger:
        """
        Switch reads of ``source`` over to the ``target`` source.

        The target must be a registered source. Cycles -- including a
        self-redirect -- are rejected with `CircularSourceSwitch`.
        """
        if target not in self._sources:
            raise exceptions.NoSuchResource(ref=target)
        # Build the chain that the new edge would produce and look for a
        # revisit, so a cycle only formed by *this* edge is also caught.
        chain: list[str] = [source]
        seen: set[str] = {source}
        current = target
        while current not in seen:
            seen.add(current)
            chain.append(current)
            if current not in self._redirects:
                break
            current = self._redirects[current]
        else:
            raise exceptions.CircularSourceSwitch(
                ref=source,
                chain=(*chain, current),
            )
        return evolve(
            self,
            redirects=self._redirects.insert(source, target),
        )

    # ------------------------------------------------------------------ #
    # Inspection
    # ------------------------------------------------------------------ #
    def is_withdrawn(self, source: str) -> bool:
        """
        Whether a concrete source has been withdrawn.
        """
        return source in self._withdrawn

    def attestation_for(self, source: str) -> Attestation | None:
        """
        Return the current attestation approving a source, if any.
        """
        return self._attestations.get(source)

    def sources_for(self, logical: str) -> tuple[Source, ...]:
        """
        Return every registered source for a logical name, sorted by path.
        """
        return tuple(
            sorted(
                (
                    source
                    for source in self._sources.values()
                    if source.logical == logical
                ),
                key=lambda each: each.path,
            ),
        )

    def entry_paths_for(self, logical: str) -> tuple[str, ...]:
        """
        Return every concrete entry path known for a logical name.

        This includes both registered sources and paths that only have an
        attestation on record, so an entry whose concrete source was never
        ingested still appears during acceptance (as an orphaned entry).
        """
        paths = {source.path for source in self.sources_for(logical)}
        paths.update(
            path
            for path, attestation in self._attestations.items()
            if attestation.logical == logical
        )
        return tuple(sorted(paths))

    def effective_source(self, source: str) -> str:
        """
        Resolve a concrete source path through redirects to its terminal.

        Follows the chain of switches, guarding against cycles. A source with
        no redirect resolves to itself.
        """
        return self._redirect_chain(source)[-1]

    def _redirect_chain(self, source: str) -> tuple[str, ...]:
        chain: list[str] = [source]
        seen: set[str] = {source}
        current = source
        while current in self._redirects:
            current = self._redirects[current]
            if current in seen:
                raise exceptions.CircularSourceSwitch(
                    ref=source,
                    chain=(*chain, current),
                )
            seen.add(current)
            chain.append(current)
        return tuple(chain)

    # ------------------------------------------------------------------ #
    # Local verification (receipts)
    # ------------------------------------------------------------------ #
    def read(self, source: str) -> Receipt:
        """
        Perform a local read of a source and reconcile it with its approval.

        The read only consults the named source's own attestation and bytes,
        so a delay or failure elsewhere can never block it. Returns the local
        `Receipt` regardless of whether it matches; callers decide whether a
        mismatched receipt is acceptable.
        """
        if source not in self._sources:
            raise exceptions.NoSuchResource(ref=source)
        concrete = self.effective_source(source)
        served = self._sources[concrete]
        attestation = self._attestations.get(concrete)
        actual_digest = self._digest(served.contents)
        if attestation is None:
            return Receipt.mismatched(concrete, actual_digest, None)
        if attestation.is_full():
            if actual_digest == attestation.digest:
                return Receipt.verified(
                    concrete,
                    actual_digest,
                    attestation.digest,
                )
            return Receipt.mismatched(
                concrete,
                actual_digest,
                attestation.digest,
            )
        # A partial attestation authenticates only its named terms.
        present = self._present_terms(served, attestation)
        if present == set(attestation.terms):
            return Receipt.verified(
                concrete,
                actual_digest,
                expected_digest=None,
                terms=attestation.terms,
            )
        return Receipt.mismatched(concrete, actual_digest, None)

    @staticmethod
    def _present_terms(source: Source, attestation: Attestation) -> set[str]:
        contents = source.contents
        if not isinstance(contents, dict):
            return set()
        return {term for term in attestation.terms if term in contents}

    def authenticated_read(self, source: str) -> FrozenDelivery:
        """
        Read a source and produce an authenticated, frozen delivery.

        A delivery is only produced when the source is not withdrawn and its
        local read reconciles with an effective attestation. Otherwise no
        authenticated conclusion is emitted:

        * an unknown source raises `NoSuchResource`;
        * a redirect cycle raises `CircularSourceSwitch`;
        * a withdrawn source, or one without an effective attestation, raises
          `UnauthenticatedSource`;
        * contents that contradict a full attestation raise
          `AttestationMismatch`.
        """
        if source not in self._sources:
            raise exceptions.NoSuchResource(ref=source)
        concrete = self.effective_source(source)
        if concrete in self._withdrawn:
            raise exceptions.UnauthenticatedSource(ref=concrete)

        attestation = self._attestations.get(concrete)
        receipt = self.read(source)
        if attestation is not None and receipt.matched:
            served = self._sources[concrete]
            return FrozenDelivery(
                logical=served.logical,
                source=concrete,
                contents=served.contents,
                attestation=attestation,
                receipt=receipt,
            )

        if attestation is not None and attestation.is_full():
            expected = attestation.digest
            if expected is not None and expected != receipt.actual_digest:
                raise exceptions.AttestationMismatch(
                    ref=concrete,
                    expected=expected,
                    actual=receipt.actual_digest,
                )
        raise exceptions.UnauthenticatedSource(ref=concrete)

    # ------------------------------------------------------------------ #
    # Acceptance
    # ------------------------------------------------------------------ #
    def acceptance(self, logical: str) -> AcceptanceReport:
        """
        Classify every entry of a logical resource for acceptance.

        Every known entry path for the logical name -- registered sources as
        well as paths that only carry an attestation -- is placed in exactly
        one of the three `SourceStatus` categories, each verdict carrying the
        original attestation and, when a local read was possible, the local
        receipt:

        * `SourceStatus.AVAILABLE`: an unwithdrawn, ingested source whose
          attestation reconciles with a local read, safe to keep reading;
        * `SourceStatus.PENDING`: an ingested source that is withdrawn, or
          lacks an effective reconciling attestation, recoverable once a new
          attestation is registered;
        * `SourceStatus.ORPHANED`: an entry with no ingested source behind
          it at all, so nobody can take over even with re-approval.

        Because the categories are decided per entry rather than by the fate
        of the whole resource, a single report can contain all three at once.
        """
        verdicts = HashTrieMap()
        for path in self.entry_paths_for(logical):
            source = self._sources.get(path)
            if source is None:
                attestation = self._attestations.get(path)
                verdicts = verdicts.insert(
                    path,
                    EntryVerdict(
                        source=path,
                        status=SourceStatus.ORPHANED,
                        receipt=None,
                        attestation=attestation,
                        reason="no ingested source can serve this entry",
                    ),
                )
            else:
                verdicts = verdicts.insert(path, self._verdict_for(source))
        return AcceptanceReport(logical=logical, verdicts=verdicts)

    def _verdict_for(self, source: Source) -> EntryVerdict:
        attestation = self._attestations.get(source.path)
        receipt = self._safe_read(source.path)
        if source.path in self._withdrawn:
            return EntryVerdict(
                source=source.path,
                status=SourceStatus.PENDING,
                receipt=receipt,
                attestation=attestation,
                reason="withdrawn: awaiting a new effective attestation",
            )
        if attestation is not None and receipt is not None and receipt.matched:
            return EntryVerdict(
                source=source.path,
                status=SourceStatus.AVAILABLE,
                receipt=receipt,
                attestation=attestation,
                reason="attestation reconciles with a local read",
            )
        if attestation is None:
            reason = "no attestation on record"
        elif receipt is None:
            reason = "source could not be read locally"
        else:
            reason = "attestation does not reconcile with actual contents"
        return EntryVerdict(
            source=source.path,
            status=SourceStatus.PENDING,
            receipt=receipt,
            attestation=attestation,
            reason=reason,
        )

    def _safe_read(self, source: str) -> Receipt | None:
        try:
            return self.read(source)
        except exceptions.NoSuchResource:
            return None
        except exceptions.CircularSourceSwitch:
            return None

    def serve(self, logical: str) -> FrozenDelivery:
        """
        Produce an authenticated delivery for a logical resource.

        Prefers an available entry and never blocks on a failed one. Raises
        `NoAcceptingSource` if no ingested entry is currently authenticated.
        """
        report = self.acceptance(logical)
        for path in report.available:
            return self.authenticated_read(path)
        raise exceptions.NoAcceptingSource(ref=logical)
