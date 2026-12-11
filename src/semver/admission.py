"""Historical admission decisions for formal batches uploaded in test format.

Partners are occasionally allowed to upload a formal batch through the test
pipeline. Such an approval:

* is issued per partner (source),
* is limited to a semantic version range,
* stays valid for a few business days only,
* can be revoked, and such a revocation may be backdated,
* may be scoped to a single build identifier,
* does not turn a prerelease into a release by itself.

This module keeps those rules in immutable records and provides a single
decision entry point with two historical views:

* the view with the information available at upload time (records backfilled
  later are invisible, revocations issued later are not yet in force),
* the view with the records completed today (backfills and revocations are
  visible).

Every positive decision names the clause that was in force; every negative
decision carries the trace of every clause that was considered. A decision
whose evidence cannot establish either verdict is reported as unverifiable
instead of being guessed.

:class:`AdmissionLedger` stores the original permit and revocation receipts
together with the moment each receipt actually arrived, so a duplicated
receipt is recognised as a duplicate instead of granting a second approval,
and a late revocation keeps its real arrival time.
"""

import bisect
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Optional, Union

from .version import Version

#: The artifact's source is not the source the clause was issued to.
REASON_SOURCE_MISMATCH = "source_mismatch"
#: The clause was not yet effective or had already expired at the view moment.
REASON_OUTSIDE_WINDOW = "outside_validity_window"
#: The clause had been revoked at or before the view moment.
REASON_REVOKED = "revoked"
#: The version number falls outside the clause's semantic version range.
REASON_OUT_OF_RANGE = "version_out_of_range"
#: A prerelease cannot be admitted by a clause that does not allow prereleases.
REASON_PRERELEASE_NOT_ALLOWED = "prerelease_not_allowed"
#: The clause is build scoped and the artifact carries a different build.
REASON_BUILD_MISMATCH = "build_mismatch"
#: The clause record has not been confirmed as a genuine original permit.
REASON_UNCONFIRMED = "unconfirmed_permit"
#: Two receipts claim the same permit with different content.
REASON_CONFLICTING_RECEIPTS = "conflicting_receipts"

#: Trace status marking the clause that actually admitted the artifact.
STATUS_APPLIED = "applied"
#: Trace status marking a clause that was considered but could not admit.
STATUS_SKIPPED = "skipped"

#: The evidence known at the view moment admits the artifact.
OUTCOME_ADMITTED = "admitted"
#: The evidence known at the view moment settles the answer as a refusal.
OUTCOME_DENIED = "denied"
#: The evidence known at the view moment cannot settle either verdict.
OUTCOME_UNVERIFIABLE = "unverifiable"

_COMPARATOR_RE = re.compile(r"^(>=|<=|==|!=|>|<)(.+)$")


def _require_aware(moment: datetime, name: str) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return moment


class VersionRange:
    """An inclusive semantic version range expressed as AND-ed comparators.

    The expression is whitespace separated comparators, for example
    ``">=1.2.0 <2.0.0"`` or ``"==3.0.0"``. A version is a member only when
    every comparator matches (logical AND).

    A prerelease version is never a member merely because its numeric parts
    fall inside the range. Membership for prereleases must be enabled
    explicitly through the ``allow_prerelease`` flag; the range itself does
    not promote prereleases to releases.

    :param expression: the comparator expression defining the range
    :raises ValueError: if the expression is empty or contains a comparator
        or version that cannot be parsed
    """

    __slots__ = ("_comparators", "_expression")

    def __init__(self, expression: str):
        if not isinstance(expression, str) or not expression.strip():
            raise ValueError("version range expression must be a non-empty string")
        comparators = tuple(token.strip() for token in expression.split())
        for comparator in comparators:
            match = _COMPARATOR_RE.match(comparator)
            if match is None:
                raise ValueError(
                    f"invalid comparator {comparator!r} in range {expression!r}"
                )
            Version.parse(match.group(2))
        self._expression = " ".join(comparators)
        self._comparators = comparators

    @property
    def expression(self) -> str:
        """The normalized comparator expression of the range."""
        return self._expression

    def contains(self, version: Version, allow_prerelease: bool = False) -> bool:
        """Return whether the version is a member of the range.

        :param version: the version to test
        :param allow_prerelease: when false (the default), every prerelease
            version is rejected even when its numeric core is inside the
            range
        :return: true if the version is a member under the prerelease policy
        """
        matched, _ = self.membership(version, allow_prerelease)
        return matched

    def membership(
        self, version: Version, allow_prerelease: bool
    ) -> tuple[bool, Optional[str]]:
        """Return the membership result together with a machine reason.

        :param version: the version to test
        :param allow_prerelease: whether prerelease versions may be members
        :return: a ``(matched, reason)`` pair; ``reason`` is ``None`` on a
            match and otherwise one of :data:`REASON_PRERELEASE_NOT_ALLOWED`
            or :data:`REASON_OUT_OF_RANGE`
        """
        if version.prerelease is not None and not allow_prerelease:
            return False, REASON_PRERELEASE_NOT_ALLOWED
        if not all(version.match(comparator) for comparator in self._comparators):
            return False, REASON_OUT_OF_RANGE
        return True, None

    def __eq__(self, other: object) -> bool:
        return isinstance(other, VersionRange) and other._expression == self._expression

    def __hash__(self) -> int:
        return hash(self._expression)

    def __repr__(self) -> str:
        return f"VersionRange({self._expression!r})"


@dataclass(frozen=True, slots=True)
class ReleaseExemption:
    """A time limited, source specific exemption clause.

    The clause is an immutable record. Revoking an approval does not mutate
    history; use :meth:`with_revocation` to derive a new record carrying the
    revocation timestamp, so views reconstructed for earlier moments still
    see the clause as it was in force then.

    :param id: stable clause identifier, quoted back on every decision the
        clause drives
    :param source: the partner (upload source) the clause was issued to
    :param version_range: the admitted versions, as a :class:`VersionRange`
        or a comparator expression string
    :param effective_from: inclusive start of the validity window
    :param effective_until: exclusive end of the validity window, or ``None``
        for an open ended clause
    :param revoked_at: point in time the revocation takes effect (inclusive),
        or ``None``. The value may be backdated; whether the revocation was
        actually knowable at a historical view moment is controlled by
        ``revocation_recorded_at``
    :param revocation_recorded_at: when the revocation record entered the
        system; defaults to ``revoked_at``. A later timestamp models a
        backdated revocation: views reconstructed for earlier moments still
        see the clause as it was in force then
    :param build: when set, only artifacts carrying this exact build
        identifier are admitted; the clause never leaks to other artifacts of
        the same priority
    :param prereleases_allowed: whether prerelease artifacts may be admitted
        under this clause; defaults to false
    :param known_at: when the record became available in the system; defaults
        to ``effective_from``. Backfilled records carry a later timestamp so
        upload-time views cannot see information that did not exist yet
    :param confirmed: whether the record is a confirmed original permit. An
        unconfirmed record never admits; it leaves the decision unverifiable
    :param note: optional human readable description of the clause
    """

    id: str
    source: str
    version_range: Union[VersionRange, str]
    effective_from: datetime
    effective_until: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revocation_recorded_at: Optional[datetime] = None
    build: Optional[str] = None
    prereleases_allowed: bool = False
    known_at: Optional[datetime] = None
    confirmed: bool = True
    note: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("exemption id must be a non-empty string")
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("exemption source must be a non-empty string")
        if isinstance(self.version_range, str):
            object.__setattr__(self, "version_range", VersionRange(self.version_range))
        elif not isinstance(self.version_range, VersionRange):
            raise TypeError("version_range must be a VersionRange or a string")
        _require_aware(self.effective_from, "effective_from")
        if self.effective_until is not None:
            _require_aware(self.effective_until, "effective_until")
            if self.effective_until <= self.effective_from:
                raise ValueError("effective_until must be later than effective_from")
        if self.revoked_at is not None:
            _require_aware(self.revoked_at, "revoked_at")
            recorded_at = (
                self.revocation_recorded_at
                if self.revocation_recorded_at is not None
                else self.revoked_at
            )
            _require_aware(recorded_at, "revocation_recorded_at")
            object.__setattr__(self, "revocation_recorded_at", recorded_at)
        elif self.revocation_recorded_at is not None:
            raise ValueError("revocation_recorded_at requires revoked_at to be set")
        known_at = self.known_at if self.known_at is not None else self.effective_from
        _require_aware(known_at, "known_at")
        object.__setattr__(self, "known_at", known_at)

    @property
    def range(self) -> VersionRange:
        """The parsed semantic version range of the clause."""
        return self.version_range  # type: ignore[return-value]

    def is_active(self, moment: datetime) -> bool:
        """Return whether the validity window covers ``moment``."""
        if moment < self.effective_from:
            return False
        return self.effective_until is None or moment < self.effective_until

    def is_revoked(self, moment: datetime) -> bool:
        """Return whether the revocation is in force at ``moment``.

        This only looks at the effective time of the revocation. Whether the
        revocation record was actually knowable at a view moment is decided
        separately through ``revocation_recorded_at`` in :class:`ReleaseGate`.
        """
        return self.revoked_at is not None and self.revoked_at <= moment

    def with_revocation(
        self,
        revoked_at: datetime,
        recorded_at: Optional[datetime] = None,
    ) -> "ReleaseExemption":
        """Return a copy of the clause carrying a revocation timestamp.

        :param revoked_at: inclusive point in time the revocation takes effect
        :param recorded_at: when the revocation record entered the system;
            defaults to ``revoked_at``. Pass a later value for a backdated
            revocation recorded after the fact
        """
        _require_aware(revoked_at, "revoked_at")
        if recorded_at is not None:
            _require_aware(recorded_at, "recorded_at")
        return replace(
            self,
            revoked_at=revoked_at,
            revocation_recorded_at=recorded_at,
        )


@dataclass(frozen=True, slots=True)
class Artifact:
    """An uploaded artifact asking for admission.

    :param source: the upload source (partner identifier)
    :param version: the parsed semantic version of the artifact
    """

    source: str
    version: Version

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("artifact source must be a non-empty string")
        if not isinstance(self.version, Version):
            raise TypeError("artifact version must be a semver.Version")


@dataclass(frozen=True, slots=True)
class TraceEntry:
    """One evaluated clause, fully self describing for audits."""

    clause_id: str
    source: str
    status: str
    reason: Optional[str]
    detail: str
    version_range: str
    effective_from: datetime
    effective_until: Optional[datetime]
    revoked_at: Optional[datetime]
    revocation_recorded_at: Optional[datetime]
    build: Optional[str]
    prereleases_allowed: bool
    receipt_id: Optional[str] = None


@dataclass(frozen=True, slots=True)
class AdmissionDecision:
    """The result of an admission evaluation with its full clause trace."""

    admitted: bool
    artifact_source: str
    artifact_version: str
    decision_at: datetime
    knowledge_at: datetime
    clause_id: Optional[str]
    trace: tuple[TraceEntry, ...] = field(default_factory=tuple)
    outcome: str = OUTCOME_DENIED
    unverifiable: tuple[str, ...] = field(default_factory=tuple)

    @property
    def accepted(self) -> bool:
        """Alias for :attr:`admitted` used by receiving entries."""
        return self.admitted

    @property
    def reasons(self) -> tuple[str, ...]:
        """Machine readable reasons of every skipped clause."""
        return tuple(entry.reason for entry in self.trace if entry.reason is not None)

    @property
    def applied_entry(self) -> Optional[TraceEntry]:
        """The trace entry of the clause that admitted the artifact, if any."""
        for entry in self.trace:
            if entry.status == STATUS_APPLIED:
                return entry
        return None

    def explain(self) -> str:
        """Return a human readable rendering of the decision and its trace."""
        verdict = "ADMITTED" if self.admitted else "DENIED"
        if self.outcome == OUTCOME_UNVERIFIABLE:
            verdict = "UNVERIFIABLE"
        lines = [
            f"{verdict} {self.artifact_source}:{self.artifact_version} "
            f"decided at {self.decision_at.isoformat()} with records known "
            f"up to {self.knowledge_at.isoformat()}"
        ]
        if self.clause_id is not None:
            lines.append(f"applied clause: {self.clause_id}")
        for entry in self.trace:
            if entry.status == STATUS_APPLIED:
                lines.append(f"- {entry.clause_id}: applied ({entry.detail})")
            else:
                lines.append(
                    f"- {entry.clause_id}: skipped ({entry.reason}; {entry.detail})"
                )
        for reason in self.unverifiable:
            lines.append(f"- unverifiable: {reason}")
        return "\n".join(lines)


class ReleaseGate:
    """An immutable policy snapshot evaluated against artifacts.

    The gate holds a frozen set of :class:`ReleaseExemption` records. It never
    gains or loses clauses after construction; historical views are produced
    by filtering those fixed records according to what was knowable at the
    view moment.

    :param exemptions: the clause records making up the policy
    :param now_factory: callable returning the current timezone aware
        moment, used when an evaluation does not pin ``knowledge_at``
    :param receipt_ids: optional map from clause id to the identifier of the
        original permit receipt that produced the clause
    :param revision: monotonic revision of the snapshot the gate was built
        from, quoted back on every decision
    """

    def __init__(
        self,
        exemptions: tuple[ReleaseExemption, ...],
        now_factory: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        receipt_ids: Optional[Mapping[str, str]] = None,
        revision: int = 0,
    ):
        clauses = tuple(exemptions)
        for clause in clauses:
            if not isinstance(clause, ReleaseExemption):
                raise TypeError("all gate records must be ReleaseExemption instances")
        ids = [clause.id for clause in clauses]
        if len(ids) != len(set(ids)):
            raise ValueError("exemption ids must be unique within a gate")
        self._exemptions: tuple[ReleaseExemption, ...] = tuple(
            sorted(clauses, key=lambda clause: (clause.effective_from, clause.id))
        )
        self._now_factory = now_factory
        self._receipt_ids: dict[str, str] = dict(receipt_ids or {})
        self._revision = int(revision)

    @classmethod
    def from_mappings(
        cls,
        records: tuple[dict, ...],
        now_factory: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> "ReleaseGate":
        """Build a gate from JSON-like mapping records.

        Datetime fields may be given as :class:`~datetime.datetime` values or
        ISO 8601 strings; naive strings are rejected so a record cannot
        silently pick up the host timezone.

        :param records: mappings accepted by :class:`ReleaseExemption`
        :param now_factory: optional clock used for unpinned evaluations
        """
        date_fields = (
            "effective_from",
            "effective_until",
            "revoked_at",
            "revocation_recorded_at",
            "known_at",
        )
        exemptions = []
        for record in records:
            parsed = dict(record)
            for field_name in date_fields:
                value = parsed.get(field_name)
                if isinstance(value, str):
                    moment = datetime.fromisoformat(value)
                    _require_aware(moment, field_name)
                    parsed[field_name] = moment
            exemptions.append(ReleaseExemption(**parsed))
        return cls(tuple(exemptions), now_factory=now_factory)

    @property
    def exemptions(self) -> tuple[ReleaseExemption, ...]:
        """The frozen clause records of the gate."""
        return self._exemptions

    @property
    def revision(self) -> int:
        """The revision of the snapshot this gate was built from."""
        return self._revision

    def evaluate(
        self,
        artifact: Artifact,
        decision_at: Optional[datetime] = None,
        knowledge_at: Optional[datetime] = None,
    ) -> AdmissionDecision:
        """Evaluate an artifact against the policy snapshot.

        The two timestamps are independent axes of a historical view:

        * ``decision_at`` is the moment the rule is evaluated at, typically
          the upload moment. Validity windows and revocation effective times
          are tested against it.
        * ``knowledge_at`` is the cutoff for what records may be used. A
          clause backfilled after the cutoff, and a revocation record entered
          after the cutoff, are invisible even when they are backdated.

        Both default to the gate clock, which answers the question with the
        records completed today. To decide an upload using only what was
        knowable then, pass the upload moment for both timestamps (or use
        :meth:`reconstruct`).

        :param artifact: the artifact requesting admission
        :param decision_at: the moment the rule is evaluated at; defaults to
            the gate clock
        :param knowledge_at: the record visibility cutoff; defaults to
            ``decision_at``
        :return: an :class:`AdmissionDecision` whose trace names the clause in
            force for an admission or the reason for every skipped clause
        """
        if not isinstance(artifact, Artifact):
            raise TypeError("artifact must be an Artifact instance")
        now = self._now_factory()
        if decision_at is None:
            decision_at = now
        _require_aware(decision_at, "decision_at")
        if knowledge_at is None:
            knowledge_at = decision_at
        _require_aware(knowledge_at, "knowledge_at")

        trace: list[TraceEntry] = []
        clause_id = None
        visible: list[ReleaseExemption] = []
        for clause in self._exemptions:
            clause_known_at = clause.known_at
            assert clause_known_at is not None
            if clause_known_at > knowledge_at:
                continue
            visible.append(clause)
            entry = self._evaluate_clause(clause, artifact, decision_at, knowledge_at)
            trace.append(entry)
            if entry.status == STATUS_APPLIED:
                clause_id = clause.id
                break

        unverifiable: list[str] = []
        if clause_id is None:
            for clause in visible:
                if clause.confirmed:
                    continue
                clause_admits = self._clause_would_admit(
                    clause, artifact, decision_at, knowledge_at
                )
                if clause_admits:
                    unverifiable.append(
                        f"{REASON_UNCONFIRMED}: {clause.id} could admit the "
                        "artifact but its original permit is not confirmed"
                    )

        if clause_id is not None:
            outcome = OUTCOME_ADMITTED
        elif unverifiable:
            outcome = OUTCOME_UNVERIFIABLE
        else:
            outcome = OUTCOME_DENIED

        return AdmissionDecision(
            admitted=clause_id is not None,
            artifact_source=artifact.source,
            artifact_version=str(artifact.version),
            decision_at=decision_at,
            knowledge_at=knowledge_at,
            clause_id=clause_id,
            trace=tuple(trace),
            outcome=outcome,
            unverifiable=tuple(unverifiable),
        )

    def reconstruct(
        self, artifact: Artifact, uploaded_at: datetime
    ) -> AdmissionDecision:
        """Decide an upload using only information knowable at that moment."""
        return self.evaluate(
            artifact, decision_at=uploaded_at, knowledge_at=uploaded_at
        )

    def reevaluate(
        self,
        artifact: Artifact,
        uploaded_at: datetime,
        knowledge_at: Optional[datetime] = None,
    ) -> AdmissionDecision:
        """Re-judge a past upload against records completed since then.

        :param artifact: the originally uploaded artifact
        :param uploaded_at: the moment the upload happened; rules are still
            evaluated as of this moment
        :param knowledge_at: the record visibility cutoff, defaulting to the
            gate clock (today's completed records)
        """
        return self.evaluate(
            artifact,
            decision_at=uploaded_at,
            knowledge_at=knowledge_at
            if knowledge_at is not None
            else self._now_factory(),
        )

    def evaluate_today(self, artifact: Artifact) -> AdmissionDecision:
        """Decide with every record completed up to the gate clock."""
        return self.evaluate(artifact, decision_at=None, knowledge_at=None)

    def receipt_id_for(self, clause_id: Optional[str]) -> Optional[str]:
        """Return the original permit receipt backing a clause, if recorded."""
        if clause_id is None:
            return None
        return self._receipt_ids.get(clause_id)

    def _clause_would_admit(
        self,
        clause: ReleaseExemption,
        artifact: Artifact,
        decision_at: datetime,
        knowledge_at: datetime,
    ) -> bool:
        recorded_at = clause.revocation_recorded_at
        revocation_visible = (
            clause.revoked_at is not None
            and recorded_at is not None
            and recorded_at <= knowledge_at
        )
        if clause.source != artifact.source:
            return False
        if revocation_visible:
            revoked_effective = clause.revoked_at
            assert revoked_effective is not None
            if revoked_effective <= decision_at:
                return False
        if not clause.is_active(decision_at):
            return False
        matched, _ = clause.range.membership(
            artifact.version, clause.prereleases_allowed
        )
        if not matched:
            return False
        if clause.build is not None and artifact.version.build != clause.build:
            return False
        return True

    def _evaluate_clause(
        self,
        clause: ReleaseExemption,
        artifact: Artifact,
        decision_at: datetime,
        knowledge_at: datetime,
    ) -> TraceEntry:
        # A backdated revocation whose record only entered the system after
        # the knowledge cutoff is not knowable in this view; project the
        # clause as it was in force then.
        recorded_at = clause.revocation_recorded_at
        revocation_visible = (
            clause.revoked_at is not None
            and recorded_at is not None
            and recorded_at <= knowledge_at
        )
        visible_revoked_at = clause.revoked_at if revocation_visible else None

        def make_entry(status: str, reason: Optional[str], detail: str) -> TraceEntry:
            return TraceEntry(
                clause_id=clause.id,
                source=clause.source,
                status=status,
                reason=reason,
                detail=detail,
                version_range=clause.range.expression,
                effective_from=clause.effective_from,
                effective_until=clause.effective_until,
                revoked_at=visible_revoked_at,
                revocation_recorded_at=recorded_at,
                build=clause.build,
                prereleases_allowed=clause.prereleases_allowed,
                receipt_id=self._receipt_ids.get(clause.id),
            )

        if not clause.confirmed:
            return make_entry(
                STATUS_SKIPPED,
                REASON_UNCONFIRMED,
                "original permit receipt is missing, conflicting or unconfirmed",
            )
        if clause.source != artifact.source:
            return make_entry(
                STATUS_SKIPPED,
                REASON_SOURCE_MISMATCH,
                f"clause issued to {clause.source!r}, artifact source "
                f"{artifact.source!r}",
            )
        if revocation_visible:
            revoked_effective = clause.revoked_at
            assert revoked_effective is not None
            if revoked_effective <= decision_at:
                return make_entry(
                    STATUS_SKIPPED,
                    REASON_REVOKED,
                    f"revoked at {revoked_effective.isoformat()}",
                )
        if not clause.is_active(decision_at):
            if decision_at < clause.effective_from:
                detail = f"not effective until {clause.effective_from.isoformat()}"
            else:
                expired_at = clause.effective_until
                assert expired_at is not None
                detail = f"expired at {expired_at.isoformat()}"
            return make_entry(STATUS_SKIPPED, REASON_OUTSIDE_WINDOW, detail)

        matched, reason = clause.range.membership(
            artifact.version, clause.prereleases_allowed
        )
        if not matched:
            return make_entry(
                STATUS_SKIPPED,
                reason,
                f"version {artifact.version} not admitted by range "
                f"{clause.range.expression!r}",
            )
        if clause.build is not None and artifact.version.build != clause.build:
            return make_entry(
                STATUS_SKIPPED,
                REASON_BUILD_MISMATCH,
                f"clause limited to build {clause.build!r}, artifact build "
                f"{artifact.version.build!r}",
            )

        window_end = (
            clause.effective_until.isoformat()
            if clause.effective_until is not None
            else "open"
        )
        return make_entry(
            STATUS_APPLIED,
            None,
            f"range {clause.range.expression!r} matches and validity window "
            f"{clause.effective_from.isoformat()}..{window_end} covers the "
            "decision moment",
        )


#: A permit receipt with the same identifier and the same content was already
#: recorded; it adds no new approval.
RECEIPT_DUPLICATE = "duplicate"
#: A permit receipt carries an identifier that was already used for different
#: content; the clause it names is no longer a confirmed original permit.
RECEIPT_CONFLICT = "conflict"
#: The receipt was accepted as a new record.
RECEIPT_ADDED = "added"
#: The permit receipt is genuine and covers the clause in force.
PERMIT_CONFIRMED = "confirmed"
#: No permit receipt backs the clause the address points at.
PERMIT_UNKNOWN = "unknown"
#: Several permit receipts back the same clause with different content.
PERMIT_DISPUTED = "disputed"


def _receipt_content(receipt: "PermitReceipt") -> tuple:
    return (
        receipt.clause_id,
        receipt.source,
        tuple(receipt.version_range.split()),
        receipt.effective_from,
        receipt.effective_until,
        receipt.build,
        receipt.prereleases_allowed,
        receipt.issued_at,
    )


@dataclass(frozen=True, slots=True)
class PermitReceipt:
    """The original permit receipt an exemption clause is backed by.

    :param receipt_id: identifier of the physical receipt; a redelivery keeps
        the same identifier
    :param clause_id: the clause this permit authorises
    :param source: the partner the permit was issued to
    :param version_range: the admitted versions, as a comparator expression
    :param effective_from: inclusive start of the validity window
    :param effective_until: exclusive end of the validity window
    :param build: exact build identifier the permit is limited to, if any
    :param prereleases_allowed: whether prereleases are admitted
    :param issued_at: when the permit was signed, if known
    :param received_at: when the receipt actually arrived in the system
    """

    receipt_id: str
    clause_id: str
    source: str
    version_range: str
    effective_from: datetime
    effective_until: Optional[datetime]
    build: Optional[str]
    prereleases_allowed: bool
    received_at: datetime
    issued_at: Optional[datetime] = None

    def __post_init__(self) -> None:
        for name in ("receipt_id", "clause_id", "source", "version_range"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"permit {name} must be a non-empty string")
        VersionRange(self.version_range)
        _require_aware(self.effective_from, "effective_from")
        _require_aware(self.received_at, "received_at")
        if self.effective_until is not None:
            _require_aware(self.effective_until, "effective_until")
            if self.effective_until <= self.effective_from:
                raise ValueError("effective_until must be later than effective_from")
        if self.issued_at is not None:
            _require_aware(self.issued_at, "issued_at")

    def to_exemption(self, confirmed: bool = True) -> ReleaseExemption:
        """Build the exemption clause this receipt authorises.

        :param confirmed: whether the receipt is a confirmed original
        """
        return ReleaseExemption(
            id=self.clause_id,
            source=self.source,
            version_range=self.version_range,
            effective_from=self.effective_from,
            effective_until=self.effective_until,
            build=self.build,
            prereleases_allowed=self.prereleases_allowed,
            known_at=self.received_at,
            confirmed=confirmed,
        )


@dataclass(frozen=True, slots=True)
class RevocationReceipt:
    """A revocation receipt for a previously issued permit.

    :param receipt_id: identifier of the physical receipt
    :param clause_id: the clause being revoked
    :param revoked_at: the moment the revocation takes effect, possibly
        backdated before the receipt arrived
    :param received_at: when the revocation receipt actually arrived
    """

    receipt_id: str
    clause_id: str
    revoked_at: datetime
    received_at: datetime

    def __post_init__(self) -> None:
        for name in ("receipt_id", "clause_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"revocation {name} must be a non-empty string")
        _require_aware(self.revoked_at, "revoked_at")
        _require_aware(self.received_at, "received_at")


@dataclass(frozen=True, slots=True)
class AdmissionRecord:
    """A recorded receiving decision together with the snapshot it used.

    :param decision: the verdict and its full clause trace
    :param uploaded_at: the business moment the upload was received
    :param revision: the ledger revision the verdict was decided with
    :param receipt_id: the original permit receipt behind the applied clause
    """

    decision: AdmissionDecision
    uploaded_at: datetime
    revision: int
    receipt_id: Optional[str]
    outcome: str
    sequence: int = 0

    @property
    def admitted(self) -> bool:
        """Whether the upload was accepted."""
        return self.decision.admitted

    @property
    def clause_id(self) -> Optional[str]:
        """The clause that admitted the upload, if any."""
        return self.decision.clause_id

    @property
    def source(self) -> str:
        """The partner that uploaded the artifact."""
        return self.decision.artifact_source

    @property
    def reasons(self) -> tuple[str, ...]:
        """Machine readable reasons of every skipped clause."""
        return self.decision.reasons

    @property
    def trace(self) -> tuple[TraceEntry, ...]:
        """The full clause trace the verdict was decided with."""
        return self.decision.trace


@dataclass(frozen=True, slots=True)
class AuditPage:
    """A bounded slice of the local audit for one source and window.

    :param records: the records of this page, ordered by upload moment
    :param scanned: how many indexed entries the window lookup visited
    :param staged: how many records were materialised for this page
    :param next_cursor: opaque cursor for the next page, or ``None``
    :param source: the partner the page is restricted to
    :param window_start: inclusive lower bound of the audited window
    :param window_end: exclusive upper bound of the audited window
    """

    records: tuple[AdmissionRecord, ...]
    scanned: int
    staged: int
    next_cursor: Optional[str]
    source: str
    window_start: Optional[datetime]
    window_end: Optional[datetime]


class AdmissionLedger:
    """An append-only register of permit receipts, revocations and decisions.

    The ledger is the offline entry point that actually decides whether an
    upload is received. It keeps the original permits and revocation
    receipts with the moment each receipt really arrived, so:

    * a permit or revocation receipt delivered twice is recorded once and
      reported as :data:`RECEIPT_DUPLICATE`;
    * two different receipts claiming the same identifier make the clause
      unconfirmed and therefore unable to admit anything;
    * a revocation that arrived after the upload is invisible to the
      upload-time view but decisive in the completed view;
    * every decision quotes the snapshot revision and the original permit
      receipt it used.

    A single verification reads one frozen snapshot; concurrent updates never
    mix rules from two snapshots inside one verdict.

    :param now_factory: callable returning the current timezone aware moment
    """

    def __init__(
        self,
        now_factory: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self._now_factory = now_factory
        self._permits: dict[str, PermitReceipt] = {}
        self._permit_contents: dict[str, tuple] = {}
        self._permit_by_clause: dict[str, str] = {}
        self._conflicted_clauses: set[str] = set()
        self._revocations: dict[str, RevocationReceipt] = {}
        self._revocation_contents: dict[str, tuple] = {}
        self._records: list[AdmissionRecord] = []
        self._records_by_source: dict[str, list[AdmissionRecord]] = {}
        self._source_keys: dict[str, list[tuple[datetime, int]]] = {}
        self._duplicates: list[str] = []
        self._conflicts: list[str] = []
        self._revision = 0
        self._sequence = 0
        self._lock = threading.RLock()

    @property
    def revision(self) -> int:
        """The current revision; it increases with every accepted receipt."""
        return self._revision

    @property
    def duplicate_receipts(self) -> tuple[str, ...]:
        """Identifiers of receipts that arrived more than once."""
        return tuple(self._duplicates)

    @property
    def conflicting_receipts(self) -> tuple[str, ...]:
        """Identifiers of receipts that arrived with different content."""
        return tuple(self._conflicts)

    def add_permit(self, receipt: PermitReceipt) -> str:
        """Record an original permit receipt.

        :param receipt: the receipt to record
        :return: :data:`RECEIPT_ADDED`, :data:`RECEIPT_DUPLICATE` or
            :data:`RECEIPT_CONFLICT`
        """
        if not isinstance(receipt, PermitReceipt):
            raise TypeError("receipt must be a PermitReceipt")
        content = _receipt_content(receipt)
        with self._lock:
            return self._add_permit(receipt, content)

    def _add_permit(self, receipt: PermitReceipt, content: tuple) -> str:
        known = self._permit_contents.get(receipt.receipt_id)
        if known is not None:
            if known == content:
                self._duplicates.append(receipt.receipt_id)
                return RECEIPT_DUPLICATE
            self._conflicts.append(receipt.receipt_id)
            self._conflicted_clauses.add(receipt.clause_id)
            self._conflicted_clauses.add(known[0])
            self._bump_revision()
            return RECEIPT_CONFLICT
        existing_id = self._permit_by_clause.get(receipt.clause_id)
        existing = self._permits.get(existing_id) if existing_id else None
        if existing is not None and _receipt_content(existing) != content:
            self._conflicts.append(receipt.receipt_id)
            self._conflicted_clauses.add(receipt.clause_id)
            self._bump_revision()
            return RECEIPT_CONFLICT
        if existing is not None:
            # The same approval arrived under a second physical identifier.
            self._duplicates.append(receipt.receipt_id)
            return RECEIPT_DUPLICATE
        self._permits[receipt.receipt_id] = receipt
        self._permit_by_clause[receipt.clause_id] = receipt.receipt_id
        self._permit_contents[receipt.receipt_id] = content
        self._bump_revision()
        return RECEIPT_ADDED

    def add_revocation(self, receipt: RevocationReceipt) -> str:
        """Record a revocation receipt.

        A redelivery keeps the same identifier and content and is reported as
        a duplicate; the effective revocation moment is never rewritten.

        :param receipt: the revocation receipt to record
        :return: :data:`RECEIPT_ADDED`, :data:`RECEIPT_DUPLICATE` or
            :data:`RECEIPT_CONFLICT`
        """
        if not isinstance(receipt, RevocationReceipt):
            raise TypeError("receipt must be a RevocationReceipt")
        content = (receipt.clause_id, receipt.revoked_at, receipt.received_at)
        with self._lock:
            return self._add_revocation(receipt, content)

    def _add_revocation(self, receipt: RevocationReceipt, content: tuple) -> str:
        known = self._revocation_contents.get(receipt.receipt_id)
        if known is not None:
            if known == content:
                self._duplicates.append(receipt.receipt_id)
                return RECEIPT_DUPLICATE
            self._conflicts.append(receipt.receipt_id)
            self._conflicted_clauses.add(receipt.clause_id)
            self._bump_revision()
            return RECEIPT_CONFLICT
        self._revocations[receipt.receipt_id] = receipt
        self._revocation_contents[receipt.receipt_id] = content
        self._bump_revision()
        return RECEIPT_ADDED

    def snapshot(self) -> ReleaseGate:
        """Return a frozen policy snapshot of the confirmed rules.

        The snapshot uses the arrival time of every receipt as its record
        time, so a late permit or revocation cannot rewrite what was knowable
        earlier. Clauses whose receipts are missing or conflicting are
        carried as unconfirmed and never admit.
        """
        with self._lock:
            return self._snapshot()

    def _snapshot(self) -> ReleaseGate:
        permits = {
            clause_id: self._permits[receipt_id]
            for clause_id, receipt_id in self._permit_by_clause.items()
        }
        revocations: dict[str, RevocationReceipt] = {}
        for revocation in self._revocations.values():
            current = revocations.get(revocation.clause_id)
            if current is None or (
                revocation.revoked_at,
                revocation.received_at,
            ) > (current.revoked_at, current.received_at):
                revocations[revocation.clause_id] = revocation

        clauses: list[ReleaseExemption] = []
        receipt_ids: dict[str, str] = {}
        clause_ids = set(permits) | self._conflicted_clauses
        for clause_id in sorted(clause_ids):
            permit = permits.get(clause_id)
            if permit is None:
                continue
            confirmed = (
                clause_id not in self._conflicted_clauses
                and permit.receipt_id in self._permit_contents
            )
            clause = permit.to_exemption(confirmed=confirmed)
            revocation = revocations.get(clause_id)
            if revocation is not None:
                clause = clause.with_revocation(
                    revoked_at=revocation.revoked_at,
                    recorded_at=revocation.received_at,
                )
            if confirmed:
                receipt_ids[clause.id] = permit.receipt_id
            clauses.append(clause)
        return ReleaseGate(
            tuple(clauses),
            now_factory=self._now_factory,
            receipt_ids=receipt_ids,
            revision=self._revision,
        )

    def decide(
        self,
        artifact: Artifact,
        uploaded_at: datetime,
        gate: Optional[ReleaseGate] = None,
    ) -> AdmissionRecord:
        """Receive an upload and record the verdict of one frozen snapshot.

        :param artifact: the artifact being uploaded
        :param uploaded_at: the business moment the upload was received
        :param gate: an optional snapshot to evaluate; defaults to the current
            confirmed rules. Pass a snapshot to keep one verification on the
            rules that were confirmed together
        :return: the recorded decision
        """
        _require_aware(uploaded_at, "uploaded_at")
        if gate is None:
            gate = self.snapshot()
        decision = gate.reconstruct(artifact, uploaded_at)
        with self._lock:
            return self._record(
                decision,
                uploaded_at,
                gate.revision,
                gate.receipt_id_for(decision.clause_id),
            )

    def verify(
        self,
        artifact: Artifact,
        uploaded_at: datetime,
        gate: Optional[ReleaseGate] = None,
    ) -> AdmissionDecision:
        """Decide an upload without appending it to the audit history."""
        _require_aware(uploaded_at, "uploaded_at")
        if gate is None:
            gate = self.snapshot()
        return gate.reconstruct(artifact, uploaded_at)

    def recheck(
        self,
        record: AdmissionRecord,
        knowledge_at: Optional[datetime] = None,
    ) -> AdmissionDecision:
        """Re-judge a recorded upload with the records completed since then.

        The rule is still evaluated as of the original upload moment; only
        the record cutoff moves forward.

        :param record: the recorded decision to re-judge
        :param knowledge_at: the record cutoff; defaults to the ledger clock
        """
        gate = self.snapshot()
        return gate.reevaluate(
            Artifact(record.source, Version.parse(record.decision.artifact_version)),
            record.uploaded_at,
            knowledge_at=knowledge_at,
        )

    def reopened(self, record: AdmissionRecord) -> bool:
        """Return whether completed records change a recorded verdict.

        The comparison keeps the original upload moment; only the record
        cutoff moves to the ledger clock.

        :param record: the recorded decision to inspect
        """
        reviewed = self.recheck(record)
        return (
            reviewed.outcome != record.outcome or reviewed.clause_id != record.clause_id
        )

    def records(self) -> tuple[AdmissionRecord, ...]:
        """All recorded decisions in upload order."""
        with self._lock:
            return tuple(self._records)

    def original_permit(self, clause_id: str) -> Optional[PermitReceipt]:
        """Return the original permit receipt backing a clause, if recorded."""
        with self._lock:
            receipt_id = self._permit_by_clause.get(clause_id)
            if receipt_id is None:
                return None
            return self._permits[receipt_id]

    def permit_status(self, clause_id: str) -> str:
        """Report whether a clause is backed by a confirmed original permit.

        :param clause_id: the clause to inspect
        :return: :data:`PERMIT_CONFIRMED`, :data:`PERMIT_UNKNOWN` or
            :data:`PERMIT_DISPUTED`
        """
        with self._lock:
            if clause_id in self._conflicted_clauses:
                return PERMIT_DISPUTED
            if self.original_permit(clause_id) is None:
                return PERMIT_UNKNOWN
            return PERMIT_CONFIRMED

    def audit(
        self,
        source: str,
        window_start: Optional[datetime] = None,
        window_end: Optional[datetime] = None,
        cursor: Optional[str] = None,
        limit: int = 100,
    ) -> AuditPage:
        """Read a bounded slice of the local audit for one source and window.

        The lookup visits only the indexed entries of the queried source
        inside the window; unrelated partners in a much larger history do not
        enlarge either the read or the staged page.

        :param source: the partner the audit is restricted to
        :param window_start: inclusive lower bound of the upload moment
        :param window_end: exclusive upper bound of the upload moment
        :param cursor: opaque cursor returned by a previous page
        :param limit: maximum number of records to stage
        """
        if not isinstance(source, str) or not source.strip():
            raise ValueError("audit source must be a non-empty string")
        if limit < 0:
            raise ValueError("audit limit must not be negative")
        if window_start is not None:
            _require_aware(window_start, "window_start")
        if window_end is not None:
            _require_aware(window_end, "window_end")
        if (
            window_start is not None
            and window_end is not None
            and window_end < window_start
        ):
            raise ValueError("window_end must not precede window_start")
        with self._lock:
            entries = self._records_by_source.get(source, [])
            keys = self._source_keys.get(source, [])
            if window_start is None:
                lower = 0
            else:
                lower = bisect.bisect_left(keys, (window_start, -1))
            if window_end is None:
                upper = len(entries)
            else:
                upper = bisect.bisect_left(keys, (window_end, -1))
            if cursor is not None:
                cursor_moment, cursor_sequence = _decode_cursor(cursor)
                if window_start is not None and cursor_moment < window_start:
                    raise ValueError("cursor lies before the requested window")
                lower = max(lower, _cursor_index(keys, cursor_moment, cursor_sequence))
            upper = max(lower, upper)
            scanned = upper - lower
            staged_entries = entries[lower : min(lower + limit, upper)]
        next_cursor = None
        if len(staged_entries) < scanned and staged_entries:
            last = staged_entries[-1]
            next_cursor = _encode_cursor(last.uploaded_at, last.sequence)
        return AuditPage(
            records=tuple(staged_entries),
            scanned=scanned,
            staged=len(staged_entries),
            next_cursor=next_cursor,
            source=source,
            window_start=window_start,
            window_end=window_end,
        )

    def _record(
        self,
        decision: AdmissionDecision,
        uploaded_at: datetime,
        revision: int,
        receipt_id: Optional[str],
    ) -> AdmissionRecord:
        self._sequence += 1
        record = AdmissionRecord(
            decision=decision,
            uploaded_at=uploaded_at,
            revision=revision,
            receipt_id=receipt_id,
            outcome=decision.outcome,
            sequence=self._sequence,
        )
        self._records.append(record)
        bucket = self._records_by_source.setdefault(decision.artifact_source, [])
        keys = self._source_keys.setdefault(decision.artifact_source, [])
        position = bisect.bisect_right(keys, (uploaded_at, self._sequence))
        bucket.insert(position, record)
        keys.insert(position, (uploaded_at, self._sequence))
        return record

    def _bump_revision(self) -> None:
        self._revision += 1


def _encode_cursor(uploaded_at: datetime, sequence: int) -> str:
    return f"{uploaded_at.isoformat()}|{sequence}"


def _decode_cursor(cursor: str) -> tuple[datetime, int]:
    moment_text, _, sequence_text = cursor.partition("|")
    moment = datetime.fromisoformat(moment_text)
    _require_aware(moment, "cursor")
    return moment, int(sequence_text)


def _cursor_index(
    keys: Sequence[tuple[datetime, int]], moment: datetime, sequence: int
) -> int:
    return bisect.bisect_right(keys, (moment, sequence))
