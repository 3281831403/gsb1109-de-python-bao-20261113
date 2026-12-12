"""
Independent seam-adjacency audit for published outline layers.

Map publishing reviews outlines of the left and right features along
their shared edges.  This module verifies the *local* adjacency of two
outline sources directly from coordinates.  It is deliberately
independent of pygeoif's own geometry machinery: GeoJSON originals and
the final pygeoif geometries are both reduced to plain coordinate
sequences through ``__geo_interface__`` and compared edge by edge, so a
regression in the publishing pipeline cannot hide behind pygeoif's own
comparisons.

Design notes:

* Vertex-only edits (a surveyor inserted collinear points on one side
  of a seam) are normalised by splitting every edge at each vertex of
  the opposite side that lies on it.  Shared coverage is then
  recognised instead of being reported as a fake gap.
* Edges are compared undirected: a hole ring and an exterior ring that
  cover the same line in opposite directions are a shared seam, not a
  conflict.
* Whatever remains uncovered is grouped into *minimal* runs of
  consecutive atomic sub-edges.  Every run is reported through the real
  source edges it spans (feature, ring, segment index, t-interval), so
  a failing regression names the actual geometry, not a reshaped edge
  count.
* Edges signed off as unrelated (e.g. a region boundary with no
  opposite source) are recorded in a :class:`SignOffBook`; they excuse
  a run without hiding, and stay queryable.
* Outlines that only touch in a point yield a touch point, never a
  common edge.
* :class:`SeamIndex` keeps the edge index incrementally maintainable:
  a small update on a large far-away map only re-compares the edges of
  the touched outline and its adjacent neighbours.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from dataclasses import field
from itertools import pairwise
from typing import TYPE_CHECKING
from typing import Any

if TYPE_CHECKING:
    from collections.abc import Iterator
    from collections.abc import Mapping

Point = tuple[float, float]
AtomicKey = tuple[Point, Point]

_DEFAULT_TOL = 1e-12
_PRECISION = 9


def _canon(point: Point, precision: int = _PRECISION) -> Point:
    """Return the canonical (rounded) form of a point."""
    return (round(point[0], precision), round(point[1], precision))


def _lerp(a: Point, b: Point, t: float) -> Point:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)


def _on_segment_t(p: Point, a: Point, b: Point, tol: float) -> float | None:
    """
    Return the parameter of *p* on the open segment a->b, or None.

    Points on (or beyond) the endpoints do not split a segment.
    """
    dx = b[0] - a[0]
    dy = b[1] - a[1]
    length2 = dx * dx + dy * dy
    if length2 == 0.0:
        return None
    scale = max(1.0, abs(a[0]), abs(a[1]), abs(b[0]), abs(b[1]))
    cross = dx * (p[1] - a[1]) - dy * (p[0] - a[0])
    length = math.sqrt(length2)
    if abs(cross) > tol * scale * length:
        return None
    t = ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / length2
    t_eps = min(0.25, tol * scale / length)
    if t <= t_eps or t >= 1.0 - t_eps:
        return None
    return t


@dataclass(frozen=True)
class EdgeRef:
    """A real edge of a source geometry: feature, ring, segment index."""

    feature: str
    ring: str
    segment: int

    def describe(self) -> str:
        """Human readable identity of the source edge."""
        return f"{self.feature}:{self.ring}#seg{self.segment}"


@dataclass(frozen=True)
class EdgeSpan:
    """A t-interval [t0, t1] of a real source edge, with its endpoints."""

    ref: EdgeRef
    t0: float
    t1: float
    start: Point
    end: Point

    def describe(self) -> str:
        """Human readable description of the span."""
        return (
            f"{self.ref.describe()}[t={self.t0:.3f}..{self.t1:.3f}]"
            f" ({self.start[0]},{self.start[1]})"
            f"->({self.end[0]},{self.end[1]})"
        )


@dataclass(frozen=True)
class EdgeRun:
    """
    A maximal run of consecutive atomic edges of one outline.

    Used both for shared coverage runs and for minimal true-conflict
    intervals; the spans always reference real source edges.
    """

    layer: str
    feature: str
    ring: str
    spans: tuple[EdgeSpan, ...]

    @property
    def refs(self) -> tuple[EdgeRef, ...]:
        """The distinct real source edges this run spans, in order."""
        seen: dict[EdgeRef, None] = {}
        for span in self.spans:
            seen.setdefault(span.ref)
        return tuple(seen)

    def describe(self) -> str:
        """Human readable description of the run."""
        spans = "; ".join(span.describe() for span in self.spans)
        return f"{self.layer}/{self.feature} {self.ring}: {spans}"


@dataclass(frozen=True)
class SeamReport:
    """The adjacency verdict for a set of published outline layers."""

    layers: tuple[str, ...]
    shared_runs: tuple[EdgeRun, ...]
    shared_segments: tuple[AtomicKey, ...]
    conflicts: tuple[EdgeRun, ...]
    excused: tuple[EdgeRun, ...]
    touch_points: tuple[Point, ...]
    invalid: tuple[tuple[str, str, str], ...]

    @property
    def ok(self) -> bool:
        """True when no unsigned conflict and no invalid source remains."""
        return not self.conflicts and not self.invalid

    def describe(self) -> str:
        """Return a readable multi-line summary for regression output."""
        lines = [
            (
                f"seam audit over layers {self.layers}: "
                f"{len(self.shared_segments)} shared segments, "
                f"{len(self.conflicts)} conflict intervals, "
                f"{len(self.excused)} excused (signed-off) intervals, "
                f"{len(self.touch_points)} touch points, "
                f"{len(self.invalid)} invalid sources"
            ),
        ]
        lines.extend(f"CONFLICT {run.describe()}" for run in self.conflicts)
        lines.extend(f"excused  {run.describe()}" for run in self.excused)
        lines.extend(
            f"invalid  {layer}/{feature}: {reason}"
            for layer, feature, reason in self.invalid
        )
        lines.extend(f"touches  ({p[0]},{p[1]})" for p in self.touch_points)
        return "\n".join(lines)


class SignOffBook:
    """
    Registry of real edges signed off as unrelated to the opposite side.

    Signed edges excuse a conflict run without being deleted: every
    entry stays queryable by its :class:`EdgeRef`.
    """

    def __init__(self) -> None:
        """Create an empty sign-off book."""
        self._notes: dict[EdgeRef, str] = {}

    def sign(self, ref: EdgeRef, note: str) -> None:
        """Sign off a real source edge as unrelated, with a reason."""
        self._notes[ref] = note

    def lookup(self, ref: EdgeRef) -> str | None:
        """Return the sign-off note for a real edge, or None."""
        return self._notes.get(ref)

    def is_signed(self, ref: EdgeRef) -> bool:
        """Return True when the real edge was signed off."""
        return ref in self._notes

    def refs(self) -> tuple[EdgeRef, ...]:
        """All signed-off edges, in insertion order."""
        return tuple(self._notes)

    def __len__(self) -> int:
        """Return the number of signed-off edges."""
        return len(self._notes)


@dataclass(frozen=True)
class UpdateStats:
    """Work counters of the last load/update of a SeamIndex."""

    features_rebuilt: int
    edges_rebuilt: int
    edges_recompared: int
    peak_working: int


@dataclass
class _Edge:
    eid: int
    layer: str
    feature: str
    ref: EdgeRef
    a: Point
    b: Point


@dataclass
class _Atomic:
    key: AtomicKey
    span: EdgeSpan


@dataclass
class _RingState:
    ring_id: str
    closed: bool
    edge_ids: list[int]


# (ring id, closed, [(edge ref, a, b), ...]) per ring of one feature
_RingSpecs = list[tuple[str, bool, list[tuple[EdgeRef, Point, Point]]]]


@dataclass
class _FeatureState:
    layer: str
    feature: str
    rings: list[_RingState] = field(default_factory=list)
    points: set[Point] = field(default_factory=set)
    edge_ids: list[int] = field(default_factory=list)


def _iter_lines(geo: Any) -> Iterator[tuple[str, Any, bool]]:  # noqa: ANN401
    """
    Yield (ring id, coordinates, closed) for every outline of *geo*.

    Accepts a GeoJSON geometry mapping or any object exposing
    ``__geo_interface__`` (e.g. a final pygeoif geometry).
    """
    iface = getattr(geo, "__geo_interface__", geo)
    gtype = iface["type"]
    coords = iface["coordinates"]
    if gtype == "Polygon":
        yield "exterior", coords[0], True
        for j, hole in enumerate(coords[1:]):
            yield f"interior:{j}", hole, True
    elif gtype == "MultiPolygon":
        for i, poly in enumerate(coords):
            yield f"exterior:{i}", poly[0], True
            for j, hole in enumerate(poly[1:]):
                yield f"interior:{i}:{j}", hole, True
    elif gtype == "LineString":
        yield "line", coords, False
    elif gtype == "MultiLineString":
        for i, line in enumerate(coords):
            yield f"line:{i}", line, False
    else:
        msg = f"unsupported geometry type: {gtype!r}"
        raise ValueError(msg)


def _runs(
    atomics: list[_Atomic],
    flags: list[bool],
    *,
    want: bool,
    closed: bool,
) -> list[list[_Atomic]]:
    """
    Group maximal runs of consecutive atomics whose flag is *want*.

    Runs of a closed ring that wrap over the start/end are merged.
    """
    runs: list[list[_Atomic]] = []
    current: list[_Atomic] = []
    for atomic, flag in zip(atomics, flags, strict=True):
        if flag == want:
            current.append(atomic)
        elif current:
            runs.append(current)
            current = []
    if current:
        runs.append(current)
    if closed and len(runs) > 1 and flags and flags[0] == want and flags[-1] == want:
        runs[0] = runs[-1] + runs[0]
        runs.pop()
    return runs


class SeamIndex:
    """
    Incremental edge index over published outline layers.

    ``load`` builds the full index; ``update`` re-builds exactly one
    feature and only re-compares the edges of the touched outline and
    its adjacent neighbours.  ``stats`` after each call reports how
    many edges were rebuilt and re-compared and the peak number of
    atomic edge keys held while comparing.
    """

    def __init__(
        self,
        cell_size: float = 1.0,
        tol: float = _DEFAULT_TOL,
        book: SignOffBook | None = None,
    ) -> None:
        """Create an empty index with the given grid and tolerance."""
        self.cell_size = float(cell_size)
        self.tol = float(tol)
        self.book = book
        self._layers: list[str] = []
        self._features: dict[tuple[str, str], _FeatureState] = {}
        self._invalid: dict[tuple[str, str], str] = {}
        self._edges: dict[int, _Edge] = {}
        self._edge_atomics: dict[int, list[_Atomic]] = {}
        self._edge_splits: dict[int, tuple[Point, ...]] = {}
        self._cover: dict[AtomicKey, dict[str, int]] = {}
        self._point_coords: dict[Point, Point] = {}
        self._point_owners: dict[Point, set[tuple[str, str]]] = {}
        self._point_grid: dict[Point, set[Point]] = {}
        self._edge_grid: dict[Point, set[int]] = {}
        self._point_to_edges: dict[Point, set[int]] = {}
        self._next_eid = 0
        self.stats = UpdateStats(0, 0, 0, 0)
        self._reset_stats()

    # -- statistics ---------------------------------------------------

    def _reset_stats(self) -> None:
        self._c_features = 0
        self._c_edges = 0
        self._c_recompared = 0
        self._working: set[AtomicKey] = set()

    def _snapshot_stats(self) -> None:
        self.stats = UpdateStats(
            features_rebuilt=self._c_features,
            edges_rebuilt=self._c_edges,
            edges_recompared=self._c_recompared,
            peak_working=len(self._working),
        )

    # -- spatial grid --------------------------------------------------

    def _cell_of(self, p: Point) -> Point:
        return (
            math.floor(p[0] / self.cell_size),
            math.floor(p[1] / self.cell_size),
        )

    def _cells_for(self, a: Point, b: Point) -> Iterator[Point]:
        cs = self.cell_size
        minx, maxx = min(a[0], b[0]), max(a[0], b[0])
        miny, maxy = min(a[1], b[1]), max(a[1], b[1])
        for ix in range(math.floor(minx / cs), math.floor(maxx / cs) + 1):
            for iy in range(math.floor(miny / cs), math.floor(maxy / cs) + 1):
                yield (ix, iy)

    # -- atomic edge storage -------------------------------------------

    def _cover_add(self, key: AtomicKey, layer: str) -> None:
        layers = self._cover.setdefault(key, {})
        layers[layer] = layers.get(layer, 0) + 1
        self._working.add(key)
        self._c_recompared += 1

    def _cover_remove(self, key: AtomicKey, layer: str) -> None:
        layers = self._cover.get(key)
        if not layers or layer not in layers:
            return
        layers[layer] -= 1
        if layers[layer] <= 0:
            del layers[layer]
        if not layers:
            del self._cover[key]
        self._working.add(key)
        self._c_recompared += 1

    def _make_atomic(self, edge: _Edge, t0: float, t1: float) -> _Atomic:
        start = _lerp(edge.a, edge.b, t0)
        end = _lerp(edge.a, edge.b, t1)
        key = tuple(sorted((_canon(start), _canon(end))))
        return _Atomic(key, EdgeSpan(edge.ref, t0, t1, start, end))

    def _split_and_store(self, edge: _Edge) -> None:
        candidates: dict[Point, Point] = {}
        for cell in self._cells_for(edge.a, edge.b):
            for pkey in self._point_grid.get(cell, ()):
                candidates[pkey] = self._point_coords[pkey]
        hits: list[tuple[float, Point]] = []
        for pkey, point in candidates.items():
            t = _on_segment_t(point, edge.a, edge.b, self.tol)
            if t is not None:
                hits.append((t, pkey))
        hits.sort()
        ts: list[float] = []
        splits: list[Point] = []
        last = 0.0
        for t, pkey in hits:
            if t - last > 1e-9:
                ts.append(t)
                splits.append(pkey)
                last = t
        bounds = [0.0, *ts, 1.0]
        atomics = [self._make_atomic(edge, t0, t1) for t0, t1 in pairwise(bounds)]
        self._edge_atomics[edge.eid] = atomics
        self._edge_splits[edge.eid] = tuple(splits)
        for pkey in splits:
            self._point_to_edges.setdefault(pkey, set()).add(edge.eid)
        for atomic in atomics:
            self._cover_add(atomic.key, edge.layer)

    def _unstore(self, edge: _Edge) -> None:
        for pkey in self._edge_splits.pop(edge.eid, ()):
            edges = self._point_to_edges.get(pkey)
            if edges is not None:
                edges.discard(edge.eid)
                if not edges:
                    del self._point_to_edges[pkey]
        for atomic in self._edge_atomics.pop(edge.eid, ()):
            self._cover_remove(atomic.key, edge.layer)

    def _resplit(self, eids: set[int]) -> None:
        for eid in sorted(eids):
            edge = self._edges.get(eid)
            if edge is None:
                continue
            self._unstore(edge)
            self._split_and_store(edge)
            self._c_edges += 1

    # -- feature maintenance -------------------------------------------

    def _extract_outlines(
        self,
        fid: tuple[str, str],
        feature: str,
        geo: Any,  # noqa: ANN401
    ) -> tuple[_RingSpecs, dict[Point, Point]] | None:
        """Extract (rings, points) from *geo*, recording invalid sources."""
        try:
            lines = list(_iter_lines(geo))
            rings: _RingSpecs = []
            points: dict[Point, Point] = {}
            for ring_id, coords, closed in lines:
                pts = [(float(c[0]), float(c[1])) for c in coords]
                specs = []
                for i, (a, b) in enumerate(pairwise(pts)):
                    if _canon(a) == _canon(b):
                        continue
                    specs.append((EdgeRef(feature, ring_id, i), a, b))
                if specs:
                    is_closed = closed and _canon(pts[0]) == _canon(pts[-1])
                    rings.append((ring_id, is_closed, specs))
                for c in pts:
                    points.setdefault(_canon(c), c)
        except (TypeError, KeyError, IndexError, ValueError) as exc:
            self._invalid[fid] = f"unreadable geometry: {exc}"
            return None
        if not rings:
            self._invalid[fid] = "no usable outline edges"
            return None
        return rings, points

    def _register_points(
        self,
        fid: tuple[str, str],
        points: dict[Point, Point],
    ) -> set[Point]:
        """Register the vertices of a feature; return the new point keys."""
        new_pkeys = {k for k in points if k not in self._point_owners}
        for pkey, coord in points.items():
            self._point_coords.setdefault(pkey, coord)
            self._point_owners.setdefault(pkey, set()).add(fid)
            if pkey in new_pkeys:
                cell = self._cell_of(pkey)
                self._point_grid.setdefault(cell, set()).add(pkey)
        return new_pkeys

    def _build_edges(
        self,
        layer: str,
        feature: str,
        rings: _RingSpecs,
        points: dict[Point, Point],
    ) -> _FeatureState:
        """Create, split and store the edges of one feature."""
        state = _FeatureState(layer, feature, points=set(points))
        for ring_id, is_closed, specs in rings:
            eids = []
            for ref, a, b in specs:
                edge = _Edge(self._next_eid, layer, feature, ref, a, b)
                self._next_eid += 1
                self._edges[edge.eid] = edge
                for cell in self._cells_for(a, b):
                    self._edge_grid.setdefault(cell, set()).add(edge.eid)
                self._split_and_store(edge)
                self._c_edges += 1
                eids.append(edge.eid)
            state.rings.append(_RingState(ring_id, is_closed, eids))
            state.edge_ids.extend(eids)
        return state

    def _edges_hit_by(self, new_pkeys: set[Point], fid: tuple[str, str]) -> set[int]:
        """Find other features' edges that the new points split."""
        dirty: set[int] = set()
        for pkey in new_pkeys:
            coord = self._point_coords[pkey]
            for eid in self._edge_grid.get(self._cell_of(pkey), ()):
                other = self._edges[eid]
                if (other.layer, other.feature) == fid:
                    continue
                if _on_segment_t(coord, other.a, other.b, self.tol) is not None:
                    dirty.add(eid)
        return dirty

    def _add_feature(self, layer: str, feature: str, geo: Any) -> None:  # noqa: ANN401
        fid = (layer, feature)
        self._invalid.pop(fid, None)
        extracted = self._extract_outlines(fid, feature, geo)
        if extracted is None:
            return
        rings, points = extracted
        new_pkeys = self._register_points(fid, points)
        state = self._build_edges(layer, feature, rings, points)
        self._resplit(self._edges_hit_by(new_pkeys, fid))
        self._features[fid] = state
        self._c_features += 1

    def _drop_edge(self, edge: _Edge) -> None:
        self._unstore(edge)
        for cell in self._cells_for(edge.a, edge.b):
            cell_edges = self._edge_grid.get(cell)
            if cell_edges is not None:
                cell_edges.discard(edge.eid)
                if not cell_edges:
                    del self._edge_grid[cell]

    def _drop_point(self, fid: tuple[str, str], pkey: Point) -> tuple[int, ...]:
        """Remove *fid*'s ownership of *pkey*; return edges to re-split."""
        owners = self._point_owners.get(pkey)
        if owners is None:
            return ()
        owners.discard(fid)
        if owners:
            return ()
        del self._point_owners[pkey]
        self._point_coords.pop(pkey, None)
        cell = self._cell_of(pkey)
        cell_points = self._point_grid.get(cell)
        if cell_points is not None:
            cell_points.discard(pkey)
            if not cell_points:
                del self._point_grid[cell]
        return tuple(self._point_to_edges.get(pkey, ()))

    def _remove_feature(self, layer: str, feature: str) -> None:
        fid = (layer, feature)
        self._invalid.pop(fid, None)
        state = self._features.pop(fid, None)
        if state is None:
            return
        for eid in state.edge_ids:
            edge = self._edges.pop(eid, None)
            if edge is not None:
                self._drop_edge(edge)
        dirty: set[int] = set()
        for pkey in state.points:
            dirty.update(self._drop_point(fid, pkey))
        self._resplit(dirty)

    # -- public API ------------------------------------------------------

    def load(self, layers: Mapping[str, Mapping[str, Any]]) -> SeamReport:
        """Build the full index from scratch and return the audit report."""
        book = self.book
        self.__init__(cell_size=self.cell_size, tol=self.tol, book=book)
        self._layers = list(layers)
        self._reset_stats()
        for layer, features in layers.items():
            for feature, geo in features.items():
                self._add_feature(layer, feature, geo)
        self._snapshot_stats()
        return self.report()

    def update(self, layer: str, feature: str, geo: Any) -> SeamReport:  # noqa: ANN401
        """Replace one feature and re-compare only the touched edges."""
        self._reset_stats()
        self._remove_feature(layer, feature)
        if layer not in self._layers:
            self._layers.append(layer)
        self._add_feature(layer, feature, geo)
        self._snapshot_stats()
        return self.report()

    def report(self, book: SignOffBook | None = None) -> SeamReport:
        """Compute the adjacency report from the current index state."""
        if book is None:
            book = self.book
        shared_segments = []
        shared_endpoint_keys: set[Point] = set()
        for key, layers in sorted(self._cover.items()):
            if len(layers) >= 2:
                shared_segments.append(key)
                shared_endpoint_keys.update(key)

        shared_runs: list[EdgeRun] = []
        conflicts: list[EdgeRun] = []
        excused: list[EdgeRun] = []
        for (layer, _feature), state in sorted(self._features.items()):
            others = [name for name in self._layers if name != layer]
            for ring in state.rings:
                atomics = [
                    atomic
                    for eid in ring.edge_ids
                    for atomic in self._edge_atomics.get(eid, [])
                ]
                flags = [
                    any(self._cover.get(atomic.key, {}).get(o) for o in others)
                    for atomic in atomics
                ]
                shared_runs.extend(
                    self._make_run(state, ring, run)
                    for run in _runs(atomics, flags, want=True, closed=ring.closed)
                )
                for run in _runs(atomics, flags, want=False, closed=ring.closed):
                    edge_run = self._make_run(state, ring, run)
                    if book is not None and all(
                        book.is_signed(span.ref) for span in edge_run.spans
                    ):
                        excused.append(edge_run)
                    else:
                        conflicts.append(edge_run)

        touch_points = tuple(
            sorted(
                self._point_coords[pkey]
                for pkey, owners in self._point_owners.items()
                if len({fid[0] for fid in owners}) >= 2
                and pkey not in shared_endpoint_keys
            ),
        )
        invalid = tuple(
            sorted(
                (layer, feature, reason)
                for (layer, feature), reason in self._invalid.items()
            ),
        )
        return SeamReport(
            layers=tuple(self._layers),
            shared_runs=tuple(shared_runs),
            shared_segments=tuple(shared_segments),
            conflicts=tuple(conflicts),
            excused=tuple(excused),
            touch_points=touch_points,
            invalid=invalid,
        )

    @staticmethod
    def _make_run(
        state: _FeatureState,
        ring: _RingState,
        run: list[_Atomic],
    ) -> EdgeRun:
        spans: list[EdgeSpan] = []
        for atomic in run:
            span = atomic.span
            if (
                spans
                and spans[-1].ref == span.ref
                and math.isclose(spans[-1].t1, span.t0, abs_tol=1e-9)
            ):
                last = spans[-1]
                spans[-1] = EdgeSpan(
                    last.ref,
                    last.t0,
                    span.t1,
                    last.start,
                    span.end,
                )
            else:
                spans.append(span)
        return EdgeRun(state.layer, state.feature, ring.ring_id, tuple(spans))


def audit_seam(  # noqa: PLR0913
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    book: SignOffBook | None = None,
    left_name: str = "left",
    right_name: str = "right",
    tol: float = _DEFAULT_TOL,
) -> SeamReport:
    """
    Audit the seam between a left and a right outline source.

    Both sources map feature ids to geometries, either GeoJSON geometry
    mappings (the originals) or pygeoif geometries (the final form).
    """
    index = SeamIndex(tol=tol)
    index.load({left_name: dict(left), right_name: dict(right)})
    return index.report(book=book)
