"""
Regression: seam adjacency audit for published outline layers.

Runs with layer publishing and independently verifies the local
adjacency of the actual GeoJSON originals and the final pygeoif
geometries along shared edges:

* collinear vertex insertion on one side only must not open a fake gap,
* reversed overall orientation must not change the verdict,
* an island hole edge and an exterior edge with opposite direction but
  identical line coverage must be recognised as shared,
* partially overlapping ranges of the same segment must yield exactly
  the minimal conflicting t-intervals on the real edges,
* outlines touching in a single point must not grow a common edge,
* signed-off unrelated edges excuse conflicts and stay queryable,
* a small update on a large far-away map re-compares only the edges of
  the touched outline and its adjacent neighbours.
"""

from itertools import pairwise

import pytest

from pygeoif import mapping
from pygeoif import shape
from tests.seam_audit import EdgeRef
from tests.seam_audit import SeamIndex
from tests.seam_audit import SignOffBook
from tests.seam_audit import audit_seam


def polygon(shell, holes=()):
    return {"type": "Polygon", "coordinates": [shell, *holes]}


def signature(report):
    """Return a comparable fingerprint of a report."""
    return {
        "conflicts": sorted(run.describe() for run in report.conflicts),
        "excused": sorted(run.describe() for run in report.excused),
        "shared": sorted(report.shared_segments),
        "touch": sorted(report.touch_points),
        "invalid": sorted(report.invalid),
    }


def sign_all_conflicts(report, book, note="region boundary, no opposite source"):
    """Sign off every edge currently in conflict; return the book."""
    for run in report.conflicts:
        for ref in run.refs:
            book.sign(ref, note)
    return book


def conflicts_of(report, feature):
    return [run for run in report.conflicts if run.feature == feature]


# ---------------------------------------------------------------------------
# sample sources shared by several tests


def left_square():
    return polygon([(0, 0), (10, 0), (10, 10), (0, 10), (0, 0)])


def right_square_densified():
    # same seam x=10 as the left square, but with three collinear
    # vertices inserted by the surveyor on this side only
    return polygon(
        [(10, 0), (20, 0), (20, 10), (10, 10), (10, 7.5), (10, 5), (10, 2.5), (10, 0)],
    )


# ---------------------------------------------------------------------------
# the five sample categories


class TestVertexOnlyInsertion:
    def test_naive_edge_matching_reports_a_fake_gap(self):
        """Exact edge-set comparison sees the surveyor's points as a gap."""
        left_edges = {(10.0, 0.0), (10.0, 10.0)}  # the shared edge, canonical
        right = right_square_densified()
        coords = right["coordinates"][0]
        right_edges = {tuple(sorted((a, b))) for a, b in pairwise(coords)}
        # the left shared edge has no exact counterpart on the right
        assert tuple(sorted(left_edges)) not in right_edges

    def test_audit_recognises_full_shared_coverage(self):
        report = audit_seam(
            {"L": left_square()},
            {"R": right_square_densified()},
        )
        seam = EdgeRef("L", "exterior", 1)  # (10,0) -> (10,10)
        # no conflict interval touches the shared edge
        assert all(seam not in run.refs for run in report.conflicts), report.describe()
        # the shared edge is covered over its whole length
        shared = [
            span for run in report.shared_runs for span in run.spans if span.ref == seam
        ]
        assert [(s.t0, s.t1) for s in shared] == [(0.0, 1.0)]

    def test_signed_region_boundary_makes_report_ok(self):
        book = SignOffBook()
        first = audit_seam({"L": left_square()}, {"R": right_square_densified()})
        assert not first.ok  # outer boundary has no opposite source yet
        sign_all_conflicts(first, book)
        second = audit_seam(
            {"L": left_square()},
            {"R": right_square_densified()},
            book=book,
        )
        assert second.ok, second.describe()
        assert len(second.excused) == len(first.conflicts) > 0


class TestReversedOrientation:
    def test_reversed_ring_is_still_shared(self):
        coords = right_square_densified()["coordinates"][0]
        reversed_right = polygon(list(reversed(coords)))
        report = audit_seam({"L": left_square()}, {"R": reversed_right})
        seam = EdgeRef("L", "exterior", 1)
        assert all(seam not in run.refs for run in report.conflicts)
        shared = [
            span for run in report.shared_runs for span in run.spans if span.ref == seam
        ]
        assert [(s.t0, s.t1) for s in shared] == [(0.0, 1.0)]


class TestIslandHole:
    """Old archive: hole edge and outer edge, opposite direction, same line."""

    def left_with_hole(self):
        return polygon(
            [(0, 0), (10, 0), (10, 10), (0, 10), (0, 0)],
            holes=[[(3, 3), (3, 7), (7, 7), (7, 3), (3, 3)]],  # clockwise hole
        )

    def island(self):
        # counter-clockwise exterior covering exactly the hole's line
        return polygon([(3, 3), (7, 3), (7, 7), (3, 7), (3, 3)])

    def test_hole_edge_matches_oppositely_oriented_exterior(self):
        report = audit_seam({"L": self.left_with_hole()}, {"R": self.island()})
        hole_refs = {EdgeRef("L", "interior:0", i) for i in range(4)}
        assert all(hole_refs.isdisjoint(run.refs) for run in report.conflicts), (
            report.describe()
        )
        covered = {
            span.ref
            for run in report.shared_runs
            for span in run.spans
            if span.ref in hole_refs
        }
        assert covered == hole_refs

    def test_outer_boundary_signed_off_stays_queryable(self):
        book = SignOffBook()
        first = audit_seam({"L": self.left_with_hole()}, {"R": self.island()})
        sign_all_conflicts(first, book, note="archive outer boundary")
        # every signed-off unrelated edge stays queryable by its real edge
        outer = EdgeRef("L", "exterior", 0)
        assert book.lookup(outer) == "archive outer boundary"
        assert book.lookup(EdgeRef("L", "interior:0", 0)) is None
        assert outer in book.refs()
        second = audit_seam(
            {"L": self.left_with_hole()},
            {"R": self.island()},
            book=book,
        )
        assert second.ok, second.describe()
        assert second.excused  # the signed edges are reported, not hidden


class TestPartialOverlap:
    """Two ranges of the same segment that do not fully overlap."""

    def test_minimal_conflict_intervals_on_the_real_edge(self):
        right = polygon([(10, 3), (20, 3), (20, 7), (10, 7), (10, 3)])
        report = audit_seam({"L": left_square()}, {"R": right})
        seam = EdgeRef("L", "exterior", 1)  # (10,0) -> (10,10)
        left_conflicts = conflicts_of(report, "L")
        seam_conflicts = sorted(
            (span for run in left_conflicts for span in run.spans if span.ref == seam),
            key=lambda s: s.t0,
        )
        # exactly the two non-overlapping ranges, on the real edge
        assert [(s.t0, s.t1) for s in seam_conflicts] == [(0.0, 0.3), (0.7, 1.0)]
        assert seam_conflicts[0].start == (10.0, 0.0)
        assert seam_conflicts[0].end == (10.0, 3.0)
        assert seam_conflicts[1].start == (10.0, 7.0)
        assert seam_conflicts[1].end == (10.0, 10.0)
        # the overlapping range is shared, not in conflict
        shared = [
            span for run in report.shared_runs for span in run.spans if span.ref == seam
        ]
        assert [(s.t0, s.t1) for s in shared] == [(0.3, 0.7)]


class TestThreeRealGapsSameSide:
    """
    A seam with three same-side real geometries.

    The total (re)shaped edge counts of both sides are equal, so the
    old count-only regression let it pass; the interval audit must find
    exactly the three real gaps on the left side.
    """

    def left(self):
        # shared side x=10 with vertices at the gap ends; the bottom
        # edge carries collinear vertices so both sides have 16 edges
        return polygon(
            [
                (0, 0),
                (1.5, 0),
                (3, 0),
                (4.5, 0),
                (6, 0),
                (7.5, 0),
                (9, 0),
                (10, 0),
                (10, 1),
                (10, 2),
                (10, 4),
                (10, 6),
                (10, 8),
                (10, 9),
                (10, 10),
                (0, 10),
                (0, 0),
            ],
        )

    def right(self):
        # three notches cut into the right side leave y in [1,2], [4,6]
        # and [8,9] of the left seam without any counterpart
        return polygon(
            [
                (10, 0),
                (20, 0),
                (20, 10),
                (10, 10),
                (10, 9),
                (11, 9),
                (11, 8),
                (10, 8),
                (10, 6),
                (11, 6),
                (11, 4),
                (10, 4),
                (10, 2),
                (11, 2),
                (11, 1),
                (10, 1),
                (10, 0),
            ],
        )

    def test_edge_counts_are_equal_so_count_regression_passes(self):
        assert len(self.left()["coordinates"][0]) == len(
            self.right()["coordinates"][0],
        )

    def test_audit_finds_exactly_the_three_real_gaps(self):
        report = audit_seam({"L": self.left()}, {"R": self.right()})
        # the seam on x=10 is covered by segments 7..13 of the left ring
        runs = [
            run
            for run in conflicts_of(report, "L")
            if any(7 <= span.ref.segment <= 13 for span in run.spans)
        ]
        assert len(runs) == 3, report.describe()
        gaps = []
        for run in runs:
            assert len(run.spans) == 1
            span = run.spans[0]
            assert (span.t0, span.t1) == (0.0, 1.0)
            gaps.append((span.ref.segment, span.start, span.end))
        assert gaps == [
            (8, (10.0, 1.0), (10.0, 2.0)),
            (10, (10.0, 4.0), (10.0, 6.0)),
            (12, (10.0, 8.0), (10.0, 9.0)),
        ]


class TestTangentPoint:
    """Outlines that genuinely share only a point, not an edge."""

    def test_touch_point_does_not_become_a_common_edge(self):
        right = polygon([(10, 10), (20, 10), (20, 20), (10, 20), (10, 10)])
        report = audit_seam({"L": left_square()}, {"R": right})
        assert report.shared_segments == ()
        assert report.shared_runs == ()
        assert report.touch_points == ((10.0, 10.0),)
        # every conflict span is a real non-degenerate edge interval
        for run in report.conflicts:
            for span in run.spans:
                assert span.t1 > span.t0
                assert span.start != span.end


# ---------------------------------------------------------------------------
# GeoJSON originals vs final pygeoif geometries


SAMPLES = {
    "vertex-only-insertion": (
        {"L": left_square()},
        {"R": right_square_densified()},
    ),
    "reversed-orientation": (
        {"L": left_square()},
        {
            "R": polygon(
                list(reversed(right_square_densified()["coordinates"][0])),
            ),
        },
    ),
    "island-hole": (
        {
            "L": polygon(
                [(0, 0), (10, 0), (10, 10), (0, 10), (0, 0)],
                holes=[[(3, 3), (3, 7), (7, 7), (7, 3), (3, 3)]],
            ),
        },
        {"R": polygon([(3, 3), (7, 3), (7, 7), (3, 7), (3, 3)])},
    ),
    "partial-overlap": (
        {"L": left_square()},
        {"R": polygon([(10, 3), (20, 3), (20, 7), (10, 7), (10, 3)])},
    ),
    "tangent-point": (
        {"L": left_square()},
        {"R": polygon([(10, 10), (20, 10), (20, 20), (10, 20), (10, 10)])},
    ),
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_geojson_original_and_pygeoif_final_agree(name):
    """
    Audits of GeoJSON originals and final pygeoif geometries agree.

    The publish round-trip through pygeoif preserves local adjacency.
    """
    left, right = SAMPLES[name]
    original = audit_seam(left, right)
    final = audit_seam(
        {fid: mapping(shape(geo)) for fid, geo in left.items()},
        {fid: mapping(shape(geo)) for fid, geo in right.items()},
    )
    assert signature(final) == signature(original), (
        f"original:\n{original.describe()}\nfinal:\n{final.describe()}"
    )


def test_pygeoif_geometries_can_be_audited_directly():
    report = audit_seam(
        {"L": shape(left_square())},
        {"R": shape(right_square_densified())},
    )
    seam = EdgeRef("L", "exterior", 1)
    assert all(seam not in run.refs for run in report.conflicts)


# ---------------------------------------------------------------------------
# invalid sources


class TestInvalidSources:
    def test_unsupported_geometry_is_reported_not_crashing(self):
        report = audit_seam(
            {"L": left_square(), "bad": {"type": "Point", "coordinates": [1, 2]}},
            {"R": right_square_densified()},
        )
        assert (
            "left",
            "bad",
            "unreadable geometry: unsupported geometry type: 'Point'",
        ) in report.invalid
        assert not report.ok

    def test_empty_polygon_is_reported(self):
        report = audit_seam(
            {"L": left_square(), "empty": {"type": "Polygon", "coordinates": []}},
            {"R": right_square_densified()},
        )
        assert [feature for _layer, feature, _reason in report.invalid] == [
            "empty",
        ]
        assert not report.ok


# ---------------------------------------------------------------------------
# sign-off book


class TestSignOffBook:
    def test_lookup_and_iteration(self):
        book = SignOffBook()
        ref = EdgeRef("L", "exterior", 3)
        assert book.lookup(ref) is None
        book.sign(ref, "coastline, no right source")
        assert book.lookup(ref) == "coastline, no right source"
        assert book.is_signed(ref)
        assert book.refs() == (ref,)
        assert len(book) == 1

    def test_partially_signed_run_stays_a_conflict(self):
        book = SignOffBook()
        # sign only one of the two boundary edges of the left square
        book.sign(EdgeRef("L", "exterior", 0), "boundary")
        report = audit_seam(
            {"L": left_square()},
            {"R": right_square_densified()},
            book=book,
        )
        assert not report.ok
        assert any(EdgeRef("L", "exterior", 0) in run.refs for run in report.conflicts)


# ---------------------------------------------------------------------------
# incremental updates on a large far-away map


def grid_layers(n, offset=(1_000_000.0, 5_000_000.0)):
    """
    Build an n x n checkerboard of parcels, far away from the origin.

    Right-layer parcels carry an extra collinear midpoint on every
    edge, like the surveyor's densified side.
    """
    layers = {"left": {}, "right": {}}
    for i in range(n):
        for j in range(n):
            x0, y0 = offset[0] + i, offset[1] + j
            shell = [(x0, y0), (x0 + 1, y0), (x0 + 1, y0 + 1), (x0, y0 + 1)]
            if (i + j) % 2 == 1:
                dense = []
                for k in range(4):
                    dense.append(shell[k])
                    dense.append(
                        (
                            (shell[k][0] + shell[(k + 1) % 4][0]) / 2,
                            (shell[k][1] + shell[(k + 1) % 4][1]) / 2,
                        ),
                    )
                shell = dense
            shell = [*shell, shell[0]]
            layer = "left" if (i + j) % 2 == 0 else "right"
            layers[layer][f"parcel-{i}-{j}"] = polygon(shell)
    return layers


def insert_collinear_vertex(geo, after_segment, point):
    shell = geo["coordinates"][0]
    new_shell = [*shell[: after_segment + 1], point, *shell[after_segment + 1 :]]
    return polygon(new_shell)


class TestIncrementalUpdate:
    def test_small_update_stays_at_touched_outline_scale(self):
        """
        Re-compare only local edges for the same update on two map sizes.

        The same small update on a 40x40 and a 60x60 far-away map must
        re-compare exactly the same (local) number of edges.
        """
        deltas = []
        fulls = []
        for n in (40, 60):
            layers = grid_layers(n)
            index = SeamIndex()
            boundary = index.load(layers)
            assert boundary.conflicts  # the map's outer boundary is uncovered
            # sign off the region boundary once, as unrelated edges
            index.book = sign_all_conflicts(boundary, SignOffBook())
            full_report = index.report()
            assert full_report.ok, full_report.describe()
            assert full_report.excused  # signed edges stay on the record
            fulls.append(index.stats)

            # small local update: one densified parcel gets one more
            # collinear vertex on its seam with the left neighbour
            fid = "parcel-21-20"  # (21+20) odd -> right layer, densified
            moved = insert_collinear_vertex(
                layers["right"][fid],
                after_segment=0,
                point=(1_000_021.25, 5_000_020.0),
            )
            layers["right"][fid] = moved
            report = index.update("right", fid, moved)
            deltas.append(index.stats)

            # the seam is still fully shared: vertex-only edit, no fake gap
            assert report.ok, report.describe()
            # the incremental report equals a fresh full audit of the map
            fresh = audit_seam(layers["left"], layers["right"], book=index.book)
            assert signature(report) == signature(fresh)

        full, full_big = fulls
        total_edges = (40 * 40 // 2) * 4 + (40 * 40 - 40 * 40 // 2) * 8
        # every edge is built once, and densified midpoints re-split
        # the already built neighbours on top of that
        assert full.edges_rebuilt >= total_edges
        assert full_big.edges_rebuilt > full.edges_rebuilt

        # peak and re-compared edge counts stay at the scale of the
        # touched outline and its adjacent neighbours, independent of
        # the total map size
        delta, delta_big = deltas
        assert delta == delta_big
        assert delta.features_rebuilt == 1
        assert delta.edges_rebuilt <= 24
        assert delta.edges_recompared <= 64
        assert delta.peak_working <= 64
        assert delta.edges_rebuilt * 100 <= full.edges_rebuilt

    def test_vertex_move_conflicts_stay_local_and_match_fresh_audit(self):
        layers = grid_layers(30)
        index = SeamIndex()
        boundary = index.load(layers)
        index.book = sign_all_conflicts(boundary, SignOffBook())
        assert index.report().ok

        fid = "parcel-20-20"  # (20+20) even -> left layer
        shell = layers["left"][fid]["coordinates"][0]
        moved_shell = [
            (x + 0.1, y) if (x, y) == (1_000_021.0, 5_000_020.0) else (x, y)
            for x, y in shell
        ]
        layers["left"][fid] = polygon(moved_shell)
        report = index.update("left", fid, layers["left"][fid])
        delta = index.stats

        assert not report.ok
        # conflicts only involve the touched parcel and its neighbours
        touched = {
            "parcel-20-20",
            "parcel-19-20",
            "parcel-21-20",
            "parcel-20-19",
            "parcel-20-21",
        }
        assert {run.feature for run in report.conflicts} <= touched
        assert delta.edges_rebuilt <= 24
        assert delta.peak_working <= 64
        fresh = audit_seam(layers["left"], layers["right"], book=index.book)
        assert signature(report) == signature(fresh)
