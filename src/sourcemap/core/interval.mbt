///|
/// Pure arithmetic & interval kernel for bidirectional coordinate mapping between
/// an original document and its redacted view.
///
/// Kept free of I/O and complex allocations so `moon prove` (Why3 + SMT solver)
/// can formally discharge core round-trip, length-preservation, and
/// no-silent-misalignment invariants.

///|
/// Segment classification code returned by `classify_span_against_seg`:
/// - `0`: Exact (query lies wholly inside an unchanged segment)
/// - `1`: InsideRedacted (query lies wholly inside a replaced segment)
/// - `2`: SpansBoundary (query overlaps the segment but crosses its boundary)
/// - `3`: Disjoint (query does not overlap this segment)
pub const CLASS_EXACT : Int32 = 0

///|
pub const CLASS_INSIDE_REDACTED : Int32 = 1

///|
pub const CLASS_SPANS_BOUNDARY : Int32 = 2

///|
pub const CLASS_DISJOINT : Int32 = 3

///|
/// Map a coordinate `pos` inside an unchanged segment from redacted view back to original.
pub fn map_view_point_in_unchanged(
  pos : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  pos >= view_start &&
  pos <= view_end,
  proof_ensure: result => {
    result >= orig_start &&
    result <= orig_end &&
    result - orig_start == pos - view_start
  },
} {
  orig_start + (pos - view_start)
}

///|
/// Map a coordinate `pos` inside an unchanged segment from original forward to redacted view.
pub fn map_orig_point_in_unchanged(
  pos : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  pos >= orig_start &&
  pos <= orig_end,
  proof_ensure: result => {
    result >= view_start &&
    result <= view_end &&
    result - view_start == pos - orig_start
  },
} {
  view_start + (pos - orig_start)
}

///|
/// Formally verified round-trip identity: mapping a point in an unchanged segment
/// `view -> orig -> view` returns the exact original view coordinate.
pub fn roundtrip_view_point(
  pos : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  pos >= view_start &&
  pos <= view_end,
  proof_ensure: result => result == pos,
} {
  let orig_pos = map_view_point_in_unchanged(
    pos, orig_start, orig_end, view_start, view_end,
  )
  map_orig_point_in_unchanged(
    orig_pos, orig_start, orig_end, view_start, view_end,
  )
}

///|
/// Formally verified reverse round-trip identity: `orig -> view -> orig == pos`.
pub fn roundtrip_orig_point(
  pos : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  pos >= orig_start &&
  pos <= orig_end,
  proof_ensure: result => result == pos,
} {
  let view_pos = map_orig_point_in_unchanged(
    pos, orig_start, orig_end, view_start, view_end,
  )
  map_view_point_in_unchanged(
    view_pos, orig_start, orig_end, view_start, view_end,
  )
}

///|
/// Formally verified span length preservation for any interval `[q_start, q_end]`
/// contained in an unchanged segment.
pub fn mapped_unchanged_span_len(
  q_start : Int32,
  q_end : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  q_start >= view_start &&
  q_end >= q_start &&
  q_end <= view_end,
  proof_ensure: result => result == q_end - q_start && result >= 0,
} {
  let os = map_view_point_in_unchanged(
    q_start, orig_start, orig_end, view_start, view_end,
  )
  let oe = map_view_point_in_unchanged(
    q_end, orig_start, orig_end, view_start, view_end,
  )
  oe - os
}

///|
/// Formally verified boundary safety classification for a non-empty query span `[q_start, q_end)`
/// against a segment `[seg_start, seg_end)`:
/// - Never returns `CLASS_EXACT` (`0`) when `is_replaced` is true;
/// - Never returns `CLASS_EXACT` (`0`) when the query crosses either segment boundary;
/// - Returns `CLASS_EXACT` (`0`) if and only if the query lies wholly within an unchanged segment.
pub fn classify_span_against_seg(
  q_start : Int32,
  q_end : Int32,
  seg_start : Int32,
  seg_end : Int32,
  is_replaced : Bool,
) -> Int32 where {
  proof_require: q_start >= 0 &&
  q_end > q_start &&
  seg_start >= 0 &&
  seg_end >= seg_start,
  proof_ensure: result => {
    (result == 0) == (!is_replaced && q_start >= seg_start && q_end <= seg_end) &&
    (result == 1) == (is_replaced && q_start >= seg_start && q_end <= seg_end) &&
    (result == 3) == (q_end <= seg_start || q_start >= seg_end) &&
    !(is_replaced && result == 0) &&
    result >= 0 &&
    result <= 3
  },
} {
  if q_end <= seg_start || q_start >= seg_end {
    CLASS_DISJOINT
  } else if q_start >= seg_start && q_end <= seg_end {
    if is_replaced {
      CLASS_INSIDE_REDACTED
    } else {
      CLASS_EXACT
    }
  } else {
    CLASS_SPANS_BOUNDARY
  }
}

///|
/// Formally verified monotonicity: for two coordinates `p1 <= p2` in the same unchanged
/// segment, their mapped original coordinates preserve ordering `orig(p1) <= orig(p2)`
/// and exact distance `orig(p2) - orig(p1) == p2 - p1`.
pub fn mapped_distance_unchanged(
  p1 : Int32,
  p2 : Int32,
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  view_start >= 0 &&
  view_end >= view_start &&
  orig_end <= 1000000000 &&
  view_end <= 1000000000 &&
  orig_end - orig_start == view_end - view_start &&
  p1 >= view_start &&
  p2 >= p1 &&
  p2 <= view_end,
  proof_ensure: result => result == p2 - p1 && result >= 0,
} {
  let o1 = map_view_point_in_unchanged(
    p1, orig_start, orig_end, view_start, view_end,
  )
  let o2 = map_view_point_in_unchanged(
    p2, orig_start, orig_end, view_start, view_end,
  )
  o2 - o1
}

///|
/// Formally verified point-query classification against a segment `[seg_start, seg_end)`:
/// - An unchanged segment accepts `[seg_start, seg_end]` (boundary-inclusive) as `CLASS_EXACT`;
/// - A replaced segment never returns `CLASS_EXACT` and classifies strictly interior points
///   `(seg_start < pos < seg_end)` as `CLASS_INSIDE_REDACTED`.
pub fn classify_point_against_seg(
  pos : Int32,
  seg_start : Int32,
  seg_end : Int32,
  is_replaced : Bool,
) -> Int32 where {
  proof_require: pos >= 0 && seg_start >= 0 && seg_end >= seg_start,
  proof_ensure: result => {
    (result == 0) == (!is_replaced && pos >= seg_start && pos <= seg_end) &&
    !(is_replaced && result == 0) &&
    (is_replaced && pos > seg_start && pos < seg_end) == (result == 1) &&
    result >= 0 &&
    result <= 3
  },
} {
  if !is_replaced {
    if pos >= seg_start && pos <= seg_end {
      CLASS_EXACT
    } else {
      CLASS_DISJOINT
    }
  } else if pos > seg_start && pos < seg_end {
    CLASS_INSIDE_REDACTED
  } else {
    CLASS_DISJOINT
  }
}

///|
/// Formally verified adjacency consistency: merging two contiguous unchanged segments
/// `[orig_a, orig_b]` and `[orig_b, orig_c]` into `[orig_a, orig_c]` produces identical
/// coordinate mappings for any point in `[view_a, view_c]`.
pub fn adjacent_unchanged_consistent(
  pos : Int32,
  orig_a : Int32,
  orig_b : Int32,
  orig_c : Int32,
  view_a : Int32,
  view_b : Int32,
  view_c : Int32,
) -> Int32 where {
  proof_require: orig_a >= 0 &&
  orig_b >= orig_a &&
  orig_c >= orig_b &&
  orig_c <= 1000000000 &&
  view_a >= 0 &&
  view_b >= view_a &&
  view_c >= view_b &&
  view_c <= 1000000000 &&
  orig_b - orig_a == view_b - view_a &&
  orig_c - orig_b == view_c - view_b &&
  pos >= view_a &&
  pos <= view_c,
  proof_ensure: result => {
    result == orig_a + (pos - view_a) && result >= orig_a && result <= orig_c
  },
} {
  if pos <= view_b {
    map_view_point_in_unchanged(pos, orig_a, orig_b, view_a, view_b)
  } else {
    map_view_point_in_unchanged(pos, orig_b, orig_c, view_b, view_c)
  }
}

///|
/// Formally verified cumulative offset delta across a replaced segment:
/// if prior shift is `view_start - orig_start`, replacing `[orig_start, orig_end)` with
/// `[view_start, view_end)` yields exact post-segment shift `(view_end - orig_end)` equal
/// to `(view_start - orig_start) + ((view_end - view_start) - (orig_end - orig_start))`.
pub fn replaced_segment_shift_delta(
  orig_start : Int32,
  orig_end : Int32,
  view_start : Int32,
  view_end : Int32,
) -> Int32 where {
  proof_require: orig_start >= 0 &&
  orig_end >= orig_start &&
  orig_end <= 1000000000 &&
  view_start >= 0 &&
  view_end >= view_start &&
  view_end <= 1000000000,
  proof_ensure: result => {
    result == view_end - orig_end &&
    result - (view_start - orig_start) ==
    view_end - view_start - (orig_end - orig_start)
  },
} {
  view_end - orig_end
}

///|
/// Formally verified binary-search left-pruning soundness:
/// whenever an ordered segment ends at or before `q_start` (`seg_end <= q_start`),
/// `classify_span_against_seg` is guaranteed to return `CLASS_DISJOINT` (`3`), so
/// advancing binary search `lo = mid + 1` can never skip an overlapping segment.
pub fn binary_search_left_prune_safe(
  q_start : Int32,
  q_end : Int32,
  seg_start : Int32,
  seg_end : Int32,
  is_replaced : Bool,
) -> Int32 where {
  proof_require: q_start >= 0 &&
  q_end > q_start &&
  seg_start >= 0 &&
  seg_end >= seg_start &&
  seg_end <= q_start,
  proof_ensure: result => result == 3,
} {
  classify_span_against_seg(q_start, q_end, seg_start, seg_end, is_replaced)
}

///|
/// Formally verified 0-orig-length syntax-quote insertion invariant:
/// inserting a 1-code-unit synthetic quote (`orig: [p, p)`, `view: [vp, vp + 1)`)
/// increments the cumulative shift by exactly `+1` without distorting subsequent
/// unchanged segments.
pub fn zero_orig_syntax_quote_shift(
  orig_p : Int32,
  view_p : Int32,
) -> Int32 where {
  proof_require: orig_p >= 0 &&
  orig_p <= 1000000000 &&
  view_p >= 0 &&
  view_p <= 999999999,
  proof_ensure: result => result == view_p - orig_p + 1,
} {
  replaced_segment_shift_delta(orig_p, orig_p, view_p, view_p + 1)
}
