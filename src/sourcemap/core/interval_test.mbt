///|
test "sourcemap/core: unchanged point roundtrip and distance preservation" {
  assert_eq(@core.map_view_point_in_unchanged(50, 43, 60, 50, 67), 43)
  assert_eq(@core.map_orig_point_in_unchanged(43, 43, 60, 50, 67), 50)
  assert_eq(@core.roundtrip_view_point(55, 43, 60, 50, 67), 55)
  assert_eq(@core.roundtrip_orig_point(48, 43, 60, 50, 67), 48)
  assert_eq(@core.mapped_unchanged_span_len(50, 58, 43, 60, 50, 67), 8)
  assert_eq(@core.mapped_distance_unchanged(52, 61, 43, 60, 50, 67), 9)
}

///|
test "sourcemap/core: classify_span_against_seg enforces zero silent misalignment" {
  // Wholly inside unchanged segment -> Exact
  assert_eq(
    @core.classify_span_against_seg(50, 52, 48, 70, false),
    @core.CLASS_EXACT,
  )
  // Wholly inside replaced segment -> InsideRedacted (never Exact)
  assert_eq(
    @core.classify_span_against_seg(25, 35, 20, 48, true),
    @core.CLASS_INSIDE_REDACTED,
  )
  // Crossing segment boundary -> SpansBoundary (never Exact)
  assert_eq(
    @core.classify_span_against_seg(45, 55, 48, 70, false),
    @core.CLASS_SPANS_BOUNDARY,
  )
  assert_eq(
    @core.classify_span_against_seg(45, 55, 20, 48, true),
    @core.CLASS_SPANS_BOUNDARY,
  )
  // Disjoint -> Disjoint
  assert_eq(
    @core.classify_span_against_seg(10, 20, 20, 48, true),
    @core.CLASS_DISJOINT,
  )
}

///|
test "sourcemap/core: point classification, adjacency merge, and shift delta" {
  assert_eq(
    @core.classify_point_against_seg(25, 20, 48, true),
    @core.CLASS_INSIDE_REDACTED,
  )
  assert_eq(
    @core.classify_point_against_seg(20, 20, 48, true),
    @core.CLASS_DISJOINT,
  )
  assert_eq(
    @core.classify_point_against_seg(20, 0, 20, false),
    @core.CLASS_EXACT,
  )
  assert_eq(@core.adjacent_unchanged_consistent(55, 10, 25, 40, 40, 55, 70), 25)
  assert_eq(@core.adjacent_unchanged_consistent(60, 10, 25, 40, 40, 55, 70), 30)
  // Replacing 56-char key with 29-char placeholder shifts subsequent coords by -27
  assert_eq(@core.replaced_segment_shift_delta(20, 76, 20, 49), -27)
  // Binary search left-prune safety & 0-orig syntax quote shift (+1)
  assert_eq(
    @core.binary_search_left_prune_safe(50, 60, 10, 50, false),
    @core.CLASS_DISJOINT,
  )
  assert_eq(
    @core.binary_search_left_prune_safe(50, 60, 10, 50, true),
    @core.CLASS_DISJOINT,
  )
  assert_eq(@core.zero_orig_syntax_quote_shift(40, 47), 8)
}
