///|
/// Segment kind partitioning original and redacted documents into contiguous,
/// non-overlapping, total-coverage spans.
#derive(Eq, Debug)
pub(all) enum SegmentKind {
  Unchanged
  Replaced
}

///|
/// A single aligned segment between original text and redacted view in both
/// UTF-16 code units and UTF-8 bytes.
#derive(Eq, Debug)
pub(all) struct MapSegment {
  kind : SegmentKind
  orig_utf16_start : Int32
  orig_utf16_end : Int32
  view_utf16_start : Int32
  view_utf16_end : Int32
  orig_utf8_start : Int32
  orig_utf8_end : Int32
  view_utf8_start : Int32
  view_utf8_end : Int32
  rule_id : String
  placeholder : String
  syntax_wrapped : Bool
}

///|
/// Structured outcome of a bidirectional coordinate / diagnostic mapping query.
/// Never silently fabricates a coordinate when a query hits a redacted span,
/// crosses a boundary, splits a multi-byte character, or targets a stale snapshot.
#derive(Eq, Debug)
pub(all) enum MapOutcome {
  /// Query lies wholly inside an unchanged segment and maps 1-to-1 losslessly.
  Exact(TextSpan)
  /// Query lies inside a redacted placeholder/mask; refuses fake inner column mapping.
  InsideRedacted(
    segment_index~ : Int32,
    rule_id~ : String,
    placeholder~ : String,
    orig_span~ : TextSpan,
    view_span~ : TextSpan,
  )
  /// Query crosses one or more redacted segments; refuses fake exact span mapping.
  SpansRedacted(
    segment_indices~ : Array[Int32],
    bounding_orig_span~ : TextSpan,
    bounding_view_span~ : TextSpan,
  )
  /// Query offset/column splits a UTF-16 surrogate pair, UTF-8 multi-byte char, or has `start > end`.
  InvalidBoundary(String)
  /// Query coordinate exceeds document or line bounds.
  OutOfBounds(String)
  /// Snapshot SHA-256 digest does not match the provided document text.
  VersionMismatch(expected~ : String, actual~ : String)
}

///|
/// Errors raised while parsing a serialized `RedactionMap` JSON payload.
#derive(Debug)
pub suberror SourceMapError {
  InvalidMapJson(String)
}

///|
pub fn SourceMapError::message(self : SourceMapError) -> String {
  match self {
    InvalidMapJson(msg) => "Invalid source map JSON: " + msg
  }
}

///|
/// Bidirectional coordinate source map linking an original document and its
/// redacted view. Stores only offsets, line tables, SHA-256 snapshot digests,
/// and placeholder metadata — never persists raw secret values in JSON.
pub struct RedactionMap {
  version : String
  file : String
  syntax_mode : SyntaxMode
  orig_digest : String
  view_digest : String
  vault_digest : String
  orig_lines : LineTable
  view_lines : LineTable
  segments : Array[MapSegment]
}

///|
pub fn RedactionMap::segment_count(self : RedactionMap) -> Int32 {
  self.segments.length()
}

///|
pub fn RedactionMap::replaced_count(self : RedactionMap) -> Int32 {
  let mut count = 0
  for seg in self.segments {
    if seg.kind == Replaced && seg.rule_id != "syntax-quote" {
      count = count + 1
    }
  }
  count
}

///|
fn sort_findings_by_start(
  findings : Array[@scanner.Finding],
) -> Array[@scanner.Finding] {
  let copy = findings.copy()
  copy.sort_by(fn(a, b) { a.start_offset - b.start_offset })
  copy
}

///|
fn spans_overlap_any(
  start : Int32,
  end : Int32,
  spans : Array[(Int32, Int32)],
) -> Bool {
  for sp in spans {
    if start < sp.1 && end > sp.0 {
      return true
    }
  }
  false
}

///|
/// Redact `findings` in `text` using `vault` with optional JSON/YAML limited
/// syntax preservation, returning `(redacted_view, redaction_map)`.
pub fn redact_with_map(
  text : String,
  findings : Array[@scanner.Finding],
  vault : @vault.Vault,
  syntax~ : SyntaxMode = Plain,
  file~ : String = "<memory>",
) -> (String, RedactionMap) {
  let resolved_syntax = resolve_syntax_mode(syntax, file, text)
  let n = text.length()
  let segments : Array[MapSegment] = []

  if findings.length() == 0 || n == 0 {
    let orig_lines = LineTable::build(text)
    if n > 0 {
      segments.push({
        kind: Unchanged,
        orig_utf16_start: 0,
        orig_utf16_end: n,
        view_utf16_start: 0,
        view_utf16_end: n,
        orig_utf8_start: 0,
        orig_utf8_end: orig_lines.utf8_len,
        view_utf8_start: 0,
        view_utf8_end: orig_lines.utf8_len,
        rule_id: "",
        placeholder: "",
        syntax_wrapped: false,
      })
    }
    let digest = document_digest(text)
    let empty_vault_digest = match vault.fingerprint_for([]) {
      Some(d) => d
      None => ""
    }
    return (
      text,
      {
        version: "1",
        file,
        syntax_mode: resolved_syntax,
        orig_digest: digest,
        view_digest: digest,
        vault_digest: empty_vault_digest,
        orig_lines,
        view_lines: orig_lines,
        segments,
      },
    )
  }

  let (reserved_tokens, existing_spans) = @vault.collect_reserved_placeholders(
    text,
  )
  let json_strings = match resolved_syntax {
    Json => scan_json_string_spans(text)
    _ => []
  }
  let ordered = sort_findings_by_start(findings)
  let out = StringBuilder()

  let mut orig_u16 = 0
  let mut view_u16 = 0
  let mut orig_u8 = 0
  let mut view_u8 = 0
  let mut active_yaml_quote_end = -1
  let mut active_yaml_quote_char = 34

  for f in ordered {
    if f.start_offset < orig_u16 || f.start_offset >= n {
      continue
    }
    let raw_end = if f.end_offset > n { n } else { f.end_offset }
    if raw_end <= f.start_offset {
      continue
    }
    if existing_spans.length() > 0 &&
      spans_overlap_any(f.start_offset, raw_end, existing_spans) {
      continue
    }
    // Close any pending compound/multiline YAML plain-scalar quote before this finding
    if active_yaml_quote_end >= 0 && f.start_offset >= active_yaml_quote_end {
      if active_yaml_quote_end > orig_u16 {
        let gap_u16 = active_yaml_quote_end - orig_u16
        let gap_u8 = utf8_byte_len_slice(text, orig_u16, active_yaml_quote_end)
        out.write_view(text[orig_u16:active_yaml_quote_end])
        segments.push({
          kind: Unchanged,
          orig_utf16_start: orig_u16,
          orig_utf16_end: active_yaml_quote_end,
          view_utf16_start: view_u16,
          view_utf16_end: view_u16 + gap_u16,
          orig_utf8_start: orig_u8,
          orig_utf8_end: orig_u8 + gap_u8,
          view_utf8_start: view_u8,
          view_utf8_end: view_u8 + gap_u8,
          rule_id: "",
          placeholder: "",
          syntax_wrapped: false,
        })
        orig_u16 = active_yaml_quote_end
        view_u16 = view_u16 + gap_u16
        orig_u8 = orig_u8 + gap_u8
        view_u8 = view_u8 + gap_u8
      }
      let q_str = if active_yaml_quote_char == 39 { "'" } else { "\"" }
      out.write_string(q_str)
      segments.push({
        kind: Replaced,
        orig_utf16_start: orig_u16,
        orig_utf16_end: orig_u16,
        view_utf16_start: view_u16,
        view_utf16_end: view_u16 + 1,
        orig_utf8_start: orig_u8,
        orig_utf8_end: orig_u8,
        view_utf8_start: view_u8,
        view_utf8_end: view_u8 + 1,
        rule_id: "syntax-quote",
        placeholder: "",
        syntax_wrapped: true,
      })
      view_u16 = view_u16 + 1
      view_u8 = view_u8 + 1
      active_yaml_quote_end = -1
      active_yaml_quote_char = 34
    }
    // In JSON mode, extend escaped PEM spans before allocating vault token so full key is stored
    let (pre_start, pre_end) = match resolved_syntax {
      Json => {
        let (s, e, _, _) = adapt_edit_for_json(
          text,
          json_strings,
          f,
          f.start_offset,
          raw_end,
          "",
        )
        if s >= orig_u16 && e > s && e <= n {
          (s, e)
        } else {
          (f.start_offset, raw_end)
        }
      }
      _ => (f.start_offset, raw_end)
    }
    let adjusted_finding : @scanner.Finding = if pre_start != f.start_offset ||
      pre_end != raw_end {
      {
        ..f,
        start_offset: pre_start,
        end_offset: pre_end,
        secret: text[pre_start:pre_end].to_owned(),
      }
    } else {
      f
    }
    let raw_rep = vault.allocate_for_finding(adjusted_finding, reserved_tokens)
    let inside_active_yaml = active_yaml_quote_end >= 0 &&
      pre_end <= active_yaml_quote_end
    let (
      edit_s,
      edit_e,
      view_rep,
      syntax_wrapped,
      compound_quote_start,
      compound_quote_end,
      compound_quote_char,
    ) = match resolved_syntax {
      Plain | Auto => (pre_start, pre_end, raw_rep, false, -1, -1, 0)
      Json => {
        let (s, e, r, w) = adapt_edit_for_json(
          text, json_strings, adjusted_finding, pre_start, pre_end, raw_rep,
        )
        (s, e, r, w, -1, -1, 0)
      }
      Yaml =>
        adapt_edit_for_yaml(
          text, pre_start, pre_end, raw_rep, inside_active_yaml, active_yaml_quote_char,
          orig_u16,
        )
    }
    if edit_s < orig_u16 || edit_e <= edit_s || edit_e > n {
      continue
    }
    let open_quote_at = if compound_quote_end > edit_e ||
      (compound_quote_start >= orig_u16 && compound_quote_start < edit_s) {
      if compound_quote_start >= orig_u16 && compound_quote_start <= edit_s {
        compound_quote_start
      } else {
        edit_s
      }
    } else {
      -1
    }
    // Emit Unchanged segment before open syntax-quote (if opening before edit_s)
    if open_quote_at >= 0 && open_quote_at > orig_u16 {
      let gap_u16 = open_quote_at - orig_u16
      let gap_u8 = utf8_byte_len_slice(text, orig_u16, open_quote_at)
      out.write_view(text[orig_u16:open_quote_at])
      segments.push({
        kind: Unchanged,
        orig_utf16_start: orig_u16,
        orig_utf16_end: open_quote_at,
        view_utf16_start: view_u16,
        view_utf16_end: view_u16 + gap_u16,
        orig_utf8_start: orig_u8,
        orig_utf8_end: orig_u8 + gap_u8,
        view_utf8_start: view_u8,
        view_utf8_end: view_u8 + gap_u8,
        rule_id: "",
        placeholder: "",
        syntax_wrapped: false,
      })
      orig_u16 = open_quote_at
      view_u16 = view_u16 + gap_u16
      orig_u8 = orig_u8 + gap_u8
      view_u8 = view_u8 + gap_u8
    }
    // If opening a compound/multiline YAML plain-scalar quote wrapper, emit 0-orig-len leading quote
    if open_quote_at >= 0 {
      let q_str = if compound_quote_char == 39 { "'" } else { "\"" }
      out.write_string(q_str)
      segments.push({
        kind: Replaced,
        orig_utf16_start: orig_u16,
        orig_utf16_end: orig_u16,
        view_utf16_start: view_u16,
        view_utf16_end: view_u16 + 1,
        orig_utf8_start: orig_u8,
        orig_utf8_end: orig_u8,
        view_utf8_start: view_u8,
        view_utf8_end: view_u8 + 1,
        rule_id: "syntax-quote",
        placeholder: "",
        syntax_wrapped: true,
      })
      view_u16 = view_u16 + 1
      view_u8 = view_u8 + 1
      active_yaml_quote_end = compound_quote_end
      active_yaml_quote_char = if compound_quote_char == 39 { 39 } else { 34 }
    }
    // Emit preceding Unchanged segment up to edit_s
    if edit_s > orig_u16 {
      let gap_u16 = edit_s - orig_u16
      let gap_u8 = utf8_byte_len_slice(text, orig_u16, edit_s)
      out.write_view(text[orig_u16:edit_s])
      segments.push({
        kind: Unchanged,
        orig_utf16_start: orig_u16,
        orig_utf16_end: edit_s,
        view_utf16_start: view_u16,
        view_utf16_end: view_u16 + gap_u16,
        orig_utf8_start: orig_u8,
        orig_utf8_end: orig_u8 + gap_u8,
        view_utf8_start: view_u8,
        view_utf8_end: view_u8 + gap_u8,
        rule_id: "",
        placeholder: "",
        syntax_wrapped: false,
      })
      orig_u16 = edit_s
      view_u16 = view_u16 + gap_u16
      orig_u8 = orig_u8 + gap_u8
      view_u8 = view_u8 + gap_u8
    }
    // Emit Replaced segment
    let rep_orig_u16 = edit_e - edit_s
    let rep_orig_u8 = utf8_byte_len_slice(text, edit_s, edit_e)
    let rep_view_u16 = view_rep.length()
    let rep_view_u8 = utf8_byte_len_slice(view_rep, 0, rep_view_u16)
    out.write_string(view_rep)
    segments.push({
      kind: Replaced,
      orig_utf16_start: orig_u16,
      orig_utf16_end: orig_u16 + rep_orig_u16,
      view_utf16_start: view_u16,
      view_utf16_end: view_u16 + rep_view_u16,
      orig_utf8_start: orig_u8,
      orig_utf8_end: orig_u8 + rep_orig_u8,
      view_utf8_start: view_u8,
      view_utf8_end: view_u8 + rep_view_u8,
      rule_id: adjusted_finding.rule_id,
      placeholder: raw_rep,
      syntax_wrapped,
    })
    orig_u16 = orig_u16 + rep_orig_u16
    view_u16 = view_u16 + rep_view_u16
    orig_u8 = orig_u8 + rep_orig_u8
    view_u8 = view_u8 + rep_view_u8
  }

  // Close any open compound YAML plain-scalar quote before emitting trailing unchanged text
  if active_yaml_quote_end >= 0 {
    let close_at = if active_yaml_quote_end > n {
      n
    } else {
      active_yaml_quote_end
    }
    if close_at > orig_u16 {
      let gap_u16 = close_at - orig_u16
      let gap_u8 = utf8_byte_len_slice(text, orig_u16, close_at)
      out.write_view(text[orig_u16:close_at])
      segments.push({
        kind: Unchanged,
        orig_utf16_start: orig_u16,
        orig_utf16_end: close_at,
        view_utf16_start: view_u16,
        view_utf16_end: view_u16 + gap_u16,
        orig_utf8_start: orig_u8,
        orig_utf8_end: orig_u8 + gap_u8,
        view_utf8_start: view_u8,
        view_utf8_end: view_u8 + gap_u8,
        rule_id: "",
        placeholder: "",
        syntax_wrapped: false,
      })
      orig_u16 = close_at
      view_u16 = view_u16 + gap_u16
      orig_u8 = orig_u8 + gap_u8
      view_u8 = view_u8 + gap_u8
    }
    let q_str = if active_yaml_quote_char == 39 { "'" } else { "\"" }
    out.write_string(q_str)
    segments.push({
      kind: Replaced,
      orig_utf16_start: orig_u16,
      orig_utf16_end: orig_u16,
      view_utf16_start: view_u16,
      view_utf16_end: view_u16 + 1,
      orig_utf8_start: orig_u8,
      orig_utf8_end: orig_u8,
      view_utf8_start: view_u8,
      view_utf8_end: view_u8 + 1,
      rule_id: "syntax-quote",
      placeholder: "",
      syntax_wrapped: true,
    })
    view_u16 = view_u16 + 1
    view_u8 = view_u8 + 1
  }

  // Emit trailing Unchanged segment
  if orig_u16 < n {
    let tail_u16 = n - orig_u16
    let tail_u8 = utf8_byte_len_slice(text, orig_u16, n)
    out.write_view(text[orig_u16:n])
    segments.push({
      kind: Unchanged,
      orig_utf16_start: orig_u16,
      orig_utf16_end: n,
      view_utf16_start: view_u16,
      view_utf16_end: view_u16 + tail_u16,
      orig_utf8_start: orig_u8,
      orig_utf8_end: orig_u8 + tail_u8,
      view_utf8_start: view_u8,
      view_utf8_end: view_u8 + tail_u8,
      rule_id: "",
      placeholder: "",
      syntax_wrapped: false,
    })
  }

  let view_text = out.to_string()
  let used_placeholders = collect_vault_placeholders(segments)
  let scoped_vault_digest = match vault.fingerprint_for(used_placeholders) {
    Some(d) => d
    None => vault.fingerprint()
  }
  let map : RedactionMap = {
    version: "1",
    file,
    syntax_mode: resolved_syntax,
    orig_digest: document_digest(text),
    view_digest: document_digest(view_text),
    vault_digest: scoped_vault_digest,
    orig_lines: LineTable::build(text),
    view_lines: LineTable::build(view_text),
    segments,
  }
  (view_text, map)
}

///|
fn collect_vault_placeholders(segments : Array[MapSegment]) -> Array[String] {
  let out : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  for seg in segments {
    if seg.kind == Replaced &&
      seg.rule_id != "syntax-quote" &&
      seg.placeholder.has_prefix("{{MOONLEAK_") {
      if !seen.contains(seg.placeholder) {
        seen.set(seg.placeholder, true)
        out.push(seg.placeholder)
      }
    }
  }
  out.sort()
  out
}

///|
fn seg_orig_bounds(seg : MapSegment, encoding : Encoding) -> (Int32, Int32) {
  match encoding {
    Utf16 => (seg.orig_utf16_start, seg.orig_utf16_end)
    Utf8 => (seg.orig_utf8_start, seg.orig_utf8_end)
  }
}

///|
fn seg_view_bounds(seg : MapSegment, encoding : Encoding) -> (Int32, Int32) {
  match encoding {
    Utf16 => (seg.view_utf16_start, seg.view_utf16_end)
    Utf8 => (seg.view_utf8_start, seg.view_utf8_end)
  }
}

///|
/// O(log S) lower-bound search for the first segment whose end >= `pos`
/// (in view coordinates when `use_view` is true, else original coordinates).
fn lower_bound_seg_index(
  segments : Array[MapSegment],
  pos : Int32,
  encoding : Encoding,
  use_view : Bool,
) -> Int32 {
  let mut lo = 0
  let mut hi = segments.length()
  while lo < hi {
    let mid = lo + (hi - lo) / 2
    let (_, seg_end) = if use_view {
      seg_view_bounds(segments[mid], encoding)
    } else {
      seg_orig_bounds(segments[mid], encoding)
    }
    if seg_end < pos {
      lo = mid + 1
    } else {
      hi = mid
    }
  }
  lo
}

///|
fn check_doc_version(
  expected_digest : String,
  doc_text : String?,
) -> MapOutcome? {
  match doc_text {
    Some(txt) => {
      let actual = document_digest(txt)
      if actual != expected_digest {
        Some(VersionMismatch(expected=expected_digest, actual~))
      } else {
        None
      }
    }
    None => None
  }
}

///|
/// Map a redacted-view span `[start_off, end_off)` (or point if `start_off == end_off`)
/// back to its exact original document span in `encoding` (`Utf16` or `Utf8`).
///
/// When `view_text` is provided, verifies both snapshot SHA-256 integrity and
/// strict UTF-16 surrogate / UTF-8 multi-byte character boundaries.
pub fn RedactionMap::locate_view_span(
  self : RedactionMap,
  start_off : Int32,
  end_off : Int32,
  encoding~ : Encoding = Utf16,
  view_text~ : String? = None,
) -> MapOutcome {
  match check_doc_version(self.view_digest, view_text) {
    Some(err) => return err
    None => ()
  }
  let max_len = self.view_lines.total_len(encoding)
  if start_off < 0 || end_off < 0 || start_off > max_len || end_off > max_len {
    return OutOfBounds(
      "view span [" +
      start_off.to_string() +
      ", " +
      end_off.to_string() +
      "] out of bounds [0, " +
      max_len.to_string() +
      "]",
    )
  }
  if start_off > end_off {
    return InvalidBoundary(
      "start_offset (" +
      start_off.to_string() +
      ") > end_offset (" +
      end_off.to_string() +
      ")",
    )
  }
  // Always reject offsets splitting CRLF (`\r\n`), with or without snapshot text
  if self.view_lines.is_inside_crlf(start_off, encoding) {
    return InvalidBoundary(
      "view start_offset (" +
      start_off.to_string() +
      ") splits a CRLF (\\r\\n) line ending",
    )
  }
  if end_off != start_off && self.view_lines.is_inside_crlf(end_off, encoding) {
    return InvalidBoundary(
      "view end_offset (" +
      end_off.to_string() +
      ") splits a CRLF (\\r\\n) line ending",
    )
  }
  match view_text {
    Some(txt) => {
      match validate_char_boundary(txt, start_off, encoding) {
        Err(msg) => return InvalidBoundary(msg)
        Ok(_) => ()
      }
      if end_off != start_off {
        match validate_char_boundary(txt, end_off, encoding) {
          Err(msg) => return InvalidBoundary(msg)
          Ok(_) => ()
        }
      }
    }
    None => ()
  }
  if self.segments.length() == 0 {
    return Exact(self.orig_lines.make_span(0, 0, encoding))
  }
  // Helper: without snapshot text, refuse certifying `Exact` on interior offsets
  // of a non-ASCII segment on a non-ASCII line where surrogate/UTF-8 splits cannot be ruled out.
  let needs_snapshot_for_seg = fn(seg : MapSegment, off : Int32) -> Bool {
    if view_text is Some(_) {
      return false
    }
    let seg_non_ascii = seg.view_utf8_end - seg.view_utf8_start !=
      seg.view_utf16_end - seg.view_utf16_start
    if !seg_non_ascii {
      return false
    }
    let (vs, ve) = seg_view_bounds(seg, encoding)
    if off <= vs || off >= ve {
      return false
    }
    self.view_lines.is_interior_non_ascii_line(off, encoding)
  }
  // Point query (`start_off == end_off`) via O(log S) binary search
  if start_off == end_off {
    let first_idx = lower_bound_seg_index(
      self.segments,
      start_off,
      encoding,
      true,
    )
    let mut fallback_rep_idx = -1
    for idx = first_idx; idx < self.segments.length(); idx = idx + 1 {
      let seg = self.segments[idx]
      let (vs, ve) = seg_view_bounds(seg, encoding)
      if vs > start_off {
        break
      }
      if start_off >= vs && start_off <= ve {
        if seg.kind == Unchanged {
          if needs_snapshot_for_seg(seg, start_off) {
            return InvalidBoundary(
              "snapshot text (--view) is required to verify character boundary at offset " +
              start_off.to_string() +
              " inside non-ASCII text",
            )
          }
          let (os, oe) = seg_orig_bounds(seg, encoding)
          let mapped = @core.map_view_point_in_unchanged(
            start_off, os, oe, vs, ve,
          )
          return Exact(self.orig_lines.make_span(mapped, mapped, encoding))
        } else if fallback_rep_idx < 0 {
          fallback_rep_idx = idx
        }
      }
    }
    if fallback_rep_idx >= 0 {
      let seg = self.segments[fallback_rep_idx]
      let (vs, ve) = seg_view_bounds(seg, encoding)
      let (os, oe) = seg_orig_bounds(seg, encoding)
      return InsideRedacted(
        segment_index=fallback_rep_idx,
        rule_id=seg.rule_id,
        placeholder=seg.placeholder,
        orig_span=self.orig_lines.make_span(os, oe, encoding),
        view_span=self.view_lines.make_span(vs, ve, encoding),
      )
    }
    return OutOfBounds("point not covered by any segment")
  }
  // Non-empty span query `[start_off, end_off)` — O(log S) start lookup + verified kernel classification
  let overlapping_replaced : Array[Int32] = []
  let mut bound_orig_s = -1
  let mut bound_orig_e = -1
  let mut bound_view_s = -1
  let mut bound_view_e = -1
  let first_idx = lower_bound_seg_index(
    self.segments,
    start_off,
    encoding,
    true,
  )
  for idx = first_idx; idx < self.segments.length(); idx = idx + 1 {
    let seg = self.segments[idx]
    let (vs, ve) = seg_view_bounds(seg, encoding)
    if vs >= end_off {
      break
    }
    let (os, oe) = seg_orig_bounds(seg, encoding)
    let is_rep = seg.kind == Replaced
    let cls = @core.classify_span_against_seg(
      start_off, end_off, vs, ve, is_rep,
    )
    if cls == @core.CLASS_EXACT {
      if needs_snapshot_for_seg(seg, start_off) ||
        needs_snapshot_for_seg(seg, end_off) {
        return InvalidBoundary(
          "snapshot text (--view) is required to verify character boundaries for span [" +
          start_off.to_string() +
          ", " +
          end_off.to_string() +
          "] inside non-ASCII text",
        )
      }
      let mapped_s = @core.map_view_point_in_unchanged(
        start_off, os, oe, vs, ve,
      )
      let mapped_e = @core.map_view_point_in_unchanged(end_off, os, oe, vs, ve)
      return Exact(self.orig_lines.make_span(mapped_s, mapped_e, encoding))
    }
    if cls == @core.CLASS_INSIDE_REDACTED {
      return InsideRedacted(
        segment_index=idx,
        rule_id=seg.rule_id,
        placeholder=seg.placeholder,
        orig_span=self.orig_lines.make_span(os, oe, encoding),
        view_span=self.view_lines.make_span(vs, ve, encoding),
      )
    }
    if cls == @core.CLASS_SPANS_BOUNDARY {
      if is_rep {
        overlapping_replaced.push(idx)
      }
      // Track tight bounding original span covering all touched segments
      let seg_os = if !is_rep && start_off > vs {
        @core.map_view_point_in_unchanged(start_off, os, oe, vs, ve)
      } else {
        os
      }
      let seg_oe = if !is_rep && end_off < ve {
        @core.map_view_point_in_unchanged(end_off, os, oe, vs, ve)
      } else {
        oe
      }
      if bound_orig_s < 0 || seg_os < bound_orig_s {
        bound_orig_s = seg_os
      }
      if seg_oe > bound_orig_e {
        bound_orig_e = seg_oe
      }
      if bound_view_s < 0 || vs < bound_view_s {
        bound_view_s = vs
      }
      if ve > bound_view_e {
        bound_view_e = ve
      }
    }
  }
  if bound_orig_s < 0 {
    bound_orig_s = 0
    bound_orig_e = 0
  }
  SpansRedacted(
    segment_indices=overlapping_replaced,
    bounding_orig_span=self.orig_lines.make_span(
      bound_orig_s, bound_orig_e, encoding,
    ),
    bounding_view_span=self.view_lines.make_span(start_off, end_off, encoding),
  )
}

///|
/// Map a 1-based `(start_line, start_col) .. (end_line, end_col)` diagnostic range
/// on the redacted view back to the original document.
pub fn RedactionMap::locate_view_line_col(
  self : RedactionMap,
  start_line : Int32,
  start_col : Int32,
  end_line : Int32,
  end_col : Int32,
  encoding~ : Encoding = Utf16,
  view_text~ : String? = None,
) -> MapOutcome {
  match check_doc_version(self.view_digest, view_text) {
    Some(err) => return err
    None => ()
  }
  let s_off = match
    self.view_lines.line_col_to_offset(start_line, start_col, encoding) {
    Ok(v) => v
    Err(msg) => return OutOfBounds(msg)
  }
  let e_off = match
    self.view_lines.line_col_to_offset(end_line, end_col, encoding) {
    Ok(v) => v
    Err(msg) => return OutOfBounds(msg)
  }
  self.locate_view_span(s_off, e_off, encoding~, view_text~)
}

///|
/// Map a single 1-based `(line, col)` point on the redacted view back to the original document.
pub fn RedactionMap::locate_view_point(
  self : RedactionMap,
  line : Int32,
  col : Int32,
  encoding~ : Encoding = Utf16,
  view_text~ : String? = None,
) -> MapOutcome {
  self.locate_view_line_col(line, col, line, col, encoding~, view_text~)
}

///|
/// Forward-map an original document span `[start_off, end_off)` to the redacted view.
pub fn RedactionMap::locate_orig_span(
  self : RedactionMap,
  start_off : Int32,
  end_off : Int32,
  encoding~ : Encoding = Utf16,
  orig_text~ : String? = None,
) -> MapOutcome {
  match check_doc_version(self.orig_digest, orig_text) {
    Some(err) => return err
    None => ()
  }
  let max_len = self.orig_lines.total_len(encoding)
  if start_off < 0 || end_off < 0 || start_off > max_len || end_off > max_len {
    return OutOfBounds(
      "orig span [" +
      start_off.to_string() +
      ", " +
      end_off.to_string() +
      "] out of bounds [0, " +
      max_len.to_string() +
      "]",
    )
  }
  if start_off > end_off {
    return InvalidBoundary(
      "start_offset (" +
      start_off.to_string() +
      ") > end_offset (" +
      end_off.to_string() +
      ")",
    )
  }
  // Always reject offsets splitting CRLF (`\r\n`), with or without snapshot text
  if self.orig_lines.is_inside_crlf(start_off, encoding) {
    return InvalidBoundary(
      "orig start_offset (" +
      start_off.to_string() +
      ") splits a CRLF (\\r\\n) line ending",
    )
  }
  if end_off != start_off && self.orig_lines.is_inside_crlf(end_off, encoding) {
    return InvalidBoundary(
      "orig end_offset (" +
      end_off.to_string() +
      ") splits a CRLF (\\r\\n) line ending",
    )
  }
  match orig_text {
    Some(txt) => {
      match validate_char_boundary(txt, start_off, encoding) {
        Err(msg) => return InvalidBoundary(msg)
        Ok(_) => ()
      }
      if end_off != start_off {
        match validate_char_boundary(txt, end_off, encoding) {
          Err(msg) => return InvalidBoundary(msg)
          Ok(_) => ()
        }
      }
    }
    None => ()
  }
  if self.segments.length() == 0 {
    return Exact(self.view_lines.make_span(0, 0, encoding))
  }
  let needs_snapshot_for_orig_seg = fn(seg : MapSegment, off : Int32) -> Bool {
    if orig_text is Some(_) {
      return false
    }
    let seg_non_ascii = seg.orig_utf8_end - seg.orig_utf8_start !=
      seg.orig_utf16_end - seg.orig_utf16_start
    if !seg_non_ascii {
      return false
    }
    let (os, oe) = seg_orig_bounds(seg, encoding)
    if off <= os || off >= oe {
      return false
    }
    self.orig_lines.is_interior_non_ascii_line(off, encoding)
  }
  if start_off == end_off {
    let first_idx = lower_bound_seg_index(
      self.segments,
      start_off,
      encoding,
      false,
    )
    let mut fallback_rep_idx = -1
    for idx = first_idx; idx < self.segments.length(); idx = idx + 1 {
      let seg = self.segments[idx]
      let (os, oe) = seg_orig_bounds(seg, encoding)
      if os > start_off {
        break
      }
      if start_off >= os && start_off <= oe {
        if seg.kind == Unchanged {
          if needs_snapshot_for_orig_seg(seg, start_off) {
            return InvalidBoundary(
              "snapshot text (--orig) is required to verify character boundary at offset " +
              start_off.to_string() +
              " inside non-ASCII text",
            )
          }
          let (vs, ve) = seg_view_bounds(seg, encoding)
          let mapped = @core.map_orig_point_in_unchanged(
            start_off, os, oe, vs, ve,
          )
          return Exact(self.view_lines.make_span(mapped, mapped, encoding))
        } else if fallback_rep_idx < 0 {
          fallback_rep_idx = idx
        }
      }
    }
    if fallback_rep_idx >= 0 {
      let seg = self.segments[fallback_rep_idx]
      let (os, oe) = seg_orig_bounds(seg, encoding)
      let (vs, ve) = seg_view_bounds(seg, encoding)
      return InsideRedacted(
        segment_index=fallback_rep_idx,
        rule_id=seg.rule_id,
        placeholder=seg.placeholder,
        orig_span=self.orig_lines.make_span(os, oe, encoding),
        view_span=self.view_lines.make_span(vs, ve, encoding),
      )
    }
    return OutOfBounds("point not covered by any segment")
  }
  let overlapping_replaced : Array[Int32] = []
  let mut bound_view_s = -1
  let mut bound_view_e = -1
  let first_idx = lower_bound_seg_index(
    self.segments,
    start_off,
    encoding,
    false,
  )
  for idx = first_idx; idx < self.segments.length(); idx = idx + 1 {
    let seg = self.segments[idx]
    let (os, oe) = seg_orig_bounds(seg, encoding)
    if os >= end_off {
      break
    }
    let (vs, ve) = seg_view_bounds(seg, encoding)
    let is_rep = seg.kind == Replaced
    let cls = @core.classify_span_against_seg(
      start_off, end_off, os, oe, is_rep,
    )
    if cls == @core.CLASS_EXACT {
      if needs_snapshot_for_orig_seg(seg, start_off) ||
        needs_snapshot_for_orig_seg(seg, end_off) {
        return InvalidBoundary(
          "snapshot text (--orig) is required to verify character boundaries for span [" +
          start_off.to_string() +
          ", " +
          end_off.to_string() +
          "] inside non-ASCII text",
        )
      }
      let mapped_s = @core.map_orig_point_in_unchanged(
        start_off, os, oe, vs, ve,
      )
      let mapped_e = @core.map_orig_point_in_unchanged(end_off, os, oe, vs, ve)
      return Exact(self.view_lines.make_span(mapped_s, mapped_e, encoding))
    }
    if cls == @core.CLASS_INSIDE_REDACTED {
      return InsideRedacted(
        segment_index=idx,
        rule_id=seg.rule_id,
        placeholder=seg.placeholder,
        orig_span=self.orig_lines.make_span(os, oe, encoding),
        view_span=self.view_lines.make_span(vs, ve, encoding),
      )
    }
    if cls == @core.CLASS_SPANS_BOUNDARY {
      if is_rep {
        overlapping_replaced.push(idx)
      }
      let seg_vs = if !is_rep && start_off > os {
        @core.map_orig_point_in_unchanged(start_off, os, oe, vs, ve)
      } else {
        vs
      }
      let seg_ve = if !is_rep && end_off < oe {
        @core.map_orig_point_in_unchanged(end_off, os, oe, vs, ve)
      } else {
        ve
      }
      if bound_view_s < 0 || seg_vs < bound_view_s {
        bound_view_s = seg_vs
      }
      if seg_ve > bound_view_e {
        bound_view_e = seg_ve
      }
    }
  }
  if bound_view_s < 0 {
    bound_view_s = 0
    bound_view_e = 0
  }
  SpansRedacted(
    segment_indices=overlapping_replaced,
    bounding_orig_span=self.orig_lines.make_span(start_off, end_off, encoding),
    bounding_view_span=self.view_lines.make_span(
      bound_view_s, bound_view_e, encoding,
    ),
  )
}

///|
/// Forward-map a 1-based `(start_line, start_col) .. (end_line, end_col)` original span to the redacted view.
pub fn RedactionMap::locate_orig_line_col(
  self : RedactionMap,
  start_line : Int32,
  start_col : Int32,
  end_line : Int32,
  end_col : Int32,
  encoding~ : Encoding = Utf16,
  orig_text~ : String? = None,
) -> MapOutcome {
  match check_doc_version(self.orig_digest, orig_text) {
    Some(err) => return err
    None => ()
  }
  let s_off = match
    self.orig_lines.line_col_to_offset(start_line, start_col, encoding) {
    Ok(v) => v
    Err(msg) => return OutOfBounds(msg)
  }
  let e_off = match
    self.orig_lines.line_col_to_offset(end_line, end_col, encoding) {
    Ok(v) => v
    Err(msg) => return OutOfBounds(msg)
  }
  self.locate_orig_span(s_off, e_off, encoding~, orig_text~)
}

///|
/// Verification level achieved during `RedactionMap::restore_checked`.
#derive(Eq, Debug)
pub(all) enum RestoreVerification {
  /// Exact unmodified snapshot: `vault_digest`, `view_digest`, and restored `orig_digest`
  /// all verified cryptographically. Safe for lossless output AND `--delete-vault`.
  ExactSnapshotVerified
  /// Vault matched `vault_digest`, but the input text was modified after redaction
  /// (e.g. edited by an AI assistant) or uses irreversible mask segments.
  /// Safe for best-effort output, NEVER safe for automatic `--delete-vault`.
  EditedBestEffort
}

///|
/// Strictly verify vault binding and restore `view_text` using both `self` and `vault`.
/// Rejects wrong vaults via:
/// 1. `vault_digest` SHA-256 fingerprint match (catches wrong vaults even when both vaults
///    happen to contain colliding placeholder names like `{{MOONLEAK_OPENAI_API_KEY_1}}`).
/// 2. Exact `orig_digest` verification whenever `view_text` matches `self.view_digest`
///    and all non-quote replaced segments use reversible placeholders.
/// Returns `Ok((restored_text, replaced_count, verification))` or `Err(reason)`.
pub fn RedactionMap::restore_checked(
  self : RedactionMap,
  view_text : String,
  vault : @vault.Vault,
) -> Result[(String, Int32, RestoreVerification), String] {
  if self.vault_digest.length() > 0 {
    let used_placeholders = collect_vault_placeholders(self.segments)
    match vault.fingerprint_for(used_placeholders) {
      Some(actual) =>
        if actual != self.vault_digest {
          return Err(
            "vault fingerprint mismatch: provided vault does not match this source map",
          )
        }
      None =>
        return Err(
          "vault fingerprint mismatch: provided vault is missing entries required by this source map",
        )
    }
  }
  if document_digest(view_text) != self.view_digest {
    let (restored, cnt) = vault.restore_with_stats(view_text)
    return Ok((restored, cnt, EditedBestEffort))
  }
  let buf = StringBuilder()
  let mut cursor = 0
  let mut replaced_count = 0
  let mut all_reversible = true
  let n = view_text.length()
  for seg in self.segments {
    if seg.kind == Replaced {
      if seg.view_utf16_start > cursor && seg.view_utf16_start <= n {
        buf.write_view(view_text[cursor:seg.view_utf16_start])
      }
      if seg.rule_id != "syntax-quote" {
        if seg.placeholder.has_prefix("{{MOONLEAK_") {
          let (restored_piece, cnt) = vault.restore_with_stats(seg.placeholder)
          if cnt == 0 {
            return Err(
              "missing vault entry for placeholder `" + seg.placeholder + "`",
            )
          }
          replaced_count = replaced_count + cnt
          buf.write_string(restored_piece)
        } else {
          all_reversible = false
          buf.write_string(seg.placeholder)
        }
      }
      cursor = seg.view_utf16_end
    }
  }
  if cursor < n {
    buf.write_view(view_text[cursor:n])
  }
  let restored = buf.to_string()
  if all_reversible {
    if document_digest(restored) != self.orig_digest {
      return Err(
        "restored document digest does not match source map original digest (wrong or corrupted vault)",
      )
    }
    return Ok((restored, replaced_count, ExactSnapshotVerified))
  }
  Ok((restored, replaced_count, EditedBestEffort))
}

///|
/// Losslessly restore a syntax-preserved redacted snapshot back to the exact original
/// text using both `self` (to strip any syntax-added outer quotes) and `vault`.
/// Falls back to standard `vault.restore(view_text)` if `view_text` has been edited
/// (digest differs from the snapshot).
pub fn RedactionMap::restore(
  self : RedactionMap,
  view_text : String,
  vault : @vault.Vault,
) -> String {
  if document_digest(view_text) != self.view_digest {
    return vault.restore(view_text)
  }
  let buf = StringBuilder()
  let mut cursor = 0
  let n = view_text.length()
  for seg in self.segments {
    if seg.kind == Replaced {
      if seg.view_utf16_start > cursor && seg.view_utf16_start <= n {
        buf.write_view(view_text[cursor:seg.view_utf16_start])
      }
      // Restore the exact original value via Vault lookup on canonical placeholder
      let restored_piece = vault.restore(seg.placeholder)
      buf.write_string(restored_piece)
      cursor = seg.view_utf16_end
    }
  }
  if cursor < n {
    buf.write_view(view_text[cursor:n])
  }
  buf.to_string()
}

///|
/// Serialize this `RedactionMap` to JSON (safe to share locally for diagnostic
/// mapping — contains zero raw secret values).
pub fn RedactionMap::to_json_string(self : RedactionMap) -> String {
  let segs_json : Array[Json] = []
  for seg in self.segments {
    let m : Map[String, Json] = Map([])
    m.set(
      "kind",
      Json::string(
        match seg.kind {
          Unchanged => "unchanged"
          Replaced => "replaced"
        },
      ),
    )
    m.set("orig_utf16_start", Json::number(seg.orig_utf16_start.to_double()))
    m.set("orig_utf16_end", Json::number(seg.orig_utf16_end.to_double()))
    m.set("view_utf16_start", Json::number(seg.view_utf16_start.to_double()))
    m.set("view_utf16_end", Json::number(seg.view_utf16_end.to_double()))
    m.set("orig_utf8_start", Json::number(seg.orig_utf8_start.to_double()))
    m.set("orig_utf8_end", Json::number(seg.orig_utf8_end.to_double()))
    m.set("view_utf8_start", Json::number(seg.view_utf8_start.to_double()))
    m.set("view_utf8_end", Json::number(seg.view_utf8_end.to_double()))
    if seg.kind == Replaced {
      m.set("rule_id", Json::string(seg.rule_id))
      m.set("placeholder", Json::string(seg.placeholder))
      m.set("syntax_wrapped", Json::boolean(seg.syntax_wrapped))
    }
    segs_json.push(Json::object(m))
  }
  let root : Map[String, Json] = Map([])
  root.set("version", Json::string(self.version))
  root.set("file", Json::string(self.file))
  root.set("syntax_mode", Json::string(self.syntax_mode.as_str()))
  root.set("orig_digest", Json::string(self.orig_digest))
  root.set("view_digest", Json::string(self.view_digest))
  if self.vault_digest.length() > 0 {
    root.set("vault_digest", Json::string(self.vault_digest))
  }
  root.set("orig_lines", self.orig_lines.to_json())
  root.set("view_lines", self.view_lines.to_json())
  root.set("segments", Json::array(segs_json))
  Json::object(root).stringify(indent=2)
}

///|
fn req_int_field(
  m : Map[String, Json],
  key : String,
) -> Int32 raise SourceMapError {
  match m.get(key) {
    Some(Number(n, ..)) => n.to_int()
    _ => raise InvalidMapJson("missing numeric field `" + key + "`")
  }
}

///|
fn req_str_field(
  m : Map[String, Json],
  key : String,
) -> String raise SourceMapError {
  match m.get(key) {
    Some(String(s)) => s
    _ => raise InvalidMapJson("missing string field `" + key + "`")
  }
}

///|
/// Deserialize a `RedactionMap` from JSON produced by `to_json_string()`.
pub fn RedactionMap::from_json_string(
  json_str : String,
) -> RedactionMap raise SourceMapError {
  let parsed = @json.parse(json_str[:]) catch {
    err => raise InvalidMapJson(err.to_string())
  }
  match parsed {
    Object(root) => {
      let version = req_str_field(root, "version")
      let file = req_str_field(root, "file")
      let syntax_mode = match
        SyntaxMode::from_str(req_str_field(root, "syntax_mode")) {
        Some(m) => m
        None => Plain
      }
      let orig_digest = req_str_field(root, "orig_digest")
      let view_digest = req_str_field(root, "view_digest")
      let vault_digest = match root.get("vault_digest") {
        Some(String(s)) => s
        _ => ""
      }
      let orig_lines = match root.get("orig_lines") {
        Some(v) =>
          match LineTable::from_json(v) {
            Ok(lt) => lt
            Err(e) => raise InvalidMapJson("orig_lines: " + e)
          }
        None => raise InvalidMapJson("missing `orig_lines`")
      }
      let view_lines = match root.get("view_lines") {
        Some(v) =>
          match LineTable::from_json(v) {
            Ok(lt) => lt
            Err(e) => raise InvalidMapJson("view_lines: " + e)
          }
        None => raise InvalidMapJson("missing `view_lines`")
      }
      let segments : Array[MapSegment] = []
      match root.get("segments") {
        Some(Array(arr)) =>
          for item in arr {
            match item {
              Object(m) => {
                let kind = match req_str_field(m, "kind") {
                  "replaced" => Replaced
                  "unchanged" => Unchanged
                  other =>
                    raise InvalidMapJson("unknown segment kind: " + other)
                }
                let orig_utf16_start = req_int_field(m, "orig_utf16_start")
                let orig_utf16_end = req_int_field(m, "orig_utf16_end")
                let view_utf16_start = req_int_field(m, "view_utf16_start")
                let view_utf16_end = req_int_field(m, "view_utf16_end")
                let orig_utf8_start = req_int_field(m, "orig_utf8_start")
                let orig_utf8_end = req_int_field(m, "orig_utf8_end")
                let view_utf8_start = req_int_field(m, "view_utf8_start")
                let view_utf8_end = req_int_field(m, "view_utf8_end")
                let rule_id = match m.get("rule_id") {
                  Some(String(s)) => s
                  _ => ""
                }
                let placeholder = match m.get("placeholder") {
                  Some(String(s)) => s
                  _ => ""
                }
                let syntax_wrapped = match m.get("syntax_wrapped") {
                  Some(True) => true
                  _ => false
                }
                segments.push({
                  kind,
                  orig_utf16_start,
                  orig_utf16_end,
                  view_utf16_start,
                  view_utf16_end,
                  orig_utf8_start,
                  orig_utf8_end,
                  view_utf8_start,
                  view_utf8_end,
                  rule_id,
                  placeholder,
                  syntax_wrapped,
                })
              }
              _ => raise InvalidMapJson("segment must be a JSON object")
            }
          }
        _ => raise InvalidMapJson("missing `segments` array")
      }
      // Enforce structural segment invariants before accepting external map JSON
      let mut prev_o16 = 0
      let mut prev_v16 = 0
      let mut prev_o8 = 0
      let mut prev_v8 = 0
      for idx = 0; idx < segments.length(); idx = idx + 1 {
        let seg = segments[idx]
        if seg.orig_utf16_start < prev_o16 ||
          seg.orig_utf16_end < seg.orig_utf16_start ||
          seg.orig_utf16_end > orig_lines.utf16_len ||
          seg.view_utf16_start < prev_v16 ||
          seg.view_utf16_end < seg.view_utf16_start ||
          seg.view_utf16_end > view_lines.utf16_len ||
          seg.orig_utf8_start < prev_o8 ||
          seg.orig_utf8_end < seg.orig_utf8_start ||
          seg.orig_utf8_end > orig_lines.utf8_len ||
          seg.view_utf8_start < prev_v8 ||
          seg.view_utf8_end < seg.view_utf8_start ||
          seg.view_utf8_end > view_lines.utf8_len {
          raise InvalidMapJson(
            "segment #" +
            idx.to_string() +
            " violates monotonic/bounds invariant",
          )
        }
        if seg.kind == Unchanged &&
          (
            seg.orig_utf16_end - seg.orig_utf16_start !=
            seg.view_utf16_end - seg.view_utf16_start ||
            seg.orig_utf8_end - seg.orig_utf8_start !=
            seg.view_utf8_end - seg.view_utf8_start
          ) {
          raise InvalidMapJson(
            "unchanged segment #" +
            idx.to_string() +
            " has mismatched original and view length",
          )
        }
        prev_o16 = seg.orig_utf16_end
        prev_v16 = seg.view_utf16_end
        prev_o8 = seg.orig_utf8_end
        prev_v8 = seg.view_utf8_end
      }
      {
        version,
        file,
        syntax_mode,
        orig_digest,
        view_digest,
        vault_digest,
        orig_lines,
        view_lines,
        segments,
      }
    }
    _ => raise InvalidMapJson("root must be a JSON object")
  }
}

///|
fn span_to_json(sp : TextSpan) -> Json {
  let obj : Map[String, Json] = Map([])
  obj.set("start_offset", Json::number(sp.start_offset.to_double()))
  obj.set("end_offset", Json::number(sp.end_offset.to_double()))
  obj.set("start_line", Json::number(sp.start_line.to_double()))
  obj.set("start_column", Json::number(sp.start_column.to_double()))
  obj.set("end_line", Json::number(sp.end_line.to_double()))
  obj.set("end_column", Json::number(sp.end_column.to_double()))
  obj.set("encoding", Json::string(sp.encoding.as_str()))
  Json::object(obj)
}

///|
/// Serialize a `MapOutcome` into structured JSON (used by CLI `locate --format json`
/// and WASM Playground bridge).
pub fn MapOutcome::to_json(self : MapOutcome) -> Json {
  let obj : Map[String, Json] = Map([])
  match self {
    Exact(sp) => {
      obj.set("status", Json::string("exact"))
      obj.set("span", span_to_json(sp))
    }
    InsideRedacted(
      segment_index~,
      rule_id~,
      placeholder~,
      orig_span~,
      view_span~,
    ) => {
      obj.set("status", Json::string("inside_redacted"))
      obj.set("segment_index", Json::number(segment_index.to_double()))
      obj.set("rule_id", Json::string(rule_id))
      obj.set("placeholder", Json::string(placeholder))
      obj.set("orig_span", span_to_json(orig_span))
      obj.set("view_span", span_to_json(view_span))
    }
    SpansRedacted(segment_indices~, bounding_orig_span~, bounding_view_span~) => {
      obj.set("status", Json::string("spans_redacted"))
      obj.set(
        "segment_indices",
        Json::array(segment_indices.map(fn(x) { Json::number(x.to_double()) })),
      )
      obj.set("bounding_orig_span", span_to_json(bounding_orig_span))
      obj.set("bounding_view_span", span_to_json(bounding_view_span))
    }
    InvalidBoundary(reason) => {
      obj.set("status", Json::string("invalid_boundary"))
      obj.set("reason", Json::string(reason))
    }
    OutOfBounds(reason) => {
      obj.set("status", Json::string("out_of_bounds"))
      obj.set("reason", Json::string(reason))
    }
    VersionMismatch(expected~, actual~) => {
      obj.set("status", Json::string("version_mismatch"))
      obj.set("expected_digest", Json::string(expected))
      obj.set("actual_digest", Json::string(actual))
    }
  }
  Json::object(obj)
}

///|
pub fn MapOutcome::to_string(self : MapOutcome) -> String {
  self.to_json().stringify()
}
