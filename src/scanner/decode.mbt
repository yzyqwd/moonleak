///|
fn hex_nibble(cu : Int32) -> Int32 {
  if cu >= 48 && cu <= 57 {
    cu - 48
  } else if cu >= 65 && cu <= 70 {
    cu - 65 + 10
  } else if cu >= 97 && cu <= 102 {
    cu - 97 + 10
  } else {
    -1
  }
}

///|
fn is_url_segment_break(cu : Int32) -> Bool {
  cu == 32 ||
  cu == 9 ||
  cu == 10 ||
  cu == 13 ||
  cu == 34 ||
  cu == 39 ||
  cu == 60 ||
  cu == 62 ||
  cu == 96
}

///|
fn is_b64_body_cu(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 43 ||
  cu == 47 ||
  cu == 45 ||
  cu == 95
}

///|
fn is_printable_decoded_text(s : String) -> Bool {
  if s.length() < 8 {
    return false
  }
  let mut printable = 0
  let mut total = 0
  for ch in s {
    let cp = ch.to_int()
    total = total + 1
    if cp == 9 || cp == 10 || cp == 13 || (cp >= 32 && cp <= 126) || cp >= 160 {
      printable = printable + 1
    } else {
      // Disallow binary control bytes (NUL, BEL, ESC, etc.)
      return false
    }
  }
  total > 0 && printable * 100 >= total * 85
}

///|
fn overlaps_existing_findings(
  start : Int32,
  end : Int32,
  findings : Array[Finding],
) -> Bool {
  for f in findings {
    if f.end_offset > f.start_offset &&
      start < f.end_offset &&
      end > f.start_offset {
      return true
    }
  }
  false
}

///|
/// Decode a single URL-encoded segment while recording a per-UTF-16-code-unit
/// mapping back to `(outer_start, outer_end)` spans in `content`.
fn decode_url_segment_with_map(
  content : String,
  seg_start : Int32,
  seg_end : Int32,
) -> (String, Array[(Int32, Int32)]) {
  let buf = StringBuilder()
  let map : Array[(Int32, Int32)] = []
  let mut i = seg_start
  while i < seg_end {
    let cu = content.code_unit_at(i).to_int()
    if cu == 37 && i + 2 < seg_end {
      let h1 = hex_nibble(content.code_unit_at(i + 1).to_int())
      let h2 = hex_nibble(content.code_unit_at(i + 2).to_int())
      if h1 >= 0 && h2 >= 0 {
        let b0 = (h1 << 4) | h2
        if b0 < 0x80 {
          buf.write_char(b0.unsafe_to_char())
          map.push((i, i + 3))
          i = i + 3
          continue
        }
        // Collect consecutive %XX bytes for multi-byte UTF-8 sequences
        let pct_start = i
        let raw_bytes : Array[Byte] = [b0.to_byte()]
        let mut k = i + 3
        while k + 2 < seg_end && content.code_unit_at(k) == '%' {
          let nh1 = hex_nibble(content.code_unit_at(k + 1).to_int())
          let nh2 = hex_nibble(content.code_unit_at(k + 2).to_int())
          if nh1 >= 0 && nh2 >= 0 {
            let nb = (nh1 << 4) | nh2
            if nb >= 0x80 {
              raw_bytes.push(nb.to_byte())
              k = k + 3
              continue
            }
          }
          break
        }
        match decode_utf8_strict(raw_bytes) {
          Some(decoded_chunk) => {
            buf.write_string(decoded_chunk)
            for u = 0; u < decoded_chunk.length(); u = u + 1 {
              let _ = u
              map.push((pct_start, k))
            }
            i = k
            continue
          }
          None => ()
        }
      }
    }
    if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < seg_end {
      buf.write_view(content[i:i + 2])
      map.push((i, i + 2))
      map.push((i, i + 2))
      i = i + 2
    } else {
      buf.write_view(content[i:i + 1])
      map.push((i, i + 1))
      i = i + 1
    }
  }
  (buf.to_string(), map)
}

///|
fn get_or_build_line_starts(
  content : String,
  cache : Array[Array[Int32]],
) -> Array[Int32] {
  if cache.length() == 0 {
    cache.push(build_line_starts(content))
  }
  cache[0]
}

///|
/// Scan URL-encoded (`%XX`) segments for hidden secrets and map hits precisely
/// back to their outer encoded spans so redaction & lossless restore stay intact.
fn Scanner::scan_url_encoded(
  self : Scanner,
  content : String,
  file : String,
  line_starts_cache : Array[Array[Int32]],
  plain_findings : Array[Finding],
  out : Array[Finding],
) -> Unit {
  let n = content.length()
  let mut i = 0
  while i < n {
    // Fast scan for `%HH`
    if content.code_unit_at(i) != '%' ||
      i + 2 >= n ||
      hex_nibble(content.code_unit_at(i + 1).to_int()) < 0 ||
      hex_nibble(content.code_unit_at(i + 2).to_int()) < 0 {
      i = i + 1
      continue
    }
    // Expand segment boundaries around this `%HH`
    let mut seg_start = i
    while seg_start > 0 &&
          i - seg_start < 2048 &&
          !is_url_segment_break(content.code_unit_at(seg_start - 1).to_int()) {
      seg_start = seg_start - 1
    }
    let mut seg_end = i + 3
    while seg_end < n &&
          seg_end - seg_start < 4096 &&
          !is_url_segment_break(content.code_unit_at(seg_end).to_int()) {
      seg_end = seg_end + 1
    }
    if seg_end - seg_start >= 16 {
      let (decoded, off_map) = decode_url_segment_with_map(
        content, seg_start, seg_end,
      )
      if decoded.length() == off_map.length() && decoded.length() >= 12 {
        let inner_hits = self.scan_plain(
          decoded,
          file~,
          include_path_only=false,
        )
        for f in inner_hits {
          if f.end_offset <= f.start_offset ||
            f.start_offset < 0 ||
            f.end_offset > off_map.length() {
            continue
          }
          let outer_start = align_start(content, off_map[f.start_offset].0)
          let outer_end = align_end(content, off_map[f.end_offset - 1].1)
          if outer_end <= outer_start {
            continue
          }
          let outer_slice = slice_string(content, outer_start, outer_end)
          // Only emit as UrlEncoded if this outer span actually contains `%` encoding
          if !outer_slice.contains("%") {
            continue
          }
          if overlaps_existing_findings(outer_start, outer_end, plain_findings) ||
            overlaps_existing_findings(outer_start, outer_end, out) {
            continue
          }
          let line_starts = get_or_build_line_starts(content, line_starts_cache)
          let (line, column) = offset_to_line_col(line_starts, outer_start)
          let (end_line, end_column) = offset_to_line_col(
            line_starts, outer_end,
          )
          let line_text = extract_line(content, line_starts, line)
          let fp = compute_fingerprint(file, f.rule_id, line, outer_slice)
          out.push({
            rule_id: f.rule_id,
            description: f.description,
            severity: f.severity,
            category: f.category,
            file,
            line,
            column,
            end_line,
            end_column,
            start_offset: outer_start,
            end_offset: outer_end,
            secret: outer_slice,
            matched: outer_slice,
            line_text,
            entropy: f.entropy,
            fingerprint: fp,
            encoding: UrlEncoded,
            verification: f.verification,
            decoded_secret: f.secret,
          })
        }
      }
    }
    i = seg_end
  }
}

///|
/// Scan Base64 / Base64URL encoded tokens (length 24..4096) for nested secrets
/// while fast-rejecting ordinary identifiers and already-matched plain findings.
fn Scanner::scan_base64_encoded(
  self : Scanner,
  content : String,
  file : String,
  line_starts_cache : Array[Array[Int32]],
  existing : Array[Finding],
  out : Array[Finding],
) -> Unit {
  let n = content.length()
  let mut i = 0
  while i < n {
    let cu = content.code_unit_at(i).to_int()
    if !is_b64_body_cu(cu) {
      i = i + 1
      continue
    }
    let tok_start = i
    let mut has_upper = false
    let mut has_lower = false
    let mut has_digit = false
    let mut has_b64_sym = false
    let mut has_underscore = false
    while i < n && i - tok_start <= 4094 {
      let c = content.code_unit_at(i).to_int()
      if !is_b64_body_cu(c) {
        break
      }
      if c >= 65 && c <= 90 {
        has_upper = true
      } else if c >= 97 && c <= 122 {
        has_lower = true
      } else if c >= 48 && c <= 57 {
        has_digit = true
      } else if c == 43 || c == 47 {
        has_b64_sym = true
      } else if c == 95 {
        has_underscore = true
      }
      i = i + 1
    }
    // Consume up to 2 trailing '=' padding chars (so `KEY=<b64>` splits cleanly at `=`)
    let mut pad_count = 0
    while i < n && pad_count < 2 && content.code_unit_at(i) == '=' {
      has_b64_sym = true
      pad_count = pad_count + 1
      i = i + 1
    }
    let tok_end = i
    let len = tok_end - tok_start
    if len < 24 || len > 4096 || (pad_count == 0 && len % 4 == 1) {
      continue
    }
    // Fast-reject plain lowercase/snake_case identifiers and pure-digit strings
    if (!has_upper && !has_b64_sym && (!has_digit || has_underscore)) ||
      (!has_upper && !has_lower) {
      continue
    }
    if overlaps_existing_findings(tok_start, tok_end, existing) ||
      overlaps_existing_findings(tok_start, tok_end, out) {
      continue
    }
    let token = slice_string(content, tok_start, tok_end)
    let decoded = match decode_base64_bytes(token) {
      Some(bs) =>
        match decode_utf8_strict(bs) {
          Some(text) =>
            if is_printable_decoded_text(text) {
              text
            } else {
              continue
            }
          None => continue
        }
      None => continue
    }
    let inner_hits = self.scan_plain(decoded, file~, include_path_only=false)
    if inner_hits.length() == 0 {
      continue
    }
    // Pick the highest-priority inner finding to represent this encoded token span
    let mut best = inner_hits[0]
    for k = 1; k < inner_hits.length(); k = k + 1 {
      let cand = inner_hits[k]
      if severity_rank(cand.severity) > severity_rank(best.severity) ||
        (
          severity_rank(cand.severity) == severity_rank(best.severity) &&
          specificity_rank(cand.rule_id, cand.category) >
          specificity_rank(best.rule_id, best.category)
        ) {
        best = cand
      }
    }
    let line_starts = get_or_build_line_starts(content, line_starts_cache)
    let (line, column) = offset_to_line_col(line_starts, tok_start)
    let (end_line, end_column) = offset_to_line_col(line_starts, tok_end)
    let line_text = extract_line(content, line_starts, line)
    let fp = compute_fingerprint(file, best.rule_id, line, token)
    out.push({
      rule_id: best.rule_id,
      description: best.description,
      severity: best.severity,
      category: best.category,
      file,
      line,
      column,
      end_line,
      end_column,
      start_offset: tok_start,
      end_offset: tok_end,
      secret: token,
      matched: token,
      line_text,
      entropy: best.entropy,
      fingerprint: fp,
      encoding: Base64,
      verification: best.verification,
      decoded_secret: best.secret,
    })
  }
}
