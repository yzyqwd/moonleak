///|
/// A verified secret or PII finding produced by `Scanner`.
#derive(Eq, Debug)
pub(all) struct Finding {
  rule_id : String
  description : String
  severity : @rules.Severity
  category : @rules.RuleCategory
  file : String
  line : Int32
  column : Int32
  end_line : Int32
  end_column : Int32
  start_offset : Int32
  end_offset : Int32
  secret : String
  matched : String
  line_text : String
  entropy : Double
  fingerprint : String
  encoding : EncodingKind
  verification : VerificationStatus
  decoded_secret : String
}

///|
/// Configuration flags controlling the scanning pipeline stages.
#derive(Eq, Debug)
pub(all) struct ScanOptions {
  check_entropy : Bool
  filter_placeholders : Bool
  apply_allowlists : Bool
  deduplicate_overlaps : Bool
  use_ac_prefilter : Bool
  decode_nested : Bool
  verify_structure : Bool
  reject_invalid_structure : Bool
}

///|
pub fn ScanOptions::default() -> ScanOptions {
  {
    check_entropy: true,
    filter_placeholders: true,
    apply_allowlists: true,
    deduplicate_overlaps: true,
    use_ac_prefilter: true,
    decode_nested: true,
    verify_structure: true,
    reject_invalid_structure: false,
  }
}

///|
/// Multi-stage secret scanner combining Aho-Corasick pre-filtering,
/// windowed linear-time regex matching, Shannon entropy verification,
/// placeholder filtering, and Gitleaks-style allowlists.
pub struct Scanner {
  priv ruleset : @rules.CompiledRuleset
  priv ac : @ac.Automaton
  priv keyword_to_rules : Array[Array[Int32]]
  priv always_run_rules : Array[Int32]
  priv path_only_rules : Array[Int32]
  priv options : ScanOptions
}

///|
fn ascii_lower(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp >= 65 && cp <= 90 {
      buf.write_char((cp + 32).unsafe_to_char())
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
fn is_low_surrogate(cu : Int32) -> Bool {
  cu >= 0xDC00 && cu <= 0xDFFF
}

///|
fn align_start(s : String, idx : Int32) -> Int32 {
  let clamped = if idx < 0 {
    0
  } else if idx > s.length() {
    s.length()
  } else {
    idx
  }
  if clamped > 0 &&
    clamped < s.length() &&
    is_low_surrogate(s.code_unit_at(clamped).to_int()) {
    clamped - 1
  } else {
    clamped
  }
}

///|
fn align_end(s : String, idx : Int32) -> Int32 {
  let clamped = if idx < 0 {
    0
  } else if idx > s.length() {
    s.length()
  } else {
    idx
  }
  if clamped > 0 &&
    clamped < s.length() &&
    is_low_surrogate(s.code_unit_at(clamped).to_int()) {
    clamped + 1
  } else {
    clamped
  }
}

///|
fn slice_string(s : String, start : Int32, end : Int32) -> String {
  let safe_start = align_start(s, start)
  let safe_end = align_end(s, end)
  if safe_start >= safe_end {
    return ""
  }
  s[safe_start:safe_end].to_owned()
}

///|
fn index_of_substring_from(
  haystack : String,
  needle : String,
  start : Int32,
  limit : Int32,
) -> Int32 {
  let hlen = if limit < haystack.length() { limit } else { haystack.length() }
  let nlen = needle.length()
  if nlen == 0 {
    return start
  }
  if start < 0 || start + nlen > hlen {
    return -1
  }
  let first = needle.code_unit_at(0)
  for i = start; i <= hlen - nlen; i = i + 1 {
    if haystack.code_unit_at(i) != first {
      continue
    }
    let mut ok = true
    for j = 1; j < nlen; j = j + 1 {
      if haystack.code_unit_at(i + j) != needle.code_unit_at(j) {
        ok = false
        break
      }
    }
    if ok {
      return i
    }
  }
  -1
}

///|
fn index_of_substring(haystack : String, needle : String) -> Int32 {
  index_of_substring_from(haystack, needle, 0, haystack.length())
}

///|
/// Build a `Scanner` from a compiled ruleset and scan options.
pub fn Scanner::new(
  ruleset : @rules.CompiledRuleset,
  options~ : ScanOptions = ScanOptions::default(),
) -> Scanner {
  let keywords : Array[String] = []
  let keyword_index : Map[String, Int32] = Map([])
  let keyword_to_rules : Array[Array[Int32]] = []
  let always_run_rules : Array[Int32] = []
  let path_only_rules : Array[Int32] = []
  for r_idx = 0; r_idx < ruleset.rules.length(); r_idx = r_idx + 1 {
    let compiled = ruleset.rules[r_idx]
    if compiled.regex is None {
      if compiled.path_regex is Some(_) {
        path_only_rules.push(r_idx)
      }
      continue
    }
    let kws = compiled.def.keywords
    if kws.length() == 0 {
      always_run_rules.push(r_idx)
    } else {
      for kw in kws {
        let low = ascii_lower(kw)
        if low.length() == 0 {
          continue
        }
        match keyword_index.get(low) {
          Some(k_idx) =>
            if !keyword_to_rules[k_idx].contains(r_idx) {
              keyword_to_rules[k_idx].push(r_idx)
            }
          None => {
            let k_idx = keywords.length()
            keyword_index.set(low, k_idx)
            keywords.push(low)
            keyword_to_rules.push([r_idx])
          }
        }
      }
    }
  }
  let ac = @ac.Automaton::new(keywords, case_insensitive=true)
  { ruleset, ac, keyword_to_rules, always_run_rules, path_only_rules, options, }
}

///|
/// Build a `Scanner` with the built-in 40+ rule catalog.
pub fn Scanner::default(
  include_pii~ : Bool = false,
  options~ : ScanOptions = ScanOptions::default(),
) -> Scanner raise @rules.RuleError {
  Scanner::new(@rules.default_ruleset(include_pii~), options~)
}

///|
/// Return the underlying compiled ruleset.
pub fn Scanner::ruleset(self : Scanner) -> @rules.CompiledRuleset {
  self.ruleset
}

///|
fn build_line_starts(text : String) -> Array[Int32] {
  let starts : Array[Int32] = [0]
  for i = 0; i < text.length(); i = i + 1 {
    if text.code_unit_at(i) == '\n' {
      starts.push(i + 1)
    }
  }
  starts
}

///|
/// Map a 0-based UTF-16 offset to 1-based `(line, column)`.
fn offset_to_line_col(
  line_starts : Array[Int32],
  offset : Int32,
) -> (Int32, Int32) {
  let mut lo = 0
  let mut hi = line_starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if line_starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  (lo + 1, offset - line_starts[lo] + 1)
}

///|
fn line_bounds_for_offset(
  text_len : Int32,
  line_starts : Array[Int32],
  offset : Int32,
) -> (Int32, Int32) {
  let mut lo = 0
  let mut hi = line_starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if line_starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  let row_start = line_starts[lo]
  let row_end = if lo + 1 < line_starts.length() {
    line_starts[lo + 1]
  } else {
    text_len
  }
  (row_start, row_end)
}

///|
fn extract_line(
  text : String,
  line_starts : Array[Int32],
  line_one_based : Int32,
) -> String {
  let idx = line_one_based - 1
  if idx < 0 || idx >= line_starts.length() {
    return ""
  }
  let start = line_starts[idx]
  let mut end = if idx + 1 < line_starts.length() {
    line_starts[idx + 1] - 1
  } else {
    text.length()
  }
  if end > start && text.code_unit_at(end - 1) == '\r' {
    end = end - 1
  }
  slice_string(text, start, end)
}

///|
fn is_surrogate_cu(cu : Int32) -> Bool {
  cu >= 0xD800 && cu <= 0xDFFF
}

///|
fn has_surrogate_in_range(s : String, start : Int32, end : Int32) -> Bool {
  for i = start; i < end; i = i + 1 {
    if is_surrogate_cu(s.code_unit_at(i).to_int()) {
      return true
    }
  }
  false
}

///|
/// Return a UTF-16-length-preserving copy of `s[start:end]` with UTF-16 surrogate
/// code units replaced by U+FFFD (non-word BMP char). Workaround for upstream
/// `moonbitlang/regexp@0.3.7` panicking inside `is_word_char_at` when `\b`/`\B`
/// inspects a trailing low surrogate (`get_char(sp - 1).unwrap()`).
fn sanitize_surrogates_same_len(
  s : String,
  start : Int32,
  end : Int32,
) -> String {
  let buf = StringBuilder()
  for i = start; i < end; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if is_surrogate_cu(cu) {
      buf.write_char('\u{FFFD}')
    } else {
      buf.write_char(cu.unsafe_to_char())
    }
  }
  buf.to_string()
}

///|
fn regex_matches_any(regexes : Array[@regexp.Regexp], text : String) -> Bool {
  let target = if has_surrogate_in_range(text, 0, text.length()) {
    sanitize_surrogates_same_len(text, 0, text.length())
  } else {
    text
  }
  for re in regexes {
    if re.execute(target[:]).matched() {
      return true
    }
  }
  false
}

///|
fn is_path_allowlisted(
  allowlists : Array[@rules.CompiledAllowlist],
  file : String,
) -> Bool {
  for al in allowlists {
    if al.path_regexes.length() == 0 {
      continue
    }
    let requires_other = match al.condition {
      And => al.stopwords.length() > 0 || al.content_regexes.length() > 0
      Or => false
    }
    if !requires_other && regex_matches_any(al.path_regexes, file) {
      return true
    }
  }
  false
}

///|
fn is_finding_allowlisted(
  allowlists : Array[@rules.CompiledAllowlist],
  file : String,
  secret : String,
  matched : String,
  line_text : String,
) -> Bool {
  let secret_lower = ascii_lower(secret)
  for al in allowlists {
    let has_path = al.path_regexes.length() > 0
    let has_stop = al.stopwords.length() > 0
    let has_re = al.content_regexes.length() > 0
    if !has_path && !has_stop && !has_re {
      continue
    }
    let path_hit = if has_path {
      regex_matches_any(al.path_regexes, file)
    } else {
      false
    }
    let mut stop_hit = false
    if has_stop {
      for sw in al.stopwords {
        if secret_lower.contains(sw) {
          stop_hit = true
          break
        }
      }
    }
    let re_hit = if has_re {
      let target = match al.regex_target {
        Secret => secret
        Match => matched
        Line => line_text
      }
      regex_matches_any(al.content_regexes, target)
    } else {
      false
    }
    match al.condition {
      Or => if path_hit || stop_hit || re_hit { return true }
      And => {
        let ok = (!has_path || path_hit) &&
          (!has_stop || stop_hit) &&
          (!has_re || re_hit)
        if ok {
          return true
        }
      }
    }
  }
  false
}

///|
fn is_pem_base64_char(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 43 ||
  cu == 47 ||
  cu == 61 ||
  cu == 45 ||
  cu == 95
}

///|
fn is_pem_header_meta_line(line : String) -> Bool {
  line.has_prefix("Proc-Type:") ||
  line.has_prefix("DEK-Info:") ||
  line.has_prefix("Version:") ||
  line.has_prefix("Comment:") ||
  line.has_prefix("Charset:") ||
  line.has_prefix("Hash:")
}

///|
fn is_pem_body_line(line : String) -> Bool {
  let trimmed = line.trim().to_owned()
  let n = trimmed.length()
  if n < 8 {
    return false
  }
  for i = 0; i < n; i = i + 1 {
    if !is_pem_base64_char(trimmed.code_unit_at(i).to_int()) {
      return false
    }
  }
  true
}

///|
/// Extend a matched PEM/PGP private key header through the full private key body
/// and closing `-----END ...-----` marker (or through contiguous base64 body lines
/// when the key block is truncated without a footer).
fn extend_pem_block(
  content : String,
  match_start : Int32,
  match_end : Int32,
  header : String,
) -> Int32 {
  let content_len = content.length()
  let max_search = if match_end + 16384 < content_len {
    match_end + 16384
  } else {
    content_len
  }
  // 1. Try exact matching footer: `-----BEGIN <LABEL>-----` -> `-----END <LABEL>-----`
  if header.has_prefix("-----BEGIN ") && header.has_suffix("-----") {
    let label = slice_string(header, 11, header.length() - 5)
    let end_marker = "-----END " + label + "-----"
    let found = index_of_substring_from(
      content, end_marker, match_end, max_search,
    )
    if found >= 0 {
      return found + end_marker.length()
    }
  }
  // 2. Fallback: find any `-----END ...PRIVATE KEY...-----` within window
  let mut search_pos = match_end
  while search_pos < max_search {
    let idx = index_of_substring_from(
      content, "-----END ", search_pos, max_search,
    )
    if idx < 0 {
      break
    }
    let line_limit = if idx + 64 < max_search { idx + 64 } else { max_search }
    let close_idx = index_of_substring_from(
      content,
      "-----",
      idx + 9,
      line_limit,
    )
    if close_idx > idx {
      let candidate = slice_string(content, idx, close_idx + 5)
      if !candidate.contains("\n") && candidate.contains("PRIVATE KEY") {
        return close_idx + 5
      }
    }
    search_pos = idx + 9
  }
  // 3. Truncated key fallback: consume contiguous PEM metadata & base64 armor lines
  let mut pos = match_end
  // Skip rest of header line up to newline
  while pos < max_search &&
        (
          content.code_unit_at(pos) == ' ' ||
          content.code_unit_at(pos) == '\t' ||
          content.code_unit_at(pos) == '\r'
        ) {
    pos = pos + 1
  }
  if pos >= max_search || content.code_unit_at(pos) != '\n' {
    return match_end
  }
  pos = pos + 1
  let mut last_valid_end = match_end
  let mut saw_body = false
  let mut empty_lines = 0
  while pos < max_search {
    let line_start = pos
    while pos < max_search && content.code_unit_at(pos) != '\n' {
      pos = pos + 1
    }
    let mut line_end = pos
    if line_end > line_start && content.code_unit_at(line_end - 1) == '\r' {
      line_end = line_end - 1
    }
    let line = slice_string(content, line_start, line_end)
    let trimmed = line.trim().to_owned()
    if trimmed.length() == 0 {
      empty_lines = empty_lines + 1
      if empty_lines > 1 || saw_body {
        break
      }
    } else if !saw_body && is_pem_header_meta_line(trimmed) {
      empty_lines = 0
      last_valid_end = line_end
    } else if is_pem_body_line(trimmed) {
      empty_lines = 0
      saw_body = true
      last_valid_end = line_end
    } else {
      break
    }
    if pos < max_search && content.code_unit_at(pos) == '\n' {
      pos = pos + 1
    }
  }
  if saw_body && last_valid_end > match_start {
    last_valid_end
  } else {
    match_end
  }
}

///|
fn string_to_utf8_bytes(s : String) -> Bytes {
  let arr : Array[Byte] = []
  for ch in s {
    let cp = ch.to_int()
    if cp <= 0x7F {
      arr.push(cp.to_byte())
    } else if cp <= 0x7FF {
      arr.push((0xC0 | (cp >> 6)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp <= 0xFFFF {
      arr.push((0xE0 | (cp >> 12)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      arr.push((0xF0 | (cp >> 18)).to_byte())
      arr.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(arr)
}

///|
fn compute_fingerprint(
  file : String,
  rule_id : String,
  line : Int32,
  secret : String,
) -> String {
  let digest = @crypto.sha256(string_to_utf8_bytes(secret))
  let hex = @crypto.bytes_to_hex_string(digest)
  let short_hash = slice_string(hex, 0, 12)
  file + ":" + rule_id + ":" + line.to_string() + ":" + short_hash
}

///|
fn severity_rank(s : @rules.Severity) -> Int32 {
  match s {
    Critical => 4
    High => 3
    Medium => 2
    Low => 1
  }
}

///|
fn specificity_rank(rule_id : String, cat : @rules.RuleCategory) -> Int32 {
  if rule_id == "anthropic-api-key" {
    return 3
  }
  match cat {
    Generic => 0
    Pii => 1
    _ => 2
  }
}

///|
fn compare_findings(a : Finding, b : Finding) -> Int32 {
  if a.start_offset != b.start_offset {
    return a.start_offset - b.start_offset
  }
  let spec_diff = specificity_rank(b.rule_id, b.category) -
    specificity_rank(a.rule_id, a.category)
  if spec_diff != 0 {
    return spec_diff
  }
  let sev_diff = severity_rank(b.severity) - severity_rank(a.severity)
  if sev_diff != 0 {
    return sev_diff
  }
  let len_a = a.end_offset - a.start_offset
  let len_b = b.end_offset - b.start_offset
  len_b - len_a
}

///|
fn deduplicate_overlapping(sorted : Array[Finding]) -> Array[Finding] {
  let result : Array[Finding] = []
  for f in sorted {
    if result.length() == 0 {
      result.push(f)
      continue
    }
    let last_idx = result.length() - 1
    let prev = result[last_idx]
    if f.start_offset < prev.end_offset {
      // Overlap: keep the higher-specificity / higher-severity / longer finding
      let prev_spec = specificity_rank(prev.rule_id, prev.category)
      let f_spec = specificity_rank(f.rule_id, f.category)
      let replace = if f_spec != prev_spec {
        f_spec > prev_spec
      } else if severity_rank(f.severity) != severity_rank(prev.severity) {
        severity_rank(f.severity) > severity_rank(prev.severity)
      } else {
        f.end_offset - f.start_offset > prev.end_offset - prev.start_offset
      }
      if replace {
        result[last_idx] = f
      }
    } else {
      result.push(f)
    }
  }
  result
}

///|
fn append_window(
  windows : Array[(Int32, Int32)],
  w_start : Int32,
  w_end : Int32,
) -> Unit {
  let n = windows.length()
  if n > 0 {
    let (prev_s, prev_e) = windows[n - 1]
    if w_start <= prev_e && w_end >= prev_s {
      let merged_s = if w_start < prev_s { w_start } else { prev_s }
      let merged_e = if w_end > prev_e { w_end } else { prev_e }
      windows[n - 1] = (merged_s, merged_e)
      return
    }
  }
  windows.push((w_start, w_end))
}

///|
fn merge_windows(windows : Array[(Int32, Int32)]) -> Array[(Int32, Int32)] {
  if windows.length() <= 1 {
    return windows
  }
  windows.sort_by(fn(a, b) { if a.0 != b.0 { a.0 - b.0 } else { a.1 - b.1 } })
  let merged : Array[(Int32, Int32)] = [windows[0]]
  for i = 1; i < windows.length(); i = i + 1 {
    let (ws, we) = windows[i]
    let last_idx = merged.length() - 1
    let (ps, pe) = merged[last_idx]
    if ws <= pe {
      let ne = if we > pe { we } else { pe }
      merged[last_idx] = (ps, ne)
    } else {
      merged.push((ws, we))
    }
  }
  merged
}

///|
fn Scanner::scan_rule_in_window(
  self : Scanner,
  rule : @rules.CompiledRule,
  re : @regexp.Regexp,
  content : String,
  file : String,
  line_starts : Array[Int32],
  win_start : Int32,
  win_end : Int32,
  findings : Array[Finding],
) -> Unit {
  let safe_win_end = align_end(content, win_end)
  let safe_win_start = align_start(content, win_start)
  let use_sanitized = has_surrogate_in_range(
    content, safe_win_start, safe_win_end,
  )
  let exec_buf = if use_sanitized {
    sanitize_surrogates_same_len(content, safe_win_start, safe_win_end)
  } else {
    ""
  }
  let mut cursor = safe_win_start
  while cursor < safe_win_end {
    let view = if use_sanitized {
      exec_buf[cursor - safe_win_start:safe_win_end - safe_win_start]
    } else {
      content[cursor:safe_win_end]
    }
    let m = re.execute(view)
    if !m.matched() {
      break
    }
    let before_len = m.before().length()
    let full_view = match m.get(0) {
      Some(sv) => sv
      None => break
    }
    let match_len = full_view.length()
    let match_start = cursor + before_len
    let match_end = match_start + match_len
    let mut full_match_str = if use_sanitized {
      slice_string(content, match_start, match_end)
    } else {
      full_view.to_owned()
    }
    // Advance cursor safely on scalar boundaries even on zero-length matches over UTF-16 surrogate pairs
    let prev_cursor = cursor
    let raw_next = if match_len > 0 { match_end } else { match_start + 1 }
    let aligned_next = align_end(content, raw_next)
    cursor = if aligned_next > prev_cursor {
      aligned_next
    } else {
      align_end(content, prev_cursor + 1)
    }
    if match_len == 0 {
      continue
    }
    // Extract secret slice with exact capture-group offset.
    // Match Gitleaks semantics: when `secretGroup` is omitted (0) on non-PEM rules,
    // default to capture group 1 if present and non-empty.
    let mut secret_str = full_match_str
    let mut sec_start = match_start
    let mut sec_end = match_end
    let extract_group = if rule.def.secret_group > 0 {
      rule.def.secret_group
    } else if rule.def.span_mode == PemBlock {
      0
    } else {
      1
    }
    if extract_group > 0 {
      match m.get(extract_group) {
        Some(gsv) => {
          let glen = gsv.length()
          if glen > 0 {
            let rel = gsv.start_offset() - full_view.start_offset()
            if rel >= 0 && rel + glen <= match_len {
              sec_start = match_start + rel
              sec_end = sec_start + glen
              secret_str = if use_sanitized {
                slice_string(content, sec_start, sec_end)
              } else {
                gsv.to_owned()
              }
            } else {
              secret_str = gsv.to_owned()
            }
          }
        }
        None => ()
      }
    }
    // Extend full PEM/PGP private key block span so key bodies are never leaked
    if rule.def.span_mode == PemBlock {
      let extended_end = extend_pem_block(
        content, sec_start, sec_end, secret_str,
      )
      if extended_end > sec_end {
        sec_end = align_end(content, extended_end)
        secret_str = slice_string(content, sec_start, sec_end)
        full_match_str = secret_str
        if sec_end > cursor {
          cursor = sec_end
        }
      }
    }
    // Stage 3: Entropy & placeholder suppression
    let ent = @entropy.shannon_entropy(secret_str)
    if self.options.check_entropy &&
      rule.def.entropy > 0.0 &&
      ent < rule.def.entropy {
      continue
    }
    if self.options.filter_placeholders &&
      rule.def.category != PrivateKey &&
      rule.def.category != Pii &&
      @entropy.is_likely_placeholder(secret_str) {
      continue
    }
    let (line, column) = offset_to_line_col(line_starts, sec_start)
    let (end_line, end_column) = offset_to_line_col(line_starts, sec_end)
    let line_text = extract_line(content, line_starts, line)
    // Stage 4: Global & rule-scoped allowlists
    if self.options.apply_allowlists {
      if is_finding_allowlisted(
          self.ruleset.global_allowlists,
          file,
          secret_str,
          full_match_str,
          line_text,
        ) {
        continue
      }
      if is_finding_allowlisted(
          rule.allowlists,
          file,
          secret_str,
          full_match_str,
          line_text,
        ) {
        continue
      }
    }
    // Stage 4b: Optional offline structural / checksum validation
    let verification = if self.options.verify_structure {
      run_validator(rule.def.validator, secret_str)
    } else {
      Unchecked
    }
    if self.options.reject_invalid_structure && verification == InvalidChecksum {
      continue
    }
    let fingerprint = compute_fingerprint(file, rule.def.id, line, secret_str)
    findings.push({
      rule_id: rule.def.id,
      description: rule.def.description,
      severity: rule.def.severity,
      category: rule.def.category,
      file,
      line,
      column,
      end_line,
      end_column,
      start_offset: sec_start,
      end_offset: sec_end,
      secret: secret_str,
      matched: full_match_str,
      line_text,
      entropy: ent,
      fingerprint,
      encoding: Plain,
      verification,
      decoded_secret: "",
    })
  }
}

///|
/// Internal single-layer plain text scan (used both for primary scanning and
/// non-recursive scanning of Base64 / URL decoded inner payloads).
fn Scanner::scan_plain(
  self : Scanner,
  content : String,
  file~ : String = "<memory>",
  include_path_only~ : Bool = true,
) -> Array[Finding] {
  if self.options.apply_allowlists &&
    is_path_allowlisted(self.ruleset.global_allowlists, file) {
    return []
  }
  let findings : Array[Finding] = []
  // Path-only rules (e.g. Gitleaks `pkcs12-file`)
  if include_path_only {
    for r_idx in self.path_only_rules {
      let rule = self.ruleset.rules[r_idx]
      match rule.path_regex {
        Some(pr) =>
          if pr.execute(file[:]).matched() {
            let blocked = self.options.apply_allowlists &&
              (
                is_finding_allowlisted(
                  self.ruleset.global_allowlists,
                  file,
                  file,
                  file,
                  file,
                ) ||
                is_finding_allowlisted(rule.allowlists, file, file, file, file)
              )
            if !blocked {
              findings.push({
                rule_id: rule.def.id,
                description: rule.def.description,
                severity: rule.def.severity,
                category: rule.def.category,
                file,
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 1,
                start_offset: 0,
                end_offset: 0,
                secret: file,
                matched: file,
                line_text: file,
                entropy: 0.0,
                fingerprint: compute_fingerprint(file, rule.def.id, 1, file),
                encoding: Plain,
                verification: Unchecked,
                decoded_secret: "",
              })
            }
          }
        None => ()
      }
    }
  }
  let content_len = content.length()
  if content_len == 0 {
    return findings
  }
  let rule_count = self.ruleset.rules.length()
  if !self.options.use_ac_prefilter {
    // Ablation mode: bypass AC and run every regex rule over full content
    let line_starts = build_line_starts(content)
    for r_idx = 0; r_idx < rule_count; r_idx = r_idx + 1 {
      let rule = self.ruleset.rules[r_idx]
      match rule.path_regex {
        Some(pr) => if !pr.execute(file[:]).matched() { continue }
        None => ()
      }
      match rule.regex {
        Some(re) =>
          self.scan_rule_in_window(
            rule, re, content, file, line_starts, 0, content_len, findings,
          )
        None => ()
      }
    }
  } else {
    // Stage 1: O(n) flat-DFA Aho-Corasick keyword positioning
    let ac_matches = self.ac.find_all(content)
    if ac_matches.length() == 0 && self.always_run_rules.length() == 0 {
      return findings
    }
    let line_starts = build_line_starts(content)
    // Run keyword-less rules over full content
    for r_idx in self.always_run_rules {
      let rule = self.ruleset.rules[r_idx]
      match rule.path_regex {
        Some(pr) => if !pr.execute(file[:]).matched() { continue }
        None => ()
      }
      match rule.regex {
        Some(re) =>
          self.scan_rule_in_window(
            rule, re, content, file, line_starts, 0, content_len, findings,
          )
        None => ()
      }
    }
    // Build compact merged local windows per matched rule
    if ac_matches.length() > 0 {
      let rule_slot : FixedArray[Int32] = FixedArray::make(rule_count, -1)
      let active_rules : Array[Int32] = []
      let active_windows : Array[Array[(Int32, Int32)]] = []
      let window_radius = 512
      let line_snap_limit = 1024
      for hit in ac_matches {
        let (row_start, row_end) = line_bounds_for_offset(
          content_len,
          line_starts,
          hit.start,
        )
        let mut w_start = if hit.start > window_radius {
          hit.start - window_radius
        } else {
          0
        }
        let mut w_end = if hit.end + window_radius < content_len {
          hit.end + window_radius
        } else {
          content_len
        }
        if row_start < w_start && hit.start - row_start <= line_snap_limit {
          w_start = row_start
        }
        if row_end > w_end && row_end - hit.end <= line_snap_limit {
          w_end = row_end
        }
        w_start = align_start(content, w_start)
        w_end = align_end(content, w_end)
        for r_idx in self.keyword_to_rules[hit.pattern_id] {
          let mut slot = rule_slot[r_idx]
          if slot < 0 {
            slot = active_rules.length()
            rule_slot[r_idx] = slot
            active_rules.push(r_idx)
            active_windows.push([])
          }
          append_window(active_windows[slot], w_start, w_end)
        }
      }
      // Stage 2-4: Run regex only within merged local windows around AC hits
      for idx = 0; idx < active_rules.length(); idx = idx + 1 {
        let r_idx = active_rules[idx]
        let rule = self.ruleset.rules[r_idx]
        match rule.path_regex {
          Some(pr) => if !pr.execute(file[:]).matched() { continue }
          None => ()
        }
        match rule.regex {
          Some(re) => {
            let windows = merge_windows(active_windows[idx])
            for w in windows {
              self.scan_rule_in_window(
                rule,
                re,
                content,
                file,
                line_starts,
                w.0,
                w.1,
                findings,
              )
            }
          }
          None => ()
        }
      }
    }
  }
  findings.sort_by(compare_findings)
  if self.options.deduplicate_overlaps {
    deduplicate_overlapping(findings)
  } else {
    findings
  }
}

///|
/// Scan `content` and return all verified findings sorted by source position,
/// including optional Base64 and URL-encoded nested secret detection.
pub fn Scanner::scan(
  self : Scanner,
  content : String,
  file~ : String = "<memory>",
) -> Array[Finding] {
  let plain = self.scan_plain(content, file~, include_path_only=true)
  if !self.options.decode_nested || content.length() < 16 {
    return plain
  }
  if self.options.apply_allowlists &&
    is_path_allowlisted(self.ruleset.global_allowlists, file) {
    return plain
  }
  let nested : Array[Finding] = []
  let line_starts_cache : Array[Array[Int32]] = []
  self.scan_url_encoded(content, file, line_starts_cache, plain, nested)
  self.scan_base64_encoded(content, file, line_starts_cache, plain, nested)
  if nested.length() == 0 {
    return plain
  }
  for f in nested {
    plain.push(f)
  }
  plain.sort_by(compare_findings)
  if self.options.deduplicate_overlaps {
    deduplicate_overlapping(plain)
  } else {
    plain
  }
}
