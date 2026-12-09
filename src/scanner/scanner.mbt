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
}

///|
/// Configuration flags controlling the scanning pipeline stages.
#derive(Eq, Debug)
pub(all) struct ScanOptions {
  check_entropy : Bool
  filter_placeholders : Bool
  apply_allowlists : Bool
  deduplicate_overlaps : Bool
}

///|
pub fn ScanOptions::default() -> ScanOptions {
  {
    check_entropy: true,
    filter_placeholders: true,
    apply_allowlists: true,
    deduplicate_overlaps: true,
  }
}

///|
/// Multi-stage secret scanner combining Aho-Corasick pre-filtering,
/// RE2 linear-time regex matching, Shannon entropy verification,
/// placeholder filtering, and Gitleaks-style allowlists.
pub struct Scanner {
  priv ruleset : @rules.CompiledRuleset
  priv ac : @ac.Automaton
  priv keyword_to_rules : Array[Array[Int32]]
  priv always_run_rules : Array[Int32]
  priv options : ScanOptions
}

///|
fn ascii_lower(s : String) -> String {
  let buf = StringBuilder()
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu >= 65 && cu <= 90 {
      buf.write_char((cu + 32).unsafe_to_char())
    } else {
      buf.write_char(cu.unsafe_to_char())
    }
  }
  buf.to_string()
}

///|
fn slice_string(s : String, start : Int32, end : Int32) -> String {
  let safe_start = if start < 0 { 0 } else { start }
  let safe_end = if end > s.length() { s.length() } else { end }
  if safe_start >= safe_end {
    return ""
  }
  let buf = StringBuilder()
  for i = safe_start; i < safe_end; i = i + 1 {
    buf.write_char(s.code_unit_at(i).to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn index_of_substring(haystack : String, needle : String) -> Int32 {
  let hlen = haystack.length()
  let nlen = needle.length()
  if nlen == 0 {
    return 0
  }
  if nlen > hlen {
    return -1
  }
  for i = 0; i <= hlen - nlen; i = i + 1 {
    let mut ok = true
    for j = 0; j < nlen; j = j + 1 {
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
/// Build a `Scanner` from a compiled ruleset and scan options.
pub fn Scanner::new(
  ruleset : @rules.CompiledRuleset,
  options~ : ScanOptions = ScanOptions::default(),
) -> Scanner {
  let keywords : Array[String] = []
  let keyword_index : Map[String, Int32] = Map([])
  let keyword_to_rules : Array[Array[Int32]] = []
  let always_run_rules : Array[Int32] = []
  for r_idx = 0; r_idx < ruleset.rules.length(); r_idx = r_idx + 1 {
    let kws = ruleset.rules[r_idx].def.keywords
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
  { ruleset, ac, keyword_to_rules, always_run_rules, options, }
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
fn regex_matches_any(regexes : Array[@regexp.Regexp], text : String) -> Bool {
  for re in regexes {
    if re.execute(text[:]).matched() {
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
    if regex_matches_any(al.path_regexes, file) {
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
    if regex_matches_any(al.path_regexes, file) {
      return true
    }
    for sw in al.stopwords {
      if secret_lower.contains(sw) {
        return true
      }
    }
    let target = match al.regex_target {
      Secret => secret
      Match => matched
      Line => line_text
    }
    if regex_matches_any(al.content_regexes, target) {
      return true
    }
  }
  false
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
fn sort_findings(findings : Array[Finding]) -> Unit {
  let n = findings.length()
  for i = 1; i < n; i = i + 1 {
    let key = findings[i]
    let mut j = i - 1
    while j >= 0 && compare_findings(findings[j], key) > 0 {
      findings[j + 1] = findings[j]
      j = j - 1
    }
    findings[j + 1] = key
  }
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
/// Scan `content` and return all verified findings sorted by source position.
pub fn Scanner::scan(
  self : Scanner,
  content : String,
  file~ : String = "<memory>",
) -> Array[Finding] {
  if content.length() == 0 {
    return []
  }
  if self.options.apply_allowlists &&
    is_path_allowlisted(self.ruleset.global_allowlists, file) {
    return []
  }
  // Stage 1: O(n) Aho-Corasick keyword pre-filtering
  let rule_count = self.ruleset.rules.length()
  let candidate_flags : FixedArray[Bool] = FixedArray::make(rule_count, false)
  let candidate_rules : Array[Int32] = []
  for r_idx in self.always_run_rules {
    if !candidate_flags[r_idx] {
      candidate_flags[r_idx] = true
      candidate_rules.push(r_idx)
    }
  }
  let hit_kw_ids = self.ac.find_matched_ids(content)
  for kw_id in hit_kw_ids {
    for r_idx in self.keyword_to_rules[kw_id] {
      if !candidate_flags[r_idx] {
        candidate_flags[r_idx] = true
        candidate_rules.push(r_idx)
      }
    }
  }
  if candidate_rules.length() == 0 {
    return []
  }
  let line_starts = build_line_starts(content)
  let findings : Array[Finding] = []
  let content_len = content.length()
  // Stage 2–4: Linear-time regex extraction, entropy check, placeholder & allowlist filtering
  for r_idx in candidate_rules {
    let rule = self.ruleset.rules[r_idx]
    let mut cursor = 0
    while cursor < content_len {
      let view = content[cursor:]
      let m = rule.regex.execute(view)
      if !m.matched() {
        break
      }
      let before_len = m.before().length()
      let full_match_str = match m.get(0) {
        Some(sv) => sv.to_owned()
        None => break
      }
      let match_len = full_match_str.length()
      let match_start = cursor + before_len
      let match_end = match_start + match_len
      // Advance cursor safely even on zero-length matches
      cursor = if match_len > 0 { match_end } else { match_start + 1 }
      if match_len == 0 {
        continue
      }
      // Extract secret slice (capture group if secret_group > 0)
      let mut secret_str = full_match_str
      let mut sec_start = match_start
      let mut sec_end = match_end
      if rule.def.secret_group > 0 {
        match m.get(rule.def.secret_group) {
          Some(gsv) => {
            let gstr = gsv.to_owned()
            if gstr.length() > 0 {
              secret_str = gstr
              let rel = index_of_substring(full_match_str, gstr)
              if rel >= 0 {
                sec_start = match_start + rel
                sec_end = sec_start + gstr.length()
              }
            }
          }
          None => ()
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
      })
    }
  }
  sort_findings(findings)
  if self.options.deduplicate_overlaps {
    deduplicate_overlapping(findings)
  } else {
    findings
  }
}
