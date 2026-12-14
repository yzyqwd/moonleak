///|
/// Relation predicates preserved selectively during minimal relation-set search.
/// Ordered from weakest / least relational information to strongest.
#derive(Eq, Debug)
pub(all) enum RelationKind {
  /// Identical original sensitive values map to the same synthetic value.
  ExactEq
  /// Case-insensitively equal values share a lowercase key while preserving case distinction.
  CaseEq
  /// Emails sharing base local-part + domain (ignoring `+tag`) keep distinct tags on a shared base.
  PlusTagEq
  /// Emails sharing a domain map to a shared synthetic `.invalid` domain.
  DomainEq
  /// Synthetic values preserve exact UTF-16 character length of the original.
  LengthProfile
  /// Synthetic values preserve non-BMP (surrogate) / non-ASCII character class presence.
  CharClassProfile
}

///|
pub fn RelationKind::as_str(self : RelationKind) -> String {
  match self {
    ExactEq => "exact_eq"
    CaseEq => "case_eq"
    PlusTagEq => "plus_tag_eq"
    DomainEq => "domain_eq"
    LengthProfile => "length_profile"
    CharClassProfile => "char_class_profile"
  }
}

///|
pub fn all_relations() -> Array[RelationKind] {
  [ExactEq, CaseEq, PlusTagEq, DomainEq, LengthProfile, CharClassProfile]
}

///|
/// Result returned by a failure oracle invocation on a candidate text.
#derive(Eq, Debug)
pub(all) struct OracleResult {
  exit_code : Int32
  output : String
  matched_signature : String?
}

///|
/// Configuration for fault-preserving privacy minimal reproduction.
pub(all) struct ReproOptions {
  /// Optional structured JSON/JSONL field names to treat as sensitive in addition to MoonLeak findings.
  sensitive_fields : Array[String]
  /// Require non-zero exit code for a valid failure reproduction (default: true).
  require_nonzero_exit : Bool
  /// Require candidate exit code to match original failing exit code exactly (default: true).
  require_exact_exit_code : Bool
  /// Number of repeated oracle executions for determinism verification (default: 2).
  determinism_runs : Int32
  /// Verify 1-minimality (including deleting a 1-line sample to empty "") on the final sample (default: true).
  check_1_minimal : Bool
  /// Signature extraction mode recorded in report metadata ("explicit_regex" or "normalized_output").
  signature_mode : String
}

///|
pub fn ReproOptions::default() -> ReproOptions {
  {
    sensitive_fields: [],
    require_nonzero_exit: true,
    require_exact_exit_code: true,
    determinism_runs: 2,
    check_1_minimal: true,
    signature_mode: "explicit_regex",
  }
}

///|
/// Structured status of a minimal privacy-preserving reproduction attempt.
#derive(Eq, Debug)
pub(all) enum ReproStatus {
  /// Minimal zero-residual sample reproduced the exact failure signature deterministically.
  Reproduced
  /// Original input did not trigger the target failure signature.
  RejectedNotFailing
  /// Empty input ("") already triggers the identical failure signature; fault is not input-driven.
  RejectedEmptyInputFails
  /// Oracle produced inconsistent exit codes or signatures across repeated runs (flaky).
  RejectedFlaky
  /// Failure signature could not be preserved under any supported synthetic relation set.
  RejectedUnreproducible
  /// Post-synthesis privacy audit detected an original secret or distinctive token residual.
  RejectedPrivacyResidual
}

///|
pub fn ReproStatus::as_str(self : ReproStatus) -> String {
  match self {
    Reproduced => "reproduced"
    RejectedNotFailing => "rejected_not_failing"
    RejectedEmptyInputFails => "rejected_empty_input_fails"
    RejectedFlaky => "rejected_flaky"
    RejectedUnreproducible => "rejected_unreproducible"
    RejectedPrivacyResidual => "rejected_privacy_residual"
  }
}

///|
/// Full structured report of a `minimize_and_reproduce` run.
/// Never stores raw original secrets or reversible mappings — safe to share alongside the minimal sample.
pub struct ReproReport {
  status : ReproStatus
  orig_lines : Int32
  reduced_lines : Int32
  orig_digest : String
  repro_digest : String
  expected_exit_code : Int32
  expected_signature : String
  signature_mode : String
  relations_kept : Array[RelationKind]
  oracle_calls : Int32
  is_1_minimal : Bool
  repro_text : String
  detail : String
}

///|
/// Serialize a `ReproReport` into shareable JSON metadata (zero raw secrets).
pub fn ReproReport::to_json(self : ReproReport) -> Json {
  let obj : Map[String, Json] = Map([])
  obj.set("status", Json::string(self.status.as_str()))
  obj.set("orig_lines", Json::number(self.orig_lines.to_double()))
  obj.set("reduced_lines", Json::number(self.reduced_lines.to_double()))
  obj.set("orig_digest", Json::string(self.orig_digest))
  obj.set("repro_digest", Json::string(self.repro_digest))
  obj.set(
    "expected_exit_code",
    Json::number(self.expected_exit_code.to_double()),
  )
  obj.set("expected_signature", Json::string(self.expected_signature))
  obj.set("signature_mode", Json::string(self.signature_mode))
  obj.set(
    "relations_kept",
    Json::array(self.relations_kept.map(fn(r) { Json::string(r.as_str()) })),
  )
  obj.set("oracle_calls", Json::number(self.oracle_calls.to_double()))
  obj.set("is_1_minimal", Json::boolean(self.is_1_minimal))
  obj.set("detail", Json::string(self.detail))
  Json::object(obj)
}

///|
pub fn ReproReport::to_json_string(self : ReproReport) -> String {
  self.to_json().stringify(indent=2)
}

///|
fn sanitize_surrogates_for_regex(s : String) -> String {
  let n = s.length()
  let mut has_sur = false
  for i = 0; i < n; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu >= 0xD800 && cu <= 0xDFFF {
      has_sur = true
      break
    }
  }
  if !has_sur {
    return s
  }
  let buf = StringBuilder()
  for i = 0; i < n; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu >= 0xD800 && cu <= 0xDFFF {
      buf.write_char('\u{FFFD}')
    } else {
      buf.write_char(cu.unsafe_to_char())
    }
  }
  buf.to_string()
}

///|
fn is_hex_cu(cu : Int32) -> Bool {
  (cu >= 48 && cu <= 57) || (cu >= 65 && cu <= 70) || (cu >= 97 && cu <= 102)
}

///|
fn is_digit_cu(cu : Int32) -> Bool {
  cu >= 48 && cu <= 57
}

///|
fn is_email_char_cu(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 46 ||
  cu == 95 ||
  cu == 37 ||
  cu == 43 ||
  cu == 45
}

///|
fn is_token_body_cu(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 95 ||
  cu == 45
}

///|
fn is_path_char_cu(cu : Int32) -> Bool {
  cu > 32 &&
  cu != 34 &&
  cu != 39 &&
  cu != 40 &&
  cu != 41 &&
  cu != 44 &&
  cu != 59 &&
  cu != 60 &&
  cu != 62 &&
  cu != 91 &&
  cu != 93 &&
  cu != 123 &&
  cu != 125
}

///|
fn is_caret_or_rule_line(s : String) -> Bool {
  if s.length() == 0 {
    return true
  }
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu != 32 && cu != 9 && cu != 94 && cu != 126 && cu != 45 && cu != 61 {
      return false
    }
  }
  true
}

///|
fn is_noise_diagnostic_line(trimmed : String) -> Bool {
  if is_caret_or_rule_line(trimmed) {
    return true
  }
  // Runtime footer banners, pure stack frames, and generic help lines
  trimmed.has_prefix("Node.js v") ||
  trimmed.has_prefix("at ") ||
  trimmed.has_prefix("File \"") ||
  trimmed == "Traceback (most recent call last):" ||
  trimmed.has_prefix("During handling of the above exception") ||
  trimmed.has_prefix("The above exception was the direct cause") ||
  trimmed.has_prefix("For more information") ||
  trimmed.has_prefix("See --help")
}

///|
fn has_diagnostic_signal(s : String) -> Bool {
  let low = ascii_lower_sig(s)
  low.contains("error") ||
  low.contains("exception") ||
  low.contains("err_") ||
  low.contains("fatal") ||
  low.contains("panic") ||
  low.contains("failed") ||
  low.contains("invalid") ||
  low.contains("conflict") ||
  low.contains("collision") ||
  low.contains("overflow") ||
  low.contains("violation") ||
  low.contains("constraint") ||
  low.contains("assert") ||
  low.contains("denied") ||
  low.contains("timeout")
}

///|
fn ascii_lower_sig(s : String) -> String {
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
fn match_ci_word_prefix(s : String, pos : Int32, word : String) -> Bool {
  let n = s.length()
  let m = word.length()
  if pos + m > n {
    return false
  }
  if pos > 0 && is_token_body_cu(s.code_unit_at(pos - 1).to_int()) {
    return false
  }
  for k = 0; k < m; k = k + 1 {
    let mut c = s.code_unit_at(pos + k).to_int()
    if c >= 65 && c <= 90 {
      c = c + 32
    }
    if c != word.code_unit_at(k).to_int() {
      return false
    }
  }
  true
}

///|
fn try_match_email_at(s : String, start : Int32) -> Int32 {
  let n = s.length()
  if start > 0 && is_email_char_cu(s.code_unit_at(start - 1).to_int()) {
    return -1
  }
  let mut p = start
  while p < n && is_email_char_cu(s.code_unit_at(p).to_int()) {
    p = p + 1
  }
  if p == start || p >= n || s.code_unit_at(p).to_int() != 64 {
    return -1
  }
  let dom_start = p + 1
  p = dom_start
  let mut has_dot = false
  while p < n {
    let c = s.code_unit_at(p).to_int()
    if (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c == 45 {
      p = p + 1
    } else if c == 46 {
      has_dot = true
      p = p + 1
    } else {
      break
    }
  }
  // Trim trailing sentence dot if any
  while p > dom_start && s.code_unit_at(p - 1).to_int() == 46 {
    p = p - 1
  }
  if has_dot && p - dom_start >= 4 {
    p
  } else {
    -1
  }
}

///|
fn try_match_secret_or_synth_token_at(s : String, start : Int32) -> Int32 {
  let n = s.length()
  if start > 0 && is_token_body_cu(s.code_unit_at(start - 1).to_int()) {
    return -1
  }
  let prefixes = [
    "sk-",
    "sk_",
    "AK" + "IA",
    "AS" + "IA",
    "gh" + "p_",
    "gh" + "o_",
    "xox" + "b-",
    "AI" + "za",
    "hf_",
    "gsk_",
    "tok_",
  ]
  let mut matched_pfx = false
  for pfx in prefixes {
    if start + pfx.length() <= n && s[start:start + pfx.length()] == pfx[:] {
      matched_pfx = true
      break
    }
  }
  if !matched_pfx {
    return -1
  }
  let mut p = start
  while p < n && is_token_body_cu(s.code_unit_at(p).to_int()) {
    p = p + 1
  }
  if p - start >= 12 {
    p
  } else {
    -1
  }
}

///|
fn normalize_diagnostic_line(line : String) -> String {
  let out = StringBuilder()
  let n = line.length()
  let mut i = 0
  while i < n {
    // 1. Temp file path/name containing `.moonleak_repro_` (including directory prefix)
    if is_path_char_cu(line.code_unit_at(i).to_int()) {
      let mut p = i
      while p < n && is_path_char_cu(line.code_unit_at(p).to_int()) {
        p = p + 1
      }
      if line[i:p].contains(".moonleak_repro_") {
        out.write_string("<TMP>")
        i = p
        continue
      }
    }
    // 2. Email addresses (both original and synthetic `.invalid` emails)
    let em_end = try_match_email_at(line, i)
    if em_end > i {
      out.write_string("<EMAIL>")
      i = em_end
      continue
    }
    // 3. API keys / synthetic tokens (`sk-...`, `tok_1_synthetic`, etc.)
    let tok_end = try_match_secret_or_synth_token_at(line, i)
    if tok_end > i {
      out.write_string("<TOK>")
      i = tok_end
      continue
    }
    // 4. Synthetic RFC 5737 IPv4 (`192.0.2.X`)
    if i + 8 < n && line[i:i + 8] == "192.0.2."[:] {
      let mut p = i + 8
      while p < n && is_digit_cu(line.code_unit_at(p).to_int()) {
        p = p + 1
      }
      if p > i + 8 {
        out.write_string("<IP>")
        i = p
        continue
      }
    }
    // 5. Explicit volatile location counters: `line 12`, `col 5`, `row 3`, `offset 42`
    let loc_words = ["line", "column", "col", "row", "record", "offset"]
    let mut matched_loc = false
    for lw in loc_words {
      if match_ci_word_prefix(line, i, lw) {
        let mut p = i + lw.length()
        let mut sep = p
        while sep < n &&
              (
                line.code_unit_at(sep).to_int() == 32 ||
                line.code_unit_at(sep).to_int() == 58 ||
                line.code_unit_at(sep).to_int() == 61
              ) {
          sep = sep + 1
        }
        if sep > p && sep < n && is_digit_cu(line.code_unit_at(sep).to_int()) {
          p = sep
          while p < n && is_digit_cu(line.code_unit_at(p).to_int()) {
            p = p + 1
          }
          out.write_view(line[i:sep])
          out.write_string("<L>")
          i = p
          matched_loc = true
          break
        }
      }
    }
    if matched_loc {
      continue
    }
    // 6. `:line:col` suffix (e.g. `script.py:12:5`)
    let cu = line.code_unit_at(i).to_int()
    if cu == 58 && i + 1 < n && is_digit_cu(line.code_unit_at(i + 1).to_int()) {
      let mut p = i + 1
      while p < n && is_digit_cu(line.code_unit_at(p).to_int()) {
        p = p + 1
      }
      if p < n &&
        line.code_unit_at(p).to_int() == 58 &&
        p + 1 < n &&
        is_digit_cu(line.code_unit_at(p + 1).to_int()) {
        let mut q = p + 1
        while q < n && is_digit_cu(line.code_unit_at(q).to_int()) {
          q = q + 1
        }
        out.write_string(":<L>:<C>")
        i = q
        continue
      }
    }
    // 7. Hex memory addresses (`0x7fff...`)
    if cu == 48 &&
      i + 2 < n &&
      (
        line.code_unit_at(i + 1).to_int() == 120 ||
        line.code_unit_at(i + 1).to_int() == 88
      ) &&
      (i == 0 || !is_token_body_cu(line.code_unit_at(i - 1).to_int())) {
      let mut p = i + 2
      while p < n && is_hex_cu(line.code_unit_at(p).to_int()) {
        p = p + 1
      }
      if p - i >= 6 {
        out.write_string("<HEX>")
        i = p
        continue
      }
    }
    // Preserve all semantic text, error codes (`ERR_101`), and quoted error messages/field names!
    out.write_view(line[i:i + 1])
    i = i + 1
  }
  out.to_string().trim().to_owned()
}

///|
/// Extract and selectively normalize the diagnostic failure signature from `output`
/// when `--expect-sig` is omitted.
/// - Skips runtime footer banners (`Node.js v...`), caret lines (`^`), and raw stack frames.
/// - Normalizes ONLY genuinely volatile data (`.moonleak_repro_*` temp paths, email/token
///   payloads, line/col/row offsets, hex addresses) while PRESERVING error codes (`ERR_101`
///   vs `ERR_202`), quoted field names (`KeyError: 'email'` vs `'port'`), and JSON error tags
///   so distinct failures are never collapsed into the same signature.
pub fn normalize_error_signature(exit_code : Int32, output : String) -> String? {
  if exit_code == 0 {
    return None
  }
  let raw_lines = split_lines_keepends(output)
  let candidates : Array[String] = []
  for raw in raw_lines {
    let trimmed = raw.trim().to_owned()
    if trimmed.length() > 0 && !is_noise_diagnostic_line(trimmed) {
      candidates.push(trimmed)
    }
  }
  if candidates.length() == 0 {
    // Empty or noise-only output with non-zero exit cannot distinguish error types safely
    return None
  }
  // Prefer the last line carrying an explicit error/diagnostic signal; else last non-noise line
  let mut chosen_idx = candidates.length() - 1
  for idx = candidates.length() - 1; idx >= 0; idx = idx - 1 {
    if has_diagnostic_signal(candidates[idx]) {
      chosen_idx = idx
      break
    }
  }
  let primary = normalize_diagnostic_line(candidates[chosen_idx])
  if primary.length() == 0 {
    return None
  }
  // If the primary line is an overly generic single token (e.g. bare "ERROR"), include
  // the adjacent diagnostic line for disambiguation.
  let combined = if primary.length() <= 12 &&
    !primary.contains(" ") &&
    !primary.contains(":") &&
    chosen_idx > 0 {
    let prev = normalize_diagnostic_line(candidates[chosen_idx - 1])
    if prev.length() > 0 {
      prev + " | " + primary
    } else {
      primary
    }
  } else {
    primary
  }
  Some("exit=" + exit_code.to_string() + "|" + combined)
}

///|
/// Build an `OracleResult` by evaluating optional `forbid_regex` and `sig_regex` against `output`.
/// - If `forbid_regex` matches (e.g. an early parse/format error), returns `matched_signature = None`.
/// - If `sig_regex` is `None`, extracts a normalized diagnostic error-line signature (never raw exit-code-only).
pub fn make_oracle_result(
  exit_code : Int32,
  output : String,
  sig_regex : @regexp.Regexp?,
  forbid_regex~ : @regexp.Regexp? = None,
) -> OracleResult {
  let safe_out = sanitize_surrogates_for_regex(output)
  match forbid_regex {
    Some(fre) =>
      if fre.execute(safe_out[:]).matched() {
        return { exit_code, output, matched_signature: None, }
      }
    None => ()
  }
  let matched_signature = match sig_regex {
    Some(re) => {
      let m = re.execute(safe_out[:])
      if m.matched() {
        match m.get(0) {
          Some(v) => Some(v.to_owned())
          None => Some("")
        }
      } else {
        None
      }
    }
    None => normalize_error_signature(exit_code, output)
  }
  { exit_code, output, matched_signature, }
}
