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
/// Normalize volatile tokens (temp filenames, line numbers, quoted data values, digits)
/// in an error line so exit-code-only fallback NEVER conflates two distinct error types.
pub fn normalize_error_signature(exit_code : Int32, output : String) -> String? {
  if exit_code == 0 {
    return None
  }
  let raw_lines = split_lines_keepends(output)
  // Pick the last non-empty diagnostic line (skipping pure stack-frame context lines)
  let mut chosen = ""
  for idx = raw_lines.length() - 1; idx >= 0; idx = idx - 1 {
    let trimmed = raw_lines[idx].trim().to_owned()
    if trimmed.length() == 0 {
      continue
    }
    if trimmed.has_prefix("at ") || trimmed == "^" {
      continue
    }
    chosen = trimmed
    break
  }
  if chosen.length() == 0 {
    // Empty output with non-zero exit cannot distinguish error types safely
    return None
  }
  // Normalize quoted payloads, temp file tokens, and decimal numbers
  let out = StringBuilder()
  let n = chosen.length()
  let mut i = 0
  let mut in_digits = false
  while i < n {
    if i + 16 <= n && chosen[i:i + 16] == ".moonleak_repro_"[:] {
      out.write_string("<TMP>")
      in_digits = false
      i = i + 16
      while i < n {
        let c = chosen.code_unit_at(i).to_int()
        if c == 32 || c == 9 || c == 34 || c == 39 || c == 58 || c == 41 {
          break
        }
        i = i + 1
      }
      continue
    }
    let cu = chosen.code_unit_at(i).to_int()
    if cu == 34 || cu == 39 {
      let q = cu
      out.write_string("<VAL>")
      in_digits = false
      i = i + 1
      while i < n {
        let c = chosen.code_unit_at(i).to_int()
        if c == 92 {
          i = i + 2
          continue
        }
        i = i + 1
        if c == q {
          break
        }
      }
      continue
    }
    if cu >= 48 && cu <= 57 {
      if !in_digits {
        out.write_string("<N>")
        in_digits = true
      }
      i = i + 1
      continue
    }
    in_digits = false
    out.write_view(chosen[i:i + 1])
    i = i + 1
  }
  let norm = out.to_string().trim().to_owned()
  if norm.length() == 0 {
    None
  } else {
    Some("exit=" + exit_code.to_string() + "|" + norm)
  }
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
