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
  /// Number of repeated oracle executions for determinism verification (default: 2).
  determinism_runs : Int32
  /// Verify 1-minimality on the final exported sample (default: true).
  check_1_minimal : Bool
}

///|
pub fn ReproOptions::default() -> ReproOptions {
  {
    sensitive_fields: [],
    require_nonzero_exit: true,
    determinism_runs: 2,
    check_1_minimal: true,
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
  expected_signature : String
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
  obj.set("expected_signature", Json::string(self.expected_signature))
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
/// Build an `OracleResult` by evaluating a compiled signature regex against `output`.
/// If `sig_regex` is `None`, matches any non-zero exit when `exit_code != 0`.
pub fn make_oracle_result(
  exit_code : Int32,
  output : String,
  sig_regex : @regexp.Regexp?,
) -> OracleResult {
  let matched_signature = match sig_regex {
    Some(re) => {
      let m = re.execute(output[:])
      if m.matched() {
        match m.get(0) {
          Some(v) => Some(v.to_owned())
          None => Some("")
        }
      } else {
        None
      }
    }
    None =>
      if exit_code != 0 {
        Some("exit:" + exit_code.to_string())
      } else {
        None
      }
  }
  { exit_code, output, matched_signature, }
}
