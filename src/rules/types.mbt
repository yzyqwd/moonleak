///|
/// Severity classification for a detection rule.
#derive(Eq, Debug)
pub(all) enum Severity {
  Critical
  High
  Medium
  Low
}

///|
pub fn Severity::as_str(self : Severity) -> String {
  match self {
    Critical => "critical"
    High => "high"
    Medium => "medium"
    Low => "low"
  }
}

///|
pub fn Severity::sarif_level(self : Severity) -> String {
  match self {
    Critical | High => "error"
    Medium => "warning"
    Low => "note"
  }
}

///|
/// Logical category of a rule, used for grouping and redaction placeholders.
#derive(Eq, Debug, Hash)
pub(all) enum RuleCategory {
  Cloud
  Ai
  Vcs
  Database
  Payment
  Auth
  PrivateKey
  Messaging
  Pii
  Generic
}

///|
pub fn RuleCategory::as_str(self : RuleCategory) -> String {
  match self {
    Cloud => "cloud"
    Ai => "ai"
    Vcs => "vcs"
    Database => "database"
    Payment => "payment"
    Auth => "auth"
    PrivateKey => "private-key"
    Messaging => "messaging"
    Pii => "pii"
    Generic => "generic"
  }
}

///|
/// Which slice an allowlist content regex evaluates against.
#derive(Eq, Debug)
pub(all) enum AllowlistTarget {
  Secret
  Match
  Line
}

///|
/// How multiple non-empty criteria inside a single allowlist combine.
#derive(Eq, Debug)
pub(all) enum AllowlistCondition {
  Or
  And
}

///|
/// Optional offline structural / checksum validator attached to a rule.
#derive(Eq, Debug)
pub(all) enum ValidatorKind {
  None
  GithubCrc32
  JwtHeader
}

///|
/// How a matched finding's secret span is determined for reporting and redaction.
#derive(Eq, Debug)
pub(all) enum SpanMode {
  /// Standard single-match / capture-group span.
  Match
  /// Extend from PEM/PGP header through the full private key body and END marker.
  PemBlock
}

///|
/// Uncompiled Gitleaks-compatible allowlist definition.
#derive(Eq, Debug)
pub(all) struct Allowlist {
  description : String
  paths : Array[String]
  regexes : Array[String]
  stopwords : Array[String]
  regex_target : AllowlistTarget
  condition : AllowlistCondition
}

///|
pub fn Allowlist::empty() -> Allowlist {
  {
    description: "",
    paths: [],
    regexes: [],
    stopwords: [],
    regex_target: Secret,
    condition: Or,
  }
}

///|
/// Uncompiled Gitleaks-compatible rule definition.
#derive(Eq, Debug)
pub(all) struct RuleDef {
  id : String
  description : String
  regex : String
  path : String
  keywords : Array[String]
  entropy : Double
  secret_group : Int32
  severity : Severity
  category : RuleCategory
  span_mode : SpanMode
  validator : ValidatorKind
  tags : Array[String]
  allowlists : Array[Allowlist]
}

///|
/// Uncompiled full ruleset configuration (e.g. parsed from Gitleaks TOML).
#derive(Eq, Debug)
pub(all) struct RulesetConfig {
  title : String
  global_allowlists : Array[Allowlist]
  rules : Array[RuleDef]
}

///|
/// Errors returned while parsing TOML configs or compiling regex rules.
#derive(Debug)
pub suberror RuleError {
  TomlParseError(line~ : Int32, message~ : String)
  InvalidRegex(rule_id~ : String, pattern~ : String, detail~ : String)
}

///|
pub fn RuleError::message(self : RuleError) -> String {
  match self {
    TomlParseError(line~, message~) =>
      "TOML parse error at line " + line.to_string() + ": " + message
    InvalidRegex(rule_id~, pattern~, detail~) =>
      "Invalid regex in rule `" + rule_id + "` (`" + pattern + "`): " + detail
  }
}

///|
/// Compiled allowlist with pre-compiled linear-time regexes.
pub struct CompiledAllowlist {
  description : String
  path_regexes : Array[@regexp.Regexp]
  content_regexes : Array[@regexp.Regexp]
  stopwords : Array[String]
  regex_target : AllowlistTarget
  condition : AllowlistCondition
}

///|
/// Compiled detection rule ready for scanning.
pub struct CompiledRule {
  def : RuleDef
  regex : @regexp.Regexp?
  path_regex : @regexp.Regexp?
  allowlists : Array[CompiledAllowlist]
}

///|
/// Compiled ruleset containing all compiled rules and global allowlists.
pub struct CompiledRuleset {
  title : String
  rules : Array[CompiledRule]
  global_allowlists : Array[CompiledAllowlist]
}
