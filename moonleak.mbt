///|
/// Re-exported core types so downstream projects only need a single
/// `import { "yzyqwd/moonleak" }` entry in `moon.pkg`.
pub using @rules {
  type RuleError,
  type RuleCategory,
  type Severity,
  type CompiledRuleset,
}

///|
pub using @scanner {type Finding, type ScanOptions}

///|
pub using @vault {
  type Vault,
  type VaultEntry,
  type VaultError,
  type RedactStrategy,
  type RedactPolicy,
  type StreamRestorer,
}

///|
pub using @sourcemap {
  type RedactionMap,
  type SyntaxMode,
  type Encoding,
  type TextSpan,
  type MapOutcome,
  type RestoreVerification,
  type SourceMapError,
}

///|
pub using @reporter {type ReportFormat}

///|
pub using @repro {
  type RelationKind,
  type OracleResult,
  type ReproOptions,
  type ReproStatus,
  type ReproReport,
}

///|
/// Return the current MoonLeak library version.
pub fn version() -> String {
  "0.3.1"
}

///|
/// Lazily cached default engines backing the zero-boilerplate top-level helpers
/// (`scan`, `has_secrets`, `redact`, `redact_with_map`) so repeated calls avoid
/// recompiling the built-in ruleset.
let cached_default_cred : Ref[Engine?] = { val: None, }

///|
let cached_default_pii : Ref[Engine?] = { val: None, }

///|
fn get_cached_engine(include_pii : Bool) -> Engine {
  let slot = if include_pii { cached_default_pii } else { cached_default_cred }
  match slot.val {
    Some(eng) => eng
    None => {
      let eng = Engine::default(include_pii~) catch {
        err =>
          abort(
            "MoonLeak built-in ruleset initialization failed: " + err.message(),
          )
      }
      slot.val = Some(eng)
      eng
    }
  }
}

///|
/// One-line convenience API: scan `content` using the cached built-in ruleset
/// (40 credential rules, or 44 with `include_pii=true`).
pub fn scan(
  content : String,
  file~ : String = "<memory>",
  include_pii~ : Bool = false,
) -> Array[Finding] {
  get_cached_engine(include_pii).scan(content, file~)
}

///|
/// One-line convenience API: return `true` iff `content` contains any detected secret (or PII).
pub fn has_secrets(
  content : String,
  file~ : String = "<memory>",
  include_pii~ : Bool = false,
) -> Bool {
  scan(content, file~, include_pii~).length() > 0
}

///|
/// One-line convenience API: scan a Git Unified Diff string (added lines only).
pub fn scan_diff(
  diff_text : String,
  include_pii~ : Bool = false,
) -> Array[Finding] {
  get_cached_engine(include_pii).scan_diff(diff_text)
}

///|
/// One-line convenience API: redact secrets in `text` into a fresh reversible `Vault`.
pub fn redact(
  text : String,
  file~ : String = "<memory>",
  include_pii~ : Bool = false,
  strategy~ : RedactStrategy = Placeholder,
) -> (String, Vault) {
  get_cached_engine(include_pii).redact(text, file~, strategy~)
}

///|
/// One-line convenience API: syntax-preserving redaction (`syntax=Auto` by default)
/// returning `(redacted_text, vault, redaction_map)` for lossless restore and
/// UTF-8/UTF-16 bidirectional diagnostic coordinate mapping.
pub fn redact_with_map(
  text : String,
  file~ : String = "<memory>",
  include_pii~ : Bool = false,
  strategy~ : RedactStrategy = Placeholder,
  syntax~ : SyntaxMode = Auto,
) -> (String, Vault, RedactionMap) {
  get_cached_engine(include_pii).redact_with_map(
    text,
    file~,
    strategy~,
    syntax~,
  )
}

///|
/// High-level all-in-one facade combining MoonLeak's ruleset compiler,
/// multi-stage scanner, reversible AI redaction vault, and multi-format reporter.
pub struct Engine {
  priv scanner : @scanner.Scanner
}

///|
/// Create an `Engine` using the built-in 40+ credential rule catalog
/// (set `include_pii=true` to also detect emails, phones, IDs, and IPv4s).
pub fn Engine::default(
  include_pii~ : Bool = false,
  options~ : @scanner.ScanOptions = @scanner.ScanOptions::default(),
) -> Engine raise @rules.RuleError {
  { scanner: @scanner.Scanner::default(include_pii~, options~), }
}

///|
/// Create an `Engine` from a custom Gitleaks-compatible TOML ruleset string.
pub fn Engine::from_toml(
  toml_content : String,
  options~ : @scanner.ScanOptions = @scanner.ScanOptions::default(),
) -> Engine raise @rules.RuleError {
  let ruleset = @rules.compile_toml(toml_content)
  { scanner: @scanner.Scanner::new(ruleset, options~), }
}

///|
/// Create an `Engine` from a pre-compiled ruleset.
pub fn Engine::from_ruleset(
  ruleset : @rules.CompiledRuleset,
  options~ : @scanner.ScanOptions = @scanner.ScanOptions::default(),
) -> Engine {
  { scanner: @scanner.Scanner::new(ruleset, options~), }
}

///|
/// Number of active detection rules loaded into this engine.
pub fn Engine::rule_count(self : Engine) -> Int32 {
  self.scanner.ruleset().rules.length()
}

///|
/// Return the underlying compiled ruleset metadata.
pub fn Engine::ruleset(self : Engine) -> @rules.CompiledRuleset {
  self.scanner.ruleset()
}

///|
/// Scan raw text and return all verified findings.
pub fn Engine::scan(
  self : Engine,
  content : String,
  file~ : String = "<memory>",
) -> Array[@scanner.Finding] {
  self.scanner.scan(content, file~)
}

///|
/// Scan a Git Unified Diff string (`git diff` / `git diff --cached`),
/// checking only newly added lines with accurate file & line numbers.
pub fn Engine::scan_diff(
  self : Engine,
  diff_text : String,
) -> Array[@scanner.Finding] {
  self.scanner.scan_diff(diff_text)
}

///|
/// Scan `text` and redact all detected findings into a fresh `Vault`.
/// Returns `(redacted_text, vault)` where `vault.restore(redacted_text) == text`
/// under the default `Placeholder` strategy.
pub fn Engine::redact(
  self : Engine,
  text : String,
  file~ : String = "<memory>",
  strategy~ : @vault.RedactStrategy = Placeholder,
) -> (String, @vault.Vault) {
  let findings = self.scanner.scan(text, file~)
  let vault = @vault.Vault::new(strategy~)
  let redacted = vault.redact(text, findings)
  (redacted, vault)
}

///|
/// Scan `text` and redact findings using a fine-grained `RedactPolicy`.
pub fn Engine::redact_with_policy(
  self : Engine,
  text : String,
  policy : @vault.RedactPolicy,
  file~ : String = "<memory>",
) -> (String, @vault.Vault) {
  let findings = self.scanner.scan(text, file~)
  let vault = @vault.Vault::with_policy(policy)
  let redacted = vault.redact(text, findings)
  (redacted, vault)
}

///|
/// Scan `text` and redact findings into an existing `Vault` so consistent
/// placeholders are shared across multiple files or chat turns.
pub fn Engine::redact_with_vault(
  self : Engine,
  text : String,
  vault : @vault.Vault,
  file~ : String = "<memory>",
) -> String {
  let findings = self.scanner.scan(text, file~)
  vault.redact(text, findings)
}

///|
/// Scan `text` and perform syntax-preserving redaction while building a
/// bidirectional `RedactionMap` (UTF-8 / UTF-16 / 1-based line:col coordinate
/// mapping for diagnostic traceability).
pub fn Engine::redact_with_map(
  self : Engine,
  text : String,
  file~ : String = "<memory>",
  strategy~ : @vault.RedactStrategy = Placeholder,
  syntax~ : @sourcemap.SyntaxMode = Plain,
) -> (String, @vault.Vault, @sourcemap.RedactionMap) {
  let findings = self.scanner.scan(text, file~)
  let vault = @vault.Vault::new(strategy~)
  let (redacted, map) = @sourcemap.redact_with_map(
    text,
    findings,
    vault,
    syntax~,
    file~,
  )
  (redacted, vault, map)
}

///|
/// Scan `text` and perform syntax-preserving redaction into an **existing** shared `Vault`
/// while building a per-file bidirectional `RedactionMap`. Ideal for multi-file packagers
/// (e.g. Repomix) and multi-turn AI coding agents (e.g. Maria) that share one session Vault
/// across files/tool calls while preserving per-file coordinate traceability.
pub fn Engine::redact_with_vault_and_map(
  self : Engine,
  text : String,
  vault : Vault,
  file~ : String = "<memory>",
  syntax~ : SyntaxMode = Auto,
) -> (String, RedactionMap) {
  let findings = self.scanner.scan(text, file~)
  @sourcemap.redact_with_map(text, findings, vault, syntax~, file~)
}

///|
/// Minimize and synthesize a zero-residual fault-preserving reproduction sample
/// (Route A) using structured Delta Debugging (`ddmin`), minimal relation-set search,
/// and two-layer privacy residual auditing.
pub fn Engine::minimize_repro(
  self : Engine,
  orig_text : String,
  oracle : (String) -> @repro.OracleResult,
  options~ : @repro.ReproOptions = @repro.ReproOptions::default(),
) -> @repro.ReproReport raise @rules.RuleError {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = self.scanner
  @repro.minimize_and_reproduce(
    orig_text,
    pii_scanner,
    cred_scanner,
    oracle,
    options~,
  )
}

///|
/// Format findings into Text, JSON, or OASIS SARIF 2.1.0.
pub fn Engine::report(
  self : Engine,
  findings : Array[@scanner.Finding],
  format~ : @reporter.ReportFormat = Text,
  color~ : Bool = false,
  redact_secret~ : Bool = true,
) -> String {
  @reporter.format_report(
    findings,
    format,
    color~,
    redact_secret~,
    ruleset=Some(self.scanner.ruleset()),
  )
}
