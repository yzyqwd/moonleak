///|
/// Return the current MoonLeak library version.
pub fn version() -> String {
  "0.1.0"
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
