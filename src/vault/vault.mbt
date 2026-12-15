///|
/// Redaction policy controlling how detected secrets are replaced.
#derive(Eq, Debug)
pub(all) enum RedactStrategy {
  /// Reversible semantic placeholder, e.g. `{{MOONLEAK_OPENAI_API_KEY_1}}`.
  Placeholder
  /// Irreversible opaque mask, e.g. `[REDACTED:openai-api-key]`.
  Mask
  /// Partial mask keeping prefix/suffix hints, e.g. `sk-p****2iO4`.
  Partial
}

///|
/// Per-rule and per-category redaction policy (`by_rule > by_category > default_strategy`).
#derive(Eq, Debug)
pub(all) struct RedactPolicy {
  default_strategy : RedactStrategy
  by_category : Map[@rules.RuleCategory, RedactStrategy]
  by_rule : Map[String, RedactStrategy]
}

///|
pub fn RedactPolicy::default(
  strategy~ : RedactStrategy = Placeholder,
) -> RedactPolicy {
  { default_strategy: strategy, by_category: Map([]), by_rule: Map([]), }
}

///|
pub fn RedactPolicy::resolve(
  self : RedactPolicy,
  rule_id : String,
  category : @rules.RuleCategory,
) -> RedactStrategy {
  match self.by_rule.get(rule_id) {
    Some(s) => s
    None =>
      match self.by_category.get(category) {
        Some(s) => s
        None => self.default_strategy
      }
  }
}

///|
/// A single secret-to-placeholder mapping stored inside a `Vault`.
#derive(Eq, Debug)
pub(all) struct VaultEntry {
  placeholder : String
  original : String
  rule_id : String
  category : @rules.RuleCategory
  mut occurrences : Int32
}

///|
/// Errors returned when deserializing a serialized vault snapshot.
#derive(Debug)
pub suberror VaultError {
  InvalidVaultJson(String)
}

///|
pub fn VaultError::message(self : VaultError) -> String {
  match self {
    InvalidVaultJson(msg) => "Invalid vault JSON: " + msg
  }
}

///|
/// Reversible AI privacy redaction vault.
/// Maps secrets to deterministic semantic placeholders before sending text
/// to an LLM, and restores them losslessly on the LLM's reply.
pub struct Vault {
  priv entries : Array[VaultEntry]
  priv secret_to_placeholder : Map[String, String]
  priv placeholder_to_secret : Map[String, String]
  priv counters : Map[String, Int32]
  priv policy : RedactPolicy
  priv mut source_orig_digest : String
  priv mut source_view_digest : String
}

///|
pub fn Vault::new(strategy~ : RedactStrategy = Placeholder) -> Vault {
  Vault::with_policy(RedactPolicy::default(strategy~))
}

///|
/// Create a `Vault` with fine-grained per-rule / per-category redaction policies.
pub fn Vault::with_policy(policy : RedactPolicy) -> Vault {
  {
    entries: [],
    secret_to_placeholder: Map([]),
    placeholder_to_secret: Map([]),
    counters: Map([]),
    policy,
    source_orig_digest: "",
    source_view_digest: "",
  }
}

///|
/// Bind SHA-256 digests of the original and redacted documents that produced this vault
/// (zero raw secrets) so CLI `restore --delete-vault` can detect wrong-vault mismatches.
pub fn Vault::bind_snapshot_digests(
  self : Vault,
  orig_digest : String,
  view_digest : String,
) -> Unit {
  self.source_orig_digest = orig_digest
  self.source_view_digest = view_digest
}

///|
pub fn Vault::source_orig_digest(self : Vault) -> String {
  self.source_orig_digest
}

///|
pub fn Vault::source_view_digest(self : Vault) -> String {
  self.source_view_digest
}

///|
fn vault_str_to_utf8_bytes(s : String) -> Bytes {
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
fn vault_sha256_hex(s : String) -> String {
  let digest = @crypto.sha256(vault_str_to_utf8_bytes(s))
  @crypto.bytes_to_hex_string(digest)
}

///|
/// Compute a deterministic SHA-256 fingerprint of this vault's `(placeholder, sha256(original))`
/// bindings without exposing any raw secrets. Used by `RedactionMap` to reject wrong vaults
/// even when two unrelated vaults happen to share identical placeholder names (`..._1`).
pub fn Vault::fingerprint(self : Vault) -> String {
  let pairs : Array[String] = []
  for entry in self.entries {
    pairs.push(entry.placeholder + ":" + vault_sha256_hex(entry.original))
  }
  pairs.sort()
  let buf = StringBuilder()
  for p in pairs {
    buf.write_string(p)
    buf.write_char('\n')
  }
  vault_sha256_hex(buf.to_string())
}

///|
/// Compute a deterministic SHA-256 fingerprint over ONLY the requested `placeholders`
/// subset (deduplicated and sorted). Returns `None` if any requested placeholder does
/// not exist in this vault.
///
/// This allows a multi-file shared session `Vault` to accumulate new entries from later
/// files without invalidating earlier `RedactionMap`s, while still cryptographically
/// rejecting wrong vaults whose colliding placeholder names map to different secrets.
/// When `placeholders` equals the full entry set of a single-file vault, this produces
/// the exact same digest as `Vault::fingerprint()`.
pub fn Vault::fingerprint_for(
  self : Vault,
  placeholders : Array[String],
) -> String? {
  if placeholders.length() == 0 {
    return Some(vault_sha256_hex(""))
  }
  let unique : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  for ph in placeholders {
    if !seen.contains(ph) {
      seen.set(ph, true)
      unique.push(ph)
    }
  }
  unique.sort()
  let buf = StringBuilder()
  for ph in unique {
    match self.placeholder_to_secret.get(ph) {
      Some(secret) => {
        buf.write_string(ph)
        buf.write_char(':')
        buf.write_string(vault_sha256_hex(secret))
        buf.write_char('\n')
      }
      None => return None
    }
  }
  Some(vault_sha256_hex(buf.to_string()))
}

///|
pub fn Vault::len(self : Vault) -> Int32 {
  self.entries.length()
}

///|
pub fn Vault::is_empty(self : Vault) -> Bool {
  self.entries.length() == 0
}

///|
pub fn Vault::entries(self : Vault) -> Array[VaultEntry] {
  self.entries.copy()
}

///|
pub fn Vault::strategy(self : Vault) -> RedactStrategy {
  self.policy.default_strategy
}

///|
pub fn Vault::policy(self : Vault) -> RedactPolicy {
  self.policy
}

///|
fn normalize_rule_tag(rule_id : String) -> String {
  let buf = StringBuilder()
  for ch in rule_id {
    let cp = ch.to_int()
    if cp >= 97 && cp <= 122 {
      buf.write_char((cp - 32).unsafe_to_char())
    } else if (cp >= 65 && cp <= 90) || (cp >= 48 && cp <= 57) {
      buf.write_char(ch)
    } else {
      buf.write_char('_')
    }
  }
  buf.to_string()
}

///|
fn slice_str(s : String, start : Int32, end : Int32) -> String {
  let a = if start < 0 { 0 } else { start }
  let b = if end > s.length() { s.length() } else { end }
  if a >= b {
    return ""
  }
  s[a:b].to_owned()
}

///|
/// Produce a partially masked display preview (e.g. `sk-p****2iO4`),
/// operating on Unicode scalar values so surrogate pairs are never split.
pub fn partial_mask(secret : String) -> String {
  let chars : Array[Char] = []
  for ch in secret {
    chars.push(ch)
  }
  let n = chars.length()
  if n <= 6 {
    return "****"
  }
  let keep = if n >= 16 { 4 } else { 2 }
  let buf = StringBuilder()
  for i = 0; i < keep; i = i + 1 {
    buf.write_char(chars[i])
  }
  buf.write_string("****")
  for i = n - keep; i < n; i = i + 1 {
    buf.write_char(chars[i])
  }
  buf.to_string()
}

///|
fn is_inline_ws_cu(cu : Int32) -> Bool {
  cu == 32 || cu == 9
}

///|
fn ascii_upper_cu(cu : Int32) -> Int32 {
  if cu >= 97 && cu <= 122 {
    cu - 32
  } else {
    cu
  }
}

///|
fn is_placeholder_body_cu(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 95 ||
  cu == 45
}

///|
let placeholder_head : String = "MOONLEAK_"

///|
/// Result of inspecting a potential `{{MOONLEAK_...}}` token starting at a `{`.
/// Shared between `Vault::restore` and `StreamRestorer` to guarantee exact
/// chunk-boundary equivalence under optional inner whitespace & case drift.
priv enum PlaceholderMatch {
  Complete(Int32, String)
  PartialPrefix
  Invalid
}

///|
fn classify_placeholder_at(s : String, start : Int32) -> PlaceholderMatch {
  let n = s.length()
  if start >= n || s.code_unit_at(start) != '{' {
    return Invalid
  }
  if start + 1 >= n {
    return PartialPrefix
  }
  if s.code_unit_at(start + 1) != '{' {
    return Invalid
  }
  let mut p = start + 2
  let mut lead_ws = 0
  while p < n && is_inline_ws_cu(s.code_unit_at(p).to_int()) && lead_ws < 16 {
    p = p + 1
    lead_ws = lead_ws + 1
  }
  if p >= n {
    return PartialPrefix
  }
  for k = 0; k < 9; k = k + 1 {
    if p >= n {
      return PartialPrefix
    }
    if ascii_upper_cu(s.code_unit_at(p).to_int()) !=
      placeholder_head.code_unit_at(k).to_int() {
      return Invalid
    }
    p = p + 1
  }
  let body_start = p
  while p < n &&
        is_placeholder_body_cu(s.code_unit_at(p).to_int()) &&
        p - body_start <= 128 {
    p = p + 1
  }
  if p - body_start > 128 {
    return Invalid
  }
  if p >= n {
    return PartialPrefix
  }
  if p == body_start {
    return Invalid
  }
  let body_end = p
  let mut trail_ws = 0
  while p < n && is_inline_ws_cu(s.code_unit_at(p).to_int()) && trail_ws < 16 {
    p = p + 1
    trail_ws = trail_ws + 1
  }
  if p >= n {
    return PartialPrefix
  }
  if s.code_unit_at(p) != '}' {
    return Invalid
  }
  if p + 1 >= n {
    return PartialPrefix
  }
  if s.code_unit_at(p + 1) != '}' {
    return Invalid
  }
  let canonical = StringBuilder()
  canonical.write_string("{{MOONLEAK_")
  for k = body_start; k < body_end; k = k + 1 {
    canonical.write_char(
      ascii_upper_cu(s.code_unit_at(k).to_int()).unsafe_to_char(),
    )
  }
  canonical.write_string("}}")
  Complete(p + 2, canonical.to_string())
}

///|
/// Scan `text` for any pre-existing `{{MOONLEAK_...}}` token spans so newly
/// allocated placeholders never collide with literal text and repeated `redact`
/// calls remain idempotent.
fn collect_existing_tokens(
  text : String,
) -> (Map[String, Bool], Array[(Int32, Int32)]) {
  let tokens : Map[String, Bool] = Map([])
  let spans : Array[(Int32, Int32)] = []
  let n = text.length()
  let mut i = 0
  while i < n {
    if text.code_unit_at(i) == '{' {
      match classify_placeholder_at(text, i) {
        Complete(end_idx, canonical) => {
          tokens.set(text[i:end_idx].to_owned(), true)
          tokens.set(canonical, true)
          spans.push((i, end_idx))
          i = end_idx
          continue
        }
        PartialPrefix | Invalid => ()
      }
    }
    i = i + 1
  }
  (tokens, spans)
}

///|
fn overlaps_any_span(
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
fn Vault::allocate_replacement(
  self : Vault,
  finding : @scanner.Finding,
  reserved_tokens : Map[String, Bool],
) -> String {
  let secret = finding.secret
  let strategy = self.policy.resolve(finding.rule_id, finding.category)
  match strategy {
    Mask => "[REDACTED:" + finding.rule_id + "]"
    Partial => partial_mask(secret)
    Placeholder =>
      match self.secret_to_placeholder.get(secret) {
        Some(existing) => {
          for entry in self.entries {
            if entry.placeholder == existing {
              entry.occurrences = entry.occurrences + 1
              break
            }
          }
          existing
        }
        None => {
          let tag = normalize_rule_tag(finding.rule_id)
          let mut next_num = match self.counters.get(tag) {
            Some(c) => c + 1
            None => 1
          }
          let mut placeholder = "{{MOONLEAK_" +
            tag +
            "_" +
            next_num.to_string() +
            "}}"
          while reserved_tokens.contains(placeholder) ||
                self.placeholder_to_secret.contains(placeholder) {
            next_num = next_num + 1
            placeholder = "{{MOONLEAK_" +
              tag +
              "_" +
              next_num.to_string() +
              "}}"
          }
          self.counters.set(tag, next_num)
          self.secret_to_placeholder.set(secret, placeholder)
          self.placeholder_to_secret.set(placeholder, secret)
          self.entries.push({
            placeholder,
            original: secret,
            rule_id: finding.rule_id,
            category: finding.category,
            occurrences: 1,
          })
          placeholder
        }
      }
  }
}

///|
fn sort_by_start(findings : Array[@scanner.Finding]) -> Array[@scanner.Finding] {
  let copy = findings.copy()
  copy.sort_by(fn(a, b) { a.start_offset - b.start_offset })
  copy
}

///|
/// Public wrapper exposing pre-existing placeholder spans for syntax-aware
/// redaction & source-map builders.
pub fn collect_reserved_placeholders(
  text : String,
) -> (Map[String, Bool], Array[(Int32, Int32)]) {
  collect_existing_tokens(text)
}

///|
/// Allocate (or reuse) a replacement token for `finding` under this vault's policy
/// while avoiding any pre-existing placeholder collisions in `reserved_tokens`.
pub fn Vault::allocate_for_finding(
  self : Vault,
  finding : @scanner.Finding,
  reserved_tokens : Map[String, Bool],
) -> String {
  self.allocate_replacement(finding, reserved_tokens)
}

///|
/// Redact all `findings` in `text`, recording mappings in `self` for reversible restore.
pub fn Vault::redact(
  self : Vault,
  text : String,
  findings : Array[@scanner.Finding],
) -> String {
  if findings.length() == 0 || text.length() == 0 {
    return text
  }
  let (reserved_tokens, existing_spans) = collect_existing_tokens(text)
  let ordered = sort_by_start(findings)
  let buf = StringBuilder()
  let mut cursor = 0
  let n = text.length()
  for f in ordered {
    if f.start_offset < cursor || f.start_offset >= n {
      continue
    }
    let end = if f.end_offset > n { n } else { f.end_offset }
    if end <= f.start_offset {
      continue
    }
    if existing_spans.length() > 0 &&
      overlaps_any_span(f.start_offset, end, existing_spans) {
      continue
    }
    if f.start_offset > cursor {
      buf.write_view(text[cursor:f.start_offset])
    }
    buf.write_string(self.allocate_replacement(f, reserved_tokens))
    cursor = end
  }
  if cursor < n {
    buf.write_view(text[cursor:n])
  }
  buf.to_string()
}

///|
/// Restore all `{{MOONLEAK_...}}` placeholders in `text` back to their original values
/// and return `(restored_text, replaced_count)`.
/// Tolerates benign LLM formatting drift (inner spaces/tabs and ASCII case changes such as
/// `{{ moonleak_key_1 }}`), while staying strictly Fail-Open for unknown or corrupted IDs.
/// Single-pass scanner ensures replacement values containing braces are never re-expanded
/// and UTF-16 surrogate pairs (e.g. Emoji) are preserved losslessly.
pub fn Vault::restore_with_stats(
  self : Vault,
  text : String,
) -> (String, Int32) {
  if self.placeholder_to_secret.is_empty() || text.length() == 0 {
    return (text, 0)
  }
  let buf = StringBuilder()
  let n = text.length()
  let mut i = 0
  let mut seg_start = 0
  let mut replaced_count = 0
  while i < n {
    if text.code_unit_at(i) == '{' {
      match classify_placeholder_at(text, i) {
        Complete(end_idx, canonical) =>
          match self.placeholder_to_secret.get(canonical) {
            Some(original) => {
              if i > seg_start {
                buf.write_view(text[seg_start:i])
              }
              buf.write_string(original)
              replaced_count = replaced_count + 1
              i = end_idx
              seg_start = end_idx
              continue
            }
            None => {
              i = end_idx
              continue
            }
          }
        PartialPrefix | Invalid => ()
      }
    }
    i = i + 1
  }
  if seg_start == 0 {
    return (text, 0)
  }
  if seg_start < n {
    buf.write_view(text[seg_start:n])
  }
  (buf.to_string(), replaced_count)
}

///|
/// Restore all `{{MOONLEAK_...}}` placeholders in `text` back to their original values.
pub fn Vault::restore(self : Vault, text : String) -> String {
  self.restore_with_stats(text).0
}

///|
fn has_trailing_placeholder_index(token : String) -> Bool {
  let n = token.length()
  let mut p = n
  while p > 0 {
    let cu = token.code_unit_at(p - 1).to_int()
    if cu >= 48 && cu <= 57 {
      p = p - 1
    } else {
      break
    }
  }
  // Require at least one trailing digit preceded by `_` (e.g. `MOONLEAK_KEY_1`),
  // so ordinary identifiers like `MOONLEAK_VAULT_KEY` are never false-flagged.
  p < n && p > 9 && token.code_unit_at(p - 1).to_int() == 95
}

///|
/// Detect any remaining `MOONLEAK_...` placeholder-like tokens after restoration
/// (e.g. unknown IDs, corrupted suffixes like `_l`, or stripped-brace tokens like
/// `MOONLEAK_KEY_1`) while avoiding false positives on ordinary environment variable
/// names such as `MOONLEAK_VAULT_KEY`.
pub fn find_unrestored_placeholders(text : String) -> Array[String] {
  let found : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  let n = text.length()
  let mut i = 0
  while i < n {
    if text.code_unit_at(i) == '{' {
      match classify_placeholder_at(text, i) {
        Complete(end_idx, _) => {
          let raw = text[i:end_idx].to_owned()
          if !seen.contains(raw) {
            seen.set(raw, true)
            found.push(raw)
          }
          i = end_idx
          continue
        }
        PartialPrefix | Invalid => ()
      }
    }
    // Also detect bare `MOONLEAK_<TAG>_<DIGITS>` tokens (e.g. when an LLM stripped `{{` / `}}`)
    if i + 9 < n &&
      ascii_upper_cu(text.code_unit_at(i).to_int()) == 77 &&
      (i == 0 || !is_placeholder_body_cu(text.code_unit_at(i - 1).to_int())) {
      let mut head_ok = true
      for k = 0; k < 9; k = k + 1 {
        if ascii_upper_cu(text.code_unit_at(i + k).to_int()) !=
          placeholder_head.code_unit_at(k).to_int() {
          head_ok = false
          break
        }
      }
      if head_ok {
        let mut p = i + 9
        while p < n &&
              is_placeholder_body_cu(text.code_unit_at(p).to_int()) &&
              p - i < 140 {
          p = p + 1
        }
        if p > i + 9 {
          let raw = text[i:p].to_owned()
          if has_trailing_placeholder_index(raw) && !seen.contains(raw) {
            seen.set(raw, true)
            found.push(raw)
          }
          i = p
          continue
        }
      }
    }
    i = i + 1
  }
  found
}

///|
/// Serialize the vault mappings to formatted JSON for CLI `--vault` persistence.
pub fn Vault::to_json_string(self : Vault) -> String {
  let items : Array[Json] = []
  for entry in self.entries {
    let obj : Map[String, Json] = Map([])
    obj.set("placeholder", Json::string(entry.placeholder))
    obj.set("original", Json::string(entry.original))
    obj.set("rule_id", Json::string(entry.rule_id))
    obj.set("category", Json::string(entry.category.as_str()))
    obj.set("occurrences", Json::number(entry.occurrences.to_double()))
    items.push(Json::object(obj))
  }
  let root : Map[String, Json] = Map([])
  root.set("version", Json::string("1"))
  if self.source_orig_digest.length() > 0 {
    root.set("orig_digest", Json::string(self.source_orig_digest))
  }
  if self.source_view_digest.length() > 0 {
    root.set("view_digest", Json::string(self.source_view_digest))
  }
  root.set("entries", Json::array(items))
  Json::object(root).stringify(indent=2)
}

///|
fn category_from_str(s : String) -> @rules.RuleCategory {
  match s {
    "cloud" => Cloud
    "ai" => Ai
    "vcs" => Vcs
    "database" => Database
    "payment" => Payment
    "auth" => Auth
    "private-key" => PrivateKey
    "messaging" => Messaging
    "pii" => Pii
    _ => Generic
  }
}

///|
/// Parse `{{MOONLEAK_<TAG>_<N>}}` to recover `(tag, counter)` on deserialization.
fn parse_placeholder_counter(placeholder : String) -> (String, Int32)? {
  if !placeholder.has_prefix("{{MOONLEAK_") || !placeholder.has_suffix("}}") {
    return None
  }
  let inner = slice_str(placeholder, 11, placeholder.length() - 2)
  let mut last_us = -1
  for i = inner.length() - 1; i >= 0; i = i - 1 {
    if inner.code_unit_at(i) == '_' {
      last_us = i
      break
    }
  }
  if last_us <= 0 || last_us + 1 >= inner.length() {
    return None
  }
  let tag = slice_str(inner, 0, last_us)
  let mut num = 0
  for i = last_us + 1; i < inner.length(); i = i + 1 {
    let cu = inner.code_unit_at(i).to_int()
    if cu < 48 || cu > 57 {
      return None
    }
    num = num * 10 + (cu - 48)
  }
  Some((tag, num))
}

///|
/// Deserialize a `Vault` previously saved with `Vault::to_json_string()`,
/// restoring per-tag counters so subsequent redactions continue monotonically.
pub fn Vault::from_json_string(json_str : String) -> Vault raise VaultError {
  let parsed = @json.parse(json_str[:]) catch {
    err => raise InvalidVaultJson(err.to_string())
  }
  let vault = Vault::new(strategy=Placeholder)
  match parsed {
    Object(root) => {
      match root.get("orig_digest") {
        Some(String(s)) => vault.source_orig_digest = s
        _ => ()
      }
      match root.get("view_digest") {
        Some(String(s)) => vault.source_view_digest = s
        _ => ()
      }
      match root.get("entries") {
        Some(Array(arr)) =>
          for item in arr {
            match item {
              Object(m) => {
                let placeholder = match m.get("placeholder") {
                  Some(String(s)) => s
                  _ => raise InvalidVaultJson("missing string `placeholder`")
                }
                let original = match m.get("original") {
                  Some(String(s)) => s
                  _ => raise InvalidVaultJson("missing string `original`")
                }
                let rule_id = match m.get("rule_id") {
                  Some(String(s)) => s
                  _ => "unknown"
                }
                let category = match m.get("category") {
                  Some(String(s)) => category_from_str(s)
                  _ => Generic
                }
                let occurrences = match m.get("occurrences") {
                  Some(Number(n, ..)) => n.to_int()
                  _ => 1
                }
                vault.secret_to_placeholder.set(original, placeholder)
                vault.placeholder_to_secret.set(placeholder, original)
                match parse_placeholder_counter(placeholder) {
                  Some((tag, num)) => {
                    let prev = match vault.counters.get(tag) {
                      Some(c) => c
                      None => 0
                    }
                    if num > prev {
                      vault.counters.set(tag, num)
                    }
                  }
                  None => ()
                }
                vault.entries.push({
                  placeholder,
                  original,
                  rule_id,
                  category,
                  occurrences,
                })
              }
              _ => raise InvalidVaultJson("vault entry must be a JSON object")
            }
          }
        _ => raise InvalidVaultJson("missing `entries` array")
      }
    }
    _ => raise InvalidVaultJson("root must be a JSON object")
  }
  vault
}
