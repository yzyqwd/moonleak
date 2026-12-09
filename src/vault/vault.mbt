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
  priv strategy : RedactStrategy
}

///|
pub fn Vault::new(strategy~ : RedactStrategy = Placeholder) -> Vault {
  {
    entries: [],
    secret_to_placeholder: Map([]),
    placeholder_to_secret: Map([]),
    counters: Map([]),
    strategy,
  }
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
  self.strategy
}

///|
fn normalize_rule_tag(rule_id : String) -> String {
  let buf = StringBuilder()
  for i = 0; i < rule_id.length(); i = i + 1 {
    let cu = rule_id.code_unit_at(i).to_int()
    if cu >= 97 && cu <= 122 {
      buf.write_char((cu - 32).unsafe_to_char())
    } else if (cu >= 65 && cu <= 90) || (cu >= 48 && cu <= 57) {
      buf.write_char(cu.unsafe_to_char())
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
  let buf = StringBuilder()
  for i = a; i < b; i = i + 1 {
    buf.write_char(s.code_unit_at(i).to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
/// Produce a partially masked display preview (e.g. `sk-p****2iO4`).
pub fn partial_mask(secret : String) -> String {
  let n = secret.length()
  if n <= 6 {
    return "****"
  }
  let keep = if n >= 16 { 4 } else { 2 }
  slice_str(secret, 0, keep) + "****" + slice_str(secret, n - keep, n)
}

///|
fn Vault::allocate_replacement(
  self : Vault,
  finding : @scanner.Finding,
) -> String {
  let secret = finding.secret
  match self.strategy {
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
          let next_num = match self.counters.get(tag) {
            Some(c) => c + 1
            None => 1
          }
          self.counters.set(tag, next_num)
          let placeholder = "{{MOONLEAK_" +
            tag +
            "_" +
            next_num.to_string() +
            "}}"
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
  let n = copy.length()
  for i = 1; i < n; i = i + 1 {
    let key = copy[i]
    let mut j = i - 1
    while j >= 0 && copy[j].start_offset > key.start_offset {
      copy[j + 1] = copy[j]
      j = j - 1
    }
    copy[j + 1] = key
  }
  copy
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
    buf.write_string(slice_str(text, cursor, f.start_offset))
    buf.write_string(self.allocate_replacement(f))
    cursor = end
  }
  if cursor < n {
    buf.write_string(slice_str(text, cursor, n))
  }
  buf.to_string()
}

///|
/// Restore all `{{MOONLEAK_...}}` placeholders in `text` back to their original values.
/// Single-pass scanner ensures replacement values containing braces are never re-expanded.
pub fn Vault::restore(self : Vault, text : String) -> String {
  if self.placeholder_to_secret.is_empty() || text.length() == 0 {
    return text
  }
  let buf = StringBuilder()
  let n = text.length()
  let mut i = 0
  while i < n {
    // Look for "{{MOONLEAK_"
    if i + 11 < n &&
      text.code_unit_at(i) == '{' &&
      text.code_unit_at(i + 1) == '{' &&
      slice_str(text, i, i + 11) == "{{MOONLEAK_" {
      let mut end_idx = -1
      let mut j = i + 11
      while j + 1 < n {
        if text.code_unit_at(j) == '}' && text.code_unit_at(j + 1) == '}' {
          end_idx = j + 2
          break
        }
        if text.code_unit_at(j) == '\n' || j - i > 128 {
          break
        }
        j = j + 1
      }
      if end_idx > 0 {
        let token = slice_str(text, i, end_idx)
        match self.placeholder_to_secret.get(token) {
          Some(original) => {
            buf.write_string(original)
            i = end_idx
            continue
          }
          None => ()
        }
      }
    }
    buf.write_char(text.code_unit_at(i).to_int().unsafe_to_char())
    i = i + 1
  }
  buf.to_string()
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
/// Deserialize a `Vault` previously saved with `Vault::to_json_string()`.
pub fn Vault::from_json_string(json_str : String) -> Vault raise VaultError {
  let parsed = @json.parse(json_str[:]) catch {
    err => raise InvalidVaultJson(err.to_string())
  }
  let vault = Vault::new(strategy=Placeholder)
  match parsed {
    Object(root) =>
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
    _ => raise InvalidVaultJson("root must be a JSON object")
  }
  vault
}
