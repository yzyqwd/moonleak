///|
/// Cached Scanner instances indexed by `(include_pii ? 2 : 0) + (decode_nested ? 1 : 0)`
/// so browser keystroke scanning runs in sub-millisecond latency without recompiling rules.
let scanner_cache : FixedArray[@scanner.Scanner?] = FixedArray::make(4, None)

///|
/// Active StreamRestorer handles and last restored counts for live browser streaming.
let stream_pool : Array[@vault.StreamRestorer?] = []

///|
let stream_counts : Array[Int32] = []

///|
fn get_scanner(include_pii : Bool, decode_nested : Bool) -> @scanner.Scanner? {
  let slot = (if include_pii { 2 } else { 0 }) +
    (if decode_nested { 1 } else { 0 })
  match scanner_cache[slot] {
    Some(s) => Some(s)
    None => {
      let options : @scanner.ScanOptions = {
        ..@scanner.ScanOptions::default(),
        decode_nested,
      }
      let built = Some(@scanner.Scanner::default(include_pii~, options~)) catch {
        _ => None
      }
      scanner_cache[slot] = built
      built
    }
  }
}

///|
fn parse_strategy(s : String) -> @vault.RedactStrategy {
  match s {
    "mask" => Mask
    "partial" => Partial
    _ => Placeholder
  }
}

///|
fn findings_to_json(findings : Array[@scanner.Finding]) -> Json {
  let items : Array[Json] = []
  for f in findings {
    let obj : Map[String, Json] = Map([])
    obj.set("rule_id", Json::string(f.rule_id))
    obj.set("description", Json::string(f.description))
    obj.set("severity", Json::string(f.severity.as_str()))
    obj.set("category", Json::string(f.category.as_str()))
    obj.set("line", Json::number(f.line.to_double()))
    obj.set("column", Json::number(f.column.to_double()))
    obj.set("end_line", Json::number(f.end_line.to_double()))
    obj.set("end_column", Json::number(f.end_column.to_double()))
    obj.set("start_offset", Json::number(f.start_offset.to_double()))
    obj.set("end_offset", Json::number(f.end_offset.to_double()))
    obj.set("masked_secret", Json::string(@vault.partial_mask(f.secret)))
    obj.set("entropy", Json::number(f.entropy))
    obj.set("encoding", Json::string(f.encoding.as_str()))
    obj.set("verification", Json::string(f.verification.as_str()))
    items.push(Json::object(obj))
  }
  Json::array(items)
}

///|
/// Return the MoonLeak WASM core version string.
#export_name("version")
pub fn version() -> String {
  "0.1.0"
}

///|
/// Return active built-in rule count (40 credential rules, or 44 with PII enabled).
#export_name("rule_count")
pub fn rule_count(include_pii : Bool) -> Int32 {
  match get_scanner(include_pii, true) {
    Some(s) => s.ruleset().rules.length()
    None => 0
  }
}

///|
/// Scan raw text and return a JSON payload containing findings with exact UTF-16
/// offsets (matching JavaScript `String.slice` indices) for instant UI highlighting.
#export_name("scan_json")
pub fn scan_json(
  text : String,
  include_pii : Bool,
  decode_nested : Bool,
) -> String {
  let root : Map[String, Json] = Map([])
  match get_scanner(include_pii, decode_nested) {
    Some(s) => {
      let findings = s.scan(text, file="playground.log")
      root.set("ok", Json::boolean(true))
      root.set(
        "rule_count",
        Json::number(s.ruleset().rules.length().to_double()),
      )
      root.set("findings", findings_to_json(findings))
    }
    None => {
      root.set("ok", Json::boolean(false))
      root.set("error", Json::string("Failed to initialize built-in ruleset"))
      root.set("findings", Json::array([]))
    }
  }
  Json::object(root).stringify()
}

///|
/// Scan and redact `text` locally, returning JSON with `redacted`, `vault_json`,
/// `entries_count`, and highlighted `findings`.
#export_name("redact_json")
pub fn redact_json(
  text : String,
  include_pii : Bool,
  decode_nested : Bool,
  strategy : String,
) -> String {
  let root : Map[String, Json] = Map([])
  match get_scanner(include_pii, decode_nested) {
    Some(s) => {
      let findings = s.scan(text, file="playground.log")
      let vault = @vault.Vault::new(strategy=parse_strategy(strategy))
      let redacted = vault.redact(text, findings)
      root.set("ok", Json::boolean(true))
      root.set("redacted", Json::string(redacted))
      root.set("vault_json", Json::string(vault.to_json_string()))
      root.set("entries_count", Json::number(vault.len().to_double()))
      root.set("findings", findings_to_json(findings))
    }
    None => {
      root.set("ok", Json::boolean(false))
      root.set("error", Json::string("Failed to initialize built-in ruleset"))
    }
  }
  Json::object(root).stringify()
}

///|
/// Losslessly restore all `{{MOONLEAK_...}}` placeholders in `text` using a serialized Vault JSON.
#export_name("restore_text")
pub fn restore_text(text : String, vault_json : String) -> String {
  let vault = @vault.Vault::from_json_string(vault_json) catch {
    _ => return text
  }
  vault.restore(text)
}

///|
/// Open a streaming restoration session from serialized `vault_json`.
/// Returns a non-negative session handle, or `-1` on invalid vault JSON.
#export_name("stream_open")
pub fn stream_open(vault_json : String) -> Int32 {
  let vault = @vault.Vault::from_json_string(vault_json) catch {
    _ => return -1
  }
  let restorer = vault.stream_restorer()
  for i = 0; i < stream_pool.length(); i = i + 1 {
    if stream_pool[i] is None {
      stream_pool[i] = Some(restorer)
      stream_counts[i] = 0
      return i
    }
  }
  let id = stream_pool.length()
  stream_pool.push(Some(restorer))
  stream_counts.push(0)
  id
}

///|
/// Push the next LLM output chunk into an open `StreamRestorer` session and
/// immediately return ready restored text.
#export_name("stream_push")
pub fn stream_push(handle : Int32, chunk : String) -> String {
  if handle < 0 || handle >= stream_pool.length() {
    return chunk
  }
  match stream_pool[handle] {
    Some(sr) => {
      let out = sr.push(chunk)
      stream_counts[handle] = sr.restored_count()
      out
    }
    None => chunk
  }
}

///|
/// Finish an open `StreamRestorer` session, flush any buffered tail, and release the handle.
#export_name("stream_finish")
pub fn stream_finish(handle : Int32) -> String {
  if handle < 0 || handle >= stream_pool.length() {
    return ""
  }
  match stream_pool[handle] {
    Some(sr) => {
      let tail = sr.finish()
      stream_counts[handle] = sr.restored_count()
      stream_pool[handle] = None
      tail
    }
    None => ""
  }
}

///|
/// Return the number of placeholders restored in a streaming session (also readable after `stream_finish`).
#export_name("stream_restored_count")
pub fn stream_restored_count(handle : Int32) -> Int32 {
  if handle < 0 || handle >= stream_counts.length() {
    return 0
  }
  stream_counts[handle]
}
