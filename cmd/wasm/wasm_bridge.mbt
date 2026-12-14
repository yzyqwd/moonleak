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
fn parse_syntax_mode(s : String) -> @sourcemap.SyntaxMode {
  match @sourcemap.SyntaxMode::from_str(s) {
    Some(m) => m
    None => Plain
  }
}

///|
fn parse_encoding(s : String) -> @sourcemap.Encoding {
  match @sourcemap.Encoding::from_str(s) {
    Some(e) => e
    None => Utf16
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

///|
/// Scan and redact `text` with optional JSON/YAML syntax preservation and a
/// bidirectional UTF-8 / UTF-16 `RedactionMap` (zero raw secrets in map JSON).
#export_name("redact_with_map_json")
pub fn redact_with_map_json(
  text : String,
  include_pii : Bool,
  decode_nested : Bool,
  strategy : String,
  syntax_mode : String,
) -> String {
  let root : Map[String, Json] = Map([])
  match get_scanner(include_pii, decode_nested) {
    Some(s) => {
      let findings = s.scan(text, file="playground.log")
      let vault = @vault.Vault::new(strategy=parse_strategy(strategy))
      let requested_syntax = parse_syntax_mode(syntax_mode)
      let (redacted, rmap) = @sourcemap.redact_with_map(
        text,
        findings,
        vault,
        syntax=requested_syntax,
        file="playground.log",
      )
      root.set("ok", Json::boolean(true))
      root.set("redacted", Json::string(redacted))
      root.set("vault_json", Json::string(vault.to_json_string()))
      root.set("map_json", Json::string(rmap.to_json_string()))
      root.set("syntax_mode", Json::string(rmap.syntax_mode.as_str()))
      root.set("entries_count", Json::number(vault.len().to_double()))
      root.set("segments_count", Json::number(rmap.segment_count().to_double()))
      root.set(
        "replaced_count",
        Json::number(rmap.replaced_count().to_double()),
      )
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
/// Map a redacted-view offset span `[start_off, end_off)` back to original coordinates
/// with SHA-256 snapshot digest and UTF-16/UTF-8 char-boundary validation.
#export_name("locate_view_span_json")
pub fn locate_view_span_json(
  map_json : String,
  start_off : Int32,
  end_off : Int32,
  encoding : String,
  view_text : String,
) -> String {
  let rmap = @sourcemap.RedactionMap::from_json_string(map_json) catch {
    err => {
      let obj : Map[String, Json] = Map([])
      obj.set("status", Json::string("error"))
      obj.set("reason", Json::string(err.message()))
      return Json::object(obj).stringify()
    }
  }
  let enc = parse_encoding(encoding)
  let vt : String? = if view_text.length() > 0 { Some(view_text) } else { None }
  rmap
  .locate_view_span(start_off, end_off, encoding=enc, view_text=vt)
  .to_json()
  .stringify()
}

///|
/// Map a 1-based `(start_line, start_col) .. (end_line, end_col)` diagnostic span
/// on the redacted view back to original coordinates.
#export_name("locate_view_line_col_json")
pub fn locate_view_line_col_json(
  map_json : String,
  start_line : Int32,
  start_col : Int32,
  end_line : Int32,
  end_col : Int32,
  encoding : String,
  view_text : String,
) -> String {
  let rmap = @sourcemap.RedactionMap::from_json_string(map_json) catch {
    err => {
      let obj : Map[String, Json] = Map([])
      obj.set("status", Json::string("error"))
      obj.set("reason", Json::string(err.message()))
      return Json::object(obj).stringify()
    }
  }
  let enc = parse_encoding(encoding)
  let vt : String? = if view_text.length() > 0 { Some(view_text) } else { None }
  rmap
  .locate_view_line_col(
    start_line,
    start_col,
    end_line,
    end_col,
    encoding=enc,
    view_text=vt,
  )
  .to_json()
  .stringify()
}

///|
/// Syntax-aware lossless restoration using both `map_json` (to strip syntax-added quotes)
/// and `vault_json`. Falls back cleanly to standard `vault.restore(text)`.
#export_name("restore_with_map_text")
pub fn restore_with_map_text(
  text : String,
  map_json : String,
  vault_json : String,
) -> String {
  let vault = @vault.Vault::from_json_string(vault_json) catch {
    _ => return text
  }
  if map_json.length() == 0 {
    return vault.restore(text)
  }
  let rmap = @sourcemap.RedactionMap::from_json_string(map_json) catch {
    _ => return vault.restore(text)
  }
  rmap.restore(text, vault)
}
