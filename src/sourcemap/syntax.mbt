///|
/// Syntax-preservation mode for redacting structured configs without breaking
/// downstream JSON or YAML parsers.
#derive(Eq, Debug)
pub(all) enum SyntaxMode {
  /// Plain text redaction (exact placeholder / mask replacement without quoting).
  Plain
  /// JSON-aware redaction: preserves string literal quotes, extends escaped `\n` PEM
  /// blocks inside JSON strings, and escapes replacement characters.
  Json
  /// YAML-aware redaction: safely quotes unquoted scalars when replacements start with
  /// YAML flow/alias indicators (`{`, `[`, `*`, etc.) while keeping block scalars clean.
  Yaml
  /// Auto-detect from filename extension (`.json`, `.yaml`, `.yml`) or leading structure.
  Auto
}

///|
pub fn SyntaxMode::as_str(self : SyntaxMode) -> String {
  match self {
    Plain => "plain"
    Json => "json"
    Yaml => "yaml"
    Auto => "auto"
  }
}

///|
pub fn SyntaxMode::from_str(s : String) -> SyntaxMode? {
  match s {
    "plain" | "PLAIN" => Some(Plain)
    "json" | "JSON" => Some(Json)
    "yaml" | "YAML" | "yml" | "YML" => Some(Yaml)
    "auto" | "AUTO" => Some(Auto)
    _ => None
  }
}

///|
fn ascii_lower_syntax(s : String) -> String {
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
/// Resolve `SyntaxMode::Auto` into a concrete `Plain`, `Json`, or `Yaml` mode
/// based on filename extension or lightweight leading-structure sniffing.
pub fn resolve_syntax_mode(
  mode : SyntaxMode,
  file : String,
  text : String,
) -> SyntaxMode {
  match mode {
    Plain | Json | Yaml => mode
    Auto => {
      let low = ascii_lower_syntax(file)
      if low.has_suffix(".json") {
        return Json
      }
      if low.has_suffix(".yaml") || low.has_suffix(".yml") {
        return Yaml
      }
      // Sniff first non-whitespace character
      let n = text.length()
      let mut i = 0
      while i < n {
        let cu = text.code_unit_at(i).to_int()
        if cu == 32 || cu == 9 || cu == 10 || cu == 13 || cu == 0xFEFF {
          i = i + 1
        } else {
          break
        }
      }
      if i >= n {
        return Plain
      }
      let first = text.code_unit_at(i).to_int()
      if first == 123 || first == 91 {
        // '{' or '[' — verify likely JSON via presence of quoted key/string
        if text.contains("\"") {
          return Json
        }
        return Yaml
      }
      // Sniff YAML frontmatter or `key: value` on early lines
      if text[i:].has_prefix("---") {
        return Yaml
      }
      let mut line_start = i
      let mut checked_lines = 0
      while line_start < n && checked_lines < 8 {
        let mut line_end = line_start
        while line_end < n && text.code_unit_at(line_end).to_int() != 10 {
          line_end = line_end + 1
        }
        // Look for `identifier: ` (YAML mapping entry, not URL `://`)
        let mut colon = -1
        for k = line_start; k < line_end; k = k + 1 {
          let cu = text.code_unit_at(k).to_int()
          if cu == 58 {
            // ':'
            let next_ok = k + 1 == line_end ||
              text.code_unit_at(k + 1).to_int() == 32 ||
              text.code_unit_at(k + 1).to_int() == 9 ||
              text.code_unit_at(k + 1).to_int() == 13
            if next_ok && k > line_start {
              colon = k
            }
            break
          }
          if cu == 61 {
            // '=' before ':' looks like .env/INI rather than YAML
            break
          }
        }
        if colon > line_start {
          // Ensure key prefix looks like YAML key (no spaces before first non-ws)
          let mut ks = line_start
          while ks < colon && text.code_unit_at(ks).to_int() == 32 {
            ks = ks + 1
          }
          if ks < colon && text.code_unit_at(ks).to_int() != 35 {
            return Yaml
          }
        }
        line_start = line_end + 1
        checked_lines = checked_lines + 1
      }
      Plain
    }
  }
}

///|
/// Escape a replacement string so it is always valid inside double quotes (JSON & YAML).
fn escape_double_quoted(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp == 34 {
      buf.write_string("\\\"")
    } else if cp == 92 {
      buf.write_string("\\\\")
    } else if cp == 10 {
      buf.write_string("\\n")
    } else if cp == 13 {
      buf.write_string("\\r")
    } else if cp == 9 {
      buf.write_string("\\t")
    } else if cp < 32 {
      buf.write_string("\\u00")
      let hex = "0123456789abcdef"
      buf.write_view(hex[(cp >> 4) & 0xF:((cp >> 4) & 0xF) + 1])
      buf.write_view(hex[cp & 0xF:(cp & 0xF) + 1])
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
/// Scan JSON text and collect all double-quoted string literal spans `(open_quote, after_close_quote)`.
fn scan_json_string_spans(text : String) -> Array[(Int32, Int32)] {
  let spans : Array[(Int32, Int32)] = []
  let n = text.length()
  let mut i = 0
  while i < n {
    if text.code_unit_at(i).to_int() == 34 {
      let start = i
      i = i + 1
      while i < n {
        let cu = text.code_unit_at(i).to_int()
        if cu == 92 {
          // Skip escaped char
          i = i + 2
          continue
        }
        if cu == 34 {
          spans.push((start, i + 1))
          i = i + 1
          break
        }
        i = i + 1
      }
    } else {
      i = i + 1
    }
  }
  spans
}

///|
fn find_enclosing_json_string(
  spans : Array[(Int32, Int32)],
  start : Int32,
  end : Int32,
) -> (Int32, Int32)? {
  for sp in spans {
    let inner_s = sp.0 + 1
    let inner_e = sp.1 - 1
    if start >= sp.0 && start < sp.1 && end > inner_s {
      return Some((inner_s, inner_e))
    }
  }
  None
}

///|
fn find_substring_in_range(
  text : String,
  needle : String,
  start : Int32,
  end : Int32,
) -> Int32 {
  let nlen = needle.length()
  if nlen == 0 || end - start < nlen {
    return -1
  }
  let first = needle.code_unit_at(0)
  for i = start; i <= end - nlen; i = i + 1 {
    if text.code_unit_at(i) != first {
      continue
    }
    let mut ok = true
    for j = 1; j < nlen; j = j + 1 {
      if text.code_unit_at(i + j) != needle.code_unit_at(j) {
        ok = false
        break
      }
    }
    if ok {
      return i
    }
  }
  -1
}

///|
/// Adjust a finding's span and replacement string for JSON syntax preservation.
/// Returns `(adj_start, adj_end, adj_replacement, syntax_wrapped)`.
fn adapt_edit_for_json(
  text : String,
  json_strings : Array[(Int32, Int32)],
  finding : @scanner.Finding,
  start : Int32,
  end : Int32,
  raw_replacement : String,
) -> (Int32, Int32, String, Bool) {
  match find_enclosing_json_string(json_strings, start, end) {
    Some((inner_s, inner_e)) => {
      let mut s = if start < inner_s { inner_s } else { start }
      let mut e = if end > inner_e { inner_e } else { end }
      // Extend escaped `\n` PEM private key blocks inside JSON strings up to END marker
      if finding.category == @rules.PrivateKey {
        let end_marker = find_substring_in_range(text, "-----END ", e, inner_e)
        if end_marker >= 0 {
          let tail_dashes = find_substring_in_range(
            text,
            "-----",
            end_marker + 9,
            inner_e,
          )
          if tail_dashes >= 0 && tail_dashes + 5 <= inner_e {
            e = tail_dashes + 5
          } else {
            e = inner_e
          }
        } else if text[s:e].contains("-----BEGIN ") && inner_e > e {
          // Truncated PEM inside JSON string: redact through end of string content
          e = inner_e
        }
      }
      // Avoid leaving a dangling escape backslash at the start boundary
      if s > inner_s && text.code_unit_at(s - 1).to_int() == 92 {
        let mut bs = 0
        let mut k = s - 1
        while k >= inner_s && text.code_unit_at(k).to_int() == 92 {
          bs = bs + 1
          k = k - 1
        }
        if bs % 2 == 1 {
          s = s - 1
        }
      }
      // Avoid splitting an escape sequence at the end boundary
      if e > s && e < inner_e && text.code_unit_at(e - 1).to_int() == 92 {
        let mut bs = 0
        let mut k = e - 1
        while k >= inner_s && text.code_unit_at(k).to_int() == 92 {
          bs = bs + 1
          k = k - 1
        }
        if bs % 2 == 1 {
          e = e - 1
        }
      }
      if e <= s {
        return (start, end, raw_replacement, false)
      }
      (s, e, escape_double_quoted(raw_replacement), false)
    }
    None =>
      // Unquoted value in JSON (rare): quote so output stays valid JSON
      (start, end, "\"" + escape_double_quoted(raw_replacement) + "\"", true)
  }
}

///|
fn is_yaml_indicator_start(cu : Int32) -> Bool {
  cu == 123 || // '{'
  cu == 125 || // '}'
  cu == 91 || // '['
  cu == 93 || // ']'
  cu == 42 || // '*'
  cu == 38 || // '&'
  cu == 33 || // '!'
  cu == 37 || // '%'
  cu == 64 || // '@'
  cu == 96 || // '`'
  cu == 124 || // '|'
  cu == 62 || // '>'
  cu == 39 || // '\''
  cu == 34 || // '"'
  cu == 44 || // ','
  cu == 35 || // '#'
  cu == 45 || // '-'
  cu == 63 || // '?'
  cu == 58 // ':'
}

///|
fn yaml_replacement_needs_quotes(rep : String) -> Bool {
  if rep.length() == 0 {
    return true
  }
  if is_yaml_indicator_start(rep.code_unit_at(0).to_int()) {
    return true
  }
  rep.contains(": ") || rep.contains(" #") || rep.contains("\n")
}

///|
fn find_line_start(text : String, offset : Int32) -> Int32 {
  let mut i = offset
  while i > 0 && text.code_unit_at(i - 1).to_int() != 10 {
    i = i - 1
  }
  i
}

///|
fn find_line_end(text : String, offset : Int32) -> Int32 {
  let n = text.length()
  let mut i = offset
  while i < n && text.code_unit_at(i).to_int() != 10 {
    i = i + 1
  }
  if i > offset && text.code_unit_at(i - 1).to_int() == 13 {
    i - 1
  } else {
    i
  }
}

///|
fn line_indent(text : String, line_start : Int32, line_end : Int32) -> Int32 {
  let mut k = line_start
  while k < line_end && text.code_unit_at(k).to_int() == 32 {
    k = k + 1
  }
  k - line_start
}

///|
/// Check whether `line_start` sits inside a YAML block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`).
fn is_inside_yaml_block_scalar(text : String, line_start : Int32) -> Bool {
  let cur_end = find_line_end(text, line_start)
  let cur_indent = line_indent(text, line_start, cur_end)
  if cur_indent == 0 || line_start == 0 {
    return false
  }
  // Walk backwards over preceding non-empty lines until finding one with strictly smaller indent
  let mut pos = line_start - 1
  while pos > 0 {
    // Skip '\n'
    let prev_start = find_line_start(text, pos)
    let prev_end = find_line_end(text, prev_start)
    let mut non_ws_end = prev_end
    while non_ws_end > prev_start &&
          (
            text.code_unit_at(non_ws_end - 1).to_int() == 32 ||
            text.code_unit_at(non_ws_end - 1).to_int() == 9
          ) {
      non_ws_end = non_ws_end - 1
    }
    let ind = line_indent(text, prev_start, prev_end)
    if non_ws_end > prev_start + ind &&
      text.code_unit_at(prev_start + ind).to_int() != 35 {
      if ind < cur_indent {
        // Inspect the trimmed tail (ignoring inline `# comment`) for block scalar indicator `|` or `>`
        let line_str = text[prev_start:non_ws_end].to_owned()
        let trimmed = line_str.trim().to_owned()
        let last_ch = if trimmed.length() > 0 {
          trimmed.code_unit_at(trimmed.length() - 1).to_int()
        } else {
          0
        }
        if last_ch == 124 || last_ch == 62 {
          return true
        }
        if (last_ch == 45 || last_ch == 43) && trimmed.length() >= 2 {
          let prev_ch = trimmed.code_unit_at(trimmed.length() - 2).to_int()
          if prev_ch == 124 || prev_ch == 62 {
            return true
          }
        }
        return false
      }
    }
    if prev_start == 0 {
      break
    }
    pos = prev_start - 1
  }
  false
}

///|
/// Inspect quote state and flow depth on the line prefix `text[line_start:offset]`.
/// Returns `(quote_char: 0 | 34 | 39, in_flow: Bool, at_scalar_start: Bool)`.
fn inspect_yaml_prefix_context(
  text : String,
  line_start : Int32,
  offset : Int32,
) -> (Int32, Bool, Bool) {
  let mut quote = 0 // 0 = unquoted, 34 = '"', 39 = '\''
  let mut flow_depth = 0
  let mut i = line_start
  while i < offset {
    let cu = text.code_unit_at(i).to_int()
    if quote == 34 {
      if cu == 92 {
        i = i + 2
        continue
      }
      if cu == 34 {
        quote = 0
      }
    } else if quote == 39 {
      if cu == 39 {
        if i + 1 < offset && text.code_unit_at(i + 1).to_int() == 39 {
          i = i + 2
          continue
        }
        quote = 0
      }
    } else if cu == 34 || cu == 39 {
      quote = cu
    } else if cu == 123 || cu == 91 {
      flow_depth = flow_depth + 1
    } else if cu == 125 || cu == 93 {
      if flow_depth > 0 {
        flow_depth = flow_depth - 1
      }
    }
    i = i + 1
  }
  // Check whether `offset` begins an unquoted scalar right after `:`, `-`, `,`, `{`, `[` or line indent
  let mut p = offset
  while p > line_start &&
        (
          text.code_unit_at(p - 1).to_int() == 32 ||
          text.code_unit_at(p - 1).to_int() == 9
        ) {
    p = p - 1
  }
  let at_scalar_start = if p == line_start {
    true
  } else {
    let prev = text.code_unit_at(p - 1).to_int()
    prev == 58 || prev == 45 || prev == 44 || prev == 123 || prev == 91
  }
  (quote, flow_depth > 0, at_scalar_start)
}

///|
fn escape_single_quoted_yaml(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    if ch == '\'' {
      buf.write_string("''")
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
/// Adjust a finding's span and replacement string for YAML syntax preservation.
/// Returns `(adj_start, adj_end, adj_replacement, syntax_wrapped)`.
fn adapt_edit_for_yaml(
  text : String,
  start : Int32,
  end : Int32,
  raw_replacement : String,
) -> (Int32, Int32, String, Bool) {
  let line_start = find_line_start(text, start)
  if is_inside_yaml_block_scalar(text, line_start) {
    // Inside `key: |` or `key: >` block scalar: placeholders are valid verbatim without quotes
    return (start, end, raw_replacement, false)
  }
  let (quote, in_flow, at_scalar_start) = inspect_yaml_prefix_context(
    text, line_start, start,
  )
  if quote == 34 {
    return (start, end, escape_double_quoted(raw_replacement), false)
  }
  if quote == 39 {
    return (start, end, escape_single_quoted_yaml(raw_replacement), false)
  }
  // Unquoted YAML scalar
  let line_end = find_line_end(text, end)
  // Check whether trailing characters on the same line belong to the same unquoted scalar
  let mut trailing_scalar = false
  if end < line_end {
    let next_cu = text.code_unit_at(end).to_int()
    if in_flow {
      trailing_scalar = next_cu != 44 &&
        next_cu != 125 &&
        next_cu != 93 &&
        next_cu != 32 &&
        next_cu != 9
    } else {
      trailing_scalar = next_cu != 32 && next_cu != 9 && next_cu != 35
    }
  }
  if at_scalar_start &&
    !trailing_scalar &&
    yaml_replacement_needs_quotes(raw_replacement) {
    return (
      start,
      end,
      "\"" + escape_double_quoted(raw_replacement) + "\"",
      true,
    )
  }
  if in_flow && at_scalar_start && !trailing_scalar {
    return (
      start,
      end,
      "\"" + escape_double_quoted(raw_replacement) + "\"",
      true,
    )
  }
  (start, end, raw_replacement, false)
}
