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
/// Strip a trailing YAML inline comment (` #...` outside quotes) and trailing spaces.
fn strip_yaml_inline_comment(line : String) -> String {
  let n = line.length()
  let mut quote = 0
  let mut cut = n
  let mut i = 0
  while i < n {
    let cu = line.code_unit_at(i).to_int()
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
        if i + 1 < n && line.code_unit_at(i + 1).to_int() == 39 {
          i = i + 2
          continue
        }
        quote = 0
      }
    } else if cu == 34 || cu == 39 {
      quote = cu
    } else if cu == 35 {
      if i == 0 ||
        line.code_unit_at(i - 1).to_int() == 32 ||
        line.code_unit_at(i - 1).to_int() == 9 {
        cut = i
        break
      }
    }
    i = i + 1
  }
  while cut > 0 &&
        (
          line.code_unit_at(cut - 1).to_int() == 32 ||
          line.code_unit_at(cut - 1).to_int() == 9
        ) {
    cut = cut - 1
  }
  line[0:cut].to_owned()
}

///|
/// Match YAML 1.2 block scalar header token (`|`, `>`, `|-`, `|+`, `|2`, `|-2`, `|2-`, etc.).
fn is_yaml_block_scalar_token(tok : String) -> Bool {
  let m = tok.length()
  if m == 0 || m > 3 {
    return false
  }
  let c0 = tok.code_unit_at(0).to_int()
  if c0 != 124 && c0 != 62 {
    return false
  }
  let mut saw_chomp = false
  let mut saw_indent = false
  for k = 1; k < m; k = k + 1 {
    let c = tok.code_unit_at(k).to_int()
    if (c == 45 || c == 43) && !saw_chomp {
      saw_chomp = true
    } else if c >= 49 && c <= 57 && !saw_indent {
      saw_indent = true
    } else {
      return false
    }
  }
  true
}

///|
/// Check whether the stripped content of a YAML line ends with a block scalar header
/// (`|`, `|-`, `|+`, `|2`, `>`, `>-`, `>+`, `>2`, etc.).
fn line_opens_yaml_block_scalar(cleaned : String) -> Bool {
  let clen = cleaned.length()
  if clen == 0 {
    return false
  }
  let mut tok_start = clen
  while tok_start > 0 &&
        cleaned.code_unit_at(tok_start - 1).to_int() != 32 &&
        cleaned.code_unit_at(tok_start - 1).to_int() != 9 &&
        cleaned.code_unit_at(tok_start - 1).to_int() != 58 {
    tok_start = tok_start - 1
  }
  is_yaml_block_scalar_token(cleaned[tok_start:clen].to_owned())
}

///|
/// Check whether the stripped content of a YAML line opens a value on the next line
/// (ends with `:`, `-`, or trailing `&anchor` / `!tag` property after `:` / `-`).
fn line_ends_with_value_intro(cleaned : String) -> Bool {
  let mut p = cleaned.length()
  while true {
    while p > 0 &&
          (
            cleaned.code_unit_at(p - 1).to_int() == 32 ||
            cleaned.code_unit_at(p - 1).to_int() == 9
          ) {
      p = p - 1
    }
    if p == 0 {
      return false
    }
    let prev = cleaned.code_unit_at(p - 1).to_int()
    if prev == 58 || prev == 45 {
      // Make sure `:` is a mapping colon (or `-` is a sequence item dash)
      if prev == 45 && p >= 2 {
        let before = cleaned.code_unit_at(p - 2).to_int()
        if before != 32 && before != 9 {
          return false
        }
      }
      return true
    }
    // Skip trailing `&anchor` / `!tag` property
    let mut tok_s = p
    while tok_s > 0 {
      let c = cleaned.code_unit_at(tok_s - 1).to_int()
      if c == 32 || c == 9 || c == 58 {
        break
      }
      tok_s = tok_s - 1
    }
    if tok_s < p {
      let fc = cleaned.code_unit_at(tok_s).to_int()
      if fc == 38 || fc == 33 {
        p = tok_s
        continue
      }
    }
    return false
  }
  false
}

///|
/// Document-level multiline YAML state scanner from offset 0 up to `target_offset`.
/// Accurately tracks:
/// - Block scalars (`|`, `>`, `|-`, `|2`, etc.) across blank lines and nested indents
/// - Multiline double-quoted (`"..."`) and single-quoted (`'...'`) strings
/// - Multiline flow collections (`{...}` / `[...]`)
/// - Whether `target_offset` starts a new unquoted scalar (distinguishing multiline
///   plain scalar continuation lines from fresh values) and its owning block indent.
/// Returns `(in_block_scalar, quote_char, in_flow, at_scalar_start, owner_indent)`.
fn inspect_yaml_doc_context(
  text : String,
  target_offset : Int32,
) -> (Bool, Int32, Bool, Bool, Int32) {
  let n = text.length()
  let mut in_block = false
  let mut block_header_indent = -1
  let mut quote = 0
  let mut flow_depth = 0
  let mut last_non_empty_indent = -1
  let mut last_non_empty_cleaned = ""
  let mut last_flow_sig_char = 0

  let target_line_start = find_line_start(text, target_offset)
  let mut ls = 0
  while ls < target_line_start {
    let le = find_line_end(text, ls)
    let ind = line_indent(text, ls, le)
    let is_blank = ls + ind >= le
    if in_block {
      // Blank lines never terminate a block scalar; any non-blank line with indent
      // <= block_header_indent closes the block scalar and is parsed normally.
      if !is_blank && ind <= block_header_indent {
        in_block = false
        block_header_indent = -1
      }
    }
    if !in_block {
      let mut i = ls
      while i < le {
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
            if i + 1 < le && text.code_unit_at(i + 1).to_int() == 39 {
              i = i + 2
              continue
            }
            quote = 0
          }
        } else if cu == 34 || cu == 39 {
          quote = cu
          last_flow_sig_char = cu
        } else if cu == 35 &&
          (
            i == ls ||
            text.code_unit_at(i - 1).to_int() == 32 ||
            text.code_unit_at(i - 1).to_int() == 9
          ) {
          // Rest of line is a YAML comment
          break
        } else if cu == 123 || cu == 91 {
          flow_depth = flow_depth + 1
          last_flow_sig_char = cu
        } else if cu == 125 || cu == 93 {
          if flow_depth > 0 {
            flow_depth = flow_depth - 1
          }
          last_flow_sig_char = cu
        } else if cu != 32 && cu != 9 {
          last_flow_sig_char = cu
        }
        i = i + 1
      }
      if quote == 0 && flow_depth == 0 && !is_blank {
        let first_non_ws = text.code_unit_at(ls + ind).to_int()
        if first_non_ws != 35 {
          let cleaned = strip_yaml_inline_comment(text[ls:le].to_owned())
          if cleaned.length() > 0 {
            last_non_empty_indent = ind
            last_non_empty_cleaned = cleaned
            if line_opens_yaml_block_scalar(cleaned) {
              in_block = true
              block_header_indent = ind
            }
          }
        }
      }
    }
    // Advance past LF / CRLF
    let mut next_ls = le
    if next_ls < n && text.code_unit_at(next_ls).to_int() == 13 {
      next_ls = next_ls + 1
    }
    if next_ls < n && text.code_unit_at(next_ls).to_int() == 10 {
      next_ls = next_ls + 1
    }
    if next_ls <= ls {
      break
    }
    ls = next_ls
  }

  // Evaluate target line header/indent against active block scalar state
  let cur_le = find_line_end(text, target_line_start)
  let cur_ind = line_indent(text, target_line_start, cur_le)
  if in_block {
    if cur_ind > block_header_indent {
      return (true, 0, false, false, block_header_indent)
    }
    in_block = false
    block_header_indent = -1
  }

  // Scan target line prefix `text[target_line_start:target_offset]`
  let mut i = target_line_start
  while i < target_offset {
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
        if i + 1 < target_offset && text.code_unit_at(i + 1).to_int() == 39 {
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

  if quote != 0 {
    return (false, quote, flow_depth > 0, false, cur_ind)
  }

  // Determine whether `target_offset` begins an unquoted scalar (skipping `&anchor` / `!tag`)
  let mut p = target_offset
  while true {
    while p > target_line_start &&
          (
            text.code_unit_at(p - 1).to_int() == 32 ||
            text.code_unit_at(p - 1).to_int() == 9
          ) {
      p = p - 1
    }
    if p == target_line_start {
      // At line start (only leading spaces before target_offset)
      if flow_depth > 0 {
        let starts_flow_val = last_flow_sig_char == 91 ||
          last_flow_sig_char == 123 ||
          last_flow_sig_char == 44 ||
          last_flow_sig_char == 58
        return (false, 0, true, starts_flow_val, cur_ind)
      }
      // In block context: new scalar iff previous non-empty line ended with `:` / `-`
      // (or there is no previous line). Otherwise this line is a multiline plain-scalar
      // continuation line, NOT a fresh scalar start!
      if last_non_empty_indent < 0 {
        return (false, 0, false, true, cur_ind)
      }
      if line_ends_with_value_intro(last_non_empty_cleaned) &&
        cur_ind > last_non_empty_indent {
        return (false, 0, false, true, last_non_empty_indent)
      }
      // Same or smaller indent starts a new root/block token, deeper indent is continuation
      let is_fresh = cur_ind <= last_non_empty_indent
      return (false, 0, false, is_fresh, cur_ind)
    }
    let prev = text.code_unit_at(p - 1).to_int()
    if prev == 58 || prev == 45 || prev == 44 || prev == 123 || prev == 91 {
      return (false, 0, flow_depth > 0, true, cur_ind)
    }
    let mut tok_s = p
    while tok_s > target_line_start {
      let c = text.code_unit_at(tok_s - 1).to_int()
      if c == 32 || c == 9 || c == 58 || c == 44 || c == 123 || c == 91 {
        break
      }
      tok_s = tok_s - 1
    }
    if tok_s < p {
      let first_c = text.code_unit_at(tok_s).to_int()
      if first_c == 38 || first_c == 33 {
        p = tok_s
        continue
      }
    }
    return (false, 0, flow_depth > 0, false, cur_ind)
  }
  (false, 0, flow_depth > 0, false, cur_ind)
}

///|
/// Check whether a YAML line looks like a block mapping key (`foo: ...`) or sequence item (`- ...`).
fn looks_like_yaml_block_entry(line : String) -> Bool {
  let n = line.length()
  if n == 0 {
    return false
  }
  if line.has_prefix("---") || line.has_prefix("...") {
    return true
  }
  if line.code_unit_at(0).to_int() == 45 &&
    (
      n == 1 ||
      line.code_unit_at(1).to_int() == 32 ||
      line.code_unit_at(1).to_int() == 9
    ) {
    return true
  }
  for k = 0; k < n; k = k + 1 {
    let cu = line.code_unit_at(k).to_int()
    if cu == 58 &&
      (
        k + 1 == n ||
        line.code_unit_at(k + 1).to_int() == 32 ||
        line.code_unit_at(k + 1).to_int() == 9
      ) {
      return true
    }
  }
  false
}

///|
/// Find the end offset (excluding trailing spaces and inline `# comment` / flow delimiters)
/// of an unquoted YAML plain scalar extending from `end`, including any indented multiline
/// continuation lines in block context.
fn find_yaml_plain_scalar_end(
  text : String,
  end : Int32,
  line_end : Int32,
  in_flow : Bool,
  owner_indent : Int32,
) -> Int32 {
  let mut cut = line_end
  let mut stopped_on_line = false
  let mut i = end
  while i < line_end {
    let cu = text.code_unit_at(i).to_int()
    if in_flow && (cu == 44 || cu == 125 || cu == 93) {
      cut = i
      stopped_on_line = true
      break
    }
    if cu == 35 &&
      i > 0 &&
      (
        text.code_unit_at(i - 1).to_int() == 32 ||
        text.code_unit_at(i - 1).to_int() == 9
      ) {
      cut = i
      stopped_on_line = true
      break
    }
    i = i + 1
  }
  while cut > end &&
        (
          text.code_unit_at(cut - 1).to_int() == 32 ||
          text.code_unit_at(cut - 1).to_int() == 9
        ) {
    cut = cut - 1
  }
  if stopped_on_line || in_flow {
    return cut
  }
  // In block context, extend across any indented multiline plain-scalar continuation lines
  let n = text.length()
  let mut last_valid_end = cut
  let mut pos = line_end
  while pos < n {
    if text.code_unit_at(pos).to_int() == 13 {
      pos = pos + 1
    }
    if pos < n && text.code_unit_at(pos).to_int() == 10 {
      pos = pos + 1
    } else {
      break
    }
    if pos >= n {
      break
    }
    let next_le = find_line_end(text, pos)
    let next_ind = line_indent(text, pos, next_le)
    if pos + next_ind >= next_le {
      // Blank line: keep scanning in case a deeper continuation line follows
      pos = next_le
      continue
    }
    if text.code_unit_at(pos + next_ind).to_int() == 35 {
      // Comment line terminates a multiline plain scalar
      break
    }
    if next_ind <= owner_indent {
      break
    }
    let content = strip_yaml_inline_comment(
      text[pos + next_ind:next_le].to_owned(),
    )
    if content.length() == 0 || looks_like_yaml_block_entry(content) {
      break
    }
    // Check whether this continuation line ends with an inline `# comment`
    let mut line_cut = next_le
    let mut hit_comment = false
    let mut k = pos + next_ind
    while k < next_le {
      if text.code_unit_at(k).to_int() == 35 &&
        k > pos &&
        (
          text.code_unit_at(k - 1).to_int() == 32 ||
          text.code_unit_at(k - 1).to_int() == 9
        ) {
        line_cut = k
        hit_comment = true
        break
      }
      k = k + 1
    }
    while line_cut > pos + next_ind &&
          (
            text.code_unit_at(line_cut - 1).to_int() == 32 ||
            text.code_unit_at(line_cut - 1).to_int() == 9
          ) {
      line_cut = line_cut - 1
    }
    last_valid_end = line_cut
    if hit_comment {
      break
    }
    pos = next_le
  }
  last_valid_end
}

///|
fn find_yaml_flow_scalar_start(
  text : String,
  line_start : Int32,
  start : Int32,
) -> Int32 {
  let mut p = start
  while p > line_start {
    let c = text.code_unit_at(p - 1).to_int()
    if c == 44 || c == 91 || c == 123 || c == 58 {
      break
    }
    p = p - 1
  }
  while p < start &&
        (
          text.code_unit_at(p).to_int() == 32 ||
          text.code_unit_at(p).to_int() == 9
        ) {
    p = p + 1
  }
  p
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
/// Returns `(adj_start, adj_end, adj_replacement, syntax_wrapped, compound_quote_start, compound_quote_end, quote_char)`.
/// When `compound_quote_end > adj_end` (or `compound_quote_start < adj_start`), the caller
/// wraps `[compound_quote_start, compound_quote_end)` with 0-orig-length `quote_char` syntax quotes,
/// keeping surrounding non-secret text verbatim as `Unchanged` segments.
fn adapt_edit_for_yaml(
  text : String,
  start : Int32,
  end : Int32,
  raw_replacement : String,
  inside_active_yaml_quote : Bool,
  active_quote_char : Int32,
  min_quote_start : Int32,
) -> (Int32, Int32, String, Bool, Int32, Int32, Int32) {
  if inside_active_yaml_quote {
    let rep = if active_quote_char == 39 {
      escape_single_quoted_yaml(raw_replacement)
    } else {
      escape_double_quoted(raw_replacement)
    }
    return (start, end, rep, false, -1, -1, 0)
  }
  let (in_block, quote, in_flow, at_scalar_start, owner_indent) = inspect_yaml_doc_context(
    text, start,
  )
  if in_block {
    // Inside `key: |` or `key: >` block scalar: placeholders are valid verbatim without quotes
    return (start, end, raw_replacement, false, -1, -1, 0)
  }
  if quote == 34 {
    return (start, end, escape_double_quoted(raw_replacement), false, -1, -1, 0)
  }
  if quote == 39 {
    return (
      start,
      end,
      escape_single_quoted_yaml(raw_replacement),
      false,
      -1,
      -1,
      0,
    )
  }
  // Unquoted YAML scalar
  let line_end = find_line_end(text, end)
  let scalar_end = find_yaml_plain_scalar_end(
    text, end, line_end, in_flow, owner_indent,
  )
  let has_trailing_scalar = scalar_end > end
  let needs_quotes = yaml_replacement_needs_quotes(raw_replacement) || in_flow
  if at_scalar_start && needs_quotes {
    if !has_trailing_scalar {
      return (
        start,
        end,
        "\"" + escape_double_quoted(raw_replacement) + "\"",
        true,
        -1,
        -1,
        0,
      )
    }
    // Compound or multiline plain scalar (e.g. `note: sk-... prod` or `note: sk-...\n  line2`):
    // emit 0-orig-length open/close syntax quotes covering `[start, scalar_end)`.
    let suffix = text[end:scalar_end].to_owned()
    if !suffix.contains("\"") && !suffix.contains("\\") {
      return (
        start,
        end,
        escape_double_quoted(raw_replacement),
        false,
        start,
        scalar_end,
        34,
      )
    }
    if !suffix.contains("'") {
      return (
        start,
        end,
        escape_single_quoted_yaml(raw_replacement),
        false,
        start,
        scalar_end,
        39,
      )
    }
  } else if in_flow && !at_scalar_start && needs_quotes {
    // Unquoted scalar inside flow `[prefix sk-..., ok]`: `{`/`}` are illegal even mid-scalar
    let line_start = find_line_start(text, start)
    let flow_s = find_yaml_flow_scalar_start(text, line_start, start)
    if flow_s >= min_quote_start && flow_s < start {
      let prefix = text[flow_s:start].to_owned()
      let suffix = text[end:scalar_end].to_owned()
      if !prefix.contains("\"") &&
        !prefix.contains("\\") &&
        !suffix.contains("\"") &&
        !suffix.contains("\\") {
        return (
          start,
          end,
          escape_double_quoted(raw_replacement),
          false,
          flow_s,
          scalar_end,
          34,
        )
      }
      if !prefix.contains("'") && !suffix.contains("'") {
        return (
          start,
          end,
          escape_single_quoted_yaml(raw_replacement),
          false,
          flow_s,
          scalar_end,
          39,
        )
      }
    }
  }
  (start, end, raw_replacement, false, -1, -1, 0)
}
