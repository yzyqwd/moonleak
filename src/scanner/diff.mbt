///|
fn parse_hunk_new_start(header : String) -> Int32 {
  // Parse `@@ -old_start,old_len +new_start,new_len @@` -> new_start
  let plus_idx = index_of_substring(header, "+")
  if plus_idx < 0 {
    return 1
  }
  let mut i = plus_idx + 1
  let mut acc = 0
  let mut saw = false
  while i < header.length() {
    let cu = header.code_unit_at(i).to_int()
    if cu >= 48 && cu <= 57 {
      acc = acc * 10 + (cu - 48)
      saw = true
      i = i + 1
    } else {
      break
    }
  }
  if saw && acc > 0 {
    acc
  } else {
    1
  }
}

///|
fn strip_diff_prefix(path : String) -> String {
  if path.has_prefix("b/") || path.has_prefix("a/") {
    slice_string(path, 2, path.length())
  } else {
    path
  }
}

///|
fn split_lines(text : String) -> Array[String] {
  let lines : Array[String] = []
  let mut start = 0
  for i = 0; i < text.length(); i = i + 1 {
    if text.code_unit_at(i) == '\n' {
      let end = if i > start && text.code_unit_at(i - 1) == '\r' {
        i - 1
      } else {
        i
      }
      lines.push(slice_string(text, start, end))
      start = i + 1
    }
  }
  if start <= text.length() {
    let mut end = text.length()
    if end > start && text.code_unit_at(end - 1) == '\r' {
      end = end - 1
    }
    lines.push(slice_string(text, start, end))
  }
  lines
}

///|
fn Scanner::flush_added_block(
  self : Scanner,
  file : String,
  start_line : Int32,
  added_lines : Array[String],
  findings : Array[Finding],
) -> Unit {
  if added_lines.length() == 0 {
    return
  }
  let block_buf = StringBuilder()
  for i = 0; i < added_lines.length(); i = i + 1 {
    if i > 0 {
      block_buf.write_char('\n')
    }
    block_buf.write_string(added_lines[i])
  }
  let block = block_buf.to_string()
  let block_findings = self.scan(block, file~)
  for f in block_findings {
    let real_line = start_line + f.line - 1
    let real_end_line = start_line + f.end_line - 1
    let fixed_fp = compute_fingerprint(file, f.rule_id, real_line, f.secret)
    findings.push({
      rule_id: f.rule_id,
      description: f.description,
      severity: f.severity,
      category: f.category,
      file,
      line: real_line,
      column: f.column,
      end_line: real_end_line,
      end_column: f.end_column,
      start_offset: f.start_offset,
      end_offset: f.end_offset,
      secret: f.secret,
      matched: f.matched,
      line_text: f.line_text,
      entropy: f.entropy,
      fingerprint: fixed_fp,
      encoding: f.encoding,
      verification: f.verification,
      decoded_secret: f.decoded_secret,
    })
  }
  added_lines.clear()
}

///|
/// Scan a Git Unified Diff (e.g. `git diff --cached`), inspecting only newly
/// added lines (`+...`) — including contiguous multi-line additions such as PEM
/// private keys — and reporting accurate target file paths and line numbers.
pub fn Scanner::scan_diff(self : Scanner, diff_text : String) -> Array[Finding] {
  let lines = split_lines(diff_text)
  let findings : Array[Finding] = []
  let mut current_file = "<diff>"
  let mut current_line = 0
  let mut in_hunk = false
  let added_lines : Array[String] = []
  let mut block_start_line = 0
  for raw_line in lines {
    if raw_line.has_prefix("+++ ") {
      self.flush_added_block(
        current_file, block_start_line, added_lines, findings,
      )
      let raw_path = slice_string(raw_line, 4, raw_line.length())
      current_file = if raw_path == "/dev/null" {
        "<deleted>"
      } else {
        strip_diff_prefix(raw_path)
      }
      in_hunk = false
      continue
    }
    if raw_line.has_prefix("--- ") || raw_line.has_prefix("diff --git ") {
      self.flush_added_block(
        current_file, block_start_line, added_lines, findings,
      )
      in_hunk = false
      continue
    }
    if raw_line.has_prefix("@@ ") {
      self.flush_added_block(
        current_file, block_start_line, added_lines, findings,
      )
      current_line = parse_hunk_new_start(raw_line)
      in_hunk = true
      continue
    }
    if !in_hunk {
      continue
    }
    if raw_line.has_prefix("+") && !raw_line.has_prefix("+++") {
      if added_lines.length() == 0 {
        block_start_line = current_line
      }
      added_lines.push(slice_string(raw_line, 1, raw_line.length()))
      current_line = current_line + 1
    } else if raw_line.has_prefix("-") {
      self.flush_added_block(
        current_file, block_start_line, added_lines, findings,
      )
      // Removed line does not advance new-file line counter
      continue
    } else if raw_line.has_prefix(" ") {
      self.flush_added_block(
        current_file, block_start_line, added_lines, findings,
      )
      current_line = current_line + 1
    }
  }
  self.flush_added_block(current_file, block_start_line, added_lines, findings)
  findings
}
