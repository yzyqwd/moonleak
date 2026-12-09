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
/// Scan a Git Unified Diff (e.g. `git diff --cached`), inspecting only newly
/// added lines (`+...`) and reporting accurate target file paths and line numbers.
pub fn Scanner::scan_diff(self : Scanner, diff_text : String) -> Array[Finding] {
  let lines = split_lines(diff_text)
  let findings : Array[Finding] = []
  let mut current_file = "<diff>"
  let mut current_line = 0
  let mut in_hunk = false
  for raw_line in lines {
    if raw_line.has_prefix("+++ ") {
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
      in_hunk = false
      continue
    }
    if raw_line.has_prefix("@@ ") {
      current_line = parse_hunk_new_start(raw_line)
      in_hunk = true
      continue
    }
    if !in_hunk {
      continue
    }
    if raw_line.has_prefix("+") && !raw_line.has_prefix("+++") {
      let added = slice_string(raw_line, 1, raw_line.length())
      let line_findings = self.scan(added, file=current_file)
      for f in line_findings {
        let fixed_fp = compute_fingerprint(
          current_file,
          f.rule_id,
          current_line,
          f.secret,
        )
        findings.push({
          rule_id: f.rule_id,
          description: f.description,
          severity: f.severity,
          category: f.category,
          file: current_file,
          line: current_line,
          column: f.column,
          end_line: current_line,
          end_column: f.end_column,
          start_offset: f.start_offset,
          end_offset: f.end_offset,
          secret: f.secret,
          matched: f.matched,
          line_text: added,
          entropy: f.entropy,
          fingerprint: fixed_fp,
        })
      }
      current_line = current_line + 1
    } else if raw_line.has_prefix("-") {
      // Removed line does not advance new-file line counter
      continue
    } else if raw_line.has_prefix(" ") {
      current_line = current_line + 1
    }
  }
  findings
}
