///|
priv struct TomlCursor {
  src : String
  len : Int32
  mut pos : Int32
  mut line : Int32
}

///|
fn TomlCursor::new(src : String) -> TomlCursor {
  { src, len: src.length(), pos: 0, line: 1, }
}

///|
fn TomlCursor::eof(self : TomlCursor) -> Bool {
  self.pos >= self.len
}

///|
fn TomlCursor::peek(self : TomlCursor) -> Int32 {
  if self.pos < self.len {
    self.src.code_unit_at(self.pos).to_int()
  } else {
    -1
  }
}

///|
fn TomlCursor::peek_at(self : TomlCursor, offset : Int32) -> Int32 {
  let idx = self.pos + offset
  if idx < self.len {
    self.src.code_unit_at(idx).to_int()
  } else {
    -1
  }
}

///|
fn TomlCursor::advance(self : TomlCursor) -> Int32 {
  let ch = self.peek()
  if ch >= 0 {
    self.pos = self.pos + 1
    if ch == 10 {
      self.line = self.line + 1
    }
  }
  ch
}

///|
fn TomlCursor::skip_ws_inline(self : TomlCursor) -> Unit {
  while !self.eof() {
    let ch = self.peek()
    if ch == 32 || ch == 9 || ch == 13 {
      let _ = self.advance()
    } else {
      break
    }
  }
}

///|
fn TomlCursor::skip_ws_and_comments(self : TomlCursor) -> Unit {
  while !self.eof() {
    let ch = self.peek()
    if ch == 32 || ch == 9 || ch == 13 || ch == 10 {
      let _ = self.advance()
    } else if ch == 35 {
      // '#' comment until newline
      while !self.eof() && self.peek() != 10 {
        let _ = self.advance()
      }
    } else {
      break
    }
  }
}

///|
fn is_key_char(ch : Int32) -> Bool {
  (ch >= 65 && ch <= 90) ||
  (ch >= 97 && ch <= 122) ||
  (ch >= 48 && ch <= 57) ||
  ch == 95 ||
  ch == 45 ||
  ch == 46
}

///|
fn TomlCursor::read_ident(self : TomlCursor) -> String {
  let start = self.pos
  while !self.eof() && is_key_char(self.peek()) {
    let _ = self.advance()
  }
  self.src[start:self.pos].to_owned()
}

///|
fn TomlCursor::read_string(self : TomlCursor) -> String raise RuleError {
  let start_line = self.line
  let q = self.peek()
  if q == 39 {
    // Single-quoted literal string: ' or '''
    if self.peek_at(1) == 39 && self.peek_at(2) == 39 {
      let _ = self.advance()
      let _ = self.advance()
      let _ = self.advance()
      if self.peek() == 13 {
        let _ = self.advance()
      }
      if self.peek() == 10 {
        let _ = self.advance()
      }
      let content_start = self.pos
      while !self.eof() {
        if self.peek() == 39 && self.peek_at(1) == 39 && self.peek_at(2) == 39 {
          let content_end = self.pos
          let _ = self.advance()
          let _ = self.advance()
          let _ = self.advance()
          return self.src[content_start:content_end].to_owned()
        }
        let _ = self.advance()
      }
      raise TomlParseError(
        line=start_line,
        message="unterminated multiline literal string",
      )
    } else {
      let _ = self.advance()
      let content_start = self.pos
      while !self.eof() {
        let ch = self.peek()
        if ch == 39 {
          let content_end = self.pos
          let _ = self.advance()
          return self.src[content_start:content_end].to_owned()
        }
        if ch == 10 {
          raise TomlParseError(
            line=start_line,
            message="unterminated literal string",
          )
        }
        let _ = self.advance()
      }
      raise TomlParseError(
        line=start_line,
        message="unterminated literal string",
      )
    }
  } else if q == 34 {
    // Double-quoted basic string: " or """
    let is_multi = self.peek_at(1) == 34 && self.peek_at(2) == 34
    if is_multi {
      let _ = self.advance()
      let _ = self.advance()
      let _ = self.advance()
      if self.peek() == 13 {
        let _ = self.advance()
      }
      if self.peek() == 10 {
        let _ = self.advance()
      }
    } else {
      let _ = self.advance()
    }
    let buf = StringBuilder()
    let mut seg_start = self.pos
    while !self.eof() {
      if is_multi &&
        self.peek() == 34 &&
        self.peek_at(1) == 34 &&
        self.peek_at(2) == 34 {
        if self.pos > seg_start {
          buf.write_view(self.src[seg_start:self.pos])
        }
        let _ = self.advance()
        let _ = self.advance()
        let _ = self.advance()
        return buf.to_string()
      }
      let ch = self.peek()
      if !is_multi && ch == 34 {
        if self.pos > seg_start {
          buf.write_view(self.src[seg_start:self.pos])
        }
        let _ = self.advance()
        return buf.to_string()
      }
      if ch == 92 {
        // Backslash escape
        if self.pos > seg_start {
          buf.write_view(self.src[seg_start:self.pos])
        }
        let _ = self.advance()
        if self.eof() {
          raise TomlParseError(
            line=start_line,
            message="trailing backslash in string",
          )
        }
        let esc_start = self.pos
        let esc = self.advance()
        match esc {
          110 => buf.write_char('\n')
          114 => buf.write_char('\r')
          116 => buf.write_char('\t')
          34 => buf.write_char('"')
          92 => buf.write_char('\\')
          _ => {
            buf.write_char('\\')
            if esc >= 0xD800 && esc <= 0xDBFF && !self.eof() {
              let _ = self.advance()
            }
            buf.write_view(self.src[esc_start:self.pos])
          }
        }
        seg_start = self.pos
      } else {
        let _ = self.advance()
      }
    }
    raise TomlParseError(line=start_line, message="unterminated basic string")
  } else {
    raise TomlParseError(line=start_line, message="expected string literal")
  }
}

///|
fn TomlCursor::read_string_array(
  self : TomlCursor,
) -> Array[String] raise RuleError {
  let start_line = self.line
  if self.advance() != 91 {
    raise TomlParseError(line=start_line, message="expected '['")
  }
  let items : Array[String] = []
  while true {
    self.skip_ws_and_comments()
    if self.eof() {
      raise TomlParseError(line=start_line, message="unterminated array")
    }
    if self.peek() == 93 {
      let _ = self.advance()
      return items
    }
    items.push(self.read_string())
    self.skip_ws_and_comments()
    if self.peek() == 44 {
      let _ = self.advance()
    } else if self.peek() == 93 {
      let _ = self.advance()
      return items
    } else {
      raise TomlParseError(
        line=self.line,
        message="expected ',' or ']' in string array",
      )
    }
  }
  items
}

///|
fn TomlCursor::read_raw_token(self : TomlCursor) -> String {
  let start = self.pos
  while !self.eof() {
    let ch = self.peek()
    if ch == 10 || ch == 13 || ch == 35 || ch == 32 || ch == 9 {
      break
    }
    let _ = self.advance()
  }
  self.src[start:self.pos].to_owned()
}

///|
fn parse_int_simple(s : String, line : Int32) -> Int32 raise RuleError {
  if s.length() == 0 {
    raise TomlParseError(line~, message="expected integer")
  }
  let mut i = 0
  let mut sign = 1
  if s.code_unit_at(0) == '-' {
    sign = -1
    i = 1
  } else if s.code_unit_at(0) == '+' {
    i = 1
  }
  if i >= s.length() {
    raise TomlParseError(line~, message="invalid integer: " + s)
  }
  let mut acc = 0
  while i < s.length() {
    let cu = s.code_unit_at(i).to_int()
    if cu == 95 {
      i = i + 1
      continue
    }
    if cu < 48 || cu > 57 {
      raise TomlParseError(line~, message="invalid integer: " + s)
    }
    acc = acc * 10 + (cu - 48)
    i = i + 1
  }
  sign * acc
}

///|
fn parse_double_simple(s : String, line : Int32) -> Double raise RuleError {
  if s.length() == 0 {
    raise TomlParseError(line~, message="expected number")
  }
  let mut i = 0
  let mut sign = 1.0
  if s.code_unit_at(0) == '-' {
    sign = -1.0
    i = 1
  } else if s.code_unit_at(0) == '+' {
    i = 1
  }
  let mut int_part = 0.0
  let mut frac_part = 0.0
  let mut frac_div = 1.0
  let mut in_frac = false
  let mut saw_digit = false
  while i < s.length() {
    let cu = s.code_unit_at(i).to_int()
    if cu == 95 {
      i = i + 1
      continue
    }
    if cu == 46 {
      if in_frac {
        raise TomlParseError(line~, message="invalid float: " + s)
      }
      in_frac = true
    } else if cu >= 48 && cu <= 57 {
      saw_digit = true
      let d = (cu - 48).to_double()
      if in_frac {
        frac_div = frac_div * 10.0
        frac_part = frac_part + d / frac_div
      } else {
        int_part = int_part * 10.0 + d
      }
    } else {
      raise TomlParseError(line~, message="invalid float: " + s)
    }
    i = i + 1
  }
  if !saw_digit {
    raise TomlParseError(line~, message="invalid float: " + s)
  }
  sign * (int_part + frac_part)
}

///|
fn TomlCursor::skip_balanced(
  self : TomlCursor,
  open_ch : Int32,
  close_ch : Int32,
) -> Unit raise RuleError {
  let start_line = self.line
  let mut depth = 0
  while !self.eof() {
    let ch = self.peek()
    if ch == 34 || ch == 39 {
      let _ = self.read_string()
    } else if ch == 35 {
      while !self.eof() && self.peek() != 10 {
        let _ = self.advance()
      }
    } else if ch == open_ch {
      depth = depth + 1
      let _ = self.advance()
    } else if ch == close_ch {
      depth = depth - 1
      let _ = self.advance()
      if depth <= 0 {
        return
      }
    } else {
      let _ = self.advance()
    }
  }
  raise TomlParseError(
    line=start_line,
    message="unterminated composite TOML value",
  )
}

///|
fn TomlCursor::skip_unknown_value(self : TomlCursor) -> Unit raise RuleError {
  self.skip_ws_inline()
  let ch = self.peek()
  if ch == 34 || ch == 39 {
    let _ = self.read_string()
  } else if ch == 91 {
    self.skip_balanced(91, 93)
  } else if ch == 123 {
    self.skip_balanced(123, 125)
  } else {
    let _ = self.read_raw_token()
  }
}

///|
priv enum SectionKind {
  TopLevel
  GlobalAllowlist
  Rule
  RuleAllowlist
  Unknown
}

///|
priv struct MutableAllowlist {
  mut description : String
  paths : Array[String]
  regexes : Array[String]
  stopwords : Array[String]
  mut regex_target : AllowlistTarget
  mut condition : AllowlistCondition
}

///|
fn MutableAllowlist::new() -> MutableAllowlist {
  {
    description: "",
    paths: [],
    regexes: [],
    stopwords: [],
    regex_target: Secret,
    condition: Or,
  }
}

///|
fn MutableAllowlist::freeze(self : MutableAllowlist) -> Allowlist {
  {
    description: self.description,
    paths: self.paths,
    regexes: self.regexes,
    stopwords: self.stopwords,
    regex_target: self.regex_target,
    condition: self.condition,
  }
}

///|
priv struct MutableRule {
  mut id : String
  mut description : String
  mut regex : String
  mut path : String
  keywords : Array[String]
  mut entropy : Double
  mut secret_group : Int32
  mut severity : Severity
  mut category : RuleCategory
  mut span_mode : SpanMode
  mut validator : ValidatorKind
  tags : Array[String]
  allowlists : Array[MutableAllowlist]
}

///|
fn MutableRule::new() -> MutableRule {
  {
    id: "",
    description: "",
    regex: "",
    path: "",
    keywords: [],
    entropy: 0.0,
    secret_group: 0,
    severity: High,
    category: Generic,
    span_mode: Match,
    validator: None,
    tags: [],
    allowlists: [],
  }
}

///|
fn MutableRule::freeze(self : MutableRule) -> RuleDef {
  let als : Array[Allowlist] = []
  for a in self.allowlists {
    als.push(a.freeze())
  }
  {
    id: self.id,
    description: self.description,
    regex: self.regex,
    path: self.path,
    keywords: self.keywords,
    entropy: self.entropy,
    secret_group: self.secret_group,
    severity: self.severity,
    category: self.category,
    span_mode: self.span_mode,
    validator: self.validator,
    tags: self.tags,
    allowlists: als,
  }
}

///|
fn parse_severity(s : String) -> Severity {
  match to_lower_ascii(s) {
    "critical" => Critical
    "high" => High
    "medium" => Medium
    "low" => Low
    _ => High
  }
}

///|
fn parse_category(s : String) -> RuleCategory {
  match to_lower_ascii(s) {
    "cloud" => Cloud
    "ai" => Ai
    "vcs" => Vcs
    "database" | "db" => Database
    "payment" => Payment
    "auth" => Auth
    "private-key" | "private_key" | "key" => PrivateKey
    "messaging" => Messaging
    "pii" => Pii
    _ => Generic
  }
}

///|
fn parse_allowlist_target(s : String) -> AllowlistTarget {
  match to_lower_ascii(s) {
    "match" => Match
    "line" => Line
    _ => Secret
  }
}

///|
fn parse_allowlist_condition(s : String) -> AllowlistCondition {
  match to_lower_ascii(s) {
    "and" => And
    _ => Or
  }
}

///|
fn parse_span_mode(s : String) -> SpanMode {
  match to_lower_ascii(s) {
    "pem-block" | "pem_block" | "pemblock" => PemBlock
    _ => Match
  }
}

///|
fn parse_validator_kind(s : String) -> ValidatorKind {
  match to_lower_ascii(s) {
    "github-crc32" | "github_crc32" => GithubCrc32
    "jwt-header" | "jwt_header" => JwtHeader
    _ => None
  }
}

///|
fn apply_allowlist_kv(
  al : MutableAllowlist,
  key : String,
  cur : TomlCursor,
) -> Unit raise RuleError {
  match key {
    "description" => al.description = cur.read_string()
    "paths" => {
      let arr = cur.read_string_array()
      for x in arr {
        al.paths.push(x)
      }
    }
    "regexes" => {
      let arr = cur.read_string_array()
      for x in arr {
        al.regexes.push(x)
      }
    }
    "stopwords" => {
      let arr = cur.read_string_array()
      for x in arr {
        al.stopwords.push(x)
      }
    }
    "regexTarget" | "regex_target" =>
      al.regex_target = parse_allowlist_target(cur.read_string())
    "condition" => al.condition = parse_allowlist_condition(cur.read_string())
    _ => cur.skip_unknown_value()
  }
}

///|
/// Parse a Gitleaks-compatible TOML ruleset into a `RulesetConfig`.
pub fn parse_toml(content : String) -> RulesetConfig raise RuleError {
  let cur = TomlCursor::new(content)
  let mut title = "MoonLeak Ruleset"
  let global_allowlists : Array[MutableAllowlist] = []
  let rules : Array[MutableRule] = []
  let mut section = TopLevel
  while true {
    cur.skip_ws_and_comments()
    if cur.eof() {
      break
    }
    if cur.peek() == 91 {
      // Section header: [table] or [[array_of_tables]]
      let header_line = cur.line
      let _ = cur.advance()
      let is_array_table = cur.peek() == 91
      if is_array_table {
        let _ = cur.advance()
      }
      cur.skip_ws_inline()
      let name = cur.read_ident()
      cur.skip_ws_inline()
      if cur.advance() != 93 {
        raise TomlParseError(line=header_line, message="expected ']' in header")
      }
      if is_array_table && cur.advance() != 93 {
        raise TomlParseError(
          line=header_line,
          message="expected ']]' in array table header",
        )
      }
      match name {
        "allowlist" | "allowlists" => {
          global_allowlists.push(MutableAllowlist::new())
          section = GlobalAllowlist
        }
        "rules" => {
          rules.push(MutableRule::new())
          section = Rule
        }
        "rules.allowlist" | "rules.allowlists" => {
          if rules.length() == 0 {
            raise TomlParseError(
              line=header_line,
              message="rules.allowlist appeared before any [[rules]]",
            )
          }
          rules[rules.length() - 1].allowlists.push(MutableAllowlist::new())
          section = RuleAllowlist
        }
        _ => section = Unknown
      }
      continue
    }
    let key_line = cur.line
    let key = cur.read_ident()
    if key.length() == 0 {
      raise TomlParseError(line=key_line, message="expected key name")
    }
    cur.skip_ws_inline()
    if cur.advance() != 61 {
      raise TomlParseError(line=key_line, message="expected '=' after " + key)
    }
    cur.skip_ws_inline()
    match section {
      TopLevel =>
        if key == "title" {
          title = cur.read_string()
        } else {
          cur.skip_unknown_value()
        }
      GlobalAllowlist =>
        apply_allowlist_kv(
          global_allowlists[global_allowlists.length() - 1],
          key,
          cur,
        )
      RuleAllowlist => {
        let r = rules[rules.length() - 1]
        apply_allowlist_kv(r.allowlists[r.allowlists.length() - 1], key, cur)
      }
      Rule => {
        let r = rules[rules.length() - 1]
        match key {
          "id" => r.id = cur.read_string()
          "description" => r.description = cur.read_string()
          "regex" => r.regex = cur.read_string()
          "path" => r.path = cur.read_string()
          "keywords" => {
            let arr = cur.read_string_array()
            for x in arr {
              r.keywords.push(x)
            }
          }
          "tags" => {
            let arr = cur.read_string_array()
            for x in arr {
              r.tags.push(x)
            }
          }
          "entropy" => {
            let tok = cur.read_raw_token()
            r.entropy = parse_double_simple(tok, key_line)
          }
          "secretGroup" | "secret_group" => {
            let tok = cur.read_raw_token()
            r.secret_group = parse_int_simple(tok, key_line)
          }
          "severity" => r.severity = parse_severity(cur.read_string())
          "category" => r.category = parse_category(cur.read_string())
          "spanMode" | "span_mode" =>
            r.span_mode = parse_span_mode(cur.read_string())
          "validator" => r.validator = parse_validator_kind(cur.read_string())
          _ => cur.skip_unknown_value()
        }
      }
      Unknown => cur.skip_unknown_value()
    }
  }
  let frozen_als : Array[Allowlist] = []
  for a in global_allowlists {
    frozen_als.push(a.freeze())
  }
  let frozen_rules : Array[RuleDef] = []
  for r in rules {
    if r.id.length() == 0 || (r.regex.length() == 0 && r.path.length() == 0) {
      raise TomlParseError(
        line=cur.line,
        message="each [[rules]] entry must define `id` and at least one of `regex` or `path`",
      )
    }
    frozen_rules.push(r.freeze())
  }
  { title, global_allowlists: frozen_als, rules: frozen_rules, }
}

///|
/// Parse and compile a Gitleaks-compatible TOML ruleset in one step.
pub fn compile_toml(content : String) -> CompiledRuleset raise RuleError {
  compile_ruleset(parse_toml(content))
}
