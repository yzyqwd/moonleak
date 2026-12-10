///|
fn is_hex_digit_cu(cu : Int32) -> Bool {
  (cu >= 48 && cu <= 57) || (cu >= 65 && cu <= 70) || (cu >= 97 && cu <= 102)
}

///|
fn expand_posix_class(name : String) -> String? {
  match name {
    "alnum" => Some("0-9A-Za-z")
    "alpha" => Some("A-Za-z")
    "ascii" => Some("\\u0000-\\u007f")
    "blank" => Some(" \\t")
    "cntrl" => Some("\\u0000-\\u001f\\u007f")
    "digit" => Some("0-9")
    "graph" => Some("\\u0021-\\u007e")
    "lower" => Some("a-z")
    "print" => Some("\\u0020-\\u007e")
    "punct" => Some("!\"#$%&'()*+,\\-./:;<=>?@\\[\\\\\\]^_`{|}~")
    "space" => Some(" \\t\\r\\n\\f\\v")
    "upper" => Some("A-Z")
    "word" => Some("0-9A-Za-z_")
    "xdigit" => Some("0-9A-Fa-f")
    _ => None
  }
}

///|
fn is_digit_cu(cu : Int32) -> Bool {
  cu >= 48 && cu <= 57
}

///|
/// Return true when `{` at `idx` begins a valid repetition quantifier `{m}`, `{m,}`, or `{m,n}`.
fn is_valid_quantifier_brace(src : String, idx : Int32) -> Bool {
  let n = src.length()
  let mut j = idx + 1
  let mut digits1 = 0
  while j < n && is_digit_cu(src.code_unit_at(j).to_int()) {
    digits1 = digits1 + 1
    j = j + 1
  }
  if digits1 == 0 || j >= n {
    return false
  }
  let ch = src.code_unit_at(j).to_int()
  if ch == 125 {
    // '}'
    return true
  }
  if ch != 44 {
    // ','
    return false
  }
  j = j + 1
  while j < n && is_digit_cu(src.code_unit_at(j).to_int()) {
    j = j + 1
  }
  j < n && src.code_unit_at(j).to_int() == 125
}

///|
fn rewrite_re2_body(src : String) -> String {
  let n = src.length()
  let buf = StringBuilder()
  let mut in_class = false
  let mut class_start = false
  // Track how many synthetic scoped-flag groups `(?flags:` were opened at each paren depth
  let extra_closes : Array[Int32] = [0]
  let mut depth = 0
  let mut i = 0
  while i < n {
    let cu = src.code_unit_at(i).to_int()
    // Handle backslash escapes uniformly inside and outside character classes
    if cu == 92 && i + 1 < n {
      let next = src.code_unit_at(i + 1).to_int()
      if next == 120 &&
        i + 3 < n &&
        is_hex_digit_cu(src.code_unit_at(i + 2).to_int()) &&
        is_hex_digit_cu(src.code_unit_at(i + 3).to_int()) {
        // \xHH -> \u00HH (moonbitlang/regexp supports \uHHHH natively)
        buf.write_string("\\u00")
        buf.write_view(src[i + 2:i + 4])
        i = i + 4
        class_start = false
        continue
      }
      if !in_class && next == 122 {
        // \z (end of text) -> $
        buf.write_char('$')
        i = i + 2
        continue
      }
      if !in_class && next == 65 {
        // \A (start of text) -> ^
        buf.write_char('^')
        i = i + 2
        continue
      }
      buf.write_view(src[i:i + 2])
      i = i + 2
      class_start = false
      continue
    }
    if in_class {
      // Check POSIX character class like [:alnum:] inside [...]
      if cu == 91 && i + 1 < n && src.code_unit_at(i + 1).to_int() == 58 {
        let mut j = i + 2
        while j + 1 < n &&
              !(src.code_unit_at(j).to_int() == 58 &&
              src.code_unit_at(j + 1).to_int() == 93) &&
              j - i < 16 {
          j = j + 1
        }
        if j + 1 < n &&
          src.code_unit_at(j).to_int() == 58 &&
          src.code_unit_at(j + 1).to_int() == 93 {
          let cname = src[i + 2:j].to_owned()
          match expand_posix_class(cname) {
            Some(expanded) => {
              buf.write_string(expanded)
              i = j + 2
              class_start = false
              continue
            }
            None => ()
          }
        }
      }
      if cu == 93 {
        if class_start {
          // Leading ']' right after '[' or '[^' is a literal ']' in RE2
          buf.write_string("\\]")
          class_start = false
          i = i + 1
          continue
        }
        in_class = false
      } else {
        class_start = false
      }
      buf.write_view(src[i:i + 1])
      i = i + 1
      continue
    }
    if cu == 91 {
      // Enter character class `[`
      in_class = true
      class_start = true
      buf.write_char('[')
      i = i + 1
      if i < n && src.code_unit_at(i).to_int() == 94 {
        buf.write_char('^')
        i = i + 1
      }
      continue
    }
    if cu == 40 {
      // '(' — check for Go RE2 extensions: (?P<name>...) or mid-pattern bare (?flags)
      if i + 3 < n &&
        src.code_unit_at(i + 1).to_int() == 63 &&
        src.code_unit_at(i + 2).to_int() == 80 &&
        src.code_unit_at(i + 3).to_int() == 60 {
        // (?P<name>...) -> (?<name>...)
        buf.write_string("(?<")
        depth = depth + 1
        if depth >= extra_closes.length() {
          extra_closes.push(0)
        } else {
          extra_closes[depth] = 0
        }
        i = i + 4
        continue
      }
      if i + 2 < n && src.code_unit_at(i + 1).to_int() == 63 {
        // Scan if this is a bare inline flag block like (?i), (?-i), (?im-s)
        let mut j = i + 2
        let mut valid_flags = true
        let mut seen_letter = false
        while j < n && src.code_unit_at(j).to_int() != 41 {
          let fc = src.code_unit_at(j).to_int()
          if fc == 105 || fc == 109 || fc == 115 {
            seen_letter = true
          } else if fc == 45 {
            // '-' negation flag allowed
            ()
          } else {
            valid_flags = false
            break
          }
          j = j + 1
        }
        if valid_flags &&
          seen_letter &&
          j < n &&
          src.code_unit_at(j).to_int() == 41 {
          // Rewrite bare (?flags) into scoped (?flags:... and auto-close before enclosing ')'
          buf.write_string("(?")
          buf.write_view(src[i + 2:j])
          buf.write_char(':')
          extra_closes[depth] = extra_closes[depth] + 1
          i = j + 1
          continue
        }
      }
      depth = depth + 1
      if depth >= extra_closes.length() {
        extra_closes.push(0)
      } else {
        extra_closes[depth] = 0
      }
      buf.write_char('(')
      i = i + 1
      continue
    }
    if cu == 41 {
      // Close any synthetic scoped-flag groups opened inside this paren depth
      while extra_closes[depth] > 0 {
        buf.write_char(')')
        extra_closes[depth] = extra_closes[depth] - 1
      }
      if depth > 0 {
        depth = depth - 1
      }
      buf.write_char(')')
      i = i + 1
      continue
    }
    if cu == 93 {
      // Unmatched literal ']' outside character class must be escaped for moonbitlang/regexp
      buf.write_string("\\]")
      i = i + 1
      continue
    }
    if cu == 123 && !is_valid_quantifier_brace(src, i) {
      // Literal '{' in RE2 that is not a `{m[,n]}` quantifier must be escaped for moonbitlang/regexp
      buf.write_string("\\{")
      i = i + 1
      continue
    }
    // Preserve UTF-16 surrogate pairs intact via view slicing
    if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < n {
      buf.write_view(src[i:i + 2])
      i = i + 2
    } else {
      buf.write_view(src[i:i + 1])
      i = i + 1
    }
  }
  while extra_closes[0] > 0 {
    buf.write_char(')')
    extra_closes[0] = extra_closes[0] - 1
  }
  buf.to_string()
}

///|
/// Preprocess Go RE2 inline flags (leading & mid-pattern), POSIX character classes,
/// named captures `(?P<name>...)`, `\xHH` escapes, and `\z`/`\A` anchors
/// into `(cleaned_pattern, flags)` accepted by `moonbitlang/regexp`.
pub fn preprocess_re2(pattern : String) -> (String, String) {
  let n = pattern.length()
  let mut idx = 0
  let mut flag_i = false
  let mut flag_m = false
  let mut flag_s = false
  // Strip one or more leading inline flag blocks like (?i) or (?ims)
  while idx + 2 < n &&
        pattern.code_unit_at(idx) == '(' &&
        pattern.code_unit_at(idx + 1) == '?' {
    let mut j = idx + 2
    let mut valid_flags = true
    let mut seen_any = false
    while j < n && pattern.code_unit_at(j) != ')' {
      let cu = pattern.code_unit_at(j).to_int()
      if cu == 105 {
        // 'i'
        flag_i = true
        seen_any = true
      } else if cu == 109 {
        // 'm'
        flag_m = true
        seen_any = true
      } else if cu == 115 {
        // 's'
        flag_s = true
        seen_any = true
      } else {
        valid_flags = false
        break
      }
      j = j + 1
    }
    if valid_flags && seen_any && j < n && pattern.code_unit_at(j) == ')' {
      idx = j + 1
    } else {
      break
    }
  }
  let stripped = if idx == 0 { pattern } else { pattern[idx:].to_owned() }
  let cleaned = rewrite_re2_body(stripped)
  let fbuf = StringBuilder()
  if flag_i {
    fbuf.write_char('i')
  }
  if flag_m {
    fbuf.write_char('m')
  }
  if flag_s {
    fbuf.write_char('s')
  }
  (cleaned, fbuf.to_string())
}

///|
/// Compile a single RE2-compatible pattern string into a linear-time `@regexp.Regexp`.
pub fn compile_pattern(
  rule_id : String,
  pattern : String,
) -> @regexp.Regexp raise RuleError {
  let (cleaned, flags) = preprocess_re2(pattern)
  try {
    if flags.length() > 0 {
      @regexp.compile(cleaned[:], flags=flags[:])
    } else {
      @regexp.compile(cleaned[:])
    }
  } catch {
    err => raise InvalidRegex(rule_id~, pattern~, detail=err.to_string())
  }
}

///|
fn to_lower_ascii(s : String) -> String {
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
fn compile_allowlist(
  owner_id : String,
  al : Allowlist,
) -> CompiledAllowlist raise RuleError {
  let path_regexes : Array[@regexp.Regexp] = []
  for p in al.paths {
    path_regexes.push(compile_pattern(owner_id + ":allowlist.path", p))
  }
  let content_regexes : Array[@regexp.Regexp] = []
  for r in al.regexes {
    content_regexes.push(compile_pattern(owner_id + ":allowlist.regex", r))
  }
  let stopwords : Array[String] = []
  for sw in al.stopwords {
    let low = to_lower_ascii(sw)
    if low.length() > 0 {
      stopwords.push(low)
    }
  }
  {
    description: al.description,
    path_regexes,
    content_regexes,
    stopwords,
    regex_target: al.regex_target,
    condition: al.condition,
  }
}

///|
/// Compile a `RulesetConfig` into a ready-to-scan `CompiledRuleset`.
pub fn compile_ruleset(
  config : RulesetConfig,
) -> CompiledRuleset raise RuleError {
  let global_allowlists : Array[CompiledAllowlist] = []
  for al in config.global_allowlists {
    global_allowlists.push(compile_allowlist("global", al))
  }
  let rules : Array[CompiledRule] = []
  for def in config.rules {
    let regex = if def.regex.length() > 0 {
      Some(compile_pattern(def.id, def.regex))
    } else {
      None
    }
    let path_regex = if def.path.length() > 0 {
      Some(compile_pattern(def.id + ":path", def.path))
    } else {
      None
    }
    let allowlists : Array[CompiledAllowlist] = []
    for al in def.allowlists {
      allowlists.push(compile_allowlist(def.id, al))
    }
    rules.push({ def, regex, path_regex, allowlists, })
  }
  { title: config.title, rules, global_allowlists, }
}
