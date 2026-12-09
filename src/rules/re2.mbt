///|
/// Preprocess Go RE2 inline leading flags (e.g., `(?i)`, `(?m)`, `(?s)`, `(?im)`)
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
  let cleaned = if idx == 0 {
    pattern
  } else {
    let buf = StringBuilder()
    for k = idx; k < n; k = k + 1 {
      buf.write_char(pattern.code_unit_at(k).to_int().unsafe_to_char())
    }
    buf.to_string()
  }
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
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu >= 65 && cu <= 90 {
      buf.write_char((cu + 32).unsafe_to_char())
    } else {
      buf.write_char(cu.unsafe_to_char())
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
    let regex = compile_pattern(def.id, def.regex)
    let allowlists : Array[CompiledAllowlist] = []
    for al in def.allowlists {
      allowlists.push(compile_allowlist(def.id, al))
    }
    rules.push({ def, regex, allowlists, })
  }
  { title: config.title, rules, global_allowlists, }
}
