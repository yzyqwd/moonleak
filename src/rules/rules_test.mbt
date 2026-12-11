///|
test "default builtin ruleset compiles cleanly with 40+ rules" {
  let creds_only = @rules.default_ruleset(include_pii=false)
  assert_eq(creds_only.rules.length(), 40)
  let with_pii = @rules.default_ruleset(include_pii=true)
  assert_eq(with_pii.rules.length(), 44)
  assert_eq(with_pii.global_allowlists.length(), 1)
}

///|
test "re2 leading inline flags preprocessing" {
  let (pat1, f1) = @rules.preprocess_re2("(?i)bearer\\s+([a-z0-9]+)")
  assert_eq(pat1, "bearer\\s+([a-z0-9]+)")
  assert_eq(f1, "i")

  let (pat2, f2) = @rules.preprocess_re2("(?im)^secret=(.+)$")
  assert_eq(pat2, "^secret=(.+)$")
  assert_eq(f2, "im")

  let (pat3, f3) = @rules.preprocess_re2("sk-(?:proj-)?[A-Za-z0-9]{20}")
  assert_eq(pat3, "sk-(?:proj-)?[A-Za-z0-9]{20}")
  assert_eq(f3, "")
}

///|
test "gitleaks toml parser handles global allowlist, rules and nested allowlists" {
  let sample =
    #|# Sample Gitleaks config
    #|title = "Custom Team Rules"
    #|
    #|[allowlist]
    #|description = "Ignore tests"
    #|paths = [
    #|  '''(?i)tests/.*''',
    #|  '''(?i).*\.lock$''',
    #|]
    #|stopwords = ["example", "dummy"]
    #|
    #|[[rules]]
    #|id = "custom-token"
    #|description = "Custom Internal Token"
    #|regex = '''ctok_[A-Za-z0-9]{24}'''
    #|keywords = ["ctok_"]
    #|entropy = 3.25
    #|secretGroup = 0
    #|severity = "critical"
    #|category = "auth"
    #|tags = ["internal", "token"]
    #|
    #|  [rules.allowlist]
    #|  description = "Allow sandbox token"
    #|  regexTarget = "match"
    #|  regexes = ['''ctok_sandbox_[A-Za-z0-9]+''']
    #|
  let compiled = @rules.compile_toml(sample)
  assert_eq(compiled.title, "Custom Team Rules")
  assert_eq(compiled.global_allowlists.length(), 1)
  assert_eq(compiled.global_allowlists[0].path_regexes.length(), 2)
  assert_eq(compiled.global_allowlists[0].stopwords, ["example", "dummy"])
  assert_eq(compiled.rules.length(), 1)
  let r = compiled.rules[0]
  assert_eq(r.def.id, "custom-token")
  assert_eq(r.def.keywords, ["ctok_"])
  assert_true(r.def.entropy > 3.2 && r.def.entropy < 3.3)
  assert_eq(r.def.severity, Critical)
  assert_eq(r.def.category, Auth)
  assert_eq(r.allowlists.length(), 1)
  assert_eq(r.allowlists[0].regex_target, Match)
}

///|
test "invalid toml or invalid regex raises RuleError" {
  let bad_toml =
    #|[[rules]]
    #|id = "missing-regex"
    #|
  let mut caught_toml = false
  try {
    let _ = @rules.parse_toml(bad_toml)
  } catch {
    @rules.TomlParseError(..) => caught_toml = true
    _ => ()
  }
  assert_true(caught_toml)

  let bad_regex_toml =
    #|[[rules]]
    #|id = "broken-re"
    #|regex = '''([a-z'''
    #|
  let mut caught_re = false
  try {
    let _ = @rules.compile_toml(bad_regex_toml)
  } catch {
    @rules.InvalidRegex(rule_id~, ..) => caught_re = rule_id == "broken-re"
    _ => ()
  }
  assert_true(caught_re)
}

///|
test "re2 preprocessor handles mid-pattern bare inline flags" {
  let re = @rules.compile_pattern("mid-flag", "\\b(p8e-(?i)[a-z0-9]{8})\\b")
  assert_true(re.execute("tok=p8e-AbCd1234"[:]).matched())
  assert_false(re.execute("tok=P8E-AbCd1234"[:]).matched())
}

///|
test "re2 preprocessor handles nested negation flags (?-i:...)" {
  let re = @rules.compile_pattern(
    "neg-flag", "(?i)(?:(?-i:ATLASSIAN)|jira)=([a-z0-9]{8})",
  )
  assert_true(re.execute("ATLASSIAN=Ab12Cd34"[:]).matched())
  assert_true(re.execute("JIRA=ab12cd34"[:]).matched())
  assert_false(re.execute("atlassian=ab12cd34"[:]).matched())
}

///|
test "re2 preprocessor expands posix classes and hex escapes" {
  let re_posix = @rules.compile_pattern(
    "posix-alnum", "\\bpat[[:alnum:]]{6}\\.[[:xdigit:]]{8}\\b",
  )
  assert_true(re_posix.execute("key=patAb12Xy.0123abcd"[:]).matched())
  assert_false(re_posix.execute("key=patAb12Xy.0123zzzz"[:]).matched())

  let re_hex = @rules.compile_pattern(
    "hex-backtick", "[\\x60'\"]secret[\\x60'\"]",
  )
  assert_true(re_hex.execute("`secret`"[:]).matched())
  assert_false(re_hex.execute("xsecret6"[:]).matched())
}

///|
test "re2 preprocessor translates Go named capture groups (?P<name>...)" {
  let re = @rules.compile_pattern("go-named", "prefix-(?P<tok>[A-Za-z0-9]{8})")
  let m = re.execute("prefix-Ab12Cd34"[:])
  assert_true(m.matched())
  assert_eq(m.get(1).map(fn(v) { v.to_owned() }), Some("Ab12Cd34"))
  assert_eq(re.group_by_name("tok"), Some(1))
}

///|
test "re2 preprocessor handles \\z anchor and literal braces/brackets" {
  let re_z = @rules.compile_pattern("end-z", "sha256~[a-z0-9]{6}(?:\\s|\\z)")
  assert_true(re_z.execute("sha256~abc123"[:]).matched())

  let re_brace = @rules.compile_pattern("lit-brace", "^\\$(?:\\d+|{\\d+})$")
  assert_true(re_brace.execute("${42}"[:]).matched())

  let re_bracket = @rules.compile_pattern("lit-bracket", "[^:]+:\\[[^]]+]")
  assert_true(re_bracket.execute("user:[pass]"[:]).matched())
}

///|
test "toml parser supports path-only rules and allowlist condition AND" {
  let sample =
    #|title = "Gitleaks Compat"
    #|
    #|[[rules]]
    #|id = "pkcs12-file"
    #|description = "PKCS12 key archive"
    #|path = '''(?i)^.*\.(p12|pfx)$'''
    #|
    #|[[rules]]
    #|id = "cond-rule"
    #|description = "Conditional Allowlist Rule"
    #|regex = '''ctok_[A-Za-z0-9]{16}'''
    #|keywords = ["ctok_"]
    #|
    #|  [[rules.allowlists]]
    #|  condition = "AND"
    #|  paths = ['''tests/.*''']
    #|  regexes = ['''ctok_demo_.*''']
    #|
  let compiled = @rules.compile_toml(sample)
  assert_eq(compiled.rules.length(), 2)
  assert_true(compiled.rules[0].regex is None)
  assert_true(compiled.rules[0].path_regex is Some(_))
  assert_eq(compiled.rules[1].allowlists[0].condition, @rules.And)
}

///|
test "toml parser preserves emoji and unicode in strings without corruption" {
  let sample =
    #|title = "MoonLeak 🚀 中文规则集"
    #|
    #|[[rules]]
    #|id = "emoji-desc-rule"
    #|description = "检测敏感密钥 🔐"
    #|regex = '''emtok_[A-Za-z0-9]{16}'''
    #|keywords = ["emtok_"]
    #|
  let parsed = @rules.parse_toml(sample)
  assert_eq(parsed.title, "MoonLeak 🚀 中文规则集")
  assert_eq(parsed.rules[0].description, "检测敏感密钥 🔐")
}

///|
test "toml parser skips unknown composite arrays and inline tables gracefully" {
  let sample =
    #|title = "ext-fields"
    #|extra_nums = [1, 2, 3]
    #|extra_table = { enabled = true, nested = [10, 20] }
    #|
    #|[[rules]]
    #|id = "ext-tok"
    #|description = "Rule with unknown metadata"
    #|regex = '''ext_[A-Za-z0-9]{16}'''
    #|keywords = ["ext_"]
    #|meta = { owner = "sec", ports = [80, 443] }
    #|
  let compiled = @rules.compile_toml(sample)
  assert_eq(compiled.rules.length(), 1)
  assert_eq(compiled.rules[0].def.id, "ext-tok")
}
