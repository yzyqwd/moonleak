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
