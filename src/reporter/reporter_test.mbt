///|
test "text report masks secrets and summarizes findings" {
  let scanner = @scanner.Scanner::default()
  let secret = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let findings = scanner.scan("OPENAI=" + secret, file=".env")
  let txt = @reporter.format_text(findings)
  assert_true(txt.contains("MoonLeak found 1 finding(s):"))
  assert_true(txt.contains("openai-api-key"))
  assert_true(txt.contains(".env:1:8"))
  assert_false(txt.contains(secret))
  assert_true(txt.contains("sk-p****2iO4"))
}

///|
test "text report empty findings message" {
  let txt = @reporter.format_text([])
  assert_true(txt.contains("no secrets or sensitive findings detected"))
}

///|
test "json report produces valid parseable json with summary" {
  let scanner = @scanner.Scanner::default()
  let secret = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let findings = scanner.scan("TOKEN=" + secret, file="ci.yml")
  let out = @reporter.format_json(findings)
  assert_true(@json.valid(out[:]))
  assert_true(out.contains("\"rule_id\": \"github-pat\""))
  assert_true(out.contains("\"critical\": 1"))
  assert_false(out.contains(secret))
}

///|
test "sarif 2.1.0 report includes schema, version, driver and physicalLocation" {
  let scanner = @scanner.Scanner::default()
  let secret = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let findings = scanner.scan("AWS=" + secret, file="deploy/prod.env")
  let sarif = @reporter.format_sarif(findings)
  assert_true(@json.valid(sarif[:]))
  assert_true(sarif.contains("\"version\": \"2.1.0\""))
  assert_true(sarif.contains("sarif-2.1.0.json"))
  assert_true(sarif.contains("\"ruleId\": \"aws-access-key-id\""))
  assert_true(sarif.contains("\"uri\": \"deploy/prod.env\""))
  assert_true(sarif.contains("\"primaryLocationLineHash\""))
  assert_false(sarif.contains(secret))
}
