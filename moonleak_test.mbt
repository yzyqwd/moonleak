///|
test "version returns semver string" {
  assert_eq(@moonleak.version(), "0.1.0")
}

///|
test "engine end-to-end scan, reversible redact/restore and sarif export" {
  let engine = @moonleak.Engine::default(include_pii=true)
  assert_eq(engine.rule_count(), 44)

  let fake_openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let fake_gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw_prompt = "Debug log from ops@acme-corp.io:\n" +
    "OPENAI_API_KEY=" +
    fake_openai +
    "\n" +
    "GITHUB_TOKEN=" +
    fake_gh +
    "\n" +
    "Retry with " +
    fake_openai +
    "\n"

  let findings = engine.scan(raw_prompt, file="incident.log")
  assert_eq(findings.length(), 4)

  let (redacted, vault) = engine.redact(raw_prompt, file="incident.log")
  assert_false(redacted.contains(fake_openai))
  assert_false(redacted.contains(fake_gh))
  assert_false(redacted.contains("ops@acme-corp.io"))
  assert_eq(vault.len(), 3)
  assert_eq(vault.restore(redacted), raw_prompt)

  let sarif = engine.report(findings, format=Sarif)
  assert_true(sarif.contains("\"version\": \"2.1.0\""))
  assert_true(sarif.contains("openai-api-key"))
  assert_false(sarif.contains(fake_openai))

  let json_out = engine.report(findings, format=Json)
  assert_true(json_out.contains("\"tool\": \"moonleak\""))
  assert_false(json_out.contains(fake_gh))
}

///|
test "engine loads custom gitleaks toml ruleset" {
  let custom_toml =
    #|title = "My Service Rules"
    #|
    #|[[rules]]
    #|id = "acme-service-token"
    #|description = "Acme Internal Service Token"
    #|regex = '''acme_live_[A-Za-z0-9]{24}'''
    #|keywords = ["acme_live_"]
    #|entropy = 3.2
    #|severity = "critical"
    #|
  let engine = @moonleak.Engine::from_toml(custom_toml)
  assert_eq(engine.rule_count(), 1)
  let token = "acme_live_" + "9Km3pQ7vR2xT5wZ8bN4cF6hJ"
  let (redacted, vault) = engine.redact("header=" + token)
  assert_eq(redacted, "header={{MOONLEAK_ACME_SERVICE_TOKEN_1}}")
  assert_eq(vault.restore(redacted), "header=" + token)
}

///|
test "engine scans git diff and reports clean when no secrets added" {
  let engine = @moonleak.Engine::default()
  let clean_diff =
    #|diff --git a/src/lib.mbt b/src/lib.mbt
    #|--- a/src/lib.mbt
    #|+++ b/src/lib.mbt
    #|@@ -1,2 +1,3 @@
    #| pub fn add(a : Int, b : Int) -> Int {
    #|+  a + b
    #| }
    #|
  assert_eq(engine.scan_diff(clean_diff).length(), 0)
}
