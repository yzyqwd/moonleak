///|
test "version returns semver string" {
  assert_eq(@moonleak.version(), "0.3.1")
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

///|
test "engine end-to-end emoji and full PEM private key redaction round-trip" {
  let engine = @moonleak.Engine::default(include_pii=true)
  let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
    "QyNTUxOQAAACB7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0wX2yZ4aB\n" +
    "-----END OPENSSH PRIVATE KEY-----"
  let raw = "🔥 紧急故障：联系 ops@acme-corp.io\n" +
    pem +
    "\n🚀 请排查权限"
  let (redacted, vault) = engine.redact(raw, file="crash.log")
  assert_false(redacted.contains("b3BlbnNzaC1rZXktdjE"))
  assert_false(redacted.contains("ops@acme-corp.io"))
  assert_true(redacted.contains("🔥 紧急故障"))
  assert_true(redacted.contains("🚀 请排查权限"))
  assert_eq(vault.restore(redacted), raw)
}

///|
test "engine respects ScanOptions use_ac_prefilter ablation toggle" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let text = "line1=ok\nOPENAI_API_KEY=" + key + "\nline3=ok\n"
  let opts_on = @scanner.ScanOptions::default()
  let opts_off : @scanner.ScanOptions = { ..opts_on, use_ac_prefilter: false, }
  let f_on = @moonleak.Engine::default(options=opts_on).scan(text)
  let f_off = @moonleak.Engine::default(options=opts_off).scan(text)
  assert_eq(f_on.length(), 1)
  assert_eq(f_off.length(), 1)
  assert_eq(f_on[0].rule_id, f_off[0].rule_id)
  assert_eq(f_on[0].start_offset, f_off[0].start_offset)
  assert_eq(f_on[0].end_offset, f_off[0].end_offset)
}

///|
test "engine end-to-end URL-encoded nested secret redact and lossless restore" {
  let engine = @moonleak.Engine::default()
  let enc = "sk%2Dproj%2D" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "GET https://api.acme.io/debug?token=" + enc + "&env=prod"
  let (redacted, vault) = engine.redact(raw, file="nginx.log")
  assert_false(redacted.contains(enc))
  assert_true(redacted.contains("{{MOONLEAK_OPENAI_API_KEY_1}}"))
  assert_eq(vault.restore(redacted), raw)
}

///|
test "engine end-to-end Base64 nested secret redact and streaming LLM restore" {
  let engine = @moonleak.Engine::default()
  // Base64 of `AKIA` + `4X9K2M7Q8V3N6P5R` -> split to avoid raw literal patterns
  let b64_aws = "QUtJ" + "QTRYOU" + "syTTdROFYzTjZQNVI="
  let raw = "k8s_secret: " + b64_aws + "\nstatus: failed"
  let (redacted, vault) = engine.redact(raw, file="k8s.yaml")
  assert_false(redacted.contains(b64_aws))
  assert_true(redacted.contains("{{MOONLEAK_AWS_ACCESS_KEY_ID_1}}"))
  let sr = vault.stream_restorer()
  let restored = sr.push("Check secret {{MOON") +
    sr.push("LEAK_AWS_ACCESS_KEY_ID_1}} now!") +
    sr.finish()
  assert_eq(restored, "Check secret " + b64_aws + " now!")
  assert_eq(vault.restore(redacted), raw)
}

///|
test "engine redact_with_policy applies mixed category and rule policies" {
  let engine = @moonleak.Engine::default(include_pii=true)
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "Email alice@acme.io Key=" + key
  let by_cat : Map[@rules.RuleCategory, @vault.RedactStrategy] = Map([])
  by_cat.set(@rules.Ai, @vault.Mask)
  let policy : @vault.RedactPolicy = {
    default_strategy: @vault.Placeholder,
    by_category: by_cat,
    by_rule: Map([]),
  }
  let (redacted, vault) = engine.redact_with_policy(raw, policy)
  assert_true(redacted.contains("{{MOONLEAK_PII_EMAIL_1}}"))
  assert_true(redacted.contains("[REDACTED:openai-api-key]"))
  assert_eq(
    vault.restore(redacted),
    "Email alice@acme.io Key=[REDACTED:openai-api-key]",
  )
}

///|
test "engine strict structural validation rejects fake github token and keeps valid token" {
  let p = "9Xm2kPq7vL4nR8wT1zB5cY3fH6jD0s"
  let valid_gh = "ghp_" + p + @scanner.github_token_crc32_suffix(p)
  let fake_gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    reject_invalid_structure: true,
  }
  let engine = @moonleak.Engine::default(options=opts)
  let findings = engine.scan("A=" + valid_gh + "\nB=" + fake_gh)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].secret, valid_gh)
}

///|
test "single-import root API: scan, has_secrets, redact, redact_with_map, and shared-vault multi-file map" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let yaml_cfg = "api_key: " + key + "\nport: 8080\n"
  let clean_cfg = "port: 8080\nmode: prod\n"

  // Zero-boilerplate top-level helpers using only `@moonleak`
  assert_true(@moonleak.has_secrets(yaml_cfg, file="cfg.yaml"))
  assert_false(@moonleak.has_secrets(clean_cfg, file="clean.yaml"))
  let hits : Array[@moonleak.Finding] = @moonleak.scan(
    yaml_cfg,
    file="cfg.yaml",
  )
  assert_eq(hits.length(), 1)

  let (red_plain, v1) = @moonleak.redact(yaml_cfg, file="cfg.yaml")
  assert_false(red_plain.contains(key))
  assert_eq(v1.restore(red_plain), yaml_cfg)

  let (red_yaml, v2, rmap) = @moonleak.redact_with_map(
    yaml_cfg,
    file="cfg.yaml",
  )
  // Auto syntax detection quotes YAML placeholder and preserves lossless restore
  assert_true(red_yaml.contains("\"{{MOONLEAK_OPENAI_API_KEY_1}}\""))
  match rmap.restore_checked(red_yaml, v2) {
    Ok((restored, cnt, ExactSnapshotVerified)) => {
      assert_eq(restored, yaml_cfg)
      assert_eq(cnt, 1)
    }
    _ => fail("expected ExactSnapshotVerified via single-import root API")
  }

  // Multi-file shared Vault + per-file RedactionMap (for Repomix / Maria integrations)
  let engine = @moonleak.Engine::default(include_pii=true)
  let shared_vault = @moonleak.Vault::new()
  let (view_a, map_a) = engine.redact_with_vault_and_map(
    yaml_cfg,
    shared_vault,
    file="a.yaml",
  )
  let doc_b = "{\"key\":\"" + key + "\",\"owner\":\"ops@acme.test\"}\n"
  let (view_b, map_b) = engine.redact_with_vault_and_map(
    doc_b,
    shared_vault,
    file="b.json",
  )
  // Same secret reuses identical placeholder across both files
  assert_true(view_a.contains("{{MOONLEAK_OPENAI_API_KEY_1}}"))
  assert_true(view_b.contains("{{MOONLEAK_OPENAI_API_KEY_1}}"))
  assert_true(view_b.contains("{{MOONLEAK_PII_EMAIL_1}}"))
  assert_eq(map_a.restore(view_a, shared_vault), yaml_cfg)
  assert_eq(map_b.restore(view_b, shared_vault), doc_b)
}
