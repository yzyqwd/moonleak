///|
test "reversible placeholder redaction satisfies restore(redact(text)) == text" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "ERROR 2026-12-09 Request failed for alice@acme.io\n" +
    "Using OPENAI_API_KEY=" +
    openai +
    "\n" +
    "Retry with same key: " +
    openai +
    "\n" +
    "Backup DB: postgres://ops:S3cr3tP4ssW0rd99@10.20.30.40:5432/prod\n"
  let findings = scanner.scan(raw, file="error.log")
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, findings)

  assert_false(redacted.contains(openai))
  assert_false(redacted.contains("S3cr3tP4ssW0rd99"))
  assert_false(redacted.contains("alice@acme.io"))
  assert_false(redacted.contains("10.20.30.40"))
  assert_true(redacted.contains("{{MOONLEAK_OPENAI_API_KEY_1}}"))
  assert_false(redacted.contains("{{MOONLEAK_OPENAI_API_KEY_2}}"))
  assert_eq(vault.restore(redacted), raw)

  let llm_reply = "Rotate {{MOONLEAK_OPENAI_API_KEY_1}} and notify {{MOONLEAK_PII_EMAIL_1}}."
  assert_eq(
    vault.restore(llm_reply),
    "Rotate " + openai + " and notify alice@acme.io.",
  )
}

///|
test "shared vault assigns consistent placeholders across multiple turns" {
  let scanner = @scanner.Scanner::default()
  let key1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let key2 = "sk-proj-" + "2Ab8cD4eF6gH0iJ3kL5mN7pQ9rS1tU4vW6xY8z"
  let vault = @vault.Vault::new()

  let turn1 = "First call: " + key1
  let r1 = vault.redact(turn1, scanner.scan(turn1))
  let turn2 = "Second call: " + key1 + " and fallback " + key2
  let r2 = vault.redact(turn2, scanner.scan(turn2))

  assert_eq(r1, "First call: {{MOONLEAK_OPENAI_API_KEY_1}}")
  assert_eq(
    r2, "Second call: {{MOONLEAK_OPENAI_API_KEY_1}} and fallback {{MOONLEAK_OPENAI_API_KEY_2}}",
  )
  assert_eq(vault.len(), 2)
  assert_eq(vault.restore(r1), turn1)
  assert_eq(vault.restore(r2), turn2)
}

///|
test "vault json serialization round-trip and invalid json handling" {
  let scanner = @scanner.Scanner::default()
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "TOKEN=" + gh
  let findings = scanner.scan(raw)
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, findings)
  let saved = vault.to_json_string()
  let loaded = @vault.Vault::from_json_string(saved)
  assert_eq(loaded.len(), 1)
  assert_eq(loaded.restore(redacted), raw)

  let mut failed = false
  try {
    let _ = @vault.Vault::from_json_string("{not valid json")
  } catch {
    @vault.InvalidVaultJson(_) => failed = true
  }
  assert_true(failed)
}

///|
test "mask and partial strategies redact without storing reversible placeholders" {
  let scanner = @scanner.Scanner::default()
  let openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "KEY=" + openai
  let findings = scanner.scan(raw)

  let mask_vault = @vault.Vault::new(strategy=Mask)
  assert_eq(mask_vault.redact(raw, findings), "KEY=[REDACTED:openai-api-key]")

  let partial_vault = @vault.Vault::new(strategy=Partial)
  assert_eq(partial_vault.redact(raw, findings), "KEY=sk-p****2iO4")
}

///|
test "unknown placeholder tokens are left untouched during restore" {
  let vault = @vault.Vault::new()
  let text = "Keep {{MOONLEAK_UNKNOWN_99}} and {{template_var}} intact"
  assert_eq(vault.restore(text), text)
}
