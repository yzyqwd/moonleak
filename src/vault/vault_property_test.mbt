///|
priv struct VaultPropRng {
  mut state : UInt32
}

///|
fn VaultPropRng::new(seed : UInt32) -> VaultPropRng {
  { state: if seed == 0U { 0x12345678U } else { seed }, }
}

///|
fn VaultPropRng::next_u32(self : VaultPropRng) -> UInt32 {
  let mut x = self.state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.state = x
  x
}

///|
fn VaultPropRng::next_int(self : VaultPropRng, bound : Int32) -> Int32 {
  if bound <= 0 {
    return 0
  }
  (self.next_u32() % bound.reinterpret_as_uint()).reinterpret_as_int()
}

///|
fn prop_rand_alnum(rng : VaultPropRng, len : Int32) -> String {
  let alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
  let alen = alpha.length()
  let buf = StringBuilder()
  for i = 0; i < len; i = i + 1 {
    let _ = i
    let idx = rng.next_int(alen)
    buf.write_view(alpha[idx:idx + 1])
  }
  buf.to_string()
}

///|
fn prop_rand_upper_alnum(rng : VaultPropRng, len : Int32) -> String {
  let alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
  let alen = alpha.length()
  let buf = StringBuilder()
  for i = 0; i < len; i = i + 1 {
    let _ = i
    let idx = rng.next_int(alen)
    buf.write_view(alpha[idx:idx + 1])
  }
  buf.to_string()
}

///|
fn prop_make_secret(rng : VaultPropRng, kind : Int32) -> String {
  match kind % 6 {
    0 => "sk-proj-" + prop_rand_alnum(rng, 38)
    1 => "ghp_" + prop_rand_alnum(rng, 36)
    2 => "AKIA" + prop_rand_upper_alnum(rng, 16)
    3 => "AIza" + prop_rand_alnum(rng, 35)
    4 => "sk_live_" + prop_rand_alnum(rng, 24)
    _ => "user" + prop_rand_alnum(rng, 6) + "@acme-corp.io"
  }
}

///|
fn prop_random_stream_restore_chars(
  rng : VaultPropRng,
  vault : @vault.Vault,
  text : String,
) -> String {
  let chars : Array[Char] = []
  for ch in text {
    chars.push(ch)
  }
  let sr = vault.stream_restorer()
  let out = StringBuilder()
  let n = chars.length()
  let mut i = 0
  while i < n {
    let step = 1 + rng.next_int(17)
    let end = if i + step < n { i + step } else { n }
    let chunk = StringBuilder()
    for k = i; k < end; k = k + 1 {
      chunk.write_char(chars[k])
    }
    out.write_string(sr.push(chunk.to_string()))
    i = end
  }
  out.write_string(sr.finish())
  out.to_string()
}

///|
fn prop_random_stream_restore_bytes(
  rng : VaultPropRng,
  vault : @vault.Vault,
  text : String,
) -> String {
  let raw = str_to_utf8(text)
  let sr = vault.stream_restorer()
  let out = StringBuilder()
  let n = raw.length()
  let mut i = 0
  while i < n {
    let step = 1 + rng.next_int(11)
    let end = if i + step < n { i + step } else { n }
    let slice : Array[Byte] = []
    for k = i; k < end; k = k + 1 {
      slice.push(raw[k])
    }
    out.write_string(sr.push_bytes(Bytes::from_array(slice)))
    i = end
  }
  out.write_string(sr.finish())
  out.to_string()
}

///|
test "prop_vault: 40 randomized documents satisfy lossless round-trip invariant" {
  let rng = VaultPropRng::new(0xA1A1A1U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  let noises = [
    "INFO ok ", "WARN {brace} ", "{{var}} ", "中文日志🚀 ", "🔥 line\n",
    "cfg={{{x}}} ", "\r\nnext=",
  ]
  for trial = 0; trial < 40; trial = trial + 1 {
    let _ = trial
    let doc = StringBuilder()
    let secrets : Array[String] = []
    let count = 1 + rng.next_int(8)
    for k = 0; k < count; k = k + 1 {
      let _ = k
      doc.write_string(noises[rng.next_int(noises.length())])
      let sec = prop_make_secret(rng, rng.next_int(6))
      secrets.push(sec)
      doc.write_string("VAL=")
      doc.write_string(sec)
      doc.write_string(" ")
    }
    let raw = doc.to_string()
    let vault = @vault.Vault::new()
    let findings = scanner.scan(raw)
    let redacted = vault.redact(raw, findings)
    assert_eq(vault.restore(redacted), raw)
    // Every detected entry must not leak in plaintext
    for entry in vault.entries() {
      assert_false(redacted.contains(entry.original))
    }
  }
}

///|
test "prop_vault: repeated redact on already redacted text is strictly idempotent (25 trials)" {
  let rng = VaultPropRng::new(0xB2B2B2U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  for trial = 0; trial < 25; trial = trial + 1 {
    let _ = trial
    let s1 = prop_make_secret(rng, trial)
    let s2 = prop_make_secret(rng, trial + 1)
    let raw = "first=" + s1 + "\nsecond=" + s2 + "\nrepeat=" + s1
    let vault = @vault.Vault::new()
    let r1 = vault.redact(raw, scanner.scan(raw))
    let r2 = vault.redact(r1, scanner.scan(r1))
    assert_eq(r2, r1)
    assert_eq(vault.restore(r2), raw)
  }
}

///|
test "prop_vault: JSON serialization + deserialization preserves exact restore (25 trials)" {
  let rng = VaultPropRng::new(0xC3C3C3U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  for trial = 0; trial < 25; trial = trial + 1 {
    let _ = trial
    let s1 = prop_make_secret(rng, trial)
    let s2 = prop_make_secret(rng, trial + 2)
    let raw = "🚀 a=" + s1 + " | b=" + s2 + " | 中文"
    let vault = @vault.Vault::new()
    let redacted = vault.redact(raw, scanner.scan(raw))
    let json = vault.to_json_string()
    let reloaded = @vault.Vault::from_json_string(json)
    assert_eq(reloaded.len(), vault.len())
    assert_eq(reloaded.restore(redacted), raw)
  }
}

///|
test "prop_vault: StreamRestorer random char chunks equal Vault::restore (40 trials)" {
  let rng = VaultPropRng::new(0xD4D4D4U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  for trial = 0; trial < 40; trial = trial + 1 {
    let _ = trial
    let s1 = prop_make_secret(rng, trial)
    let s2 = prop_make_secret(rng, trial + 3)
    let raw = "🚀{prefix}" + s1 + "{{plain}}" + s2 + "{{{" + s1 + "}}}🔥"
    let vault = @vault.Vault::new()
    let redacted = vault.redact(raw, scanner.scan(raw))
    let expected = vault.restore(redacted)
    assert_eq(expected, raw)
    assert_eq(prop_random_stream_restore_chars(rng, vault, redacted), expected)
  }
}

///|
test "prop_vault: StreamRestorer random UTF-8 byte chunks equal Vault::restore (40 trials)" {
  let rng = VaultPropRng::new(0xE5E5E5U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  for trial = 0; trial < 40; trial = trial + 1 {
    let _ = trial
    let s1 = prop_make_secret(rng, trial)
    let s2 = prop_make_secret(rng, trial + 4)
    let raw = "告警🔥：" + s1 + " -> 日本語 café 🚀 " + s2 + " ✅"
    let vault = @vault.Vault::new()
    let redacted = vault.redact(raw, scanner.scan(raw))
    let expected = vault.restore(redacted)
    assert_eq(expected, raw)
    assert_eq(prop_random_stream_restore_bytes(rng, vault, redacted), expected)
  }
}

///|
test "prop_vault: StreamRestorer and Vault::restore agree on drifted whitespace & case (30 trials)" {
  let rng = VaultPropRng::new(0xF6F6F6U)
  let scanner = @scanner.Scanner::default()
  for trial = 0; trial < 30; trial = trial + 1 {
    let _ = trial
    let s1 = prop_make_secret(rng, 0)
    let s2 = prop_make_secret(rng, 1)
    let vault = @vault.Vault::new()
    let _ = vault.redact(
      "a=" + s1 + " b=" + s2,
      scanner.scan("a=" + s1 + " b=" + s2),
    )
    let lpad = if rng.next_int(2) == 0 { " " } else { "  \t" }
    let rpad = if rng.next_int(2) == 0 { " " } else { "\t " }
    let text = "1={{" +
      lpad +
      "moonleak_openai_api_key_1" +
      rpad +
      "}} 2={{ MoonLeak_GitHub_Pat_1 }} 3={{MOONLEAK_UNKNOWN_9}}"
    let expected = vault.restore(text)
    assert_true(expected.contains(s1))
    assert_true(expected.contains(s2))
    assert_true(expected.contains("{{MOONLEAK_UNKNOWN_9}}"))
    assert_eq(prop_random_stream_restore_chars(rng, vault, text), expected)
    assert_eq(prop_random_stream_restore_bytes(rng, vault, text), expected)
  }
}

///|
test "prop_vault: multi-turn persisted Vault keeps monotonic counters and stable placeholders" {
  let rng = VaultPropRng::new(0x112233U)
  let scanner = @scanner.Scanner::default()
  let mut vault = @vault.Vault::new()
  let mut first_placeholder = ""
  let first_secret = prop_make_secret(rng, 0)
  for turn = 0; turn < 5; turn = turn + 1 {
    let fresh = prop_make_secret(rng, 0)
    let msg = "turn=" +
      turn.to_string() +
      " old=" +
      first_secret +
      " new=" +
      fresh
    let redacted = vault.redact(msg, scanner.scan(msg))
    assert_eq(vault.restore(redacted), msg)
    if turn == 0 {
      first_placeholder = vault.entries()[0].placeholder
    } else {
      assert_true(redacted.contains(first_placeholder))
    }
    // Round-trip through JSON after every turn
    vault = @vault.Vault::from_json_string(vault.to_json_string())
  }
  assert_eq(vault.len(), 6)
}

///|
test "prop_vault: duplicate secrets within same doc reuse exact same placeholder" {
  let rng = VaultPropRng::new(0x223344U)
  let scanner = @scanner.Scanner::default()
  let s = prop_make_secret(rng, 1)
  let raw = "k1=" + s + "\nk2=" + s + "\nk3=" + s
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_eq(vault.len(), 1)
  assert_eq(vault.entries()[0].occurrences, 3)
  assert_eq(vault.restore(redacted), raw)
}

///|
test "prop_vault: pre-existing literal placeholders never collide across 20 trials" {
  let rng = VaultPropRng::new(0x334455U)
  let scanner = @scanner.Scanner::default()
  for trial = 0; trial < 20; trial = trial + 1 {
    let _ = trial
    let s = prop_make_secret(rng, 2)
    let raw = "doc={{MOONLEAK_AWS_ACCESS_KEY_ID_1}} {{ moonleak_aws_access_key_id_2 }} real=" +
      s
    let vault = @vault.Vault::new()
    let redacted = vault.redact(raw, scanner.scan(raw))
    assert_true(redacted.contains("{{MOONLEAK_AWS_ACCESS_KEY_ID_3}}"))
    assert_eq(vault.restore(redacted), raw)
  }
}

///|
test "prop_vault: Mask and Partial strategies never populate reversible Vault entries" {
  let rng = VaultPropRng::new(0x445566U)
  let scanner = @scanner.Scanner::default()
  let s = prop_make_secret(rng, 0)
  let raw = "OPENAI_API_KEY=" + s
  let v_mask = @vault.Vault::new(strategy=@vault.Mask)
  let r_mask = v_mask.redact(raw, scanner.scan(raw))
  assert_eq(v_mask.len(), 0)
  assert_false(r_mask.contains(s))

  let v_part = @vault.Vault::new(strategy=@vault.Partial)
  let r_part = v_part.redact(raw, scanner.scan(raw))
  assert_eq(v_part.len(), 0)
  assert_false(r_part.contains(s))
  assert_true(r_part.contains("****"))
}

///|
test "prop_vault: partial_mask never panics on arbitrary Unicode & short strings" {
  let inputs = [
    "", "a", "ab", "123456", "1234567", "🚀🔥🎉✨🌟💡🎯", "中文密码测试密钥1234567890",
  ]
  for s in inputs {
    let masked = @vault.partial_mask(s)
    assert_true(masked.contains("****"))
  }
}

///|
test "prop_vault: restore never re-expands secret values containing braces or placeholders" {
  let vault = @vault.Vault::from_json_string(
    "{\"version\":\"1\",\"entries\":[{\"placeholder\":\"{{MOONLEAK_GENERIC_1}}\",\"original\":\"val={{MOONLEAK_GENERIC_2}}\",\"rule_id\":\"generic\",\"category\":\"generic\",\"occurrences\":1},{\"placeholder\":\"{{MOONLEAK_GENERIC_2}}\",\"original\":\"SHOULD_NOT_EXPAND\",\"rule_id\":\"generic\",\"category\":\"generic\",\"occurrences\":1}]}",
  )
  let out = vault.restore("x={{MOONLEAK_GENERIC_1}}")
  assert_eq(out, "x=val={{MOONLEAK_GENERIC_2}}")
  assert_eq(
    stream_restore_fixed_str_chunks(vault, "x={{MOONLEAK_GENERIC_1}}", 2),
    out,
  )
}

///|
test "prop_vault: StreamRestorer handles adversarial dense brace storms matching Vault::restore" {
  let rng = VaultPropRng::new(0x556677U)
  let scanner = @scanner.Scanner::default()
  let s = prop_make_secret(rng, 2)
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + s, scanner.scan("K=" + s))
  let storm = "{{{{{{ {{{ MOONLEAK_AWS_ACCESS_KEY_ID_1 }}} }}}} {{ }} {{{MOONLEAK_}} {{MOONLEAK_BAD_1}"
  let expected = vault.restore(storm)
  assert_true(expected.contains(s))
  for sz = 1; sz <= 9; sz = sz + 1 {
    assert_eq(stream_restore_fixed_str_chunks(vault, storm, sz), expected)
  }
}

///|
test "prop_vault: find_unrestored_placeholders ignores clean restored output and flags bare/corrupted tokens" {
  let scanner = @scanner.Scanner::default()
  let s = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let redacted = vault.redact("A=" + s, scanner.scan("A=" + s))
  let clean = vault.restore(redacted)
  assert_eq(@vault.find_unrestored_placeholders(clean).length(), 0)

  let messy = "a={{MOONLEAK_AWS_ACCESS_KEY_ID_l}} b=MOONLEAK_FOO_2 c={{ moonleak_bar_3 }} d=moonleak_foo_2"
  let hits = @vault.find_unrestored_placeholders(messy)
  assert_true(hits.length() >= 3)

  // R7: ordinary environment variable names like `MOONLEAK_VAULT_KEY` MUST NOT be flagged
  let normal_env = "{\"owner\":\"alice@moonlab.test\",\"keyEnv\":\"MOONLEAK_VAULT_KEY\",\"mode\":\"MOONLEAK_DEBUG\"}"
  assert_eq(@vault.find_unrestored_placeholders(normal_env).length(), 0)
}

///|
test "prop_vault: empty text and zero findings are O(1) no-ops" {
  let vault = @vault.Vault::new()
  assert_eq(vault.redact("", []), "")
  assert_eq(vault.redact("clean text 🚀", []), "clean text 🚀")
  assert_eq(vault.restore(""), "")
  assert_eq(vault.restore("{{MOONLEAK_X_1}}"), "{{MOONLEAK_X_1}}")
}

///|
test "prop_vault: malformed Vault JSON raises InvalidVaultJson cleanly" {
  let bad_inputs = [
    "", "[]", "{}", "{\"entries\":\"bad\"}", "{\"entries\":[{}]}",
  ]
  for raw in bad_inputs {
    let failed = try {
      ignore(@vault.Vault::from_json_string(raw))
      false
    } catch {
      _ => true
    }
    assert_true(failed)
  }
}

///|
test "prop_vault: mixed RedactPolicy preserves reversible PII while masking private keys" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let pem = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "-----END RSA PRIVATE KEY-----"
  let raw = "owner=alice@acme.io\n" + pem + "\nend"
  let by_cat : Map[@rules.RuleCategory, @vault.RedactStrategy] = Map([])
  by_cat.set(@rules.PrivateKey, @vault.Mask)
  let vault = @vault.Vault::with_policy({
    default_strategy: @vault.Placeholder,
    by_category: by_cat,
    by_rule: Map([]),
  })
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_true(redacted.contains("{{MOONLEAK_PII_EMAIL_1}}"))
  assert_true(redacted.contains("[REDACTED:private-key-pem]"))
  assert_false(redacted.contains("MIIEpAIBAAKCAQEA"))
  assert_eq(vault.len(), 1)
  let restored = vault.restore(redacted)
  assert_true(restored.contains("alice@acme.io"))
  assert_true(restored.contains("[REDACTED:private-key-pem]"))
}
