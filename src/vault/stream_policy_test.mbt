///|
fn str_to_utf8(s : String) -> Bytes {
  let arr : Array[Byte] = []
  for ch in s {
    let cp = ch.to_int()
    if cp <= 0x7F {
      arr.push(cp.to_byte())
    } else if cp <= 0x7FF {
      arr.push((0xC0 | (cp >> 6)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp <= 0xFFFF {
      arr.push((0xE0 | (cp >> 12)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      arr.push((0xF0 | (cp >> 18)).to_byte())
      arr.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(arr)
}

///|
fn stream_restore_fixed_str_chunks(
  vault : @vault.Vault,
  text : String,
  chunk_size : Int32,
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
    let end = if i + chunk_size < n { i + chunk_size } else { n }
    let chunk_buf = StringBuilder()
    for k = i; k < end; k = k + 1 {
      chunk_buf.write_char(chars[k])
    }
    out.write_string(sr.push(chunk_buf.to_string()))
    i = end
  }
  out.write_string(sr.finish())
  out.to_string()
}

///|
fn stream_restore_fixed_byte_chunks(
  vault : @vault.Vault,
  text : String,
  chunk_size : Int32,
) -> String {
  let sr = vault.stream_restorer()
  let raw = str_to_utf8(text)
  let out = StringBuilder()
  let n = raw.length()
  let mut i = 0
  while i < n {
    let end = if i + chunk_size < n { i + chunk_size } else { n }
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

// ==================== RedactPolicy Priority Tests ====================

///|
test "policy: default strategy applies when no overrides match" {
  let policy = @vault.RedactPolicy::default(strategy=Mask)
  assert_eq(policy.resolve("openai-api-key", @rules.Ai), @vault.Mask)
}

///|
test "policy: by_category overrides default_strategy" {
  let by_cat : Map[@rules.RuleCategory, @vault.RedactStrategy] = Map([])
  by_cat.set(@rules.PrivateKey, @vault.Mask)
  by_cat.set(@rules.Pii, @vault.Partial)
  let policy : @vault.RedactPolicy = {
    default_strategy: @vault.Placeholder,
    by_category: by_cat,
    by_rule: Map([]),
  }
  assert_eq(policy.resolve("private-key-pem", @rules.PrivateKey), @vault.Mask)
  assert_eq(policy.resolve("pii-email", @rules.Pii), @vault.Partial)
  assert_eq(policy.resolve("openai-api-key", @rules.Ai), @vault.Placeholder)
}

///|
test "policy: by_rule overrides both by_category and default_strategy" {
  let by_cat : Map[@rules.RuleCategory, @vault.RedactStrategy] = Map([])
  by_cat.set(@rules.Vcs, @vault.Mask)
  let by_rule : Map[String, @vault.RedactStrategy] = Map([])
  by_rule.set("github-pat", @vault.Partial)
  let policy : @vault.RedactPolicy = {
    default_strategy: @vault.Placeholder,
    by_category: by_cat,
    by_rule,
  }
  assert_eq(policy.resolve("github-pat", @rules.Vcs), @vault.Partial)
  assert_eq(policy.resolve("gitlab-pat", @rules.Vcs), @vault.Mask)
  assert_eq(policy.resolve("openai-api-key", @rules.Ai), @vault.Placeholder)
}

///|
test "policy: Vault::with_policy mixes reversible placeholder, mask and partial in one doc" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "user=alice@acme.io openai=" + openai + " gh=" + gh

  let by_cat : Map[@rules.RuleCategory, @vault.RedactStrategy] = Map([])
  by_cat.set(@rules.Pii, @vault.Placeholder)
  by_cat.set(@rules.Ai, @vault.Mask)
  let by_rule : Map[String, @vault.RedactStrategy] = Map([])
  by_rule.set("github-pat", @vault.Partial)

  let vault = @vault.Vault::with_policy({
    default_strategy: @vault.Placeholder,
    by_category: by_cat,
    by_rule,
  })
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_true(redacted.contains("{{MOONLEAK_PII_EMAIL_1}}"))
  assert_true(redacted.contains("[REDACTED:openai-api-key]"))
  assert_true(redacted.contains("ghp_****H1jK"))
  assert_false(redacted.contains(openai))
  assert_false(redacted.contains(gh))
  assert_eq(vault.len(), 1)
  // Restoring recovers only the Placeholder-governed PII
  let restored = vault.restore(redacted)
  assert_true(restored.contains("alice@acme.io"))
  assert_true(restored.contains("[REDACTED:openai-api-key]"))
}

// ==================== StreamRestorer Tests ====================

///|
test "stream: restores placeholder split across 4 irregular LLM chunks" {
  let scanner = @scanner.Scanner::default()
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + key, scanner.scan("K=" + key))

  let sr = vault.stream_restorer()
  let p1 = sr.push("Rotate {{MOON")
  let p2 = sr.push("LEAK_OPENAI_")
  let p3 = sr.push("API_KEY_1}")
  let p4 = sr.push("} immediately!")
  let p5 = sr.finish()
  assert_eq(p1, "Rotate ")
  assert_eq(p2, "")
  assert_eq(p3, "")
  assert_eq(p4, key + " immediately!")
  assert_eq(p5, "")
  assert_eq(sr.restored_count(), 1)
}

///|
test "stream: chunk_size=1 single code-unit push matches full restore exactly" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "Hi alice@acme.io, use " +
    k1 +
    " and " +
    k2 +
    " (again: " +
    k1 +
    ")."
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_eq(stream_restore_fixed_str_chunks(vault, redacted, 1), raw)
}

///|
test "stream: arbitrary chunk sizes 2, 3, 5, 7, 11, 13, 17 match full restore identically" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let raw = "Step 1: " +
    k1 +
    "\nStep 2: ops@acme.io -> " +
    k2 +
    "\nEnd: {plain} {{var}} " +
    k1
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  let sizes : Array[Int32] = [2, 3, 5, 7, 11, 13, 17]
  for sz in sizes {
    assert_eq(stream_restore_fixed_str_chunks(vault, redacted, sz), raw)
  }
}

///|
test "stream: handles extra leading braces {{{MOONLEAK_...}}} without eating outer brace" {
  let scanner = @scanner.Scanner::default()
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + key, scanner.scan("K=" + key))

  let reply = "json={{{MOONLEAK_OPENAI_API_KEY_1}}} & {{{{MOONLEAK_OPENAI_API_KEY_1}}}}"
  let expected = "json={" + key + "} & {{" + key + "}}"
  assert_eq(stream_restore_fixed_str_chunks(vault, reply, 1), expected)
  assert_eq(stream_restore_fixed_str_chunks(vault, reply, 4), expected)
}

///|
test "stream: unknown placeholder passes through Fail-Open across chunk boundaries" {
  let scanner = @scanner.Scanner::default()
  let key = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let vault = @vault.Vault::new()
  let _ = vault.redact("T=" + key, scanner.scan("T=" + key))

  let expected = "keep {{MOONLEAK_UNKNOWN_99}} and fix " + key
  let sr = vault.stream_restorer()
  let out = sr.push("keep {{MOONLEAK_UNK") +
    sr.push("NOWN_99}} and fix {{MOON") +
    sr.push("LEAK_GITHUB_PAT_1}}") +
    sr.finish()
  assert_eq(out, expected)
  assert_eq(sr.restored_count(), 1)
}

///|
test "stream: false prefix collisions release promptly and never block subsequent tokens" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("A=" + key, scanner.scan("A=" + key))

  let text = "{{MOONLIGHT}} {{MOONLEAK_BAD\n{{MOONLEAK_ONE}two {{MOONLEAK_AWS_ACCESS_KEY_ID_1}}"
  let expected = "{{MOONLIGHT}} {{MOONLEAK_BAD\n{{MOONLEAK_ONE}two " + key
  assert_eq(stream_restore_fixed_str_chunks(vault, text, 1), expected)
  assert_eq(stream_restore_fixed_str_chunks(vault, text, 5), expected)
}

///|
test "stream: finish flushes truncated trailing placeholder and is idempotent" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("A=" + key, scanner.scan("A=" + key))

  let sr = vault.stream_restorer()
  let a = sr.push("prefix {{MOONLEAK_AWS")
  assert_eq(a, "prefix ")
  let b = sr.finish()
  assert_eq(b, "{{MOONLEAK_AWS")
  // Subsequent finish or push after close returns empty string safely
  assert_eq(sr.finish(), "")
  assert_eq(sr.push("ignored"), "")
}

///|
test "stream: finish flushes trailing single closing brace safely" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("A=" + key, scanner.scan("A=" + key))

  let sr = vault.stream_restorer()
  let a = sr.push("tail {{MOONLEAK_AWS_1}")
  assert_eq(a, "tail ")
  assert_eq(sr.finish(), "{{MOONLEAK_AWS_1}")
}

///|
test "stream: empty vault streams text immediately without buffering" {
  let vault = @vault.Vault::new()
  let sr = vault.stream_restorer()
  assert_eq(sr.push("hello {{MOON"), "hello {{MOON")
  assert_eq(sr.push("LEAK_X_1}}"), "LEAK_X_1}}")
  assert_eq(sr.finish(), "")
  assert_eq(sr.restored_count(), 0)
}

///|
test "stream: overlong non-terminating token (>128 chars) aborts buffering cleanly" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("A=" + key, scanner.scan("A=" + key))

  let buf = StringBuilder()
  buf.write_string("{{MOONLEAK_")
  for i = 0; i < 140; i = i + 1 {
    let _ = i
    buf.write_char('A')
  }
  buf.write_string("}} real={{MOONLEAK_AWS_ACCESS_KEY_ID_1}}")
  let text = buf.to_string()
  let expected = vault.restore(text)
  assert_true(expected.contains(key))
  assert_eq(stream_restore_fixed_str_chunks(vault, text, 7), expected)
}

///|
test "stream: push_bytes 1-byte chunks preserve 4-byte Emojis, CJK and placeholders" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "🚀 告警：中文日志 🔥 用户 alice@acme.io 密钥=" +
    key +
    " 🎉 café"
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_eq(stream_restore_fixed_byte_chunks(vault, redacted, 1), raw)
}

///|
test "stream: push_bytes 2, 3, 5-byte chunks match full restore identically" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let key = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "🔥 排障步骤：检查 " +
    key +
    " 并通知 ops@acme.io 🚀✅"
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  let sizes : Array[Int32] = [2, 3, 5, 9]
  for sz in sizes {
    assert_eq(stream_restore_fixed_byte_chunks(vault, redacted, sz), raw)
  }
}

///|
test "stream: push preserves Emojis mixed with placeholders at 1-char granularity" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let raw = "🚀=" + key + "🔥"
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_eq(stream_restore_fixed_str_chunks(vault, redacted, 1), raw)
}

///|
test "stream: push_bytes handles malformed UTF-8 bytes Fail-Open without panicking" {
  let vault = @vault.Vault::new()
  let sr = vault.stream_restorer()
  let bad = Bytes::from_array([b'\x61', b'\xFF', b'\xFE', b'\x62'])
  let out = sr.push_bytes(bad) + sr.finish()
  assert_eq(out, "a\u{FFFD}\u{FFFD}b")
}

///|
test "stream: push_bytes finish flushes incomplete trailing UTF-8 sequence as replacement char" {
  let vault = @vault.Vault::new()
  let sr = vault.stream_restorer()
  // Leading 2 bytes of a 4-byte UTF-8 Emoji (🚀 = F0 9F 9A 80) truncated at EOF
  let truncated = Bytes::from_array([b'\x68', b'\x69', b'\xF0', b'\x9F'])
  let p1 = sr.push_bytes(truncated)
  let p2 = sr.finish()
  assert_eq(p1, "hi")
  assert_eq(p2, "\u{FFFD}")
}

///|
test "stream: restores multi-line PEM private key block cleanly from streamed reply" {
  let scanner = @scanner.Scanner::default()
  let pem = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "-----END RSA PRIVATE KEY-----"
  let raw = "Here is your fixed config:\n" + pem + "\nDone."
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_false(redacted.contains("MIIEpAIBAAKCAQEA"))
  assert_eq(stream_restore_fixed_str_chunks(vault, redacted, 3), raw)
  assert_eq(stream_restore_fixed_byte_chunks(vault, redacted, 2), raw)
}

///|
test "stream: back-to-back adjacent placeholders with no separator restore cleanly" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let vault = @vault.Vault::new()
  let _ = vault.redact(
    "a=" + k1 + " b=" + k2,
    scanner.scan("a=" + k1 + " b=" + k2),
  )

  let reply = "{{MOONLEAK_AWS_ACCESS_KEY_ID_1}}{{MOONLEAK_GITHUB_PAT_1}}"
  assert_eq(stream_restore_fixed_str_chunks(vault, reply, 3), k1 + k2)
  assert_eq(stream_restore_fixed_byte_chunks(vault, reply, 2), k1 + k2)
}

///|
test "stream: empty chunks interleaved between tokens are no-ops" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + key, scanner.scan("K=" + key))

  let sr = vault.stream_restorer()
  let out = sr.push("") +
    sr.push("{{MOON") +
    sr.push("") +
    sr.push("LEAK_AWS_ACCESS_KEY_ID_1") +
    sr.push("") +
    sr.push("}}") +
    sr.push_bytes(b"") +
    sr.finish()
  assert_eq(out, key)
}

///|
test "stream: restored_count tracks multiple repeated placeholder restorations accurately" {
  let scanner = @scanner.Scanner::default()
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + key, scanner.scan("K=" + key))

  let sr = vault.stream_restorer()
  let _ = sr.push("1={{MOONLEAK_AWS_ACCESS_KEY_ID_1}}, 2={{MOONLEAK_")
  let _ = sr.push("AWS_ACCESS_KEY_ID_1}}, 3={{MOONLEAK_UNKNOWN_1}}")
  let _ = sr.finish()
  assert_eq(sr.restored_count(), 2)
}

///|
test "stream: push_bytes splits 4-byte UTF-8 Emoji across 3+1 byte boundary losslessly" {
  let vault = @vault.Vault::new()
  let sr = vault.stream_restorer()
  // 🚀 = F0 9F 9A 80 split into [F0, 9F, 9A] + [80]
  let p1 = sr.push_bytes(Bytes::from_array([b'\xF0', b'\x9F', b'\x9A']))
  let p2 = sr.push_bytes(Bytes::from_array([b'\x80', b'\x21']))
  let p3 = sr.finish()
  assert_eq(p1, "")
  assert_eq(p2 + p3, "🚀!")
}

// ==================== Tolerant Placeholder Restore & Drift Tests ====================

///|
test "restore: tolerates inner whitespace and ASCII lowercase drift in Vault and Stream" {
  let scanner = @scanner.Scanner::default()
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let vault = @vault.Vault::new()
  let _ = vault.redact(
    "a=" + k1 + " b=" + k2,
    scanner.scan("a=" + k1 + " b=" + k2),
  )

  let drifted = "A={{ MOONLEAK_OPENAI_API_KEY_1 }} B={{moonleak_github_pat_1}} C={{\t  MoonLeak_OpenAI_Api_Key_1  }}"
  let expected = "A=" + k1 + " B=" + k2 + " C=" + k1
  assert_eq(vault.restore(drifted), expected)
  assert_eq(stream_restore_fixed_str_chunks(vault, drifted, 1), expected)
  assert_eq(stream_restore_fixed_str_chunks(vault, drifted, 3), expected)
  assert_eq(stream_restore_fixed_byte_chunks(vault, drifted, 2), expected)
}

///|
test "restore: stays Fail-Open on corrupted suffix (_l vs _1) and detects unrestored tokens" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + k1, scanner.scan("K=" + k1))

  let corrupted = "ok={{ MOONLEAK_AWS_ACCESS_KEY_ID_1 }}, bad1={{MOONLEAK_AWS_ACCESS_KEY_ID_l}}, bad2=moonleak_aws_access_key_id_1"
  let restored = vault.restore(corrupted)
  assert_eq(
    restored,
    "ok=" +
    k1 +
    ", bad1={{MOONLEAK_AWS_ACCESS_KEY_ID_l}}, bad2=moonleak_aws_access_key_id_1",
  )
  assert_eq(stream_restore_fixed_str_chunks(vault, corrupted, 2), restored)

  let leftovers = @vault.find_unrestored_placeholders(restored)
  assert_eq(leftovers.length(), 2)
  assert_eq(leftovers[0], "{{MOONLEAK_AWS_ACCESS_KEY_ID_l}}")
  assert_eq(leftovers[1], "moonleak_aws_access_key_id_1")
}

///|
test "restore: rejects multiline whitespace inside placeholder (never crosses newline)" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let vault = @vault.Vault::new()
  let _ = vault.redact("K=" + k1, scanner.scan("K=" + k1))

  let multiline = "{{\nMOONLEAK_AWS_ACCESS_KEY_ID_1}} and {{MOONLEAK_AWS_ACCESS_KEY_ID_1\n}}"
  assert_eq(vault.restore(multiline), multiline)
  assert_eq(stream_restore_fixed_str_chunks(vault, multiline, 1), multiline)
}

///|
test "redact: reserves pre-existing drifted lowercase/spaced placeholders against collision" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let raw = "literal={{ moonleak_aws_access_key_id_1 }} real=" + k1
  let vault = @vault.Vault::new()
  let redacted = vault.redact(raw, scanner.scan(raw))
  assert_true(redacted.contains("{{MOONLEAK_AWS_ACCESS_KEY_ID_2}}"))
  assert_eq(vault.restore(redacted), raw)
}
