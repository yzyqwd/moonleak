///|
test "wasm bridge: version and built-in rule counts" {
  assert_eq(@wasm.version(), "0.3.0")
  assert_eq(@wasm.rule_count(false), 40)
  assert_eq(@wasm.rule_count(true), 44)
}

///|
test "wasm bridge: scan_json returns structured findings with UTF-16 offsets" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "🚀 key=" + key
  let out = @wasm.scan_json(raw, false, true)
  assert_true(out.contains("\"ok\":true"))
  assert_true(out.contains("\"rule_id\":\"openai-api-key\""))
  assert_true(out.contains("\"masked_secret\":\"sk-p****2iO4\""))
  assert_false(out.contains(key))
}

///|
test "wasm bridge: redact_json and restore_text round-trip losslessly" {
  let key = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "User alice@acme.io token=" + key
  let out = @wasm.redact_json(raw, true, true, "placeholder")
  assert_true(out.contains("\"ok\":true"))
  assert_true(out.contains("\"entries_count\":2"))
  assert_true(out.contains("{{MOONLEAK_GITHUB_PAT_1}}"))
  assert_false(out.contains("redacted\":\"User alice@acme.io"))
  let parsed = @json.parse(out[:])
  match parsed {
    Object(m) => {
      let redacted = match m.get("redacted") {
        Some(String(s)) => s
        _ => ""
      }
      let vault_json = match m.get("vault_json") {
        Some(String(s)) => s
        _ => ""
      }
      assert_eq(@wasm.restore_text(redacted, vault_json), raw)
    }
    _ => fail("expected JSON object")
  }
}

///|
test "wasm bridge: redact_json supports mask and partial strategies" {
  let key = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let masked = @wasm.redact_json("K=" + key, false, true, "mask")
  assert_true(masked.contains("[REDACTED:aws-access-key-id]"))
  let partial = @wasm.redact_json("K=" + key, false, true, "partial")
  assert_true(partial.contains("AKIA****6P5R"))
}

///|
test "wasm bridge: streaming session restores split placeholders and tracks count" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "OPENAI=" + key
  let out = @wasm.redact_json(raw, false, true, "placeholder")
  let vault_json = match @json.parse(out[:]) {
    Object(m) =>
      match m.get("vault_json") {
        Some(String(s)) => s
        _ => ""
      }
    _ => ""
  }
  let h = @wasm.stream_open(vault_json)
  assert_true(h >= 0)
  let c1 = @wasm.stream_push(h, "Use {{MOON")
  let c2 = @wasm.stream_push(h, "LEAK_OPENAI_API_KEY_")
  let c3 = @wasm.stream_push(h, "1}} now!")
  let c4 = @wasm.stream_finish(h)
  assert_eq(c1 + c2 + c3 + c4, "Use " + key + " now!")
  assert_eq(@wasm.stream_restored_count(h), 1)
}

///|
test "wasm bridge: invalid vault json returns -1 handle and restore passes through" {
  assert_eq(@wasm.stream_open("{bad json"), -1)
  assert_eq(@wasm.restore_text("plain text", "{bad json"), "plain text")
}

///|
test "wasm bridge: nested Base64 and URL-encoded secrets work through WASM API" {
  let enc = "sk%2Dproj%2D" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let out = @wasm.scan_json("https://x.io?k=" + enc, false, true)
  assert_true(out.contains("\"encoding\":\"url-encoded\""))
  let off = @wasm.scan_json("https://x.io?k=" + enc, false, false)
  assert_true(off.contains("\"findings\":[]"))
}

///|
test "wasm bridge: full PEM private key block redacted without leaking body" {
  let pem = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "-----END RSA PRIVATE KEY-----"
  let out = @wasm.redact_json(
    "cfg:\n" + pem + "\nend",
    false,
    true,
    "placeholder",
  )
  assert_true(out.contains("{{MOONLEAK_PRIVATE_KEY_PEM_1}}"))
  let parsed = @json.parse(out[:])
  match parsed {
    Object(m) => {
      let redacted = match m.get("redacted") {
        Some(String(s)) => s
        _ => ""
      }
      let vault_json = match m.get("vault_json") {
        Some(String(s)) => s
        _ => ""
      }
      assert_false(redacted.contains("MIIEpAIBAAKCAQEA"))
      assert_eq(
        @wasm.restore_text(redacted, vault_json),
        "cfg:\n" + pem + "\nend",
      )
    }
    _ => fail("expected JSON object")
  }
}

///|
test "wasm bridge: redact_with_map_json, locate_view_span_json, and restore_with_map_text" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "service: \"🚀网关\"\napi_key: " + key + "\ntimeout: BAD_INT\n"
  let out = @wasm.redact_with_map_json(raw, false, true, "placeholder", "yaml")
  assert_true(out.contains("\"ok\":true"))
  assert_true(out.contains("\"syntax_mode\":\"yaml\""))
  let parsed = @json.parse(out[:])
  match parsed {
    Object(m) => {
      let redacted = match m.get("redacted") {
        Some(String(s)) => s
        _ => ""
      }
      let map_json = match m.get("map_json") {
        Some(String(s)) => s
        _ => ""
      }
      let vault_json = match m.get("vault_json") {
        Some(String(s)) => s
        _ => ""
      }
      // YAML syntax preservation wraps unquoted placeholder in double quotes
      assert_true(
        redacted.contains("\"" + "{{MOONLEAK_OPENAI_API_KEY_1}}" + "\""),
      )
      // RedactionMap JSON must never leak the raw secret
      assert_false(map_json.contains(key))
      // Locate `BAD_INT` on line 3 back to exact original coordinates
      let loc = @wasm.locate_view_line_col_json(
        map_json, 3, 10, 3, 17, "utf16", redacted,
      )
      assert_true(loc.contains("\"status\":\"exact\""))
      assert_true(loc.contains("\"start_line\":3"))
      assert_true(loc.contains("\"start_column\":10"))
      // Locate inside the redacted placeholder must reject (zero silent misalignment)
      let rej = @wasm.locate_view_line_col_json(
        map_json, 2, 15, 2, 20, "utf16", redacted,
      )
      assert_true(rej.contains("\"status\":\"inside_redacted\""))
      // Lossless syntax-aware restore strips added outer quotes
      assert_eq(
        @wasm.restore_with_map_text(redacted, map_json, vault_json),
        raw,
      )
    }
    _ => fail("expected JSON object")
  }
}
