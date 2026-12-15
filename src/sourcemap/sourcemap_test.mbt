///|
priv struct SmRng {
  mut state : UInt32
}

///|
fn SmRng::new(seed : UInt32) -> SmRng {
  { state: if seed == 0U { 0x9e3779b9U } else { seed }, }
}

///|
fn SmRng::next_u32(self : SmRng) -> UInt32 {
  let mut x = self.state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.state = x
  x
}

///|
fn SmRng::next_int(self : SmRng, bound : Int32) -> Int32 {
  if bound <= 0 {
    return 0
  }
  (self.next_u32() % bound.reinterpret_as_uint()).reinterpret_as_int()
}

///|
fn sm_rand_alnum(rng : SmRng, len : Int32) -> String {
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
fn sm_find_sub(haystack : String, needle : String) -> Int32 {
  let n = haystack.length()
  let m = needle.length()
  if m == 0 || m > n {
    return -1
  }
  for i = 0; i <= n - m; i = i + 1 {
    if haystack[i:i + m] == needle[:] {
      return i
    }
  }
  -1
}

///|
test "sourcemap: reproduces exact PDF C coordinate experiment (UTF-8 55<->62, UTF-16 43<->50)" {
  // {"消息":"📦 负责人 lin@moonleak.test","timeout":30}\r\n
  let raw = "{\"消息\":\"\u{1F4E6} 负责人 lin@moonleak.test\",\"timeout\":30}\r\n"
  let scanner = @scanner.Scanner::default(include_pii=true)
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw, file="cfg.json"),
    vault,
    syntax=@sourcemap.Json,
    file="cfg.json",
  )
  assert_true(view.contains("{{MOONLEAK_PII_EMAIL_1}}"))
  // Locate the value `30` in both UTF-16 and UTF-8
  let orig_u16 = sm_find_sub(raw, "30")
  let view_u16 = sm_find_sub(view, "30")
  assert_eq(orig_u16, 43)
  assert_eq(view_u16, 50)

  let orig_u8 = match @sourcemap.utf16_offset_to_utf8(raw, orig_u16) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let view_u8 = match @sourcemap.utf16_offset_to_utf8(view, view_u16) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  assert_eq(orig_u8, 55)
  assert_eq(view_u8, 62)

  // Map `30` span from redacted view back to original in UTF-16 (1-based col = 51 -> 44)
  match
    rmap.locate_view_span(
      view_u16,
      view_u16 + 2,
      encoding=@sourcemap.Utf16,
      view_text=Some(view),
    ) {
    @sourcemap.Exact(sp) => {
      assert_eq(sp.start_offset, 43)
      assert_eq(sp.end_offset, 45)
      assert_eq(sp.start_line, 1)
      assert_eq(sp.start_column, 44)
      assert_eq(raw[sp.start_offset:sp.end_offset].to_owned(), "30")
    }
    other => fail("expected Exact UTF-16 span, got: " + other.to_string())
  }
  // Map `30` span from redacted view back to original in UTF-8 (0-based 62..64 -> 55..57)
  match
    rmap.locate_view_span(
      view_u8,
      view_u8 + 2,
      encoding=@sourcemap.Utf8,
      view_text=Some(view),
    ) {
    @sourcemap.Exact(sp) => {
      assert_eq(sp.start_offset, 55)
      assert_eq(sp.end_offset, 57)
      assert_eq(sp.start_line, 1)
      assert_eq(sp.start_column, 56)
    }
    other => fail("expected Exact UTF-8 span, got: " + other.to_string())
  }
  // Query falling inside the email placeholder must refuse exact mapping
  let tok_pos = sm_find_sub(view, "MOONLEAK_PII_EMAIL_1")
  match
    rmap.locate_view_span(
      tok_pos,
      tok_pos + 8,
      encoding=@sourcemap.Utf16,
      view_text=Some(view),
    ) {
    @sourcemap.InsideRedacted(rule_id~, placeholder~, ..) => {
      assert_eq(rule_id, "pii-email")
      assert_eq(placeholder, "{{MOONLEAK_PII_EMAIL_1}}")
    }
    other => fail("expected InsideRedacted, got: " + other.to_string())
  }
  assert_eq(rmap.restore(view, vault), raw)
}

///|
test "sourcemap: multiline PEM collapse shifts downstream line numbers accurately" {
  let pem = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t\n" +
    "-----END RSA PRIVATE KEY-----"
  let raw = "service: billing\nprivate_key: |\n  " +
    pem.replace_all(old="\n", new="\n  ") +
    "\ntimeout: invalid_val\n"
  let scanner = @scanner.Scanner::default()
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw, file="svc.yaml"),
    vault,
    syntax=@sourcemap.Yaml,
    file="svc.yaml",
  )
  // Original `timeout: invalid_val` is on line 7; after collapsing 4-line PEM to 1 line, it is on line 4 in view
  let view_pos = sm_find_sub(view, "invalid_val")
  let orig_pos = sm_find_sub(raw, "invalid_val")
  assert_true(view_pos > 0 && orig_pos > 0)
  // Block scalar placeholder should NOT be wrapped in extra quotes
  assert_true(view.contains("  {{MOONLEAK_PRIVATE_KEY_PEM_1}}\n"))
  assert_false(view.contains("\"{{MOONLEAK_PRIVATE_KEY_PEM_1}}\""))

  match
    rmap.locate_view_span(
      view_pos,
      view_pos + 11,
      encoding=@sourcemap.Utf16,
      view_text=Some(view),
    ) {
    @sourcemap.Exact(sp) => {
      assert_eq(sp.start_offset, orig_pos)
      assert_eq(sp.start_line, 7)
      assert_eq(raw[sp.start_offset:sp.end_offset].to_owned(), "invalid_val")
    }
    other =>
      fail("expected Exact span across PEM collapse, got: " + other.to_string())
  }
  assert_eq(rmap.restore(view, vault), raw)
}

///|
test "sourcemap: YAML syntax preservation wraps unquoted scalars & restores losslessly" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let raw = "api_key: " +
    key +
    "\ntokens:\n  - " +
    gh +
    "\nquoted: \"" +
    key +
    "\"\ntimeout: 30\n"
  let scanner = @scanner.Scanner::default()
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw, file="app.yml"),
    vault,
    syntax=@sourcemap.Auto,
    file="app.yml",
  )
  assert_eq(rmap.syntax_mode, @sourcemap.Yaml)
  // Unquoted scalars wrapped with double quotes so YAML parsers don't crash on `{{...}}`
  assert_true(view.contains("api_key: \"{{MOONLEAK_OPENAI_API_KEY_1}}\""))
  assert_true(view.contains("  - \"{{MOONLEAK_GITHUB_PAT_1}}\""))
  // Already-quoted scalar must NOT be double-double-quoted
  assert_true(view.contains("quoted: \"{{MOONLEAK_OPENAI_API_KEY_1}}\""))
  assert_false(view.contains("\"\"{{MOONLEAK_"))
  // Lossless byte-exact restore strips syntax-added quotes
  assert_eq(rmap.restore(view, vault), raw)
}

///|
test "sourcemap: JSON syntax preservation extends escaped \\n PEM inside JSON string" {
  let pem_json = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK\\n-----END RSA PRIVATE KEY-----"
  let raw = "{\"key\": \"" + pem_json + "\", \"timeout\": 30}"
  let scanner = @scanner.Scanner::default()
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw, file="secret.json"),
    vault,
    syntax=@sourcemap.Json,
    file="secret.json",
  )
  assert_true(@json.valid(view[:]))
  assert_false(view.contains("MIIEpAIBAAKCAQEA"))
  assert_true(view.contains("\"{{MOONLEAK_PRIVATE_KEY_PEM_1}}\""))
  assert_eq(rmap.restore(view, vault), raw)

  // Locate `30` after the JSON string PEM collapse
  let v30 = sm_find_sub(view, "30")
  let o30 = sm_find_sub(raw, "30")
  match
    rmap.locate_view_span(
      v30,
      v30 + 2,
      encoding=@sourcemap.Utf16,
      view_text=Some(view),
    ) {
    @sourcemap.Exact(sp) => {
      assert_eq(sp.start_offset, o30)
      assert_eq(raw[sp.start_offset:sp.end_offset].to_owned(), "30")
    }
    other => fail("expected Exact span, got: " + other.to_string())
  }
}

///|
test "sourcemap: rejects surrogate split, UTF-8 split, spanning redacted, OOB, and stale version" {
  let raw = "🚀 key=AKIA" + "4X9K2M7Q8V3N6P5R tail=42\n"
  let scanner = @scanner.Scanner::default()
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw),
    vault,
    syntax=@sourcemap.Plain,
  )
  // 1. UTF-16 split right inside 🚀 (offset 1 is low surrogate)
  match
    rmap.locate_view_span(1, 2, encoding=@sourcemap.Utf16, view_text=Some(view)) {
    @sourcemap.InvalidBoundary(msg) => assert_true(msg.contains("surrogate"))
    other =>
      fail(
        "expected InvalidBoundary for surrogate split, got: " +
        other.to_string(),
      )
  }
  // 2. UTF-8 split inside 4-byte 🚀 (byte 2 splits F0 9F 9A 80)
  match
    rmap.locate_view_span(2, 4, encoding=@sourcemap.Utf8, view_text=Some(view)) {
    @sourcemap.InvalidBoundary(msg) => assert_true(msg.contains("multi-byte"))
    other =>
      fail(
        "expected InvalidBoundary for UTF-8 split, got: " + other.to_string(),
      )
  }
  // 3. Span crossing across placeholder boundary
  let tok_s = sm_find_sub(view, "{{MOONLEAK_")
  match
    rmap.locate_view_span(
      tok_s - 2,
      tok_s + 5,
      encoding=@sourcemap.Utf16,
      view_text=Some(view),
    ) {
    @sourcemap.SpansRedacted(segment_indices~, ..) =>
      assert_eq(segment_indices.length(), 1)
    other => fail("expected SpansRedacted, got: " + other.to_string())
  }
  // 4. Version mismatch when redacted view was mutated
  match
    rmap.locate_view_span(
      0,
      2,
      encoding=@sourcemap.Utf16,
      view_text=Some(view + " "),
    ) {
    @sourcemap.VersionMismatch(..) => ()
    other => fail("expected VersionMismatch, got: " + other.to_string())
  }
  // 5. Out-of-bounds column
  match rmap.locate_view_line_col(1, 999, 1, 999) {
    @sourcemap.OutOfBounds(_) => ()
    other => fail("expected OutOfBounds, got: " + other.to_string())
  }
}

///|
test "sourcemap: JSON serialization contains zero raw secrets and round-trips cleanly" {
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "api_key: " + key + "\nport: 8080\n"
  let scanner = @scanner.Scanner::default()
  let vault = @vault.Vault::new()
  let (view, rmap) = @sourcemap.redact_with_map(
    raw,
    scanner.scan(raw, file="svc.yaml"),
    vault,
    syntax=@sourcemap.Yaml,
    file="svc.yaml",
  )
  let serialized = rmap.to_json_string()
  assert_true(@json.valid(serialized[:]))
  // Critical privacy invariant: raw secret must NEVER appear in serialized sourcemap
  assert_false(serialized.contains(key))
  let loaded = @sourcemap.RedactionMap::from_json_string(serialized)
  assert_eq(loaded.orig_digest, rmap.orig_digest)
  assert_eq(loaded.view_digest, rmap.view_digest)
  assert_eq(loaded.segment_count(), rmap.segment_count())
  assert_eq(loaded.restore(view, vault), raw)
  let p = sm_find_sub(view, "8080")
  assert_eq(
    loaded.locate_view_span(p, p + 4, view_text=Some(view)),
    rmap.locate_view_span(p, p + 4, view_text=Some(view)),
  )
}

///|
test "sourcemap: 250 deterministic randomized documents x 4 queries (1,000 checks) match direct slice with 0 silent misalignments" {
  let rng = SmRng::new(20261214U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  let fragments = [
    "INFO 🚀 处理中 ", "WARN 📦 配置项\r\n", "中文键: 值123 ", "timeout=30, ",
    "café🔥\n", "alpha_beta ",
  ]
  let mut exact_checks = 0
  let mut rejected_checks = 0
  for trial = 0; trial < 250; trial = trial + 1 {
    let doc = StringBuilder()
    let secret_count = 1 + rng.next_int(4)
    for k = 0; k < secret_count; k = k + 1 {
      doc.write_string(fragments[rng.next_int(fragments.length())])
      match (trial + k) % 4 {
        0 => doc.write_string("sk-proj-" + sm_rand_alnum(rng, 38))
        1 => doc.write_string("ghp_" + sm_rand_alnum(rng, 36))
        2 => doc.write_string("user" + sm_rand_alnum(rng, 5) + "@acme.test")
        _ => doc.write_string("AKIA" + "4X9K2M7Q8V3N6P5R")
      }
      doc.write_string(" ")
    }
    doc.write_string(fragments[rng.next_int(fragments.length())])
    doc.write_string("END_TOKEN_42")
    let raw = doc.to_string()
    let vault = @vault.Vault::new()
    let (view, rmap) = @sourcemap.redact_with_map(
      raw,
      scanner.scan(raw),
      vault,
      syntax=@sourcemap.Plain,
    )
    assert_eq(rmap.restore(view, vault), raw)

    // Check 1 & 2: Every Unchanged segment maps back & forth to identical slice (UTF-16 & UTF-8)
    for seg in rmap.segments {
      if seg.kind == @sourcemap.Unchanged &&
        seg.view_utf16_end > seg.view_utf16_start {
        let vs = seg.view_utf16_start
        let ve = seg.view_utf16_end
        match
          rmap.locate_view_span(
            vs,
            ve,
            encoding=@sourcemap.Utf16,
            view_text=Some(view),
          ) {
          @sourcemap.Exact(osp) => {
            assert_eq(
              raw[osp.start_offset:osp.end_offset].to_owned(),
              view[vs:ve].to_owned(),
            )
            // Reverse round-trip: orig -> view must equal [vs, ve)
            match
              rmap.locate_orig_span(
                osp.start_offset,
                osp.end_offset,
                encoding=@sourcemap.Utf16,
                orig_text=Some(raw),
              ) {
              @sourcemap.Exact(vsp) => {
                assert_eq(vsp.start_offset, vs)
                assert_eq(vsp.end_offset, ve)
              }
              other => fail("reverse round-trip failed: " + other.to_string())
            }
            // Line/column round-trip via orig `(line, col)` -> view `(line, col)` (incl. CRLF)
            match
              rmap.locate_orig_line_col(
                osp.start_line,
                osp.start_column,
                osp.end_line,
                osp.end_column,
                encoding=@sourcemap.Utf16,
                orig_text=Some(raw),
              ) {
              @sourcemap.Exact(vsp_lc) => {
                assert_eq(vsp_lc.start_offset, vs)
                assert_eq(vsp_lc.end_offset, ve)
              }
              other =>
                fail("CRLF line/col round-trip failed: " + other.to_string())
            }
            exact_checks = exact_checks + 1
          }
          other =>
            fail(
              "unchanged UTF-16 segment did not map Exact: " + other.to_string(),
            )
        }
        // UTF-8 round-trip for the exact same unchanged segment
        let vs8 = seg.view_utf8_start
        let ve8 = seg.view_utf8_end
        match
          rmap.locate_view_span(
            vs8,
            ve8,
            encoding=@sourcemap.Utf8,
            view_text=Some(view),
          ) {
          @sourcemap.Exact(osp8) => {
            assert_eq(osp8.end_offset - osp8.start_offset, ve8 - vs8)
            match
              rmap.locate_orig_span(
                osp8.start_offset,
                osp8.end_offset,
                encoding=@sourcemap.Utf8,
                orig_text=Some(raw),
              ) {
              @sourcemap.Exact(vsp8) => {
                assert_eq(vsp8.start_offset, vs8)
                assert_eq(vsp8.end_offset, ve8)
              }
              other =>
                fail("reverse UTF-8 round-trip failed: " + other.to_string())
            }
            exact_checks = exact_checks + 1
          }
          other =>
            fail(
              "unchanged UTF-8 segment did not map Exact: " + other.to_string(),
            )
        }
      } else if seg.kind == @sourcemap.Replaced &&
        seg.view_utf16_end - seg.view_utf16_start >= 4 {
        // Check 3: Query inside Replaced segment must NEVER return Exact
        let mid = seg.view_utf16_start + 1
        match
          rmap.locate_view_span(
            mid,
            mid + 2,
            encoding=@sourcemap.Utf16,
            view_text=Some(view),
          ) {
          @sourcemap.InsideRedacted(..) => rejected_checks = rejected_checks + 1
          other =>
            fail(
              "replaced inner span returned non-InsideRedacted: " +
              other.to_string(),
            )
        }
        // Check 4: Query crossing segment boundary must NEVER return Exact
        if seg.view_utf16_start > 0 && seg.view_utf16_end < view.length() {
          // Pick valid scalar/CRLF boundary just before Replaced start
          let prev_cu = view.code_unit_at(seg.view_utf16_start - 1).to_int()
          let is_low_sur = prev_cu >= 0xDC00 && prev_cu <= 0xDFFF
          let is_crlf_lf = prev_cu == 10 &&
            seg.view_utf16_start >= 2 &&
            view.code_unit_at(seg.view_utf16_start - 2).to_int() == 13
          let cross_s = if (is_low_sur || is_crlf_lf) &&
            seg.view_utf16_start >= 2 {
            seg.view_utf16_start - 2
          } else {
            seg.view_utf16_start - 1
          }
          match
            rmap.locate_view_span(
              cross_s,
              seg.view_utf16_start + 2,
              encoding=@sourcemap.Utf16,
              view_text=Some(view),
            ) {
            @sourcemap.SpansRedacted(..) =>
              rejected_checks = rejected_checks + 1
            other =>
              fail(
                "cross-boundary span returned non-SpansRedacted: " +
                other.to_string(),
              )
          }
        }
      }
    }
  }
  assert_true(exact_checks >= 1000)
  assert_true(rejected_checks >= 500)
}

///|
test "sourcemap: from_json_string rejects corrupted or non-monotonic segment/line invariants" {
  // Mismatched unchanged segment length (orig len 5 != view len 3)
  let bad_unchanged =
    #|{
    #|  "version": "1",
    #|  "file": "bad.txt",
    #|  "syntax_mode": "plain",
    #|  "orig_digest": "00",
    #|  "view_digest": "00",
    #|  "orig_lines": {"utf16_len": 10, "utf8_len": 10, "line_starts_utf16": [0], "line_starts_utf8": [0], "line_lens_utf16": [10], "line_lens_utf8": [10]},
    #|  "view_lines": {"utf16_len": 10, "utf8_len": 10, "line_starts_utf16": [0], "line_starts_utf8": [0], "line_lens_utf16": [10], "line_lens_utf8": [10]},
    #|  "segments": [{"kind": "unchanged", "orig_utf16_start": 0, "orig_utf16_end": 5, "view_utf16_start": 0, "view_utf16_end": 3, "orig_utf8_start": 0, "orig_utf8_end": 5, "view_utf8_start": 0, "view_utf8_end": 3}]
    #|}
  let ok_bad_len = try {
    ignore(@sourcemap.RedactionMap::from_json_string(bad_unchanged))
    true
  } catch {
    _ => false
  }
  assert_false(ok_bad_len)

  // Non-monotonic line_starts in line table
  let bad_lines =
    #|{
    #|  "version": "1",
    #|  "file": "bad.txt",
    #|  "syntax_mode": "plain",
    #|  "orig_digest": "00",
    #|  "view_digest": "00",
    #|  "orig_lines": {"utf16_len": 10, "utf8_len": 10, "line_starts_utf16": [0, 5, 3], "line_starts_utf8": [0, 5, 3], "line_lens_utf16": [4, 2, 2], "line_lens_utf8": [4, 2, 2]},
    #|  "view_lines": {"utf16_len": 10, "utf8_len": 10, "line_starts_utf16": [0], "line_starts_utf8": [0], "line_lens_utf16": [10], "line_lens_utf8": [10]},
    #|  "segments": []
    #|}
  let ok_bad_lines = try {
    ignore(@sourcemap.RedactionMap::from_json_string(bad_lines))
    true
  } catch {
    _ => false
  }
  assert_false(ok_bad_lines)
}

///|
test "sourcemap R1/R3/R4/R5 regressions: wrong vault, multiline YAML, missing snapshot, CRLF round-trip" {
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "sk-proj-" + "1Ab2Cd3Ef4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Y"
  let scanner = @scanner.Scanner::default()

  // R1: Wrong vault with colliding placeholder name `{{MOONLEAK_OPENAI_API_KEY_1}}` MUST be rejected
  let doc_a = "api_key: " + k1 + "\n"
  let doc_b = "api_key: " + k2 + "\n"
  let vault_a = @vault.Vault::new()
  let vault_b = @vault.Vault::new()
  let (view_a, map_a) = @sourcemap.redact_with_map(
    doc_a,
    scanner.scan(doc_a, file="a.yaml"),
    vault_a,
    syntax=@sourcemap.Yaml,
    file="a.yaml",
  )
  let _ = @sourcemap.redact_with_map(
    doc_b,
    scanner.scan(doc_b, file="b.yaml"),
    vault_b,
    syntax=@sourcemap.Yaml,
    file="b.yaml",
  )
  match map_a.restore_checked(view_a, vault_b) {
    Err(msg) => assert_true(msg.contains("fingerprint mismatch"))
    Ok(_) => fail("expected restore_checked to reject wrong vault_b")
  }
  match map_a.restore_checked(view_a, vault_a) {
    Ok((restored, cnt, @sourcemap.ExactSnapshotVerified)) => {
      assert_eq(restored, doc_a)
      assert_eq(cnt, 1)
    }
    Ok(_) => fail("expected ExactSnapshotVerified for unmodified snapshot")
    Err(msg) => fail("expected ExactSnapshotVerified, got error: " + msg)
  }
  // R1.2: AI-edited snapshot with correct vault returns EditedBestEffort (NOT ExactSnapshotVerified)
  let edited_a = view_a + "extra: true\n"
  match map_a.restore_checked(edited_a, vault_a) {
    Ok((restored, cnt, @sourcemap.EditedBestEffort)) => {
      assert_true(restored.contains(k1))
      assert_true(restored.contains("extra: true"))
      assert_eq(cnt, 1)
    }
    Ok(_) => fail("expected EditedBestEffort for modified snapshot")
    Err(msg) => fail("expected EditedBestEffort, got error: " + msg)
  }

  // R3: Multiline YAML (plain scalar continuation, multiline quoted string, multiline flow, block nested indent)
  let ml_yaml = "note: " +
    k1 +
    "\n  continuation line\nmsg: \"prefix\n  " +
    k1 +
    "\n  suffix\"\ntokens: [\n  " +
    k1 +
    ",\n  ok\n]\nscript: |\n  heading:\n    export K=" +
    k1 +
    "\nport: 8080\n"
  let v_ml = @vault.Vault::new()
  let (view_ml, map_ml) = @sourcemap.redact_with_map(
    ml_yaml,
    scanner.scan(ml_yaml, file="ml.yaml"),
    v_ml,
    syntax=@sourcemap.Yaml,
    file="ml.yaml",
  )
  // Multiline plain scalar wraps across continuation line
  assert_true(
    view_ml.contains(
      "note: \"{{MOONLEAK_OPENAI_API_KEY_1}}\n  continuation line\"",
    ),
  )
  // Inside multiline double-quoted string: NO nested double quotes added
  assert_true(
    view_ml.contains(
      "msg: \"prefix\n  {{MOONLEAK_OPENAI_API_KEY_1}}\n  suffix\"",
    ),
  )
  // Inside multiline flow list: comma stays OUTSIDE the quotes
  assert_true(view_ml.contains("  \"{{MOONLEAK_OPENAI_API_KEY_1}}\",\n  ok"))
  // Inside block scalar with deeper nested indent: verbatim, NO quotes
  assert_true(view_ml.contains("    export K={{MOONLEAK_OPENAI_API_KEY_1}}\n"))
  // Lossless byte-for-byte restore
  assert_eq(map_ml.restore(view_ml, v_ml), ml_yaml)

  // R4: Missing snapshot MUST NOT return Exact on interior offsets of non-ASCII text
  let i18n = "msg: 你好🚀\napi_key: " + k1 + "\nport: 8080\n"
  let v_i18n = @vault.Vault::new()
  let (view_i18n, map_i18n) = @sourcemap.redact_with_map(
    i18n,
    scanner.scan(i18n),
    v_i18n,
    syntax=@sourcemap.Plain,
  )
  let rocket_off = sm_find_sub(view_i18n, "🚀")
  // Mid-surrogate WITHOUT snapshot must be rejected (InvalidBoundary), never Exact
  match
    map_i18n.locate_view_span(
      rocket_off + 1,
      rocket_off + 1,
      encoding=@sourcemap.Utf16,
      view_text=None,
    ) {
    @sourcemap.InvalidBoundary(_) => ()
    other =>
      fail(
        "expected InvalidBoundary without snapshot on non-ASCII line, got: " +
        other.to_string(),
      )
  }
  // Pure ASCII line (`port: 8080`) still resolves Exact even without snapshot
  let port_off = sm_find_sub(view_i18n, "8080")
  match
    map_i18n.locate_view_span(
      port_off,
      port_off + 4,
      encoding=@sourcemap.Utf16,
      view_text=None,
    ) {
    @sourcemap.Exact(sp) =>
      assert_eq(i18n[sp.start_offset:sp.end_offset].to_owned(), "8080")
    other =>
      fail(
        "expected Exact on pure ASCII line without snapshot, got: " +
        other.to_string(),
      )
  }

  // R5: CRLF split rejection & bare trailing CR EOF round-trip
  let crlf_doc = "ab\r\napi_key: " + k1 + "\r\ncd\r\n"
  let v_crlf = @vault.Vault::new()
  let (view_crlf, map_crlf) = @sourcemap.redact_with_map(
    crlf_doc,
    scanner.scan(crlf_doc),
    v_crlf,
    syntax=@sourcemap.Plain,
  )
  // Offset 3 sits right between `\r` (2) and `\n` (3): must reject BOTH with and without snapshot
  match
    map_crlf.locate_view_span(
      0,
      3,
      encoding=@sourcemap.Utf16,
      view_text=Some(view_crlf),
    ) {
    @sourcemap.InvalidBoundary(msg) => assert_true(msg.contains("CRLF"))
    other =>
      fail(
        "expected CRLF InvalidBoundary with snapshot, got: " + other.to_string(),
      )
  }
  match
    map_crlf.locate_view_span(0, 3, encoding=@sourcemap.Utf16, view_text=None) {
    @sourcemap.InvalidBoundary(msg) => assert_true(msg.contains("CRLF"))
    other =>
      fail(
        "expected CRLF InvalidBoundary without snapshot, got: " +
        other.to_string(),
      )
  }
  // Bare trailing `\r` at EOF round-trips cleanly through `(line, col)`
  let bare_cr_lt = @sourcemap.LineTable::build("abc\r")
  let (el, ec) = bare_cr_lt.offset_to_line_col(4, @sourcemap.Utf16)
  assert_eq(bare_cr_lt.line_col_to_offset(el, ec, @sourcemap.Utf16), Ok(4))
}

///|
test "shared vault deferred batch restore_checked verifies all files after later additions while rejecting wrong or incomplete vaults" {
  let oai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let oai_other = "sk-proj-" + "1Ab2Cd3Ef4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Y"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let aws = "AK" + "IA" + "4X9K2M7Q8V3N6P5R"
  let scanner = @scanner.Scanner::default()
  let shared_vault = @vault.Vault::new()

  let doc_a = "openai_key: " + oai + "\nretries: 3\n"
  let doc_b = "github_token: " + gh + "\nbackup_key: " + oai + "\n"
  let doc_c = "service: public-api\nport: 8080\n"
  let doc_d = "aws_key: " + aws + "\n"

  // Redact all 4 files into the SAME shared vault BEFORE restoring any of them
  let (view_a, map_a) = @sourcemap.redact_with_map(
    doc_a,
    scanner.scan(doc_a, file="a.yaml"),
    shared_vault,
    syntax=@sourcemap.Yaml,
    file="a.yaml",
  )
  let (view_b, map_b) = @sourcemap.redact_with_map(
    doc_b,
    scanner.scan(doc_b, file="b.yaml"),
    shared_vault,
    syntax=@sourcemap.Yaml,
    file="b.yaml",
  )
  let (view_c, map_c) = @sourcemap.redact_with_map(
    doc_c,
    scanner.scan(doc_c, file="c.yaml"),
    shared_vault,
    syntax=@sourcemap.Yaml,
    file="c.yaml",
  )
  let (view_d, map_d) = @sourcemap.redact_with_map(
    doc_d,
    scanner.scan(doc_d, file="d.yaml"),
    shared_vault,
    syntax=@sourcemap.Yaml,
    file="d.yaml",
  )
  assert_eq(shared_vault.len(), 3)

  // Deferred restore AFTER batch completion: all 4 maps MUST achieve ExactSnapshotVerified
  let batch : Array[(String, String, @sourcemap.RedactionMap)] = [
    (doc_a, view_a, map_a),
    (doc_b, view_b, map_b),
    (doc_c, view_c, map_c),
    (doc_d, view_d, map_d),
  ]
  for item in batch {
    let (orig, view, rmap) = item
    match rmap.restore_checked(view, shared_vault) {
      Ok((restored, _, @sourcemap.ExactSnapshotVerified)) =>
        assert_eq(restored, orig)
      Ok(_) =>
        fail("expected ExactSnapshotVerified for deferred shared vault restore")
      Err(msg) => fail("deferred restore_checked failed: " + msg)
    }
  }

  // JSON round-trip of early map_a still verifies against final expanded shared_vault (and leaks 0 secrets)
  let map_a_json = map_a.to_json_string()
  assert_false(map_a_json.contains(oai))
  let map_a_rt = @sourcemap.RedactionMap::from_json_string(map_a_json)
  match map_a_rt.restore_checked(view_a, shared_vault) {
    Ok((restored, _, @sourcemap.ExactSnapshotVerified)) =>
      assert_eq(restored, doc_a)
    Ok(_) => fail("expected ExactSnapshotVerified after map JSON round-trip")
    Err(msg) => fail("JSON round-trip deferred restore failed: " + msg)
  }

  // Deferred AI-edited restore with final expanded shared_vault -> EditedBestEffort
  let edited_a = view_a.replace_all(old="retries: 3", new="retries: 5")
  match map_a.restore_checked(edited_a, shared_vault) {
    Ok((restored, cnt, @sourcemap.EditedBestEffort)) => {
      assert_true(restored.contains(oai))
      assert_true(restored.contains("retries: 5"))
      assert_eq(cnt, 1)
    }
    Ok(_) => fail("expected EditedBestEffort for AI-edited view")
    Err(msg) => fail("expected EditedBestEffort, got Err: " + msg)
  }

  // Wrong vault with colliding `{{MOONLEAK_OPENAI_API_KEY_1}}` + extra entries MUST still be rejected
  let wrong_vault = @vault.Vault::new()
  let wrong_doc = "openai_key: " + oai_other + "\naws_key: " + aws + "\n"
  let _ = @sourcemap.redact_with_map(
    wrong_doc,
    scanner.scan(wrong_doc, file="wrong.yaml"),
    wrong_vault,
    syntax=@sourcemap.Yaml,
    file="wrong.yaml",
  )
  match map_a.restore_checked(view_a, wrong_vault) {
    Err(msg) => assert_true(msg.contains("fingerprint mismatch"))
    Ok(_) => fail("expected wrong_vault to be rejected on exact view_a")
  }
  match map_a.restore_checked(edited_a, wrong_vault) {
    Err(msg) => assert_true(msg.contains("fingerprint mismatch"))
    Ok(_) => fail("expected wrong_vault to be rejected on edited_a")
  }

  // Incomplete vault (missing GitHub PAT needed by map_b) MUST be rejected
  let partial_vault = @vault.Vault::new()
  let _ = @sourcemap.redact_with_map(
    doc_a,
    scanner.scan(doc_a, file="a.yaml"),
    partial_vault,
    syntax=@sourcemap.Yaml,
    file="a.yaml",
  )
  match map_b.restore_checked(view_b, partial_vault) {
    Err(msg) => assert_true(msg.contains("missing entries"))
    Ok(_) => fail("expected partial_vault missing entries to be rejected")
  }

  // Empty vault MUST be rejected for any map with placeholders
  match map_a.restore_checked(view_a, @vault.Vault::new()) {
    Err(msg) => assert_true(msg.contains("missing entries"))
    Ok(_) => fail("expected empty vault to be rejected for map_a")
  }
}
