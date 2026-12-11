///|
priv struct ScanPropRng {
  mut state : UInt32
}

///|
fn ScanPropRng::new(seed : UInt32) -> ScanPropRng {
  { state: if seed == 0U { 0xCAFEBABEU } else { seed }, }
}

///|
fn ScanPropRng::next_u32(self : ScanPropRng) -> UInt32 {
  let mut x = self.state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.state = x
  x
}

///|
fn ScanPropRng::next_int(self : ScanPropRng, bound : Int32) -> Int32 {
  if bound <= 0 {
    return 0
  }
  (self.next_u32() % bound.reinterpret_as_uint()).reinterpret_as_int()
}

///|
fn prop_scan_alnum(rng : ScanPropRng, len : Int32) -> String {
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
fn prop_scan_upper(rng : ScanPropRng, len : Int32) -> String {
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
fn prop_finding_sig(f : @scanner.Finding) -> String {
  f.rule_id +
  "@" +
  f.start_offset.to_string() +
  ":" +
  f.end_offset.to_string() +
  ":" +
  f.line.to_string() +
  ":" +
  f.column.to_string() +
  "=" +
  f.secret
}

///|
fn assert_findings_equiv(
  a : Array[@scanner.Finding],
  b : Array[@scanner.Finding],
) -> Unit raise {
  assert_eq(a.length(), b.length())
  for i = 0; i < a.length(); i = i + 1 {
    assert_eq(prop_finding_sig(a[i]), prop_finding_sig(b[i]))
  }
}

///|
test "prop_scanner: AC prefilter ON vs OFF yields identical findings across 30 random docs" {
  let rng = ScanPropRng::new(0x13579U)
  let s_on = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    use_ac_prefilter: true,
  })
  let s_off = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    use_ac_prefilter: false,
  })
  for trial = 0; trial < 30; trial = trial + 1 {
    let _ = trial
    let doc = StringBuilder()
    let lines = 3 + rng.next_int(12)
    for ln = 0; ln < lines; ln = ln + 1 {
      doc.write_string("2026-12-11 INFO worker-")
      doc.write_string(ln.to_string())
      doc.write_string(" 🚀 status=ok ")
      if rng.next_int(3) == 0 {
        match rng.next_int(5) {
          0 =>
            doc.write_string(
              "OPENAI_API_KEY=sk-proj-" + prop_scan_alnum(rng, 38),
            )
          1 => doc.write_string("GH_TOKEN=ghp_" + prop_scan_alnum(rng, 36))
          2 => doc.write_string("AWS_ID=AKIA" + prop_scan_upper(rng, 16))
          3 => doc.write_string("GEMINI=AIza" + prop_scan_alnum(rng, 35))
          _ => doc.write_string("STRIPE=sk_live_" + prop_scan_alnum(rng, 24))
        }
      }
      doc.write_char('\n')
    }
    let text = doc.to_string()
    assert_findings_equiv(s_on.scan(text), s_off.scan(text))
  }
}

///|
test "prop_scanner: AC local windowing matches full scan across >2KB lines and window boundaries" {
  let s_on = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    use_ac_prefilter: true,
  })
  let s_off = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    use_ac_prefilter: false,
  })
  let pad = StringBuilder()
  for i = 0; i < 1500; i = i + 1 {
    let _ = i
    pad.write_char('x')
  }
  let p = pad.to_string()
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let k3 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let text = p +
    " " +
    k1 +
    " " +
    p +
    "\n" +
    p +
    " " +
    k2 +
    " " +
    p +
    "\n" +
    k3 +
    " " +
    p
  let f_on = s_on.scan(text)
  let f_off = s_off.scan(text)
  assert_eq(f_on.length(), 3)
  assert_findings_equiv(f_on, f_off)
}

///|
test "prop_scanner: finding offsets slice back to exact secret on plain multi-line UTF-16 docs" {
  let rng = ScanPropRng::new(0x24680U)
  let scanner = @scanner.Scanner::default(include_pii=true)
  for trial = 0; trial < 20; trial = trial + 1 {
    let _ = trial
    let k1 = "sk-proj-" + prop_scan_alnum(rng, 38)
    let k2 = "AKIA" + prop_scan_upper(rng, 16)
    let text = "🔥第1行：" +
      k1 +
      "\n🚀第2行：user@acme.io\n第3行：" +
      k2 +
      "\n"
    let findings = scanner.scan(text)
    assert_true(findings.length() >= 3)
    for f in findings {
      assert_true(f.start_offset >= 0 && f.end_offset <= text.length())
      assert_eq(text[f.start_offset:f.end_offset].to_owned(), f.secret)
      assert_true(f.line >= 1 && f.line <= 4)
      assert_true(f.column >= 1)
    }
  }
}

///|
test "prop_scanner: 30 random valid GitHub CRC32 tokens verify ValidStructure and single-char flips fail" {
  let rng = ScanPropRng::new(0x36912U)
  let prefixes = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
  for i = 0; i < 30; i = i + 1 {
    let payload = prop_scan_alnum(rng, 30)
    let prefix = prefixes[i % prefixes.length()]
    let suffix = @scanner.github_token_crc32_suffix(payload)
    let valid_tok = prefix + payload + suffix
    assert_eq(@scanner.verify_github_crc32(valid_tok), @scanner.ValidStructure)
    let flipped_last = if suffix.has_suffix("a") { "b" } else { "a" }
    let bad_tok = prefix + payload + suffix[0:5].to_owned() + flipped_last
    assert_eq(@scanner.verify_github_crc32(bad_tok), @scanner.InvalidChecksum)
  }
}

///|
test "prop_scanner: strict-verify keeps only CRC32-valid GitHub tokens across mixed batch" {
  let rng = ScanPropRng::new(0x48121U)
  let buf = StringBuilder()
  for i = 0; i < 10; i = i + 1 {
    let p = prop_scan_alnum(rng, 30)
    let valid_tok = "ghp_" + p + @scanner.github_token_crc32_suffix(p)
    let bad_tok = "ghp_" + prop_scan_alnum(rng, 36)
    buf.write_string("G" + i.to_string() + "=" + valid_tok + "\n")
    buf.write_string("B" + i.to_string() + "=" + bad_tok + "\n")
  }
  let text = buf.to_string()
  let normal = @scanner.Scanner::default().scan(text)
  let strict = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    reject_invalid_structure: true,
  }).scan(text)
  assert_eq(normal.length(), 20)
  assert_eq(strict.length(), 10)
  for f in strict {
    assert_eq(f.verification, @scanner.ValidStructure)
  }
}

///|
test "prop_scanner: diff scanner tracks exact added line numbers across multi-hunk diffs" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let k3 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let diff = "diff --git a/app/a.env b/app/a.env\n" +
    "--- a/app/a.env\n" +
    "+++ b/app/a.env\n" +
    "@@ -10,4 +10,5 @@\n" +
    " context line 10\n" +
    "-OLD_DELETED_KEY=" +
    k3 +
    "\n" +
    "+AWS_ID=" +
    k1 +
    "\n" +
    " context line 12\n" +
    "@@ -40,2 +41,3 @@\n" +
    " context line 41\n" +
    "+GH=" +
    k2 +
    "\n"
  let findings = scanner.scan_diff(diff)
  assert_eq(findings.length(), 2)
  assert_eq(findings[0].file, "app/a.env")
  assert_eq(findings[0].line, 11)
  assert_eq(findings[0].secret, k1)
  assert_eq(findings[1].file, "app/a.env")
  assert_eq(findings[1].line, 42)
  assert_eq(findings[1].secret, k2)
}

///|
test "prop_scanner: Base64 nested secrets map outer span cleanly across 15 random keys" {
  let rng = ScanPropRng::new(0x59265U)
  let scanner = @scanner.Scanner::default()
  for trial = 0; trial < 15; trial = trial + 1 {
    let secret = match trial % 3 {
      0 => "sk-proj-" + prop_scan_alnum(rng, 38)
      1 => "ghp_" + prop_scan_alnum(rng, 36)
      _ => "AKIA" + prop_scan_upper(rng, 16)
    }
    let encoded = test_encode_b64("TOKEN=" + secret, url_safe=trial % 2 == 1)
    let raw = "secret_b64: \"" + encoded + "\"\n"
    let findings = scanner.scan(raw)
    assert_true(findings.length() >= 1)
    assert_eq(findings[0].encoding, @scanner.Base64)
    assert_eq(findings[0].secret, encoded)
    assert_eq(findings[0].decoded_secret, secret)
    assert_eq(
      raw[findings[0].start_offset:findings[0].end_offset].to_owned(),
      encoded,
    )
  }
}

///|
test "prop_scanner: URL-encoded secrets detect and preserve outer span cleanly" {
  let scanner = @scanner.Scanner::default()
  let k = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let encoded = "OPENAI_API_KEY%3Dsk%2Dproj%2D9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let raw = "https://example.invalid/hook?payload=" + encoded + "&ok=1"
  let findings = scanner.scan(raw)
  assert_true(findings.length() >= 1)
  assert_eq(findings[0].encoding, @scanner.UrlEncoded)
  assert_eq(findings[0].decoded_secret, k)
  assert_eq(
    raw[findings[0].start_offset:findings[0].end_offset].to_owned(),
    findings[0].secret,
  )
}

///|
test "prop_scanner: decode_nested=false skips Base64 and URL nested secrets cleanly" {
  let scanner = @scanner.Scanner::default(options={
    ..@scanner.ScanOptions::default(),
    decode_nested: false,
  })
  let secret = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let b64 = test_encode_b64(secret)
  let url = "token%3Dghp%5F7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  assert_eq(scanner.scan("data: " + b64).length(), 0)
  assert_eq(scanner.scan("q=" + url).length(), 0)
}

///|
test "prop_scanner: PEM block redaction spans from BEGIN header through END footer" {
  let scanner = @scanner.Scanner::default()
  let pem = "-----BEGIN EC PRIVATE KEY-----\n" +
    "MHcCAQEEI7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jKoAoGCCqGSM49AwEHoUQ\n" +
    "DQgAE9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4\n" +
    "-----END EC PRIVATE KEY-----"
  let raw = "before\n" + pem + "\nafter\n"
  let findings = scanner.scan(raw)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].rule_id, "private-key-pem")
  assert_eq(findings[0].secret, pem)
  assert_eq(findings[0].line, 2)
  assert_eq(findings[0].end_line, 5)
}

///|
test "prop_scanner: clean high-noise source code produces zero false positives" {
  let scanner = @scanner.Scanner::default()
  let clean_code =
    #|package main
    #|// Commit: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
    #|const UUID = "550e8400-e29b-41d4-a716-446655440000"
    #|const SAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"
    #|const ENV_REF = "${OPENAI_API_KEY}"
    #|const B64_HELLO = "SGVsbG8gV29ybGQsIHRoaXMgaXMgYSBjbGVhbiBzdHJpbmch"
    #|func load(api_key string) string { return os.Getenv("API_KEY") }
  let findings = scanner.scan(clean_code, file="main.go")
  assert_eq(findings.length(), 0)
}

///|
test "prop_scanner: overlapping findings are deduplicated without overlapping spans" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let raw = "DATABASE_URL=postgres://admin:S3cr3tP4ss99@10.24.8.15:5432/prod\n" +
    "Authorization: Bearer sk-proj-" +
    "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4\n"
  let findings = scanner.scan(raw)
  assert_true(findings.length() >= 2)
  for i = 0; i < findings.length(); i = i + 1 {
    for j = i + 1; j < findings.length(); j = j + 1 {
      let a = findings[i]
      let b = findings[j]
      let disjoint = a.end_offset <= b.start_offset ||
        b.end_offset <= a.start_offset
      assert_true(disjoint)
    }
  }
}

///|
test "prop_scanner: JWT offline validator verifies valid HS256/RS256 headers and rejects junk" {
  let hdr = test_encode_b64(
    "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
    url_safe=true,
  )
  let pay = test_encode_b64(
    "{\"sub\":\"1234567890\",\"admin\":true}",
    url_safe=true,
  )
  let good_jwt = hdr + "." + pay + ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  assert_eq(@scanner.verify_jwt_header(good_jwt), @scanner.ValidStructure)

  let bad_hdr = test_encode_b64("not-a-json-header", url_safe=true)
  let bad_jwt = bad_hdr + "." + pay + ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  assert_eq(@scanner.verify_jwt_header(bad_jwt), @scanner.InvalidChecksum)
}

///|
test "prop_scanner: allowlist path patterns skip excluded test/vendor paths cleanly" {
  let toml =
    #|title = "path-allow"
    #|[[rules]]
    #|id = "custom-tok"
    #|description = "Custom Token"
    #|regex = '''ctok_[A-Za-z0-9]{16}'''
    #|keywords = ["ctok_"]
    #|[[rules.allowlists]]
    #|paths = ['''^vendor/''', '''_fixture\.txt$''']
  let rs = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(rs)
  let tok = "ctok_9Xk2mPq7vL4nR8wT"
  assert_eq(scanner.scan(tok, file="vendor/lib.txt").length(), 0)
  assert_eq(scanner.scan(tok, file="a_fixture.txt").length(), 0)
  assert_eq(scanner.scan(tok, file="src/app.txt").length(), 1)
}

///|
test "prop_scanner: empty input and pure whitespace return empty findings" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  assert_eq(scanner.scan("").length(), 0)
  assert_eq(scanner.scan("   \n\t\r\n   ").length(), 0)
  assert_eq(scanner.scan_diff("").length(), 0)
}

///|
test "prop_scanner: zero-length regex match over UTF-16 surrogate pair Emoji never panics" {
  let toml =
    #|title = "zero-len-surrogate"
    #|[[rules]]
    #|id = "zero-len-rule"
    #|description = "Rule capable of zero-length match"
    #|regex = '''(a*)'''
    #|keywords = ["🚀"]
  let rs = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(rs)
  let hits = scanner.scan("prefix 🚀🔥 suffix")
  assert_eq(hits.length(), 0)
}

///|
test "prop_scanner: word-boundary \\b regex over UTF-16 surrogate pair Emoji preserves exact offsets" {
  let toml =
    #|title = "word-boundary-surrogate"
    #|[[rules]]
    #|id = "wb-token"
    #|description = "Word boundary rule next to Emoji"
    #|regex = '''\b(tok_[A-Za-z0-9]{16})\b'''
    #|keywords = ["tok_"]
    #|secretGroup = 1
  let rs = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(rs)
  let sec = "tok_9Xk2mPq7vL4nR8wT"
  let text = "worker=4 🚀 key=" + sec + " 🔥 done"
  let hits = scanner.scan(text)
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].secret, sec)
  assert_eq(text[hits[0].start_offset:hits[0].end_offset].to_owned(), sec)
}

///|
test "prop_scanner: diff hunk survives deleted SQL `-- ` (`--- `) and added `++ ` (`+++ `) lines" {
  let scanner = @scanner.Scanner::default()
  let k1 = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let diff = "diff --git a/db/migrate.sql b/db/migrate.sql\n" +
    "--- a/db/migrate.sql\t2026-12-11 00:00:00 +0800\n" +
    "+++ b/db/migrate.sql\t2026-12-11 00:01:00 +0800\n" +
    "@@ -1,3 +1,4 @@\n" +
    "--- old SQL comment removed\n" +
    "+++ added banner line\n" +
    " SELECT 1;\n" +
    "+SET aws_key = '" +
    k1 +
    "';\n" +
    " SELECT 2;\n"
  let findings = scanner.scan_diff(diff)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].file, "db/migrate.sql")
  assert_eq(findings[0].line, 3)
  assert_eq(findings[0].secret, k1)
}
