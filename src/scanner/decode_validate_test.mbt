///|
fn test_encode_b64(input : String, url_safe~ : Bool = false) -> String {
  let alpha = if url_safe {
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  } else {
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  }
  let bytes : Array[Int32] = []
  for ch in input {
    let cp = ch.to_int()
    if cp <= 0x7F {
      bytes.push(cp)
    } else if cp <= 0x7FF {
      bytes.push(0xC0 | (cp >> 6))
      bytes.push(0x80 | (cp & 0x3F))
    } else if cp <= 0xFFFF {
      bytes.push(0xE0 | (cp >> 12))
      bytes.push(0x80 | ((cp >> 6) & 0x3F))
      bytes.push(0x80 | (cp & 0x3F))
    } else {
      bytes.push(0xF0 | (cp >> 18))
      bytes.push(0x80 | ((cp >> 12) & 0x3F))
      bytes.push(0x80 | ((cp >> 6) & 0x3F))
      bytes.push(0x80 | (cp & 0x3F))
    }
  }
  let buf = StringBuilder()
  let n = bytes.length()
  let mut i = 0
  while i < n {
    let b0 = bytes[i]
    let rem = n - i
    let b1 = if rem > 1 { bytes[i + 1] } else { 0 }
    let b2 = if rem > 2 { bytes[i + 2] } else { 0 }
    buf.write_view(alpha[b0 >> 2:(b0 >> 2) + 1])
    let c1 = ((b0 & 0x03) << 4) | (b1 >> 4)
    buf.write_view(alpha[c1:c1 + 1])
    if rem > 1 {
      let c2 = ((b1 & 0x0F) << 2) | (b2 >> 6)
      buf.write_view(alpha[c2:c2 + 1])
    } else if !url_safe {
      buf.write_char('=')
    }
    if rem > 2 {
      let c3 = b2 & 0x3F
      buf.write_view(alpha[c3:c3 + 1])
    } else if !url_safe {
      buf.write_char('=')
    }
    i = i + 3
  }
  buf.to_string()
}

///|
fn make_valid_gh_token(prefix : String, payload30 : String) -> String {
  prefix + payload30 + @scanner.github_token_crc32_suffix(payload30)
}

// ==================== Offline Structural Validation ====================

///|
test "validator: github crc32 accepts valid 40-char ghp/gho/ghs tokens" {
  let p1 = "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF"
  let t1 = make_valid_gh_token("ghp_", p1)
  let t2 = make_valid_gh_token("gho_", p1)
  let t3 = make_valid_gh_token("ghs_", p1)
  assert_eq(@scanner.verify_github_crc32(t1), @scanner.ValidStructure)
  assert_eq(@scanner.verify_github_crc32(t2), @scanner.ValidStructure)
  assert_eq(@scanner.verify_github_crc32(t3), @scanner.ValidStructure)
}

///|
test "validator: github crc32 detects tampered checksum suffix" {
  let payload = "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF"
  let suffix = @scanner.github_token_crc32_suffix(payload)
  let flipped = if suffix.has_suffix("0") {
    suffix[0:5].to_owned() + "1"
  } else {
    suffix[0:5].to_owned() + "0"
  }
  let bad = "ghp_" + payload + flipped
  assert_eq(@scanner.verify_github_crc32(bad), @scanner.InvalidChecksum)
}

///|
test "validator: github crc32 rejects non-40-char token lengths" {
  let short_tok = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9g"
  let long_tok = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4"
  assert_eq(@scanner.verify_github_crc32(short_tok), @scanner.InvalidChecksum)
  assert_eq(@scanner.verify_github_crc32(long_tok), @scanner.InvalidChecksum)
}

///|
test "validator: scanner tags valid vs invalid github tokens and strict mode filters invalid" {
  let payload = "9Xm2kPq7vL4nR8wT1zB5cY3fH6jD0s"
  let valid_gh = make_valid_gh_token("ghp_", payload)
  let invalid_gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let text = "GOOD=" + valid_gh + "\nFAKE=" + invalid_gh + "\n"

  let default_hits = @scanner.Scanner::default().scan(text)
  assert_eq(default_hits.length(), 2)
  assert_eq(default_hits[0].verification, @scanner.ValidStructure)
  assert_eq(default_hits[1].verification, @scanner.InvalidChecksum)

  let strict_opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    reject_invalid_structure: true,
  }
  let strict_hits = @scanner.Scanner::default(options=strict_opts).scan(text)
  assert_eq(strict_hits.length(), 1)
  assert_eq(strict_hits[0].secret, valid_gh)
  assert_eq(strict_hits[0].verification, @scanner.ValidStructure)
}

///|
test "validator: verify_structure=false leaves verification Unchecked" {
  let payload = "9Xm2kPq7vL4nR8wT1zB5cY3fH6jD0s"
  let valid_gh = make_valid_gh_token("ghp_", payload)
  let opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    verify_structure: false,
  }
  let hits = @scanner.Scanner::default(options=opts).scan("GH=" + valid_gh)
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].verification, @scanner.Unchecked)
}

///|
test "validator: jwt header validates real HS256 and RS256 JWT tokens" {
  let hdr1 = test_encode_b64(
    "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
    url_safe=true,
  )
  let pay1 = test_encode_b64(
    "{\"sub\":\"1234567890\",\"role\":\"admin\"}",
    url_safe=true,
  )
  let jwt1 = hdr1 + "." + pay1 + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
  assert_eq(@scanner.verify_jwt_header(jwt1), @scanner.ValidStructure)

  let hdr2 = test_encode_b64("{\"alg\":\"RS256\"}", url_safe=true)
  let pay2 = test_encode_b64(
    "{\"iss\":\"auth.acme.io\",\"exp\":1900000000}",
    url_safe=true,
  )
  let jwt2 = hdr2 + "." + pay2 + ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4mN7pQ"
  assert_eq(@scanner.verify_jwt_header(jwt2), @scanner.ValidStructure)
}

///|
test "validator: jwt header rejects malformed JSON or missing alg/typ fields" {
  let bad_hdr = test_encode_b64("{\"foo\":\"bar\",\"baz\":123}", url_safe=true)
  let ok_pay = test_encode_b64("{\"sub\":\"user_42\"}", url_safe=true)
  let fake_jwt = bad_hdr + "." + ok_pay + ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_eq(@scanner.verify_jwt_header(fake_jwt), @scanner.InvalidChecksum)

  let not_json = "eyJ9Xk2mPq7vL4nR.eyJ9Xk2mPq7vL4nR.9Xk2mPq7vL4nR8wT1zB5"
  assert_eq(@scanner.verify_jwt_header(not_json), @scanner.InvalidChecksum)
}

///|
test "validator: strict mode rejects fake JWT while retaining valid JWT" {
  let real_jwt = test_encode_b64(
      "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
      url_safe=true,
    ) +
    "." +
    test_encode_b64("{\"sub\":\"ops_01\",\"scope\":\"write\"}", url_safe=true) +
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
  let fake_jwt = test_encode_b64(
      "{\"note\":\"not a jwt header\"}",
      url_safe=true,
    ) +
    "." +
    test_encode_b64("{\"data\":\"random_12345\"}", url_safe=true) +
    ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let text = "A=" + real_jwt + "\nB=" + fake_jwt + "\n"
  let strict_opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    reject_invalid_structure: true,
  }
  let hits = @scanner.Scanner::default(options=strict_opts).scan(text)
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].secret, real_jwt)
  assert_eq(hits[0].verification, @scanner.ValidStructure)
}

///|
test "validator: custom TOML rule validator attribute parses and runs" {
  let toml =
    #|[[rules]]
    #|id = "custom-gh"
    #|description = "Custom GH rule with CRC32"
    #|regex = '''ghp_[A-Za-z0-9]{36}'''
    #|keywords = ["ghp_"]
    #|entropy = 3.0
    #|validator = "github-crc32"
    #|
  let ruleset = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(ruleset)
  let tok = make_valid_gh_token("ghp_", "3Ab8cD4eF6gH0iJ5kL7mN9pQ2rS4tU")
  let hits = scanner.scan("TOKEN=" + tok)
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].verification, @scanner.ValidStructure)
}

///|
test "validator: jwt with non-object payload fails structural check" {
  let hdr = test_encode_b64(
    "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
    url_safe=true,
  )
  let arr_pay = test_encode_b64("[\"not\",\"an\",\"object\"]", url_safe=true)
  let bad = hdr + "." + arr_pay + ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_eq(@scanner.verify_jwt_header(bad), @scanner.InvalidChecksum)
}

// ==================== Base64 Nested Secret Decoding ====================

///|
test "decode base64: detects Base64-encoded OpenAI API key in K8s secret YAML" {
  let plain_key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let b64_key = test_encode_b64(plain_key)
  let yaml = "apiVersion: v1\nkind: Secret\ndata:\n  OPENAI_API_KEY: " +
    b64_key +
    "\n"
  let hits = @scanner.Scanner::default().scan(yaml, file="k8s/secret.yaml")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].rule_id, "openai-api-key")
  assert_eq(hits[0].encoding, @scanner.Base64)
  assert_eq(hits[0].secret, b64_key)
  assert_eq(hits[0].decoded_secret, plain_key)
  assert_eq(hits[0].line, 4)
  assert_eq(yaml[hits[0].start_offset:hits[0].end_offset].to_owned(), b64_key)
}

///|
test "decode base64: detects unpadded Base64URL GitHub PAT and runs CRC32 validator" {
  let payload = "8Lm2nP5qR9sT3vW7xY1zA4bC6dE8fG"
  let gh_tok = make_valid_gh_token("ghp_", payload)
  let b64u = test_encode_b64(gh_tok, url_safe=true)
  let text = "export ENCODED_TOKEN=" + b64u + "\n"
  let hits = @scanner.Scanner::default().scan(text, file="deploy.sh")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].rule_id, "github-pat")
  assert_eq(hits[0].encoding, @scanner.Base64)
  assert_eq(hits[0].verification, @scanner.ValidStructure)
  assert_eq(hits[0].decoded_secret, gh_tok)
}

///|
test "decode base64: detects secrets inside Base64-encoded multi-line dotenv blob" {
  let env_blob = "APP_ENV=prod\nAWS_KEY=" +
    "AKIA" +
    "4X9K2M7Q8V3N6P5R\nDATABASE_URL=postgres://ops:S3cr3tP4ssW0rd99@db.internal:5432/app\n"
  let b64 = test_encode_b64(env_blob)
  let hits = @scanner.Scanner::default().scan("BUNDLE=" + b64, file="ci.env")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].encoding, @scanner.Base64)
  assert_eq(hits[0].secret, b64)
  assert_eq(hits[0].severity, @rules.Critical)
}

///|
test "decode base64: suppresses Base64-encoded placeholder dummy keys" {
  let dummy = "sk-proj-" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  let b64 = test_encode_b64(dummy)
  let hits = @scanner.Scanner::default().scan("DUMMY=" + b64, file="doc.md")
  assert_eq(hits.length(), 0)
}

///|
test "decode base64: ignores ordinary long identifiers and benign base64 strings" {
  let benign = test_encode_b64("hello world ordinary configuration value 2026")
  let text = "ordinary_snake_case_identifier_that_is_very_long_123456\nMSG=" +
    benign +
    "\n"
  let hits = @scanner.Scanner::default().scan(text, file="app.log")
  assert_eq(hits.length(), 0)
}

///|
test "decode base64: decode_nested=false skips Base64 secret detection" {
  let plain_key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let b64_key = test_encode_b64(plain_key)
  let opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    decode_nested: false,
  }
  let hits = @scanner.Scanner::default(options=opts).scan("KEY=" + b64_key)
  assert_eq(hits.length(), 0)
}

// ==================== URL-Encoded Nested Secret Decoding ====================

///|
test "decode url: detects percent-encoded OpenAI API key with exact outer span" {
  let encoded_key = "sk%2Dproj%2D" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let url = "GET https://api.acme.io/v1/run?user=alice&token=" +
    encoded_key +
    "&mode=fast"
  let hits = @scanner.Scanner::default().scan(url, file="access.log")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].rule_id, "openai-api-key")
  assert_eq(hits[0].encoding, @scanner.UrlEncoded)
  assert_eq(hits[0].secret, encoded_key)
  assert_eq(
    hits[0].decoded_secret,
    "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4",
  )
  assert_eq(
    url[hits[0].start_offset:hits[0].end_offset].to_owned(),
    encoded_key,
  )
}

///|
test "decode url: detects percent-encoded database URL password" {
  let url = "dsn=postgres%3A%2F%2Fops%3AS3cr3tP4ssW0rd%2199%40db.internal%3A5432%2Fprod"
  let hits = @scanner.Scanner::default().scan(url, file="proxy.log")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].rule_id, "database-connection-url")
  assert_eq(hits[0].encoding, @scanner.UrlEncoded)
  assert_eq(hits[0].secret, "S3cr3tP4ssW0rd%2199")
  assert_eq(hits[0].decoded_secret, "S3cr3tP4ssW0rd!99")
}

///|
test "decode url: handles multi-byte UTF-8 percent-encoded prefix before secret" {
  let enc_key = "ghp%5F" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  // `%E5%AF%86%E9%92%A5` = "密钥" in UTF-8
  let line = "query=%E5%AF%86%E9%92%A5&tok=" + enc_key + "&ok=1"
  let hits = @scanner.Scanner::default().scan(line, file="utf8.log")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].rule_id, "github-pat")
  assert_eq(hits[0].encoding, @scanner.UrlEncoded)
  assert_eq(hits[0].secret, enc_key)
  assert_eq(line[hits[0].start_offset:hits[0].end_offset].to_owned(), enc_key)
}

///|
test "decode url: plain unencoded key in URL with unrelated %20 is reported Plain only" {
  let plain_key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let line = "url=https://acme.io/hello%20world?key=" + plain_key
  let hits = @scanner.Scanner::default().scan(line, file="web.log")
  assert_eq(hits.length(), 1)
  assert_eq(hits[0].encoding, @scanner.Plain)
  assert_eq(hits[0].secret, plain_key)
}

///|
test "decode url: decode_nested=false skips URL-encoded secret detection" {
  let encoded_key = "sk%2Dproj%2D" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let opts : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    decode_nested: false,
  }
  let hits = @scanner.Scanner::default(options=opts).scan("k=" + encoded_key)
  assert_eq(hits.length(), 0)
}

///|
test "decode nested: plain, Base64 and URL-encoded secrets coexist cleanly" {
  let k_plain = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let k_b64 = test_encode_b64("hf_" + "8Km3nP5qR7sT9vW1xY4zA6bC2dE0fG8hI9")
  let k_url = "sk%2Dproj%2D" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let doc = "A=" +
    k_plain +
    "\nB=" +
    k_b64 +
    "\nC=https://x.io?t=" +
    k_url +
    "\n"
  let hits = @scanner.Scanner::default().scan(doc, file="mix.log")
  assert_eq(hits.length(), 3)
  assert_eq(hits[0].encoding, @scanner.Plain)
  assert_eq(hits[1].encoding, @scanner.Base64)
  assert_eq(hits[2].encoding, @scanner.UrlEncoded)
}
