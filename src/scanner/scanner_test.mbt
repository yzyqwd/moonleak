///|
test "scanner detects mainstream cloud, AI, VCS and DB secrets with exact positions" {
  let scanner = @scanner.Scanner::default()
  let openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let aws = "AKIA" + "4X9K2M7Q8V3N6P5R"
  let sample = "# Production config\n" +
    "OPENAI_API_KEY=" +
    openai +
    "\n" +
    "GITHUB_TOKEN=" +
    gh +
    "\n" +
    "AWS_KEY=" +
    aws +
    "\n" +
    "DATABASE_URL=postgres://admin:S3cr3tP4ssW0rd99@db.internal:5432/app\n"
  let findings = scanner.scan(sample, file="config/.env")
  assert_eq(findings.length(), 4)
  assert_eq(findings[0].rule_id, "openai-api-key")
  assert_eq(findings[0].line, 2)
  assert_eq(findings[0].column, 16)
  assert_eq(findings[1].rule_id, "github-pat")
  assert_eq(findings[1].line, 3)
  assert_eq(findings[2].rule_id, "aws-access-key-id")
  assert_eq(findings[2].line, 4)
  assert_eq(findings[3].rule_id, "database-connection-url")
  assert_eq(findings[3].secret, "S3cr3tP4ssW0rd99")
  assert_eq(findings[3].line, 5)
}

///|
test "scanner prefers specific anthropic rule over generic openai prefix" {
  let scanner = @scanner.Scanner::default()
  let claude = "sk-ant-api03-" + "8Lm2nP5qR9sT3vW7xY1zA4bC6dE8fG0hI2jK4lM"
  let text = "CLAUDE=" + claude
  let findings = scanner.scan(text, file="app.toml")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].rule_id, "anthropic-api-key")
}

///|
test "scanner covers diverse provider rules (Google, HuggingFace, Stripe, Slack, GitLab, Alibaba, JWT)" {
  let scanner = @scanner.Scanner::default()
  let google = "AIza" + "SyB7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9g"
  let hf = "hf_" + "8Km3nP5qR7sT9vW1xY4zA6bC2dE0fG8hI"
  let stripe = "sk_live_" + "51H9kL2mN4pQ6rS8tV0wX3yZ7aB9cD2e"
  let slack = "xoxb-" + "582910473619-839204716520-7kL9mN2pQ4rS6tV8wX0yZ3aB"
  let gitlab = "glpat-" + "7kL9mN2pQ4rS6tV8wX0yZ3aB"
  let ali = "LTAI" + "5t9Xk2mPq7vL4nR8wT1z"
  let jwt = "eyJ" +
    "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0." +
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
  let blob = "G=" +
    google +
    "\n" +
    "H=" +
    hf +
    "\n" +
    "S=" +
    stripe +
    "\n" +
    "SL=" +
    slack +
    "\n" +
    "GL=" +
    gitlab +
    "\n" +
    "ALI=" +
    ali +
    "\n" +
    "JWT=" +
    jwt +
    "\n"
  let findings = scanner.scan(blob, file="providers.env")
  assert_eq(findings.length(), 7)
  assert_eq(findings[0].rule_id, "google-api-key")
  assert_eq(findings[1].rule_id, "huggingface-token")
  assert_eq(findings[2].rule_id, "stripe-secret-key")
  assert_eq(findings[3].rule_id, "slack-token")
  assert_eq(findings[4].rule_id, "gitlab-pat")
  assert_eq(findings[5].rule_id, "alibaba-access-key-id")
  assert_eq(findings[6].rule_id, "jwt-token")
}

///|
test "scanner extracts capture group for contextual secret assignments" {
  let scanner = @scanner.Scanner::default()
  let text = "Authorization: Bearer 9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9\n" +
    "mooncakes_api_token = \"mct_9Xk2mPq7vL4nR8wT1zB5cY3fH6jD\"\n" +
    "api_key = \"7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF\"\n"
  let findings = scanner.scan(text, file="client.mbt")
  assert_eq(findings.length(), 3)
  assert_eq(findings[0].rule_id, "http-bearer-token")
  assert_eq(findings[0].secret, "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9")
  assert_eq(findings[1].rule_id, "mooncakes-api-token")
  assert_eq(findings[1].secret, "mct_9Xk2mPq7vL4nR8wT1zB5cY3fH6jD")
  assert_eq(findings[2].rule_id, "generic-api-key")
  assert_eq(findings[2].secret, "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF")
}

///|
test "scanner suppresses low-entropy placeholders and allowlisted lockfiles" {
  let scanner = @scanner.Scanner::default()
  let dummy = "OPENAI_API_KEY=" +
    "sk-proj-" +
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" +
    "GITHUB_TOKEN=" +
    "ghp_" +
    "example123456789012345678901234567890\n" +
    "AWS_KEY=" +
    "AKIA" +
    "IOSFODNN7EXAMPLE\n"
  assert_eq(scanner.scan(dummy, file="README.md").length(), 0)

  let real_in_lock = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  assert_eq(scanner.scan(real_in_lock, file="package-lock.json").length(), 0)
  assert_eq(scanner.scan(real_in_lock, file="Cargo.lock").length(), 0)
}

///|
test "scanner respects custom rule allowlist regexes" {
  let toml =
    #|[[rules]]
    #|id = "internal-token"
    #|description = "Internal Service Token"
    #|regex = '''intok_[A-Za-z0-9_]{24,40}'''
    #|keywords = ["intok_"]
    #|entropy = 3.0
    #|
    #|  [rules.allowlist]
    #|  regexTarget = "secret"
    #|  regexes = ['''^intok_sandbox_.*''']
    #|
  let ruleset = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(ruleset)
  let text = "SANDBOX=intok_sandbox_9Xk2mPq7vL4nR8wT1zB5cY\n" +
    "PROD=intok_prod_9Xk2mPq7vL4nR8wT1zB5cY3fH6\n"
  let findings = scanner.scan(text, file="deploy.env")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].line, 2)
}

///|
test "scanner detects private keys and optional PII" {
  let scanner = @scanner.Scanner::default(include_pii=true)
  let text =
    #|-----BEGIN RSA PRIVATE KEY-----
    #|Contact: alice.chen@acme-corp.io, phone 13812345678, server 10.24.8.15
    #|
  let findings = scanner.scan(text, file="incident.log")
  assert_eq(findings.length(), 4)
  assert_eq(findings[0].rule_id, "private-key-pem")
  assert_eq(findings[1].rule_id, "pii-email")
  assert_eq(findings[1].secret, "alice.chen@acme-corp.io")
  assert_eq(findings[2].rule_id, "pii-cn-mobile")
  assert_eq(findings[2].secret, "13812345678")
  assert_eq(findings[3].rule_id, "pii-ipv4-address")
  assert_eq(findings[3].secret, "10.24.8.15")
}

///|
test "scanner scans git unified diff added lines only with real line numbers" {
  let scanner = @scanner.Scanner::default()
  let old_k = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let new_k = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let diff = "diff --git a/src/auth.mbt b/src/auth.mbt\n" +
    "--- a/src/auth.mbt\n" +
    "+++ b/src/auth.mbt\n" +
    "@@ -10,4 +10,5 @@\n" +
    " let host = \"api.acme-corp.io\"\n" +
    "-let old_key = \"" +
    old_k +
    "\"\n" +
    "+let new_key = \"" +
    new_k +
    "\"\n" +
    " let timeout = 30\n"
  let findings = scanner.scan_diff(diff)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].file, "src/auth.mbt")
  assert_eq(findings[0].line, 11)
  assert_eq(findings[0].rule_id, "github-pat")
}

///|
test "scanner generates deterministic sha256-backed fingerprints" {
  let scanner = @scanner.Scanner::default()
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let f1 = scanner.scan("KEY=" + key, file="a.env")
  let f2 = scanner.scan("KEY=" + key, file="a.env")
  assert_eq(f1.length(), 1)
  assert_eq(f1[0].fingerprint, f2[0].fingerprint)
  assert_true(f1[0].fingerprint.has_prefix("a.env:openai-api-key:1:"))
}

///|
test "scanner captures complete PEM private key block through END marker" {
  let scanner = @scanner.Scanner::default()
  let pem = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t\n" +
    "-----END RSA PRIVATE KEY-----"
  let text = "header line\n" + pem + "\ntrailing normal log"
  let findings = scanner.scan(text, file="deploy.pem")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].rule_id, "private-key-pem")
  assert_eq(findings[0].secret, pem)
  assert_eq(findings[0].line, 2)
  assert_eq(findings[0].end_line, 5)
  assert_eq(
    text[findings[0].start_offset:findings[0].end_offset].to_owned(),
    pem,
  )
}

///|
test "scanner captures complete PGP private key block through END marker" {
  let scanner = @scanner.Scanner::default()
  let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" +
    "Version: GnuPG v2\n\n" +
    "lQOYBGQ7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0wX2yZ4aB\n" +
    "-----END PGP PRIVATE KEY BLOCK-----"
  let findings = scanner.scan(pgp, file="secring.asc")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].rule_id, "pgp-private-key")
  assert_eq(findings[0].secret, pgp)
}

///|
test "scanner extends truncated PEM private key body without swallowing normal logs" {
  let scanner = @scanner.Scanner::default()
  let truncated = "-----BEGIN EC PRIVATE KEY-----\n" +
    "Proc-Type: 4,ENCRYPTED\n" +
    "MHcCAQEEIA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0wX2yZ\n" +
    "wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t"
  let text = truncated + "\nINFO request completed in 12ms"
  let findings = scanner.scan(text, file="partial.log")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].secret, truncated)
  assert_false(findings[0].secret.contains("INFO request completed"))
}

///|
test "scanner detects multi-line PEM block inside git unified diff with real lines" {
  let scanner = @scanner.Scanner::default()
  let diff = "diff --git a/keys/id.pem b/keys/id.pem\n" +
    "--- a/keys/id.pem\n" +
    "+++ b/keys/id.pem\n" +
    "@@ -1,1 +1,4 @@\n" +
    " # keep\n" +
    "+-----BEGIN RSA PRIVATE KEY-----\n" +
    "+MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "+-----END RSA PRIVATE KEY-----\n"
  let findings = scanner.scan_diff(diff)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].rule_id, "private-key-pem")
  assert_eq(findings[0].line, 2)
  assert_eq(findings[0].end_line, 4)
  assert_true(findings[0].secret.contains("MIIEpAIBAAKCAQEA"))
  assert_true(findings[0].secret.contains("END RSA PRIVATE KEY"))
}

///|
test "scanner preserves emoji surrogate pairs in line_text and exact offsets" {
  let scanner = @scanner.Scanner::default()
  let key = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let line = "🚀🔥 线上日志 key=" + key + " 🎉"
  let findings = scanner.scan(line, file="emoji.log")
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].line_text, line)
  assert_eq(
    line[findings[0].start_offset:findings[0].end_offset].to_owned(),
    key,
  )
}

///|
test "capture group offset stays exact even when secret substring repeats earlier in match" {
  let toml =
    #|[[rules]]
    #|id = "dup-prefix-capture"
    #|description = "Rule with repeated substring before capture group"
    #|regex = '''token_([A-Za-z0-9]{16})_sep_([A-Za-z0-9]{16})'''
    #|keywords = ["token_"]
    #|secretGroup = 2
    #|entropy = 2.0
    #|
  let ruleset = @rules.compile_toml(toml)
  let scanner = @scanner.Scanner::new(ruleset)
  let repeated = "9Xk2mPq7vL4nR8wT"
  let text = "token_" + repeated + "_sep_" + repeated
  let findings = scanner.scan(text)
  assert_eq(findings.length(), 1)
  // Group 2 starts after `token_` (6) + 16 + `_sep_` (5) = 27, NOT at 6
  assert_eq(findings[0].start_offset, 27)
  assert_eq(findings[0].end_offset, 43)
  assert_eq(findings[0].secret, repeated)
}

///|
test "allowlist condition AND requires all non-empty criteria to match" {
  let toml =
    #|[[rules]]
    #|id = "cond-token"
    #|description = "Conditional Token"
    #|regex = '''ctok_[A-Za-z0-9_]{24}'''
    #|keywords = ["ctok_"]
    #|entropy = 3.0
    #|
    #|  [[rules.allowlists]]
    #|  condition = "AND"
    #|  paths = ['''^tests/.*''']
    #|  regexes = ['''ctok_demo_.*''']
    #|
  let scanner = @scanner.Scanner::new(@rules.compile_toml(toml))
  let demo_tok = "ctok_demo_" + "9Xk2mPq7vL4nR8wT1zB5"
  let prod_tok = "ctok_prod_" + "9Xk2mPq7vL4nR8wT1zB5"
  // Both path and regex match -> suppressed
  assert_eq(scanner.scan(demo_tok, file="tests/a.env").length(), 0)
  // Path matches, regex does not -> still detected
  assert_eq(scanner.scan(prod_tok, file="tests/a.env").length(), 1)
  // Regex matches, path does not -> still detected
  assert_eq(scanner.scan(demo_tok, file="src/a.env").length(), 1)
}

///|
test "path-only rule detects sensitive key archive filenames" {
  let toml =
    #|[[rules]]
    #|id = "pkcs12-file"
    #|description = "PKCS12 Archive"
    #|path = '''(?i)^.*\.(p12|pfx)$'''
    #|severity = "high"
    #|
  let scanner = @scanner.Scanner::new(@rules.compile_toml(toml))
  let hit = scanner.scan("binary", file="certs/prod-keystore.p12")
  assert_eq(hit.length(), 1)
  assert_eq(hit[0].rule_id, "pkcs12-file")
  assert_eq(scanner.scan("text", file="src/main.mbt").length(), 0)
}

///|
test "windowed AC scanning matches full-scan ablation identically across long single-line input" {
  let buf = StringBuilder()
  for i = 0; i < 60; i = i + 1 {
    let _ = i
    buf.write_string("ordinary_minified_js_payload_segment_without_secrets;")
  }
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  buf.write_string("var a=\"" + k1 + "\";")
  for i = 0; i < 60; i = i + 1 {
    let _ = i
    buf.write_string("more_minified_bundle_padding_text_here_0000;")
  }
  buf.write_string("var b=\"" + k2 + "\";")
  let payload = buf.to_string()
  let opts_on = @scanner.ScanOptions::default()
  let opts_off : @scanner.ScanOptions = { ..opts_on, use_ac_prefilter: false, }
  let f_on = @scanner.Scanner::default(options=opts_on).scan(
    payload,
    file="bundle.min.js",
  )
  let f_off = @scanner.Scanner::default(options=opts_off).scan(
    payload,
    file="bundle.min.js",
  )
  assert_eq(f_on.length(), 2)
  assert_eq(f_on, f_off)
}

///|
test "adjacent overlapping keyword windows deduplicate cleanly without duplicate findings" {
  let scanner = @scanner.Scanner::default()
  let k1 = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let k2 = "sk-proj-" + "2Ab8cD4eF6gH0iJ3kL5mN7pQ9rS1tU4vW6xY8z"
  let text = "a=" + k1 + " b=" + k2 + " c=" + k1
  let findings = scanner.scan(text)
  assert_eq(findings.length(), 3)
  assert_eq(findings[0].secret, k1)
  assert_eq(findings[1].secret, k2)
  assert_eq(findings[2].secret, k1)
}
