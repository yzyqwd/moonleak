///|
/// Helper asserting a positive sample hits `expected_rule` with `expected_secret`
/// and a negative/placeholder sample produces zero findings for `expected_rule`.
fn assert_rule_pair(
  expected_rule : String,
  positive_text : String,
  expected_secret : String,
  negative_text : String,
  include_pii~ : Bool = false,
) -> Unit raise {
  let scanner = @scanner.Scanner::default(include_pii~)
  let pos_findings = scanner.scan(positive_text, file="prod.env")
  let mut matched_secret : String? = None
  for f in pos_findings {
    if f.rule_id == expected_rule {
      matched_secret = Some(f.secret)
      break
    }
  }
  assert_eq(matched_secret, Some(expected_secret))

  let neg_findings = scanner.scan(negative_text, file="prod.env")
  let mut neg_hit = false
  for f in neg_findings {
    if f.rule_id == expected_rule {
      neg_hit = true
      break
    }
  }
  assert_false(neg_hit)
}

// ==================== AI & LLM Providers (8) ====================

///|
test "catalog: openai-api-key" {
  let secret = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  assert_rule_pair(
    "openai-api-key",
    "OPENAI_API_KEY=" + secret,
    secret,
    "OPENAI_API_KEY=sk-proj-" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: anthropic-api-key" {
  let secret = "sk-ant-api03-" + "8Lm2nP5qR9sT3vW7xY1zA4bC6dE8fG0hI2jK4lM"
  assert_rule_pair(
    "anthropic-api-key",
    "ANTHROPIC_API_KEY=" + secret,
    secret,
    "ANTHROPIC_API_KEY=sk-ant-api03-" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  )
}

///|
test "catalog: google-api-key" {
  let secret = "AIza" + "SyB7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9g"
  assert_rule_pair(
    "google-api-key",
    "GEMINI_API_KEY=" + secret,
    secret,
    "GEMINI_API_KEY=AIza" + "00000000000000000000000000000000000",
  )
}

///|
test "catalog: huggingface-token" {
  let secret = "hf_" + "8Km3nP5qR7sT9vW1xY4zA6bC2dE0fG8hI9"
  assert_rule_pair(
    "huggingface-token",
    "HF_TOKEN=" + secret,
    secret,
    "HF_TOKEN=hf_" + "example000000000000000000000000000",
  )
}

///|
test "catalog: groq-api-key" {
  let secret = "gsk_" + "9Km3nP5qR7sT2vW8xY4zA6bC1dE0fG5hI7jK9mN2pQ4r"
  assert_rule_pair(
    "groq-api-key",
    "GROQ_API_KEY=" + secret,
    secret,
    "GROQ_API_KEY=gsk_" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: replicate-api-token" {
  let secret = "r8_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  assert_rule_pair(
    "replicate-api-token",
    "REPLICATE_API_TOKEN=" + secret,
    secret,
    "REPLICATE_API_TOKEN=r8_" + "111111111111111111111111111111111111",
  )
}

///|
test "catalog: perplexity-api-key" {
  let secret = "pplx-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2i"
  assert_rule_pair(
    "perplexity-api-key",
    "PPLX_KEY=" + secret,
    secret,
    "PPLX_KEY=pplx-" + "placeholder0000000000000000000000000",
  )
}

///|
test "catalog: mooncakes-api-token" {
  let secret = "mct_9Xk2mPq7vL4nR8wT1zB5cY3fH6jD"
  assert_rule_pair(
    "mooncakes-api-token",
    "mooncakes_api_token = \"" + secret + "\"",
    secret,
    "mooncakes_api_token = \"your_api_key_here_000000\"",
  )
}

// ==================== Cloud Providers (7) ====================

///|
test "catalog: aws-access-key-id" {
  let secret = "AKIA" + "4X9K2M7Q8V3N6P5R"
  assert_rule_pair(
    "aws-access-key-id",
    "AWS_ACCESS_KEY_ID=" + secret,
    secret,
    "AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE",
  )
}

///|
test "catalog: aws-secret-access-key" {
  let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9Xk2mPq7vL"
  assert_rule_pair(
    "aws-secret-access-key",
    "aws_secret_access_key = \"" + secret + "\"",
    secret,
    "aws_secret_access_key = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
  )
}

///|
test "catalog: alibaba-access-key-id" {
  let secret = "LTAI" + "5t9Xk2mPq7vL4nR8wT1z"
  assert_rule_pair(
    "alibaba-access-key-id",
    "ALIBABA_AK=" + secret,
    secret,
    "ALIBABA_AK=LTAI" + "00000000000000000000",
  )
}

///|
test "catalog: tencent-secret-id" {
  let secret = "AKID" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_rule_pair(
    "tencent-secret-id",
    "TENCENT_ID=" + secret,
    secret,
    "TENCENT_ID=AKID" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: digitalocean-token" {
  let secret = "dop_v1_" +
    "9a4f2c8e1b7d3056a9c4e2f8b1d703569a4f2c8e1b7d3056a9c4e2f8b1d70356"
  assert_rule_pair(
    "digitalocean-token",
    "DO_TOKEN=" + secret,
    secret,
    "DO_TOKEN=dop_v1_" +
    "0000000000000000000000000000000000000000000000000000000000000000",
  )
}

///|
test "catalog: cloudflare-api-token" {
  let secret = "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4mN"
  assert_rule_pair(
    "cloudflare-api-token",
    "cloudflare_api_token = \"" + secret + "\"",
    secret,
    "cloudflare_api_token = \"replace_me_replace_me_replace_me_1234\"",
  )
}

///|
test "catalog: azure-storage-account-key" {
  let secret = "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4mN7pQ="
  assert_rule_pair(
    "azure-storage-account-key",
    "DefaultEndpointsProtocol=https;AccountKey=" + secret,
    secret,
    "AccountKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  )
}

// ==================== VCS & Package Registries (8) ====================

///|
test "catalog: github-pat" {
  let secret = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  assert_rule_pair(
    "github-pat",
    "GITHUB_TOKEN=" + secret,
    secret,
    "GITHUB_TOKEN=ghp_" + "example123456789012345678901234567890",
  )
}

///|
test "catalog: github-fine-grained-pat" {
  let secret = "github_pat_" +
    "11A9Xk2mPq7vL4nR8wT1zB_5cY3fH6jD0sA9eU2iO4mN7pQ8rS2tV6wX9yZ3aB5cD7eF"
  assert_rule_pair(
    "github-fine-grained-pat",
    "GH_FG_PAT=" + secret,
    secret,
    "GH_FG_PAT=github_pat_" +
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  )
}

///|
test "catalog: gitlab-pat" {
  let secret = "glpat-" + "7kL9mN2pQ4rS6tV8wX0yZ3aB"
  assert_rule_pair(
    "gitlab-pat",
    "GITLAB_TOKEN=" + secret,
    secret,
    "GITLAB_TOKEN=glpat-" + "xxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: npm-access-token" {
  let secret = "npm_" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2i"
  assert_rule_pair(
    "npm-access-token",
    "//registry.npmjs.org/:_authToken=" + secret,
    secret,
    "//registry.npmjs.org/:_authToken=npm_" +
    "000000000000000000000000000000000000",
  )
}

///|
test "catalog: pypi-api-token" {
  let secret = "pypi-AgE" +
    "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4mN7pQ8rS2tV6wX9yZ3"
  assert_rule_pair(
    "pypi-api-token",
    "TWINE_PASSWORD=" + secret,
    secret,
    "TWINE_PASSWORD=pypi-AgE" +
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: docker-hub-pat" {
  let secret = "dckr_pat_" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD"
  assert_rule_pair(
    "docker-hub-pat",
    "DOCKER_TOKEN=" + secret,
    secret,
    "DOCKER_TOKEN=dckr_pat_" + "placeholder_placeholder_1234",
  )
}

///|
test "catalog: hashicorp-vault-token" {
  let secret = "hvs." + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD"
  assert_rule_pair(
    "hashicorp-vault-token",
    "VAULT_TOKEN=" + secret,
    secret,
    "VAULT_TOKEN=hvs." + "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  )
}

///|
test "catalog: sonarqube-token" {
  let secret = "sqp_" + "9a4f2c8e1b7d3056a9c4e2f8b1d703569a4f2c8e"
  assert_rule_pair(
    "sonarqube-token",
    "SONAR_TOKEN=" + secret,
    secret,
    "SONAR_TOKEN=sqp_" + "1111111111111111111111111111111111111111",
  )
}

// ==================== Payment & Commerce (4) ====================

///|
test "catalog: stripe-secret-key" {
  let secret = "sk_live_" + "51H9kL2mN4pQ6rS8tV0wX3yZ7aB9cD2e"
  assert_rule_pair(
    "stripe-secret-key",
    "STRIPE_KEY=" + secret,
    secret,
    "STRIPE_KEY=sk_live_" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: stripe-webhook-secret" {
  let secret = "whsec_" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_rule_pair(
    "stripe-webhook-secret",
    "STRIPE_WHSEC=" + secret,
    secret,
    "STRIPE_WHSEC=whsec_" + "00000000000000000000000000000000",
  )
}

///|
test "catalog: square-access-token" {
  let secret = "sq0atp-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6"
  assert_rule_pair(
    "square-access-token",
    "SQUARE_TOKEN=" + secret,
    secret,
    "SQUARE_TOKEN=sq0atp-" + "aaaaaaaaaaaaaaaaaaaaaaaaaa",
  )
}

///|
test "catalog: shopify-access-token" {
  let secret = "shpat_" + "9a4f2c8e1b7d3056a9c4e2f8b1d70356"
  assert_rule_pair(
    "shopify-access-token",
    "SHOPIFY_TOKEN=" + secret,
    secret,
    "SHOPIFY_TOKEN=shpat_" + "00000000000000000000000000000000",
  )
}

// ==================== Messaging & Notifications (5) ====================

///|
test "catalog: slack-token" {
  let secret = "xoxb-" + "582910473619-839204716520-7kL9mN2pQ4rS6tV8wX0yZ3aB"
  assert_rule_pair(
    "slack-token",
    "SLACK_BOT_TOKEN=" + secret,
    secret,
    "SLACK_BOT_TOKEN=xoxb-" +
    "000000000000-000000000000-000000000000000000000000",
  )
}

///|
test "catalog: slack-webhook-url" {
  let base = "https://hooks.slack.com/" + "services/"
  let secret = base + "T9K2M7Q4V/" + "B3N8P5R1W/" + "7kL9mN2pQ4rS6tV8wX0yZ3aB"
  assert_rule_pair(
    "slack-webhook-url",
    "SLACK_WEBHOOK=" + secret,
    secret,
    "SLACK_WEBHOOK=" +
    base +
    "T00000000/" +
    "B00000000/" +
    "example00000000000000000",
  )
}

///|
test "catalog: sendgrid-api-key" {
  let secret = "SG." +
    "9Xk2mPq7vL4nR8wT1zB5cY." +
    "3fH6jD0sA9eU2iO4mN7pQ8rS2tV6wX9yZ3aB5cD7eF9"
  assert_rule_pair(
    "sendgrid-api-key",
    "SENDGRID_API_KEY=" + secret,
    secret,
    "SENDGRID_API_KEY=SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  )
}

///|
test "catalog: telegram-bot-token" {
  let secret = "5829104736:AAH7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9g"
  assert_rule_pair(
    "telegram-bot-token",
    "telegram_bot_token = \"" + secret + "\"",
    secret,
    "telegram_bot_token = \"1111111111:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
  )
}

///|
test "catalog: twilio-api-key" {
  let secret = "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_rule_pair(
    "twilio-api-key",
    "twilio_api_key = \"" + secret + "\"",
    secret,
    "twilio_api_key = \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"",
  )
}

// ==================== Private Keys & Auth Tokens (5) ====================

///|
test "catalog: private-key-pem" {
  let secret = "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "-----END RSA PRIVATE KEY-----"
  assert_rule_pair(
    "private-key-pem", secret, secret, "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
  )
}

///|
test "catalog: pgp-private-key" {
  let secret = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" +
    "lQOYBGQ7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0wX2yZ4aB\n" +
    "-----END PGP PRIVATE KEY BLOCK-----"
  assert_rule_pair(
    "pgp-private-key", secret, secret, "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF9...\n-----END PGP PUBLIC KEY BLOCK-----",
  )
}

///|
test "catalog: jwt-token" {
  let secret = "eyJ" +
    "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0." +
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
  assert_rule_pair(
    "jwt-token",
    "JWT=" + secret,
    secret,
    "JWT=eyJaaaaaaaaaaa.eyJaaaaaaaaaaa.aaaaaaaaaaaaaaaaaa",
  )
}

///|
test "catalog: http-bearer-token" {
  let secret = "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_rule_pair(
    "http-bearer-token",
    "Authorization: Bearer " + secret,
    secret,
    "Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  )
}

///|
test "catalog: databricks-token" {
  let secret = "dapi" + "9a4f2c8e1b7d3056a9c4e2f8b1d70356"
  assert_rule_pair(
    "databricks-token",
    "DATABRICKS_TOKEN=" + secret,
    secret,
    "DATABRICKS_TOKEN=dapi" + "00000000000000000000000000000000",
  )
}

// ==================== Database & Generic Secrets (3) ====================

///|
test "catalog: database-connection-url" {
  let secret = "S3cr3tP4ssW0rd99"
  assert_rule_pair(
    "database-connection-url",
    "DATABASE_URL=postgres://ops:" + secret + "@db.internal:5432/prod",
    secret,
    "DATABASE_URL=postgres://ops:changeme123@db.internal:5432/prod",
  )
}

///|
test "catalog: generic-api-key" {
  let secret = "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9"
  assert_rule_pair(
    "generic-api-key",
    "api_key = \"" + secret + "\"",
    secret,
    "api_key = \"your_api_key_here_placeholder\"",
  )
}

///|
test "catalog: generic-password" {
  let secret = "P4ss!W0rd#9Xk2mQ"
  assert_rule_pair(
    "generic-password",
    "db_password = \"" + secret + "\"",
    secret,
    "db_password = \"changeme_now\"",
  )
}

// ==================== PII Rules (4) ====================

///|
test "catalog: pii-email" {
  let secret = "alice.chen@acme-corp.io"
  assert_rule_pair(
    "pii-email",
    "Contact: " + secret,
    secret,
    "Contact: not-an-email-address",
    include_pii=true,
  )
}

///|
test "catalog: pii-cn-mobile" {
  let secret = "13829475610"
  assert_rule_pair(
    "pii-cn-mobile",
    "Phone: " + secret + " ok",
    secret,
    "Order: 2026121013829475610",
    include_pii=true,
  )
}

///|
test "catalog: pii-cn-id-card" {
  let secret = "11010519900307481X"
  assert_rule_pair(
    "pii-cn-id-card",
    "ID=" + secret,
    secret,
    "ID=11010519901345481X",
    include_pii=true,
  )
}

///|
test "catalog: pii-ipv4-address" {
  let secret = "10.24.8.15"
  assert_rule_pair(
    "pii-ipv4-address",
    "Host " + secret + " unreachable",
    secret,
    "Version 999.24.8.15",
    include_pii=true,
  )
}
