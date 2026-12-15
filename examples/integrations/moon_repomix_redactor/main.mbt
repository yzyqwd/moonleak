///|
/// Standalone integration prototype comparing:
///   (A) Upstream baseline: `Delthin/moon_repomix@0.7.0` (`@repomix_sec.scan` -> exclude-whole-file)
///   (B) Plain redaction baseline: `@moonleak.Engine::redact` (no syntax preservation)
///   (C) MoonLeak-integrated Repomix mode: `@moonleak.Engine::redact_with_vault_and_map(..., syntax=Auto)`
///       with a shared repository `Vault`, per-file `RedactionMap`, lossless `restore_checked`,
///       and bidirectional diagnostic coordinate traceability.
///
/// Consumes `yzyqwd/moonleak@0.3.0` via a SINGLE import (`"yzyqwd/moonleak"`) directly from Mooncakes.

///|
struct RepoFile {
  path : String
  content : String
  expected_secrets : Array[String]
  is_structured_config : Bool
}

///|
fn build_synthetic_repo() -> Array[RepoFile] {
  // Dynamically construct high-entropy synthetic credentials (zero raw literals,
  // avoiding sequential dummy strings like `12345678` or `aBcDeFgH` that MoonLeak's
  // anti-false-positive validator intentionally suppresses).
  let oai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let aws = "AK" + "IA" + "4X9K2M7Q8V3N6P5R"
  let stripe = "sk_" + "live_" + "51H8xK2mN9pQ4rS7tV0wX3yZ6aB1cD4eF8gH2jK"
  let slack = "xox" + "b-" + "749203816425-8391047265184-Q9wR2tY5uI8oP3aS6dF1gH4j"
  let gcp = "AI" + "za" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
  let hf = "hf_" + "Q9wR2tY5uI8oP3aS6dF1gH4jK7lZ0xC3vB"
  let groq = "gsk_" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4Q9wR2tY5uI8o"
  // Base64 of `AKIA` + `4X9K2M7Q8V3N6P5R`
  let b64_aws = "QUtJ" + "QTRYOU" + "syTTdROFYzTjZQNVI="
  let pem_begin = "-----BEGIN RSA " + "PRIVATE KEY-----"
  let pem_end = "-----END RSA " + "PRIVATE KEY-----"
  let pem = pem_begin +
    "\n" +
    "  MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0\n" +
    "  wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t\n" +
    "  " +
    pem_end
  let pem_esc = pem_begin +
    "\\nMIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK\\n" +
    pem_end

  [
    // 1. Unquoted YAML config (OpenAI + GitHub) — stock repomix drops entire file; plain redaction breaks PyYAML!
    {
      path: "config/app.yaml",
      content: "service: billing-api\nopenai_key: " +
      oai +
      "\ngithub_token: " +
      gh +
      "\nretries: 3\nport: 8080\n",
      expected_secrets: [oai, gh],
      is_structured_config: true,
    },
    // 2. Multiline YAML PEM block scalar + downstream line shift test
    {
      path: "config/deploy.yaml",
      content: "service: gateway\ntls_key: |\n  " +
      pem +
      "\nport: 443\ntimeout: 30\n",
      expected_secrets: ["MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8"],
      is_structured_config: true,
    },
    // 3. JSON config with Stripe live key + escaped PEM block (reusing oai across files)
    {
      path: "config/payments.json",
      content: "{\n  \"provider\": \"stripe\",\n  \"stripe_key\": \"" +
      stripe +
      "\",\n  \"fallback_openai\": \"" +
      oai +
      "\",\n  \"signing_key\": \"" +
      pem_esc +
      "\",\n  \"currency\": \"USD\"\n}\n",
      expected_secrets: [stripe, oai, "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8"],
      is_structured_config: true,
    },
    // 4. Kubernetes Secret YAML containing ONLY Base64-encoded AWS key (tests nested encoding coverage)
    {
      path: "k8s/secret_b64.yaml",
      content: "apiVersion: v1\nkind: Secret\nmetadata:\n  name: cloud-creds\ndata:\n  aws_key_b64: " +
      b64_aws +
      "\n",
      expected_secrets: [b64_aws],
      is_structured_config: true,
    },
    // 5. Modern AI vendor YAML (HuggingFace + Groq + plain AWS in separate config)
    {
      path: "config/ai_providers.yaml",
      content: "providers:\n  huggingface: " +
      hf +
      "\n  groq: " +
      groq +
      "\nmodel: llama-3.3-70b\n",
      expected_secrets: [hf, groq],
      is_structured_config: true,
    },
    // 6. SaaS integrations YAML (Slack + GCP + AWS)
    {
      path: "config/integrations.yaml",
      content: "webhooks:\n  slack: " +
      slack +
      "\n  gcp_maps: " +
      gcp +
      "\n  aws_access: " +
      aws +
      "\nenabled: true\n",
      expected_secrets: [slack, gcp, aws],
      is_structured_config: true,
    },
    // 7. Clean source code with realistic decoy / env var names (must produce 0 false positives)
    {
      path: "src/main.mbt",
      content: "pub fn main() -> Unit {\n  let key_env = \"MOONLEAK_VAULT_KEY\"\n  let placeholder = \"your_api_key_here\"\n  println(key_env + \":\" + placeholder)\n}\n",
      expected_secrets: [],
      is_structured_config: false,
    },
    // 8. Clean YAML config (no secrets, must pass untouched in all modes)
    {
      path: "config/public.yaml",
      content: "app: moonleak-demo\nlog_level: info\nworkers: 4\n",
      expected_secrets: [],
      is_structured_config: true,
    },
    // 9. Clean JSON manifest (no secrets)
    {
      path: "config/schema.json",
      content: "{\"version\": 1, \"strict\": true, \"envVar\": \"MOONLEAK_VAULT_KEY\"}\n",
      expected_secrets: [],
      is_structured_config: true,
    },
  ]
}

///|
fn count_leaks(text : String, secrets : Array[String]) -> Int {
  let mut leaked = 0
  for s in secrets {
    if text.contains(s) {
      leaked = leaked + 1
    }
  }
  leaked
}

///|
fn find_sub(hay : String, needle : String) -> Int {
  let n = hay.length()
  let m = needle.length()
  if m == 0 || m > n {
    return -1
  }
  for i = 0; i <= n - m; i = i + 1 {
    if hay[i:i + m] == needle[:] {
      return i
    }
  }
  -1
}

///|
fn main {
  let args = @env.args()
  let mut export_dir : String? = None
  let mut i = 1
  while i < args.length() {
    if args[i] == "--export-dir" && i + 1 < args.length() {
      export_dir = Some(args[i + 1])
      i = i + 2
    } else {
      i = i + 1
    }
  }

  let files = build_synthetic_repo()
  let engine = @moonleak.Engine::default(include_pii=false) catch {
    err => {
      println("Engine init failed: " + err.message())
      return
    }
  }

  // --- (A) Upstream Baseline: Delthin/moon_repomix@0.7.0 (`@repomix_sec.scan`) ---
  let mut up_secret_files_total = 0
  let mut up_secret_files_detected = 0
  let mut up_secret_files_dropped = 0
  let mut up_raw_secrets_total = 0
  let mut up_raw_secrets_leaked = 0
  let mut up_false_positives = 0
  let mut up_configs_retained = 0
  let mut up_configs_total = 0

  for f in files {
    if f.is_structured_config {
      up_configs_total = up_configs_total + 1
    }
    let has_real = f.expected_secrets.length() > 0
    if has_real {
      up_secret_files_total = up_secret_files_total + 1
      up_raw_secrets_total = up_raw_secrets_total + f.expected_secrets.length()
    }
    let hits = @security.scan(f.path, f.content, 0) catch { _ => [] }
    if hits.length() > 0 {
      if has_real {
        up_secret_files_detected = up_secret_files_detected + 1
        // Stock moon-repomix excludes the ENTIRE file upon any security finding!
        up_secret_files_dropped = up_secret_files_dropped + 1
      } else {
        up_false_positives = up_false_positives + 1
      }
    } else {
      // File passes into packed AI context unmodified
      if f.is_structured_config {
        up_configs_retained = up_configs_retained + 1
      }
      if has_real {
        up_raw_secrets_leaked = up_raw_secrets_leaked +
          count_leaks(f.content, f.expected_secrets)
      }
    }
  }

  // --- (B) Plain Redaction Baseline (syntax=Plain) & (C) MoonLeak Integrated Repomix Mode ---
  let shared_vault = @moonleak.Vault::new()
  let mut ml_secret_files_detected = 0
  let mut ml_raw_secrets_leaked = 0
  let mut ml_false_positives = 0
  let mut ml_configs_retained = 0
  let mut ml_lossless_verified = 0
  let mut ml_coord_roundtrip_ok = false
  let mut ml_shared_placeholder_reused = false

  let file_details : Array[Json] = []
  let plain_outputs : Array[(String, String)] = []
  let ml_outputs : Array[(String, String)] = []
  let mut app_yaml_view = ""
  let mut payments_json_view = ""

  for f in files {
    let has_real = f.expected_secrets.length() > 0
    let up_hits = @security.scan(f.path, f.content, 0) catch { _ => [] }
    // Plain redaction (no syntax preservation)
    let (plain_red, _) = engine.redact(f.content, file=f.path)
    if f.is_structured_config {
      plain_outputs.push((f.path, plain_red))
    }

    // MoonLeak syntax-preserving redaction into shared repo Vault + per-file RedactionMap
    let (view, rmap) = engine.redact_with_vault_and_map(
      f.content,
      shared_vault,
      file=f.path,
      syntax=Auto,
    )
    if f.is_structured_config {
      ml_outputs.push((f.path, view))
      ml_configs_retained = ml_configs_retained + 1
    }
    if rmap.replaced_count() > 0 {
      if has_real {
        ml_secret_files_detected = ml_secret_files_detected + 1
      } else {
        ml_false_positives = ml_false_positives + 1
      }
    }
    let leaked_here : Array[Json] = []
    if has_real {
      for s in f.expected_secrets {
        if view.contains(s) {
          leaked_here.push(
            Json::string(
              s[0:if s.length() > 12 { 12 } else { s.length() }].to_owned() +
              "...",
            ),
          )
        }
      }
      ml_raw_secrets_leaked = ml_raw_secrets_leaked +
        count_leaks(view, f.expected_secrets)
    }
    let detail : Map[String, Json] = Map([])
    detail.set("path", Json::string(f.path))
    detail.set("expected_secrets", Json::number(f.expected_secrets.length().to_double()))
    detail.set("upstream_hits", Json::number(up_hits.length().to_double()))
    detail.set("moonleak_replacements", Json::number(rmap.replaced_count().to_double()))
    detail.set("moonleak_leaked_prefixes", Json::array(leaked_here))
    file_details.push(Json::object(detail))
    // Verify lossless restore via `restore_checked` (strict ExactSnapshotVerified)
    match rmap.restore_checked(view, shared_vault) {
      Ok((restored, _, ExactSnapshotVerified)) =>
        if restored == f.content {
          ml_lossless_verified = ml_lossless_verified + 1
        }
      _ => ()
    }
    if f.path == "config/app.yaml" {
      app_yaml_view = view
    }
    if f.path == "config/payments.json" {
      payments_json_view = view
    }
    // Verify diagnostic coordinate round-trip across multiline PEM collapse in config/deploy.yaml
    if f.path == "config/deploy.yaml" {
      let v_pos = find_sub(view, "timeout: 30")
      let o_pos = find_sub(f.content, "timeout: 30")
      if v_pos > 0 && o_pos > 0 {
        match
          rmap.locate_view_span(
            v_pos,
            v_pos + 11,
            encoding=Utf16,
            view_text=Some(view),
          ) {
          Exact(sp) =>
            if sp.start_offset == o_pos && sp.start_line == 8 {
              ml_coord_roundtrip_ok = true
            }
          _ => ()
        }
      }
    }
  }
  // Confirm same OpenAI key in app.yaml and payments.json received identical shared placeholder
  ml_shared_placeholder_reused = app_yaml_view.contains(
      "{{MOONLEAK_OPENAI_API_KEY_1}}",
    ) &&
    payments_json_view.contains("{{MOONLEAK_OPENAI_API_KEY_1}}")

  // Optional export for external Python `json` + PyYAML 6.0.3 validation
  match export_dir {
    Some(dir) => {
      for idx = 0; idx < plain_outputs.length(); idx = idx + 1 {
        let (p, txt) = plain_outputs[idx]
        let safe_name = p.replace_all(old="/", new="__")
        @fs.write_string_to_file(dir + "/plain__" + safe_name, txt) catch {
          _ => ()
        }
      }
      for idx = 0; idx < ml_outputs.length(); idx = idx + 1 {
        let (p, txt) = ml_outputs[idx]
        let safe_name = p.replace_all(old="/", new="__")
        @fs.write_string_to_file(dir + "/moonleak__" + safe_name, txt) catch {
          _ => ()
        }
      }
    }
    None => ()
  }

  let report : Map[String, Json] = Map([])
  report.set("moonleak_version", Json::string(@moonleak.version()))
  report.set("total_files", Json::number(files.length().to_double()))
  report.set("secret_files_total", Json::number(up_secret_files_total.to_double()))
  report.set("raw_secrets_total", Json::number(up_raw_secrets_total.to_double()))
  report.set("structured_configs_total", Json::number(up_configs_total.to_double()))
  report.set(
    "upstream_repomix_secret_files_detected",
    Json::number(up_secret_files_detected.to_double()),
  )
  report.set(
    "upstream_repomix_secret_files_dropped",
    Json::number(up_secret_files_dropped.to_double()),
  )
  report.set(
    "upstream_repomix_raw_secrets_leaked",
    Json::number(up_raw_secrets_leaked.to_double()),
  )
  report.set(
    "upstream_repomix_configs_retained",
    Json::number(up_configs_retained.to_double()),
  )
  report.set(
    "upstream_repomix_false_positives",
    Json::number(up_false_positives.to_double()),
  )
  report.set(
    "moonleak_secret_files_detected",
    Json::number(ml_secret_files_detected.to_double()),
  )
  report.set(
    "moonleak_raw_secrets_leaked",
    Json::number(ml_raw_secrets_leaked.to_double()),
  )
  report.set(
    "moonleak_configs_retained",
    Json::number(ml_configs_retained.to_double()),
  )
  report.set(
    "moonleak_false_positives",
    Json::number(ml_false_positives.to_double()),
  )
  report.set(
    "moonleak_lossless_files_verified",
    Json::number(ml_lossless_verified.to_double()),
  )
  report.set(
    "moonleak_shared_vault_entries",
    Json::number(shared_vault.len().to_double()),
  )
  report.set(
    "moonleak_shared_placeholder_reused",
    Json::boolean(ml_shared_placeholder_reused),
  )
  report.set(
    "moonleak_pem_coord_roundtrip_ok",
    Json::boolean(ml_coord_roundtrip_ok),
  )
  report.set("files", Json::array(file_details))
  println(Json::object(report).stringify(indent=2))
}
