///|
/// End-to-end integration prototype running the REAL upstream `Delthin/moon_repomix@0.7.0`
/// full packing pipeline (`@repomix.Runtime::load` + `@repomix.options` + `@repomix.pack`)
/// against a materialized 9-file synthetic repository on disk, comparing:
///
///   (A) Upstream full `pack()` baseline (`Delthin/moon_repomix@0.7.0`, default security check)
///       — verifies exact `PackResult.files`, `PackResult.skipped`, `PackResult.findings`, and
///       raw secrets present in the final packed bundle (`PackResult.text`).
///   (B) Plain redaction baseline (`@moonleak.Engine::redact`, `syntax=Plain`)
///       — exported for external Python `json` + PyYAML validation to measure YAML breakage.
///   (C) Opt-in MoonLeak syntax-preserving redaction (`yzyqwd/moonleak@0.3.1`, `syntax=Auto`,
///       shared repository `Vault` + per-file `RedactionMap`) fed through the SAME real
///       `@repomix.pack()` pipeline (with upstream security checks enabled!), followed by
///       **deferred batch restore** (`restore_checked` against the final expanded shared Vault
///       AFTER all files have been redacted), plus delayed AI-edited restore & wrong-vault rejection.
///
/// Consumes `yzyqwd/moonleak@0.3.1` via a SINGLE import (`"yzyqwd/moonleak"`) from Mooncakes.

///|
struct RepoFile {
  path : String
  content : String
  expected_secrets : Array[String]
  is_structured_config : Bool
}

///|
fn build_synthetic_repo() -> Array[RepoFile] {
  // Dynamically construct high-entropy synthetic credentials (zero hardcoded raw literals)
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
    // 1. Unquoted YAML config (OpenAI + GitHub) — upstream excludes whole file; plain redaction breaks PyYAML!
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
    // 4. Kubernetes Secret YAML containing ONLY Base64-encoded AWS key
    {
      path: "k8s/secret_b64.yaml",
      content: "apiVersion: v1\nkind: Secret\nmetadata:\n  name: cloud-creds\ndata:\n  aws_key_b64: " +
      b64_aws +
      "\n",
      expected_secrets: [b64_aws],
      is_structured_config: true,
    },
    // 5. Modern AI vendor YAML (HuggingFace + Groq)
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
    // 8. Clean YAML config (no secrets)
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
fn normalize_rel_path(p : String) -> String {
  p.replace_all(old="\\", new="/")
}

///|
fn parent_dir(path : String) -> String? {
  let norm = normalize_rel_path(path)
  let mut last_slash = -1
  for i = 0; i < norm.length(); i = i + 1 {
    if norm.code_unit_at(i).to_int() == 47 {
      last_slash = i
    }
  }
  if last_slash > 0 {
    Some(norm[0:last_slash].to_owned())
  } else {
    None
  }
}

///|
async fn write_repo_tree(root : String, entries : Array[(String, String)]) -> Unit {
  @afs.mkdir(root, permission=0o755, recursive=true, allow_exist=true)
  for entry in entries {
    let (rel_path, content) = entry
    let full = root + "/" + rel_path
    match parent_dir(full) {
      Some(dir) =>
        @afs.mkdir(dir, permission=0o755, recursive=true, allow_exist=true)
      None => ()
    }
    @afs.write_file(full, content)
  }
}

///|
fn is_structured_path(path : String) -> Bool {
  let norm = normalize_rel_path(path)
  norm.has_suffix(".yaml") || norm.has_suffix(".yml") || norm.has_suffix(".json")
}

///|
fn count_unique_leaks(bundle_text : String, all_secrets : Array[String]) -> Int {
  let mut count = 0
  for s in all_secrets {
    if bundle_text.contains(s) {
      count = count + 1
    }
  }
  count
}

///|
fn collect_unique_secrets(files : Array[RepoFile]) -> Array[String] {
  let out : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  for f in files {
    for s in f.expected_secrets {
      if !seen.contains(s) {
        seen.set(s, true)
        out.push(s)
      }
    }
  }
  out
}

///|
fn has_path_in_stats(files : Array[@repomix.FileStats], target : String) -> Bool {
  for st in files {
    if normalize_rel_path(st.path) == target {
      return true
    }
  }
  false
}

///|
fn skip_reason_for(skipped : Array[@repomix.Skipped], target : String) -> String? {
  for sk in skipped {
    if normalize_rel_path(sk.path) == target {
      return Some(sk.reason)
    }
  }
  None
}

///|
async fn main {
  let args = @env.args()
  let mut export_dir : String? = None
  let mut vocab_override : String? = None
  let mut i = 1
  while i < args.length() {
    if args[i] == "--export-dir" && i + 1 < args.length() {
      export_dir = Some(args[i + 1])
      i = i + 2
    } else if args[i] == "--vocab" && i + 1 < args.length() {
      vocab_override = Some(args[i + 1])
      i = i + 2
    } else {
      i = i + 1
    }
  }

  let vocab_path = match vocab_override {
    Some(p) => p
    None =>
      match @env.current_dir() {
        Some(cwd) =>
          cwd.replace_all(old="\\", new="/") +
          "/.mooncakes/Delthin/moon_repomix/assets/tokenizer-o200k_base.tiktoken"
        None =>
          ".mooncakes/Delthin/moon_repomix/assets/tokenizer-o200k_base.tiktoken"
      }
  }

  let runtime = @repomix.Runtime::load(vocab_path)
  let files = build_synthetic_repo()
  let unique_secrets = collect_unique_secrets(files)

  let engine = @moonleak.Engine::default(include_pii=false)

  // Materialize real disk repositories inside a clean temp workspace
  let work_root = @afs.tmpdir(prefix="moonleak_repomix_e2e_")
  defer @afs.rmdir(work_root, recursive=true)

  let raw_repo_dir = work_root + "/raw_repo"
  let redacted_repo_dir = work_root + "/redacted_repo"

  let raw_entries : Array[(String, String)] = []
  let redacted_entries : Array[(String, String)] = []
  let plain_outputs : Array[(String, String)] = []
  let ml_outputs : Array[(String, String)] = []

  // Shared repository Vault + per-file RedactionMaps (for deferred batch restore!)
  let shared_vault = @moonleak.Vault::new()
  let pending_restores : Array[(String, String, String, @moonleak.RedactionMap)] = []
  let mut app_yaml_view = ""
  let mut app_yaml_map : @moonleak.RedactionMap? = None
  let mut payments_json_view = ""
  let mut ml_coord_roundtrip_ok = false
  let mut ml_false_positives = 0

  for f in files {
    raw_entries.push((f.path, f.content))
    let (plain_red, _) = engine.redact(f.content, file=f.path)
    if f.is_structured_config {
      plain_outputs.push((f.path, plain_red))
    }

    let (view, rmap) = engine.redact_with_vault_and_map(
      f.content,
      shared_vault,
      file=f.path,
      syntax=Auto,
    )
    redacted_entries.push((f.path, view))
    pending_restores.push((f.path, f.content, view, rmap))

    if f.is_structured_config {
      ml_outputs.push((f.path, view))
    }
    if f.expected_secrets.length() == 0 && rmap.replaced_count() > 0 {
      ml_false_positives = ml_false_positives + 1
    }
    if f.path == "config/app.yaml" {
      app_yaml_view = view
      app_yaml_map = Some(rmap)
    }
    if f.path == "config/payments.json" {
      payments_json_view = view
    }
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

  write_repo_tree(raw_repo_dir, raw_entries)
  write_repo_tree(redacted_repo_dir, redacted_entries)

  // =========================================================================
  // (A) REAL Upstream Full Pipeline: `@repomix.pack` on unmodified repo
  // =========================================================================
  let raw_opts = @repomix.options(raw_repo_dir, style=Plain)
  let raw_packed = @repomix.pack(raw_opts, runtime)

  // =========================================================================
  // (C) REAL Upstream Full Pipeline: `@repomix.pack` on MoonLeak-redacted repo
  //     (upstream security check stays ENABLED — verifies 0 placeholder FPs!)
  // =========================================================================
  let redacted_opts = @repomix.options(redacted_repo_dir, style=Plain)
  let redacted_packed = @repomix.pack(redacted_opts, runtime)

  // Count real retained configs & unique raw secret leaks in FINAL packed bundles
  let mut up_configs_retained = 0
  let up_included_paths : Array[Json] = []
  for st in raw_packed.files {
    let p = normalize_rel_path(st.path)
    up_included_paths.push(Json::string(p))
    if is_structured_path(p) {
      up_configs_retained = up_configs_retained + 1
    }
  }
  let up_skipped_json : Array[Json] = []
  let mut up_security_dropped = 0
  for sk in raw_packed.skipped {
    let obj : Map[String, Json] = Map([])
    obj.set("path", Json::string(normalize_rel_path(sk.path)))
    obj.set("reason", Json::string(sk.reason))
    up_skipped_json.push(Json::object(obj))
    if sk.reason.to_lower().contains("security") {
      up_security_dropped = up_security_dropped + 1
    }
  }
  let up_bundle_unique_secrets_leaked = count_unique_leaks(
    raw_packed.text, unique_secrets,
  )

  let mut ml_configs_retained = 0
  let ml_included_paths : Array[Json] = []
  for st in redacted_packed.files {
    let p = normalize_rel_path(st.path)
    ml_included_paths.push(Json::string(p))
    if is_structured_path(p) {
      ml_configs_retained = ml_configs_retained + 1
    }
  }
  let ml_bundle_unique_secrets_leaked = count_unique_leaks(
    redacted_packed.text, unique_secrets,
  )

  // =========================================================================
  // Deferred Batch Restore: AFTER all 9 files have expanded `shared_vault`,
  // restore every earlier RedactionMap using the FINAL shared Vault!
  // =========================================================================
  let mut deferred_verified = 0
  let deferred_failed : Array[Json] = []
  for item in pending_restores {
    let (path, original, view, rmap) = item
    let exact = match rmap.restore_checked(view, shared_vault) {
      Ok((txt, _, ExactSnapshotVerified)) => txt == original
      _ => false
    }
    if exact {
      deferred_verified = deferred_verified + 1
    } else {
      deferred_failed.push(Json::string(path))
    }
  }

  // Also verify delayed AI-edited restore (`EditedBestEffort`) & wrong-vault rejection (`Err`)
  let mut deferred_edited_ok = false
  let mut deferred_wrong_vault_rejected = false
  match app_yaml_map {
    Some(amap) => {
      let edited_app = app_yaml_view.replace_all(old="retries: 3", new="retries: 5")
      match amap.restore_checked(edited_app, shared_vault) {
        Ok((restored, _, EditedBestEffort)) =>
          deferred_edited_ok = restored.contains("retries: 5") &&
            restored.contains("sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4")
        _ => ()
      }
      // Build an unrelated vault with colliding placeholder names (`OPENAI_API_KEY_1`)
      let wrong_vault = @moonleak.Vault::new()
      let other_key = "sk-proj-" + "1Ab2Cd3Ef4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Y"
      let other_gh = "ghp_" + "9zY8xW7vU6tS5rQ4pO3nM2lK1jI0hG9fE8dC"
      let _ = engine.redact_with_vault(
        "openai_key: " + other_key + "\ngithub_token: " + other_gh + "\n",
        wrong_vault,
        file="other.yaml",
      )
      match amap.restore_checked(app_yaml_view, wrong_vault) {
        Err(_) => deferred_wrong_vault_rejected = true
        Ok(_) => ()
      }
    }
    None => ()
  }

  let ml_shared_placeholder_reused = app_yaml_view.contains(
      "{{MOONLEAK_OPENAI_API_KEY_1}}",
    ) &&
    payments_json_view.contains("{{MOONLEAK_OPENAI_API_KEY_1}}")

  // Per-file breakdown from REAL upstream `pack()` vs MoonLeak + `pack()`
  let file_details : Array[Json] = []
  for f in files {
    let detail : Map[String, Json] = Map([])
    detail.set("path", Json::string(f.path))
    detail.set("expected_secrets", Json::number(f.expected_secrets.length().to_double()))
    detail.set(
      "upstream_pack_included",
      Json::boolean(has_path_in_stats(raw_packed.files, f.path)),
    )
    detail.set(
      "upstream_skip_reason",
      match skip_reason_for(raw_packed.skipped, f.path) {
        Some(r) => Json::string(r)
        None => Json::null()
      },
    )
    detail.set(
      "moonleak_pack_included",
      Json::boolean(has_path_in_stats(redacted_packed.files, f.path)),
    )
    file_details.push(Json::object(detail))
  }

  // Export final packed bundles + redacted configs for independent Python auditing
  match export_dir {
    Some(dir) => {
      @afs.mkdir(dir, permission=0o755, recursive=true, allow_exist=true)
      @afs.write_file(
        dir + "/upstream__packed_bundle.txt",
        raw_packed.text,
      )
      @afs.write_file(
        dir + "/moonleak__packed_bundle.txt",
        redacted_packed.text,
      )
      for item in plain_outputs {
        let (p, txt) = item
        let safe_name = p.replace_all(old="/", new="__")
        @afs.write_file(
          dir + "/plain__" + safe_name,
          txt,
        )
      }
      for item in ml_outputs {
        let (p, txt) = item
        let safe_name = p.replace_all(old="/", new="__")
        @afs.write_file(
          dir + "/moonleak__" + safe_name,
          txt,
        )
      }
    }
    None => ()
  }

  let report : Map[String, Json] = Map([])
  report.set("moonleak_version", Json::string(@moonleak.version()))
  report.set("upstream_repomix_version", Json::string(@repomix.version()))
  report.set("total_files", Json::number(files.length().to_double()))
  report.set("unique_raw_secrets_total", Json::number(unique_secrets.length().to_double()))
  report.set("structured_configs_total", Json::number(8.0))
  report.set(
    "upstream_pack_files_included",
    Json::number(raw_packed.files.length().to_double()),
  )
  report.set(
    "upstream_pack_files_skipped",
    Json::number(raw_packed.skipped.length().to_double()),
  )
  report.set(
    "upstream_pack_security_dropped",
    Json::number(up_security_dropped.to_double()),
  )
  report.set(
    "upstream_pack_configs_retained",
    Json::number(up_configs_retained.to_double()),
  )
  report.set(
    "upstream_pack_findings_count",
    Json::number(raw_packed.findings.length().to_double()),
  )
  report.set(
    "upstream_pack_bundle_unique_secrets_leaked",
    Json::number(up_bundle_unique_secrets_leaked.to_double()),
  )
  report.set("upstream_pack_tokens", Json::number(raw_packed.tokens.to_double()))
  report.set("upstream_pack_skipped_detail", Json::array(up_skipped_json))
  report.set(
    "moonleak_pack_files_included",
    Json::number(redacted_packed.files.length().to_double()),
  )
  report.set(
    "moonleak_pack_files_skipped",
    Json::number(redacted_packed.skipped.length().to_double()),
  )
  report.set(
    "moonleak_pack_configs_retained",
    Json::number(ml_configs_retained.to_double()),
  )
  report.set(
    "moonleak_pack_findings_count",
    Json::number(redacted_packed.findings.length().to_double()),
  )
  report.set(
    "moonleak_pack_bundle_unique_secrets_leaked",
    Json::number(ml_bundle_unique_secrets_leaked.to_double()),
  )
  report.set("moonleak_pack_tokens", Json::number(redacted_packed.tokens.to_double()))
  report.set("moonleak_false_positives", Json::number(ml_false_positives.to_double()))
  report.set("moonleak_shared_vault_entries", Json::number(shared_vault.len().to_double()))
  report.set("deferred_verified", Json::number(deferred_verified.to_double()))
  report.set("deferred_failed_files", Json::array(deferred_failed))
  report.set("deferred_edited_restore_ok", Json::boolean(deferred_edited_ok))
  report.set(
    "deferred_wrong_vault_rejected",
    Json::boolean(deferred_wrong_vault_rejected),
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
