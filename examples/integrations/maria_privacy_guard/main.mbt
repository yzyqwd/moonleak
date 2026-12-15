///|
/// Standalone contract-aligned PrivacyGuard middleware prototype modeled after
/// `moonbitlang/maria`'s `Agent::execute_tool` boundary (`agent/agent_tool.mbt:80-115`).
///
/// Scope & Transparency Note:
///   - `moonbitlang/maria` is not published as a Mooncakes library package, so this
///     standalone module does NOT compile or execute the upstream Maria binary directly.
///   - Instead, it models the exact single `rendered` output channel observed in
///     `agent/agent_tool.mbt:108-114` (where the same `rendered` string is passed to both
///     `agent.emit(PostToolCall(..., rendered~))` and `@ai.tool_message(content=rendered, ...)`)
///     over a synthetic 5-turn tool workflow, consuming published `yzyqwd/moonleak@0.3.1`
///     via a SINGLE import (`"yzyqwd/moonleak"`).
///
/// Verified prototype capabilities:
///   1. Outbound `read_file`: syntax-preserving redaction (`syntax=Auto`) into a shared
///      session `Vault` + per-file `RedactionMap`.
///   2. Outbound `execute_command`: line-buffered chunked stdout redaction so 17-byte
///      stream chunks cannot slice credentials mid-token.
///   3. Diagnostic line recovery: `RedactionMap::locate_view_line_col` maps PEM-collapsed
///      view line 6 back to exact disk line 9.
///   4. Inbound `replace_in_file` / `write_to_file`: restores placeholders (tolerating LLM
///      whitespace/case drift such as `{{ moonleak_openai_api_key_1 }}`) back to local disk.
///   5. Inbound LLM streaming: `StreamRestorer` restores placeholders split across 5-char chunks.
///   6. Deferred multi-turn verification: AFTER later turns append new secrets to the shared
///      session `Vault`, earlier turns' `RedactionMap`s still pass strict `ExactSnapshotVerified`.

///|
struct PrivacyGuard {
  engine : @moonleak.Engine
  vault : @moonleak.Vault
  maps : Map[String, @moonleak.RedactionMap]
  views : Map[String, String]
}

///|
fn PrivacyGuard::new() -> PrivacyGuard? {
  let engine = @moonleak.Engine::default(include_pii=false) catch {
    _ => return None
  }
  Some({
    engine,
    vault: @moonleak.Vault::new(),
    maps: Map([]),
    views: Map([]),
  })
}

///|
/// Outbound hook for `read_file` (`rendered` tool result payload).
fn PrivacyGuard::on_read_file(
  self : PrivacyGuard,
  path : String,
  disk_content : String,
) -> String {
  let (view, rmap) = self.engine.redact_with_vault_and_map(
    disk_content,
    self.vault,
    file=path,
    syntax=Auto,
  )
  self.maps.set(path, rmap)
  self.views.set(path, view)
  view
}

///|
/// Outbound hook for `execute_command` receiving arbitrary chunked stdout.
fn PrivacyGuard::on_execute_command_chunks(
  self : PrivacyGuard,
  chunks : Array[String],
) -> String {
  let out = StringBuilder()
  let mut pending = ""
  for chunk in chunks {
    pending = pending + chunk
    while true {
      let nl = find_char(pending, '\n')
      if nl < 0 {
        break
      }
      let line = pending[0:nl + 1].to_owned()
      pending = pending[nl + 1:].to_owned()
      out.write_string(
        self.engine.redact_with_vault(line, self.vault, file="exec://stdout"),
      )
    }
  }
  if pending.length() > 0 {
    out.write_string(
      self.engine.redact_with_vault(pending, self.vault, file="exec://stdout"),
    )
  }
  out.to_string()
}

///|
/// Map a 1-based line:col diagnostic reported on a redacted file view back to disk line.
fn PrivacyGuard::map_view_line_to_disk(
  self : PrivacyGuard,
  path : String,
  view_line : Int,
  view_col : Int,
  span_len : Int,
) -> Int? {
  match (self.maps.get(path), self.views.get(path)) {
    (Some(rmap), Some(view)) =>
      match
        rmap.locate_view_line_col(
          view_line,
          view_col,
          view_line,
          view_col + span_len,
          encoding=Utf16,
          view_text=Some(view),
        ) {
        Exact(sp) => Some(sp.start_line)
        _ => None
      }
    _ => None
  }
}

///|
/// Inbound hook for `replace_in_file` / `write_to_file` (LLM -> Local Disk).
fn PrivacyGuard::on_write_to_disk(
  self : PrivacyGuard,
  llm_content : String,
) -> String {
  self.vault.restore(llm_content)
}

///|
/// Inbound streaming hook (LLM token stream -> local terminal / UI).
fn PrivacyGuard::restore_stream(
  self : PrivacyGuard,
  token_chunks : Array[String],
) -> (String, Int) {
  let sr = @moonleak.StreamRestorer::new(self.vault)
  let out = StringBuilder()
  for tok in token_chunks {
    out.write_string(sr.push(tok))
  }
  out.write_string(sr.finish())
  (out.to_string(), sr.restored_count())
}

///|
fn find_char(s : String, target : Char) -> Int {
  let code = target.to_int()
  for i = 0; i < s.length(); i = i + 1 {
    if s.code_unit_at(i).to_int() == code {
      return i
    }
  }
  -1
}

///|
fn split_fixed_chunks(s : String, step : Int) -> Array[String] {
  let out : Array[String] = []
  let mut i = 0
  while i < s.length() {
    let end = if i + step < s.length() { i + step } else { s.length() }
    out.push(s[i:end].to_owned())
    i = end
  }
  out
}

///|
fn count_leaked_secrets(text : String, secrets : Array[String]) -> Int {
  let mut count = 0
  for s in secrets {
    if text.contains(s) {
      count = count + 1
    }
  }
  count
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

  let pg = match PrivacyGuard::new() {
    Some(g) => g
    None => {
      println("PrivacyGuard init failed")
      return
    }
  }

  // Dynamically construct realistic high-entropy synthetic workspace credentials
  let oai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let stripe = "sk_" + "live_" + "51H8xK2mN9pQ4rS7tV0wX3yZ6aB1cD4eF8gH2jK"
  let gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let aws = "AK" + "IA" + "4X9K2M7Q8V3N6P5R"
  let pem_body = "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0"
  let pem_begin = "-----BEGIN RSA " + "PRIVATE KEY-----"
  let pem_end = "-----END RSA " + "PRIVATE KEY-----"
  let pem = pem_begin +
    "\n" +
    "  " +
    pem_body +
    "\n" +
    "  wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t\n" +
    "  " +
    pem_end

  let all_secrets = [oai, stripe, gh, aws, pem_body]

  let deploy_yaml_disk = "service: gateway\nopenai_key: " +
    oai +
    "\ntls_key: |\n  " +
    pem +
    "\nport: 443\ntimeout: 30\n"

  let app_json_disk = "{\n  \"service\": \"billing\",\n  \"openai_key\": \"" +
    oai +
    "\",\n  \"stripe_key\": \"" +
    stripe +
    "\",\n  \"retries\": 3\n}\n"

  let cmd_stdout_raw = "ENV_CHECK=ok\nGITHUB_TOKEN=" +
    gh +
    "\nAWS_ACCESS_KEY_ID=" +
    aws +
    "\nHTTP/1.1 504 Gateway Timeout (timeout=30s)\n"

  // 17-byte chunks slice both `ghp_...` and `AKIA...` across chunk boundaries
  let cmd_chunks = split_fixed_chunks(cmd_stdout_raw, 17)

  // Single unredacted `rendered` tool output channel (modeled on `agent_tool.mbt:108-114`,
  // where the same `rendered` string is emitted to both `PostToolCall` and `@ai.tool_message`)
  let unredacted_rendered_channel = deploy_yaml_disk +
    "\n---\n" +
    app_json_disk +
    "\n---\n" +
    cmd_stdout_raw
  let unredacted_secrets_present = count_leaked_secrets(
    unredacted_rendered_channel, all_secrets,
  )

  // Synthetic 5-turn guarded workflow
  // Turn 1: `read_file("config/deploy.yaml")`
  let t1_view = pg.on_read_file("config/deploy.yaml", deploy_yaml_disk)
  // Turn 2: `read_file("config/app.json")`
  let t2_view = pg.on_read_file("config/app.json", app_json_disk)
  // Turn 3: `execute_command("env && curl -v ...")` across 17-byte chunks
  let t3_view = pg.on_execute_command_chunks(cmd_chunks)

  let guarded_rendered_channel = t1_view + "\n---\n" + t2_view + "\n---\n" + t3_view
  let guarded_secrets_present = count_leaked_secrets(
    guarded_rendered_channel, all_secrets,
  )

  // Turn 4: PEM-collapsed view line 6 maps back to exact disk line 9
  //   Original `deploy.yaml` lines:
  //     1: service: gateway
  //     2: openai_key: sk-proj-...
  //     3: tls_key: |
  //     4:   [PEM BEGIN HEADER]
  //     5:   MIIEpAIB...
  //     6:   wX2yZ4aB...
  //     7:   [PEM END FOOTER]
  //     8: port: 443
  //     9: timeout: 30
  let diag_line_mapped_ok = match
    pg.map_view_line_to_disk("config/deploy.yaml", 6, 1, 11) {
    Some(9) => true
    _ => false
  }

  // LLM emits `replace_in_file` updating timeout 30 -> 60 with drifted placeholder casing/spaces
  let t4_llm_edit = t1_view
    .replace_all(old="timeout: 30", new="timeout: 60")
    .replace_all(
      old="{{MOONLEAK_OPENAI_API_KEY_1}}",
      new="{{ moonleak_openai_api_key_1 }}",
    )
  let t4_disk_written = pg.on_write_to_disk(t4_llm_edit)
  let t4_disk_restore_ok = t4_disk_written.contains(oai) &&
    t4_disk_written.contains(pem_body) &&
    t4_disk_written.contains("timeout: 60") &&
    !t4_disk_written.contains("MOONLEAK_") &&
    !t4_disk_written.contains("moonleak_")

  // Turn 5: LLM emits `write_to_file("config/app.json", ...)` bumping retries 3 -> 5
  let t5_llm_edit = t2_view.replace_all(old="\"retries\": 3", new="\"retries\": 5")
  let t5_disk_written = pg.on_write_to_disk(t5_llm_edit)
  let expected_app_after = app_json_disk.replace_all(
    old="\"retries\": 3",
    new="\"retries\": 5",
  )
  let t5_disk_exact_ok = t5_disk_written == expected_app_after

  // Turn 5b: 5-char chunked LLM response restoration via `StreamRestorer`
  let llm_stream_reply = "Updated timeout to 60s for {{MOONLEAK_OPENAI_API_KEY_1}} and verified {{MOONLEAK_STRIPE_SECRET_KEY_1}}."
  let (stream_restored, stream_count) = pg.restore_stream(
    split_fixed_chunks(llm_stream_reply, 5),
  )
  let stream_restore_ok = stream_restored ==
    "Updated timeout to 60s for " + oai + " and verified " + stripe + "." &&
    stream_count == 2

  // Deferred multi-turn verification: AFTER Turn 3 expanded `pg.vault` with `ghp_` & `AKIA`,
  // Turn 1 (`deploy.yaml`) & Turn 2 (`app.json`) RedactionMaps still verify `ExactSnapshotVerified`!
  let mut deferred_multiturn_verified = 0
  let file_checks = [
    ("config/deploy.yaml", deploy_yaml_disk, t1_view),
    ("config/app.json", app_json_disk, t2_view),
  ]
  for item in file_checks {
    let (path, orig, view) = item
    match pg.maps.get(path) {
      Some(rmap) =>
        match rmap.restore_checked(view, pg.vault) {
          Ok((restored, _, ExactSnapshotVerified)) =>
            if restored == orig {
              deferred_multiturn_verified = deferred_multiturn_verified + 1
            }
          _ => ()
        }
      None => ()
    }
  }

  let shared_placeholder_reused = t1_view.contains(
      "{{MOONLEAK_OPENAI_API_KEY_1}}",
    ) &&
    t2_view.contains("{{MOONLEAK_OPENAI_API_KEY_1}}")

  match export_dir {
    Some(dir) => {
      @fs.write_string_to_file(dir + "/maria_outbound__deploy.yaml", t1_view) catch {
        _ => ()
      }
      @fs.write_string_to_file(dir + "/maria_outbound__app.json", t2_view) catch {
        _ => ()
      }
      @fs.write_string_to_file(dir + "/maria_outbound__exec.log", t3_view) catch {
        _ => ()
      }
      @fs.write_string_to_file(dir + "/maria_disk__deploy.yaml", t4_disk_written) catch {
        _ => ()
      }
      @fs.write_string_to_file(dir + "/maria_disk__app.json", t5_disk_written) catch {
        _ => ()
      }
    }
    None => ()
  }

  let report : Map[String, Json] = Map([])
  report.set("mode", Json::string("standalone_contract_aligned_prototype"))
  report.set("links_upstream_maria_directly", Json::boolean(false))
  report.set("moonleak_version", Json::string(@moonleak.version()))
  report.set("turns_executed", Json::number(5.0))
  report.set("synthetic_secrets_total", Json::number(all_secrets.length().to_double()))
  report.set(
    "unredacted_rendered_payload_secrets",
    Json::number(unredacted_secrets_present.to_double()),
  )
  report.set(
    "guarded_rendered_payload_secrets",
    Json::number(guarded_secrets_present.to_double()),
  )
  report.set("chunked_stdout_chunks", Json::number(cmd_chunks.length().to_double()))
  report.set("shared_vault_entries", Json::number(pg.vault.len().to_double()))
  report.set("shared_placeholder_reused", Json::boolean(shared_placeholder_reused))
  report.set(
    "deferred_multiturn_verified",
    Json::number(deferred_multiturn_verified.to_double()),
  )
  report.set("pem_view_line_6_mapped_to_disk_line_9", Json::boolean(diag_line_mapped_ok))
  report.set("drifted_replace_in_file_disk_restore_ok", Json::boolean(t4_disk_restore_ok))
  report.set("write_to_file_disk_exact_restore_ok", Json::boolean(t5_disk_exact_ok))
  report.set("token_stream_5char_restore_ok", Json::boolean(stream_restore_ok))
  println(Json::object(report).stringify(indent=2))
}
