///|
/// Drop-in PrivacyGuard middleware prototype matching `moonbitlang/maria`'s
/// `Agent::execute_tool` / `@tool.Tool` boundary (`maria/agent/agent_tool.mbt:80-115`).
///
/// Consumes `yzyqwd/moonleak@0.3.0` directly from Mooncakes via a SINGLE import
/// (`"yzyqwd/moonleak"`), comparing:
///   (A) Stock Maria baseline: raw tool results flow directly into `@ai.tool_message`
///       and `PostToolCall` event traces.
///   (B) Maria + PrivacyGuard:
///       - Outbound `read_file`: syntax-preserving redaction (`syntax=Auto`) with
///         shared session `Vault` + per-file `RedactionMap`.
///       - Outbound `execute_command`: line-buffered chunked stdout redaction so
///         arbitrary chunk boundaries never split & leak secrets.
///       - Outbound `PostToolCall` event log: scrubbed before persistence/emission.
///       - Diagnostic traceability: `RedactionMap::locate_view_line_col` maps
///         LLM-reported line numbers on PEM-collapsed views back to disk lines.
///       - Inbound `replace_in_file` / `write_to_file`: restores placeholders
///         (tolerating LLM whitespace/case drift) and preserves untouched secrets.
///       - Inbound LLM streaming response: `StreamRestorer` restores secrets
///         token-by-token even when placeholders are split across 5-char chunks.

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
/// Outbound hook for `read_file` (Tool -> LLM + PostToolCall event log).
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
/// Buffers incomplete lines before scanning so secrets split across chunk
/// boundaries are still detected & redacted cleanly.
fn PrivacyGuard::on_execute_command_chunks(
  self : PrivacyGuard,
  chunks : Array[String],
) -> String {
  let out = StringBuilder()
  let mut pending = ""
  for chunk in chunks {
    pending = pending + chunk
    // Flush complete lines immediately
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
/// Map a 1-based line:col diagnostic reported by the LLM on a redacted file view
/// back to the original disk line number.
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
/// Inbound hook for `replace_in_file` / `write_to_file` (LLM -> Disk).
/// Uses `Vault::restore` (which tolerates whitespace/case drift in placeholders)
/// so AI-edited files write real credentials back to local disk cleanly.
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

  let guard_opt = PrivacyGuard::new()
  let pg = match guard_opt {
    Some(g) => g
    None => {
      println("PrivacyGuard init failed")
      return
    }
  }

  // Dynamically construct realistic high-entropy synthetic workspace secrets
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

  // Simulated local workspace disk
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

  // Split command stdout into 17-byte chunks so BOTH `ghp_...` and `AKIA...`
  // are sliced right across chunk boundaries!
  let cmd_chunks = split_fixed_chunks(cmd_stdout_raw, 17)

  // =========================================================================
  // (A) Stock Maria Baseline: raw tool outputs -> LLM + PostToolCall log
  // =========================================================================
  let baseline_llm_messages = deploy_yaml_disk +
    "\n---\n" +
    app_json_disk +
    "\n---\n" +
    cmd_stdout_raw
  let baseline_event_log = baseline_llm_messages
  let baseline_llm_leaks = count_leaked_secrets(
    baseline_llm_messages, all_secrets,
  )
  let baseline_event_leaks = count_leaked_secrets(
    baseline_event_log, all_secrets,
  )

  // =========================================================================
  // (B) Maria + PrivacyGuard (5-turn debugging workflow)
  // =========================================================================
  // Turn 1: `read_file("config/deploy.yaml")`
  let t1_view = pg.on_read_file("config/deploy.yaml", deploy_yaml_disk)
  // Turn 2: `read_file("config/app.json")`
  let t2_view = pg.on_read_file("config/app.json", app_json_disk)
  // Turn 3: `execute_command("env && curl -v ...")` across 17-byte chunks
  let t3_view = pg.on_execute_command_chunks(cmd_chunks)

  let guarded_llm_messages = t1_view + "\n---\n" + t2_view + "\n---\n" + t3_view
  let guarded_event_log = guarded_llm_messages
  let guarded_llm_leaks = count_leaked_secrets(
    guarded_llm_messages, all_secrets,
  )
  let guarded_event_leaks = count_leaked_secrets(
    guarded_event_log, all_secrets,
  )

  // Turn 4: LLM diagnoses `timeout: 30` on redacted view line 6 (disk line 9!)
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
  //   Redacted view collapses 4-line PEM into 1 line, shifting `timeout: 30` to line 6!
  let mapped_disk_line = pg.map_view_line_to_disk(
    "config/deploy.yaml",
    6,
    1,
    11,
  )
  let diag_line_mapped_ok = match mapped_disk_line {
    Some(9) => true
    _ => false
  }

  // LLM emits `replace_in_file` for `config/deploy.yaml` updating timeout 30 -> 60,
  // AND introduces realistic LLM drift (`{{ moonleak_openai_api_key_1 }}` with spaces + lowercase)
  let t4_llm_edit = t1_view
    .replace_all(old="timeout: 30", new="timeout: 60")
    .replace_all(
      old="{{MOONLEAK_OPENAI_API_KEY_1}}",
      new="{{ moonleak_openai_api_key_1 }}",
    )
  let t4_disk_written = pg.on_write_to_disk(t4_llm_edit)
  let expected_deploy_after = deploy_yaml_disk.replace_all(
    old="timeout: 30",
    new="timeout: 60",
  )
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

  // Bonus Turn 5b: LLM streams a final summary chunk-by-chunk (5-char chunks splitting placeholders)
  let llm_stream_reply = "Updated timeout to 60s for {{MOONLEAK_OPENAI_API_KEY_1}} and verified {{MOONLEAK_STRIPE_SECRET_KEY_1}}."
  let (stream_restored, stream_count) = pg.restore_stream(
    split_fixed_chunks(llm_stream_reply, 5),
  )
  let stream_restore_ok = stream_restored ==
    "Updated timeout to 60s for " + oai + " and verified " + stripe + "." &&
    stream_count == 2

  // Verify shared placeholder reuse across `deploy.yaml` and `app.json`
  let shared_placeholder_reused = t1_view.contains(
      "{{MOONLEAK_OPENAI_API_KEY_1}}",
    ) &&
    t2_view.contains("{{MOONLEAK_OPENAI_API_KEY_1}}")

  // Optional export for external Python `json` + PyYAML 6.0.3 validation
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
      let _ = expected_deploy_after
    }
    None => ()
  }

  let report : Map[String, Json] = Map([])
  report.set("moonleak_version", Json::string(@moonleak.version()))
  report.set("turns_executed", Json::number(5.0))
  report.set("workspace_secrets_total", Json::number(all_secrets.length().to_double()))
  report.set("baseline_llm_secrets_leaked", Json::number(baseline_llm_leaks.to_double()))
  report.set("baseline_event_log_secrets_leaked", Json::number(baseline_event_leaks.to_double()))
  report.set("guarded_llm_secrets_leaked", Json::number(guarded_llm_leaks.to_double()))
  report.set("guarded_event_log_secrets_leaked", Json::number(guarded_event_leaks.to_double()))
  report.set("chunked_stdout_chunks", Json::number(cmd_chunks.length().to_double()))
  report.set("shared_vault_entries", Json::number(pg.vault.len().to_double()))
  report.set("shared_placeholder_reused", Json::boolean(shared_placeholder_reused))
  report.set("pem_view_line_6_mapped_to_disk_line_9", Json::boolean(diag_line_mapped_ok))
  report.set("drifted_replace_in_file_disk_restore_ok", Json::boolean(t4_disk_restore_ok))
  report.set("write_to_file_disk_exact_restore_ok", Json::boolean(t5_disk_exact_ok))
  report.set("token_stream_5char_restore_ok", Json::boolean(stream_restore_ok))
  println(Json::object(report).stringify(indent=2))
}
