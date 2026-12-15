///|
fn print_usage() -> Unit {
  let help =
    #|MoonLeak v0.3.1 — Secret Scanner & Reversible AI Privacy Redaction Engine
    #|
    #|Usage:
    #|  moonleak scan <path> [options]      Scan a file or directory recursively
    #|  moonleak diff [diff-file|-] [opts]  Scan a Git Unified Diff (file or stdin)
    #|  moonleak redact [file|-] [options]  Redact secrets/PII (file or stdin)
    #|  moonleak restore [file|-] --vault <vault.json> [options]
    #|                                      Restore placeholders (file or stdin)
    #|  moonleak locate --map <map.json> [options]
    #|                                      Map diagnostic coordinates bidirectionally
    #|  moonleak repro <file> --cmd "<cmd {file}>" [options]
    #|                                      Minimize & anonymize a fault-preserving reproducer
    #|  moonleak rules [options]            List active detection rules
    #|  moonleak demo                       Run built-in scan & reversible redaction demo
    #|  moonleak version                    Show version
    #|
    #|Options:
    #|  --format <text|json|sarif>          Report output format (default: text)
    #|  --output <path>                     Write output to file instead of stdout
    #|  --rules <path.toml>                 Load custom Gitleaks-compatible TOML rules
    #|  --vault <path.json>                 Save or load reversible Vault mappings (0600)
    #|  --vault-key-env <VAR>               Env var with passphrase to encrypt/decrypt Vault
    #|                                      (default: auto-uses MOONLEAK_VAULT_KEY if set)
    #|  --delete-vault                      Delete Vault ONLY after exact --map snapshot verification
    #|  --strategy <placeholder|mask|partial>
    #|                                      Redaction strategy (default: placeholder)
    #|  --syntax <plain|json|yaml|auto>     Syntax-preserving mode for redact (default: plain)
    #|  --map <path.json>                   Save/load bidirectional RedactionMap JSON
    #|  --line <N> --col <N>                1-based start line/col for `locate`
    #|  --end-line <N> --end-col <N>        1-based end line/col for `locate`
    #|  --offset <N> [--end-offset <N>]     0-based offset span for `locate`
    #|  --encoding <utf16|utf8>             Coordinate unit for `locate` (default: utf16)
    #|  --view <file> / --orig <file>       Snapshot file for digest & char-boundary check
    #|  --reverse                           Map original -> redacted view in `locate`
    #|  --cmd "<template>"                  External oracle command for `repro` (`{file}`)
    #|  --expect-sig <regex>                Required failure signature regex for `repro`
    #|  --auto-sig                          Experimental: infer multi-line error signature without --expect-sig
    #|  --forbid-sig <regex>                Reject candidate if output matches this early-error regex
    #|  --sensitive-field <name>            Extra JSON/JSONL field to anonymize in `repro`
    #|  --report <path.json>                Write ReproReport JSON metadata (zero raw secrets)
    #|  --pii                               Enable PII rules (email, phone, ID, IPv4)
    #|  --no-decode                         Disable Base64 / URL nested secret decoding
    #|  --no-ac                             Disable Aho-Corasick prefilter (benchmark ablation)
    #|  --strict-verify                     Drop findings failing offline checksum validation
    #|  --no-color                          Disable ANSI colors in text output
    #|  --fail-on-leak                      Exit with code 1 when findings are detected
    #|
  println(help)
}

///|
fn parse_format(s : String) -> @reporter.ReportFormat? {
  match s {
    "text" | "TEXT" => Some(Text)
    "json" | "JSON" => Some(Json)
    "sarif" | "SARIF" => Some(Sarif)
    _ => None
  }
}

///|
fn parse_strategy(s : String) -> @vault.RedactStrategy? {
  match s {
    "placeholder" => Some(Placeholder)
    "mask" => Some(Mask)
    "partial" => Some(Partial)
    _ => None
  }
}

///|
fn parse_syntax_mode(s : String) -> @sourcemap.SyntaxMode? {
  @sourcemap.SyntaxMode::from_str(s)
}

///|
fn parse_encoding(s : String) -> @sourcemap.Encoding? {
  @sourcemap.Encoding::from_str(s)
}

///|
fn parse_cli_nonneg_int(s : String) -> Int32? {
  if s.length() == 0 {
    return None
  }
  let mut acc = 0
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu < 0x30 || cu > 0x39 {
      return None
    }
    let digit = cu - 0x30
    if acc > (2147483647 - digit) / 10 {
      return None
    }
    acc = acc * 10 + digit
  }
  Some(acc)
}

///|
fn io_err_msg(err : @fs.IOError) -> String {
  match err {
    @fs.IOError(msg) => msg
  }
}

///|
fn load_engine(
  rules_path : String?,
  include_pii : Bool,
  options~ : @scanner.ScanOptions = @scanner.ScanOptions::default(),
) -> @moonleak.Engine? {
  match rules_path {
    Some(p) => {
      let content = @fs.read_file_to_string(p) catch {
        err => {
          write_stderr_line(
            "Error reading rules file `" + p + "`: " + io_err_msg(err),
          )
          return None
        }
      }
      Some(@moonleak.Engine::from_toml(content, options~)) catch {
        err => {
          write_stderr_line("Error compiling TOML rules: " + err.message())
          None
        }
      }
    }
    None =>
      Some(@moonleak.Engine::default(include_pii~, options~)) catch {
        err => {
          write_stderr_line(
            "Error initializing built-in rules: " + err.message(),
          )
          None
        }
      }
  }
}

///|
fn read_text_or_stdin(path_opt : String?) -> (String, String)? {
  match path_opt {
    None | Some("-") => Some((read_stdin_to_string(), "<stdin>"))
    Some(p) => {
      let content = @fs.read_file_to_string(p) catch {
        err => {
          write_stderr_line("Error reading `" + p + "`: " + io_err_msg(err))
          return None
        }
      }
      Some((content, p))
    }
  }
}

///|
fn ascii_lower_str(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp >= 65 && cp <= 90 {
      buf.write_char((cp + 32).unsafe_to_char())
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
fn join_path(dir : String, entry : String) -> String {
  if dir.has_suffix("/") || dir.has_suffix("\\") {
    dir + entry
  } else {
    dir + "/" + entry
  }
}

///|
fn is_default_ignored_dir(name : String) -> Bool {
  name == ".git" ||
  name == "_build" ||
  name == ".mooncakes" ||
  name == "node_modules" ||
  name == "target" ||
  name == ".venv"
}

///|
fn is_binary_extension(path : String) -> Bool {
  let low = ascii_lower_str(path)
  low.has_suffix(".wasm") ||
  low.has_suffix(".exe") ||
  low.has_suffix(".dll") ||
  low.has_suffix(".lib") ||
  low.has_suffix(".obj") ||
  low.has_suffix(".png") ||
  low.has_suffix(".jpg") ||
  low.has_suffix(".jpeg") ||
  low.has_suffix(".gif") ||
  low.has_suffix(".webp") ||
  low.has_suffix(".pdf") ||
  low.has_suffix(".zip") ||
  low.has_suffix(".gz") ||
  low.has_suffix(".core") ||
  low.has_suffix(".mi")
}

///|
fn load_ignore_patterns(root_dir : String) -> Array[String] {
  let ignore_file = join_path(root_dir, ".moonleakignore")
  if !@fs.path_exists(ignore_file) {
    return []
  }
  let text = @fs.read_file_to_string(ignore_file) catch { _ => return [] }
  let patterns : Array[String] = []
  let mut start = 0
  for i = 0; i <= text.length(); i = i + 1 {
    if i == text.length() || text.code_unit_at(i) == '\n' {
      let mut end = i
      if end > start && text.code_unit_at(end - 1) == '\r' {
        end = end - 1
      }
      let trimmed = text[start:end].trim().to_owned()
      if trimmed.length() > 0 && !trimmed.has_prefix("#") {
        patterns.push(trimmed)
      }
      start = i + 1
    }
  }
  patterns
}

///|
fn matches_ignore(path : String, ignores : Array[String]) -> Bool {
  for pat in ignores {
    if path.contains(pat) {
      return true
    }
  }
  false
}

///|
fn collect_files(
  target : String,
  ignores : Array[String],
  out : Array[String],
) -> Unit {
  if matches_ignore(target, ignores) {
    return
  }
  let dir = @fs.is_dir(target) catch { _ => false }
  if dir {
    let entries = @fs.read_dir(target) catch { _ => return }
    for entry in entries {
      if is_default_ignored_dir(entry) {
        continue
      }
      collect_files(join_path(target, entry), ignores, out)
    }
  } else {
    let file = @fs.is_file(target) catch { _ => false }
    if file && !is_binary_extension(target) {
      out.push(target)
    }
  }
}

///|
fn write_output(
  output_path : String?,
  content : String,
  exact~ : Bool = false,
) -> Bool {
  match output_path {
    Some(p) =>
      try {
        @fs.write_string_to_file(p, content)
        write_stderr_line("Wrote output to " + p)
        true
      } catch {
        err => {
          write_stderr_line("Error writing `" + p + "`: " + io_err_msg(err))
          false
        }
      }
    None => {
      if exact {
        write_stdout_exact(content)
      } else {
        println(content)
      }
      true
    }
  }
}

///|
fn run_demo() -> Unit {
  let engine = match load_engine(None, true) {
    Some(e) => e
    None => return
  }
  let demo_openai = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"
  let demo_gh = "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"
  let demo_db = "postgres://ops:S3cr3tP4ssW0rd99@10.24.8.15:5432/prod"
  let raw_log = "2026-12-09 ERROR worker failed for alice@acme-corp.io\n" +
    "OPENAI_API_KEY=" +
    demo_openai +
    "\n" +
    "GITHUB_TOKEN=" +
    demo_gh +
    "\n" +
    "DATABASE_URL=" +
    demo_db +
    "\n"

  println("=== 1. MoonLeak Secret & PII Scan ===")
  let findings = engine.scan(raw_log, file="demo/incident.log")
  println(engine.report(findings, format=Text, color=false))

  println("=== 2. Reversible AI Redaction (Safe to send to LLM) ===")
  let (redacted, vault) = engine.redact(raw_log, file="demo/incident.log")
  println(redacted)

  println("=== 3. Lossless Restore Verification ===")
  let restored = vault.restore(redacted)
  let ok = restored == raw_log
  println(
    "Vault entries: " +
    vault.len().to_string() +
    " | Round-trip restore exact match: " +
    ok.to_string(),
  )
}

///|
fn require_option_value(
  args : Array[String],
  idx : Int32,
  flag : String,
) -> String {
  if idx + 1 >= args.length() {
    write_stderr_line("Error: missing value for option `" + flag + "`")
    @env.exit(2)
    ""
  } else {
    args[idx + 1]
  }
}

///|
fn run_scan_cmd(args : Array[String]) -> Unit {
  let mut target : String? = None
  let mut format : @reporter.ReportFormat = Text
  let mut output_path : String? = None
  let mut rules_path : String? = None
  let mut include_pii = false
  let mut color = true
  let mut fail_on_leak = false
  let mut decode_nested = true
  let mut use_ac = true
  let mut strict_verify = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--format" {
      let v = require_option_value(args, i, a)
      match parse_format(v) {
        Some(f) => format = f
        None => {
          write_stderr_line("Error: unknown format `" + v + "`")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--rules" {
      rules_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--pii" {
      include_pii = true
      i = i + 1
    } else if a == "--no-decode" {
      decode_nested = false
      i = i + 1
    } else if a == "--no-ac" {
      use_ac = false
      i = i + 1
    } else if a == "--strict-verify" {
      strict_verify = true
      i = i + 1
    } else if a == "--no-color" {
      color = false
      i = i + 1
    } else if a == "--fail-on-leak" {
      fail_on_leak = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else if a.has_prefix("-") {
      write_stderr_line("Error: unknown option for `scan`: `" + a + "`")
      @env.exit(2)
    } else if target is None {
      target = Some(a)
      i = i + 1
    } else {
      write_stderr_line(
        "Error: unexpected extra argument for `scan`: `" + a + "`",
      )
      @env.exit(2)
    }
  }
  let scan_target = match target {
    Some(t) => t
    None => "."
  }
  if !@fs.path_exists(scan_target) {
    write_stderr_line(
      "Error: target path does not exist: `" + scan_target + "`",
    )
    @env.exit(2)
  }
  let options : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    use_ac_prefilter: use_ac,
    decode_nested,
    reject_invalid_structure: strict_verify,
  }
  let engine = match load_engine(rules_path, include_pii, options~) {
    Some(e) => e
    None => @env.exit(2)
  }
  let ignores = load_ignore_patterns(scan_target)
  let files : Array[String] = []
  collect_files(scan_target, ignores, files)
  let all_findings : Array[@scanner.Finding] = []
  for f in files {
    let content = @fs.read_file_to_string(f) catch { _ => continue }
    let found = engine.scan(content, file=f)
    for item in found {
      all_findings.push(item)
    }
  }
  let use_color = color && output_path is None
  let rendered = engine.report(all_findings, format~, color=use_color)
  if !write_output(output_path, rendered) {
    @env.exit(2)
  }
  if fail_on_leak && all_findings.length() > 0 {
    @env.exit(1)
  }
}

///|
fn run_diff_cmd(args : Array[String]) -> Unit {
  let mut diff_path : String? = None
  let mut format : @reporter.ReportFormat = Text
  let mut output_path : String? = None
  let mut rules_path : String? = None
  let mut include_pii = false
  let mut color = false
  let mut fail_on_leak = false
  let mut decode_nested = true
  let mut strict_verify = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--format" {
      let v = require_option_value(args, i, a)
      match parse_format(v) {
        Some(f) => format = f
        None => {
          write_stderr_line("Error: unknown format `" + v + "`")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--rules" {
      rules_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--pii" {
      include_pii = true
      i = i + 1
    } else if a == "--no-decode" {
      decode_nested = false
      i = i + 1
    } else if a == "--no-color" {
      color = false
      i = i + 1
    } else if a == "--strict-verify" {
      strict_verify = true
      i = i + 1
    } else if a == "--fail-on-leak" {
      fail_on_leak = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else if (a == "-" || !a.has_prefix("-")) && diff_path is None {
      diff_path = Some(a)
      i = i + 1
    } else if a.has_prefix("-") {
      write_stderr_line("Error: unknown option for `diff`: `" + a + "`")
      @env.exit(2)
    } else {
      write_stderr_line(
        "Error: unexpected extra argument for `diff`: `" + a + "`",
      )
      @env.exit(2)
    }
  }
  let (diff_text, _) = match read_text_or_stdin(diff_path) {
    Some(res) => res
    None => @env.exit(2)
  }
  let options : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    decode_nested,
    reject_invalid_structure: strict_verify,
  }
  let engine = match load_engine(rules_path, include_pii, options~) {
    Some(e) => e
    None => @env.exit(2)
  }
  let findings = engine.scan_diff(diff_text)
  let rendered = engine.report(findings, format~, color~)
  if !write_output(output_path, rendered) {
    @env.exit(2)
  }
  if fail_on_leak && findings.length() > 0 {
    @env.exit(1)
  }
}

///|
fn resolve_vault_passphrase(
  explicit_env : String?,
) -> Result[(String, String)?, String] {
  match explicit_env {
    Some(var_name) =>
      match @env.get_env_var(var_name) {
        Some(v) if v.length() > 0 => Ok(Some((var_name, v)))
        _ =>
          Err(
            "Environment variable `" +
            var_name +
            "` specified by --vault-key-env is unset or empty",
          )
      }
    None =>
      match @env.get_env_var("MOONLEAK_VAULT_KEY") {
        Some(v) if v.length() > 0 => Ok(Some(("MOONLEAK_VAULT_KEY", v)))
        _ => Ok(None)
      }
  }
}

///|
fn run_redact_cmd(args : Array[String]) -> Unit {
  let mut input_path : String? = None
  let mut output_path : String? = None
  let mut vault_path : String? = None
  let mut vault_key_env : String? = None
  let mut map_path : String? = None
  let mut rules_path : String? = None
  let mut strategy : @vault.RedactStrategy = Placeholder
  let mut syntax_mode : @sourcemap.SyntaxMode = Plain
  let mut include_pii = false
  let mut decode_nested = true
  let mut strict_verify = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--vault" {
      vault_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--vault-key-env" {
      vault_key_env = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--map" {
      map_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--rules" {
      rules_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--strategy" {
      let v = require_option_value(args, i, a)
      match parse_strategy(v) {
        Some(s) => strategy = s
        None => {
          write_stderr_line("Error: unknown strategy `" + v + "`")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--syntax" {
      let v = require_option_value(args, i, a)
      match parse_syntax_mode(v) {
        Some(m) => syntax_mode = m
        None => {
          write_stderr_line(
            "Error: unknown syntax mode `" +
            v +
            "` (expected plain, json, yaml, or auto)",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--pii" {
      include_pii = true
      i = i + 1
    } else if a == "--no-decode" {
      decode_nested = false
      i = i + 1
    } else if a == "--strict-verify" {
      strict_verify = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else if (a == "-" || !a.has_prefix("-")) && input_path is None {
      input_path = Some(a)
      i = i + 1
    } else if a.has_prefix("-") {
      write_stderr_line("Error: unknown option for `redact`: `" + a + "`")
      @env.exit(2)
    } else {
      write_stderr_line(
        "Error: unexpected extra argument for `redact`: `" + a + "`",
      )
      @env.exit(2)
    }
  }
  let (content, label) = match read_text_or_stdin(input_path) {
    Some(res) => res
    None => @env.exit(2)
  }
  let options : @scanner.ScanOptions = {
    ..@scanner.ScanOptions::default(),
    decode_nested,
    reject_invalid_structure: strict_verify,
  }
  let engine = match load_engine(rules_path, include_pii, options~) {
    Some(e) => e
    None => @env.exit(2)
  }
  let (redacted, vault, rmap_opt) = if map_path is Some(_) ||
    syntax_mode != Plain {
    let (r, v, m) = engine.redact_with_map(
      content,
      file=label,
      strategy~,
      syntax=syntax_mode,
    )
    (r, v, Some(m))
  } else {
    let (r, v) = engine.redact(content, file=label, strategy~)
    (r, v, None)
  }
  vault.bind_snapshot_digests(
    @sourcemap.document_digest(content),
    @sourcemap.document_digest(redacted),
  )
  match (map_path, rmap_opt) {
    (Some(mp), Some(rmap)) =>
      @fs.write_string_to_file(mp, rmap.to_json_string()) catch {
        err => {
          write_stderr_line(
            "Error writing source map `" + mp + "`: " + io_err_msg(err),
          )
          @env.exit(2)
        }
      }
    _ => ()
  }
  match vault_path {
    Some(vp) => {
      let plain_json = vault.to_json_string()
      let key_res = resolve_vault_passphrase(vault_key_env)
      let (payload, encrypted_by) = match key_res {
        Err(msg) => {
          write_stderr_line("Error: " + msg)
          @env.exit(2)
          ("", None)
        }
        Ok(Some((env_name, passphrase))) =>
          match encrypt_vault_json(plain_json, passphrase) {
            Ok(enc) => (enc, Some(env_name))
            Err(msg) => {
              write_stderr_line("Error encrypting vault: " + msg)
              @env.exit(2)
              ("", None)
            }
          }
        Ok(None) => (plain_json, None)
      }
      match write_vault_file_secure(vp, payload) {
        Ok(_) =>
          match encrypted_by {
            Some(env_name) =>
              write_stderr_line(
                "[moonleak] Encrypted vault saved to `" +
                vp +
                "` (chacha20-hmac-sha256 via $" +
                env_name +
                ", mode 0600).",
              )
            None =>
              write_stderr_line(
                "[moonleak] Warning: wrote plaintext vault to `" +
                vp +
                "` (mode 0600). Set MOONLEAK_VAULT_KEY to encrypt at rest, and never commit vault files.",
              )
          }
        Err(msg) => {
          write_stderr_line("Error writing vault `" + vp + "`: " + msg)
          @env.exit(2)
        }
      }
    }
    None => ()
  }
  if !write_output(output_path, redacted, exact=true) {
    @env.exit(2)
  }
}

///|
fn run_restore_cmd(args : Array[String]) -> Unit {
  let mut input_path : String? = None
  let mut output_path : String? = None
  let mut vault_path : String? = None
  let mut vault_key_env : String? = None
  let mut map_path : String? = None
  let mut delete_vault = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--vault" {
      vault_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--vault-key-env" {
      vault_key_env = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--map" {
      map_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--delete-vault" {
      delete_vault = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else if (a == "-" || !a.has_prefix("-")) && input_path is None {
      input_path = Some(a)
      i = i + 1
    } else if a.has_prefix("-") {
      write_stderr_line("Error: unknown option for `restore`: `" + a + "`")
      @env.exit(2)
    } else {
      write_stderr_line(
        "Error: unexpected extra argument for `restore`: `" + a + "`",
      )
      @env.exit(2)
    }
  }
  let vp = match vault_path {
    Some(p) => p
    None => {
      write_stderr_line("Missing required --vault <vault.json>")
      @env.exit(2)
      ""
    }
  }
  let raw_vault_json = @fs.read_file_to_string(vp) catch {
    err => {
      write_stderr_line("Error reading vault `" + vp + "`: " + io_err_msg(err))
      @env.exit(2)
      ""
    }
  }
  let vault_json = if is_encrypted_vault_json(raw_vault_json) {
    let key_res = resolve_vault_passphrase(vault_key_env)
    match key_res {
      Err(msg) => {
        write_stderr_line("Error: " + msg)
        @env.exit(2)
        ""
      }
      Ok(None) => {
        write_stderr_line(
          "Error: vault `" +
          vp +
          "` is encrypted. Set environment variable MOONLEAK_VAULT_KEY (or pass --vault-key-env <VAR>).",
        )
        @env.exit(2)
        ""
      }
      Ok(Some((_, passphrase))) =>
        match decrypt_vault_json(raw_vault_json, passphrase) {
          Ok(plain) => plain
          Err(msg) => {
            write_stderr_line("Error decrypting vault `" + vp + "`: " + msg)
            @env.exit(2)
            ""
          }
        }
    }
  } else {
    raw_vault_json
  }
  let vault = @vault.Vault::from_json_string(vault_json) catch {
    err => {
      write_stderr_line(err.message())
      @env.exit(2)
      @vault.Vault::new()
    }
  }
  let (redacted, _) = match read_text_or_stdin(input_path) {
    Some(res) => res
    None => @env.exit(2)
  }
  // R1.1 safety invariant: `--delete-vault` requires a verifiable `--map <map.json>`
  // so identical redacted outputs from two different files can never cause a wrong vault
  // to be consumed and permanently deleted.
  if delete_vault && map_path is None {
    write_stderr_line(
      "Error: `--delete-vault` requires `--map <map.json>` to cryptographically verify vault binding and original snapshot integrity before deleting the vault. Vault file was NOT deleted.",
    )
    @env.exit(1)
    return
  }
  let (restored, replaced_count, exact_verified) = match map_path {
    Some(mp) => {
      let map_json = @fs.read_file_to_string(mp) catch {
        err => {
          write_stderr_line(
            "Error reading source map `" + mp + "`: " + io_err_msg(err),
          )
          @env.exit(2)
          ""
        }
      }
      let rmap = @sourcemap.RedactionMap::from_json_string(map_json) catch {
        err => {
          write_stderr_line(err.message())
          @env.exit(2)
          return
        }
      }
      match rmap.restore_checked(redacted, vault) {
        Ok((txt, cnt, @sourcemap.ExactSnapshotVerified)) => (txt, cnt, true)
        Ok((txt, cnt, @sourcemap.EditedBestEffort)) => (txt, cnt, false)
        Err(msg) => {
          write_stderr_line(
            "Error: restore rejected (" + msg + "). Vault file was NOT deleted.",
          )
          @env.exit(1)
          return
        }
      }
    }
    None => {
      let (txt, cnt) = vault.restore_with_stats(redacted)
      (txt, cnt, false)
    }
  }
  // R7: When `exact_verified` is true (`vault_digest` + `view_digest` + `orig_digest` all
  // cryptographically verified), restored bytes match the original document 100% — never
  // reject legitimate text containing strings like `MOONLEAK_VAULT_KEY`.
  if !exact_verified {
    let unrestored = @vault.find_unrestored_placeholders(restored)
    if replaced_count == 0 && (unrestored.length() > 0 || vault.len() > 0) {
      if unrestored.length() > 0 {
        write_stderr_line(
          "Error: wrong or incompatible vault — 0 placeholders restored and " +
          unrestored.length().to_string() +
          " MOONLEAK placeholder(s) remained unrecognized. Vault file was NOT deleted.",
        )
      } else {
        write_stderr_line(
          "Error: vault contains " +
          vault.len().to_string() +
          " entr(y/ies) but 0 placeholders matched in input. Refusing to succeed or delete vault.",
        )
      }
      @env.exit(1)
      return
    }
    if unrestored.length() > 0 {
      let list_buf = StringBuilder()
      for idx = 0; idx < unrestored.length(); idx = idx + 1 {
        if idx > 0 {
          list_buf.write_string(", ")
        }
        list_buf.write_string(unrestored[idx])
      }
      write_stderr_line(
        "Error: " +
        unrestored.length().to_string() +
        " unrecognized MOONLEAK placeholder(s) remained after restore: " +
        list_buf.to_string() +
        ". Vault file was NOT deleted.",
      )
      @env.exit(1)
      return
    }
  }
  if !write_output(output_path, restored, exact=true) {
    @env.exit(2)
  }
  // R1.2 safety invariant: automatic vault deletion is permitted ONLY when the exact
  // unmodified snapshot passed cryptographic verification (`ExactSnapshotVerified`).
  // AI-edited best-effort restores output cleanly while preserving the vault for any
  // remaining/deleted fields.
  if delete_vault {
    if !exact_verified {
      write_stderr_line(
        "[moonleak] Warning: input was modified after redaction (best-effort restore). Output was written, but `--delete-vault` was skipped to avoid losing remaining vault entries.",
      )
    } else {
      try {
        @fs.remove_file(vp)
        write_stderr_line("[moonleak] Deleted vault file `" + vp + "`.")
      } catch {
        err => {
          write_stderr_line(
            "Error deleting vault `" + vp + "`: " + io_err_msg(err),
          )
          @env.exit(2)
        }
      }
    }
  }
}

///|
fn format_span_text(sp : @sourcemap.TextSpan) -> String {
  "line " +
  sp.start_line.to_string() +
  ":" +
  sp.start_column.to_string() +
  " .. " +
  sp.end_line.to_string() +
  ":" +
  sp.end_column.to_string() +
  " (offset [" +
  sp.start_offset.to_string() +
  ", " +
  sp.end_offset.to_string() +
  "), " +
  sp.encoding.as_str() +
  ")"
}

///|
fn format_map_outcome_text(
  outcome : @sourcemap.MapOutcome,
  reverse : Bool,
) -> String {
  let target_label = if reverse { "view" } else { "original" }
  match outcome {
    Exact(sp) => "EXACT (" + target_label + "): " + format_span_text(sp)
    InsideRedacted(
      segment_index~,
      rule_id~,
      placeholder~,
      orig_span~,
      view_span~,
    ) =>
      "REJECTED [inside_redacted]: segment #" +
      segment_index.to_string() +
      " rule=" +
      rule_id +
      " placeholder=" +
      placeholder +
      "\n  orig_span: " +
      format_span_text(orig_span) +
      "\n  view_span: " +
      format_span_text(view_span)
    SpansRedacted(segment_indices~, bounding_orig_span~, bounding_view_span~) => {
      let idx_buf = StringBuilder()
      for k = 0; k < segment_indices.length(); k = k + 1 {
        if k > 0 {
          idx_buf.write_string(",")
        }
        idx_buf.write_string(segment_indices[k].to_string())
      }
      "REJECTED [spans_redacted]: segments=[" +
      idx_buf.to_string() +
      "]\n  bounding_orig_span: " +
      format_span_text(bounding_orig_span) +
      "\n  bounding_view_span: " +
      format_span_text(bounding_view_span)
    }
    InvalidBoundary(reason) => "REJECTED [invalid_boundary]: " + reason
    OutOfBounds(reason) => "REJECTED [out_of_bounds]: " + reason
    VersionMismatch(expected~, actual~) =>
      "REJECTED [version_mismatch]: expected digest " +
      expected +
      ", got " +
      actual
  }
}

///|
fn run_locate_cmd(args : Array[String]) -> Unit {
  let mut map_path : String? = None
  let mut output_path : String? = None
  let mut view_path : String? = None
  let mut orig_path : String? = None
  let mut start_line : Int32? = None
  let mut start_col : Int32? = None
  let mut end_line : Int32? = None
  let mut end_col : Int32? = None
  let mut start_offset : Int32? = None
  let mut end_offset : Int32? = None
  let mut encoding : @sourcemap.Encoding = Utf16
  let mut reverse = false
  let mut format_json = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--map" {
      map_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--view" {
      view_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--orig" {
      orig_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--line" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => start_line = Some(n)
        None => {
          write_stderr_line("Error: invalid integer for `--line`: `" + v + "`")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--col" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => start_col = Some(n)
        None => {
          write_stderr_line("Error: invalid integer for `--col`: `" + v + "`")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--end-line" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => end_line = Some(n)
        None => {
          write_stderr_line(
            "Error: invalid integer for `--end-line`: `" + v + "`",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--end-col" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => end_col = Some(n)
        None => {
          write_stderr_line(
            "Error: invalid integer for `--end-col`: `" + v + "`",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--offset" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => start_offset = Some(n)
        None => {
          write_stderr_line(
            "Error: invalid integer for `--offset`: `" + v + "`",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--end-offset" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) => end_offset = Some(n)
        None => {
          write_stderr_line(
            "Error: invalid integer for `--end-offset`: `" + v + "`",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--encoding" {
      let v = require_option_value(args, i, a)
      match parse_encoding(v) {
        Some(e) => encoding = e
        None => {
          write_stderr_line(
            "Error: unknown encoding `" + v + "` (expected utf16 or utf8)",
          )
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--format" {
      let v = require_option_value(args, i, a)
      if v == "json" || v == "JSON" {
        format_json = true
      } else if v == "text" || v == "TEXT" {
        format_json = false
      } else {
        write_stderr_line(
          "Error: unknown format `" +
          v +
          "` for `locate` (expected text or json)",
        )
        @env.exit(2)
      }
      i = i + 2
    } else if a == "--reverse" {
      reverse = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else {
      write_stderr_line("Error: unknown argument for `locate`: `" + a + "`")
      @env.exit(2)
    }
  }
  let mp = match map_path {
    Some(p) => p
    None => {
      write_stderr_line("Missing required --map <map.json>")
      @env.exit(2)
      ""
    }
  }
  let map_json = @fs.read_file_to_string(mp) catch {
    err => {
      write_stderr_line(
        "Error reading source map `" + mp + "`: " + io_err_msg(err),
      )
      @env.exit(2)
      ""
    }
  }
  let rmap = @sourcemap.RedactionMap::from_json_string(map_json) catch {
    err => {
      write_stderr_line(err.message())
      @env.exit(2)
      return
    }
  }
  let snapshot_text : String? = if reverse {
    match orig_path {
      Some(p) => {
        let s = @fs.read_file_to_string(p) catch {
          err => {
            write_stderr_line(
              "Error reading --orig `" + p + "`: " + io_err_msg(err),
            )
            @env.exit(2)
            ""
          }
        }
        Some(s)
      }
      None => None
    }
  } else {
    match view_path {
      Some(p) => {
        let s = @fs.read_file_to_string(p) catch {
          err => {
            write_stderr_line(
              "Error reading --view `" + p + "`: " + io_err_msg(err),
            )
            @env.exit(2)
            ""
          }
        }
        Some(s)
      }
      None => None
    }
  }
  let has_offset = start_offset is Some(_) || end_offset is Some(_)
  let has_linecol = start_line is Some(_) ||
    start_col is Some(_) ||
    end_line is Some(_) ||
    end_col is Some(_)
  if has_offset && has_linecol {
    write_stderr_line(
      "Error: cannot combine --offset/--end-offset with --line/--col",
    )
    @env.exit(2)
  }
  let outcome : @sourcemap.MapOutcome = if has_offset {
    let s_off = match start_offset {
      Some(v) => v
      None => {
        write_stderr_line("Error: --end-offset requires --offset")
        @env.exit(2)
        0
      }
    }
    let e_off = match end_offset {
      Some(v) => v
      None => s_off
    }
    if reverse {
      rmap.locate_orig_span(s_off, e_off, encoding~, orig_text=snapshot_text)
    } else {
      rmap.locate_view_span(s_off, e_off, encoding~, view_text=snapshot_text)
    }
  } else {
    let sl = match start_line {
      Some(v) => v
      None => {
        write_stderr_line(
          "Error: `locate` requires either --line <N> --col <N> or --offset <N>",
        )
        @env.exit(2)
        1
      }
    }
    let sc = match start_col {
      Some(v) => v
      None => {
        write_stderr_line("Error: --line requires --col")
        @env.exit(2)
        1
      }
    }
    let el = match end_line {
      Some(v) => v
      None => sl
    }
    let ec = match end_col {
      Some(v) => v
      None => sc
    }
    if reverse {
      rmap.locate_orig_line_col(
        sl,
        sc,
        el,
        ec,
        encoding~,
        orig_text=snapshot_text,
      )
    } else {
      rmap.locate_view_line_col(
        sl,
        sc,
        el,
        ec,
        encoding~,
        view_text=snapshot_text,
      )
    }
  }
  let rendered = if format_json {
    outcome.to_json().stringify(indent=2)
  } else {
    format_map_outcome_text(outcome, reverse)
  }
  if !write_output(output_path, rendered) {
    @env.exit(2)
  }
  match outcome {
    Exact(_) => ()
    _ => @env.exit(1)
  }
}

///|
fn repro_ext_of(path : String) -> String {
  let n = path.length()
  let mut last_dot = -1
  let mut last_sep = -1
  for i = 0; i < n; i = i + 1 {
    let cu = path.code_unit_at(i).to_int()
    if cu == 47 || cu == 92 {
      last_sep = i
    } else if cu == 46 {
      last_dot = i
    }
  }
  if last_dot > last_sep && n - last_dot <= 10 {
    path[last_dot:n].to_owned()
  } else {
    ".tmp"
  }
}

///|
fn repro_random_hex() -> String {
  let hex = "0123456789abcdef"
  match os_random_bytes(6) {
    Some(b) => {
      let buf = StringBuilder()
      for i = 0; i < b.length(); i = i + 1 {
        let v = b[i].to_int()
        let hi = (v >> 4) & 0xF
        let lo = v & 0xF
        buf.write_view(hex[hi:hi + 1])
        buf.write_view(hex[lo:lo + 1])
      }
      buf.to_string()
    }
    None => "local01"
  }
}

///|
fn expand_repro_cmd(template : String, cand_path : String) -> String {
  let needle = "{file}"
  let n = template.length()
  let m = needle.length()
  let out = StringBuilder()
  let mut i = 0
  let mut replaced = false
  while i < n {
    if i + m <= n && template[i:i + m] == needle[:] {
      out.write_string(cand_path)
      i = i + m
      replaced = true
    } else {
      out.write_view(template[i:i + 1])
      i = i + 1
    }
  }
  if !replaced {
    out.write_string(" ")
    out.write_string(cand_path)
  }
  out.to_string()
}

///|
fn format_repro_report_text(rep : @repro.ReproReport) -> String {
  let rel_buf = StringBuilder()
  for i = 0; i < rep.relations_kept.length(); i = i + 1 {
    if i > 0 {
      rel_buf.write_string(", ")
    }
    rel_buf.write_string(rep.relations_kept[i].as_str())
  }
  let rels_str = if rep.relations_kept.length() == 0 {
    "none (0 relational leakage)"
  } else {
    rel_buf.to_string()
  }
  "Status        : " +
  rep.status.as_str() +
  "\nLines         : " +
  rep.orig_lines.to_string() +
  " -> " +
  rep.reduced_lines.to_string() +
  " (1-minimal=" +
  rep.is_1_minimal.to_string() +
  ")\nExit / Sig    : exit=" +
  rep.expected_exit_code.to_string() +
  " | " +
  rep.expected_signature +
  " (" +
  rep.signature_mode +
  ")\nRelations Kept: " +
  rels_str +
  "\nOracle Calls  : " +
  rep.oracle_calls.to_string() +
  "\nDetail        : " +
  rep.detail
}

///|
fn cmd_needs_grouping(cmd : String) -> Bool {
  cmd.contains("|") || cmd.contains("&&") || cmd.contains(";")
}

///|
fn run_repro_cmd(args : Array[String]) -> Unit {
  let mut input_path : String? = None
  let mut cmd_template : String? = None
  let mut expect_sig : String? = None
  let mut forbid_sig : String? = None
  let mut auto_sig = false
  let mut output_path : String? = None
  let mut report_path : String? = None
  let sensitive_fields : Array[String] = []
  let mut format_json = false
  let mut det_runs = 2
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--cmd" {
      cmd_template = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--expect-sig" {
      expect_sig = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--auto-sig" {
      auto_sig = true
      i = i + 1
    } else if a == "--forbid-sig" {
      forbid_sig = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--sensitive-field" {
      sensitive_fields.push(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--output" {
      output_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--report" {
      report_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--runs" {
      let v = require_option_value(args, i, a)
      match parse_cli_nonneg_int(v) {
        Some(n) if n >= 2 => det_runs = n
        _ => {
          write_stderr_line("Error: `--runs` must be an integer >= 2")
          @env.exit(2)
        }
      }
      i = i + 2
    } else if a == "--format" {
      let v = require_option_value(args, i, a)
      if v == "json" || v == "JSON" {
        format_json = true
      } else if v == "text" || v == "TEXT" {
        format_json = false
      } else {
        write_stderr_line(
          "Error: unknown format `" +
          v +
          "` for `repro` (expected text or json)",
        )
        @env.exit(2)
      }
      i = i + 2
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else if !a.has_prefix("-") && input_path is None {
      input_path = Some(a)
      i = i + 1
    } else if a.has_prefix("-") {
      write_stderr_line("Error: unknown option for `repro`: `" + a + "`")
      @env.exit(2)
    } else {
      write_stderr_line(
        "Error: unexpected extra argument for `repro`: `" + a + "`",
      )
      @env.exit(2)
    }
  }
  let in_file = match input_path {
    Some(p) => p
    None => {
      write_stderr_line("Error: `repro` requires an input file path")
      @env.exit(2)
      ""
    }
  }
  let tmpl = match cmd_template {
    Some(c) => c
    None => {
      write_stderr_line("Error: `repro` requires --cmd \"<oracle command>\"")
      @env.exit(2)
      ""
    }
  }
  let content = @fs.read_file_to_string(in_file) catch {
    err => {
      write_stderr_line(
        "Error reading input `" + in_file + "`: " + io_err_msg(err),
      )
      @env.exit(2)
      ""
    }
  }
  if expect_sig is None && !auto_sig {
    write_stderr_line(
      "Error: `repro` requires `--expect-sig <regex>` to reliably lock onto the target failure (or pass `--auto-sig` to opt into experimental multi-line auto signature inference).",
    )
    @env.exit(2)
    return
  }
  let sig_regex : @regexp.Regexp? = match expect_sig {
    Some(pat) => {
      let compiled = @regexp.compile(pat[:]) catch {
        err => {
          write_stderr_line(
            "Error compiling --expect-sig regex `" +
            pat +
            "`: " +
            err.to_string(),
          )
          @env.exit(2)
          return
        }
      }
      Some(compiled)
    }
    None => None
  }
  let forbid_regex : @regexp.Regexp? = match forbid_sig {
    Some(pat) => {
      let compiled = @regexp.compile(pat[:]) catch {
        err => {
          write_stderr_line(
            "Error compiling --forbid-sig regex `" +
            pat +
            "`: " +
            err.to_string(),
          )
          @env.exit(2)
          return
        }
      }
      Some(compiled)
    }
    None => None
  }
  let sig_mode = if sig_regex is Some(_) {
    "explicit_regex"
  } else {
    "experimental_auto_sig"
  }
  let pii_scanner = @scanner.Scanner::default(include_pii=true) catch {
    err => {
      write_stderr_line("Error loading scanner: " + err.message())
      @env.exit(2)
      return
    }
  }
  let cred_scanner = @scanner.Scanner::default(include_pii=false) catch {
    err => {
      write_stderr_line("Error loading scanner: " + err.message())
      @env.exit(2)
      return
    }
  }
  let token = repro_random_hex()
  let cand_path = ".moonleak_repro_" + token + repro_ext_of(in_file)
  let out_path = ".moonleak_repro_" + token + ".out"

  let oracle = fn(candidate_text : String) -> @repro.OracleResult {
    @fs.write_string_to_file(cand_path, candidate_text) catch {
      err =>
        return {
          exit_code: -1,
          output: "write error: " + io_err_msg(err),
          matched_signature: None,
        }
    }
    let expanded = expand_repro_cmd(tmpl, cand_path)
    // Avoid wrapping simple commands in `(...)` so paths containing `)` such as
    // `Program Files (x86)` never prematurely close cmd.exe parenthesized groups.
    let wrapped = if cmd_needs_grouping(expanded) {
      "(" + expanded + ") > " + out_path + " 2>&1"
    } else {
      expanded + " > " + out_path + " 2>&1"
    }
    let rc = exec_shell_command(wrapped)
    let captured = @fs.read_file_to_string(out_path) catch { _ => "" }
    @repro.make_oracle_result(rc, captured, sig_regex, forbid_regex~)
  }

  let report = @repro.minimize_and_reproduce(
    content,
    pii_scanner,
    cred_scanner,
    oracle,
    options={
      ..@repro.ReproOptions::default(),
      sensitive_fields,
      determinism_runs: det_runs,
      signature_mode: sig_mode,
    },
  )

  // Clean up temporary candidate and capture files
  @fs.remove_file(cand_path) catch {
    _ => ()
  }
  @fs.remove_file(out_path) catch {
    _ => ()
  }

  // Only write minimal repro sample when status is Reproduced (zero residual passed)
  match (report.status, output_path) {
    (Reproduced, Some(op)) =>
      @fs.write_string_to_file(op, report.repro_text) catch {
        err => {
          write_stderr_line(
            "Error writing repro output `" + op + "`: " + io_err_msg(err),
          )
          @env.exit(2)
        }
      }
    _ => ()
  }
  match report_path {
    Some(rp) =>
      @fs.write_string_to_file(rp, report.to_json_string()) catch {
        err => {
          write_stderr_line(
            "Error writing repro report `" + rp + "`: " + io_err_msg(err),
          )
          @env.exit(2)
        }
      }
    None => ()
  }

  let rendered = if format_json {
    report.to_json_string()
  } else {
    format_repro_report_text(report)
  }
  println(rendered)
  match report.status {
    Reproduced => ()
    _ => @env.exit(1)
  }
}

///|
fn run_rules_cmd(args : Array[String]) -> Unit {
  let mut rules_path : String? = None
  let mut include_pii = false
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--rules" {
      rules_path = Some(require_option_value(args, i, a))
      i = i + 2
    } else if a == "--pii" {
      include_pii = true
      i = i + 1
    } else if a == "--help" || a == "-h" {
      print_usage()
      return
    } else {
      write_stderr_line("Error: unknown argument for `rules`: `" + a + "`")
      @env.exit(2)
    }
  }
  let engine = match load_engine(rules_path, include_pii) {
    Some(e) => e
    None => @env.exit(2)
  }
  let rs = engine.ruleset()
  println(rs.title + " (" + rs.rules.length().to_string() + " active rules):")
  for r in rs.rules {
    println(
      "  - " +
      r.def.id +
      " [" +
      r.def.severity.as_str() +
      "/" +
      r.def.category.as_str() +
      "] " +
      r.def.description,
    )
  }
}

///|
fn main {
  let raw_args = @env.args()
  // Skip argv[0] (executable path)
  let args : Array[String] = []
  for i = 1; i < raw_args.length(); i = i + 1 {
    args.push(raw_args[i])
  }
  if args.length() == 0 {
    print_usage()
    return
  }
  let cmd = args[0]
  let rest : Array[String] = []
  for i = 1; i < args.length(); i = i + 1 {
    rest.push(args[i])
  }
  match cmd {
    "scan" => run_scan_cmd(rest)
    "diff" => run_diff_cmd(rest)
    "redact" => run_redact_cmd(rest)
    "restore" => run_restore_cmd(rest)
    "locate" => run_locate_cmd(rest)
    "repro" => run_repro_cmd(rest)
    "rules" => run_rules_cmd(rest)
    "demo" => run_demo()
    "version" | "--version" | "-v" => println("moonleak " + @moonleak.version())
    "help" | "--help" | "-h" => print_usage()
    _ => {
      write_stderr_line("Unknown subcommand: " + cmd)
      print_usage()
      @env.exit(2)
    }
  }
}
