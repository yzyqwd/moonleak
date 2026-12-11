///|
fn print_usage() -> Unit {
  let help =
    #|MoonLeak v0.1.0 — Secret Scanner & Reversible AI Privacy Redaction Engine
    #|
    #|Usage:
    #|  moonleak scan <path> [options]      Scan a file or directory recursively
    #|  moonleak diff [diff-file|-] [opts]  Scan a Git Unified Diff (file or stdin)
    #|  moonleak redact [file|-] [options]  Redact secrets/PII (file or stdin)
    #|  moonleak restore [file|-] --vault <vault.json> [options]
    #|                                      Restore placeholders (file or stdin)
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
    #|  --delete-vault                      Delete the Vault file after successful restore
    #|  --strategy <placeholder|mask|partial>
    #|                                      Redaction strategy (default: placeholder)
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
  let mut rules_path : String? = None
  let mut strategy : @vault.RedactStrategy = Placeholder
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
  let (redacted, vault) = engine.redact(content, file=label, strategy~)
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
  let restored = vault.restore(redacted)
  if !write_output(output_path, restored, exact=true) {
    @env.exit(2)
  }
  let unrestored = @vault.find_unrestored_placeholders(restored)
  if unrestored.length() > 0 {
    let list_buf = StringBuilder()
    for idx = 0; idx < unrestored.length(); idx = idx + 1 {
      if idx > 0 {
        list_buf.write_string(", ")
      }
      list_buf.write_string(unrestored[idx])
    }
    write_stderr_line(
      "[moonleak] Warning: " +
      unrestored.length().to_string() +
      " unrecognized MOONLEAK placeholder(s) remained in output: " +
      list_buf.to_string() +
      ". Check for LLM formatting corruption.",
    )
  }
  if delete_vault {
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
