///|
fn email_ascii_lower(s : String) -> String {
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
fn strip_plus_email(low_addr : String) -> String {
  let n = low_addr.length()
  let mut at_i = -1
  let mut plus_i = -1
  for i = 0; i < n; i = i + 1 {
    let cu = low_addr.code_unit_at(i).to_int()
    if cu == 64 {
      at_i = i
      break
    }
    if cu == 43 && plus_i < 0 {
      plus_i = i
    }
  }
  if at_i > 0 && plus_i >= 0 && plus_i < at_i {
    low_addr[0:plus_i].to_owned() + low_addr[at_i:n].to_owned()
  } else {
    low_addr
  }
}

///|
fn extract_email_field(line : String) -> String? {
  let parsed = @json.parse(line[:]) catch { _ => return None }
  match parsed {
    Object(m) =>
      match m.get("email") {
        Some(String(s)) => Some(s)
        _ => None
      }
    _ => None
  }
}

///|
/// Simulated email importer matching PDF page 3/11 rules:
/// format check -> exact dup -> case collision -> +tag collision.
fn sim_email_importer(doc : String) -> @repro.OracleResult {
  let lines = @repro.split_lines_keepends(doc)
  let exact : Map[String, Bool] = Map([])
  let low_seen : Map[String, Bool] = Map([])
  let tag_seen : Map[String, Bool] = Map([])
  for raw_ln in lines {
    let ln = raw_ln.trim().to_owned()
    if ln.length() == 0 {
      continue
    }
    let addr = match extract_email_field(ln) {
      Some(a) => a
      None =>
        return {
          exit_code: 10,
          output: "STAGE_PARSE_ERR",
          matched_signature: Some("STAGE_PARSE_ERR"),
        }
    }
    if !addr.contains("@") || addr.contains("{{") {
      return {
        exit_code: 11,
        output: "STAGE_FORMAT_ERR",
        matched_signature: Some("STAGE_FORMAT_ERR"),
      }
    }
    if exact.contains(addr) {
      return {
        exit_code: 12,
        output: "STAGE_EXACT_DUP",
        matched_signature: Some("STAGE_EXACT_DUP"),
      }
    }
    exact.set(addr, true)
    let low = email_ascii_lower(addr)
    if low_seen.contains(low) {
      return {
        exit_code: 13,
        output: "STAGE_INDEX_CASE_COLLISION",
        matched_signature: Some("STAGE_INDEX_CASE_COLLISION"),
      }
    }
    low_seen.set(low, true)
    let norm = strip_plus_email(low)
    if tag_seen.contains(norm) {
      return {
        exit_code: 14,
        output: "STAGE_INDEX_TAG_COLLISION",
        matched_signature: Some("STAGE_INDEX_TAG_COLLISION"),
      }
    }
    tag_seen.set(norm, true)
  }
  { exit_code: 0, output: "OK", matched_signature: None, }
}

///|
test "repro: PDF case-collision & plus-tag-collision reduce 12->2 lines with minimal relations" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let buf = StringBuilder()
  for i = 1; i <= 10; i = i + 1 {
    buf.write_string(
      "{\"id\":" +
      i.to_string() +
      ",\"email\":\"staff" +
      i.to_string() +
      "@corp" +
      i.to_string() +
      ".test\"}\n",
    )
    if i == 3 {
      buf.write_string("{\"id\":91,\"email\":\"Lin.Chen@moonleak.test\"}\n")
    }
    if i == 8 {
      buf.write_string("{\"id\":92,\"email\":\"lin.chen@moonleak.test\"}\n")
    }
  }
  let rep_case = @repro.minimize_and_reproduce(
    buf.to_string(),
    pii_scanner,
    cred_scanner,
    sim_email_importer,
    options={ ..@repro.ReproOptions::default(), sensitive_fields: ["email"], },
  )
  assert_eq(rep_case.status, @repro.Reproduced)
  assert_eq(rep_case.orig_lines, 12)
  assert_eq(rep_case.reduced_lines, 2)
  assert_eq(rep_case.relations_kept, [@repro.CaseEq])
  assert_true(rep_case.is_1_minimal)
  assert_false(rep_case.repro_text.contains("moonleak.test"))
  assert_false(rep_case.repro_text.contains("Lin.Chen"))

  // Plus-tag collision group
  let buf2 = StringBuilder()
  for i = 1; i <= 10; i = i + 1 {
    buf2.write_string(
      "{\"id\":" +
      i.to_string() +
      ",\"email\":\"ops" +
      i.to_string() +
      "@corp" +
      i.to_string() +
      ".test\"}\n",
    )
    if i == 2 {
      buf2.write_string(
        "{\"id\":81,\"email\":\"lin.zhao+sales@moonleak.test\"}\n",
      )
    }
    if i == 9 {
      buf2.write_string("{\"id\":82,\"email\":\"lin.zhao+qa@moonleak.test\"}\n")
    }
  }
  let rep_tag = @repro.minimize_and_reproduce(
    buf2.to_string(),
    pii_scanner,
    cred_scanner,
    sim_email_importer,
    options={ ..@repro.ReproOptions::default(), sensitive_fields: ["email"], },
  )
  assert_eq(rep_tag.status, @repro.Reproduced)
  assert_eq(rep_tag.reduced_lines, 2)
  assert_eq(rep_tag.relations_kept, [@repro.PlusTagEq])
  assert_true(rep_tag.is_1_minimal)
  assert_false(rep_tag.repro_text.contains("lin.zhao"))
}

///|
test "repro: combo relation search minimizes to [CaseEq, LengthProfile]" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let doc = "{\"email\":\"a1@x1.test\"}\n" +
    "{\"email\":\"Short@a.test\"}\n" +
    "{\"email\":\"short@a.test\"}\n" +
    "{\"email\":\"Enterprise.Director@globalcorp.test\"}\n" +
    "{\"email\":\"a2@x2.test\"}\n" +
    "{\"email\":\"enterprise.director@globalcorp.test\"}\n"
  let combo_oracle = fn(s : String) -> @repro.OracleResult {
    let seen_exact : Map[String, Bool] = Map([])
    let seen_low : Map[String, Int32] = Map([])
    for raw_ln in @repro.split_lines_keepends(s) {
      let ln = raw_ln.trim().to_owned()
      if ln.length() == 0 {
        continue
      }
      let em = match extract_email_field(ln) {
        Some(a) => a
        None => continue
      }
      if seen_exact.contains(em) {
        return { exit_code: 12, output: "EXACT", matched_signature: None, }
      }
      seen_exact.set(em, true)
      let low = email_ascii_lower(em)
      match seen_low.get(low) {
        Some(prev_len) if prev_len > 28 && em.length() > 28 =>
          return {
            exit_code: 28,
            output: "ERR_LONG_CASE_COLLISION",
            matched_signature: Some("ERR_LONG_CASE_COLLISION"),
          }
        _ => seen_low.set(low, em.length())
      }
    }
    { exit_code: 0, output: "OK", matched_signature: None, }
  }
  let rep = @repro.minimize_and_reproduce(
    doc,
    pii_scanner,
    cred_scanner,
    combo_oracle,
    options={ ..@repro.ReproOptions::default(), sensitive_fields: ["email"], },
  )
  assert_eq(rep.status, @repro.Reproduced)
  assert_eq(rep.reduced_lines, 2)
  assert_eq(rep.relations_kept, [@repro.CaseEq, @repro.LengthProfile])
  assert_true(rep.is_1_minimal)
  assert_false(rep.repro_text.contains("globalcorp"))
}

///|
test "repro: rejects flaky oracle and unreproducible secret-specific trigger" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let doc = "{\"email\":\"alice.ops@privcorp.test\"}\n{\"email\":\"bob.ops@privcorp.test\"}\n"

  // Flaky oracle alternates fail/pass
  let mut toggle = 0
  let flaky_oracle = fn(_s : String) -> @repro.OracleResult {
    toggle = toggle + 1
    if toggle % 2 == 1 {
      {
        exit_code: 1,
        output: "ERR_FLAKY",
        matched_signature: Some("ERR_FLAKY"),
      }
    } else {
      { exit_code: 0, output: "OK", matched_signature: None, }
    }
  }
  let r_flaky = @repro.minimize_and_reproduce(
    doc, pii_scanner, cred_scanner, flaky_oracle,
  )
  assert_eq(r_flaky.status, @repro.RejectedFlaky)
  assert_eq(r_flaky.repro_text, "")

  // Unreproducible trigger depends on exact original email literal
  let exact_oracle = fn(s : String) -> @repro.OracleResult {
    if s.contains("alice.ops@" + "privcorp.test") {
      {
        exit_code: 30,
        output: "ERR_EXACT_SECRET",
        matched_signature: Some("ERR_EXACT_SECRET"),
      }
    } else {
      { exit_code: 0, output: "OK", matched_signature: None, }
    }
  }
  let r_unrep = @repro.minimize_and_reproduce(
    doc, pii_scanner, cred_scanner, exact_oracle,
  )
  assert_eq(r_unrep.status, @repro.RejectedUnreproducible)
  assert_eq(r_unrep.repro_text, "")
}

///|
test "repro: zero-residual privacy audit blocks leaked original email or real secret" {
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let oai = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR"
  let orig_email = "lin.zhao" + "@" + "moonleak.test"
  // Leaked domain must be blocked
  assert_true(
    @repro.audit_zero_residual(
      "{\"email\":\"u1@moonleak.test\"}",
      [orig_email],
      cred_scanner,
    )
    is Err(_),
  )
  // Leaked provider secret must be blocked by MoonLeak scanner layer
  assert_true(
    @repro.audit_zero_residual("{\"tok\":\"" + oai + "\"}", [], cred_scanner)
    is Err(_),
  )
  // Clean synthetic .invalid email + synthetic token must pass
  assert_true(
    @repro.audit_zero_residual(
      "{\"email\":\"u1@d1.invalid\",\"tok\":\"tok_1_synthetic\"}",
      [orig_email, oai],
      cred_scanner,
    )
    is Ok(_),
  )
}
