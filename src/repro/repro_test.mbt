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
  // Leaked email +tag (>=4 chars) must also be blocked
  let tagged_email = "lin+secretvip" + "@" + "moonleak.test"
  assert_true(
    @repro.audit_zero_residual(
      "{\"email\":\"u1@d1.invalid\",\"note\":\"secretvip\"}",
      [tagged_email],
      cred_scanner,
    )
    is Err(_),
  )
}

///|
test "repro regression: rejects different exit_code & exit-code-only error conflation" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let doc = "{\"email\":\"alice.ops@privcorp.test\"}\n"

  // Case A: Original fails with exit=13 & "ERROR", synthetic fails with exit=11 & "ERROR"
  // Must NOT conflate exit 11 with exit 13!
  let diff_exit_oracle = fn(s : String) -> @repro.OracleResult {
    if s.contains("privcorp.test") {
      {
        exit_code: 13,
        output: "ERROR index",
        matched_signature: Some("ERROR"),
      }
    } else {
      {
        exit_code: 11,
        output: "ERROR format",
        matched_signature: Some("ERROR"),
      }
    }
  }
  let r_exit = @repro.minimize_and_reproduce(
    doc, pii_scanner, cred_scanner, diff_exit_oracle,
  )
  assert_eq(r_exit.status, @repro.RejectedUnreproducible)
  assert_eq(r_exit.repro_text, "")

  // Case B: No explicit regex (normalized_output mode) — both return exit=1,
  // but original prints "CaseCollisionError" while synthetic prints "FormatError".
  // Must NOT conflate two distinct errors sharing exit code 1!
  let same_exit_diff_msg = fn(s : String) -> @repro.OracleResult {
    if s.contains("privcorp.test") {
      @repro.make_oracle_result(
        1,
        "Traceback...\nCaseCollisionError: duplicate on line 1",
        None,
      )
    } else {
      @repro.make_oracle_result(
        1,
        "Traceback...\nFormatError: invalid domain on line 1",
        None,
      )
    }
  }
  let r_norm = @repro.minimize_and_reproduce(
    doc,
    pii_scanner,
    cred_scanner,
    same_exit_diff_msg,
    options={
      ..@repro.ReproOptions::default(),
      signature_mode: "normalized_output",
    },
  )
  assert_eq(r_norm.status, @repro.RejectedUnreproducible)
  assert_eq(r_norm.repro_text, "")

  // Empty output on non-zero exit must NOT fall back to exit-code-only matching
  assert_eq(@repro.make_oracle_result(1, "   \n", None).matched_signature, None)
}

///|
test "repro regression: rejects empty-input vacuous failures & minimizes post-synthesis redundancy" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)

  // Case A: Oracle fails identically even on empty input "" -> must reject as RejectedEmptyInputFails
  let vacuous_oracle = fn(_s : String) -> @repro.OracleResult {
    {
      exit_code: 2,
      output: "ERR_ENV_BROKEN",
      matched_signature: Some("ERR_ENV_BROKEN"),
    }
  }
  let r_empty = @repro.minimize_and_reproduce(
    "{\"email\":\"a@corp.test\"}\n", pii_scanner, cred_scanner, vacuous_oracle,
  )
  assert_eq(r_empty.status, @repro.RejectedEmptyInputFails)
  assert_eq(r_empty.repro_text, "")

  // Case B: Original needs 2 lines (both emails), but after synthesis any line with ".invalid"
  // fails alone -> post-synthesis ddmin MUST shrink 2 lines down to 1 truly 1-minimal line!
  let doc2 = "{\"email\":\"alice@corp.test\"}\n{\"email\":\"bob@corp.test\"}\n"
  let post_shrink_oracle = fn(s : String) -> @repro.OracleResult {
    let lines = @repro.split_lines_keepends(s)
    if s.contains(".invalid") && lines.length() >= 1 {
      { exit_code: 9, output: "ERR_POST", matched_signature: Some("ERR_POST"), }
    } else if lines.length() >= 2 {
      { exit_code: 9, output: "ERR_POST", matched_signature: Some("ERR_POST"), }
    } else {
      { exit_code: 0, output: "OK", matched_signature: None, }
    }
  }
  let r_post = @repro.minimize_and_reproduce(
    doc2, pii_scanner, cred_scanner, post_shrink_oracle,
  )
  assert_eq(r_post.status, @repro.Reproduced)
  assert_eq(r_post.reduced_lines, 1)
  assert_true(r_post.is_1_minimal)
}

///|
test "repro regression: orthogonal DomainEq + CaseEq and CaseEq + PlusTagEq compose cleanly" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  // Requires >= 3 accounts on the SAME domain AND a case collision among two of them!
  let doc = "{\"email\":\"noise@other1.test\"}\n" +
    "{\"email\":\"Alice@megacorp.test\"}\n" +
    "{\"email\":\"alice@megacorp.test\"}\n" +
    "{\"email\":\"bob@megacorp.test\"}\n" +
    "{\"email\":\"noise2@other2.test\"}\n"
  let dom_and_case = fn(s : String) -> @repro.OracleResult {
    let dom_counts : Map[String, Int32] = Map([])
    let seen_exact : Map[String, Bool] = Map([])
    let seen_low : Map[String, Bool] = Map([])
    let mut has_case_dup = false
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
        return { exit_code: 12, output: "DUP", matched_signature: None, }
      }
      seen_exact.set(em, true)
      let low = email_ascii_lower(em)
      if seen_low.contains(low) {
        has_case_dup = true
      }
      seen_low.set(low, true)
      let mut at_i = -1
      for i = 0; i < low.length(); i = i + 1 {
        if low.code_unit_at(i).to_int() == 64 {
          at_i = i
          break
        }
      }
      if at_i > 0 {
        let dom = low[at_i + 1:low.length()].to_owned()
        let prev = match dom_counts.get(dom) {
          Some(c) => c
          None => 0
        }
        dom_counts.set(dom, prev + 1)
      }
    }
    let mut has_dom3 = false
    for _, cnt in dom_counts {
      if cnt >= 3 {
        has_dom3 = true
      }
    }
    if has_dom3 && has_case_dup {
      {
        exit_code: 31,
        output: "ERR_DOM3_AND_CASE",
        matched_signature: Some("ERR_DOM3_AND_CASE"),
      }
    } else {
      { exit_code: 0, output: "OK", matched_signature: None, }
    }
  }
  let rep = @repro.minimize_and_reproduce(
    doc,
    pii_scanner,
    cred_scanner,
    dom_and_case,
    options={ ..@repro.ReproOptions::default(), sensitive_fields: ["email"], },
  )
  assert_eq(rep.status, @repro.Reproduced)
  assert_eq(rep.reduced_lines, 3)
  assert_true(rep.is_1_minimal)
  assert_false(rep.repro_text.contains("megacorp"))
  // True orthogonality: must require BOTH CaseEq and DomainEq (CaseEq alone must not leak shared domain)
  assert_eq(rep.relations_kept.length(), 2)
  assert_true(rep.relations_kept.contains(@repro.CaseEq))
  assert_true(rep.relations_kept.contains(@repro.DomainEq))
}

///|
test "repro regression: JSON-escaped sensitive field value with quotes is discovered and replaced" {
  let pii_scanner = @scanner.Scanner::default(include_pii=true)
  let cred_scanner = @scanner.Scanner::default(include_pii=false)
  let doc = "{\"note\":\"ok\"}\n{\"note\":\"secret \\\"quote\\\" 🚀\"}\n"
  let esc_oracle = fn(s : String) -> @repro.OracleResult {
    for raw_ln in @repro.split_lines_keepends(s) {
      let ln = raw_ln.trim().to_owned()
      if ln.length() == 0 {
        continue
      }
      let parsed = @json.parse(ln[:]) catch {
        _ =>
          return { exit_code: 10, output: "BAD_JSON", matched_signature: None, }
      }
      match parsed {
        Object(m) =>
          match m.get("note") {
            Some(String(v)) =>
              for ch in v {
                if ch.to_int() > 0xFFFF {
                  return {
                    exit_code: 25,
                    output: "ERR_EMOJI",
                    matched_signature: Some("ERR_EMOJI"),
                  }
                }
              }
            _ => ()
          }
        _ => ()
      }
    }
    { exit_code: 0, output: "OK", matched_signature: None, }
  }
  let rep = @repro.minimize_and_reproduce(
    doc,
    pii_scanner,
    cred_scanner,
    esc_oracle,
    options={ ..@repro.ReproOptions::default(), sensitive_fields: ["note"], },
  )
  assert_eq(rep.status, @repro.Reproduced)
  assert_eq(rep.reduced_lines, 1)
  assert_true(rep.is_1_minimal)
  assert_false(rep.repro_text.contains("secret"))
}

///|
test "repro R2 regression: normalize_error_signature distinguishes Node footer, quoted fields, JSON errors, and error codes" {
  // 1. Node.js stderr ends with `Node.js v22.14.0` — must skip footer and extract real error line
  let node_err_a = "TypeError: Cannot read properties of undefined (reading 'email')\n    at parse (/app/imp.js:12:5)\n\nNode.js v22.14.0\n"
  let node_err_b = "SyntaxError: Unexpected token '}' in JSON at position 4\n    at parse (/app/imp.js:12:5)\n\nNode.js v22.14.0\n"
  let sig_na = @repro.normalize_error_signature(1, node_err_a)
  let sig_nb = @repro.normalize_error_signature(1, node_err_b)
  assert_true(sig_na is Some(_))
  assert_true(sig_nb is Some(_))
  assert_true(sig_na != sig_nb)

  // 2. Quoted field names & JSON error tags MUST NOT be collapsed to `<VAL>`
  let py_key_a = @repro.normalize_error_signature(1, "KeyError: 'email'\n")
  let py_key_b = @repro.normalize_error_signature(1, "KeyError: 'port'\n")
  assert_true(py_key_a != py_key_b)

  let json_err_a = @repro.normalize_error_signature(
    1, "{\"error\":\"case_collision\"}\n",
  )
  let json_err_b = @repro.normalize_error_signature(
    1, "{\"error\":\"invalid_format\"}\n",
  )
  assert_true(json_err_a != json_err_b)

  // 3. Error codes with distinct numbers (`ERR_101` vs `ERR_202`) MUST NOT be collapsed
  let code_a = @repro.normalize_error_signature(1, "ERR_101: duplicate index\n")
  let code_b = @repro.normalize_error_signature(1, "ERR_202: duplicate index\n")
  assert_true(code_a != code_b)

  // 4. Same failure with volatile temp path, email payload, and line number MUST still match
  let same_orig = @repro.normalize_error_signature(
    1, "DuplicateEmailError: collision on 'Lin.Chen@corp.internal' in .moonleak_repro_a1b2c3.jsonl at line 22\n",
  )
  let same_syn = @repro.normalize_error_signature(
    1, "DuplicateEmailError: collision on 'User1@c1.invalid' in .moonleak_repro_ff0011.jsonl at line 2\n",
  )
  assert_eq(same_orig, same_syn)

  // 5. Multi-line output sharing a generic trailing summary (`Validation failed`) MUST NOT collide
  let ml_port = @repro.normalize_error_signature(
    1, "INVALID_PORT\nValidation failed\n",
  )
  let ml_hdr = @repro.normalize_error_signature(
    1, "MISSING_HEADER\nValidation failed\n",
  )
  assert_eq(ml_port, Some("exit=1|INVALID_PORT || Validation failed"))
  assert_eq(ml_hdr, Some("exit=1|MISSING_HEADER || Validation failed"))
  assert_true(ml_port != ml_hdr)
}
