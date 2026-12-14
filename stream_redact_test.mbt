///|
fn split_by_step(s : String, step : Int32) -> Array[String] {
  let chars = s.to_array()
  let chunks : Array[String] = []
  let mut i = 0
  let n = chars.length()
  while i < n {
    let end = if i + step < n { i + step } else { n }
    let buf = StringBuilder()
    for k = i; k < end; k = k + 1 {
      buf.write_char(chars[k])
    }
    chunks.push(buf.to_string())
    i = end
  }
  chunks
}

///|
test "stream_redactor: arbitrary chunk splits match full redact byte-for-byte" {
  let engine = @moonleak.Engine::default(include_pii=true)
  let oai = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR"
  let aws = "AK" + "IA" + "Q9X7M2K4V8R5W3N6"
  let doc = "{\"ts\":1,\"msg\":\"🚀 请求\",\"key\":\"" +
    oai +
    "\"}\n" +
    "{\"ts\":2,\"owner\":\"lin@moonleak.test\",\"aws\":\"" +
    aws +
    "\"}\n" +
    "{\"ts\":3,\"repeat\":\"" +
    oai +
    "\"}"
  let (expected, _) = engine.redact(doc)
  for step in [1, 3, 7, 19, 64] {
    let sr = engine.stream_redactor()
    let buf = StringBuilder()
    for chunk in split_by_step(doc, step) {
      buf.write_string(sr.push(chunk))
    }
    buf.write_string(sr.finish())
    let actual = buf.to_string()
    assert_eq(actual, expected)
    // Shared vault deduplicates repeated secret across JSONL lines
    assert_eq(sr.vault().len(), 3)
    assert_eq(sr.vault().restore(actual), doc)
  }
}

///|
test "stream_redactor: multi-line PEM private key split across chunks is redacted whole" {
  let engine = @moonleak.Engine::default()
  let pem = "-----BEGIN " +
    "PRIVATE KEY-----\n" +
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7v9xK2mN4pQ8r\n" +
    "H7x9K2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV2wX3yZ4a\n" +
    "-----END " +
    "PRIVATE KEY-----"
  let doc = "header: ok\n" + pem + "\ntrailer: done\n"
  let sr = engine.stream_redactor()
  let out = StringBuilder()
  for chunk in split_by_step(doc, 11) {
    let emitted = sr.push(chunk)
    assert_false(emitted.contains("MIIEvQIBADAN"))
    out.write_string(emitted)
  }
  out.write_string(sr.finish())
  let redacted = out.to_string()
  assert_true(redacted.contains("{{MOONLEAK_PRIVATE_KEY_PEM_1}}"))
  assert_false(redacted.contains("MIIEvQIBADAN"))
  assert_eq(sr.vault().restore(redacted), doc)
}

///|
test "stream_redactor + stream_restorer: full bidirectional streaming round-trip" {
  let engine = @moonleak.Engine::default(include_pii=true)
  let oai = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR"
  let raw = "log: user=lin@moonleak.test key=" + oai + "\nstatus=ok\n"
  let sr = engine.stream_redactor()
  let red_buf = StringBuilder()
  for chunk in split_by_step(raw, 5) {
    red_buf.write_string(sr.push(chunk))
  }
  red_buf.write_string(sr.finish())
  let redacted = red_buf.to_string()
  assert_false(redacted.contains(oai))
  // Now stream the redacted text through StreamRestorer in 4-char chunks
  let restorer = sr.vault().stream_restorer()
  let res_buf = StringBuilder()
  for chunk in split_by_step(redacted, 4) {
    res_buf.write_string(restorer.push(chunk))
  }
  res_buf.write_string(restorer.finish())
  assert_eq(res_buf.to_string(), raw)
  assert_eq(restorer.restored_count(), 2)
}

///|
test "stream_redactor: exhaustive single-split equivalence over every cut point (PDF E check)" {
  let engine = @moonleak.Engine::default(include_pii=true)
  let email = "lin" + "@" + "moonleak.test"
  let doc = "{\"owner\":\"" + email + "\"}\n"
  let (expected, _) = engine.redact(doc)
  // Test every single 2-chunk cut point across the entire JSONL record
  for cut = 1; cut < doc.length(); cut = cut + 1 {
    let sr = engine.stream_redactor()
    let p1 = sr.push(doc[0:cut].to_owned())
    let p2 = sr.push(doc[cut:].to_owned())
    let p3 = sr.finish()
    assert_eq(p1 + p2 + p3, expected)
    assert_true(sr.peak_buffer_chars() <= doc.length())
    assert_eq(sr.rejected_count(), 0)
  }
}

///|
test "stream_redactor: overlong line is explicitly rejected and never leaks secret fragment" {
  let engine = @moonleak.Engine::default()
  let oai = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR"
  let sr = engine.stream_redactor(max_line_chars=64)
  // Build a >64-char line with secret crossing the 64-char limit
  let overlong = "prefix_padding_0123456789_padding_0123456789_" + oai + "\n"
  let ok_line = "ok_after=1\n"
  match sr.push_checked(overlong) {
    Err(@moonleak.LineTooLong(..)) => ()
    _ => fail("expected LineTooLong error")
  }
  assert_eq(sr.rejected_count(), 1)
  // Subsequent valid line still processes normally after overlong rejection
  match sr.push_checked(ok_line) {
    Ok(s) => assert_eq(s, ok_line)
    Err(_) => fail("expected subsequent valid line to succeed")
  }
  // Convenience push() also must never emit any secret fragment from an overlong line
  let sr2 = engine.stream_redactor(max_line_chars=64)
  let emitted = sr2.push(overlong) + sr2.finish()
  assert_false(emitted.contains("sk-"))
  assert_eq(sr2.rejected_count(), 1)
}
