///|
/// Input-side line-framed & PEM-block-aware streaming redactor for JSONL logs,
/// CI log pipes, and real-time AI prompt streams.
///
/// Design invariants:
/// - **Bounded buffering**: flushes every completed line (`\n`) immediately, while
///   holding multi-line PEM/PGP private-key blocks until `-----END ...` or
///   `max_block_chars` so private keys split across arbitrary chunks are never
///   partially leaked.
/// - **Shared Vault consistency**: identical secrets across chunks receive the
///   exact same `{{MOONLEAK_...}}` placeholder and can be restored seamlessly via
///   `StreamRestorer` or `Vault::restore`.
pub struct StreamRedactor {
  engine : Engine
  vault : @vault.Vault
  file : String
  max_line_chars : Int32
  max_block_chars : Int32
  mut pending : String
  mut in_pem_block : Bool
  mut block_buf : String
  mut redacted_count : Int32
}

///|
/// Create an input-side `StreamRedactor` attached to `self`.
pub fn Engine::stream_redactor(
  self : Engine,
  file~ : String = "<stream>",
  strategy~ : @vault.RedactStrategy = Placeholder,
  max_line_chars~ : Int32 = 65536,
  max_block_chars~ : Int32 = 65536,
) -> StreamRedactor {
  {
    engine: self,
    vault: @vault.Vault::new(strategy~),
    file,
    max_line_chars: if max_line_chars < 256 {
      256
    } else {
      max_line_chars
    },
    max_block_chars: if max_block_chars < 1024 {
      1024
    } else {
      max_block_chars
    },
    pending: "",
    in_pem_block: false,
    block_buf: "",
    redacted_count: 0,
  }
}

///|
/// Access the shared reversible `Vault` populated by this streaming redactor.
pub fn StreamRedactor::vault(self : StreamRedactor) -> @vault.Vault {
  self.vault
}

///|
/// Return total number of redactions applied so far across all pushed chunks.
pub fn StreamRedactor::redacted_count(self : StreamRedactor) -> Int32 {
  self.redacted_count
}

///|
fn line_starts_pem_block(line : String) -> Bool {
  (line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----")) ||
  (line.contains("-----BEGIN ") && line.contains("PGP PRIVATE KEY BLOCK-----"))
}

///|
fn line_ends_pem_block(line : String) -> Bool {
  (line.contains("-----END ") && line.contains("PRIVATE KEY-----")) ||
  (line.contains("-----END ") && line.contains("PGP PRIVATE KEY BLOCK-----"))
}

///|
fn StreamRedactor::redact_unit(self : StreamRedactor, unit : String) -> String {
  if unit.length() == 0 {
    return ""
  }
  let findings = self.engine.scan(unit, file=self.file)
  if findings.length() == 0 {
    return unit
  }
  self.redacted_count = self.redacted_count + findings.length()
  self.vault.redact(unit, findings)
}

///|
fn StreamRedactor::process_complete_line(
  self : StreamRedactor,
  line : String,
  out : StringBuilder,
) -> Unit {
  if self.in_pem_block {
    self.block_buf = self.block_buf + line
    if line_ends_pem_block(line) ||
      self.block_buf.length() >= self.max_block_chars {
      out.write_string(self.redact_unit(self.block_buf))
      self.block_buf = ""
      self.in_pem_block = false
    }
    return
  }
  if line_starts_pem_block(line) && !line_ends_pem_block(line) {
    self.in_pem_block = true
    self.block_buf = line
    return
  }
  out.write_string(self.redact_unit(line))
}

///|
/// Push the next arbitrary chunk of input text (may split mid-secret, mid-line,
/// or mid-PEM block) and immediately return all safely redacted output ready to emit.
pub fn StreamRedactor::push(self : StreamRedactor, chunk : String) -> String {
  if chunk.length() == 0 {
    return ""
  }
  self.pending = self.pending + chunk
  let out = StringBuilder()
  let mut line_start = 0
  let total = self.pending.length()
  for i = 0; i < total; i = i + 1 {
    if self.pending.code_unit_at(i) == 0x0A {
      let line = self.pending[line_start:i + 1].to_owned()
      self.process_complete_line(line, out)
      line_start = i + 1
    }
  }
  if line_start > 0 {
    self.pending = self.pending[line_start:total].to_owned()
  }
  // Guard against unbounded single-line memory growth if input lacks newlines
  if self.pending.length() >= self.max_line_chars {
    let flush_txt = self.pending
    self.pending = ""
    self.process_complete_line(flush_txt, out)
  }
  out.to_string()
}

///|
/// Flush any remaining partial line or open PEM block buffer at end-of-stream.
pub fn StreamRedactor::finish(self : StreamRedactor) -> String {
  let out = StringBuilder()
  if self.pending.length() > 0 {
    let tail = self.pending
    self.pending = ""
    self.process_complete_line(tail, out)
  }
  if self.in_pem_block || self.block_buf.length() > 0 {
    let blk = self.block_buf
    self.block_buf = ""
    self.in_pem_block = false
    out.write_string(self.redact_unit(blk))
  }
  out.to_string()
}
