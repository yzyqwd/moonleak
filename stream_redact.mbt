///|
/// Structured error returned by `StreamRedactor::push_checked` / `finish_checked`
/// when an input record or PEM block exceeds bounded memory limits.
/// Overlong records are explicitly rejected and never emitted raw or half-scanned.
#derive(Eq, Debug)
pub(all) enum StreamRedactError {
  LineTooLong(max_chars~ : Int32, observed_chars~ : Int32)
  BlockTooLong(max_chars~ : Int32, observed_chars~ : Int32)
}

///|
/// Input-side line-framed & PEM-block-aware streaming redactor for JSONL logs,
/// CI log pipes, and real-time AI prompt streams.
///
/// Design invariants:
/// - **Strict bounded buffering**: flushes every completed line (`\n`) immediately,
///   holding multi-line PEM/PGP blocks until `-----END ...`. If a single line or
///   unclosed PEM block exceeds its configured limit, the record is explicitly
///   rejected (never silently sliced and leaked partially unscanned).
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
  mut dropping_overlong_line : Bool
  mut dropping_overlong_block : Bool
  mut redacted_count : Int32
  mut rejected_count : Int32
  mut peak_buffer_chars : Int32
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
    max_line_chars: if max_line_chars < 64 {
      64
    } else {
      max_line_chars
    },
    max_block_chars: if max_block_chars < 256 {
      256
    } else {
      max_block_chars
    },
    pending: "",
    in_pem_block: false,
    block_buf: "",
    dropping_overlong_line: false,
    dropping_overlong_block: false,
    redacted_count: 0,
    rejected_count: 0,
    peak_buffer_chars: 0,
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
/// Return total number of overlong lines/blocks explicitly rejected (never emitted raw).
pub fn StreamRedactor::rejected_count(self : StreamRedactor) -> Int32 {
  self.rejected_count
}

///|
/// Return peak internal buffer occupancy in UTF-16 code units observed so far.
pub fn StreamRedactor::peak_buffer_chars(self : StreamRedactor) -> Int32 {
  self.peak_buffer_chars
}

///|
fn StreamRedactor::track_peak(self : StreamRedactor, sz : Int32) -> Unit {
  if sz > self.peak_buffer_chars {
    self.peak_buffer_chars = sz
  }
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
) -> StreamRedactError? {
  if self.dropping_overlong_block {
    if line_ends_pem_block(line) {
      self.dropping_overlong_block = false
    }
    return None
  }
  if self.in_pem_block {
    let next_len = self.block_buf.length() + line.length()
    self.track_peak(next_len)
    if next_len > self.max_block_chars {
      self.block_buf = ""
      self.in_pem_block = false
      self.dropping_overlong_block = !line_ends_pem_block(line)
      self.rejected_count = self.rejected_count + 1
      return Some(
        BlockTooLong(max_chars=self.max_block_chars, observed_chars=next_len),
      )
    }
    self.block_buf = self.block_buf + line
    if line_ends_pem_block(line) {
      out.write_string(self.redact_unit(self.block_buf))
      self.block_buf = ""
      self.in_pem_block = false
    }
    return None
  }
  if line_starts_pem_block(line) && !line_ends_pem_block(line) {
    self.in_pem_block = true
    self.block_buf = line
    self.track_peak(line.length())
    return None
  }
  out.write_string(self.redact_unit(line))
  None
}

///|
/// Push the next arbitrary chunk with strict bounded-memory error reporting.
/// Overlong lines/blocks are rejected (`Err(...)`) and safely discarded without
/// ever emitting unredacted partial secrets.
pub fn StreamRedactor::push_checked(
  self : StreamRedactor,
  chunk : String,
) -> Result[String, StreamRedactError] {
  if chunk.length() == 0 {
    return Ok("")
  }
  let out = StringBuilder()
  let mut first_err : StreamRedactError? = None
  let n = chunk.length()
  let mut seg_start = 0

  for i = 0; i < n; i = i + 1 {
    if chunk.code_unit_at(i) == 0x0A {
      let piece = chunk[seg_start:i + 1].to_owned()
      seg_start = i + 1
      if self.dropping_overlong_line {
        self.dropping_overlong_line = false
        continue
      }
      let total_len = self.pending.length() + piece.length()
      self.track_peak(total_len)
      if total_len > self.max_line_chars {
        self.pending = ""
        self.rejected_count = self.rejected_count + 1
        if first_err is None {
          first_err = Some(
            LineTooLong(max_chars=self.max_line_chars, observed_chars=total_len),
          )
        }
        continue
      }
      let full_line = if self.pending.length() > 0 {
        let s = self.pending + piece
        self.pending = ""
        s
      } else {
        piece
      }
      match self.process_complete_line(full_line, out) {
        Some(err) => if first_err is None { first_err = Some(err) }
        None => ()
      }
    }
  }

  // Handle trailing partial line (no newline yet)
  if seg_start < n {
    let tail = chunk[seg_start:n].to_owned()
    if !self.dropping_overlong_line {
      let next_len = self.pending.length() + tail.length()
      self.track_peak(next_len)
      if next_len > self.max_line_chars {
        self.pending = ""
        self.dropping_overlong_line = true
        self.rejected_count = self.rejected_count + 1
        if first_err is None {
          first_err = Some(
            LineTooLong(max_chars=self.max_line_chars, observed_chars=next_len),
          )
        }
      } else {
        self.pending = self.pending + tail
      }
    }
  }

  match first_err {
    Some(err) => Err(err)
    None => Ok(out.to_string())
  }
}

///|
/// Push the next arbitrary chunk and immediately return safely redacted output.
/// Any overlong line/block is safely discarded (never emitted raw) and tracked
/// via `rejected_count()`.
pub fn StreamRedactor::push(self : StreamRedactor, chunk : String) -> String {
  match self.push_checked(chunk) {
    Ok(s) => s
    Err(_) => ""
  }
}

///|
/// Flush any remaining partial line or open PEM block at end-of-stream.
pub fn StreamRedactor::finish_checked(
  self : StreamRedactor,
) -> Result[String, StreamRedactError] {
  let out = StringBuilder()
  let mut first_err : StreamRedactError? = None
  if self.dropping_overlong_line {
    self.dropping_overlong_line = false
    self.pending = ""
  } else if self.pending.length() > 0 {
    let tail = self.pending
    self.pending = ""
    match self.process_complete_line(tail, out) {
      Some(err) => first_err = Some(err)
      None => ()
    }
  }
  if self.dropping_overlong_block {
    self.dropping_overlong_block = false
    self.block_buf = ""
    self.in_pem_block = false
  } else if self.in_pem_block || self.block_buf.length() > 0 {
    let blk = self.block_buf
    self.block_buf = ""
    self.in_pem_block = false
    out.write_string(self.redact_unit(blk))
  }
  match first_err {
    Some(err) => Err(err)
    None => Ok(out.to_string())
  }
}

///|
/// Convenience end-of-stream flush matching `push`.
pub fn StreamRedactor::finish(self : StreamRedactor) -> String {
  match self.finish_checked() {
    Ok(s) => s
    Err(_) => ""
  }
}
