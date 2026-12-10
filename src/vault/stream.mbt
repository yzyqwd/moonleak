///|
/// Output-side streaming placeholder restorer for LLM token/SSE streams.
/// Buffers only the minimal prefix needed when a `{{MOONLEAK_...}}` token or
/// multi-byte UTF-8 / UTF-16 surrogate pair is split across arbitrary chunks,
/// emitting all safe text immediately with Fail-Open semantics.
pub struct StreamRestorer {
  priv vault : Vault
  priv mut pending : String
  priv mut high_surrogate : Int32
  priv utf8_carry : Array[Byte]
  priv mut restored : Int32
  priv mut closed : Bool
}

///|
pub fn StreamRestorer::new(vault : Vault) -> StreamRestorer {
  {
    vault,
    pending: "",
    high_surrogate: -1,
    utf8_carry: [],
    restored: 0,
    closed: false,
  }
}

///|
/// Convenience constructor on `Vault`.
pub fn Vault::stream_restorer(self : Vault) -> StreamRestorer {
  StreamRestorer::new(self)
}

///|
/// Number of placeholders successfully restored so far across all pushed chunks.
pub fn StreamRestorer::restored_count(self : StreamRestorer) -> Int32 {
  self.restored
}

///|
let token_prefix : String = "{{MOONLEAK_"

///|
fn is_prefix_of_token_head(s : String, start : Int32, len : Int32) -> Bool {
  if len <= 0 || len > 11 {
    return false
  }
  for k = 0; k < len; k = k + 1 {
    if s.code_unit_at(start + k) != token_prefix.code_unit_at(k) {
      return false
    }
  }
  true
}

///|
fn is_valid_token_body_cu(cu : Int32) -> Bool {
  (cu >= 65 && cu <= 90) ||
  (cu >= 97 && cu <= 122) ||
  (cu >= 48 && cu <= 57) ||
  cu == 95 ||
  cu == 45
}

///|
/// Merge any carried UTF-16 high surrogate with `chunk` and hold back a trailing
/// lone high surrogate so surrogate pairs (e.g. Emoji) are never split.
fn StreamRestorer::normalize_surrogates(
  self : StreamRestorer,
  chunk : String,
) -> String {
  let n = chunk.length()
  if n == 0 {
    return ""
  }
  let mut start = 0
  let prefix_buf = StringBuilder()
  let mut has_prefix = false
  if self.high_surrogate >= 0 {
    let hi = self.high_surrogate
    self.high_surrogate = -1
    let first = chunk.code_unit_at(0).to_int()
    if first >= 0xDC00 && first <= 0xDFFF {
      let cp = 0x10000 + ((hi - 0xD800) << 10) + (first - 0xDC00)
      match cp.to_char() {
        Some(ch) => prefix_buf.write_char(ch)
        None => prefix_buf.write_char('\u{FFFD}')
      }
      start = 1
    } else {
      prefix_buf.write_char('\u{FFFD}')
    }
    has_prefix = true
  }
  let mut end = n
  if end > start {
    let last = chunk.code_unit_at(end - 1).to_int()
    if last >= 0xD800 && last <= 0xDBFF {
      self.high_surrogate = last
      end = end - 1
    }
  }
  if !has_prefix {
    if start == 0 && end == n {
      chunk
    } else if start < end {
      chunk[start:end].to_owned()
    } else {
      ""
    }
  } else {
    if start < end {
      prefix_buf.write_view(chunk[start:end])
    }
    prefix_buf.to_string()
  }
}

///|
/// Push the next string chunk from an LLM stream and return all ready restored text.
pub fn StreamRestorer::push(self : StreamRestorer, chunk : String) -> String {
  if self.closed || chunk.length() == 0 {
    return ""
  }
  let safe = self.normalize_surrogates(chunk)
  if safe.length() == 0 {
    return ""
  }
  let work = if self.pending.length() > 0 {
    let combined = self.pending + safe
    self.pending = ""
    combined
  } else {
    safe
  }
  if self.vault.placeholder_to_secret.is_empty() {
    return work
  }
  let out = StringBuilder()
  let n = work.length()
  let mut i = 0
  let mut seg_start = 0
  while i < n {
    if work.code_unit_at(i) != '{' {
      i = i + 1
      continue
    }
    let rem = n - i
    if rem < 11 {
      if is_prefix_of_token_head(work, i, rem) {
        if i > seg_start {
          out.write_view(work[seg_start:i])
        }
        self.pending = work[i:n].to_owned()
        return out.to_string()
      }
      i = i + 1
      continue
    }
    if !is_prefix_of_token_head(work, i, 11) {
      i = i + 1
      continue
    }
    // Found full `{{MOONLEAK_` prefix — scan for closing `}}`
    let mut j = i + 11
    let mut found_end = -1
    let mut aborted = false
    while j < n {
      let cu = work.code_unit_at(j).to_int()
      if cu == 125 {
        // '}'
        if j + 1 < n {
          if work.code_unit_at(j + 1).to_int() == 125 {
            found_end = j + 2
            break
          } else {
            aborted = true
            break
          }
        } else {
          // Trailing single '}' at end of chunk — wait for next chunk
          if i > seg_start {
            out.write_view(work[seg_start:i])
          }
          self.pending = work[i:n].to_owned()
          return out.to_string()
        }
      }
      if !is_valid_token_body_cu(cu) || j - i > 128 {
        aborted = true
        break
      }
      j = j + 1
    }
    if found_end > 0 {
      if i > seg_start {
        out.write_view(work[seg_start:i])
      }
      let tok = work[i:found_end].to_owned()
      match self.vault.placeholder_to_secret.get(tok) {
        Some(original) => {
          out.write_string(original)
          self.restored = self.restored + 1
        }
        None => out.write_view(work[i:found_end])
      }
      i = found_end
      seg_start = found_end
      continue
    }
    if aborted {
      // Not a valid placeholder token; advance past '{' so any inner '{{MOONLEAK_' can still match
      i = i + 1
      continue
    }
    // Reached end of chunk inside a potentially valid `{{MOONLEAK_...` token
    if i > seg_start {
      out.write_view(work[seg_start:i])
    }
    self.pending = work[i:n].to_owned()
    return out.to_string()
  }
  if seg_start == 0 {
    work
  } else {
    if seg_start < n {
      out.write_view(work[seg_start:n])
    }
    out.to_string()
  }
}

///|
/// Push raw UTF-8 bytes from a streaming transport (handling arbitrary byte splits
/// across multi-byte UTF-8 characters including 4-byte Emojis) and return ready text.
pub fn StreamRestorer::push_bytes(
  self : StreamRestorer,
  chunk : Bytes,
) -> String {
  if self.closed || chunk.length() == 0 {
    return ""
  }
  let raw : Array[Byte] = []
  for b in self.utf8_carry {
    raw.push(b)
  }
  self.utf8_carry.clear()
  for i = 0; i < chunk.length(); i = i + 1 {
    raw.push(chunk[i])
  }
  let buf = StringBuilder()
  let n = raw.length()
  let mut i = 0
  while i < n {
    let b0 = raw[i].to_int()
    if b0 < 0x80 {
      buf.write_char(b0.unsafe_to_char())
      i = i + 1
    } else if b0 >= 0xC2 && b0 <= 0xDF {
      if i + 1 >= n {
        self.utf8_carry.push(raw[i])
        break
      }
      let b1 = raw[i + 1].to_int()
      if (b1 & 0xC0) != 0x80 {
        buf.write_char('\u{FFFD}')
        i = i + 1
        continue
      }
      let cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => buf.write_char('\u{FFFD}')
      }
      i = i + 2
    } else if b0 >= 0xE0 && b0 <= 0xEF {
      if i + 2 >= n {
        // Check if available continuation byte (if any) is valid before carrying
        if i + 1 < n && (raw[i + 1].to_int() & 0xC0) != 0x80 {
          buf.write_char('\u{FFFD}')
          i = i + 1
          continue
        }
        for k = i; k < n; k = k + 1 {
          self.utf8_carry.push(raw[k])
        }
        break
      }
      let b1 = raw[i + 1].to_int()
      let b2 = raw[i + 2].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
        buf.write_char('\u{FFFD}')
        i = i + 1
        continue
      }
      let cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
      if cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF) {
        buf.write_char('\u{FFFD}')
        i = i + 1
        continue
      }
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => buf.write_char('\u{FFFD}')
      }
      i = i + 3
    } else if b0 >= 0xF0 && b0 <= 0xF4 {
      if i + 3 >= n {
        let mut partial_ok = true
        for k = i + 1; k < n; k = k + 1 {
          if (raw[k].to_int() & 0xC0) != 0x80 {
            partial_ok = false
            break
          }
        }
        if !partial_ok {
          buf.write_char('\u{FFFD}')
          i = i + 1
          continue
        }
        for k = i; k < n; k = k + 1 {
          self.utf8_carry.push(raw[k])
        }
        break
      }
      let b1 = raw[i + 1].to_int()
      let b2 = raw[i + 2].to_int()
      let b3 = raw[i + 3].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
        buf.write_char('\u{FFFD}')
        i = i + 1
        continue
      }
      let cp = ((b0 & 0x07) << 18) |
        ((b1 & 0x3F) << 12) |
        ((b2 & 0x3F) << 6) |
        (b3 & 0x3F)
      if cp < 0x10000 || cp > 0x10FFFF {
        buf.write_char('\u{FFFD}')
        i = i + 1
        continue
      }
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => buf.write_char('\u{FFFD}')
      }
      i = i + 4
    } else {
      buf.write_char('\u{FFFD}')
      i = i + 1
    }
  }
  let decoded = buf.to_string()
  if decoded.length() == 0 {
    ""
  } else {
    self.push(decoded)
  }
}

///|
/// Idempotently flush any buffered incomplete token or trailing bytes (Fail-Open).
pub fn StreamRestorer::finish(self : StreamRestorer) -> String {
  if self.closed {
    return ""
  }
  self.closed = true
  let out = StringBuilder()
  if self.pending.length() > 0 {
    out.write_string(self.pending)
    self.pending = ""
  }
  if self.high_surrogate >= 0 {
    out.write_char('\u{FFFD}')
    self.high_surrogate = -1
  }
  if self.utf8_carry.length() > 0 {
    out.write_char('\u{FFFD}')
    self.utf8_carry.clear()
  }
  out.to_string()
}
