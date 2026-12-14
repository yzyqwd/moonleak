///|
/// Coordinate encoding unit used by external diagnostics (LSP uses UTF-16 code units;
/// compilers / JSON / YAML parsers / SARIF byte offsets typically use UTF-8 bytes).
#derive(Eq, Debug)
pub(all) enum Encoding {
  Utf16
  Utf8
}

///|
pub fn Encoding::as_str(self : Encoding) -> String {
  match self {
    Utf16 => "utf16"
    Utf8 => "utf8"
  }
}

///|
pub fn Encoding::from_str(s : String) -> Encoding? {
  match s {
    "utf16" | "utf-16" | "UTF16" | "UTF-16" => Some(Utf16)
    "utf8" | "utf-8" | "UTF8" | "UTF-8" => Some(Utf8)
    _ => None
  }
}

///|
/// A 1-based `(line, column)` location paired with its 0-based linear offset
/// in the selected `Encoding` (`Utf16` code units or `Utf8` bytes).
#derive(Eq, Debug)
pub(all) struct TextSpan {
  start_offset : Int32
  end_offset : Int32
  start_line : Int32
  start_column : Int32
  end_line : Int32
  end_column : Int32
  encoding : Encoding
}

///|
/// Compute the UTF-8 byte length of a single Unicode scalar value.
fn utf8_len_of_char(cp : Int32) -> Int32 {
  if cp <= 0x7F {
    1
  } else if cp <= 0x7FF {
    2
  } else if cp <= 0xFFFF {
    3
  } else {
    4
  }
}

///|
/// Compute total UTF-8 byte length of `s[start:end]` (UTF-16 code unit indices).
fn utf8_byte_len_slice(s : String, start : Int32, end : Int32) -> Int32 {
  let mut total = 0
  let mut i = start
  while i < end {
    let cu = s.code_unit_at(i).to_int()
    if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < end {
      let lo = s.code_unit_at(i + 1).to_int()
      if lo >= 0xDC00 && lo <= 0xDFFF {
        total = total + 4
        i = i + 2
        continue
      }
    }
    total = total + utf8_len_of_char(cu)
    i = i + 1
  }
  total
}

///|
/// Convert a MoonBit string to UTF-8 bytes for SHA-256 document digesting.
fn str_to_utf8_bytes(s : String) -> Bytes {
  let arr : Array[Byte] = []
  for ch in s {
    let cp = ch.to_int()
    if cp <= 0x7F {
      arr.push(cp.to_byte())
    } else if cp <= 0x7FF {
      arr.push((0xC0 | (cp >> 6)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp <= 0xFFFF {
      arr.push((0xE0 | (cp >> 12)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      arr.push((0xF0 | (cp >> 18)).to_byte())
      arr.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(arr)
}

///|
/// Compute the 64-char hex SHA-256 digest of a document snapshot.
pub fn document_digest(text : String) -> String {
  let digest = @crypto.sha256(str_to_utf8_bytes(text))
  @crypto.bytes_to_hex_string(digest)
}

///|
/// Line-start offset tables for both UTF-16 code units and UTF-8 bytes.
/// Stored inside `RedactionMap` so serialized JSON maps can convert `(line, col)`
/// to offsets and back without needing the original secret file on disk.
#derive(Eq, Debug)
pub(all) struct LineTable {
  utf16_len : Int32
  utf8_len : Int32
  /// 0-based UTF-16 code-unit start offset of each 1-based line.
  line_starts_utf16 : Array[Int32]
  /// 0-based UTF-8 byte start offset of each 1-based line.
  line_starts_utf8 : Array[Int32]
  /// Logical line length in UTF-16 code units (excluding trailing `\r`/`\n`).
  line_lens_utf16 : Array[Int32]
  /// Logical line length in UTF-8 bytes (excluding trailing `\r`/`\n`).
  line_lens_utf8 : Array[Int32]
}

///|
pub fn LineTable::build(text : String) -> LineTable {
  let starts_u16 : Array[Int32] = [0]
  let starts_u8 : Array[Int32] = [0]
  let lens_u16 : Array[Int32] = []
  let lens_u8 : Array[Int32] = []
  let n = text.length()
  let mut i = 0
  let mut u8 = 0
  let mut line_start_u16 = 0
  let mut line_start_u8 = 0
  while i < n {
    let cu = text.code_unit_at(i).to_int()
    if cu == 10 {
      // '\n'
      let has_cr = i > line_start_u16 && text.code_unit_at(i - 1).to_int() == 13
      let end_u16 = if has_cr { i - 1 } else { i }
      let end_u8 = if has_cr { u8 - 1 } else { u8 }
      lens_u16.push(end_u16 - line_start_u16)
      lens_u8.push(end_u8 - line_start_u8)
      i = i + 1
      u8 = u8 + 1
      line_start_u16 = i
      line_start_u8 = u8
      starts_u16.push(line_start_u16)
      starts_u8.push(line_start_u8)
      continue
    }
    if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < n {
      let lo = text.code_unit_at(i + 1).to_int()
      if lo >= 0xDC00 && lo <= 0xDFFF {
        i = i + 2
        u8 = u8 + 4
        continue
      }
    }
    i = i + 1
    u8 = u8 + utf8_len_of_char(cu)
  }
  // Only strip `\r` when paired with `\n` (true CRLF); keep lone trailing `\r` at EOF
  // so EOF offset always round-trips through `(line, col)` without exceeding `line_len`.
  lens_u16.push(n - line_start_u16)
  lens_u8.push(u8 - line_start_u8)
  {
    utf16_len: n,
    utf8_len: u8,
    line_starts_utf16: starts_u16,
    line_starts_utf8: starts_u8,
    line_lens_utf16: lens_u16,
    line_lens_utf8: lens_u8,
  }
}

///|
pub fn LineTable::line_count(self : LineTable) -> Int32 {
  self.line_starts_utf16.length()
}

///|
pub fn LineTable::total_len(self : LineTable, encoding : Encoding) -> Int32 {
  match encoding {
    Utf16 => self.utf16_len
    Utf8 => self.utf8_len
  }
}

///|
/// Convert a 0-based offset in `encoding` to 1-based `(line, column)`.
pub fn LineTable::offset_to_line_col(
  self : LineTable,
  offset : Int32,
  encoding : Encoding,
) -> (Int32, Int32) {
  let starts = match encoding {
    Utf16 => self.line_starts_utf16
    Utf8 => self.line_starts_utf8
  }
  let mut lo = 0
  let mut hi = starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  (lo + 1, offset - starts[lo] + 1)
}

///|
/// Convert a 1-based `(line, col)` in `encoding` to a 0-based offset, rejecting
/// out-of-range lines or columns past the logical line end.
pub fn LineTable::line_col_to_offset(
  self : LineTable,
  line : Int32,
  col : Int32,
  encoding : Encoding,
) -> Result[Int32, String] {
  let count = self.line_starts_utf16.length()
  if line < 1 || line > count {
    return Err(
      "line " +
      line.to_string() +
      " out of range [1, " +
      count.to_string() +
      "]",
    )
  }
  if col < 1 {
    return Err("column " + col.to_string() + " must be >= 1")
  }
  let idx = line - 1
  let (start, line_len) = match encoding {
    Utf16 => (self.line_starts_utf16[idx], self.line_lens_utf16[idx])
    Utf8 => (self.line_starts_utf8[idx], self.line_lens_utf8[idx])
  }
  // Allow `col == line_len + 1` as the valid exclusive end-of-line boundary
  if col - 1 > line_len {
    return Err(
      "column " +
      col.to_string() +
      " exceeds line " +
      line.to_string() +
      " length (" +
      line_len.to_string() +
      " in " +
      encoding.as_str() +
      ")",
    )
  }
  Ok(start + (col - 1))
}

///|
/// Build a complete `TextSpan` from validated `[start_offset, end_offset]` offsets.
pub fn LineTable::make_span(
  self : LineTable,
  start_offset : Int32,
  end_offset : Int32,
  encoding : Encoding,
) -> TextSpan {
  let (sl, sc) = self.offset_to_line_col(start_offset, encoding)
  let (el, ec) = self.offset_to_line_col(end_offset, encoding)
  {
    start_offset,
    end_offset,
    start_line: sl,
    start_column: sc,
    end_line: el,
    end_column: ec,
    encoding,
  }
}

///|
/// Return `true` iff `offset` lands strictly between `\r` and `\n` of a CRLF line ending.
/// Works purely from the serialized `LineTable` without requiring snapshot text.
pub fn LineTable::is_inside_crlf(
  self : LineTable,
  offset : Int32,
  encoding : Encoding,
) -> Bool {
  let total = self.total_len(encoding)
  if offset < 0 || offset > total {
    return false
  }
  let (starts, lens) = match encoding {
    Utf16 => (self.line_starts_utf16, self.line_lens_utf16)
    Utf8 => (self.line_starts_utf8, self.line_lens_utf8)
  }
  let mut lo = 0
  let mut hi = starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  offset - starts[lo] > lens[lo]
}

///|
/// Check whether `offset` lies on a line containing non-ASCII characters (where UTF-8 byte
/// length strictly exceeds UTF-16 code-unit length) AND is strictly interior to that line
/// (not at line start or logical line end).
pub fn LineTable::is_interior_non_ascii_line(
  self : LineTable,
  offset : Int32,
  encoding : Encoding,
) -> Bool {
  let total = self.total_len(encoding)
  if offset < 0 || offset > total {
    return false
  }
  let (starts, lens) = match encoding {
    Utf16 => (self.line_starts_utf16, self.line_lens_utf16)
    Utf8 => (self.line_starts_utf8, self.line_lens_utf8)
  }
  let mut lo = 0
  let mut hi = starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  let is_non_ascii = self.line_lens_utf8[lo] != self.line_lens_utf16[lo]
  is_non_ascii && offset > starts[lo] && offset < starts[lo] + lens[lo]
}

///|
/// Validate that `offset` lies on a legal character boundary in `text` for `encoding`:
/// - For `Utf16`: rejects offsets splitting a UTF-16 surrogate pair or CRLF (`\r\n`).
/// - For `Utf8`: rejects byte offsets splitting a multi-byte UTF-8 character or CRLF (`\r\n`).
pub fn validate_char_boundary(
  text : String,
  offset : Int32,
  encoding : Encoding,
) -> Result[Unit, String] {
  match encoding {
    Utf16 => {
      if offset < 0 || offset > text.length() {
        return Err(
          "UTF-16 offset " +
          offset.to_string() +
          " out of bounds [0, " +
          text.length().to_string() +
          "]",
        )
      }
      if offset > 0 && offset < text.length() {
        let cu = text.code_unit_at(offset).to_int()
        if cu >= 0xDC00 && cu <= 0xDFFF {
          return Err(
            "UTF-16 offset " +
            offset.to_string() +
            " splits a UTF-16 surrogate pair",
          )
        }
        if cu == 10 && text.code_unit_at(offset - 1).to_int() == 13 {
          return Err(
            "UTF-16 offset " +
            offset.to_string() +
            " splits a CRLF (\\r\\n) line ending",
          )
        }
      }
      Ok(())
    }
    Utf8 => {
      if offset < 0 {
        return Err("UTF-8 byte offset " + offset.to_string() + " must be >= 0")
      }
      let n = text.length()
      let mut i = 0
      let mut u8 = 0
      let mut prev_cu = -1
      while i < n {
        if u8 == offset {
          if prev_cu == 13 && text.code_unit_at(i).to_int() == 10 {
            return Err(
              "UTF-8 byte offset " +
              offset.to_string() +
              " splits a CRLF (\\r\\n) line ending",
            )
          }
          return Ok(())
        }
        if u8 > offset {
          return Err(
            "UTF-8 byte offset " +
            offset.to_string() +
            " splits a multi-byte UTF-8 character",
          )
        }
        let cu = text.code_unit_at(i).to_int()
        if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < n {
          let lo = text.code_unit_at(i + 1).to_int()
          if lo >= 0xDC00 && lo <= 0xDFFF {
            prev_cu = lo
            i = i + 2
            u8 = u8 + 4
            continue
          }
        }
        prev_cu = cu
        i = i + 1
        u8 = u8 + utf8_len_of_char(cu)
      }
      if u8 == offset {
        Ok(())
      } else if u8 > offset {
        Err(
          "UTF-8 byte offset " +
          offset.to_string() +
          " splits a multi-byte UTF-8 character",
        )
      } else {
        Err(
          "UTF-8 byte offset " +
          offset.to_string() +
          " out of bounds [0, " +
          u8.to_string() +
          "]",
        )
      }
    }
  }
}

///|
/// Convert a UTF-16 code-unit offset in `text` to its exact UTF-8 byte offset.
pub fn utf16_offset_to_utf8(
  text : String,
  u16_off : Int32,
) -> Result[Int32, String] {
  match validate_char_boundary(text, u16_off, Utf16) {
    Err(msg) => return Err(msg)
    Ok(_) => ()
  }
  Ok(utf8_byte_len_slice(text, 0, u16_off))
}

///|
/// Convert a UTF-8 byte offset in `text` to its exact UTF-16 code-unit offset,
/// rejecting offsets that land in the middle of a multi-byte UTF-8 sequence.
pub fn utf8_offset_to_utf16(
  text : String,
  u8_off : Int32,
) -> Result[Int32, String] {
  if u8_off < 0 {
    return Err("UTF-8 byte offset " + u8_off.to_string() + " must be >= 0")
  }
  let n = text.length()
  let mut i = 0
  let mut u8 = 0
  while i < n {
    if u8 == u8_off {
      return Ok(i)
    }
    if u8 > u8_off {
      return Err(
        "UTF-8 byte offset " +
        u8_off.to_string() +
        " splits a multi-byte UTF-8 character",
      )
    }
    let cu = text.code_unit_at(i).to_int()
    if cu >= 0xD800 && cu <= 0xDBFF && i + 1 < n {
      let lo = text.code_unit_at(i + 1).to_int()
      if lo >= 0xDC00 && lo <= 0xDFFF {
        i = i + 2
        u8 = u8 + 4
        continue
      }
    }
    i = i + 1
    u8 = u8 + utf8_len_of_char(cu)
  }
  if u8 == u8_off {
    Ok(n)
  } else if u8 > u8_off {
    Err(
      "UTF-8 byte offset " +
      u8_off.to_string() +
      " splits a multi-byte UTF-8 character",
    )
  } else {
    Err(
      "UTF-8 byte offset " +
      u8_off.to_string() +
      " out of bounds [0, " +
      u8.to_string() +
      "]",
    )
  }
}

///|
fn LineTable::to_json(self : LineTable) -> Json {
  let obj : Map[String, Json] = Map([])
  obj.set("utf16_len", Json::number(self.utf16_len.to_double()))
  obj.set("utf8_len", Json::number(self.utf8_len.to_double()))
  obj.set(
    "line_starts_utf16",
    Json::array(
      self.line_starts_utf16.map(fn(x) { Json::number(x.to_double()) }),
    ),
  )
  obj.set(
    "line_starts_utf8",
    Json::array(
      self.line_starts_utf8.map(fn(x) { Json::number(x.to_double()) }),
    ),
  )
  obj.set(
    "line_lens_utf16",
    Json::array(self.line_lens_utf16.map(fn(x) { Json::number(x.to_double()) })),
  )
  obj.set(
    "line_lens_utf8",
    Json::array(self.line_lens_utf8.map(fn(x) { Json::number(x.to_double()) })),
  )
  Json::object(obj)
}

///|
fn parse_int_array_field(
  m : Map[String, Json],
  key : String,
) -> Result[Array[Int32], String] {
  match m.get(key) {
    Some(Array(arr)) => {
      let out : Array[Int32] = []
      for item in arr {
        match item {
          Number(n, ..) => out.push(n.to_int())
          _ => return Err("non-number element in `" + key + "`")
        }
      }
      Ok(out)
    }
    _ => Err("missing array `" + key + "`")
  }
}

///|
fn LineTable::from_json(val : Json) -> Result[LineTable, String] {
  match val {
    Object(m) => {
      let utf16_len = match m.get("utf16_len") {
        Some(Number(n, ..)) => n.to_int()
        _ => return Err("missing `utf16_len`")
      }
      let utf8_len = match m.get("utf8_len") {
        Some(Number(n, ..)) => n.to_int()
        _ => return Err("missing `utf8_len`")
      }
      let line_starts_utf16 = match
        parse_int_array_field(m, "line_starts_utf16") {
        Ok(a) => a
        Err(e) => return Err(e)
      }
      let line_starts_utf8 = match
        parse_int_array_field(m, "line_starts_utf8") {
        Ok(a) => a
        Err(e) => return Err(e)
      }
      let line_lens_utf16 = match parse_int_array_field(m, "line_lens_utf16") {
        Ok(a) => a
        Err(e) => return Err(e)
      }
      let line_lens_utf8 = match parse_int_array_field(m, "line_lens_utf8") {
        Ok(a) => a
        Err(e) => return Err(e)
      }
      if line_starts_utf16.length() == 0 ||
        line_starts_utf16.length() != line_starts_utf8.length() ||
        line_starts_utf16.length() != line_lens_utf16.length() ||
        line_starts_utf16.length() != line_lens_utf8.length() {
        return Err("inconsistent line table array lengths")
      }
      if utf16_len < 0 || utf8_len < 0 {
        return Err("negative document length in line table")
      }
      for k = 0; k < line_starts_utf16.length(); k = k + 1 {
        let s16 = line_starts_utf16[k]
        let l16 = line_lens_utf16[k]
        let s8 = line_starts_utf8[k]
        let l8 = line_lens_utf8[k]
        if s16 < 0 ||
          l16 < 0 ||
          s16 + l16 > utf16_len ||
          s8 < 0 ||
          l8 < 0 ||
          s8 + l8 > utf8_len {
          return Err("line table entry out of document bounds")
        }
        if k > 0 &&
          (s16 <= line_starts_utf16[k - 1] || s8 <= line_starts_utf8[k - 1]) {
          return Err("line_starts must be strictly increasing")
        }
      }
      Ok({
        utf16_len,
        utf8_len,
        line_starts_utf16,
        line_starts_utf8,
        line_lens_utf16,
        line_lens_utf8,
      })
    }
    _ => Err("line table must be a JSON object")
  }
}
