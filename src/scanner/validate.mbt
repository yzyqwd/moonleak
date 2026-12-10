///|
/// Outer encoding layer where a finding was discovered.
#derive(Eq, Debug)
pub(all) enum EncodingKind {
  Plain
  Base64
  UrlEncoded
}

///|
pub fn EncodingKind::as_str(self : EncodingKind) -> String {
  match self {
    Plain => "plain"
    Base64 => "base64"
    UrlEncoded => "url-encoded"
  }
}

///|
/// Result of optional offline structural / checksum validation (zero network I/O).
#derive(Eq, Debug)
pub(all) enum VerificationStatus {
  Unchecked
  ValidStructure
  InvalidChecksum
}

///|
pub fn VerificationStatus::as_str(self : VerificationStatus) -> String {
  match self {
    Unchecked => "unchecked"
    ValidStructure => "valid"
    InvalidChecksum => "invalid-checksum"
  }
}

///|
/// Standard IEEE 802.3 CRC32 (reflected polynomial 0xEDB88320).
fn ieee_crc32_ascii(s : String, start : Int32, end : Int32) -> UInt32 {
  let mut crc : UInt32 = 0xFFFFFFFFU
  for i = start; i < end; i = i + 1 {
    let b = (s.code_unit_at(i).to_int() & 0xFF).reinterpret_as_uint()
    crc = crc ^ b
    for bit = 0; bit < 8; bit = bit + 1 {
      let _ = bit
      if (crc & 1U) != 0U {
        crc = (crc >> 1) ^ 0xEDB88320U
      } else {
        crc = crc >> 1
      }
    }
  }
  crc ^ 0xFFFFFFFFU
}

///|
let base62_alphabet : String = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

///|
/// Encode a 32-bit unsigned CRC32 checksum into GitHub's 6-char zero-padded Base62 suffix.
fn base62_encode_u32_6(val : UInt32) -> String {
  let chars : FixedArray[Char] = FixedArray::make(6, '0')
  let mut v = val
  for i = 5; i >= 0; i = i - 1 {
    let rem = (v % 62U).reinterpret_as_int()
    chars[i] = base62_alphabet.code_unit_at(rem).to_int().unsafe_to_char()
    v = v / 62U
  }
  let buf = StringBuilder()
  for i = 0; i < 6; i = i + 1 {
    buf.write_char(chars[i])
  }
  buf.to_string()
}

///|
/// Compute the 6-character Base62 IEEE CRC32 checksum suffix for a 30-char
/// GitHub token payload (`ghp_<30-char-payload><6-char-crc32>`).
pub fn github_token_crc32_suffix(payload : String) -> String {
  let crc = ieee_crc32_ascii(payload, 0, payload.length())
  base62_encode_u32_6(crc)
}

///|
/// Offline structural checksum validation for modern 40-char GitHub PAT tokens
/// (`gh[pousr]_` + 30 Base62 chars + 6-char Base62 IEEE CRC32).
pub fn verify_github_crc32(secret : String) -> VerificationStatus {
  if secret.length() != 40 {
    return InvalidChecksum
  }
  if secret.code_unit_at(0) != 'g' ||
    secret.code_unit_at(1) != 'h' ||
    secret.code_unit_at(3) != '_' {
    return InvalidChecksum
  }
  let expected = base62_encode_u32_6(ieee_crc32_ascii(secret, 4, 34))
  let actual = slice_string(secret, 34, 40)
  if actual == expected {
    ValidStructure
  } else {
    InvalidChecksum
  }
}

///|
fn base64_char_value(cu : Int32) -> Int32 {
  if cu >= 65 && cu <= 90 {
    cu - 65
  } else if cu >= 97 && cu <= 122 {
    cu - 97 + 26
  } else if cu >= 48 && cu <= 57 {
    cu - 48 + 52
  } else if cu == 43 || cu == 45 {
    // '+' or '-' (URL-safe)
    62
  } else if cu == 47 || cu == 95 {
    // '/' or '_' (URL-safe)
    63
  } else {
    -1
  }
}

///|
/// Pure MoonBit Base64 / Base64URL decoder supporting both padded and unpadded inputs.
fn decode_base64_bytes(s : String) -> Array[Byte]? {
  let mut end = s.length()
  while end > 0 && s.code_unit_at(end - 1) == '=' {
    end = end - 1
  }
  if end == 0 || end % 4 == 1 {
    return None
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < end {
    let rem = end - i
    let v0 = base64_char_value(s.code_unit_at(i).to_int())
    if v0 < 0 {
      return None
    }
    if rem == 2 {
      let v1 = base64_char_value(s.code_unit_at(i + 1).to_int())
      if v1 < 0 {
        return None
      }
      out.push(((v0 << 2) | (v1 >> 4)).to_byte())
      break
    } else if rem == 3 {
      let v1 = base64_char_value(s.code_unit_at(i + 1).to_int())
      let v2 = base64_char_value(s.code_unit_at(i + 2).to_int())
      if v1 < 0 || v2 < 0 {
        return None
      }
      out.push(((v0 << 2) | (v1 >> 4)).to_byte())
      out.push((((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte())
      break
    } else {
      let v1 = base64_char_value(s.code_unit_at(i + 1).to_int())
      let v2 = base64_char_value(s.code_unit_at(i + 2).to_int())
      let v3 = base64_char_value(s.code_unit_at(i + 3).to_int())
      if v1 < 0 || v2 < 0 || v3 < 0 {
        return None
      }
      out.push(((v0 << 2) | (v1 >> 4)).to_byte())
      out.push((((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte())
      out.push((((v2 & 0x03) << 6) | v3).to_byte())
      i = i + 4
    }
  }
  Some(out)
}

///|
/// Strictly decode UTF-8 bytes into a `String`, returning `None` on malformed sequences.
fn decode_utf8_strict(bytes : Array[Byte]) -> String? {
  let buf = StringBuilder()
  let n = bytes.length()
  let mut i = 0
  while i < n {
    let b0 = bytes[i].to_int()
    if b0 < 0x80 {
      buf.write_char(b0.unsafe_to_char())
      i = i + 1
    } else if b0 >= 0xC2 && b0 <= 0xDF {
      if i + 1 >= n {
        return None
      }
      let b1 = bytes[i + 1].to_int()
      if (b1 & 0xC0) != 0x80 {
        return None
      }
      let cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => return None
      }
      i = i + 2
    } else if b0 >= 0xE0 && b0 <= 0xEF {
      if i + 2 >= n {
        return None
      }
      let b1 = bytes[i + 1].to_int()
      let b2 = bytes[i + 2].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
        return None
      }
      let cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
      if cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF) {
        return None
      }
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => return None
      }
      i = i + 3
    } else if b0 >= 0xF0 && b0 <= 0xF4 {
      if i + 3 >= n {
        return None
      }
      let b1 = bytes[i + 1].to_int()
      let b2 = bytes[i + 2].to_int()
      let b3 = bytes[i + 3].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
        return None
      }
      let cp = ((b0 & 0x07) << 18) |
        ((b1 & 0x3F) << 12) |
        ((b2 & 0x3F) << 6) |
        (b3 & 0x3F)
      if cp < 0x10000 || cp > 0x10FFFF {
        return None
      }
      match cp.to_char() {
        Some(ch) => buf.write_char(ch)
        None => return None
      }
      i = i + 4
    } else {
      return None
    }
  }
  Some(buf.to_string())
}

///|
/// Offline structural validation for JWT (`header.payload.signature`):
/// verifies Base64URL header decodes to JSON object with `alg` or `typ`,
/// and payload decodes to a valid JSON object.
pub fn verify_jwt_header(secret : String) -> VerificationStatus {
  let dot1 = index_of_substring(secret, ".")
  if dot1 <= 0 {
    return InvalidChecksum
  }
  let dot2 = index_of_substring_from(secret, ".", dot1 + 1, secret.length())
  if dot2 <= dot1 + 1 || dot2 + 1 >= secret.length() {
    return InvalidChecksum
  }
  let hdr_b64 = slice_string(secret, 0, dot1)
  let pay_b64 = slice_string(secret, dot1 + 1, dot2)
  let hdr_str = match decode_base64_bytes(hdr_b64) {
    Some(bs) =>
      match decode_utf8_strict(bs) {
        Some(s) => s
        None => return InvalidChecksum
      }
    None => return InvalidChecksum
  }
  let pay_str = match decode_base64_bytes(pay_b64) {
    Some(bs) =>
      match decode_utf8_strict(bs) {
        Some(s) => s
        None => return InvalidChecksum
      }
    None => return InvalidChecksum
  }
  let hdr_json = @json.parse(hdr_str[:]) catch { _ => return InvalidChecksum }
  let pay_json = @json.parse(pay_str[:]) catch { _ => return InvalidChecksum }
  let hdr_ok = match hdr_json {
    Object(m) => {
      let has_alg = match m.get("alg") {
        Some(String(s)) => s.length() > 0
        _ => false
      }
      let has_typ = match m.get("typ") {
        Some(String(s)) => s.length() > 0
        _ => false
      }
      has_alg || has_typ
    }
    _ => false
  }
  let pay_ok = match pay_json {
    Object(_) => true
    _ => false
  }
  if hdr_ok && pay_ok {
    ValidStructure
  } else {
    InvalidChecksum
  }
}

///|
fn run_validator(
  kind : @rules.ValidatorKind,
  secret : String,
) -> VerificationStatus {
  match kind {
    None => Unchecked
    GithubCrc32 => verify_github_crc32(secret)
    JwtHeader => verify_jwt_header(secret)
  }
}
