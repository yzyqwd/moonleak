///|
/// Character set classification for secret candidates.
#derive(Eq, Debug)
pub(all) enum CharsetKind {
  Hex
  Base64
  Base64Url
  Alphanumeric
  Generic
}

///|
/// Calculate the Shannon entropy (in bits per character) of `s`.
/// Returns `0.0` for empty strings or single-character repeated strings.
pub fn shannon_entropy(s : String) -> Double {
  let n = s.length()
  if n <= 1 {
    return 0.0
  }
  let counts : Map[Int32, Int32] = Map([])
  for i = 0; i < n; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    match counts.get(cu) {
      Some(c) => counts.set(cu, c + 1)
      None => counts.set(cu, 1)
    }
  }
  let total = n.to_double()
  let mut entropy = 0.0
  counts.each(fn(_ch, count) {
    let p = count.to_double() / total
    entropy = entropy - p * @math.log2(p)
  })
  if entropy < 0.0 {
    0.0
  } else {
    entropy
  }
}

///|
fn is_hex_cu(cu : Int32) -> Bool {
  (cu >= 48 && cu <= 57) || (cu >= 65 && cu <= 70) || (cu >= 97 && cu <= 102)
}

///|
fn is_alnum_cu(cu : Int32) -> Bool {
  (cu >= 48 && cu <= 57) || (cu >= 65 && cu <= 90) || (cu >= 97 && cu <= 122)
}

///|
/// Classify the character set of `s` from narrowest to broadest.
pub fn detect_charset(s : String) -> CharsetKind {
  if s.length() == 0 {
    return Generic
  }
  let mut all_hex = true
  let mut all_alnum = true
  let mut all_b64 = true
  let mut all_b64url = true
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if !is_hex_cu(cu) {
      all_hex = false
    }
    if !is_alnum_cu(cu) {
      all_alnum = false
      // '+' (43), '/' (47), '=' (61)
      if cu != 43 && cu != 47 && cu != 61 {
        all_b64 = false
      }
      // '-' (45), '_' (95), '=' (61)
      if cu != 45 && cu != 95 && cu != 61 {
        all_b64url = false
      }
    }
  }
  if all_hex {
    Hex
  } else if all_alnum {
    Alphanumeric
  } else if all_b64 {
    Base64
  } else if all_b64url {
    Base64Url
  } else {
    Generic
  }
}

///|
/// Normalize Shannon entropy into `[0.0, 1.0]` relative to the detected charset's max bits/char.
pub fn normalized_entropy(s : String) -> Double {
  if s.length() <= 1 {
    return 0.0
  }
  let max_bits = match detect_charset(s) {
    Hex => 4.0
    Alphanumeric => @math.log2(62.0)
    Base64 | Base64Url => 6.0
    Generic => @math.log2(95.0)
  }
  let ratio = shannon_entropy(s) / max_bits
  if ratio > 1.0 {
    1.0
  } else if ratio < 0.0 {
    0.0
  } else {
    ratio
  }
}

///|
fn to_ascii_lower(s : String) -> String {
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
let placeholder_tokens : Array[String] = [
  "example", "placeholder", "changeme", "your_api_key", "your-api-key", "your_key",
  "your-key", "your_secret", "your-secret", "your_token", "your-token", "replace_me",
  "replace-me", "dummy", "fake_key", "fake-key", "test_key", "test-key", "sample_key",
  "sample-key", "redacted", "insert_here", "put_your", "xxxxxxxx", "00000000", "11111111",
  "aaaaaaaa",
]

///|
fn has_long_monotonic_run(s : String, min_run : Int32) -> Bool {
  let n = s.length()
  if n < min_run {
    return false
  }
  let mut inc = 1
  let mut dec = 1
  let mut same = 1
  for i = 1; i < n; i = i + 1 {
    let prev = s.code_unit_at(i - 1).to_int()
    let curr = s.code_unit_at(i).to_int()
    if curr == prev + 1 {
      inc = inc + 1
    } else {
      inc = 1
    }
    if curr == prev - 1 {
      dec = dec + 1
    } else {
      dec = 1
    }
    if curr == prev {
      same = same + 1
    } else {
      same = 1
    }
    if inc >= min_run || dec >= min_run || same >= min_run {
      return true
    }
  }
  false
}

///|
/// Heuristic detector for dummy / template / placeholder secrets to suppress false positives.
pub fn is_likely_placeholder(s : String) -> Bool {
  let n = s.length()
  if n == 0 {
    return true
  }
  let lower = to_ascii_lower(s)
  // Suppress template / environment variable references (e.g. `${DB_PASSWORD}`, `{{TOKEN}}`, `<secret>`)
  if (s.has_prefix("${") && s.has_suffix("}")) ||
    (s.has_prefix("{{") && s.has_suffix("}}")) ||
    (s.has_prefix("<") && s.has_suffix(">")) {
    return true
  }
  // Exact-match trivial literal placeholder words without suppressing real passwords that happen to contain them
  if lower == "password" ||
    lower == "passwd" ||
    lower == "passphrase" ||
    lower == "secret" ||
    lower == "token" ||
    lower == "apikey" ||
    lower == "api_key" {
    return true
  }
  for tok in placeholder_tokens {
    if lower.contains(tok) {
      return true
    }
  }
  // Check for excessive single-character dominance (e.g. "sk-xxxxxxxxxxxx")
  let counts : Map[Int32, Int32] = Map([])
  let mut max_count = 0
  for i = 0; i < n; i = i + 1 {
    let cu = lower.code_unit_at(i).to_int()
    let next = match counts.get(cu) {
      Some(c) => c + 1
      None => 1
    }
    counts.set(cu, next)
    if next > max_count {
      max_count = next
    }
  }
  if n >= 8 && max_count * 10 >= n * 6 {
    return true
  }
  // Long monotonic sequence like "123456789" or "abcdefghij"
  if n >= 8 && has_long_monotonic_run(lower, 7) {
    return true
  }
  false
}

///|
/// Return true when `min_entropy <= 0.0` or `shannon_entropy(s) >= min_entropy`.
pub fn meets_threshold(s : String, min_entropy : Double) -> Bool {
  if min_entropy <= 0.0 {
    true
  } else {
    shannon_entropy(s) >= min_entropy
  }
}
