///|
priv struct PropRng {
  mut state : UInt32
}

///|
fn PropRng::new(seed : UInt32) -> PropRng {
  { state: if seed == 0U { 0x9e3779b9U } else { seed }, }
}

///|
fn PropRng::next_u32(self : PropRng) -> UInt32 {
  let mut x = self.state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.state = x
  x
}

///|
fn PropRng::next_int(self : PropRng, bound : Int32) -> Int32 {
  if bound <= 0 {
    return 0
  }
  (self.next_u32() % bound.reinterpret_as_uint()).reinterpret_as_int()
}

///|
fn prop_rand_str(
  rng : PropRng,
  alphabet : String,
  min_len : Int32,
  max_len : Int32,
) -> String {
  let span = max_len - min_len + 1
  let len = min_len + rng.next_int(span)
  let buf = StringBuilder()
  let alen = alphabet.length()
  for i = 0; i < len; i = i + 1 {
    let _ = i
    let idx = rng.next_int(alen)
    buf.write_view(alphabet[idx:idx + 1])
  }
  buf.to_string()
}

///|
fn prop_ascii_lower(cu : Int32) -> Int32 {
  if cu >= 65 && cu <= 90 {
    cu + 32
  } else {
    cu
  }
}

///|
fn prop_naive_find_all(
  patterns : Array[String],
  text : String,
  case_insensitive : Bool,
) -> Array[(Int32, Int32, Int32)] {
  let res : Array[(Int32, Int32, Int32)] = []
  let tlen = text.length()
  for end = 1; end <= tlen; end = end + 1 {
    for pid = 0; pid < patterns.length(); pid = pid + 1 {
      let pat = patterns[pid]
      let plen = pat.length()
      if plen == 0 || end < plen {
        continue
      }
      let start = end - plen
      let mut ok = true
      for k = 0; k < plen; k = k + 1 {
        let a = text.code_unit_at(start + k).to_int()
        let b = pat.code_unit_at(k).to_int()
        if case_insensitive {
          if prop_ascii_lower(a) != prop_ascii_lower(b) {
            ok = false
            break
          }
        } else if a != b {
          ok = false
          break
        }
      }
      if ok {
        res.push((pid, start, end))
      }
    }
  }
  res
}

///|
fn assert_ac_equiv_naive(
  patterns : Array[String],
  text : String,
  case_insensitive : Bool,
) -> Unit raise {
  let ac = @ac.Automaton::new(patterns, case_insensitive~)
  let got = ac.find_all(text)
  let expected = prop_naive_find_all(patterns, text, case_insensitive)
  assert_eq(got.length(), expected.length())
  for m in got {
    assert_true(expected.contains((m.pattern_id, m.start, m.end)))
  }
  assert_eq(ac.contains_any(text), expected.length() > 0)
  let ids = ac.find_matched_ids(text)
  for m in got {
    assert_true(ids.contains(m.pattern_id))
  }
}

///|
test "prop_ac: random small-alphabet dense overlap case-sensitive matches naive (30 trials)" {
  let rng = PropRng::new(0x10101U)
  for trial = 0; trial < 30; trial = trial + 1 {
    let _ = trial
    let pcount = 5 + rng.next_int(14)
    let patterns : Array[String] = []
    for k = 0; k < pcount; k = k + 1 {
      let _ = k
      patterns.push(prop_rand_str(rng, "abcd", 1, 6))
    }
    let text = prop_rand_str(rng, "abcd", 20, 120)
    assert_ac_equiv_naive(patterns, text, false)
  }
}

///|
test "prop_ac: random mixed-case ascii patterns case-insensitive matches naive (30 trials)" {
  let rng = PropRng::new(0x20202U)
  for trial = 0; trial < 30; trial = trial + 1 {
    let _ = trial
    let pcount = 4 + rng.next_int(12)
    let patterns : Array[String] = []
    for k = 0; k < pcount; k = k + 1 {
      let _ = k
      patterns.push(prop_rand_str(rng, "aAbBcC_-01", 2, 7))
    }
    let text = prop_rand_str(rng, "aAbBcC_-01xyXY ", 30, 140)
    assert_ac_equiv_naive(patterns, text, true)
  }
}

///|
test "prop_ac: binary alphabet worst-case failure chain equivalence" {
  let rng = PropRng::new(0x30303U)
  let patterns = [
    "0", "1", "00", "01", "10", "11", "010", "101", "0101", "00110", "110011", "0101010",
  ]
  for trial = 0; trial < 25; trial = trial + 1 {
    let _ = trial
    let text = prop_rand_str(rng, "01", 40, 180)
    assert_ac_equiv_naive(patterns, text, false)
  }
}

///|
test "prop_ac: strict prefix chain of length 1..12 matches every prefix on exact input" {
  let full = "ABCDEFGHIJKL"
  let patterns : Array[String] = []
  for len = 1; len <= full.length(); len = len + 1 {
    patterns.push(full[0:len].to_owned())
  }
  assert_ac_equiv_naive(patterns, "xx" + full + "yy" + full.to_lower(), true)
  assert_ac_equiv_naive(patterns, "xx" + full + "yy" + full.to_lower(), false)
}

///|
test "prop_ac: duplicate patterns in dictionary each report their own pattern_id" {
  let patterns = ["sk-", "AKIA", "sk-", "ghp_", "AKIA", "sk-"]
  let text = "key=sk-123 aws=akia999 gh=GHP_abc"
  assert_ac_equiv_naive(patterns, text, true)
  assert_ac_equiv_naive(patterns, text, false)
}

///|
test "prop_ac: empty strings interleaved in pattern array never produce spurious matches" {
  let patterns = ["", "alpha", "", "beta", "", "", "alpha"]
  let text = "pre-alpha-mid-BETA-post"
  assert_ac_equiv_naive(patterns, text, true)
  assert_ac_equiv_naive(patterns, text, false)
}

///|
test "prop_ac: long 8KB random log with injected secret prefixes finds all exact positions" {
  let rng = PropRng::new(0x40404U)
  let keywords = ["AKIA", "ghp_", "sk-proj-", "AIza", "PRIVATE KEY", "xoxb-"]
  let ac = @ac.Automaton::new(keywords, case_insensitive=true)
  let buf = StringBuilder()
  let mut injected = 0
  for chunk = 0; chunk < 64; chunk = chunk + 1 {
    buf.write_string(prop_rand_str(rng, "mnopqrstuv0123456789 \n", 100, 140))
    if chunk % 5 == 0 {
      buf.write_string(keywords[chunk % keywords.length()])
      injected = injected + 1
    }
  }
  let text = buf.to_string()
  let matches = ac.find_all(text)
  assert_eq(matches.length(), injected)
  for m in matches {
    let kw = keywords[m.pattern_id]
    assert_eq(m.end - m.start, kw.length())
  }
}

///|
test "prop_ac: unicode CJK + Emoji + ASCII hybrid patterns match naive exactly" {
  let patterns = ["密钥", "令牌", "AKIA", "🚀", "sk-proj-", "口令="]
  let texts = [
    "普通日志🚀包含密钥和AKIA1234以及SK-PROJ-999与口令=abc", "🔥令牌🚀密钥🔥口令=akia",
    "no-match-中文-🔥-text",
  ]
  for t in texts {
    assert_ac_equiv_naive(patterns, t, true)
    assert_ac_equiv_naive(patterns, t, false)
  }
}

///|
test "prop_ac: punctuation and control bytes (tabs/newlines/braces) transition cleanly" {
  let rng = PropRng::new(0x50505U)
  let patterns = ["\nkey=", "{{secret}}", "a\tb", "://", "-----BEGIN"]
  let ac = @ac.Automaton::new(patterns, case_insensitive=false)
  for trial = 0; trial < 15; trial = trial + 1 {
    let _ = trial
    let mut text = prop_rand_str(rng, "abk{}:/-\t\n ", 60, 120)
    text = text + "\nkey=1 {{secret}} a\tb :// -----BEGIN"
    assert_ac_equiv_naive(patterns, text, false)
    assert_true(ac.find_matched_ids(text).length() == patterns.length())
  }
}

///|
test "prop_ac: single-character patterns match every occurrence across random text" {
  let rng = PropRng::new(0x60606U)
  let patterns = ["a", "Z", "_", "-"]
  for trial = 0; trial < 15; trial = trial + 1 {
    let _ = trial
    let text = prop_rand_str(rng, "aAzZ_-0123", 40, 100)
    assert_ac_equiv_naive(patterns, text, true)
    assert_ac_equiv_naive(patterns, text, false)
  }
}

///|
test "prop_ac: pattern longer than haystack returns empty without out-of-bounds" {
  let patterns = ["this-is-a-very-long-pattern-exceeding-haystack-length"]
  assert_ac_equiv_naive(patterns, "short", true)
  assert_ac_equiv_naive(patterns, "", true)
}

///|
test "prop_ac: find_matched_ids deduplicates repeated hits while preserving order" {
  let patterns = ["ghp_", "AKIA", "sk-"]
  let ac = @ac.Automaton::new(patterns, case_insensitive=true)
  let ids = ac.find_matched_ids("sk-1 sk-2 AKIA1 ghp_1 AKIA2 sk-3 ghp_2")
  assert_eq(ids, [2, 1, 0])
}
