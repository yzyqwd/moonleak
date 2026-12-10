///|
test "classic aho-corasick overlapping patterns" {
  let ac = @ac.Automaton::new(
    ["he", "she", "his", "hers"],
    case_insensitive=false,
  )
  let matches = ac.find_all("ushers")
  assert_eq(matches.length(), 3)
  assert_eq(matches[0], { pattern_id: 1, start: 1, end: 4, })
  assert_eq(matches[1], { pattern_id: 0, start: 2, end: 4, })
  assert_eq(matches[2], { pattern_id: 3, start: 2, end: 6, })
}

///|
test "case insensitive keyword prefiltering" {
  let ac = @ac.Automaton::new(
    ["AKIA", "ghp_", "sk-proj-"],
    case_insensitive=true,
  )
  assert_true(ac.contains_any("token = akia1234567890"))
  assert_true(ac.contains_any("GHP_abcdefgh"))
  assert_false(ac.contains_any("ordinary log message with no secrets"))
  let ids = ac.find_matched_ids("prefix SK-PROJ-abc and akia999 and ghp_xyz")
  assert_eq(ids, [2, 0, 1])
}

///|
test "case sensitive mode distinguishes case" {
  let ac = @ac.Automaton::new(["AKIA"], case_insensitive=false)
  assert_false(ac.contains_any("akia123456"))
  assert_true(ac.contains_any("AKIA123456"))
}

///|
test "empty patterns and empty text are handled safely" {
  let empty_ac = @ac.Automaton::new([])
  assert_eq(empty_ac.pattern_count(), 0)
  assert_eq(empty_ac.state_count(), 1)
  assert_false(empty_ac.contains_any("hello"))
  assert_eq(empty_ac.find_all("hello").length(), 0)

  let mixed_ac = @ac.Automaton::new(["", "sk-", ""])
  assert_eq(mixed_ac.pattern_count(), 3)
  let ids = mixed_ac.find_matched_ids("key=sk-123")
  assert_eq(ids, [1])
  assert_eq(mixed_ac.find_all("").length(), 0)
}

///|
test "nested prefix patterns all report matches" {
  let ac = @ac.Automaton::new(["sk-", "sk-proj-", "proj"])
  let matches = ac.find_all("sk-proj-1234")
  assert_eq(matches.length(), 3)
  assert_eq(matches[0], { pattern_id: 0, start: 0, end: 3, })
  assert_eq(matches[1], { pattern_id: 2, start: 3, end: 7, })
  assert_eq(matches[2], { pattern_id: 1, start: 0, end: 8, })
}

///|
test "unicode text with embedded ascii keywords" {
  let ac = @ac.Automaton::new(["BEGIN PRIVATE KEY", "sk-"])
  let text = "配置日志：包含 sk-live123 和 -----BEGIN PRIVATE KEY-----"
  let ids = ac.find_matched_ids(text)
  assert_eq(ids, [1, 0])
}

///|
fn naive_find_all(
  patterns : Array[String],
  text : String,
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
        if text.code_unit_at(start + k) != pat.code_unit_at(k) {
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
test "equivalence with naive matcher on dense overlapping text" {
  let patterns = ["a", "aa", "aaa", "ab", "ba", "aba", "bab", "ababa"]
  let texts = [
    "abababaaababa", "aaaaaa", "xyzababa123bab", "b", "ab", "babababab",
  ]
  let ac = @ac.Automaton::new(patterns, case_insensitive=false)
  for t in texts {
    let ac_matches = ac.find_all(t)
    let naive_matches = naive_find_all(patterns, t)
    assert_eq(ac_matches.length(), naive_matches.length())
    for m in ac_matches {
      let tuple = (m.pattern_id, m.start, m.end)
      assert_true(naive_matches.contains(tuple))
    }
  }
}

///|
test "flat ascii dfa matches case-insensitively across mixed case and punctuation" {
  let patterns = ["AKIA", "sk-proj-", "Bearer", "PRIVATE KEY-----"]
  let ac = @ac.Automaton::new(patterns, case_insensitive=true)
  let text = "auth: bEaReR xyz; aws=akia123; key=SK-PROJ-999; -----begin private key-----"
  let matches = ac.find_all(text)
  assert_eq(matches.length(), 4)
  assert_eq(matches[0].pattern_id, 2)
  assert_eq(matches[1].pattern_id, 0)
  assert_eq(matches[2].pattern_id, 1)
  assert_eq(matches[3].pattern_id, 3)
}

///|
test "non-ascii unicode keywords coexist with ascii keywords" {
  let patterns = ["密钥", "凭证=", "sk-"]
  let ac = @ac.Automaton::new(patterns, case_insensitive=true)
  let text = "日志🚀：检测到密钥与凭证=SK-abc123🔥"
  let ids = ac.find_matched_ids(text)
  assert_eq(ids, [0, 1, 2])
  let matches = ac.find_all(text)
  assert_eq(matches.length(), 3)
}

///|
test "surrogate pair emojis never corrupt automaton state transitions" {
  let patterns = ["ghp_", "AIza"]
  let ac = @ac.Automaton::new(patterns, case_insensitive=true)
  let text = "🚀🔥👨‍👩‍👧‍👦 ghp_test123 🎉 AIzaXYZ"
  let matches = ac.find_all(text)
  assert_eq(matches.length(), 2)
  assert_eq(matches[0].pattern_id, 0)
  assert_eq(matches[1].pattern_id, 1)
  assert_eq(text[matches[0].start:matches[0].end].to_owned(), "ghp_")
  assert_eq(text[matches[1].start:matches[1].end].to_owned(), "AIza")
}
