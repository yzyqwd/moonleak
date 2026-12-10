///|
/// A single keyword match returned by the Aho-Corasick automaton.
/// `start` and `end` are UTF-16 code unit offsets into the input string.
#derive(Eq, Debug)
pub(all) struct Match {
  pattern_id : Int32
  start : Int32
  end : Int32
}

///|
priv struct BuildNode {
  children : Map[Int32, Int32]
  mut fail : Int32
  outputs : Array[Int32]
}

///|
fn BuildNode::new() -> BuildNode {
  { children: Map([]), fail: 0, outputs: [], }
}

///|
/// Pure MoonBit Aho-Corasick multi-pattern string matching automaton.
/// Uses a precomputed flat ASCII-128 DFA transition table for O(1) per-character
/// transitions without hash lookups or failure-link loops, with a fallback map
/// for non-ASCII Unicode keywords.
pub struct Automaton {
  priv ascii_next : FixedArray[Int32]
  priv outputs : Array[Array[Int32]]
  priv non_ascii_children : Array[Map[Int32, Int32]]
  priv fail : FixedArray[Int32]
  priv has_non_ascii : Bool
  priv state_count : Int32
  priv pattern_lens : Array[Int32]
}

///|
fn normalize_code_unit(cu : Int32, case_insensitive : Bool) -> Int32 {
  if case_insensitive && cu >= 65 && cu <= 90 {
    cu + 32
  } else {
    cu
  }
}

///|
/// Build an Aho-Corasick automaton from `patterns`.
/// Empty patterns are skipped while preserving original `pattern_id` indices.
pub fn Automaton::new(
  patterns : Array[String],
  case_insensitive~ : Bool = true,
) -> Automaton {
  let nodes : Array[BuildNode] = [BuildNode::new()]
  let pattern_lens : Array[Int32] = []
  let mut has_non_ascii = false
  for id = 0; id < patterns.length(); id = id + 1 {
    let pat = patterns[id]
    let len = pat.length()
    pattern_lens.push(len)
    if len == 0 {
      continue
    }
    let mut state = 0
    for i = 0; i < len; i = i + 1 {
      let ch = normalize_code_unit(
        pat.code_unit_at(i).to_int(),
        case_insensitive,
      )
      if ch >= 128 {
        has_non_ascii = true
      }
      match nodes[state].children.get(ch) {
        Some(next_state) => state = next_state
        None => {
          let next_state = nodes.length()
          nodes.push(BuildNode::new())
          nodes[state].children.set(ch, next_state)
          state = next_state
        }
      }
    }
    nodes[state].outputs.push(id)
  }

  let state_count = nodes.length()
  let ascii_next : FixedArray[Int32] = FixedArray::make(state_count * 128, 0)
  let fail : FixedArray[Int32] = FixedArray::make(state_count, 0)
  let non_ascii_children : Array[Map[Int32, Int32]] = []
  if has_non_ascii {
    for s = 0; s < state_count; s = s + 1 {
      let _ = s
      non_ascii_children.push(Map([]))
    }
  }

  // BFS to compute failure links, dictionary suffix outputs, and flat ASCII DFA transitions
  let queue : Array[Int32] = []
  let mut head = 0
  nodes[0].children.each(fn(ch, child_state) {
    nodes[child_state].fail = 0
    fail[child_state] = 0
    if ch >= 0 && ch < 128 {
      ascii_next[ch] = child_state
      if case_insensitive && ch >= 97 && ch <= 122 {
        ascii_next[ch - 32] = child_state
      }
    } else if has_non_ascii {
      non_ascii_children[0].set(ch, child_state)
    }
    queue.push(child_state)
  })

  while head < queue.length() {
    let current = queue[head]
    head = head + 1
    let cur_fail = nodes[current].fail
    let cur_base = current * 128
    let fail_base = cur_fail * 128
    // Seed ASCII transitions from failure state so non-matching chars resolve in O(1)
    for c = 0; c < 128; c = c + 1 {
      ascii_next[cur_base + c] = ascii_next[fail_base + c]
    }
    nodes[current].children.each(fn(ch, child_state) {
      let mut f = cur_fail
      while f != 0 && !nodes[f].children.contains(ch) {
        f = nodes[f].fail
      }
      let next_fail = match nodes[f].children.get(ch) {
        Some(target) => target
        None => 0
      }
      nodes[child_state].fail = next_fail
      fail[child_state] = next_fail
      let fail_outputs = nodes[next_fail].outputs
      for j = 0; j < fail_outputs.length(); j = j + 1 {
        nodes[child_state].outputs.push(fail_outputs[j])
      }
      if ch >= 0 && ch < 128 {
        ascii_next[cur_base + ch] = child_state
        if case_insensitive && ch >= 97 && ch <= 122 {
          ascii_next[cur_base + (ch - 32)] = child_state
        }
      } else if has_non_ascii {
        non_ascii_children[current].set(ch, child_state)
      }
      queue.push(child_state)
    })
  }

  let outputs : Array[Array[Int32]] = []
  for s = 0; s < state_count; s = s + 1 {
    outputs.push(nodes[s].outputs)
  }
  {
    ascii_next,
    outputs,
    non_ascii_children,
    fail,
    has_non_ascii,
    state_count,
    pattern_lens,
  }
}

///|
/// Total number of patterns registered (including any empty placeholders).
pub fn Automaton::pattern_count(self : Automaton) -> Int32 {
  self.pattern_lens.length()
}

///|
/// Total number of trie states in the automaton.
pub fn Automaton::state_count(self : Automaton) -> Int32 {
  self.state_count
}

///|
fn Automaton::step_non_ascii(
  self : Automaton,
  state : Int32,
  ch : Int32,
) -> Int32 {
  if !self.has_non_ascii {
    return 0
  }
  let mut s = state
  while true {
    match self.non_ascii_children[s].get(ch) {
      Some(next) => return next
      None => {
        if s == 0 {
          return 0
        }
        s = self.fail[s]
      }
    }
  }
  0
}

///|
/// Find all occurrences (including overlapping patterns) in `text`.
pub fn Automaton::find_all(self : Automaton, text : String) -> Array[Match] {
  let matches : Array[Match] = []
  if self.state_count <= 1 || text.length() == 0 {
    return matches
  }
  let ascii_next = self.ascii_next
  let outputs = self.outputs
  let pattern_lens = self.pattern_lens
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let cu = text.code_unit_at(i).to_int()
    state = if cu < 128 {
      ascii_next[state * 128 + cu]
    } else {
      self.step_non_ascii(state, cu)
    }
    let outs = outputs[state]
    let olen = outs.length()
    if olen > 0 {
      let end = i + 1
      for j = 0; j < olen; j = j + 1 {
        let pid = outs[j]
        matches.push({ pattern_id: pid, start: end - pattern_lens[pid], end, })
      }
    }
  }
  matches
}

///|
/// Return unique matched pattern IDs in ascending order of first discovery.
/// Optimized for fast keyword pre-filtering before regex matching.
pub fn Automaton::find_matched_ids(
  self : Automaton,
  text : String,
) -> Array[Int32] {
  let matched : Array[Int32] = []
  if self.state_count <= 1 || text.length() == 0 {
    return matched
  }
  let seen : FixedArray[Bool] = FixedArray::make(
    self.pattern_lens.length(),
    false,
  )
  let ascii_next = self.ascii_next
  let outputs = self.outputs
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let cu = text.code_unit_at(i).to_int()
    state = if cu < 128 {
      ascii_next[state * 128 + cu]
    } else {
      self.step_non_ascii(state, cu)
    }
    let outs = outputs[state]
    let olen = outs.length()
    if olen > 0 {
      for j = 0; j < olen; j = j + 1 {
        let pid = outs[j]
        if !seen[pid] {
          seen[pid] = true
          matched.push(pid)
        }
      }
    }
  }
  matched
}

///|
/// Return true as soon as any pattern matches inside `text`.
pub fn Automaton::contains_any(self : Automaton, text : String) -> Bool {
  if self.state_count <= 1 || text.length() == 0 {
    return false
  }
  let ascii_next = self.ascii_next
  let outputs = self.outputs
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let cu = text.code_unit_at(i).to_int()
    state = if cu < 128 {
      ascii_next[state * 128 + cu]
    } else {
      self.step_non_ascii(state, cu)
    }
    if outputs[state].length() > 0 {
      return true
    }
  }
  false
}
