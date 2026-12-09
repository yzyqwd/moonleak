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
priv struct Node {
  children : Map[Int32, Int32]
  mut fail : Int32
  outputs : Array[Int32]
}

///|
fn Node::new() -> Node {
  { children: Map([]), fail: 0, outputs: [], }
}

///|
/// Pure MoonBit Aho-Corasick multi-pattern string matching automaton.
/// Supports O(n) scanning with optional ASCII case-insensitivity.
pub struct Automaton {
  priv nodes : Array[Node]
  priv pattern_lens : Array[Int32]
  priv case_insensitive : Bool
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
  let nodes : Array[Node] = [Node::new()]
  let pattern_lens : Array[Int32] = []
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
      match nodes[state].children.get(ch) {
        Some(next_state) => state = next_state
        None => {
          let next_state = nodes.length()
          nodes.push(Node::new())
          nodes[state].children.set(ch, next_state)
          state = next_state
        }
      }
    }
    nodes[state].outputs.push(id)
  }

  // BFS to build failure links and merge dictionary suffix outputs
  let queue : Array[Int32] = []
  let mut head = 0
  nodes[0].children.each(fn(_ch, child_state) {
    nodes[child_state].fail = 0
    queue.push(child_state)
  })
  while head < queue.length() {
    let current = queue[head]
    head = head + 1
    nodes[current].children.each(fn(ch, child_state) {
      let mut f = nodes[current].fail
      while f != 0 && !nodes[f].children.contains(ch) {
        f = nodes[f].fail
      }
      let next_fail = match nodes[f].children.get(ch) {
        Some(target) => target
        None => 0
      }
      nodes[child_state].fail = next_fail
      let fail_outputs = nodes[next_fail].outputs
      for j = 0; j < fail_outputs.length(); j = j + 1 {
        nodes[child_state].outputs.push(fail_outputs[j])
      }
      queue.push(child_state)
    })
  }
  { nodes, pattern_lens, case_insensitive, }
}

///|
/// Total number of patterns registered (including any empty placeholders).
pub fn Automaton::pattern_count(self : Automaton) -> Int32 {
  self.pattern_lens.length()
}

///|
/// Total number of trie states in the automaton.
pub fn Automaton::state_count(self : Automaton) -> Int32 {
  self.nodes.length()
}

///|
fn Automaton::step(self : Automaton, state : Int32, ch : Int32) -> Int32 {
  let mut s = state
  while s != 0 && !self.nodes[s].children.contains(ch) {
    s = self.nodes[s].fail
  }
  match self.nodes[s].children.get(ch) {
    Some(next) => next
    None => 0
  }
}

///|
/// Find all occurrences (including overlapping patterns) in `text`.
pub fn Automaton::find_all(self : Automaton, text : String) -> Array[Match] {
  let matches : Array[Match] = []
  if self.nodes.length() <= 1 || text.length() == 0 {
    return matches
  }
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let ch = normalize_code_unit(
      text.code_unit_at(i).to_int(),
      self.case_insensitive,
    )
    state = self.step(state, ch)
    let outs = self.nodes[state].outputs
    for j = 0; j < outs.length(); j = j + 1 {
      let pid = outs[j]
      let end = i + 1
      let start = end - self.pattern_lens[pid]
      matches.push({ pattern_id: pid, start, end, })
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
  if self.nodes.length() <= 1 || text.length() == 0 {
    return matched
  }
  let seen : FixedArray[Bool] = FixedArray::make(
    self.pattern_lens.length(),
    false,
  )
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let ch = normalize_code_unit(
      text.code_unit_at(i).to_int(),
      self.case_insensitive,
    )
    state = self.step(state, ch)
    let outs = self.nodes[state].outputs
    for j = 0; j < outs.length(); j = j + 1 {
      let pid = outs[j]
      if !seen[pid] {
        seen[pid] = true
        matched.push(pid)
      }
    }
  }
  matched
}

///|
/// Return true as soon as any pattern matches inside `text`.
pub fn Automaton::contains_any(self : Automaton, text : String) -> Bool {
  if self.nodes.length() <= 1 || text.length() == 0 {
    return false
  }
  let mut state = 0
  let n = text.length()
  for i = 0; i < n; i = i + 1 {
    let ch = normalize_code_unit(
      text.code_unit_at(i).to_int(),
      self.case_insensitive,
    )
    state = self.step(state, ch)
    if self.nodes[state].outputs.length() > 0 {
      return true
    }
  }
  false
}
