///|
/// Split `text` into lines while preserving exact line endings (`\n` / `\r\n`).
pub fn split_lines_keepends(text : String) -> Array[String] {
  let lines : Array[String] = []
  let n = text.length()
  if n == 0 {
    return lines
  }
  let mut start = 0
  for i = 0; i < n; i = i + 1 {
    if text.code_unit_at(i).to_int() == 10 {
      lines.push(text[start:i + 1].to_owned())
      start = i + 1
    }
  }
  if start < n {
    lines.push(text[start:n].to_owned())
  }
  lines
}

///|
fn join_lines(lines : Array[String]) -> String {
  let buf = StringBuilder()
  for ln in lines {
    buf.write_string(ln)
  }
  buf.to_string()
}

///|
/// Classic Zeller `ddmin` (Delta Debugging) over a sequence of lines/records,
/// finishing with an explicit 1-minimality sweep (including testing deletion to 0 lines).
pub fn ddmin_lines(
  lines : Array[String],
  fails : (Array[String]) -> Bool,
) -> Array[String] {
  if lines.length() == 0 {
    return []
  }
  // Memoize candidate evaluations within this single ddmin search to avoid
  // redundant external process launches (e.g. complements at n=2 or final 1-min sweep).
  let memo : Map[String, Bool] = Map([])
  let test_cand = fn(cand : Array[String]) -> Bool {
    let key = join_lines(cand)
    match memo.get(key) {
      Some(cached) => cached
      None => {
        let res = fails(cand)
        memo.set(key, res)
        res
      }
    }
  }
  // Check empty subset (0 lines) up front so 1-line inputs are genuinely 1-minimal
  if test_cand([]) {
    return []
  }
  if lines.length() == 1 {
    return lines.copy()
  }
  let mut current = lines.copy()
  let mut n = 2
  while current.length() >= 2 {
    let total = current.length()
    let chunk_size = if total / n < 1 { 1 } else { total / n }
    let chunks : Array[Array[String]] = []
    let mut pos = 0
    while pos < total {
      let end = if pos + chunk_size < total { pos + chunk_size } else { total }
      let ch : Array[String] = []
      for k = pos; k < end; k = k + 1 {
        ch.push(current[k])
      }
      chunks.push(ch)
      pos = end
    }
    let mut reduced = false
    // 1. Try keeping a single chunk
    for ch in chunks {
      if ch.length() < total && test_cand(ch) {
        current = ch
        n = 2
        reduced = true
        break
      }
    }
    if reduced {
      continue
    }
    // 2. Try removing one chunk (complement)
    for skip = 0; skip < chunks.length(); skip = skip + 1 {
      let comp : Array[String] = []
      for j = 0; j < chunks.length(); j = j + 1 {
        if j != skip {
          for item in chunks[j] {
            comp.push(item)
          }
        }
      }
      if comp.length() > 0 && comp.length() < total && test_cand(comp) {
        current = comp
        n = if n - 1 > 2 { n - 1 } else { 2 }
        reduced = true
        break
      }
    }
    if reduced {
      continue
    }
    if n >= total {
      break
    }
    n = if n * 2 < total { n * 2 } else { total }
  }
  // Final fixed-point 1-minimality pass (re-sweeps if any removal unlocks another)
  let mut changed = true
  while changed && current.length() > 0 {
    changed = false
    let mut idx = 0
    while idx < current.length() {
      let cand : Array[String] = []
      for j = 0; j < current.length(); j = j + 1 {
        if j != idx {
          cand.push(current[j])
        }
      }
      if test_cand(cand) {
        current = cand
        changed = true
      } else {
        idx = idx + 1
      }
    }
  }
  current
}

///|
fn outcome_matches(
  res : OracleResult,
  expected_exit : Int32,
  expected_sig : String,
  require_nonzero : Bool,
  require_exact_exit : Bool,
) -> Bool {
  if require_nonzero && res.exit_code == 0 {
    return false
  }
  if require_exact_exit && res.exit_code != expected_exit {
    return false
  }
  match res.matched_signature {
    Some(sig) => sig == expected_sig
    None => false
  }
}

///|
fn remove_relation(
  rels : Array[RelationKind],
  drop : RelationKind,
) -> Array[RelationKind] {
  let out : Array[RelationKind] = []
  for r in rels {
    if r != drop {
      out.push(r)
    }
  }
  out
}

///|
/// End-to-end fault-preserving privacy minimal reproduction pipeline:
/// 1. Determinism verification on original input (rejects flaky or non-failing oracles).
/// 2. Empty-input sanity check (rejects oracles that fail identically on empty input `""`).
/// 3. Sensitive value discovery via `pii_scanner` + optional `sensitive_fields`.
/// 4. Structured `ddmin` reduction to 1-minimal failing record subset.
/// 5. Lattice-based minimal relation-preserving synthesis with fixed-point relation minimization.
/// 6. Post-synthesis `ddmin` sweep so synthetic changes never leave newly redundant lines.
/// 7. Two-layer zero-residual privacy audit (`cred_scanner` + original token/+tag/domain audit).
/// 8. Determinism replay & strict 1-minimality verification (including 1-line -> 0-line check).
pub fn minimize_and_reproduce(
  orig_text : String,
  pii_scanner : @scanner.Scanner,
  cred_scanner : @scanner.Scanner,
  oracle : (String) -> OracleResult,
  options~ : ReproOptions = ReproOptions::default(),
) -> ReproReport {
  let orig_lines_arr = split_lines_keepends(orig_text)
  let orig_line_cnt = orig_lines_arr.length()
  let orig_digest = @sourcemap.document_digest(orig_text)
  let mut calls = 0

  let invoke = fn(candidate : String) -> OracleResult {
    calls = calls + 1
    oracle(candidate)
  }

  let runs = if options.determinism_runs < 2 {
    2
  } else {
    options.determinism_runs
  }
  let first = invoke(orig_text)
  let exp_exit = first.exit_code
  let exp_sig = match first.matched_signature {
    Some(s) if !options.require_nonzero_exit || exp_exit != 0 => s
    _ =>
      return {
        status: RejectedNotFailing,
        orig_lines: orig_line_cnt,
        reduced_lines: orig_line_cnt,
        orig_digest,
        repro_digest: "",
        expected_exit_code: exp_exit,
        expected_signature: "",
        signature_mode: options.signature_mode,
        relations_kept: [],
        oracle_calls: calls,
        is_1_minimal: false,
        repro_text: "",
        detail: "original input did not match failure signature (exit=" +
        exp_exit.to_string() +
        ")",
      }
  }
  for r = 1; r < runs; r = r + 1 {
    let _ = r
    let next = invoke(orig_text)
    if next.exit_code != exp_exit ||
      next.matched_signature != first.matched_signature {
      return {
        status: RejectedFlaky,
        orig_lines: orig_line_cnt,
        reduced_lines: orig_line_cnt,
        orig_digest,
        repro_digest: "",
        expected_exit_code: exp_exit,
        expected_signature: exp_sig,
        signature_mode: options.signature_mode,
        relations_kept: [],
        oracle_calls: calls,
        is_1_minimal: false,
        repro_text: "",
        detail: "flaky oracle detected across repeated runs on original input",
      }
    }
  }

  let matches = fn(res : OracleResult) -> Bool {
    outcome_matches(
      res,
      exp_exit,
      exp_sig,
      options.require_nonzero_exit,
      options.require_exact_exit_code,
    )
  }

  // Empty-input boundary check: if "" already triggers the exact same failure,
  // the failure is not driven by the input content (or the oracle itself is broken).
  if matches(invoke("")) {
    return {
      status: RejectedEmptyInputFails,
      orig_lines: orig_line_cnt,
      reduced_lines: 0,
      orig_digest,
      repro_digest: "",
      expected_exit_code: exp_exit,
      expected_signature: exp_sig,
      signature_mode: options.signature_mode,
      relations_kept: [],
      oracle_calls: calls,
      is_1_minimal: false,
      repro_text: "",
      detail: "empty input (\"\") already triggers the identical exit code & signature; refusing vacuous reproducer",
    }
  }

  // 1. Discover sensitive values
  let sensitive_vals = extract_sensitive_values(
    orig_text,
    pii_scanner,
    options.sensitive_fields,
  )

  // 2. Delta Debugging (ddmin) line/record reduction
  let reduced_arr = ddmin_lines(orig_lines_arr, fn(subset) {
    matches(invoke(join_lines(subset)))
  })
  if reduced_arr.length() == 0 {
    return {
      status: RejectedEmptyInputFails,
      orig_lines: orig_line_cnt,
      reduced_lines: 0,
      orig_digest,
      repro_digest: "",
      expected_exit_code: exp_exit,
      expected_signature: exp_sig,
      signature_mode: options.signature_mode,
      relations_kept: [],
      oracle_calls: calls,
      is_1_minimal: false,
      repro_text: "",
      detail: "ddmin reduced failing input to 0 lines; refusing vacuous reproducer",
    }
  }
  let reduced_text = join_lines(reduced_arr)

  // 3. Minimal relation-preserving synthesis
  let occ_spans = find_occurrence_spans(reduced_text, sensitive_vals)
  let occ_vals : Array[String] = []
  for sp in occ_spans {
    occ_vals.push(sp.2)
  }

  let try_rels = fn(rels : Array[RelationKind]) -> (Bool, String) {
    let reps = synthesize_replacements(occ_vals, rels)
    let syn_text = apply_occurrence_replacements(reduced_text, occ_spans, reps)
    let res = invoke(syn_text)
    (matches(res), syn_text)
  }

  let mut chosen_rels : Array[RelationKind]? = None
  let mut chosen_text = ""

  // Try empty relation set first (zero relational leakage)
  let (ok0, txt0) = try_rels([])
  if ok0 {
    chosen_rels = Some([])
    chosen_text = txt0
  } else {
    // Try single relations
    for rel in all_relations() {
      let (ok1, txt1) = try_rels([rel])
      if ok1 {
        chosen_rels = Some([rel])
        chosen_text = txt1
        break
      }
    }
  }

  // Fallback to full set + fixed-point relation minimization
  if chosen_rels is None {
    let all_r = all_relations()
    let (ok_all, txt_all) = try_rels(all_r)
    if !ok_all {
      return {
        status: RejectedUnreproducible,
        orig_lines: orig_line_cnt,
        reduced_lines: reduced_arr.length(),
        orig_digest,
        repro_digest: "",
        expected_exit_code: exp_exit,
        expected_signature: exp_sig,
        signature_mode: options.signature_mode,
        relations_kept: [],
        oracle_calls: calls,
        is_1_minimal: false,
        repro_text: "",
        detail: "cannot preserve exact exit code & failure signature under any supported relation set",
      }
    }
    let mut cur_rels = all_r
    let mut cur_txt = txt_all
    let mut dropped_any = true
    while dropped_any && cur_rels.length() > 1 {
      dropped_any = false
      let snapshot = cur_rels.copy()
      for rel in snapshot {
        let trial = remove_relation(cur_rels, rel)
        let (ok_t, txt_t) = try_rels(trial)
        if ok_t {
          cur_rels = trial
          cur_txt = txt_t
          dropped_any = true
        }
      }
    }
    chosen_rels = Some(cur_rels)
    chosen_text = cur_txt
  }

  let final_rels = match chosen_rels {
    Some(r) => r
    None => []
  }

  // 4. Post-synthesis ddmin sweep so synthetic replacements never leave newly redundant lines
  let post_lines = ddmin_lines(split_lines_keepends(chosen_text), fn(subset) {
    matches(invoke(join_lines(subset)))
  })
  if post_lines.length() == 0 {
    return {
      status: RejectedEmptyInputFails,
      orig_lines: orig_line_cnt,
      reduced_lines: 0,
      orig_digest,
      repro_digest: "",
      expected_exit_code: exp_exit,
      expected_signature: exp_sig,
      signature_mode: options.signature_mode,
      relations_kept: final_rels,
      oracle_calls: calls,
      is_1_minimal: false,
      repro_text: "",
      detail: "post-synthesis minimization reduced failing sample to empty input",
    }
  }
  chosen_text = join_lines(post_lines)

  // 5. Two-layer zero-residual privacy audit
  match audit_zero_residual(chosen_text, sensitive_vals, cred_scanner) {
    Err(msg) =>
      return {
        status: RejectedPrivacyResidual,
        orig_lines: orig_line_cnt,
        reduced_lines: post_lines.length(),
        orig_digest,
        repro_digest: "",
        expected_exit_code: exp_exit,
        expected_signature: exp_sig,
        signature_mode: options.signature_mode,
        relations_kept: final_rels,
        oracle_calls: calls,
        is_1_minimal: false,
        repro_text: "",
        detail: "privacy audit blocked export: " + msg,
      }
    Ok(_) => ()
  }

  // 6. Determinism replay & strict 1-minimality verification (including 1-line -> 0-line check)
  for r = 0; r < runs; r = r + 1 {
    let _ = r
    let rep_res = invoke(chosen_text)
    if !matches(rep_res) {
      return {
        status: RejectedFlaky,
        orig_lines: orig_line_cnt,
        reduced_lines: post_lines.length(),
        orig_digest,
        repro_digest: "",
        expected_exit_code: exp_exit,
        expected_signature: exp_sig,
        signature_mode: options.signature_mode,
        relations_kept: final_rels,
        oracle_calls: calls,
        is_1_minimal: false,
        repro_text: "",
        detail: "exported synthetic sample failed determinism replay check",
      }
    }
  }

  let exp_lines = split_lines_keepends(chosen_text)
  let mut is_min = true
  if options.check_1_minimal && exp_lines.length() >= 1 {
    for i = 0; i < exp_lines.length(); i = i + 1 {
      let sub : Array[String] = []
      for j = 0; j < exp_lines.length(); j = j + 1 {
        if j != i {
          sub.push(exp_lines[j])
        }
      }
      if matches(invoke(join_lines(sub))) {
        is_min = false
        break
      }
    }
  }

  {
    status: Reproduced,
    orig_lines: orig_line_cnt,
    reduced_lines: exp_lines.length(),
    orig_digest,
    repro_digest: @sourcemap.document_digest(chosen_text),
    expected_exit_code: exp_exit,
    expected_signature: exp_sig,
    signature_mode: options.signature_mode,
    relations_kept: final_rels,
    oracle_calls: calls,
    is_1_minimal: is_min,
    repro_text: chosen_text,
    detail: "minimal zero-residual sample verified deterministically",
  }
}
