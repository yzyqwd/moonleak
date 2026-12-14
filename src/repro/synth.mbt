///|
fn ascii_lower(s : String) -> String {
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
fn is_ascii_alpha(cp : Int32) -> Bool {
  (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122)
}

///|
fn is_ascii_upper(cp : Int32) -> Bool {
  cp >= 65 && cp <= 90
}

///|
fn is_ascii_digit(cp : Int32) -> Bool {
  cp >= 48 && cp <= 57
}

///|
fn looks_like_email(s : String) -> Bool {
  let n = s.length()
  if n < 6 {
    return false
  }
  let mut at_idx = -1
  for i = 0; i < n; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu == 64 {
      if at_idx >= 0 {
        return false
      }
      at_idx = i
    } else if !(is_ascii_alpha(cu) ||
      is_ascii_digit(cu) ||
      cu == 46 ||
      cu == 95 ||
      cu == 37 ||
      cu == 43 ||
      cu == 45) {
      return false
    }
  }
  if at_idx <= 0 || at_idx >= n - 4 {
    return false
  }
  let mut last_dot = -1
  for i = at_idx + 1; i < n; i = i + 1 {
    if s.code_unit_at(i).to_int() == 46 {
      last_dot = i
    }
  }
  last_dot > at_idx + 1 && n - last_dot >= 3
}

///|
fn looks_like_ipv4(s : String) -> Bool {
  let n = s.length()
  if n < 7 || n > 15 {
    return false
  }
  let mut dots = 0
  let mut part_len = 0
  let mut part_val = 0
  for i = 0; i < n; i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if cu == 46 {
      if part_len == 0 || part_val > 255 {
        return false
      }
      dots = dots + 1
      part_len = 0
      part_val = 0
    } else if is_ascii_digit(cu) {
      part_len = part_len + 1
      if part_len > 3 {
        return false
      }
      part_val = part_val * 10 + (cu - 48)
    } else {
      return false
    }
  }
  dots == 3 && part_len > 0 && part_val <= 255
}

///|
fn looks_like_api_token(s : String) -> Bool {
  s.has_prefix("sk-") ||
  s.has_prefix("sk_") ||
  s.has_prefix("AK" + "IA") ||
  s.has_prefix("AS" + "IA") ||
  s.has_prefix("gh" + "p_") ||
  s.has_prefix("gh" + "o_") ||
  s.has_prefix("xox" + "b-") ||
  s.has_prefix("AI" + "za") ||
  s.has_prefix("hf_") ||
  s.has_prefix("gsk_")
}

///|
fn split_email_parts(addr : String) -> (String, String, String) {
  let n = addr.length()
  let mut at_idx = -1
  for i = 0; i < n; i = i + 1 {
    if addr.code_unit_at(i).to_int() == 64 {
      at_idx = i
      break
    }
  }
  if at_idx <= 0 {
    return (addr, "", "")
  }
  let local_part = addr[0:at_idx].to_owned()
  let domain = addr[at_idx + 1:n].to_owned()
  let mut plus_idx = -1
  for i = 0; i < local_part.length(); i = i + 1 {
    if local_part.code_unit_at(i).to_int() == 43 {
      plus_idx = i
      break
    }
  }
  if plus_idx >= 0 {
    (
      local_part[0:plus_idx].to_owned(),
      local_part[plus_idx + 1:local_part.length()].to_owned(),
      domain,
    )
  } else {
    (local_part, "", domain)
  }
}

///|
fn has_non_bmp_char(s : String) -> Bool {
  for ch in s {
    if ch.to_int() > 0xFFFF {
      return true
    }
  }
  false
}

///|
fn has_non_ascii_bmp_char(s : String) -> Bool {
  for ch in s {
    let cp = ch.to_int()
    if cp >= 128 && cp <= 0xFFFF {
      return true
    }
  }
  false
}

///|
fn repeat_char(ch : Char, count : Int32) -> String {
  if count <= 0 {
    return ""
  }
  let buf = StringBuilder()
  for i = 0; i < count; i = i + 1 {
    let _ = i
    buf.write_char(ch)
  }
  buf.to_string()
}

///|
fn pad_or_trim_u16(s : String, target_len : Int32, filler : Char) -> String {
  let cur = s.length()
  if cur == target_len {
    return s
  }
  if cur < target_len {
    return s + repeat_char(filler, target_len - cur)
  }
  // Trim safely without splitting a UTF-16 surrogate pair
  let mut cut = target_len
  if cut > 0 && cut < cur {
    let prev = s.code_unit_at(cut - 1).to_int()
    if prev >= 0xD800 && prev <= 0xDBFF {
      cut = cut - 1
    }
  }
  if cut < 0 {
    return ""
  }
  s[0:cut].to_owned()
}

///|
fn apply_case_pattern(template : String, orig : String) -> String {
  let orig_len = orig.length()
  let buf = StringBuilder()
  for i = 0; i < template.length(); i = i + 1 {
    let cu = template.code_unit_at(i).to_int()
    if is_ascii_alpha(cu) {
      let ref_cu = if i < orig_len {
        orig.code_unit_at(i).to_int()
      } else if orig_len > 0 {
        orig.code_unit_at(orig_len - 1).to_int()
      } else {
        97
      }
      if is_ascii_upper(ref_cu) {
        let up = if cu >= 97 && cu <= 122 { cu - 32 } else { cu }
        buf.write_char(up.unsafe_to_char())
      } else {
        let lo = if cu >= 65 && cu <= 90 { cu + 32 } else { cu }
        buf.write_char(lo.unsafe_to_char())
      }
    } else {
      buf.write_char(cu.unsafe_to_char())
    }
  }
  buf.to_string()
}

///|
fn swap_first_alpha_case(s : String) -> String {
  let buf = StringBuilder()
  let mut swapped = false
  for i = 0; i < s.length(); i = i + 1 {
    let cu = s.code_unit_at(i).to_int()
    if !swapped && is_ascii_alpha(cu) {
      swapped = true
      if is_ascii_upper(cu) {
        buf.write_char((cu + 32).unsafe_to_char())
      } else {
        buf.write_char((cu - 32).unsafe_to_char())
      }
    } else {
      buf.write_char(cu.unsafe_to_char())
    }
  }
  buf.to_string()
}

///|
fn rel_enabled(rels : Array[RelationKind], target : RelationKind) -> Bool {
  for r in rels {
    if r == target {
      return true
    }
  }
  false
}

///|
/// Escape a string as it appears inside a JSON double-quoted string literal.
fn escape_json_inner(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    let cp = ch.to_int()
    if cp == 34 {
      buf.write_string("\\\"")
    } else if cp == 92 {
      buf.write_string("\\\\")
    } else if cp == 10 {
      buf.write_string("\\n")
    } else if cp == 13 {
      buf.write_string("\\r")
    } else if cp == 9 {
      buf.write_string("\\t")
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
fn collect_json_fields_from_value(
  val : Json,
  extra_fields : Array[String],
  add_val : (String) -> Unit,
) -> Unit {
  match val {
    Object(m) =>
      for k, v in m {
        let mut wanted = false
        for ef in extra_fields {
          if ef == k {
            wanted = true
            break
          }
        }
        if wanted {
          match v {
            String(s) => {
              add_val(s)
              let esc = escape_json_inner(s)
              if esc != s {
                add_val(esc)
              }
            }
            _ => ()
          }
        }
        collect_json_fields_from_value(v, extra_fields, add_val)
      }
    Array(items) =>
      for it in items {
        collect_json_fields_from_value(it, extra_fields, add_val)
      }
    _ => ()
  }
}

///|
/// Discover unique sensitive values in `text` using MoonLeak's built-in scanner
/// plus any explicitly declared JSON/JSONL field names.
pub fn extract_sensitive_values(
  text : String,
  scanner : @scanner.Scanner,
  extra_fields : Array[String],
) -> Array[String] {
  let found : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  let add_val = fn(v : String) {
    if v.length() > 0 && !seen.contains(v) {
      seen.set(v, true)
      found.push(v)
    }
  }
  let findings = scanner.scan(text, file="<repro>")
  let n = text.length()
  for f in findings {
    let s = f.start_offset
    let e = if f.end_offset > n { n } else { f.end_offset }
    if s >= 0 && e > s {
      add_val(text[s:e].to_owned())
    } else if f.secret.length() > 0 {
      add_val(f.secret)
    }
  }
  if extra_fields.length() > 0 {
    // Try parsing whole document as JSON first
    let whole_ok = try {
      let parsed = @json.parse(text[:])
      collect_json_fields_from_value(parsed, extra_fields, add_val)
      true
    } catch {
      _ => false
    }
    if !whole_ok {
      // Fall back to line-by-line JSONL parsing
      let mut line_start = 0
      for i = 0; i <= n; i = i + 1 {
        if i == n || text.code_unit_at(i).to_int() == 10 {
          let line = text[line_start:i].trim().to_owned()
          if line.has_prefix("{") {
            try {
              let parsed = @json.parse(line[:])
              collect_json_fields_from_value(parsed, extra_fields, add_val)
            } catch {
              _ => ()
            }
          }
          line_start = i + 1
        }
      }
    }
  }
  found
}

///|
fn matches_at(haystack : String, pos : Int32, needle : String) -> Bool {
  let nlen = needle.length()
  if pos + nlen > haystack.length() {
    return false
  }
  for j = 0; j < nlen; j = j + 1 {
    if haystack.code_unit_at(pos + j) != needle.code_unit_at(j) {
      return false
    }
  }
  true
}

///|
/// Find left-to-right non-overlapping occurrence spans `(start, end, matched_value)`
/// of all `sensitive_values` in `text` (longest match first at each position).
pub fn find_occurrence_spans(
  text : String,
  sensitive_values : Array[String],
) -> Array[(Int32, Int32, String)] {
  let spans : Array[(Int32, Int32, String)] = []
  if sensitive_values.length() == 0 || text.length() == 0 {
    return spans
  }
  let sorted = sensitive_values.copy()
  sorted.sort_by(fn(a, b) { b.length() - a.length() })
  let n = text.length()
  let mut i = 0
  while i < n {
    let mut matched = false
    for v in sorted {
      if v.length() > 0 && matches_at(text, i, v) {
        spans.push((i, i + v.length(), v))
        i = i + v.length()
        matched = true
        break
      }
    }
    if !matched {
      i = i + 1
    }
  }
  spans
}

///|
/// Apply occurrence replacements to `text`.
pub fn apply_occurrence_replacements(
  text : String,
  occ_spans : Array[(Int32, Int32, String)],
  replacements : Array[String],
) -> String {
  let out = StringBuilder()
  let mut cur = 0
  let count = if occ_spans.length() < replacements.length() {
    occ_spans.length()
  } else {
    replacements.length()
  }
  for idx = 0; idx < count; idx = idx + 1 {
    let (s, e, _) = occ_spans[idx]
    if s < cur {
      continue
    }
    if s > cur {
      out.write_view(text[cur:s])
    }
    out.write_string(replacements[idx])
    cur = e
  }
  if cur < text.length() {
    out.write_view(text[cur:text.length()])
  }
  out.to_string()
}

///|
/// Synthesize format-valid fake replacements for `occurrences` preserving ONLY
/// the relations enabled in `relations`.
pub fn synthesize_replacements(
  occurrences : Array[String],
  relations : Array[RelationKind],
) -> Array[String] {
  let exact_map : Map[String, String] = Map([])
  let case_group : Map[String, Int32] = Map([])
  let case_used : Map[String, Bool] = Map([])
  let tag_group : Map[String, Int32] = Map([])
  let tag_counter : Map[Int32, Int32] = Map([])
  let domain_group : Map[String, String] = Map([])

  let keep_exact = rel_enabled(relations, ExactEq)
  let keep_case = rel_enabled(relations, CaseEq)
  let keep_tag = rel_enabled(relations, PlusTagEq)
  let keep_domain = rel_enabled(relations, DomainEq)
  let keep_len = rel_enabled(relations, LengthProfile)
  let keep_char_class = rel_enabled(relations, CharClassProfile)

  let mut dom_seq = 0
  let mut seq = 0
  let results : Array[String] = []

  for orig in occurrences {
    seq = seq + 1
    if keep_exact {
      match exact_map.get(orig) {
        Some(prev) => {
          results.push(prev)
          continue
        }
        None => ()
      }
    }
    let syn = if looks_like_email(orig) {
      let (base_loc, tag_part, dom) = split_email_parts(orig)
      let low_base = ascii_lower(base_loc)
      let low_full = ascii_lower(orig)
      let low_dom = ascii_lower(dom)
      // Orthogonal local-part + domain synthesis:
      // - `keep_domain` groups all emails sharing `low_dom` onto `org<k>.invalid`.
      // - Without `keep_domain`, `CaseEq` / `PlusTagEq` share a synthetic domain ONLY
      //   within their own equivalence class (`low_full` / `low_base@low_dom`), never
      //   leaking that two unrelated users originally shared a corporate domain.
      let mut dom_scope_tag = ""
      let mut syn_local = if keep_case && keep_tag {
        let base_key = low_base + "@" + low_dom
        let gid = match tag_group.get(base_key) {
          Some(g) => g
          None => {
            let g = tag_group.length() + 1
            tag_group.set(base_key, g)
            tag_counter.set(g, 0)
            g
          }
        }
        dom_scope_tag = "ct" + gid.to_string() + ".invalid"
        let cand_base = "user" + gid.to_string()
        let mut styled_base = apply_case_pattern(cand_base, base_loc)
        let candidate = if tag_part.length() > 0 {
          let next_c = match tag_counter.get(gid) {
            Some(c) => c + 1
            None => 1
          }
          tag_counter.set(gid, next_c)
          styled_base + "+k" + next_c.to_string()
        } else {
          let used_key = gid.to_string() + ":" + styled_base
          if case_used.contains(used_key) && !exact_map.contains(orig) {
            styled_base = swap_first_alpha_case(styled_base)
          }
          styled_base
        }
        case_used.set(gid.to_string() + ":" + candidate, true)
        candidate
      } else if keep_case {
        let gid = match case_group.get(low_full) {
          Some(g) => g
          None => {
            let g = case_group.length() + 1
            case_group.set(low_full, g)
            g
          }
        }
        dom_scope_tag = "c" + gid.to_string() + ".invalid"
        let cand = "user" + gid.to_string()
        let mut styled = apply_case_pattern(cand, base_loc)
        let used_key = gid.to_string() + ":" + styled
        if case_used.contains(used_key) && !exact_map.contains(orig) {
          styled = swap_first_alpha_case(styled)
        }
        case_used.set(gid.to_string() + ":" + styled, true)
        styled
      } else if keep_tag {
        let base_key = low_base + "@" + low_dom
        let gid = match tag_group.get(base_key) {
          Some(g) => g
          None => {
            let g = tag_group.length() + 1
            tag_group.set(base_key, g)
            tag_counter.set(g, 0)
            g
          }
        }
        dom_scope_tag = "t" + gid.to_string() + ".invalid"
        if tag_part.length() > 0 {
          let next_c = match tag_counter.get(gid) {
            Some(c) => c + 1
            None => 1
          }
          tag_counter.set(gid, next_c)
          "u" + gid.to_string() + "+k" + next_c.to_string()
        } else {
          "u" + gid.to_string()
        }
      } else {
        dom_scope_tag = "d" + seq.to_string() + ".invalid"
        "u" + seq.to_string()
      }
      let syn_dom = if keep_domain {
        match domain_group.get(low_dom) {
          Some(d) => d
          None => {
            dom_seq = dom_seq + 1
            let d = "org" + dom_seq.to_string() + ".invalid"
            domain_group.set(low_dom, d)
            d
          }
        }
      } else {
        dom_scope_tag
      }
      if keep_len {
        let need_local = orig.length() - syn_dom.length() - 1
        if need_local >= 1 {
          if syn_local.length() < need_local {
            syn_local = syn_local +
              repeat_char('a', need_local - syn_local.length())
          } else if syn_local.length() > need_local {
            syn_local = syn_local[0:need_local].to_owned()
          }
          // Preserve distinct casing after truncation/padding when CaseEq is active
          if keep_case {
            let final_addr = syn_local + "@" + syn_dom
            let full_used_key = "len:" + final_addr
            if case_used.contains(full_used_key) && !exact_map.contains(orig) {
              syn_local = swap_first_alpha_case(syn_local)
            }
            case_used.set("len:" + syn_local + "@" + syn_dom, true)
          }
        }
      }
      syn_local + "@" + syn_dom
    } else if looks_like_ipv4(orig) {
      "192.0.2." + (seq % 250 + 1).to_string()
    } else if looks_like_api_token(orig) {
      let core = "tok_" + seq.to_string() + "_synthetic"
      if keep_len {
        pad_or_trim_u16(core, orig.length(), '9')
      } else {
        core
      }
    } else {
      let mut s = "val_" + seq.to_string()
      if keep_char_class {
        let mut pfx = ""
        if has_non_bmp_char(orig) {
          pfx = pfx + "\u{1F9EA}"
        }
        if has_non_ascii_bmp_char(orig) {
          pfx = pfx + "例"
        }
        if pfx.length() > 0 {
          s = pfx + "_" + s
        }
      }
      if keep_len {
        pad_or_trim_u16(s, orig.length(), 'z')
      } else {
        s
      }
    }
    if keep_exact {
      exact_map.set(orig, syn)
    }
    results.push(syn)
  }
  results
}

///|
/// Two-layer zero-residual privacy audit on an exported candidate sample:
/// 1. Verifies zero occurrences of original sensitive values, email local-parts (>=4 chars),
///    original domains (>=5 chars), or middle slices of long secrets (>=6 chars).
/// 2. Scans the candidate with MoonLeak's credential scanner (PII disabled) to verify
///    zero real provider credentials remain.
pub fn audit_zero_residual(
  exported_text : String,
  orig_sensitive : Array[String],
  cred_scanner : @scanner.Scanner,
) -> Result[Unit, String] {
  let low_exp = ascii_lower(exported_text)
  for orig in orig_sensitive {
    if orig.length() > 0 && exported_text.contains(orig) {
      return Err("exact original sensitive value leaked into export")
    }
    if looks_like_email(orig) {
      let (base_loc, tag_part, dom) = split_email_parts(orig)
      if base_loc.length() >= 4 && low_exp.contains(ascii_lower(base_loc)) {
        return Err("original email local-part leaked into export")
      }
      if tag_part.length() >= 4 && low_exp.contains(ascii_lower(tag_part)) {
        return Err("original email +tag leaked into export")
      }
      if dom.length() >= 5 && low_exp.contains(ascii_lower(dom)) {
        return Err("original email domain leaked into export")
      }
    } else if orig.length() >= 10 {
      let q1 = orig.length() / 4
      let q3 = orig.length() * 3 / 4
      if q3 - q1 >= 6 {
        let mid = orig[q1:q3].to_owned()
        if exported_text.contains(mid) {
          return Err("original secret substring leaked into export")
        }
      }
    }
  }
  let findings = cred_scanner.scan(exported_text, file="<repro-audit>")
  if findings.length() > 0 {
    return Err(
      "MoonLeak credential audit flagged rule `" + findings[0].rule_id + "`",
    )
  }
  Ok(())
}
