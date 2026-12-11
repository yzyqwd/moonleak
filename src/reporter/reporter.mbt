///|
/// Supported report serialization formats.
#derive(Eq, Debug)
pub(all) enum ReportFormat {
  Text
  Json
  Sarif
}

///|
fn round2_str(v : Double) -> String {
  let scaled = (v * 100.0 + 0.5).to_int()
  let whole = scaled / 100
  let frac = scaled % 100
  let frac_str = if frac < 10 {
    "0" + frac.to_string()
  } else {
    frac.to_string()
  }
  whole.to_string() + "." + frac_str
}

///|
fn severity_badge(sev : @rules.Severity, color : Bool) -> String {
  let label = match sev {
    Critical => "CRITICAL"
    High => "HIGH"
    Medium => "MEDIUM"
    Low => "LOW"
  }
  if !color {
    return "[" + label + "]"
  }
  match sev {
    Critical => "\u001b[1;31m[CRITICAL]\u001b[0m"
    High => "\u001b[31m[HIGH]\u001b[0m"
    Medium => "\u001b[33m[MEDIUM]\u001b[0m"
    Low => "\u001b[36m[LOW]\u001b[0m"
  }
}

///|
/// Format findings into a human-readable terminal report with masked secret previews.
pub fn format_text(
  findings : Array[@scanner.Finding],
  color~ : Bool = false,
) -> String {
  let buf = StringBuilder()
  if findings.length() == 0 {
    buf.write_string("MoonLeak: no secrets or sensitive findings detected.\n")
    return buf.to_string()
  }
  buf.write_string(
    "MoonLeak found " + findings.length().to_string() + " finding(s):\n",
  )
  for i = 0; i < findings.length(); i = i + 1 {
    let f = findings[i]
    let badge = severity_badge(f.severity, color)
    let masked = @vault.partial_mask(f.secret)
    buf.write_string("\n")
    buf.write_string(
      (i + 1).to_string() + ". " + badge + " " + f.rule_id + "\n",
    )
    buf.write_string(
      "   Location : " +
      f.file +
      ":" +
      f.line.to_string() +
      ":" +
      f.column.to_string() +
      "\n",
    )
    buf.write_string("   Rule     : " + f.description + "\n")
    let enc_tag = match f.encoding {
      Plain => ""
      Base64 => " [base64]"
      UrlEncoded => " [url-encoded]"
    }
    let ver_tag = match f.verification {
      Unchecked => ""
      ValidStructure => " [verified]"
      InvalidChecksum => " [checksum-mismatch]"
    }
    buf.write_string(
      "   Secret   : " +
      masked +
      " (entropy=" +
      round2_str(f.entropy) +
      ")" +
      enc_tag +
      ver_tag +
      "\n",
    )
    buf.write_string("   ID       : " + f.fingerprint + "\n")
  }
  buf.to_string()
}

///|
/// Format findings into a structured JSON report.
/// By default secrets are partially masked (`redact_secret = true`).
pub fn format_json(
  findings : Array[@scanner.Finding],
  redact_secret~ : Bool = true,
) -> String {
  let mut critical = 0
  let mut high = 0
  let mut medium = 0
  let mut low = 0
  let items : Array[Json] = []
  for f in findings {
    match f.severity {
      Critical => critical = critical + 1
      High => high = high + 1
      Medium => medium = medium + 1
      Low => low = low + 1
    }
    let obj : Map[String, Json] = Map([])
    obj.set("rule_id", Json::string(f.rule_id))
    obj.set("description", Json::string(f.description))
    obj.set("severity", Json::string(f.severity.as_str()))
    obj.set("category", Json::string(f.category.as_str()))
    obj.set("file", Json::string(f.file))
    obj.set("line", Json::number(f.line.to_double()))
    obj.set("column", Json::number(f.column.to_double()))
    obj.set("end_line", Json::number(f.end_line.to_double()))
    obj.set("end_column", Json::number(f.end_column.to_double()))
    obj.set("entropy", Json::number(f.entropy))
    obj.set("encoding", Json::string(f.encoding.as_str()))
    obj.set("verification", Json::string(f.verification.as_str()))
    obj.set("fingerprint", Json::string(f.fingerprint))
    let preview = if redact_secret {
      @vault.partial_mask(f.secret)
    } else {
      f.secret
    }
    obj.set("secret", Json::string(preview))
    items.push(Json::object(obj))
  }
  let summary : Map[String, Json] = Map([])
  summary.set("total", Json::number(findings.length().to_double()))
  summary.set("critical", Json::number(critical.to_double()))
  summary.set("high", Json::number(high.to_double()))
  summary.set("medium", Json::number(medium.to_double()))
  summary.set("low", Json::number(low.to_double()))

  let root : Map[String, Json] = Map([])
  root.set("tool", Json::string("moonleak"))
  root.set("version", Json::string("0.1.0"))
  root.set("summary", Json::object(summary))
  root.set("findings", Json::array(items))
  Json::object(root).stringify(indent=2)
}

///|
/// Normalize a local file path to a relative POSIX URI suitable for SARIF 2.1.0
/// `artifactLocation.uri` (converts `\` to `/` and strips leading `./`).
fn normalize_sarif_uri(path : String) -> String {
  let buf = StringBuilder()
  for ch in path {
    if ch == '\\' {
      buf.write_char('/')
    } else {
      buf.write_char(ch)
    }
  }
  let mut s = buf.to_string()
  while s.has_prefix("./") {
    s = s[2:].to_owned()
  }
  s
}

///|
fn build_sarif_rule_json(
  id : String,
  description : String,
  severity : @rules.Severity,
  category : @rules.RuleCategory,
) -> Json {
  let short_desc : Map[String, Json] = Map([])
  short_desc.set("text", Json::string(description))
  let default_cfg : Map[String, Json] = Map([])
  default_cfg.set("level", Json::string(severity.sarif_level()))
  let props : Map[String, Json] = Map([])
  props.set("category", Json::string(category.as_str()))
  props.set("severity", Json::string(severity.as_str()))
  let rule_obj : Map[String, Json] = Map([])
  rule_obj.set("id", Json::string(id))
  rule_obj.set("name", Json::string(id))
  rule_obj.set("shortDescription", Json::object(short_desc))
  rule_obj.set("defaultConfiguration", Json::object(default_cfg))
  rule_obj.set("properties", Json::object(props))
  Json::object(rule_obj)
}

///|
/// Format findings into an OASIS SARIF 2.1.0 JSON report compatible with
/// GitHub Code Scanning and CI security gates.
pub fn format_sarif(
  findings : Array[@scanner.Finding],
  ruleset~ : @rules.CompiledRuleset? = None,
) -> String {
  let sarif_rules : Array[Json] = []
  let seen_rule_ids : Map[String, Bool] = Map([])
  match ruleset {
    Some(rs) =>
      for r in rs.rules {
        if !seen_rule_ids.contains(r.def.id) {
          seen_rule_ids.set(r.def.id, true)
          sarif_rules.push(
            build_sarif_rule_json(
              r.def.id,
              r.def.description,
              r.def.severity,
              r.def.category,
            ),
          )
        }
      }
    None =>
      for f in findings {
        if !seen_rule_ids.contains(f.rule_id) {
          seen_rule_ids.set(f.rule_id, true)
          sarif_rules.push(
            build_sarif_rule_json(
              f.rule_id,
              f.description,
              f.severity,
              f.category,
            ),
          )
        }
      }
  }
  let results : Array[Json] = []
  for f in findings {
    let masked = @vault.partial_mask(f.secret)
    let msg : Map[String, Json] = Map([])
    msg.set(
      "text",
      Json::string(
        f.description + " detected (" + masked + ", rule: " + f.rule_id + ")",
      ),
    )
    let artifact : Map[String, Json] = Map([])
    artifact.set("uri", Json::string(normalize_sarif_uri(f.file)))
    let start_line = if f.line < 1 { 1 } else { f.line }
    let start_col = if f.column < 1 { 1 } else { f.column }
    let end_line = if f.end_line < start_line { start_line } else { f.end_line }
    let region : Map[String, Json] = Map([])
    region.set("startLine", Json::number(start_line.to_double()))
    region.set("startColumn", Json::number(start_col.to_double()))
    region.set("endLine", Json::number(end_line.to_double()))
    if end_line > start_line || f.end_column > start_col {
      let end_col = if f.end_column < 1 { 1 } else { f.end_column }
      region.set("endColumn", Json::number(end_col.to_double()))
    }
    let phys : Map[String, Json] = Map([])
    phys.set("artifactLocation", Json::object(artifact))
    phys.set("region", Json::object(region))
    let loc : Map[String, Json] = Map([])
    loc.set("physicalLocation", Json::object(phys))
    let fingerprints : Map[String, Json] = Map([])
    fingerprints.set("primaryLocationLineHash", Json::string(f.fingerprint))
    let props : Map[String, Json] = Map([])
    props.set("entropy", Json::number(f.entropy))
    props.set("encoding", Json::string(f.encoding.as_str()))
    props.set("verification", Json::string(f.verification.as_str()))
    props.set("category", Json::string(f.category.as_str()))
    props.set("severity", Json::string(f.severity.as_str()))
    props.set("maskedSecret", Json::string(masked))

    let res_obj : Map[String, Json] = Map([])
    res_obj.set("ruleId", Json::string(f.rule_id))
    res_obj.set("level", Json::string(f.severity.sarif_level()))
    res_obj.set("message", Json::object(msg))
    res_obj.set("locations", Json::array([Json::object(loc)]))
    res_obj.set("partialFingerprints", Json::object(fingerprints))
    res_obj.set("properties", Json::object(props))
    results.push(Json::object(res_obj))
  }
  let driver : Map[String, Json] = Map([])
  driver.set("name", Json::string("MoonLeak"))
  driver.set("version", Json::string("0.1.0"))
  driver.set(
    "informationUri",
    Json::string("https://github.com/yzyqwd/moonleak"),
  )
  driver.set("rules", Json::array(sarif_rules))
  let tool : Map[String, Json] = Map([])
  tool.set("driver", Json::object(driver))
  let run : Map[String, Json] = Map([])
  run.set("tool", Json::object(tool))
  run.set("results", Json::array(results))

  let root : Map[String, Json] = Map([])
  root.set(
    "$schema",
    Json::string("https://json.schemastore.org/sarif-2.1.0.json"),
  )
  root.set("version", Json::string("2.1.0"))
  root.set("runs", Json::array([Json::object(run)]))
  Json::object(root).stringify(indent=2)
}

///|
/// Unified entry point for formatting findings into Text, JSON, or SARIF 2.1.0.
pub fn format_report(
  findings : Array[@scanner.Finding],
  format : ReportFormat,
  color~ : Bool = false,
  redact_secret~ : Bool = true,
  ruleset~ : @rules.CompiledRuleset? = None,
) -> String {
  match format {
    Text => format_text(findings, color~)
    Json => format_json(findings, redact_secret~)
    Sarif => format_sarif(findings, ruleset~)
  }
}
