///|
/// Resolves a field name against a JSON event object.
/// Tries exact key lookup first (supporting flattened keys like `"event.code"`),
/// then falls back to nested dot-path traversal (`event` -> `code`).
fn resolve_field_json(event : Json, field : String) -> Json? {
  match event {
    Object(map) => {
      match map.get(field) {
        Some(v) => return Some(v)
        None => ()
      }
      if field.contains(".") {
        let parts = split_char(field, '.')
        let mut cur : Json = event
        for p in parts {
          match cur {
            Object(m) =>
              match m.get(p) {
                Some(next) => cur = next
                None => return None
              }
            _ => return None
          }
        }
        Some(cur)
      } else {
        None
      }
    }
    _ => None
  }
}

///|
fn json_to_text_opt(j : Json) -> String? {
  match j {
    String(s) => Some(s)
    Number(n, ..) => {
      let truncated = n.to_int64()
      if truncated.to_double() == n &&
        !n.is_nan() &&
        !n.is_inf() &&
        n >= -9007199254740992.0 &&
        n <= 9007199254740992.0 {
        Some(truncated.to_string())
      } else {
        Some(n.to_string())
      }
    }
    True => Some("true")
    False => Some("false")
    Null => None
    Array(_) | Object(_) => Some(j.stringify())
  }
}

///|
fn json_to_number_opt(j : Json) -> Double? {
  match j {
    Number(n, ..) => Some(n)
    String(s) => Some(@string.parse_double(s)) catch { _ => None }
    _ => None
  }
}

///|
fn sigma_to_number_opt(v : SigmaValue) -> Double? {
  match v {
    Int(i) => Some(i.to_double())
    Float(f) => Some(f)
    Str(s) => Some(@string.parse_double(s)) catch { _ => None }
    _ => None
  }
}

///|
/// Flattens a JSON value into scalar candidates for array-field matching.
fn flatten_json_candidates(j : Json) -> Array[Json] {
  match j {
    Array(items) => {
      let out : Array[Json] = []
      for item in items {
        out.push(item)
      }
      out
    }
    other => [other]
  }
}

///|
/// Collects all stringified leaf values from a JSON document for keyword searches.
fn collect_all_event_strings(j : Json, out : Array[String]) -> Unit {
  match j {
    String(s) => out.push(s)
    Number(n, ..) =>
      match json_to_text_opt(j) {
        Some(s) => out.push(s)
        None => {
          let _ = n
        }
      }
    True => out.push("true")
    False => out.push("false")
    Null => ()
    Array(items) =>
      for item in items {
        collect_all_event_strings(item, out)
      }
    Object(map) =>
      for _, v in map {
        collect_all_event_strings(v, out)
      }
  }
}

///|
fn match_single_value(
  expected : SigmaValue,
  candidate : Json,
  modifiers : Array[Modifier],
  placeholders : Map[String, Array[String]],
) -> (Bool, String?) raise SigmaError {
  // Exact null matching
  match expected {
    Null =>
      match candidate {
        Null => return (true, Some("null"))
        _ => return (false, None)
      }
    _ => ()
  }
  // Numeric comparison modifiers
  let cmp_mods : Array[Modifier] = []
  for m in modifiers {
    match m {
      Lt | Lte | Gt | Gte => cmp_mods.push(m)
      _ => ()
    }
  }
  if cmp_mods.length() > 0 {
    match (sigma_to_number_opt(expected), json_to_number_opt(candidate)) {
      (Some(exp_n), Some(cand_n)) => {
        for op in cmp_mods {
          if !compare_numeric(op, cand_n, exp_n) {
            return (false, None)
          }
        }
        return (true, json_to_text_opt(candidate))
      }
      _ => return (false, None)
    }
  }
  // CIDR modifier
  if has_modifier(modifiers, Cidr) {
    match (expected, json_to_text_opt(candidate)) {
      (Str(cidr), Some(ip_str)) =>
        if cidr_match(cidr, ip_str) {
          return (true, Some(ip_str))
        } else {
          return (false, None)
        }
      _ => return (false, None)
    }
  }
  // Regex modifier
  if has_modifier(modifiers, Re) {
    match (expected, json_to_text_opt(candidate)) {
      (Str(pattern), Some(text)) => {
        let ci = !has_modifier(modifiers, Cased)
        if regex_match(pattern, text, case_insensitive=ci) {
          return (true, Some(text))
        } else {
          return (false, None)
        }
      }
      _ => return (false, None)
    }
  }
  // Standard text/wildcard/encoding matching
  match json_to_text_opt(candidate) {
    Some(text) => {
      let pat = match expected {
        Str(s) => s
        Int(i) => i.to_string()
        Float(f) => f.to_string()
        Bool(b) => b.to_string()
        Null => ""
      }
      if match_text_with_modifiers(pat, text, modifiers, placeholders) {
        (true, Some(text))
      } else {
        (false, None)
      }
    }
    None => (false, None)
  }
}

///|
fn eval_field_matcher(
  fm : FieldMatcher,
  event : Json,
  placeholders : Map[String, Array[String]],
) -> FieldTrace raise SigmaError {
  let mod_labels = fm.modifiers.map(fn(m) { m.to_label() })
  let field_opt = resolve_field_json(event, fm.field)
  // Special handling for `|exists`
  if has_modifier(fm.modifiers, Exists) {
    let exists = match field_opt {
      Some(Null) | None => false
      Some(_) => true
    }
    let mut want = false
    for v in fm.values {
      match v {
        Bool(b) => want = b
        _ => raise ModifierError("'exists' modifier requires boolean value")
      }
    }
    let ok = exists == want
    return {
      field: fm.field,
      modifiers: mod_labels,
      matched: ok,
      matched_value: if ok {
        Some(exists.to_string())
      } else {
        None
      },
    }
  }
  let candidates : Array[Json] = match field_opt {
    Some(j) => flatten_json_candidates(j)
    None => {
      // Field absent: matches only if `null` is among expected values
      let mut has_null = false
      for v in fm.values {
        match v {
          Null => has_null = true
          _ => ()
        }
      }
      return {
        field: fm.field,
        modifiers: mod_labels,
        matched: has_null,
        matched_value: if has_null {
          Some("null")
        } else {
          None
        },
      }
    }
  }
  let require_all = has_modifier(fm.modifiers, All)
  if require_all {
    let mut last_matched : String? = None
    for exp_v in fm.values {
      let mut found = false
      for cand in candidates {
        let (ok, val_str) = match_single_value(
          exp_v,
          cand,
          fm.modifiers,
          placeholders,
        )
        if ok {
          found = true
          last_matched = val_str
          break
        }
      }
      if !found {
        return {
          field: fm.field,
          modifiers: mod_labels,
          matched: false,
          matched_value: None,
        }
      }
    }
    {
      field: fm.field,
      modifiers: mod_labels,
      matched: fm.values.length() > 0,
      matched_value: last_matched,
    }
  } else {
    for exp_v in fm.values {
      for cand in candidates {
        let (ok, val_str) = match_single_value(
          exp_v,
          cand,
          fm.modifiers,
          placeholders,
        )
        if ok {
          return {
            field: fm.field,
            modifiers: mod_labels,
            matched: true,
            matched_value: val_str,
          }
        }
      }
    }
    {
      field: fm.field,
      modifiers: mod_labels,
      matched: false,
      matched_value: None,
    }
  }
}

///|
fn eval_field_map(
  matchers : Array[FieldMatcher],
  event : Json,
  placeholders : Map[String, Array[String]],
) -> (Bool, Array[FieldTrace]) raise SigmaError {
  let traces : Array[FieldTrace] = []
  let mut all_ok = true
  for fm in matchers {
    let ft = eval_field_matcher(fm, event, placeholders)
    if !ft.matched {
      all_ok = false
    }
    traces.push(ft)
  }
  (all_ok, traces)
}

///|
fn eval_selection(
  name : String,
  sel : Selection,
  event : Json,
  placeholders : Map[String, Array[String]],
) -> SelectionTrace raise SigmaError {
  match sel {
    Keywords(values) => {
      let strings : Array[String] = []
      collect_all_event_strings(event, strings)
      for kv in values {
        let needle = kv.as_text()
        if needle.length() == 0 {
          continue
        }
        for s in strings {
          if wildcard_match("*" + needle + "*", s, false) {
            return {
              name,
              matched: true,
              fields: [
                {
                  field: "<keywords>",
                  modifiers: ["contains"],
                  matched: true,
                  matched_value: Some(needle),
                },
              ],
            }
          }
        }
      }
      {
        name,
        matched: false,
        fields: [
          {
            field: "<keywords>",
            modifiers: ["contains"],
            matched: false,
            matched_value: None,
          },
        ],
      }
    }
    Map(matchers) => {
      let (ok, fields) = eval_field_map(matchers, event, placeholders)
      { name, matched: ok, fields, }
    }
    MapList(groups) => {
      let mut any_ok = false
      let mut best_fields : Array[FieldTrace] = []
      for g in groups {
        let (ok, fields) = eval_field_map(g, event, placeholders)
        if ok && !any_ok {
          any_ok = true
          best_fields = fields
        } else if !any_ok && best_fields.length() == 0 {
          best_fields = fields
        }
      }
      { name, matched: any_ok, fields: best_fields, }
    }
  }
}

///|
/// Evaluates a `SigmaRule` against a JSON event and returns full match provenance.
pub fn evaluate_with_trace(
  rule : SigmaRule,
  event : Json,
  placeholders~ : Map[String, Array[String]] = Map([]),
) -> MatchResult raise SigmaError {
  let sel_results : Map[String, Bool] = Map([])
  let sel_order : Array[String] = []
  let sel_traces : Array[SelectionTrace] = []
  for pair in rule.selections {
    let st = eval_selection(pair.0, pair.1, event, placeholders)
    sel_results[pair.0] = st.matched
    sel_order.push(pair.0)
    sel_traces.push(st)
  }
  let mut matched = false
  for cond in rule.conditions {
    if eval_condition(cond, sel_results, sel_order) {
      matched = true
      break
    }
  }
  {
    matched,
    rule_title: rule.title,
    rule_id: rule.id,
    level: rule.level,
    tags: rule.tags,
    selection_traces: sel_traces,
  }
}

///|
/// Evaluates a `SigmaRule` against a JSON event returning a boolean match decision.
pub fn evaluate(
  rule : SigmaRule,
  event : Json,
  placeholders~ : Map[String, Array[String]] = Map([]),
) -> Bool raise SigmaError {
  evaluate_with_trace(rule, event, placeholders~).matched
}

///|
/// Multi-rule streaming detection engine with optional logsource pre-filtering
/// and placeholder expansion support.
pub struct RuleEngine {
  rules : Array[SigmaRule]
  placeholders : Map[String, Array[String]]
}

///|
/// Creates a new empty `RuleEngine`.
pub fn RuleEngine::new(
  placeholders~ : Map[String, Array[String]] = Map([]),
) -> RuleEngine {
  { rules: [], placeholders, }
}

///|
/// Registers a parsed `SigmaRule`.
pub fn RuleEngine::add_rule(self : RuleEngine, rule : SigmaRule) -> Unit {
  self.rules.push(rule)
}

///|
/// Parses and registers one or more Sigma rules from YAML text.
pub fn RuleEngine::add_yaml(
  self : RuleEngine,
  yaml_src : String,
) -> Int32 raise SigmaError {
  let parsed = parse_rules(yaml_src)
  for r in parsed {
    self.rules.push(r)
  }
  parsed.length()
}

///|
/// Returns the number of loaded rules.
pub fn RuleEngine::rule_count(self : RuleEngine) -> Int32 {
  self.rules.length()
}

///|
/// Evaluates a single JSON event against all compatible rules and returns only
/// matched `MatchResult` entries (with provenance traces).
pub fn RuleEngine::evaluate_event(
  self : RuleEngine,
  event : Json,
  logsource? : LogSource,
) -> Array[MatchResult] raise SigmaError {
  let hits : Array[MatchResult] = []
  for rule in self.rules {
    match logsource {
      Some(ev_src) =>
        if !LogSource::matches(rule.logsource, ev_src) {
          continue
        }
      None => ()
    }
    let res = evaluate_with_trace(rule, event, placeholders=self.placeholders)
    if res.matched {
      hits.push(res)
    }
  }
  hits
}

///|
/// Evaluates a batch of JSON events and returns `(event_index, matched_results)`
/// for every event that triggered at least one rule.
pub fn RuleEngine::evaluate_batch(
  self : RuleEngine,
  events : Array[Json],
  logsource? : LogSource,
) -> Array[(Int32, Array[MatchResult])] raise SigmaError {
  let alerts : Array[(Int32, Array[MatchResult])] = []
  for i = 0; i < events.length(); i = i + 1 {
    let hits = self.evaluate_event(events[i], logsource?)
    if hits.length() > 0 {
      alerts.push((i, hits))
    }
  }
  alerts
}
