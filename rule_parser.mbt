///|
fn yaml_to_sigma_value(v : YamlValue) -> SigmaValue raise SigmaError {
  match v {
    Null => Null
    Bool(b) => Bool(b)
    Int(i) => Int(i)
    Float(f) => Float(f)
    Str(s) => Str(s)
    Seq(_) | Map(_) =>
      raise RuleError("expected scalar value in Sigma detection item")
  }
}

///|
fn yaml_opt_string(doc : YamlValue, key : String) -> String? {
  match doc.get(key) {
    Some(Str(s)) => Some(s)
    Some(Int(i)) => Some(i.to_string())
    Some(Float(f)) => Some(f.to_string())
    Some(Bool(b)) => Some(b.to_string())
    _ => None
  }
}

///|
fn yaml_string_array(doc : YamlValue, key : String) -> Array[String] {
  match doc.get(key) {
    Some(Seq(items)) => {
      let out : Array[String] = []
      for item in items {
        match item {
          Str(s) => out.push(s)
          Int(i) => out.push(i.to_string())
          Bool(b) => out.push(b.to_string())
          _ => ()
        }
      }
      out
    }
    Some(Str(s)) => [s]
    _ => []
  }
}

///|
/// Splits a Sigma field specification like `CommandLine|base64offset|contains`
/// into `(field_name, modifiers)`.
fn parse_field_spec(
  spec : String,
) -> (String, Array[Modifier]) raise SigmaError {
  let parts = split_char(spec, '|')
  if parts.length() == 0 || parts[0].length() == 0 {
    raise RuleError("empty field name in detection entry '\{spec}'")
  }
  let field = parts[0]
  let modifiers : Array[Modifier] = []
  for i = 1; i < parts.length(); i = i + 1 {
    let mname = trim_both_ws(parts[i])
    match Modifier::from_string(mname) {
      Some(m) => modifiers.push(m)
      None =>
        raise RuleError("unknown Sigma modifier '\{mname}' on field '\{field}'")
    }
  }
  (field, modifiers)
}

///|
fn parse_field_map(
  entries : Array[(String, YamlValue)],
) -> Array[FieldMatcher] raise SigmaError {
  let matchers : Array[FieldMatcher] = []
  for entry in entries {
    let (field, modifiers) = parse_field_spec(entry.0)
    let values : Array[SigmaValue] = match entry.1 {
      Seq(items) => {
        let vs : Array[SigmaValue] = []
        for item in items {
          vs.push(yaml_to_sigma_value(item))
        }
        vs
      }
      scalar => [yaml_to_sigma_value(scalar)]
    }
    matchers.push({ field, modifiers, values, })
  }
  matchers
}

///|
fn parse_selection_value(v : YamlValue) -> Selection raise SigmaError {
  match v {
    Map(entries) => Map(parse_field_map(entries))
    Seq(items) => {
      if items.length() == 0 {
        return Keywords([])
      }
      let mut all_maps = true
      for item in items {
        match item {
          Map(_) => ()
          _ => all_maps = false
        }
      }
      if all_maps {
        let map_list : Array[Array[FieldMatcher]] = []
        for item in items {
          match item {
            Map(entries) => map_list.push(parse_field_map(entries))
            _ => ()
          }
        }
        MapList(map_list)
      } else {
        let kw : Array[SigmaValue] = []
        for item in items {
          kw.push(yaml_to_sigma_value(item))
        }
        Keywords(kw)
      }
    }
    scalar => Keywords([yaml_to_sigma_value(scalar)])
  }
}

///|
fn parse_logsource(doc : YamlValue) -> LogSource {
  match doc.get("logsource") {
    Some(ls) =>
      {
        category: yaml_opt_string(ls, "category"),
        product: yaml_opt_string(ls, "product"),
        service: yaml_opt_string(ls, "service"),
        definition: yaml_opt_string(ls, "definition"),
      }
    None => LogSource::empty()
  }
}

///|
/// Builds a `SigmaRule` from a parsed `YamlValue` document.
pub fn parse_rule_yaml_value(doc : YamlValue) -> SigmaRule raise SigmaError {
  match doc {
    Map(_) => ()
    _ => raise RuleError("Sigma rule root document must be a YAML mapping")
  }
  let title = match yaml_opt_string(doc, "title") {
    Some(t) => t
    None => raise RuleError("missing required field 'title'")
  }
  let det = match doc.get("detection") {
    Some(Map(entries)) => entries
    _ => raise RuleError("missing or invalid required field 'detection'")
  }
  let selections : Array[(String, Selection)] = []
  let condition_raw : Array[String] = []
  let conditions : Array[ConditionExpr] = []
  for entry in det {
    let key = entry.0
    let val = entry.1
    if key == "condition" {
      match val {
        Str(s) => {
          condition_raw.push(s)
          conditions.push(parse_condition(s))
        }
        Seq(items) =>
          for item in items {
            match item {
              Str(s) => {
                condition_raw.push(s)
                conditions.push(parse_condition(s))
              }
              _ =>
                raise RuleError(
                  "every entry in 'detection.condition' must be a string",
                )
            }
          }
        _ =>
          raise RuleError(
            "'detection.condition' must be a string or list of strings",
          )
      }
    } else {
      selections.push((key, parse_selection_value(val)))
    }
  }
  if conditions.length() == 0 {
    raise RuleError("missing required field 'detection.condition'")
  }
  let level : Severity? = match yaml_opt_string(doc, "level") {
    Some(l) => Some(Severity::from_string(l))
    None => None
  }
  {
    title,
    id: yaml_opt_string(doc, "id"),
    status: yaml_opt_string(doc, "status"),
    description: yaml_opt_string(doc, "description"),
    author: yaml_opt_string(doc, "author"),
    date: yaml_opt_string(doc, "date"),
    modified: yaml_opt_string(doc, "modified"),
    references: yaml_string_array(doc, "references"),
    tags: yaml_string_array(doc, "tags"),
    level,
    logsource: parse_logsource(doc),
    selections,
    conditions,
    condition_raw,
    falsepositives: yaml_string_array(doc, "falsepositives"),
  }
}

///|
/// Parses a single Sigma 2.0 rule from YAML text.
pub fn parse_rule(yaml_src : String) -> SigmaRule raise SigmaError {
  let doc = parse_yaml(yaml_src)
  parse_rule_yaml_value(doc)
}

///|
/// Parses one or more Sigma 2.0 rules from a multi-document YAML stream.
pub fn parse_rules(yaml_src : String) -> Array[SigmaRule] raise SigmaError {
  let docs = parse_yaml_documents(yaml_src)
  let rules : Array[SigmaRule] = []
  for doc in docs {
    match doc {
      Null => ()
      _ => rules.push(parse_rule_yaml_value(doc))
    }
  }
  rules
}

///|
/// Parses a Sigma 2.0 rule from a `Json` object.
pub fn parse_rule_json(json_val : Json) -> SigmaRule raise SigmaError {
  parse_rule_yaml_value(json_to_yaml(json_val))
}

///|
fn validate_matcher(
  sel_name : String,
  fm : FieldMatcher,
  issues : Array[ValidationIssue],
) -> Unit {
  if fm.values.length() == 0 {
    issues.push({
      level: Warning,
      message: "selection '\{sel_name}' field '\{fm.field}' has no values",
    })
  }
  let has_exists = has_modifier(fm.modifiers, Exists)
  let has_cidr = has_modifier(fm.modifiers, Cidr)
  let has_re = has_modifier(fm.modifiers, Re)
  let has_cmp = has_modifier(fm.modifiers, Lt) ||
    has_modifier(fm.modifiers, Lte) ||
    has_modifier(fm.modifiers, Gt) ||
    has_modifier(fm.modifiers, Gte)
  if has_exists && fm.modifiers.length() > 1 {
    issues.push({
      level: Error,
      message: "selection '\{sel_name}' field '\{fm.field}': 'exists' cannot be combined with other modifiers",
    })
  }
  if has_exists {
    for v in fm.values {
      match v {
        Bool(_) => ()
        _ =>
          issues.push({
            level: Error,
            message: "selection '\{sel_name}' field '\{fm.field}': 'exists' requires boolean value",
          })
      }
    }
  }
  if has_cmp {
    for v in fm.values {
      match v {
        Int(_) | Float(_) => ()
        _ =>
          issues.push({
            level: Error,
            message: "selection '\{sel_name}' field '\{fm.field}': numeric comparison modifier requires Int or Float value",
          })
      }
    }
  }
  if has_cidr {
    for v in fm.values {
      match v {
        Str(s) =>
          validate_cidr(s) catch {
            err =>
              issues.push({
                level: Error,
                message: "selection '\{sel_name}' field '\{fm.field}': invalid CIDR '\{s}' (\{err})",
              })
          }
        _ =>
          issues.push({
            level: Error,
            message: "selection '\{sel_name}' field '\{fm.field}': 'cidr' requires string value",
          })
      }
    }
  }
  if has_re {
    for v in fm.values {
      match v {
        Str(s) =>
          validate_regex(s) catch {
            err =>
              issues.push({
                level: Error,
                message: "selection '\{sel_name}' field '\{fm.field}': invalid regex '\{s}' (\{err})",
              })
          }
        _ =>
          issues.push({
            level: Error,
            message: "selection '\{sel_name}' field '\{fm.field}': 're' requires string value",
          })
      }
    }
  }
}

///|
/// Runs semantic validation checks on a parsed `SigmaRule` and returns all
/// detected warnings and errors (empty array means valid).
pub fn validate_rule(rule : SigmaRule) -> Array[ValidationIssue] {
  let issues : Array[ValidationIssue] = []
  if trim_both_ws(rule.title).length() == 0 {
    issues.push({ level: Error, message: "rule title must not be empty", })
  }
  if rule.selections.length() == 0 {
    issues.push({
      level: Error,
      message: "rule detection block defines no selections",
    })
  }
  if rule.conditions.length() == 0 {
    issues.push({
      level: Error,
      message: "rule detection block defines no condition",
    })
  }
  let available : Array[String] = []
  let avail_map : Map[String, Bool] = Map([])
  for pair in rule.selections {
    available.push(pair.0)
    avail_map[pair.0] = true
    match pair.1 {
      Keywords(_) => ()
      Map(matchers) =>
        for fm in matchers {
          validate_matcher(pair.0, fm, issues)
        }
      MapList(groups) =>
        for g in groups {
          for fm in g {
            validate_matcher(pair.0, fm, issues)
          }
        }
    }
  }
  let used : Map[String, Bool] = Map([])
  for cond in rule.conditions {
    let refs = resolve_referenced_selections(cond, available)
    for r in refs {
      used[r] = true
      if !avail_map.contains(r) {
        issues.push({
          level: Error,
          message: "condition references undefined selection '\{r}'",
        })
      }
    }
    fn check_empty_quant(expr : ConditionExpr) -> Unit {
      match expr {
        Quantifier(_, pattern) => {
          let targets = expand_quantifier_targets(pattern, available)
          if targets.length() == 0 {
            issues.push({
              level: Warning,
              message: "quantifier pattern '\{pattern}' matches no selections",
            })
          }
        }
        Not(inner) => check_empty_quant(inner)
        And(l, r) | Or(l, r) => {
          check_empty_quant(l)
          check_empty_quant(r)
        }
        Ident(_) => ()
      }
    }
    check_empty_quant(cond)
  }
  for name in available {
    if !used.contains(name) {
      issues.push({
        level: Warning,
        message: "selection '\{name}' is never referenced in condition",
      })
    }
  }
  issues
}
