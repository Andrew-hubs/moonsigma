///|
/// Errors raised by `moonsigma` during YAML parsing, rule validation,
/// condition parsing, modifier evaluation, or SQL compilation.
pub suberror SigmaError {
  YamlError(Int32, Int32, String)
  RuleError(String)
  ConditionError(Int32, String)
  ModifierError(String)
  CompileError(String)
}

///|
pub impl Show for SigmaError with fn output(self, logger) {
  match self {
    YamlError(line, col, msg) =>
      logger.write_string("YamlError(\{line}:\{col}): \{msg}")
    RuleError(msg) => logger.write_string("RuleError: \{msg}")
    ConditionError(pos, msg) =>
      logger.write_string("ConditionError(\{pos}): \{msg}")
    ModifierError(msg) => logger.write_string("ModifierError: \{msg}")
    CompileError(msg) => logger.write_string("CompileError: \{msg}")
  }
}

///|
#derive(Debug, Eq)
pub(all) enum Severity {
  /// Severity levels defined by Sigma Specification v2.0.0.
  Informational
  Low
  Medium
  High
  Critical
  Custom(String)
}

///|
/// Converts a string into a `Severity`.
pub fn Severity::from_string(s : String) -> Severity {
  match s.to_lower() {
    "informational" | "info" => Informational
    "low" => Low
    "medium" => Medium
    "high" => High
    "critical" => Critical
    _ => Custom(s)
  }
}

///|
/// Converts a `Severity` back to its canonical lowercase label.
pub fn Severity::to_label(self : Severity) -> String {
  match self {
    Informational => "informational"
    Low => "low"
    Medium => "medium"
    High => "high"
    Critical => "critical"
    Custom(s) => s
  }
}

///|
#derive(Debug, Eq)
pub(all) struct LogSource {
  /// Log source metadata describing the target event stream for a Sigma rule.
  category : String?
  product : String?
  service : String?
  definition : String?
}

///|
/// Creates an empty `LogSource`.
pub fn LogSource::empty() -> LogSource {
  { category: None, product: None, service: None, definition: None, }
}

///|
/// Returns true if `rule_src` is compatible with an incoming `event_src`.
/// Unspecified (`None`) fields on either side act as wildcards.
pub fn LogSource::matches(rule_src : LogSource, event_src : LogSource) -> Bool {
  let check = fn(expected : String?, actual : String?) -> Bool {
    match (expected, actual) {
      (Some(e), Some(a)) => e.to_lower() == a.to_lower()
      _ => true
    }
  }
  check(rule_src.category, event_src.category) &&
  check(rule_src.product, event_src.product) &&
  check(rule_src.service, event_src.service)
}

///|
#derive(Debug, Eq)
pub(all) enum Modifier {
  /// Field modifiers defined in Sigma Specification v2.0.0.
  Contains
  StartsWith
  EndsWith
  All
  Cased
  Re
  Base64
  Base64Offset
  Utf16Le
  Utf16Be
  Utf16
  Wide
  Cidr
  Exists
  Lt
  Lte
  Gt
  Gte
  Windash
  Expand
}

///|
/// Parses a Sigma field modifier name (case-insensitive).
pub fn Modifier::from_string(name : String) -> Modifier? {
  match name.to_lower() {
    "contains" => Some(Contains)
    "startswith" => Some(StartsWith)
    "endswith" => Some(EndsWith)
    "all" => Some(All)
    "cased" => Some(Cased)
    "re" => Some(Re)
    "base64" => Some(Base64)
    "base64offset" => Some(Base64Offset)
    "utf16le" => Some(Utf16Le)
    "utf16be" => Some(Utf16Be)
    "utf16" => Some(Utf16)
    "wide" => Some(Wide)
    "cidr" => Some(Cidr)
    "exists" => Some(Exists)
    "lt" => Some(Lt)
    "lte" => Some(Lte)
    "gt" => Some(Gt)
    "gte" => Some(Gte)
    "windash" => Some(Windash)
    "expand" => Some(Expand)
    _ => None
  }
}

///|
/// Returns the canonical lowercase name of a modifier.
pub fn Modifier::to_label(self : Modifier) -> String {
  match self {
    Contains => "contains"
    StartsWith => "startswith"
    EndsWith => "endswith"
    All => "all"
    Cased => "cased"
    Re => "re"
    Base64 => "base64"
    Base64Offset => "base64offset"
    Utf16Le => "utf16le"
    Utf16Be => "utf16be"
    Utf16 => "utf16"
    Wide => "wide"
    Cidr => "cidr"
    Exists => "exists"
    Lt => "lt"
    Lte => "lte"
    Gt => "gt"
    Gte => "gte"
    Windash => "windash"
    Expand => "expand"
  }
}

///|
#derive(Debug, Eq)
pub(all) enum SigmaValue {
  /// Scalar value inside a Sigma detection item.
  Str(String)
  Int(Int64)
  Float(Double)
  Bool(Bool)
  Null
}

///|
/// Converts a `SigmaValue` to a string representation for text matching.
pub fn SigmaValue::as_text(self : SigmaValue) -> String {
  match self {
    Str(s) => s
    Int(i) => i.to_string()
    Float(f) => f.to_string()
    Bool(b) => b.to_string()
    Null => ""
  }
}

///|
#derive(Debug, Eq)
pub(all) struct FieldMatcher {
  /// A single field-level matcher, e.g. `CommandLine|base64offset|contains: [...]`.
  field : String
  modifiers : Array[Modifier]
  values : Array[SigmaValue]
}

///|
#derive(Debug, Eq)
pub(all) enum Selection {
  /// A named selection inside a Sigma rule's `detection` block.
  Keywords(Array[SigmaValue])
  Map(Array[FieldMatcher])
  MapList(Array[Array[FieldMatcher]])
}

///|
#derive(Debug, Eq)
pub(all) enum QuantifierKind {
  /// Quantifier kinds used in Sigma condition expressions (`1 of ...`, `all of ...`, `N of ...`).
  OneOf
  AllOf
  CountOf(Int32)
}

///|
#derive(Debug, Eq)
pub(all) enum ConditionExpr {
  /// Parsed AST of a Sigma condition expression.
  Ident(String)
  Not(ConditionExpr)
  And(ConditionExpr, ConditionExpr)
  Or(ConditionExpr, ConditionExpr)
  Quantifier(QuantifierKind, String)
}

///|
#derive(Debug, Eq)
pub(all) struct SigmaRule {
  /// Parsed representation of a Sigma 2.0 detection rule.
  title : String
  id : String?
  status : String?
  description : String?
  author : String?
  date : String?
  modified : String?
  references : Array[String]
  tags : Array[String]
  level : Severity?
  logsource : LogSource
  selections : Array[(String, Selection)]
  conditions : Array[ConditionExpr]
  condition_raw : Array[String]
  falsepositives : Array[String]
}

///|
#derive(Debug, Eq)
pub(all) enum IssueLevel {
  /// Severity of a rule validation diagnostic.
  Warning
  Error
}

///|
#derive(Debug, Eq)
pub(all) struct ValidationIssue {
  /// Semantic validation diagnostic returned by `validate_rule`.
  level : IssueLevel
  message : String
}

///|
#derive(Debug, Eq)
pub(all) struct FieldTrace {
  /// Provenance record for a single field matcher evaluated against an event.
  field : String
  modifiers : Array[String]
  matched : Bool
  matched_value : String?
}

///|
#derive(Debug, Eq)
pub(all) struct SelectionTrace {
  /// Provenance record for a named selection evaluated against an event.
  name : String
  matched : Bool
  fields : Array[FieldTrace]
}

///|
#derive(Debug, Eq)
pub(all) struct MatchResult {
  /// Detailed evaluation result produced by `evaluate_with_trace` and `RuleEngine`.
  matched : Bool
  rule_title : String
  rule_id : String?
  level : Severity?
  tags : Array[String]
  selection_traces : Array[SelectionTrace]
}

///|
/// Serializes a `MatchResult` to structured `Json` for alert pipelines.
pub fn MatchResult::to_json(self : MatchResult) -> Json {
  let obj : Map[String, Json] = Map([])
  obj["matched"] = Json::boolean(self.matched)
  obj["rule_title"] = Json::string(self.rule_title)
  match self.rule_id {
    Some(id) => obj["rule_id"] = Json::string(id)
    None => obj["rule_id"] = Json::null()
  }
  match self.level {
    Some(lvl) => obj["level"] = Json::string(lvl.to_label())
    None => obj["level"] = Json::null()
  }
  obj["tags"] = Json::array(self.tags.map(fn(t) { Json::string(t) }))
  let sel_json : Array[Json] = []
  for st in self.selection_traces {
    let f_json : Array[Json] = []
    for ft in st.fields {
      let fo : Map[String, Json] = Map([])
      fo["field"] = Json::string(ft.field)
      fo["modifiers"] = Json::array(ft.modifiers.map(fn(m) { Json::string(m) }))
      fo["matched"] = Json::boolean(ft.matched)
      match ft.matched_value {
        Some(v) => fo["matched_value"] = Json::string(v)
        None => fo["matched_value"] = Json::null()
      }
      f_json.push(Json::object(fo))
    }
    let so : Map[String, Json] = Map([])
    so["name"] = Json::string(st.name)
    so["matched"] = Json::boolean(st.matched)
    so["fields"] = Json::array(f_json)
    sel_json.push(Json::object(so))
  }
  obj["selections"] = Json::array(sel_json)
  Json::object(obj)
}

///|
#derive(Debug, Eq)
pub(all) enum SqlDialect {
  /// SQL dialect target for the Sigma-to-SQL compiler.
  Sqlite
  StandardSql
}

///|
#derive(Debug, Eq)
pub(all) struct SqlQuery {
  /// Compiled SQL query result with optional non-fatal warnings.
  where_clause : String
  warnings : Array[String]
}
