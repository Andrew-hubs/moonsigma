///|
/// Configuration options for compiling a `SigmaRule` into SQL.
pub(all) struct SqlCompilerConfig {
  dialect : SqlDialect
  table_name : String
  field_map : Map[String, String]
  keyword_columns : Array[String]
  placeholders : Map[String, Array[String]]
}

///|
/// Returns the default SQL compiler configuration (SQLite dialect, table `events`).
pub fn SqlCompilerConfig::default() -> SqlCompilerConfig {
  {
    dialect: Sqlite,
    table_name: "events",
    field_map: Map([]),
    keyword_columns: [],
    placeholders: Map([]),
  }
}

///|
/// Safely quotes a SQL identifier using double quotes (`""` escaping).
fn quote_sql_ident(name : String) -> String {
  let buf = StringBuilder()
  buf.write_char('"')
  for c in name {
    if c == '"' {
      buf.write_string("\"\"")
    } else {
      buf.write_char(c)
    }
  }
  buf.write_char('"')
  buf.to_string()
}

///|
/// Safely quotes a SQL string literal using single quotes (`''` escaping).
fn quote_sql_string(s : String) -> String {
  let buf = StringBuilder()
  buf.write_char('\'')
  for c in s {
    if c == '\'' {
      buf.write_string("''")
    } else {
      buf.write_char(c)
    }
  }
  buf.write_char('\'')
  buf.to_string()
}

///|
/// Escapes a literal string for use inside SQL `LIKE ... ESCAPE '\'`.
fn escape_like_literal(s : String) -> String {
  let buf = StringBuilder()
  for c in s {
    if c == '\\' || c == '%' || c == '_' {
      buf.write_char('\\')
    }
    buf.write_char(c)
  }
  buf.to_string()
}

///|
/// Converts a Sigma wildcard pattern into a SQL `LIKE ... ESCAPE '\'` pattern.
fn sigma_to_like_pattern(
  raw : String,
  contains_mod : Bool,
  startswith_mod : Bool,
  endswith_mod : Bool,
  treat_literal : Bool,
) -> String {
  let buf = StringBuilder()
  if contains_mod || (endswith_mod && !startswith_mod) {
    buf.write_char('%')
  }
  if treat_literal {
    buf.write_string(escape_like_literal(raw))
  } else {
    let chars = chars_of(raw)
    let mut i = 0
    while i < chars.length() {
      let c = chars[i]
      if c == '\\' && i + 1 < chars.length() {
        let next = chars[i + 1]
        if next == '*' || next == '?' || next == '\\' {
          if next == '\\' {
            buf.write_string("\\\\")
          } else {
            buf.write_char(next)
          }
          i += 2
          continue
        }
      }
      if c == '*' {
        buf.write_char('%')
      } else if c == '?' {
        buf.write_char('_')
      } else if c == '%' || c == '_' || c == '\\' {
        buf.write_char('\\')
        buf.write_char(c)
      } else {
        buf.write_char(c)
      }
      i += 1
    }
  }
  if contains_mod || (startswith_mod && !endswith_mod) {
    buf.write_char('%')
  }
  buf.to_string()
}

///|
/// Converts a Sigma wildcard pattern into a SQLite `GLOB` pattern (case-sensitive).
fn sigma_to_glob_pattern(
  raw : String,
  contains_mod : Bool,
  startswith_mod : Bool,
  endswith_mod : Bool,
) -> String {
  let buf = StringBuilder()
  if contains_mod || (endswith_mod && !startswith_mod) {
    buf.write_char('*')
  }
  let chars = chars_of(raw)
  let mut i = 0
  while i < chars.length() {
    let c = chars[i]
    if c == '\\' && i + 1 < chars.length() {
      let next = chars[i + 1]
      if next == '*' || next == '?' || next == '\\' {
        if next == '*' {
          buf.write_string("[*]")
        } else if next == '?' {
          buf.write_string("[?]")
        } else {
          buf.write_char('\\')
        }
        i += 2
        continue
      }
    }
    if c == '[' {
      buf.write_string("[[]")
    } else {
      buf.write_char(c)
    }
    i += 1
  }
  if contains_mod || (startswith_mod && !endswith_mod) {
    buf.write_char('*')
  }
  buf.to_string()
}

///|
fn pattern_has_wildcard(s : String) -> Bool {
  let chars = chars_of(s)
  let mut i = 0
  while i < chars.length() {
    if chars[i] == '\\' && i + 1 < chars.length() {
      let next = chars[i + 1]
      if next == '*' || next == '?' || next == '\\' {
        i += 2
        continue
      }
    }
    if chars[i] == '*' || chars[i] == '?' {
      return true
    }
    i += 1
  }
  false
}

///|
fn pattern_has_backslash_escape(s : String) -> Bool {
  let chars = chars_of(s)
  let mut i = 0
  while i + 1 < chars.length() {
    if chars[i] == '\\' {
      let next = chars[i + 1]
      if next == '*' || next == '?' || next == '\\' {
        return true
      }
    }
    i += 1
  }
  false
}

///|
fn unescape_sigma_literal(s : String) -> String {
  let chars = chars_of(s)
  let buf = StringBuilder()
  let mut i = 0
  while i < chars.length() {
    if chars[i] == '\\' && i + 1 < chars.length() {
      let next = chars[i + 1]
      if next == '*' || next == '?' || next == '\\' {
        buf.write_char(next)
        i += 2
        continue
      }
    }
    buf.write_char(chars[i])
    i += 1
  }
  buf.to_string()
}

///|
fn resolve_column(config : SqlCompilerConfig, field : String) -> String {
  match config.field_map.get(field) {
    Some(mapped) => quote_sql_ident(mapped)
    None => quote_sql_ident(field)
  }
}

///|
fn compile_string_predicate(
  col_sql : String,
  variant : String,
  modifiers : Array[Modifier],
  byte_encoded : Bool,
  dialect : SqlDialect,
) -> String {
  let cased = has_modifier(modifiers, Cased) || byte_encoded
  let has_contains = has_modifier(modifiers, Contains)
  let has_starts = has_modifier(modifiers, StartsWith)
  let has_ends = has_modifier(modifiers, EndsWith)
  let exact_only = !has_contains && !has_starts && !has_ends
  let has_wild = !byte_encoded && pattern_has_wildcard(variant)
  let lit_val = if !byte_encoded && pattern_has_backslash_escape(variant) {
    unescape_sigma_literal(variant)
  } else {
    variant
  }
  let inner = if exact_only && !has_wild {
    if cased {
      "\{col_sql} = \{quote_sql_string(lit_val)}"
    } else {
      "LOWER(\{col_sql}) = LOWER(\{quote_sql_string(lit_val)})"
    }
  } else if cased {
    match dialect {
      Sqlite =>
        if !has_wild && has_contains {
          "INSTR(\{col_sql}, \{quote_sql_string(lit_val)}) > 0"
        } else {
          let g = if byte_encoded {
            let escaped = StringBuilder()
            if has_contains || (has_ends && !has_starts) {
              escaped.write_char('*')
            }
            for c in variant {
              if c == '[' {
                escaped.write_string("[[]")
              } else if c == '*' {
                escaped.write_string("[*]")
              } else if c == '?' {
                escaped.write_string("[?]")
              } else {
                escaped.write_char(c)
              }
            }
            if has_contains || (has_starts && !has_ends) {
              escaped.write_char('*')
            }
            escaped.to_string()
          } else {
            sigma_to_glob_pattern(variant, has_contains, has_starts, has_ends)
          }
          "\{col_sql} GLOB \{quote_sql_string(g)}"
        }
      StandardSql => {
        let lp = sigma_to_like_pattern(
          variant, has_contains, has_starts, has_ends, byte_encoded,
        )
        "\{col_sql} LIKE \{quote_sql_string(lp)} ESCAPE '\\'"
      }
    }
  } else {
    let lp = sigma_to_like_pattern(
      variant, has_contains, has_starts, has_ends, byte_encoded,
    )
    "LOWER(\{col_sql}) LIKE LOWER(\{quote_sql_string(lp)}) ESCAPE '\\'"
  }
  "(\{col_sql} IS NOT NULL AND \{inner})"
}

///|
fn compile_value_predicate(
  col_sql : String,
  v : SigmaValue,
  modifiers : Array[Modifier],
  config : SqlCompilerConfig,
) -> String raise SigmaError {
  if has_modifier(modifiers, Cidr) {
    raise CompileError(
      "modifier 'cidr' cannot be compiled cleanly to portable SQL WHERE clauses",
    )
  }
  if has_modifier(modifiers, Re) {
    raise CompileError(
      "modifier 're' cannot be compiled cleanly to portable SQL WHERE clauses",
    )
  }
  match v {
    Null => "\{col_sql} IS NULL"
    _ => {
      // Numeric comparison modifiers
      let cmp_ops : Array[String] = []
      for m in modifiers {
        match m {
          Lt => cmp_ops.push("<")
          Lte => cmp_ops.push("<=")
          Gt => cmp_ops.push(">")
          Gte => cmp_ops.push(">=")
          _ => ()
        }
      }
      if cmp_ops.length() > 0 {
        let num_str = match v {
          Int(i) => i.to_string()
          Float(f) => f.to_string()
          Str(s) =>
            match sigma_to_number_opt(Str(s)) {
              Some(n) => n.to_string()
              None =>
                raise CompileError(
                  "numeric comparison modifier requires numeric value, got '\{s}'",
                )
            }
          _ => raise CompileError("numeric comparison requires numeric value")
        }
        let parts = cmp_ops.map(fn(op) { "\{col_sql} \{op} \{num_str}" })
        let joined = parts.join(" AND ")
        return "(\{col_sql} IS NOT NULL AND \{joined})"
      }
      let raw = v.as_text()
      let (variants, byte_encoded) = expand_pattern_variants(
        raw,
        modifiers,
        config.placeholders,
      )
      let preds = variants.map(fn(var_s) {
        compile_string_predicate(
          col_sql,
          var_s,
          modifiers,
          byte_encoded,
          config.dialect,
        )
      })
      if preds.length() == 1 {
        preds[0]
      } else {
        "(" + preds.join(" OR ") + ")"
      }
    }
  }
}

///|
fn compile_field_matcher(
  fm : FieldMatcher,
  config : SqlCompilerConfig,
) -> String raise SigmaError {
  let col_sql = resolve_column(config, fm.field)
  if has_modifier(fm.modifiers, Exists) {
    let mut want = false
    for v in fm.values {
      match v {
        Bool(b) => want = b
        _ => raise CompileError("'exists' modifier requires boolean value")
      }
    }
    return if want { "\{col_sql} IS NOT NULL" } else { "\{col_sql} IS NULL" }
  }
  if fm.values.length() == 0 {
    return "(0 = 1)"
  }
  let preds : Array[String] = []
  for v in fm.values {
    preds.push(compile_value_predicate(col_sql, v, fm.modifiers, config))
  }
  let sep = if has_modifier(fm.modifiers, All) { " AND " } else { " OR " }
  if preds.length() == 1 {
    preds[0]
  } else {
    "(" + preds.join(sep) + ")"
  }
}

///|
fn compile_field_map(
  matchers : Array[FieldMatcher],
  config : SqlCompilerConfig,
) -> String raise SigmaError {
  if matchers.length() == 0 {
    return "(1 = 1)"
  }
  let parts : Array[String] = []
  for fm in matchers {
    parts.push(compile_field_matcher(fm, config))
  }
  if parts.length() == 1 {
    parts[0]
  } else {
    "(" + parts.join(" AND ") + ")"
  }
}

///|
fn compile_selection(
  name : String,
  sel : Selection,
  config : SqlCompilerConfig,
) -> String raise SigmaError {
  match sel {
    Keywords(values) => {
      if config.keyword_columns.length() == 0 {
        raise CompileError(
          "keyword selection '\{name}' requires keyword_columns in SqlCompilerConfig",
        )
      }
      if values.length() == 0 {
        return "(0 = 1)"
      }
      let or_parts : Array[String] = []
      for kv in values {
        let needle = kv.as_text()
        if needle.length() == 0 {
          continue
        }
        let lp = sigma_to_like_pattern(needle, true, false, false, false)
        for col in config.keyword_columns {
          let cq = quote_sql_ident(col)
          or_parts.push(
            "(\{cq} IS NOT NULL AND LOWER(\{cq}) LIKE LOWER(\{quote_sql_string(lp)}) ESCAPE '\\')",
          )
        }
      }
      if or_parts.length() == 0 {
        "(0 = 1)"
      } else {
        "(" + or_parts.join(" OR ") + ")"
      }
    }
    Map(matchers) => compile_field_map(matchers, config)
    MapList(groups) => {
      if groups.length() == 0 {
        return "(0 = 1)"
      }
      let parts : Array[String] = []
      for g in groups {
        parts.push(compile_field_map(g, config))
      }
      if parts.length() == 1 {
        parts[0]
      } else {
        "(" + parts.join(" OR ") + ")"
      }
    }
  }
}

///|
fn compile_condition_expr(
  expr : ConditionExpr,
  compiled_sels : Map[String, String],
  sel_order : Array[String],
) -> String raise SigmaError {
  match expr {
    Ident(name) =>
      match compiled_sels.get(name) {
        Some(sql) => sql
        None =>
          raise CompileError("condition references unknown selection '\{name}'")
      }
    Not(inner) =>
      "NOT (" + compile_condition_expr(inner, compiled_sels, sel_order) + ")"
    And(l, r) =>
      "(" +
      compile_condition_expr(l, compiled_sels, sel_order) +
      " AND " +
      compile_condition_expr(r, compiled_sels, sel_order) +
      ")"
    Or(l, r) =>
      "(" +
      compile_condition_expr(l, compiled_sels, sel_order) +
      " OR " +
      compile_condition_expr(r, compiled_sels, sel_order) +
      ")"
    Quantifier(kind, pattern) => {
      let targets = expand_quantifier_targets(pattern, sel_order)
      if targets.length() == 0 {
        return "(0 = 1)"
      }
      let sqls = targets.map(fn(t) { compiled_sels.get(t).unwrap() })
      match kind {
        OneOf =>
          if sqls.length() == 1 {
            sqls[0]
          } else {
            "(" + sqls.join(" OR ") + ")"
          }
        AllOf =>
          if sqls.length() == 1 {
            sqls[0]
          } else {
            "(" + sqls.join(" AND ") + ")"
          }
        CountOf(n) => {
          let sum_terms = sqls.map(fn(s) {
            "(CASE WHEN \{s} THEN 1 ELSE 0 END)"
          })
          "((" + sum_terms.join(" + ") + ") >= \{n})"
        }
      }
    }
  }
}

///|
/// Compiles a `SigmaRule` into a SQL `WHERE` clause (without the leading `WHERE` keyword).
pub fn compile_to_sql_where(
  rule : SigmaRule,
  config~ : SqlCompilerConfig = SqlCompilerConfig::default(),
) -> SqlQuery raise SigmaError {
  let compiled_sels : Map[String, String] = Map([])
  let sel_order : Array[String] = []
  let warnings : Array[String] = []
  for pair in rule.selections {
    let sql = compile_selection(pair.0, pair.1, config)
    compiled_sels[pair.0] = sql
    sel_order.push(pair.0)
  }
  let cond_sqls : Array[String] = []
  for cond in rule.conditions {
    cond_sqls.push(compile_condition_expr(cond, compiled_sels, sel_order))
  }
  if cond_sqls.length() == 0 {
    raise CompileError("rule has no condition expressions")
  }
  let where_clause = if cond_sqls.length() == 1 {
    cond_sqls[0]
  } else {
    "(" + cond_sqls.join(" OR ") + ")"
  }
  { where_clause, warnings, }
}

///|
/// Compiles a `SigmaRule` into a full `SELECT * FROM <table> WHERE <predicate>` query.
pub fn compile_to_sql_select(
  rule : SigmaRule,
  config~ : SqlCompilerConfig = SqlCompilerConfig::default(),
) -> String raise SigmaError {
  let q = compile_to_sql_where(rule, config~)
  let tbl = quote_sql_ident(config.table_name)
  "SELECT * FROM \{tbl} WHERE \{q.where_clause}"
}
