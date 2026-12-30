///|
priv enum CondTok {
  LParen
  RParen
  And
  Or
  Not
  Of
  All
  Them
  Number(Int32)
  Ident(String)
  Eof
}

///|
fn is_ident_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '-' ||
  c == '*' ||
  c == '?' ||
  c == '.'
}

///|
fn is_all_digits(s : String) -> Bool {
  let chars = chars_of(s)
  if chars.length() == 0 {
    return false
  }
  for c in chars {
    if c < '0' || c > '9' {
      return false
    }
  }
  true
}

///|
fn tokenize_condition(
  input : String,
) -> Array[(Int32, CondTok)] raise SigmaError {
  let chars = chars_of(input)
  let n = chars.length()
  let tokens : Array[(Int32, CondTok)] = []
  let mut i = 0
  while i < n {
    let c = chars[i]
    if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
      i += 1
      continue
    }
    if c == '(' {
      tokens.push((i, LParen))
      i += 1
      continue
    }
    if c == ')' {
      tokens.push((i, RParen))
      i += 1
      continue
    }
    if is_ident_char(c) {
      let start = i
      while i < n && is_ident_char(chars[i]) {
        i += 1
      }
      let word = string_from_chars(chars, start, i)
      let tok = match word.to_lower() {
        "and" => CondTok::And
        "or" => CondTok::Or
        "not" => CondTok::Not
        "of" => Of
        "all" => All
        "them" => Them
        _ =>
          if is_all_digits(word) {
            let mut v = 0
            for ch in chars_of(word) {
              v = v * 10 + (ch.to_int() - '0'.to_int())
            }
            Number(v)
          } else {
            Ident(word)
          }
      }
      tokens.push((start, tok))
      continue
    }
    raise ConditionError(i, "unexpected character '\{c}' in condition")
  }
  tokens.push((n, Eof))
  tokens
}

///|
priv struct CondParser {
  tokens : Array[(Int32, CondTok)]
  mut pos : Int32
}

///|
fn CondParser::peek(self : CondParser) -> (Int32, CondTok) {
  self.tokens[self.pos]
}

///|
fn CondParser::advance(self : CondParser) -> (Int32, CondTok) {
  let tok = self.tokens[self.pos]
  if self.pos + 1 < self.tokens.length() {
    self.pos += 1
  }
  tok
}

///|
fn CondParser::parse_or(self : CondParser) -> ConditionExpr raise SigmaError {
  let mut left = self.parse_and()
  while true {
    match self.peek().1 {
      Or => {
        let _ = self.advance()
        let right = self.parse_and()
        left = Or(left, right)
      }
      _ => break
    }
  }
  left
}

///|
fn CondParser::parse_and(self : CondParser) -> ConditionExpr raise SigmaError {
  let mut left = self.parse_not()
  while true {
    match self.peek().1 {
      And => {
        let _ = self.advance()
        let right = self.parse_not()
        left = And(left, right)
      }
      _ => break
    }
  }
  left
}

///|
fn CondParser::parse_not(self : CondParser) -> ConditionExpr raise SigmaError {
  match self.peek().1 {
    Not => {
      let _ = self.advance()
      Not(self.parse_not())
    }
    _ => self.parse_primary()
  }
}

///|
fn CondParser::parse_target_pattern(
  self : CondParser,
) -> String raise SigmaError {
  let (pos, tok) = self.advance()
  match tok {
    Them => "them"
    Ident(name) => name
    All => "all"
    _ =>
      raise ConditionError(
        pos, "expected 'them' or selection pattern after 'of'",
      )
  }
}

///|
fn CondParser::parse_primary(
  self : CondParser,
) -> ConditionExpr raise SigmaError {
  let (pos, tok) = self.advance()
  match tok {
    LParen => {
      let expr = self.parse_or()
      let (rpos, rtok) = self.advance()
      match rtok {
        RParen => expr
        _ => raise ConditionError(rpos, "expected closing ')'")
      }
    }
    All => {
      let (opos, otok) = self.advance()
      match otok {
        Of => {
          let pattern = self.parse_target_pattern()
          Quantifier(AllOf, pattern)
        }
        _ => raise ConditionError(opos, "expected 'of' after 'all'")
      }
    }
    Number(n) => {
      let (opos, otok) = self.advance()
      match otok {
        Of => {
          if n <= 0 {
            raise ConditionError(pos, "quantifier count must be >= 1")
          }
          let pattern = self.parse_target_pattern()
          let kind : QuantifierKind = if n == 1 { OneOf } else { CountOf(n) }
          Quantifier(kind, pattern)
        }
        _ =>
          raise ConditionError(opos, "expected 'of' after count in condition")
      }
    }
    Ident(name) => {
      if name.contains("*") || name.contains("?") {
        raise ConditionError(
          pos,
          "wildcard pattern '\{name}' is only valid after '<n|all> of'",
        )
      }
      Ident(name)
    }
    Them => raise ConditionError(pos, "'them' is only valid after '<n|all> of'")
    Eof => raise ConditionError(pos, "unexpected end of condition expression")
    _ => raise ConditionError(pos, "unexpected token in condition expression")
  }
}

///|
/// Parses a Sigma condition expression into a `ConditionExpr` AST.
pub fn parse_condition(input : String) -> ConditionExpr raise SigmaError {
  let tokens = tokenize_condition(input)
  let parser : CondParser = { tokens, pos: 0, }
  let expr = parser.parse_or()
  let (epos, etok) = parser.peek()
  match etok {
    Eof => expr
    _ => raise ConditionError(epos, "unexpected trailing token in condition")
  }
}

///|
/// Matches a selection name against a glob pattern supporting `*` and `?`
/// (case-sensitive per Sigma specification for selection names).
pub fn match_selection_pattern(pattern : String, name : String) -> Bool {
  if pattern == "them" {
    return !name.has_prefix("_")
  }
  let p = chars_of(pattern)
  let s = chars_of(name)
  let mut pi = 0
  let mut si = 0
  let mut star_idx = -1
  let mut match_idx = 0
  while si < s.length() {
    if pi < p.length() && (p[pi] == '?' || p[pi] == s[si]) {
      pi += 1
      si += 1
    } else if pi < p.length() && p[pi] == '*' {
      star_idx = pi
      match_idx = si
      pi += 1
    } else if star_idx != -1 {
      pi = star_idx + 1
      match_idx += 1
      si = match_idx
    } else {
      return false
    }
  }
  while pi < p.length() && p[pi] == '*' {
    pi += 1
  }
  pi == p.length()
}

///|
/// Returns the ordered list of selection names matching a quantifier pattern.
pub fn expand_quantifier_targets(
  pattern : String,
  available : Array[String],
) -> Array[String] {
  let matched : Array[String] = []
  for name in available {
    if match_selection_pattern(pattern, name) {
      matched.push(name)
    }
  }
  matched
}

///|
/// Collects all direct identifier references and expanded quantifier targets
/// used by `expr` given the rule's available selection names.
pub fn resolve_referenced_selections(
  expr : ConditionExpr,
  available : Array[String],
) -> Array[String] {
  let seen : Map[String, Bool] = Map([])
  let out : Array[String] = []
  let add = fn(name : String) -> Unit {
    if !seen.contains(name) {
      seen[name] = true
      out.push(name)
    }
  }
  fn walk(node : ConditionExpr) -> Unit {
    match node {
      Ident(name) => add(name)
      Not(inner) => walk(inner)
      And(l, r) => {
        walk(l)
        walk(r)
      }
      Or(l, r) => {
        walk(l)
        walk(r)
      }
      Quantifier(_, pattern) =>
        for name in expand_quantifier_targets(pattern, available) {
          add(name)
        }
    }
  }
  walk(expr)
  out
}

///|
/// Evaluates a `ConditionExpr` against boolean results for each named selection.
pub fn eval_condition(
  expr : ConditionExpr,
  selection_results : Map[String, Bool],
  selection_order : Array[String],
) -> Bool raise SigmaError {
  match expr {
    Ident(name) =>
      match selection_results.get(name) {
        Some(b) => b
        None =>
          raise ConditionError(0, "unknown selection identifier '\{name}'")
      }
    Not(inner) => !eval_condition(inner, selection_results, selection_order)
    And(l, r) =>
      eval_condition(l, selection_results, selection_order) &&
      eval_condition(r, selection_results, selection_order)
    Or(l, r) =>
      eval_condition(l, selection_results, selection_order) ||
      eval_condition(r, selection_results, selection_order)
    Quantifier(kind, pattern) => {
      let targets = expand_quantifier_targets(pattern, selection_order)
      let mut true_count = 0
      for name in targets {
        match selection_results.get(name) {
          Some(true) => true_count += 1
          _ => ()
        }
      }
      match kind {
        OneOf => true_count >= 1
        AllOf => targets.length() > 0 && true_count == targets.length()
        CountOf(n) => true_count >= n
      }
    }
  }
}
