///|
/// Character matcher inside the Thompson NFA engine.
priv enum ReCharClass {
  AnyDot
  Lit(Char)
  Ranges(Array[(Char, Char)], Bool) // (ranges, negated)
  Digit(Bool) // negated
  Word(Bool) // negated
  Space(Bool) // negated
}

///|
priv enum ReAnchor {
  Start
  End
  WordBoundary
  NonWordBoundary
}

///|
priv enum NfaInst {
  Match
  Char(ReCharClass, Bool, Int32) // (class, case_insensitive, next)
  Anchor(ReAnchor, Int32)
  Split(Int32, Int32)
  Jump(Int32)
}

///|
priv enum ReAst {
  Empty
  Class(ReCharClass)
  Anchor(ReAnchor)
  Seq(Array[ReAst])
  Alt(ReAst, ReAst)
  Repeat(ReAst, Int32, Int32?) // (inner, min, max)
  FlagGroup(Bool, ReAst) // (case_insensitive, inner)
}

///|
fn is_word_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_'
}

///|
fn is_space_char(c : Char) -> Bool {
  c == ' ' ||
  c == '\t' ||
  c == '\n' ||
  c == '\r' ||
  c == '\u000B' ||
  c == '\u000C'
}

///|
fn is_digit_char(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn char_eq_ci(a : Char, b : Char, ci : Bool) -> Bool {
  if a == b {
    return true
  }
  if !ci {
    return false
  }
  a.to_string().to_lower() == b.to_string().to_lower()
}

///|
fn match_char_class(cls : ReCharClass, c : Char, ci : Bool) -> Bool {
  match cls {
    AnyDot => c != '\n' && c != '\r'
    Lit(target) => char_eq_ci(c, target, ci)
    Digit(neg) => {
      let m = is_digit_char(c)
      if neg {
        !m
      } else {
        m
      }
    }
    Word(neg) => {
      let m = is_word_char(c)
      if neg {
        !m
      } else {
        m
      }
    }
    Space(neg) => {
      let m = is_space_char(c)
      if neg {
        !m
      } else {
        m
      }
    }
    Ranges(ranges, neg) => {
      let mut m = false
      let c_check = if ci {
        let l = c.to_string().to_lower()
        let cs = chars_of(l)
        if cs.length() > 0 {
          cs[0]
        } else {
          c
        }
      } else {
        c
      }
      for r in ranges {
        if ci {
          let lo_cs = chars_of(r.0.to_string().to_lower())
          let hi_cs = chars_of(r.1.to_string().to_lower())
          let lo = if lo_cs.length() > 0 { lo_cs[0] } else { r.0 }
          let hi = if hi_cs.length() > 0 { hi_cs[0] } else { r.1 }
          if (c >= r.0 && c <= r.1) || (c_check >= lo && c_check <= hi) {
            m = true
            break
          }
        } else if c >= r.0 && c <= r.1 {
          m = true
          break
        }
      }
      if neg {
        !m
      } else {
        m
      }
    }
  }
}

///|
priv struct ReParser {
  chars : Array[Char]
  mut pos : Int32
}

///|
fn ReParser::eof(self : ReParser) -> Bool {
  self.pos >= self.chars.length()
}

///|
fn ReParser::peek(self : ReParser) -> Char {
  self.chars[self.pos]
}

///|
fn ReParser::advance(self : ReParser) -> Char {
  let c = self.chars[self.pos]
  self.pos += 1
  c
}

///|
fn ReParser::parse_escape_class(self : ReParser) -> ReAst raise SigmaError {
  if self.eof() {
    raise ModifierError("trailing backslash in regex")
  }
  let c = self.advance()
  match c {
    'd' => Class(Digit(false))
    'D' => Class(Digit(true))
    'w' => Class(Word(false))
    'W' => Class(Word(true))
    's' => Class(Space(false))
    'S' => Class(Space(true))
    'b' => Anchor(WordBoundary)
    'B' => Anchor(NonWordBoundary)
    'n' => Class(Lit('\n'))
    'r' => Class(Lit('\r'))
    't' => Class(Lit('\t'))
    'x' => {
      if self.pos + 2 > self.chars.length() {
        raise ModifierError("incomplete \\x escape in regex")
      }
      let h1 = hex_digit(self.advance())
      let h2 = hex_digit(self.advance())
      match (h1, h2) {
        (Some(a), Some(b)) =>
          match (a * 16 + b).to_char() {
            Some(ch) => Class(Lit(ch))
            None => raise ModifierError("invalid code point in \\x escape")
          }
        _ => raise ModifierError("invalid hex digit in \\x escape")
      }
    }
    other => Class(Lit(other))
  }
}

///|
fn ReParser::parse_char_set_atom(
  self : ReParser,
  ranges : Array[(Char, Char)],
) -> Char? raise SigmaError {
  let c = self.advance()
  if c == '\\' {
    if self.eof() {
      raise ModifierError("unterminated escape in character class")
    }
    let e = self.advance()
    match e {
      'd' => {
        ranges.push(('0', '9'))
        None
      }
      'w' => {
        ranges.push(('a', 'z'))
        ranges.push(('A', 'Z'))
        ranges.push(('0', '9'))
        ranges.push(('_', '_'))
        None
      }
      's' => {
        ranges.push((' ', ' '))
        ranges.push(('\t', '\t'))
        ranges.push(('\n', '\n'))
        ranges.push(('\r', '\r'))
        None
      }
      'n' => Some('\n')
      'r' => Some('\r')
      't' => Some('\t')
      other => Some(other)
    }
  } else {
    Some(c)
  }
}

///|
fn ReParser::parse_char_class(self : ReParser) -> ReAst raise SigmaError {
  let mut neg = false
  if !self.eof() && self.peek() == '^' {
    neg = true
    let _ = self.advance()
  }
  let ranges : Array[(Char, Char)] = []
  let mut first = true
  while !self.eof() {
    if self.peek() == ']' && !first {
      let _ = self.advance()
      return Class(Ranges(ranges, neg))
    }
    first = false
    match self.parse_char_set_atom(ranges) {
      Some(start_ch) =>
        if !self.eof() &&
          self.peek() == '-' &&
          self.pos + 1 < self.chars.length() &&
          self.chars[self.pos + 1] != ']' {
          let _ = self.advance()
          match self.parse_char_set_atom(ranges) {
            Some(end_ch) => {
              if end_ch < start_ch {
                raise ModifierError("reversed range in regex character class")
              }
              ranges.push((start_ch, end_ch))
            }
            None => ranges.push((start_ch, start_ch))
          }
        } else {
          ranges.push((start_ch, start_ch))
        }
      None => ()
    }
  }
  raise ModifierError("unterminated character class '[' in regex")
}

///|
fn ReParser::parse_uint_opt(self : ReParser) -> Int32? {
  let start = self.pos
  let mut val = 0
  while !self.eof() && is_digit_char(self.peek()) {
    val = val * 10 + (self.advance().to_int() - '0'.to_int())
    if val > 256 {
      val = 256
    }
  }
  if self.pos == start {
    None
  } else {
    Some(val)
  }
}

///|
fn ReParser::parse_quantifier(
  self : ReParser,
  atom : ReAst,
) -> ReAst raise SigmaError {
  if self.eof() {
    return atom
  }
  let c = self.peek()
  let mut res = atom
  if c == '*' {
    let _ = self.advance()
    res = Repeat(atom, 0, None)
  } else if c == '+' {
    let _ = self.advance()
    res = Repeat(atom, 1, None)
  } else if c == '?' {
    let _ = self.advance()
    res = Repeat(atom, 0, Some(1))
  } else if c == '{' {
    let saved = self.pos
    let _ = self.advance()
    match self.parse_uint_opt() {
      Some(min_v) =>
        if !self.eof() && self.peek() == '}' {
          let _ = self.advance()
          res = Repeat(atom, min_v, Some(min_v))
        } else if !self.eof() && self.peek() == ',' {
          let _ = self.advance()
          let max_v = self.parse_uint_opt()
          if !self.eof() && self.peek() == '}' {
            let _ = self.advance()
            match max_v {
              Some(mv) =>
                if mv < min_v {
                  raise ModifierError(
                    "invalid regex quantifier range {min,max}",
                  )
                }
              None => ()
            }
            res = Repeat(atom, min_v, max_v)
          } else {
            self.pos = saved
            return atom
          }
        } else {
          self.pos = saved
          return atom
        }
      None => {
        self.pos = saved
        return atom
      }
    }
  } else {
    return atom
  }
  // Support lazy modifiers (*?, +?, ??, {m,n}?) — same accept semantics for boolean match
  if !self.eof() && self.peek() == '?' {
    let _ = self.advance()
  }
  res
}

///|
fn ReParser::parse_group(self : ReParser) -> (ReAst, Bool) raise SigmaError {
  let mut inline_ci : Bool? = None
  let mut flag_only = false
  if !self.eof() && self.peek() == '?' {
    let _ = self.advance()
    if self.eof() {
      raise ModifierError("unterminated group flag in regex")
    }
    if self.peek() == ':' {
      let _ = self.advance()
    } else if self.peek() == 'i' {
      let _ = self.advance()
      inline_ci = Some(true)
      if !self.eof() && self.peek() == ':' {
        let _ = self.advance()
      } else if !self.eof() && self.peek() == ')' {
        let _ = self.advance()
        flag_only = true
        return (Empty, true)
      }
    } else if self.peek() == '-' &&
      self.pos + 1 < self.chars.length() &&
      self.chars[self.pos + 1] == 'i' {
      let _ = self.advance()
      let _ = self.advance()
      inline_ci = Some(false)
      if !self.eof() && self.peek() == ':' {
        let _ = self.advance()
      }
    } else {
      raise ModifierError("unsupported regex group syntax '(?...'")
    }
  }
  let _ = flag_only
  let inner = self.parse_alt()
  if self.eof() || self.peek() != ')' {
    raise ModifierError("unterminated '(' in regex")
  }
  let _ = self.advance()
  match inline_ci {
    Some(ci) => (FlagGroup(ci, inner), false)
    None => (inner, false)
  }
}

///|
fn ReParser::parse_atom(self : ReParser) -> (ReAst, Bool) raise SigmaError {
  let c = self.advance()
  match c {
    '.' => (Class(AnyDot), false)
    '^' => (Anchor(Start), false)
    '$' => (Anchor(End), false)
    '\\' => (self.parse_escape_class(), false)
    '[' => (self.parse_char_class(), false)
    '(' => self.parse_group()
    ')' | '|' => raise ModifierError("unexpected '\{c}' in regex")
    other => (Class(Lit(other)), false)
  }
}

///|
fn ReParser::parse_seq(self : ReParser) -> ReAst raise SigmaError {
  let items : Array[ReAst] = []
  let mut active_ci : Bool? = None
  while !self.eof() && self.peek() != ')' && self.peek() != '|' {
    let (atom, is_flag_setter) = self.parse_atom()
    if is_flag_setter {
      active_ci = Some(true)
      continue
    }
    let quantified = self.parse_quantifier(atom)
    match active_ci {
      Some(ci) => items.push(FlagGroup(ci, quantified))
      None => items.push(quantified)
    }
  }
  if items.length() == 0 {
    Empty
  } else if items.length() == 1 {
    items[0]
  } else {
    Seq(items)
  }
}

///|
fn ReParser::parse_alt(self : ReParser) -> ReAst raise SigmaError {
  let mut left = self.parse_seq()
  while !self.eof() && self.peek() == '|' {
    let _ = self.advance()
    let right = self.parse_seq()
    left = Alt(left, right)
  }
  left
}

///|
fn parse_regex_ast(pattern : String) -> ReAst raise SigmaError {
  let p : ReParser = { chars: chars_of(pattern), pos: 0, }
  let ast = p.parse_alt()
  if !p.eof() {
    raise ModifierError("unexpected trailing ')' in regex")
  }
  ast
}

///|
fn compile_ast(
  insts : Array[NfaInst],
  ast : ReAst,
  ci : Bool,
  cont : Int32,
) -> Int32 {
  match ast {
    Empty => cont
    Class(cls) => {
      let id = insts.length()
      insts.push(Char(cls, ci, cont))
      id
    }
    Anchor(a) => {
      let id = insts.length()
      insts.push(Anchor(a, cont))
      id
    }
    FlagGroup(new_ci, inner) => compile_ast(insts, inner, new_ci, cont)
    Seq(items) => {
      let mut next = cont
      let mut i = items.length() - 1
      while i >= 0 {
        next = compile_ast(insts, items[i], ci, next)
        i -= 1
      }
      next
    }
    Alt(l, r) => {
      let lid = compile_ast(insts, l, ci, cont)
      let rid = compile_ast(insts, r, ci, cont)
      let id = insts.length()
      insts.push(Split(lid, rid))
      id
    }
    Repeat(inner, min_v, max_v) => {
      // Expand fixed prefix `min_v` times, then tail
      let tail = match max_v {
        None => {
          let split_id = insts.length()
          insts.push(Split(cont, cont)) // placeholder
          let body_id = compile_ast(insts, inner, ci, split_id)
          insts[split_id] = Split(body_id, cont)
          split_id
        }
        Some(mv) => {
          let mut next = cont
          let extra = mv - min_v
          for k = 0; k < extra; k = k + 1 {
            let body_id = compile_ast(insts, inner, ci, next)
            let split_id = insts.length()
            insts.push(Split(body_id, cont))
            next = split_id
          }
          next
        }
      }
      let mut next = tail
      for k = 0; k < min_v; k = k + 1 {
        next = compile_ast(insts, inner, ci, next)
      }
      next
    }
  }
}

///|
fn check_anchor(a : ReAnchor, text : Array[Char], pos : Int32) -> Bool {
  match a {
    Start => pos == 0
    End => pos == text.length()
    WordBoundary => {
      let left = pos > 0 && is_word_char(text[pos - 1])
      let right = pos < text.length() && is_word_char(text[pos])
      left != right
    }
    NonWordBoundary => {
      let left = pos > 0 && is_word_char(text[pos - 1])
      let right = pos < text.length() && is_word_char(text[pos])
      left == right
    }
  }
}

///|
fn add_state_closure(
  insts : Array[NfaInst],
  text : Array[Char],
  pos : Int32,
  state : Int32,
  visited : Array[Bool],
  out : Array[Int32],
) -> Unit {
  let stack : Array[Int32] = [state]
  while stack.length() > 0 {
    let s = stack.pop().unwrap()
    if visited[s] {
      continue
    }
    visited[s] = true
    match insts[s] {
      Jump(next) => stack.push(next)
      Split(a, b) => {
        stack.push(b)
        stack.push(a)
      }
      Anchor(anc, next) => if check_anchor(anc, text, pos) { stack.push(next) }
      _ => out.push(s)
    }
  }
}

///|
fn run_nfa_from(
  insts : Array[NfaInst],
  start_state : Int32,
  text : Array[Char],
  start_pos : Int32,
) -> Bool {
  let num_states = insts.length()
  let mut cur : Array[Int32] = []
  let mut visited = Array::make(num_states, false)
  add_state_closure(insts, text, start_pos, start_state, visited, cur)
  for s in cur {
    match insts[s] {
      Match => return true
      _ => ()
    }
  }
  let mut pos = start_pos
  while pos < text.length() && cur.length() > 0 {
    let c = text[pos]
    let next : Array[Int32] = []
    visited = Array::make(num_states, false)
    for s in cur {
      match insts[s] {
        Char(cls, ci, target) =>
          if match_char_class(cls, c, ci) {
            add_state_closure(insts, text, pos + 1, target, visited, next)
          }
        _ => ()
      }
    }
    for s in next {
      match insts[s] {
        Match => return true
        _ => ()
      }
    }
    cur = next
    pos += 1
  }
  false
}

///|
/// Validates that `pattern` is supported and syntactically well-formed.
pub fn validate_regex(pattern : String) -> Unit raise SigmaError {
  let _ = parse_regex_ast(pattern)
}

///|
/// Matches `text` against `pattern` using a bounded Thompson NFA simulation
/// (guaranteed polynomial time, immune to catastrophic backtracking / ReDoS).
/// Search is unanchored by default per Sigma `|re` semantics; use `^` and `$` to anchor.
pub fn regex_match(
  pattern : String,
  text : String,
  case_insensitive~ : Bool = false,
) -> Bool raise SigmaError {
  let ast = parse_regex_ast(pattern)
  let insts : Array[NfaInst] = [Match]
  let start = compile_ast(insts, ast, case_insensitive, 0)
  let chars = chars_of(text)
  for pos = 0; pos <= chars.length(); pos = pos + 1 {
    if run_nfa_from(insts, start, chars, pos) {
      return true
    }
  }
  false
}
