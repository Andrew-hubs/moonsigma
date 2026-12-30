///|
#derive(Debug, Eq)
pub(all) enum YamlValue {
  /// AST node for the pure-MoonBit YAML 1.2 subset parser tailored for Sigma rules.
  Null
  Bool(Bool)
  Int(Int64)
  Float(Double)
  Str(String)
  Seq(Array[YamlValue])
  Map(Array[(String, YamlValue)])
}

///|
/// Looks up a key in a `YamlValue::Map` preserving insertion order semantics.
pub fn YamlValue::get(self : YamlValue, key : String) -> YamlValue? {
  match self {
    Map(entries) => {
      for entry in entries {
        if entry.0 == key {
          return Some(entry.1)
        }
      }
      None
    }
    _ => None
  }
}

///|
/// Converts a `YamlValue` into a standard MoonBit `Json` value.
pub fn yaml_to_json(v : YamlValue) -> Json {
  match v {
    Null => Json::null()
    Bool(b) => Json::boolean(b)
    Int(i) => Json::number(i.to_double())
    Float(f) => Json::number(f)
    Str(s) => Json::string(s)
    Seq(items) => Json::array(items.map(fn(item) { yaml_to_json(item) }))
    Map(entries) => {
      let obj : Map[String, Json] = Map([])
      for entry in entries {
        obj[entry.0] = yaml_to_json(entry.1)
      }
      Json::object(obj)
    }
  }
}

///|
/// Converts a standard MoonBit `Json` value into a `YamlValue`.
pub fn json_to_yaml(j : Json) -> YamlValue {
  match j {
    Null => Null
    True => Bool(true)
    False => Bool(false)
    Number(n, ..) => {
      let truncated = n.to_int64()
      if truncated.to_double() == n &&
        !n.is_nan() &&
        !n.is_inf() &&
        n >= -9007199254740992.0 &&
        n <= 9007199254740992.0 {
        Int(truncated)
      } else {
        Float(n)
      }
    }
    String(s) => Str(s)
    Array(items) => Seq(items.map(fn(item) { json_to_yaml(item) }))
    Object(entries) => {
      let pairs : Array[(String, YamlValue)] = []
      for k, v in entries {
        pairs.push((k, json_to_yaml(v)))
      }
      Map(pairs)
    }
  }
}

///|
priv struct YamlLine {
  line_no : Int32
  indent : Int32
  content : String
  raw : String
}

///|
fn is_ws(c : Char) -> Bool {
  c == ' ' || c == '\t'
}

///|
fn chars_of(s : String) -> Array[Char] {
  let out : Array[Char] = []
  for c in s {
    out.push(c)
  }
  out
}

///|
fn string_from_chars(chars : Array[Char], start : Int32, end : Int32) -> String {
  let buf = StringBuilder()
  let mut i = start
  while i < end {
    buf.write_char(chars[i])
    i += 1
  }
  buf.to_string()
}

///|
fn trim_right_ws(s : String) -> String {
  let chars = chars_of(s)
  let mut end = chars.length()
  while end > 0 && is_ws(chars[end - 1]) {
    end -= 1
  }
  string_from_chars(chars, 0, end)
}

///|
fn trim_both_ws(s : String) -> String {
  let chars = chars_of(s)
  let mut start = 0
  let mut end = chars.length()
  while start < end && is_ws(chars[start]) {
    start += 1
  }
  while end > start && is_ws(chars[end - 1]) {
    end -= 1
  }
  string_from_chars(chars, start, end)
}

///|
fn strip_yaml_comment(line : String) -> String {
  let chars = chars_of(line)
  let n = chars.length()
  let mut i = 0
  let mut in_single = false
  let mut in_double = false
  while i < n {
    let c = chars[i]
    if in_double {
      if c == '\\' && i + 1 < n {
        i += 2
        continue
      }
      if c == '"' {
        in_double = false
      }
    } else if in_single {
      if c == '\'' {
        if i + 1 < n && chars[i + 1] == '\'' {
          i += 2
          continue
        }
        in_single = false
      }
    } else if c == '"' {
      in_double = true
    } else if c == '\'' {
      in_single = true
    } else if c == '#' && (i == 0 || is_ws(chars[i - 1])) {
      return trim_right_ws(string_from_chars(chars, 0, i))
    }
    i += 1
  }
  trim_right_ws(line)
}

///|
fn split_raw_lines(src : String) -> Array[(Int32, String)] {
  let out : Array[(Int32, String)] = []
  let chars = chars_of(src)
  let n = chars.length()
  let mut start = 0
  let mut line_no = 1
  let mut i = 0
  while i < n {
    if chars[i] == '\n' {
      let mut end = i
      if end > start && chars[end - 1] == '\r' {
        end -= 1
      }
      out.push((line_no, string_from_chars(chars, start, end)))
      line_no += 1
      start = i + 1
    }
    i += 1
  }
  if start <= n {
    let mut end = n
    if end > start && chars[end - 1] == '\r' {
      end -= 1
    }
    if start < n || out.length() == 0 {
      out.push((line_no, string_from_chars(chars, start, end)))
    }
  }
  out
}

///|
fn count_indent(raw : String, line_no : Int32) -> Int32 raise SigmaError {
  let chars = chars_of(raw)
  let mut i = 0
  while i < chars.length() {
    if chars[i] == ' ' {
      i += 1
    } else if chars[i] == '\t' {
      raise YamlError(
        line_no,
        i + 1,
        "tabs are not allowed for YAML indentation",
      )
    } else {
      break
    }
  }
  i
}

///|
fn is_doc_sep(trimmed : String, marker : String) -> Bool {
  if trimmed == marker {
    return true
  }
  if trimmed.length() > marker.length() && trimmed.has_prefix(marker) {
    let rest = chars_of(trimmed)
    return is_ws(rest[marker.length()])
  }
  false
}

///|
fn hex_digit(c : Char) -> Int32? {
  if c >= '0' && c <= '9' {
    Some(c.to_int() - '0'.to_int())
  } else if c >= 'a' && c <= 'f' {
    Some(c.to_int() - 'a'.to_int() + 10)
  } else if c >= 'A' && c <= 'F' {
    Some(c.to_int() - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
fn parse_hex_escape(
  chars : Array[Char],
  start : Int32,
  digits : Int32,
  line_no : Int32,
) -> Char raise SigmaError {
  if start + digits > chars.length() {
    raise YamlError(line_no, start + 1, "incomplete unicode/hex escape")
  }
  let mut code = 0
  for k = 0; k < digits; k = k + 1 {
    match hex_digit(chars[start + k]) {
      Some(d) => code = code * 16 + d
      None =>
        raise YamlError(line_no, start + k + 1, "invalid hex digit in escape")
    }
  }
  match code.to_char() {
    Some(ch) => ch
    None => raise YamlError(line_no, start + 1, "invalid unicode scalar value")
  }
}

///|
fn parse_double_quoted(
  chars : Array[Char],
  start : Int32,
  line_no : Int32,
) -> (String, Int32) raise SigmaError {
  let buf = StringBuilder()
  let n = chars.length()
  let mut i = start + 1
  while i < n {
    let c = chars[i]
    if c == '"' {
      return (buf.to_string(), i + 1)
    }
    if c == '\\' {
      if i + 1 >= n {
        raise YamlError(
          line_no,
          i + 1,
          "unterminated escape in double-quoted string",
        )
      }
      let next = chars[i + 1]
      match next {
        'n' => {
          buf.write_char('\n')
          i += 2
        }
        'r' => {
          buf.write_char('\r')
          i += 2
        }
        't' => {
          buf.write_char('\t')
          i += 2
        }
        '0' => {
          buf.write_char('\u0000')
          i += 2
        }
        '\\' => {
          buf.write_char('\\')
          i += 2
        }
        '"' => {
          buf.write_char('"')
          i += 2
        }
        '/' => {
          buf.write_char('/')
          i += 2
        }
        ' ' => {
          buf.write_char(' ')
          i += 2
        }
        'x' => {
          let ch = parse_hex_escape(chars, i + 2, 2, line_no)
          buf.write_char(ch)
          i += 4
        }
        'u' => {
          let ch = parse_hex_escape(chars, i + 2, 4, line_no)
          buf.write_char(ch)
          i += 6
        }
        other =>
          raise YamlError(
            line_no,
            i + 2,
            "unsupported escape sequence \\\{other}",
          )
      }
    } else {
      buf.write_char(c)
      i += 1
    }
  }
  raise YamlError(line_no, start + 1, "unterminated double-quoted string")
}

///|
fn parse_single_quoted(
  chars : Array[Char],
  start : Int32,
  line_no : Int32,
) -> (String, Int32) raise SigmaError {
  let buf = StringBuilder()
  let n = chars.length()
  let mut i = start + 1
  while i < n {
    let c = chars[i]
    if c == '\'' {
      if i + 1 < n && chars[i + 1] == '\'' {
        buf.write_char('\'')
        i += 2
      } else {
        return (buf.to_string(), i + 1)
      }
    } else {
      buf.write_char(c)
      i += 1
    }
  }
  raise YamlError(line_no, start + 1, "unterminated single-quoted string")
}

///|
fn try_parse_int64(s : String) -> Int64? {
  let chars = chars_of(s)
  let n = chars.length()
  if n == 0 {
    return None
  }
  let mut i = 0
  let mut neg = false
  if chars[0] == '-' {
    neg = true
    i = 1
  } else if chars[0] == '+' {
    i = 1
  }
  if i >= n {
    return None
  }
  // Hex integer support (0x...)
  if i + 2 < n &&
    chars[i] == '0' &&
    (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
    let mut acc : Int64 = 0L
    let mut j = i + 2
    while j < n {
      match hex_digit(chars[j]) {
        Some(d) => acc = acc * 16L + d.to_int64()
        None => return None
      }
      j += 1
    }
    return Some(if neg { -acc } else { acc })
  }
  let mut digits = 0
  let mut j = i
  while j < n {
    let c = chars[j]
    if c >= '0' && c <= '9' {
      digits += 1
    } else {
      return None
    }
    j += 1
  }
  if digits == 0 {
    return None
  }
  // Avoid silently truncating leading-zero identifiers like "007"
  if digits > 1 && chars[i] == '0' {
    return None
  }
  try {
    let val = @string.parse_int64(s)
    Some(val)
  } catch {
    _ => None
  }
}

///|
fn try_parse_float(s : String) -> Double? {
  let chars = chars_of(s)
  let n = chars.length()
  if n == 0 {
    return None
  }
  let mut has_dot = false
  let mut has_exp = false
  let mut has_digit = false
  let mut i = 0
  if chars[0] == '-' || chars[0] == '+' {
    i = 1
  }
  if i >= n {
    return None
  }
  while i < n {
    let c = chars[i]
    if c >= '0' && c <= '9' {
      has_digit = true
    } else if c == '.' && !has_dot && !has_exp {
      has_dot = true
    } else if (c == 'e' || c == 'E') && !has_exp && has_digit {
      has_exp = true
      if i + 1 < n && (chars[i + 1] == '+' || chars[i + 1] == '-') {
        i += 1
      }
      if i + 1 >= n {
        return None
      }
    } else {
      return None
    }
    i += 1
  }
  if !has_digit || (!has_dot && !has_exp) {
    return None
  }
  try {
    let val = @string.parse_double(s)
    Some(val)
  } catch {
    _ => None
  }
}

///|
fn parse_plain_scalar(s : String) -> YamlValue {
  let t = trim_both_ws(s)
  match t {
    "" | "null" | "Null" | "NULL" | "~" => Null
    "true" | "True" | "TRUE" => Bool(true)
    "false" | "False" | "FALSE" => Bool(false)
    _ =>
      match try_parse_int64(t) {
        Some(i) => Int(i)
        None =>
          match try_parse_float(t) {
            Some(f) => Float(f)
            None => Str(t)
          }
      }
  }
}

///|
/// Finds the index of the YAML mapping separator `:` outside quotes/brackets.
/// Returns `None` if no mapping separator exists on this line.
fn find_mapping_colon(s : String) -> Int32? {
  let chars = chars_of(s)
  let n = chars.length()
  let mut i = 0
  let mut in_single = false
  let mut in_double = false
  let mut bracket_depth = 0
  let mut brace_depth = 0
  while i < n {
    let c = chars[i]
    if in_double {
      if c == '\\' && i + 1 < n {
        i += 2
        continue
      }
      if c == '"' {
        in_double = false
      }
    } else if in_single {
      if c == '\'' {
        if i + 1 < n && chars[i + 1] == '\'' {
          i += 2
          continue
        }
        in_single = false
      }
    } else if c == '"' {
      in_double = true
    } else if c == '\'' {
      in_single = true
    } else if c == '[' {
      bracket_depth += 1
    } else if c == ']' {
      if bracket_depth > 0 {
        bracket_depth -= 1
      }
    } else if c == '{' {
      brace_depth += 1
    } else if c == '}' {
      if brace_depth > 0 {
        brace_depth -= 1
      }
    } else if c == ':' && bracket_depth == 0 && brace_depth == 0 {
      if i + 1 == n || is_ws(chars[i + 1]) {
        return Some(i)
      }
    }
    i += 1
  }
  None
}

///|
fn parse_key_string(
  raw_key : String,
  line_no : Int32,
) -> String raise SigmaError {
  let t = trim_both_ws(raw_key)
  let chars = chars_of(t)
  if chars.length() == 0 {
    raise YamlError(line_no, 1, "empty mapping key")
  }
  if chars[0] == '"' {
    let (s, end) = parse_double_quoted(chars, 0, line_no)
    if end != chars.length() {
      raise YamlError(
        line_no,
        end + 1,
        "unexpected trailing text after quoted key",
      )
    }
    s
  } else if chars[0] == '\'' {
    let (s, end) = parse_single_quoted(chars, 0, line_no)
    if end != chars.length() {
      raise YamlError(
        line_no,
        end + 1,
        "unexpected trailing text after quoted key",
      )
    }
    s
  } else {
    t
  }
}

///|
fn skip_flow_ws(chars : Array[Char], pos : Int32) -> Int32 {
  let mut i = pos
  while i < chars.length() &&
        (is_ws(chars[i]) || chars[i] == '\n' || chars[i] == '\r') {
    i += 1
  }
  i
}

///|
fn parse_flow_value(
  chars : Array[Char],
  pos : Int32,
  line_no : Int32,
) -> (YamlValue, Int32) raise SigmaError {
  let i = skip_flow_ws(chars, pos)
  if i >= chars.length() {
    raise YamlError(line_no, i + 1, "unexpected end of flow value")
  }
  let c = chars[i]
  if c == '[' {
    parse_flow_seq(chars, i, line_no)
  } else if c == '{' {
    parse_flow_map(chars, i, line_no)
  } else if c == '"' {
    let (s, next) = parse_double_quoted(chars, i, line_no)
    (Str(s), next)
  } else if c == '\'' {
    let (s, next) = parse_single_quoted(chars, i, line_no)
    (Str(s), next)
  } else {
    let mut j = i
    while j < chars.length() {
      let ch = chars[j]
      if ch == ',' || ch == ']' || ch == '}' {
        break
      }
      j += 1
    }
    let raw = string_from_chars(chars, i, j)
    (parse_plain_scalar(raw), j)
  }
}

///|
fn parse_flow_seq(
  chars : Array[Char],
  start : Int32,
  line_no : Int32,
) -> (YamlValue, Int32) raise SigmaError {
  let items : Array[YamlValue] = []
  let mut i = skip_flow_ws(chars, start + 1)
  if i < chars.length() && chars[i] == ']' {
    return (Seq(items), i + 1)
  }
  while i < chars.length() {
    let (val, next) = parse_flow_value(chars, i, line_no)
    items.push(val)
    i = skip_flow_ws(chars, next)
    if i >= chars.length() {
      raise YamlError(line_no, start + 1, "unterminated flow sequence '['")
    }
    if chars[i] == ',' {
      i = skip_flow_ws(chars, i + 1)
      if i < chars.length() && chars[i] == ']' {
        return (Seq(items), i + 1)
      }
    } else if chars[i] == ']' {
      return (Seq(items), i + 1)
    } else {
      raise YamlError(line_no, i + 1, "expected ',' or ']' in flow sequence")
    }
  }
  raise YamlError(line_no, start + 1, "unterminated flow sequence '['")
}

///|
fn parse_flow_map(
  chars : Array[Char],
  start : Int32,
  line_no : Int32,
) -> (YamlValue, Int32) raise SigmaError {
  let entries : Array[(String, YamlValue)] = []
  let mut i = skip_flow_ws(chars, start + 1)
  if i < chars.length() && chars[i] == '}' {
    return (Map(entries), i + 1)
  }
  while i < chars.length() {
    let key = if chars[i] == '"' {
      let (s, next) = parse_double_quoted(chars, i, line_no)
      i = skip_flow_ws(chars, next)
      s
    } else if chars[i] == '\'' {
      let (s, next) = parse_single_quoted(chars, i, line_no)
      i = skip_flow_ws(chars, next)
      s
    } else {
      let kstart = i
      while i < chars.length() &&
            chars[i] != ':' &&
            chars[i] != ',' &&
            chars[i] != '}' {
        i += 1
      }
      trim_both_ws(string_from_chars(chars, kstart, i))
    }
    if i >= chars.length() || chars[i] != ':' {
      raise YamlError(line_no, i + 1, "expected ':' in flow mapping")
    }
    i = skip_flow_ws(chars, i + 1)
    let (val, next) = parse_flow_value(chars, i, line_no)
    entries.push((key, val))
    i = skip_flow_ws(chars, next)
    if i >= chars.length() {
      raise YamlError(line_no, start + 1, "unterminated flow mapping '{'")
    }
    if chars[i] == ',' {
      i = skip_flow_ws(chars, i + 1)
      if i < chars.length() && chars[i] == '}' {
        return (Map(entries), i + 1)
      }
    } else if chars[i] == '}' {
      return (Map(entries), i + 1)
    } else {
      raise YamlError(line_no, i + 1, "expected ',' or '}' in flow mapping")
    }
  }
  raise YamlError(line_no, start + 1, "unterminated flow mapping '{'")
}

///|
fn parse_inline_value(
  text : String,
  line_no : Int32,
) -> YamlValue raise SigmaError {
  let t = trim_both_ws(text)
  if t.length() == 0 {
    return Null
  }
  let chars = chars_of(t)
  let c = chars[0]
  if c == '[' {
    let (val, end) = parse_flow_seq(chars, 0, line_no)
    if skip_flow_ws(chars, end) != chars.length() {
      raise YamlError(line_no, end + 1, "unexpected trailing content after ']'")
    }
    val
  } else if c == '{' {
    let (val, end) = parse_flow_map(chars, 0, line_no)
    if skip_flow_ws(chars, end) != chars.length() {
      raise YamlError(line_no, end + 1, "unexpected trailing content after '}'")
    }
    val
  } else if c == '"' {
    let (s, end) = parse_double_quoted(chars, 0, line_no)
    if skip_flow_ws(chars, end) != chars.length() {
      raise YamlError(
        line_no,
        end + 1,
        "unexpected trailing content after '\"'",
      )
    }
    Str(s)
  } else if c == '\'' {
    let (s, end) = parse_single_quoted(chars, 0, line_no)
    if skip_flow_ws(chars, end) != chars.length() {
      raise YamlError(
        line_no,
        end + 1,
        "unexpected trailing content after '\\''",
      )
    }
    Str(s)
  } else {
    parse_plain_scalar(t)
  }
}

///|
fn is_block_scalar_header(text : String) -> (Bool, Char, Int32)? {
  let t = trim_both_ws(text)
  let chars = chars_of(t)
  if chars.length() == 0 {
    return None
  }
  let style = chars[0]
  if style != '|' && style != '>' {
    return None
  }
  let mut chomp = 'c' // clip
  let mut i = 1
  if i < chars.length() && (chars[i] == '-' || chars[i] == '+') {
    chomp = chars[i]
    i += 1
  }
  if i != chars.length() {
    return None
  }
  Some((style == '>', chomp, 0))
}

///|
fn parse_block_scalar(
  raw_lines : Array[(Int32, String)],
  start_idx : Int32,
  parent_indent : Int32,
  folded : Bool,
  chomp : Char,
) -> (String, Int32) {
  let collected : Array[String] = []
  let mut block_indent : Int32? = None
  let mut i = start_idx
  while i < raw_lines.length() {
    let raw = raw_lines[i].1
    let chars = chars_of(raw)
    let mut sp = 0
    while sp < chars.length() && chars[sp] == ' ' {
      sp += 1
    }
    if sp == chars.length() {
      // Blank line inside block scalar
      collected.push("")
      i += 1
      continue
    }
    if sp <= parent_indent {
      break
    }
    let bi = match block_indent {
      Some(b) => b
      None => {
        block_indent = Some(sp)
        sp
      }
    }
    if sp < bi {
      break
    }
    collected.push(string_from_chars(chars, bi, chars.length()))
    i += 1
  }
  // Remove trailing empty lines if strip/clip, count them
  let mut last_non_empty = collected.length()
  while last_non_empty > 0 && collected[last_non_empty - 1].length() == 0 {
    last_non_empty -= 1
  }
  if last_non_empty == 0 {
    return ("", i)
  }
  let buf = StringBuilder()
  if folded {
    for k = 0; k < last_non_empty; k = k + 1 {
      let line = collected[k]
      if k > 0 {
        if line.length() == 0 || collected[k - 1].length() == 0 {
          buf.write_char('\n')
        } else {
          buf.write_char(' ')
        }
      }
      buf.write_string(line)
    }
  } else {
    for k = 0; k < last_non_empty; k = k + 1 {
      if k > 0 {
        buf.write_char('\n')
      }
      buf.write_string(collected[k])
    }
  }
  match chomp {
    '-' => ()
    '+' => {
      let trailing = collected.length() - last_non_empty
      for k = 0; k < trailing + 1; k = k + 1 {
        buf.write_char('\n')
      }
    }
    _ => buf.write_char('\n')
  }
  (buf.to_string(), i)
}

///|
priv struct YamlCursor {
  lines : Array[YamlLine]
  raw_lines : Array[(Int32, String)]
  mut pos : Int32
}

///|
fn find_raw_index(raw_lines : Array[(Int32, String)], line_no : Int32) -> Int32 {
  let mut i = 0
  while i < raw_lines.length() {
    if raw_lines[i].0 == line_no {
      return i
    }
    i += 1
  }
  raw_lines.length()
}

///|
fn advance_past_raw_index(cursor : YamlCursor, end_raw_idx : Int32) -> Unit {
  let end_line_no = if end_raw_idx < cursor.raw_lines.length() {
    cursor.raw_lines[end_raw_idx].0
  } else {
    2147483647
  }
  while cursor.pos < cursor.lines.length() &&
        cursor.lines[cursor.pos].line_no < end_line_no {
    cursor.pos += 1
  }
}

///|
fn is_seq_item(content : String) -> Bool {
  if content == "-" {
    return true
  }
  if content.length() >= 2 && content.has_prefix("-") {
    let chars = chars_of(content)
    return is_ws(chars[1])
  }
  false
}

///|
fn parse_node(
  cursor : YamlCursor,
  min_indent : Int32,
) -> YamlValue raise SigmaError {
  if cursor.pos >= cursor.lines.length() {
    return Null
  }
  let cur = cursor.lines[cursor.pos]
  if cur.indent < min_indent {
    return Null
  }
  if is_seq_item(cur.content) {
    parse_block_seq(cursor, cur.indent)
  } else {
    match find_mapping_colon(cur.content) {
      Some(_) => parse_block_map(cursor, cur.indent)
      None => {
        cursor.pos += 1
        match is_block_scalar_header(cur.content) {
          Some((folded, chomp, _)) => {
            let ri = find_raw_index(cursor.raw_lines, cur.line_no)
            let (s, end_ri) = parse_block_scalar(
              cursor.raw_lines,
              ri + 1,
              cur.indent,
              folded,
              chomp,
            )
            advance_past_raw_index(cursor, end_ri)
            Str(s)
          }
          None => parse_inline_value(cur.content, cur.line_no)
        }
      }
    }
  }
}

///|
fn parse_block_seq(
  cursor : YamlCursor,
  seq_indent : Int32,
) -> YamlValue raise SigmaError {
  let items : Array[YamlValue] = []
  while cursor.pos < cursor.lines.length() {
    let cur = cursor.lines[cursor.pos]
    if cur.indent < seq_indent || !is_seq_item(cur.content) {
      break
    }
    if cur.indent > seq_indent {
      raise YamlError(
        cur.line_no,
        cur.indent + 1,
        "unexpected indentation in sequence",
      )
    }
    let after_dash_raw = if cur.content.length() == 1 {
      ""
    } else {
      let chars = chars_of(cur.content)
      string_from_chars(chars, 1, chars.length())
    }
    let mut lead_ws = 0
    let after_chars = chars_of(after_dash_raw)
    while lead_ws < after_chars.length() && is_ws(after_chars[lead_ws]) {
      lead_ws += 1
    }
    let item_text = trim_both_ws(after_dash_raw)
    let virtual_indent = seq_indent + 1 + lead_ws
    if item_text.length() == 0 {
      cursor.pos += 1
      if cursor.pos < cursor.lines.length() &&
        cursor.lines[cursor.pos].indent > seq_indent {
        items.push(parse_node(cursor, cursor.lines[cursor.pos].indent))
      } else {
        items.push(Null)
      }
    } else {
      match is_block_scalar_header(item_text) {
        Some((folded, chomp, _)) => {
          cursor.pos += 1
          let ri = find_raw_index(cursor.raw_lines, cur.line_no)
          let (s, end_ri) = parse_block_scalar(
            cursor.raw_lines,
            ri + 1,
            seq_indent,
            folded,
            chomp,
          )
          advance_past_raw_index(cursor, end_ri)
          items.push(Str(s))
        }
        None =>
          match find_mapping_colon(item_text) {
            Some(_) => {
              // Compact nested mapping inside sequence item: `- key: val`
              cursor.lines[cursor.pos] = {
                line_no: cur.line_no,
                indent: virtual_indent,
                content: item_text,
                raw: cur.raw,
              }
              items.push(parse_block_map(cursor, virtual_indent))
            }
            None => {
              cursor.pos += 1
              items.push(parse_inline_value(item_text, cur.line_no))
            }
          }
      }
    }
  }
  Seq(items)
}

///|
fn parse_block_map(
  cursor : YamlCursor,
  map_indent : Int32,
) -> YamlValue raise SigmaError {
  let entries : Array[(String, YamlValue)] = []
  while cursor.pos < cursor.lines.length() {
    let cur = cursor.lines[cursor.pos]
    if cur.indent < map_indent {
      break
    }
    if cur.indent > map_indent {
      raise YamlError(
        cur.line_no,
        cur.indent + 1,
        "unexpected indentation in mapping",
      )
    }
    if is_seq_item(cur.content) {
      break
    }
    match find_mapping_colon(cur.content) {
      Some(colon_idx) => {
        let chars = chars_of(cur.content)
        let key_raw = string_from_chars(chars, 0, colon_idx)
        let val_raw = if colon_idx + 1 < chars.length() {
          string_from_chars(chars, colon_idx + 1, chars.length())
        } else {
          ""
        }
        let key = parse_key_string(key_raw, cur.line_no)
        let val_text = trim_both_ws(val_raw)
        cursor.pos += 1
        let value = if val_text.length() == 0 {
          if cursor.pos < cursor.lines.length() {
            let next_line = cursor.lines[cursor.pos]
            if next_line.indent > map_indent ||
              (next_line.indent == map_indent && is_seq_item(next_line.content)) {
              parse_node(cursor, next_line.indent)
            } else {
              Null
            }
          } else {
            Null
          }
        } else {
          match is_block_scalar_header(val_text) {
            Some((folded, chomp, _)) => {
              let ri = find_raw_index(cursor.raw_lines, cur.line_no)
              let (s, end_ri) = parse_block_scalar(
                cursor.raw_lines,
                ri + 1,
                map_indent,
                folded,
                chomp,
              )
              advance_past_raw_index(cursor, end_ri)
              Str(s)
            }
            None => parse_inline_value(val_text, cur.line_no)
          }
        }
        entries.push((key, value))
      }
      None =>
        raise YamlError(
          cur.line_no,
          cur.indent + 1,
          "expected mapping entry 'key: value'",
        )
    }
  }
  Map(entries)
}

///|
/// Parses a multi-document YAML stream (separated by `---` / `...`) into an array of `YamlValue`.
pub fn parse_yaml_documents(src : String) -> Array[YamlValue] raise SigmaError {
  let raw_lines = split_raw_lines(src)
  let docs : Array[YamlValue] = []
  let mut cur_lines : Array[YamlLine] = []
  for pair in raw_lines {
    let line_no = pair.0
    let raw = pair.1
    let stripped = strip_yaml_comment(raw)
    if stripped.length() == 0 {
      continue
    }
    let indent = count_indent(raw, line_no)
    let content = trim_both_ws(stripped)
    if indent == 0 && (is_doc_sep(content, "---") || is_doc_sep(content, "...")) {
      if cur_lines.length() > 0 {
        let cursor : YamlCursor = { lines: cur_lines, raw_lines, pos: 0, }
        docs.push(parse_node(cursor, 0))
        cur_lines = []
      }
      continue
    }
    cur_lines.push({ line_no, indent, content, raw, })
  }
  if cur_lines.length() > 0 {
    let cursor : YamlCursor = { lines: cur_lines, raw_lines, pos: 0, }
    docs.push(parse_node(cursor, 0))
  }
  docs
}

///|
/// Parses a single YAML document into a `YamlValue`.
pub fn parse_yaml(src : String) -> YamlValue raise SigmaError {
  let docs = parse_yaml_documents(src)
  if docs.length() == 0 {
    Null
  } else {
    docs[0]
  }
}
