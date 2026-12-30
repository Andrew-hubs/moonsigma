///|
/// Encodes a MoonBit `String` into standard UTF-8 bytes.
pub fn utf8_bytes(s : String) -> Array[Byte] {
  let out : Array[Byte] = []
  for c in s {
    let cp = c.to_int()
    if cp <= 0x7F {
      out.push(cp.to_byte())
    } else if cp <= 0x7FF {
      out.push((0xC0 | (cp >> 6)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp <= 0xFFFF {
      out.push((0xE0 | (cp >> 12)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      out.push((0xF0 | (cp >> 18)).to_byte())
      out.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  out
}

///|
/// Encodes a `String` into UTF-16LE bytes (used by Sigma `wide` / `utf16le`).
pub fn encode_utf16le(s : String) -> Array[Byte] {
  let out : Array[Byte] = []
  for c in s {
    let cp = c.to_int()
    if cp <= 0xFFFF {
      out.push((cp & 0xFF).to_byte())
      out.push(((cp >> 8) & 0xFF).to_byte())
    } else {
      let adj = cp - 0x10000
      let hi = 0xD800 | (adj >> 10)
      let lo = 0xDC00 | (adj & 0x3FF)
      out.push((hi & 0xFF).to_byte())
      out.push(((hi >> 8) & 0xFF).to_byte())
      out.push((lo & 0xFF).to_byte())
      out.push(((lo >> 8) & 0xFF).to_byte())
    }
  }
  out
}

///|
/// Encodes a `String` into UTF-16BE bytes (used by Sigma `utf16be`).
pub fn encode_utf16be(s : String) -> Array[Byte] {
  let out : Array[Byte] = []
  for c in s {
    let cp = c.to_int()
    if cp <= 0xFFFF {
      out.push(((cp >> 8) & 0xFF).to_byte())
      out.push((cp & 0xFF).to_byte())
    } else {
      let adj = cp - 0x10000
      let hi = 0xD800 | (adj >> 10)
      let lo = 0xDC00 | (adj & 0x3FF)
      out.push(((hi >> 8) & 0xFF).to_byte())
      out.push((hi & 0xFF).to_byte())
      out.push(((lo >> 8) & 0xFF).to_byte())
      out.push((lo & 0xFF).to_byte())
    }
  }
  out
}

///|
/// Encodes a `String` into UTF-16LE bytes prefixed with a BOM (`0xFF, 0xFE`).
pub fn encode_utf16_bom(s : String) -> Array[Byte] {
  let out : Array[Byte] = [b'\xFF', b'\xFE']
  for b in encode_utf16le(s) {
    out.push(b)
  }
  out
}

///|
const B64_ALPHABET : String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

///|
/// Encodes raw bytes using RFC 4648 standard Base64 with `=` padding.
pub fn encode_base64(bytes : Array[Byte]) -> String {
  let alpha = chars_of(B64_ALPHABET)
  let buf = StringBuilder()
  let n = bytes.length()
  let mut i = 0
  while i < n {
    let b0 = bytes[i].to_int() & 0xFF
    let has1 = i + 1 < n
    let has2 = i + 2 < n
    let b1 = if has1 { bytes[i + 1].to_int() & 0xFF } else { 0 }
    let b2 = if has2 { bytes[i + 2].to_int() & 0xFF } else { 0 }
    let triple = (b0 << 16) | (b1 << 8) | b2
    buf.write_char(alpha[(triple >> 18) & 0x3F])
    buf.write_char(alpha[(triple >> 12) & 0x3F])
    if has1 {
      buf.write_char(alpha[(triple >> 6) & 0x3F])
    } else {
      buf.write_char('=')
    }
    if has2 {
      buf.write_char(alpha[triple & 0x3F])
    } else {
      buf.write_char('=')
    }
    i += 3
  }
  buf.to_string()
}

///|
/// Generates the 3 alignment-invariant Base64 substring variants defined by
/// the Sigma Specification `base64offset` modifier.
pub fn encode_base64_offset(bytes : Array[Byte]) -> Array[String] {
  if bytes.length() == 0 {
    return [""]
  }
  let results : Array[String] = []
  let head_drops = [0, 2, 3]
  for offset = 0; offset < 3; offset = offset + 1 {
    let padded : Array[Byte] = []
    for z = 0; z < offset; z = z + 1 {
      padded.push(b'\x00')
    }
    for b in bytes {
      padded.push(b)
    }
    let enc = chars_of(encode_base64(padded))
    let start = head_drops[offset]
    let rem = padded.length() % 3
    let tail_drop = if rem == 0 { 0 } else if rem == 1 { 3 } else { 2 }
    let end = enc.length() - tail_drop
    if end >= start {
      results.push(string_from_chars(enc, start, end))
    }
  }
  results
}

///|
/// Expands Windows command-line switch variants for the Sigma `windash` modifier.
/// Replaces leading/spaced `-` and `/` switch prefixes with `-`, `/`, en-dash,
/// em-dash, and horizontal bar.
pub fn expand_windash(s : String) -> Array[String] {
  let chars = chars_of(s)
  let n = chars.length()
  let switch_positions : Array[Int32] = []
  for i = 0; i < n; i = i + 1 {
    let c = chars[i]
    let is_dash = c == '-' ||
      c == '/' ||
      c == '\u2013' ||
      c == '\u2014' ||
      c == '\u2015'
    if is_dash {
      let at_start = i == 0
      let prev_ws = i > 0 && is_ws(chars[i - 1])
      let next_alnum = i + 1 < n &&
        (
          (chars[i + 1] >= 'a' && chars[i + 1] <= 'z') ||
          (chars[i + 1] >= 'A' && chars[i + 1] <= 'Z') ||
          (chars[i + 1] >= '0' && chars[i + 1] <= '9')
        )
      if (at_start || prev_ws) && next_alnum {
        switch_positions.push(i)
      }
    }
  }
  if switch_positions.length() == 0 {
    return [s]
  }
  let dash_chars : Array[Char] = ['-', '/', '\u2013', '\u2014', '\u2015']
  let out : Array[String] = []
  for d in dash_chars {
    let buf = StringBuilder()
    let mut sp_idx = 0
    for i = 0; i < n; i = i + 1 {
      if sp_idx < switch_positions.length() && switch_positions[sp_idx] == i {
        buf.write_char(d)
        sp_idx += 1
      } else {
        buf.write_char(chars[i])
      }
    }
    out.push(buf.to_string())
  }
  out
}

///|
/// Substitutes `%name%` placeholders inside `s` using the provided mapping.
pub fn expand_placeholders(
  s : String,
  placeholders : Map[String, Array[String]],
) -> Array[String] {
  let chars = chars_of(s)
  let n = chars.length()
  let mut i = 0
  while i < n {
    if chars[i] == '%' {
      let mut j = i + 1
      while j < n && chars[j] != '%' {
        j += 1
      }
      if j < n && j > i + 1 {
        let name = string_from_chars(chars, i + 1, j)
        match placeholders.get(name) {
          Some(vals) => {
            let prefix = string_from_chars(chars, 0, i)
            let suffix = string_from_chars(chars, j + 1, n)
            let results : Array[String] = []
            for v in vals {
              let combined = prefix + v + suffix
              for expanded in expand_placeholders(combined, placeholders) {
                results.push(expanded)
              }
            }
            return results
          }
          None => ()
        }
      }
    }
    i += 1
  }
  [s]
}

///|
/// Token representing one atom of a Sigma wildcard pattern (`*`, `?`, or literal char).
priv enum WildAtom {
  Star
  AnyChar
  Lit(Char)
}

///|
fn parse_wildcard_pattern(
  pattern : String,
  case_sensitive : Bool,
) -> Array[WildAtom] {
  let src = if case_sensitive { pattern } else { pattern.to_lower() }
  let chars = chars_of(src)
  let out : Array[WildAtom] = []
  let mut i = 0
  while i < chars.length() {
    let c = chars[i]
    if c == '\\' && i + 1 < chars.length() {
      let next = chars[i + 1]
      if next == '*' || next == '?' || next == '\\' {
        out.push(Lit(next))
        i += 2
        continue
      }
    }
    if c == '*' {
      // Collapse consecutive stars
      if out.length() == 0 {
        out.push(Star)
      } else {
        match out[out.length() - 1] {
          Star => ()
          _ => out.push(Star)
        }
      }
    } else if c == '?' {
      out.push(AnyChar)
    } else {
      out.push(Lit(c))
    }
    i += 1
  }
  out
}

///|
/// Matches `text` against a Sigma wildcard pattern supporting `*`, `?`, and
/// backslash escapes (`\*`, `\?`, `\\`) in guaranteed O(N*M) time with O(1) extra space.
pub fn wildcard_match(
  pattern : String,
  text : String,
  case_sensitive : Bool,
) -> Bool {
  let p = parse_wildcard_pattern(pattern, case_sensitive)
  let t = chars_of(if case_sensitive { text } else { text.to_lower() })
  let mut pi = 0
  let mut ti = 0
  let mut star_idx = -1
  let mut match_idx = 0
  while ti < t.length() {
    if pi < p.length() {
      match p[pi] {
        AnyChar => {
          pi += 1
          ti += 1
          continue
        }
        Lit(ch) =>
          if ch == t[ti] {
            pi += 1
            ti += 1
            continue
          }
        Star => {
          star_idx = pi
          match_idx = ti
          pi += 1
          continue
        }
      }
    }
    if star_idx != -1 {
      pi = star_idx + 1
      match_idx += 1
      ti = match_idx
    } else {
      return false
    }
  }
  while pi < p.length() {
    match p[pi] {
      Star => pi += 1
      _ => break
    }
  }
  pi == p.length()
}

///|
/// Checks whether `text` contains a pattern (literal or wildcard) without escaping special chars.
fn literal_match(
  needle : String,
  haystack : String,
  contains_mod : Bool,
  startswith_mod : Bool,
  endswith_mod : Bool,
  case_sensitive : Bool,
) -> Bool {
  let h = if case_sensitive { haystack } else { haystack.to_lower() }
  let n = if case_sensitive { needle } else { needle.to_lower() }
  if contains_mod {
    h.contains(n)
  } else if startswith_mod && endswith_mod {
    h == n
  } else if startswith_mod {
    h.has_prefix(n)
  } else if endswith_mod {
    h.has_suffix(n)
  } else {
    h == n
  }
}

///|
fn has_modifier(mods : Array[Modifier], target : Modifier) -> Bool {
  for m in mods {
    if m == target {
      return true
    }
  }
  false
}

///|
/// Expands a raw string pattern through Sigma's encoding/expansion modifiers
/// in declaration order (`wide`/`utf16le`/`utf16be`/`utf16`, `base64`/`base64offset`,
/// `windash`, `expand`).
pub fn expand_pattern_variants(
  raw : String,
  modifiers : Array[Modifier],
  placeholders : Map[String, Array[String]],
) -> (Array[String], Bool) {
  let mut strings : Array[String] = [raw]
  let mut byte_encoded = false
  let mut pending_bytes : Array[Array[Byte]] = []
  let mut has_bytes = false
  for m in modifiers {
    match m {
      Expand => {
        let next : Array[String] = []
        for s in strings {
          for exp in expand_placeholders(s, placeholders) {
            next.push(exp)
          }
        }
        strings = next
      }
      Windash => {
        let next : Array[String] = []
        for s in strings {
          for w in expand_windash(s) {
            next.push(w)
          }
        }
        strings = next
      }
      Wide | Utf16Le => {
        let next_b : Array[Array[Byte]] = []
        for s in strings {
          next_b.push(encode_utf16le(s))
        }
        pending_bytes = next_b
        has_bytes = true
      }
      Utf16Be => {
        let next_b : Array[Array[Byte]] = []
        for s in strings {
          next_b.push(encode_utf16be(s))
        }
        pending_bytes = next_b
        has_bytes = true
      }
      Utf16 => {
        let next_b : Array[Array[Byte]] = []
        for s in strings {
          next_b.push(encode_utf16_bom(s))
        }
        pending_bytes = next_b
        has_bytes = true
      }
      Base64 => {
        let sources = if has_bytes {
          pending_bytes
        } else {
          strings.map(fn(s) { utf8_bytes(s) })
        }
        let next : Array[String] = []
        for bs in sources {
          next.push(encode_base64(bs))
        }
        strings = next
        pending_bytes = []
        has_bytes = false
        byte_encoded = true
      }
      Base64Offset => {
        let sources = if has_bytes {
          pending_bytes
        } else {
          strings.map(fn(s) { utf8_bytes(s) })
        }
        let next : Array[String] = []
        for bs in sources {
          for v in encode_base64_offset(bs) {
            next.push(v)
          }
        }
        strings = next
        pending_bytes = []
        has_bytes = false
        byte_encoded = true
      }
      _ => ()
    }
  }
  (strings, byte_encoded)
}

///|
/// Matches a single text field value against a single pattern value with modifiers.
/// Base64/Base64Offset patterns are always matched case-sensitively.
pub fn match_text_with_modifiers(
  pattern : String,
  text : String,
  modifiers : Array[Modifier],
  placeholders : Map[String, Array[String]],
) -> Bool {
  let (variants, byte_encoded) = expand_pattern_variants(
    pattern, modifiers, placeholders,
  )
  let cased = has_modifier(modifiers, Cased) || byte_encoded
  let has_contains = has_modifier(modifiers, Contains)
  let has_starts = has_modifier(modifiers, StartsWith)
  let has_ends = has_modifier(modifiers, EndsWith)
  for v in variants {
    if byte_encoded {
      if literal_match(v, text, has_contains, has_starts, has_ends, cased) {
        return true
      }
    } else if has_contains || has_starts || has_ends {
      let wrapped = if has_contains {
        "*" + v + "*"
      } else if has_starts && has_ends {
        v
      } else if has_starts {
        v + "*"
      } else {
        "*" + v
      }
      if wildcard_match(wrapped, text, cased) {
        return true
      }
    } else if wildcard_match(v, text, cased) {
      return true
    }
  }
  false
}
