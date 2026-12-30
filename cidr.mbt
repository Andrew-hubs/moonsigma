///|
fn split_char(s : String, sep : Char) -> Array[String] {
  let chars = chars_of(s)
  let out : Array[String] = []
  let mut start = 0
  let mut i = 0
  while i < chars.length() {
    if chars[i] == sep {
      out.push(string_from_chars(chars, start, i))
      start = i + 1
    }
    i += 1
  }
  out.push(string_from_chars(chars, start, chars.length()))
  out
}

///|
fn parse_decimal_uint(
  s : String,
  max_val : Int32,
  allow_leading_zero : Bool,
) -> Int32? {
  let chars = chars_of(s)
  if chars.length() == 0 {
    return None
  }
  if !allow_leading_zero && chars.length() > 1 && chars[0] == '0' {
    return None
  }
  let mut acc = 0
  for c in chars {
    if c < '0' || c > '9' {
      return None
    }
    acc = acc * 10 + (c.to_int() - '0'.to_int())
    if acc > max_val {
      return None
    }
  }
  Some(acc)
}

///|
/// Parses a strict IPv4 address (`a.b.c.d`) into a 32-bit unsigned integer.
pub fn parse_ipv4(s : String) -> UInt32? {
  let parts = split_char(s, '.')
  if parts.length() != 4 {
    return None
  }
  let mut acc : UInt32 = 0U
  for p in parts {
    match parse_decimal_uint(p, 255, false) {
      Some(octet) => acc = (acc << 8) | octet.reinterpret_as_uint()
      None => return None
    }
  }
  Some(acc)
}

///|
fn parse_hex_group(s : String) -> Int32? {
  let chars = chars_of(s)
  if chars.length() == 0 || chars.length() > 4 {
    return None
  }
  let mut acc = 0
  for c in chars {
    match hex_digit(c) {
      Some(d) => acc = (acc << 4) | d
      None => return None
    }
  }
  Some(acc)
}

///|
fn parse_ipv6_groups(part : String) -> Array[Int32]? {
  if part.length() == 0 {
    return Some([])
  }
  let pieces = split_char(part, ':')
  let out : Array[Int32] = []
  for i = 0; i < pieces.length(); i = i + 1 {
    let p = pieces[i]
    // Embedded IPv4 tail only allowed in the final piece
    if i == pieces.length() - 1 && p.contains(".") {
      match parse_ipv4(p) {
        Some(v4) => {
          out.push(((v4 >> 16) & 0xFFFFU).reinterpret_as_int())
          out.push((v4 & 0xFFFFU).reinterpret_as_int())
        }
        None => return None
      }
    } else {
      match parse_hex_group(p) {
        Some(g) => out.push(g)
        None => return None
      }
    }
  }
  Some(out)
}

///|
/// Parses an IPv6 address (supporting `::` compression and embedded IPv4 suffix)
/// into a `(high64, low64)` 128-bit pair.
pub fn parse_ipv6(s : String) -> (UInt64, UInt64)? {
  if !s.contains(":") {
    return None
  }
  // Reject zone IDs or triple colons
  if s.contains(":::") || s.contains("%") {
    return None
  }
  let chars = chars_of(s)
  let mut dcolon_idx : Int32? = None
  let mut i = 0
  while i + 1 < chars.length() {
    if chars[i] == ':' && chars[i + 1] == ':' {
      if dcolon_idx is Some(_) {
        return None
      }
      dcolon_idx = Some(i)
      i += 2
      continue
    }
    i += 1
  }
  let groups : Array[Int32] = []
  match dcolon_idx {
    None =>
      match parse_ipv6_groups(s) {
        Some(gs) => {
          if gs.length() != 8 {
            return None
          }
          for g in gs {
            groups.push(g)
          }
        }
        None => return None
      }
    Some(idx) => {
      let left_str = string_from_chars(chars, 0, idx)
      let right_str = string_from_chars(chars, idx + 2, chars.length())
      let left = match parse_ipv6_groups(left_str) {
        Some(gs) => gs
        None => return None
      }
      let right = match parse_ipv6_groups(right_str) {
        Some(gs) => gs
        None => return None
      }
      if left.length() + right.length() >= 8 {
        return None
      }
      for g in left {
        groups.push(g)
      }
      let zeros = 8 - left.length() - right.length()
      for z = 0; z < zeros; z = z + 1 {
        groups.push(0)
      }
      for g in right {
        groups.push(g)
      }
    }
  }
  if groups.length() != 8 {
    return None
  }
  let mut hi : UInt64 = 0UL
  let mut lo : UInt64 = 0UL
  for k = 0; k < 4; k = k + 1 {
    hi = (hi << 16) | groups[k].to_uint64()
  }
  for k = 4; k < 8; k = k + 1 {
    lo = (lo << 16) | groups[k].to_uint64()
  }
  Some((hi, lo))
}

///|
priv enum ParsedCidr {
  V4(UInt32, Int32)
  V6(UInt64, UInt64, Int32)
}

///|
fn parse_cidr(cidr : String) -> ParsedCidr raise SigmaError {
  let parts = split_char(cidr, '/')
  if parts.length() != 2 {
    raise ModifierError("invalid CIDR notation '\{cidr}'")
  }
  let addr_str = parts[0]
  let prefix_str = parts[1]
  match parse_ipv4(addr_str) {
    Some(ip4) =>
      match parse_decimal_uint(prefix_str, 32, false) {
        Some(p) => V4(ip4, p)
        None =>
          raise ModifierError("invalid IPv4 CIDR prefix length '\{prefix_str}'")
      }
    None =>
      match parse_ipv6(addr_str) {
        Some((hi, lo)) =>
          match parse_decimal_uint(prefix_str, 128, false) {
            Some(p) => V6(hi, lo, p)
            None =>
              raise ModifierError(
                "invalid IPv6 CIDR prefix length '\{prefix_str}'",
              )
          }
        None => raise ModifierError("invalid CIDR IP address '\{addr_str}'")
      }
  }
}

///|
/// Validates that `cidr` is a syntactically valid IPv4 or IPv6 CIDR block.
pub fn validate_cidr(cidr : String) -> Unit raise SigmaError {
  let _ = parse_cidr(cidr)
}

///|
fn mask_u64(bits : Int32) -> UInt64 {
  if bits <= 0 {
    0UL
  } else if bits >= 64 {
    0xFFFFFFFFFFFFFFFFUL
  } else {
    0xFFFFFFFFFFFFFFFFUL << (64 - bits)
  }
}

///|
/// Returns true if `ip` falls inside the IPv4 or IPv6 `cidr` block.
/// Non-IP candidate strings return `false`; malformed `cidr` raises `ModifierError`.
pub fn cidr_match(cidr : String, ip : String) -> Bool raise SigmaError {
  let net = parse_cidr(cidr)
  let trimmed = trim_both_ws(ip)
  match net {
    V4(net_ip, prefix) =>
      match parse_ipv4(trimmed) {
        Some(cand) =>
          if prefix == 0 {
            true
          } else {
            let mask : UInt32 = 0xFFFFFFFFU << (32 - prefix)
            (cand & mask) == (net_ip & mask)
          }
        None => false
      }
    V6(net_hi, net_lo, prefix) =>
      match parse_ipv6(trimmed) {
        Some((cand_hi, cand_lo)) => {
          let hi_bits = if prefix >= 64 { 64 } else { prefix }
          let lo_bits = if prefix > 64 { prefix - 64 } else { 0 }
          let hi_mask = mask_u64(hi_bits)
          let lo_mask = mask_u64(lo_bits)
          (cand_hi & hi_mask) == (net_hi & hi_mask) &&
          (cand_lo & lo_mask) == (net_lo & lo_mask)
        }
        None => false
      }
  }
}

///|
/// Evaluates a Sigma numeric comparison modifier (`lt`, `lte`, `gt`, `gte`).
pub fn compare_numeric(
  op : Modifier,
  actual : Double,
  expected : Double,
) -> Bool {
  match op {
    Lt => actual < expected
    Lte => actual <= expected
    Gt => actual > expected
    Gte => actual >= expected
    _ => false
  }
}
