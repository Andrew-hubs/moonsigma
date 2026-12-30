///|
test "base64 and base64offset alignment invariants" {
  let target = "powershell"
  let b64 = @moonsigma.encode_base64(@moonsigma.utf8_bytes(target))
  assert_eq(b64, "cG93ZXJzaGVsbA==")
  let offsets = @moonsigma.encode_base64_offset(@moonsigma.utf8_bytes(target))
  assert_eq(offsets.length(), 3)
  assert_eq(offsets[0], "cG93ZXJzaGVsb")
  assert_eq(offsets[1], "Bvd2Vyc2hlbG")
  assert_eq(offsets[2], "wb3dlcnNoZWxs")
  // Verify substring matching at byte offsets 0, 1, and 2 inside larger commands
  for prefix in ["", "x", "xx"] {
    let encoded_cmd = @moonsigma.encode_base64(
      @moonsigma.utf8_bytes(prefix + target + " -enc abc"),
    )
    assert_true(
      @moonsigma.match_text_with_modifiers(
        target,
        encoded_cmd,
        [Base64Offset, Contains],
        Map([]),
      ),
    )
  }
  // Ensure case sensitivity is enforced on base64offset
  assert_false(
    @moonsigma.match_text_with_modifiers(
      target,
      b64.to_lower(),
      [Base64Offset, Contains],
      Map([]),
    ),
  )
}

///|
test "wide utf16le base64offset matches PowerShell encoded payload" {
  let cmd = "IEX (New-Object Net.WebClient)"
  let encoded = @moonsigma.encode_base64(@moonsigma.encode_utf16le(cmd))
  assert_true(
    @moonsigma.match_text_with_modifiers(
      "New-Object",
      encoded,
      [Wide, Base64Offset, Contains],
      Map([]),
    ),
  )
  assert_false(
    @moonsigma.match_text_with_modifiers(
      "WebRequest",
      encoded,
      [Wide, Base64Offset, Contains],
      Map([]),
    ),
  )
}

///|
test "wildcard_match handles *, ?, escapes, and case sensitivity" {
  assert_true(@moonsigma.wildcard_match("*.exe", "C:\\Windows\\cmd.EXE", false))
  assert_false(@moonsigma.wildcard_match("*.exe", "C:\\Windows\\cmd.EXE", true))
  assert_true(@moonsigma.wildcard_match("a\\*b", "a*b", false))
  assert_false(@moonsigma.wildcard_match("a\\*b", "axxxb", false))
  assert_true(@moonsigma.wildcard_match("host-??", "HOST-01", false))
  assert_false(@moonsigma.wildcard_match("host-??", "HOST-001", false))
}

///|
test "windash and placeholder expansion" {
  let variants = @moonsigma.expand_windash("-enc -nop")
  assert_true(variants.contains("-enc -nop"))
  assert_true(variants.contains("/enc /nop"))
  assert_true(variants.contains("\u2013enc \u2013nop"))
  assert_true(
    @moonsigma.match_text_with_modifiers(
      "-enc",
      "powershell.exe /ENC AAA=",
      [Windash, Contains],
      Map([]),
    ),
  )
  let ph : Map[String, Array[String]] = Map([("admins", ["admin", "root"])])
  assert_true(
    @moonsigma.match_text_with_modifiers(
      "/home/%admins%/.ssh",
      "/home/root/.ssh",
      [Expand, Cased],
      ph,
    ),
  )
}
