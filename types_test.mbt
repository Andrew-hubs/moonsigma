///|
test "Severity roundtrip" {
  assert_eq(@moonsigma.Severity::from_string("HIGH"), High)
  assert_eq(@moonsigma.Severity::from_string("info"), Informational)
  assert_eq(@moonsigma.Severity::from_string("critical").to_label(), "critical")
  assert_eq(
    @moonsigma.Severity::from_string("custom_lvl"),
    Custom("custom_lvl"),
  )
}

///|
test "LogSource wildcard matching" {
  let rule_src : @moonsigma.LogSource = {
    category: Some("process_creation"),
    product: Some("windows"),
    service: None,
    definition: None,
  }
  let event_match : @moonsigma.LogSource = {
    category: Some("Process_Creation"),
    product: Some("Windows"),
    service: Some("sysmon"),
    definition: None,
  }
  let event_miss : @moonsigma.LogSource = {
    category: Some("process_creation"),
    product: Some("linux"),
    service: Some("auditd"),
    definition: None,
  }
  assert_true(@moonsigma.LogSource::matches(rule_src, event_match))
  assert_false(@moonsigma.LogSource::matches(rule_src, event_miss))
}

///|
test "Modifier lookup and labels" {
  assert_eq(
    @moonsigma.Modifier::from_string("base64offset"),
    Some(Base64Offset),
  )
  assert_eq(@moonsigma.Modifier::from_string("WIDE"), Some(Wide))
  assert_eq(@moonsigma.Modifier::from_string("unknown"), None)
  assert_eq(
    @moonsigma.Modifier::from_string("windash").unwrap().to_label(),
    "windash",
  )
}

///|
test "MatchResult JSON serialization" {
  let res : @moonsigma.MatchResult = {
    matched: true,
    rule_title: "Test Rule",
    rule_id: Some("0000-1111"),
    level: Some(@moonsigma.Severity::High),
    tags: ["attack.execution"],
    selection_traces: [
      {
        name: "selection",
        matched: true,
        fields: [
          {
            field: "CommandLine",
            modifiers: ["contains"],
            matched: true,
            matched_value: Some("whoami"),
          },
        ],
      },
    ],
  }
  let s = res.to_json().stringify()
  assert_true(s.contains("\"rule_title\":\"Test Rule\""))
  assert_true(s.contains("\"matched_value\":\"whoami\""))
}
