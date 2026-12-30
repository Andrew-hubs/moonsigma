///|
test "parse full Sigma 2.0 rule with modifiers and validate" {
  let yaml =
    #|title: Suspicious Encoded PowerShell
    #|id: 11111111-2222-3333-4444-555555555555
    #|status: test
    #|level: high
    #|tags:
    #|  - attack.execution
    #|  - attack.t1059.001
    #|logsource:
    #|  category: process_creation
    #|  product: windows
    #|detection:
    #|  selection_img:
    #|    Image|endswith:
    #|      - '\powershell.exe'
    #|      - '\pwsh.exe'
    #|  selection_enc:
    #|    CommandLine|base64offset|contains:
    #|      - 'IEX'
    #|      - 'DownloadString'
    #|  filter_safe:
    #|    ParentImage|endswith: '\monitoring.exe'
    #|  condition: selection_img and selection_enc and not filter_safe
  let rule = @moonsigma.parse_rule(yaml)
  assert_eq(rule.title, "Suspicious Encoded PowerShell")
  assert_eq(rule.level, Some(@moonsigma.Severity::High))
  assert_eq(rule.logsource.product, Some("windows"))
  assert_eq(rule.selections.length(), 3)
  assert_eq(rule.tags, ["attack.execution", "attack.t1059.001"])
  let issues = @moonsigma.validate_rule(rule)
  assert_eq(issues.length(), 0)
}

///|
test "parse keyword detection, list-of-maps, and JSON rule loader" {
  let yaml =
    #|title: Multi Shape Rule
    #|detection:
    #|  keywords:
    #|    - 'SELECT * FROM users'
    #|    - 'UNION SELECT'
    #|  alt_maps:
    #|    - status|gte: 400
    #|      method: GET
    #|    - status|gte: 500
    #|      method: POST
    #|  condition:
    #|    - keywords
    #|    - alt_maps
  let rule = @moonsigma.parse_rule(yaml)
  assert_eq(rule.conditions.length(), 2)
  assert_eq(@moonsigma.validate_rule(rule).length(), 0)
  // Verify parse_rule_json produces equivalent rule
  let json_rule = @moonsigma.parse_rule_json(
    @moonsigma.yaml_to_json(@moonsigma.parse_yaml(yaml)),
  )
  assert_eq(json_rule.title, rule.title)
  assert_eq(json_rule.selections, rule.selections)
}

///|
test "validate_rule catches undefined selection, bad CIDR, bad regex, and unused selection" {
  let yaml =
    #|title: Broken Rule
    #|detection:
    #|  sel_net:
    #|    dst_ip|cidr: '999.0.0.1/24'
    #|  sel_re:
    #|    cmd|re: '[unterminated'
    #|  sel_unused:
    #|    user: admin
    #|  condition: sel_net and sel_re and missing_sel
  let rule = @moonsigma.parse_rule(yaml)
  let issues = @moonsigma.validate_rule(rule)
  let mut err_count = 0
  let mut warn_count = 0
  for iss in issues {
    match iss.level {
      Error => err_count += 1
      Warning => warn_count += 1
    }
  }
  assert_eq(err_count, 3)
  assert_eq(warn_count, 1)
}
