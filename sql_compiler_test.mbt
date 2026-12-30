///|
test "compile Sigma rule to SQLite and StandardSQL with field mapping" {
  let yaml =
    #|title: Encoded PowerShell
    #|detection:
    #|  selection_img:
    #|    Image|endswith: '\powershell.exe'
    #|  selection_enc:
    #|    CommandLine|base64offset|contains: 'powershell'
    #|  filter_safe:
    #|    User: SYSTEM
    #|  condition: selection_img and selection_enc and not filter_safe
  let rule = @moonsigma.parse_rule(yaml)
  let cfg : @moonsigma.SqlCompilerConfig = {
    dialect: Sqlite,
    table_name: "win_events",
    field_map: Map([
      ("Image", "process_path"),
      ("CommandLine", "cmdline"),
      ("User", "account_name"),
    ]),
    keyword_columns: [],
    placeholders: Map([]),
  }
  let sql = @moonsigma.compile_to_sql_select(rule, config=cfg)
  assert_true(sql.has_prefix("SELECT * FROM \"win_events\" WHERE "))
  assert_true(sql.contains("\"process_path\""))
  assert_true(sql.contains("INSTR(\"cmdline\", 'cG93ZXJzaGVsb') > 0"))
  assert_true(sql.contains("INSTR(\"cmdline\", 'Bvd2Vyc2hlbG') > 0"))
  assert_true(sql.contains("INSTR(\"cmdline\", 'wb3dlcnNoZWxs') > 0"))
  assert_true(sql.contains("NOT ("))
  // Verify StandardSql dialect uses LIKE ... ESCAPE '\' instead of INSTR
  let std_cfg : @moonsigma.SqlCompilerConfig = { ..cfg, dialect: StandardSql, }
  let std_q = @moonsigma.compile_to_sql_where(rule, config=std_cfg)
  assert_true(
    std_q.where_clause.contains(
      "\"cmdline\" LIKE '%cG93ZXJzaGVsb%' ESCAPE '\\'",
    ),
  )
}

///|
test "SQL compiler escapes quotes, LIKE wildcards, and rejects cidr/re" {
  let yaml =
    #|title: Injection Safe
    #|detection:
    #|  sel:
    #|    msg|contains: "O'Reilly 50% foo_bar"
    #|  condition: sel
  let rule = @moonsigma.parse_rule(yaml)
  let q = @moonsigma.compile_to_sql_where(rule)
  assert_true(q.where_clause.contains("O''Reilly 50\\% foo\\_bar"))
  // Verify cidr raises CompileError cleanly
  let cidr_rule = @moonsigma.parse_rule(
    "title: Net\ndetection:\n  sel:\n    ip|cidr: '10.0.0.0/8'\n  condition: sel",
  )
  let mut caught = false
  try {
    let _ = @moonsigma.compile_to_sql_where(cidr_rule)
  } catch {
    @moonsigma.SigmaError::CompileError(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "SQL compiler lowers quantifiers and CountOf" {
  let yaml =
    #|title: Multi Select
    #|detection:
    #|  sel_a:
    #|    code|gte: 400
    #|  sel_b:
    #|    method: POST
    #|  sel_c:
    #|    path|startswith: '/admin'
    #|  condition: 2 of sel_*
  let rule = @moonsigma.parse_rule(yaml)
  let q = @moonsigma.compile_to_sql_where(rule)
  assert_true(q.where_clause.contains("CASE WHEN"))
  assert_true(q.where_clause.contains(">= 2"))
}
