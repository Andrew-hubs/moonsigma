///|
test "parse nested Sigma-like YAML mapping and sequences" {
  let src =
    #|title: Encoded PowerShell Command
    #|id: 6f8d2c1a-4b5e-4e92-9f2a-112233445566
    #|level: high
    #|logsource:
    #|    category: process_creation
    #|    product: windows
    #|detection:
    #|    selection:
    #|        Image|endswith:
    #|            - '\powershell.exe'
    #|            - '\pwsh.exe'
    #|        CommandLine|contains: ' -enc '
    #|    condition: selection
  let doc = @moonsigma.parse_yaml(src)
  assert_eq(doc.get("title"), Some(Str("Encoded PowerShell Command")))
  assert_eq(doc.get("level"), Some(Str("high")))
  let det = doc.get("detection").unwrap()
  let sel = det.get("selection").unwrap()
  assert_eq(
    sel.get("Image|endswith"),
    Some(Seq([Str("\\powershell.exe"), Str("\\pwsh.exe")])),
  )
  assert_eq(sel.get("CommandLine|contains"), Some(Str(" -enc ")))
}

///|
test "parse flow collections, scalars, comments, and quotes" {
  let src =
    #|# top comment
    #|tags: [attack.execution, "attack.t1059.001"] # inline comment
    #|meta: {count: 42, ratio: 0.75, enabled: true, empty: null}
    #|quoted_double: "line1\nline2\\end \"ok\""
    #|quoted_single: 'it''s a \literal\ string'
    #|url: https://example.com:8443/path
  let doc = @moonsigma.parse_yaml(src)
  assert_eq(
    doc.get("tags"),
    Some(Seq([Str("attack.execution"), Str("attack.t1059.001")])),
  )
  let meta = doc.get("meta").unwrap()
  assert_eq(meta.get("count"), Some(Int(42L)))
  assert_eq(meta.get("ratio"), Some(Float(0.75)))
  assert_eq(meta.get("enabled"), Some(Bool(true)))
  assert_eq(meta.get("empty"), Some(Null))
  assert_eq(doc.get("quoted_double"), Some(Str("line1\nline2\\end \"ok\"")))
  assert_eq(doc.get("quoted_single"), Some(Str("it's a \\literal\\ string")))
  assert_eq(doc.get("url"), Some(Str("https://example.com:8443/path")))
}

///|
test "parse block scalars and list of maps" {
  let src =
    #|description: |
    #|    First line
    #|    Second line
    #|summary: >-
    #|    folded
    #|    text
    #|items:
    #|  - name: rule_a
    #|    score: 10
    #|  - name: rule_b
    #|    score: 20
  let doc = @moonsigma.parse_yaml(src)
  assert_eq(doc.get("description"), Some(Str("First line\nSecond line\n")))
  assert_eq(doc.get("summary"), Some(Str("folded text")))
  assert_eq(
    doc.get("items"),
    Some(
      Seq([
        Map([("name", Str("rule_a")), ("score", Int(10L))]),
        Map([("name", Str("rule_b")), ("score", Int(20L))]),
      ]),
    ),
  )
}

///|
test "parse multi-document YAML stream and JSON roundtrip" {
  let src =
    #|---
    #|title: Rule One
    #|count: 1
    #|---
    #|title: Rule Two
    #|count: 2
    #|...
  let docs = @moonsigma.parse_yaml_documents(src)
  assert_eq(docs.length(), 2)
  assert_eq(docs[0].get("title"), Some(Str("Rule One")))
  assert_eq(docs[1].get("title"), Some(Str("Rule Two")))
  let j = @moonsigma.yaml_to_json(docs[0])
  assert_eq(@moonsigma.json_to_yaml(j), docs[0])
}

///|
test "parse YAML reports syntax errors with line numbers" {
  let bad = "title: \"unterminated\n"
  let mut caught = false
  try {
    let _ = @moonsigma.parse_yaml(bad)
  } catch {
    @moonsigma.SigmaError::YamlError(line, _, _) => {
      assert_eq(line, 1)
      caught = true
    }
    _ => ()
  }
  assert_true(caught)
}
