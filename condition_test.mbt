///|
test "parse condition precedence: not > and > or" {
  let expr = @moonsigma.parse_condition("a or b and not c")
  assert_eq(expr, Or(Ident("a"), And(Ident("b"), Not(Ident("c")))))
  let expr2 = @moonsigma.parse_condition("(a OR b) AND NOT (c OR d)")
  assert_eq(
    expr2,
    And(Or(Ident("a"), Ident("b")), Not(Or(Ident("c"), Ident("d")))),
  )
}

///|
test "parse and evaluate quantifiers" {
  let order = ["selection_a", "selection_b", "selection_c", "filter_1"]
  let res : Map[String, Bool] = Map([
    ("selection_a", true),
    ("selection_b", false),
    ("selection_c", true),
    ("filter_1", false),
  ])
  let e1 = @moonsigma.parse_condition("1 of selection_* and not 1 of filter_*")
  assert_true(@moonsigma.eval_condition(e1, res, order))
  let e2 = @moonsigma.parse_condition("all of selection_*")
  assert_false(@moonsigma.eval_condition(e2, res, order))
  let e3 = @moonsigma.parse_condition("2 of selection_*")
  assert_true(@moonsigma.eval_condition(e3, res, order))
  let e4 = @moonsigma.parse_condition("1 of them")
  assert_true(@moonsigma.eval_condition(e4, res, order))
  let e5 = @moonsigma.parse_condition("all of them")
  assert_false(@moonsigma.eval_condition(e5, res, order))
}

///|
test "match_selection_pattern handles wildcards and private prefix" {
  assert_true(@moonsigma.match_selection_pattern("sel_*", "sel_alpha"))
  assert_true(@moonsigma.match_selection_pattern("sel_?", "sel_1"))
  assert_false(@moonsigma.match_selection_pattern("sel_?", "sel_12"))
  assert_true(@moonsigma.match_selection_pattern("them", "selection"))
  assert_false(@moonsigma.match_selection_pattern("them", "_internal"))
}

///|
test "condition parser rejects invalid syntax" {
  for s in ["sel_*", "all selection", "0 of them", "(a and b", "a and", "them"] {
    let mut caught = false
    try {
      let _ = @moonsigma.parse_condition(s)
    } catch {
      @moonsigma.SigmaError::ConditionError(_, _) => caught = true
      _ => ()
    }
    assert_true(caught)
  }
}

///|
test "resolve_referenced_selections expands quantifiers" {
  let expr = @moonsigma.parse_condition("1 of sel_* and not filter")
  let refs = @moonsigma.resolve_referenced_selections(expr, [
    "sel_1", "sel_2", "filter", "unused",
  ])
  assert_eq(refs, ["sel_1", "sel_2", "filter"])
}
