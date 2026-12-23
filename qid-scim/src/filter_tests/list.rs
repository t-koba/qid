use super::*;

#[test]
fn list_disjunction_keeps_quoted_text_and_discards_false_terms() {
    use qid_storage::{ScimGroupAttribute, ScimUserAttribute};

    let filter =
        r#"externalId eq "東京 \" and or pr [x] (y)" oR externalId eq false OR externalId Pr"#;
    let literal = r#"東京 " and or pr [x] (y)"#;
    assert!(matches!(
        parse_user_filter(filter, &[]).unwrap(),
        Any(terms) if matches!(terms.as_slice(), [
            Atom(ScimUserFilter::ExternalId(value)), Atom(ScimUserFilter::Present(ScimUserAttribute::ExternalId))
        ] if value == literal)
    ));
    assert!(matches!(
        parse_group_filter(filter).unwrap(),
        Any(terms) if matches!(terms.as_slice(), [
            Atom(ScimGroupFilter::ExternalId(value)), Atom(ScimGroupFilter::Present(ScimGroupAttribute::ExternalId))
        ] if value == literal)
    ));
    for filter in [
        "externalId eq true or externalId eq false",
        "externalId eq true and externalId pr",
    ] {
        assert!(matches!(parse_user_filter(filter, &[]).unwrap(), False));
        assert!(matches!(parse_group_filter(filter).unwrap(), False));
    }
}

#[test]
fn list_filter_precedence_and_nesting() {
    use ScimGroupFilter::{DisplayName, ExternalId, Present};

    let parsed = parse_group_filter(
        r#"externalId pr Or displayName eq "A" aNd NoT ((externalId eq "B" or not (externalId eq true)))"#,
    ).unwrap();
    assert!(matches!(parsed, Any(terms) if matches!(terms.as_slice(),
        [Atom(Present(_)), All(terms)] if matches!(terms.as_slice(),
            [Atom(DisplayName(name)), Not(child)] if name == "A" && matches!(child.as_ref(),
                Any(terms) if matches!(terms.as_slice(),
                    [Atom(ExternalId(id)), Not(child)] if id == "B" && matches!(child.as_ref(), False)
                )
            )
        )
    )));
    assert!(matches!(
        parse_group_filter("(externalId pr or displayName pr) and not(not (externalId pr))").unwrap(),
        All(terms) if matches!(terms.as_slice(), [Any(_), Atom(Present(_))])
    ));
}

#[test]
fn list_filters_reject_any_unsupported_term() {
    for filter in [
        r#"externalId eq "x"and externalId pr"#,
        r#"externalId pr and externalId eq "unterminated and externalId pr"#,
        "externalId pr and ",
        " and externalId pr",
        "externalId pr and and externalId pr",
        "()",
        "not ()",
        "(externalId pr",
        "externalId pr)",
        "(externalId pr)(externalId pr)",
        "(externalId pr) externalId pr",
        "externalId pr (externalId pr)",
        "not not (externalId pr)",
        "(externalId pr or)",
        "externalId eq false and not (unknown pr)",
        "not (externalId eq false) or (externalId xx true)",
        "not (emails[value eq true])",
        "externalId pr or not externalId pr",
        r#"externalId pr or emails[value eq "work"]"#,
        "externalId pr or unknown pr",
        "externalId eq true and externalId eq",
        "externalId eq true or externalId eq",
    ] {
        assert!(parse_user_filter(filter, &[]).is_err(), "{filter}");
        assert!(parse_group_filter(filter).is_err(), "{filter}");
    }
}
