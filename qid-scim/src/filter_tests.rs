use crate::filter::{
    EqFilterValue, parse_eq_filter, parse_group_filter, parse_user_filter, parse_value_path,
};
use qid_storage::{ScimEnterpriseAttribute, ScimGroupFilter, ScimSubstring, ScimUserFilter};

use qid_storage::ScimListFilter::{All, Any, Atom, False, Not};

#[test]
fn a_quoted_value_may_contain_operator_words() {
    let filter = parse_eq_filter(
        "displayName eq \"Research and Development\"",
        &["displayName"],
    )
    .expect("a quoted value is accepted");
    assert_eq!(filter.attribute, "displayName");
    assert!(
        matches!(filter.value, EqFilterValue::String(value) if value == "Research and Development")
    );
}

#[test]
fn a_quoted_value_may_contain_a_prefix_operator_word() {
    let filter = parse_eq_filter("displayName eq \"a pr b\"", &["displayName"])
        .expect("a quoted value is accepted");
    assert!(matches!(filter.value, EqFilterValue::String(value) if value == "a pr b"));
}

#[test]
fn supported_filter_tokens_are_case_insensitive() {
    let generic = parse_eq_filter(
        r#"DiSpLaYnAmE EQ "Research AND Development""#,
        &["displayName"],
    )
    .unwrap();
    assert_eq!(generic.attribute, "DiSpLaYnAmE");
    assert!(matches!(
        generic.value,
        EqFilterValue::String(value) if value == "Research AND Development"
    ));

    use qid_storage::{ScimGroupAttribute, ScimUserAttribute};
    assert!(matches!(
        parse_user_filter(r#"UsErNaMe eQ "Research AND Development" aNd AcTiVe pR"#, &[]).unwrap(),
        All(terms) if matches!(terms.as_slice(), [
            Atom(ScimUserFilter::UserName(value)),
            Atom(ScimUserFilter::Present(ScimUserAttribute::Active))
        ] if value == "Research AND Development")
    ));
    assert!(matches!(
        parse_user_filter(r#"ACTIVE EQ "false""#, &[]).unwrap(),
        False
    ));
    assert!(matches!(
        parse_group_filter("DISPLAYNAME Pr").unwrap(),
        Atom(ScimGroupFilter::Present(ScimGroupAttribute::DisplayName))
    ));
    assert!(matches!(
        parse_user_filter(
            "URN:IETF:PARAMS:SCIM:SCHEMAS:EXTENSION:ENTERPRISE:2.0:USER:DEPARTMENT Pr",
            &[]
        )
        .unwrap(),
        Atom(ScimUserFilter::Present(ScimUserAttribute::Enterprise(
            ScimEnterpriseAttribute::Department
        )))
    ));

    let selector = parse_value_path(
        r#"EMAILS[TYPE EQ "work"].DISPLAY"#,
        "emails",
        &[("type", "string"), ("display", "string")],
    )
    .unwrap();
    assert!(selector.matches(&serde_json::json!({"type": "work"})));
}

#[test]
fn equality_selectors_reject_compound_filters() {
    let error = parse_eq_filter(
        "displayName eq \"a\" and userName eq \"b\"",
        &["displayName", "userName"],
    )
    .expect_err("a compound filter is rejected");
    assert!(error.message().contains("unsupported SCIM filter operator"));
    for path in [
        r#"emails[value eq "a" and value eq "b"]"#,
        r#"emails[(value eq "a")]"#,
        r#"emails[not (value eq "a")]"#,
    ] {
        assert!(
            parse_value_path(path, "emails", &[("value", "string")]).is_err(),
            "{path}"
        );
    }
}

#[test]
fn a_filter_over_the_length_cap_is_rejected() {
    let filter = format!("displayName eq \"{}\"", "a".repeat(2100));
    let error =
        parse_eq_filter(&filter, &["displayName"]).expect_err("an over-long filter is rejected");
    assert!(error.message().contains("maximum length"));
}

#[test]
fn a_quoted_value_decodes_its_escapes() {
    let filter = parse_eq_filter("displayName eq \"a \\\" b\"", &["displayName"])
        .expect("a quoted value is accepted");
    assert!(matches!(filter.value, EqFilterValue::String(value) if value == "a \" b"));
}

#[test]
fn value_path_string_selectors_match_canonically_without_case() {
    for (attribute, field) in [("emails", "display"), ("members", "value")] {
        let fields = [(field, "string")];
        for (actual, expected) in [("ΟΣ", "οσ"), ("Maße", "MASSE"), ("Café", "CAFE\u{301}")] {
            let path = format!(r#"{attribute}[{field} eq "{expected}"]"#);
            let selector = parse_value_path(&path, attribute, &fields).unwrap();
            assert!(
                selector.matches(&serde_json::json!({ (field): actual })),
                "{path} must match {actual}"
            );
        }
    }
}

#[test]
fn presence_and_substring_operators_resolve_each_enterprise_attribute_in_both_forms() {
    use ScimEnterpriseAttribute::*;
    use qid_storage::ScimUserAttribute::Enterprise;

    let prefixes = [
        "enterprise.",
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:",
    ];
    for prefix in prefixes {
        for field in [
            Department,
            EmployeeNumber,
            CostCenter,
            Organization,
            Division,
        ] {
            let filter = format!(" {prefix}{} pr ", field.key());
            assert!(matches!(
                parse_user_filter(&filter, &[]).unwrap(),
                Atom(ScimUserFilter::Present(Enterprise(parsed))) if parsed.key() == field.key()
            ));
            for (token, op) in [
                ("Co", ScimSubstring::Contains),
                ("sW", ScimSubstring::StartsWith),
                ("EW", ScimSubstring::EndsWith),
            ] {
                let filter = format!(
                    r#"{prefix}{} {token} "東京 \" eq ne co sw ew and or""#,
                    field.key()
                );
                assert!(matches!(
                    parse_user_filter(&filter, &[]).unwrap(),
                    Atom(ScimUserFilter::EnterpriseSubstring(parsed, actual, value)) if parsed.key() == field.key() && actual == op
                                && value == r#"東京 " eq ne co sw ew and or"#
                ));
            }
        }
    }
}

#[test]
fn custom_presence_uses_the_same_readable_primitive_vocabulary_as_equality() {
    use qid_storage::ScimCustomFilter;
    use serde_json::json;

    let schema = serde_json::from_value(json!({
        "id": "urn:example:Profile", "name": "Profile", "description": "",
        "attributes": [
            {"name": "Badges", "multi_valued": true, "returned": "request"},
            {"name": "Secret", "returned": "never"},
            {"name": "Unreturned", "mutability": "writeOnly", "returned": "request"},
            {"name": "Complex", "type": "complex"},
            {"name": "Unsupported", "type": "unknown"}
        ]
    }))
    .unwrap();
    let schemas = [schema];
    assert!(matches!(
        parse_user_filter("URN:EXAMPLE:PROFILE:bAdGeS Pr", &schemas)
            .unwrap(),
        Atom(ScimUserFilter::Custom {
            schema,
            attribute,
            multi_valued: true,
            predicate: ScimCustomFilter::Present
        }) if schema == "urn:example:profile" && attribute == "badges"
    ));
    for attribute in ["Secret", "Unreturned", "Complex", "Unsupported", "Unknown"] {
        for op in ["pr", r#"eq "value""#, r#"ne "value""#] {
            let filter = format!("urn:example:Profile:{attribute} {op}");
            assert!(parse_user_filter(&filter, &schemas).is_err(), "{filter}");
        }
    }
}

#[test]
fn presence_does_not_expand_the_filter_grammar() {
    for filter in [
        r#"externalId pr "value""#,
        "not externalId pr",
        "unknown pr",
    ] {
        assert!(parse_user_filter(filter, &[]).is_err(), "{filter}");
        assert!(parse_group_filter(filter).is_err(), "{filter}");
    }
    assert!(parse_user_filter("displayName pr", &[]).is_err());
    assert!(parse_group_filter("userName pr").is_err());
    assert!(parse_user_filter("emails[value pr]", &[]).is_err());
    assert!(parse_value_path("emails[value pr]", "emails", &[("value", "string")]).is_err());
    assert!(parse_eq_filter("externalId pr", &["externalId"]).is_err());
    assert!(parse_group_filter(&format!("{}displayName pr", " ".repeat(2048))).is_err());
    assert!(matches!(
        parse_group_filter(r#"displayName eq "team pr""#).unwrap(),
        Atom(ScimGroupFilter::DisplayName(value)) if value == "team pr"
    ));
}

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

#[test]
fn length_limit_applies_to_the_whole_list_filter_in_bytes() {
    let atom = format!(r#"externalId eq "{}""#, "é".repeat(600));
    assert!(parse_user_filter(&atom, &[]).is_ok());
    let parens = "(".repeat((2048 - atom.len()) / 2);
    let closing = ")".repeat(parens.len());
    let grouped = format!("{parens}{atom}{closing}");
    assert_eq!(grouped.len(), 2048);
    assert!(matches!(parse_user_filter(&grouped, &[]), Ok(Atom(_))));
    let filter = format!("({grouped})");
    for error in [
        parse_user_filter(&filter, &[]).unwrap_err(),
        parse_group_filter(&filter).unwrap_err(),
    ] {
        assert!(error.message().contains("maximum length"));
    }
}

#[test]
fn builtin_ne_parses_built_ins_with_eq_typing() {
    assert!(matches!(
        parse_user_filter(r#"userName NE "Alice""#, &[]).unwrap(),
        Atom(ScimUserFilter::UserNameNotEqual(value)) if value == "Alice"
    ));
    assert!(matches!(
        parse_user_filter(r#"externalId ne "hr-1""#, &[]).unwrap(),
        Atom(ScimUserFilter::ExternalIdNotEqual(value)) if value == "hr-1"
    ));
    assert!(matches!(
        parse_user_filter("ACTIVE nE true", &[]).unwrap(),
        Atom(ScimUserFilter::ActiveNotEqual(value)) if value
    ));
    for prefix in [
        "enterprise.",
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:",
    ] {
        let filter = format!(r#"{prefix}department ne "Ops""#);
        assert!(
            matches!(
                parse_user_filter(&filter, &[]).unwrap(),
                Atom(ScimUserFilter::EnterpriseNotEqual(field, value)) if field.key() == "department" && value == "Ops"
            ),
            "{filter}"
        );
    }
    assert!(matches!(
        parse_group_filter(r#"DISPLAYNAME ne "Eng""#).unwrap(),
        Atom(ScimGroupFilter::DisplayNameNotEqual(value)) if value == "Eng"
    ));
    assert!(matches!(
        parse_group_filter(r#"externalId Ne "hr-1""#).unwrap(),
        Atom(ScimGroupFilter::ExternalIdNotEqual(value)) if value == "hr-1"
    ));
    assert!(matches!(
        parse_user_filter(r#"userName ne "a eq b and or pr""#, &[]).unwrap(),
        Atom(ScimUserFilter::UserNameNotEqual(value)) if value == "a eq b and or pr"
    ));
    assert!(matches!(
        parse_group_filter(r#"displayName ne "a eq b and or pr""#).unwrap(),
        Atom(ScimGroupFilter::DisplayNameNotEqual(value)) if value == "a eq b and or pr"
    ));
    for filter in [
        r#"externalId ne true"#,
        r#"userName ne true"#,
        r#"active ne "false""#,
        r#"enterprise.department ne true"#,
    ] {
        assert!(
            matches!(parse_user_filter(filter, &[]).unwrap(), False),
            "{filter}"
        );
    }
    assert!(matches!(
        parse_group_filter(r#"displayName ne true"#).unwrap(),
        False
    ));
    assert!(matches!(
        parse_group_filter(r#"externalId ne false"#).unwrap(),
        False
    ));
    assert!(matches!(
        parse_user_filter(r#"userName ne "a" or externalId pr"#, &[]).unwrap(),
        Any(_)
    ));
    assert!(matches!(
        parse_user_filter(r#"userName ne "a" and active ne false"#, &[]).unwrap(),
        All(terms) if matches!(terms.as_slice(),
            [Atom(ScimUserFilter::UserNameNotEqual(_)), Atom(ScimUserFilter::ActiveNotEqual(_))])
    ));
    for filter in [
        r#"not userName ne "a""#,
        r#"userName ne "a" and"#,
        r#"enterprise.department ne "a" or enterprise.manager co "b""#,
    ] {
        assert!(parse_user_filter(filter, &[]).is_err(), "{filter}");
        assert!(
            parse_group_filter(filter.replace("userName", "displayName").as_str()).is_err(),
            "{filter}"
        );
    }
    assert!(parse_eq_filter(r#"displayName ne "x""#, &["displayName"]).is_err());
    assert!(
        parse_value_path(
            r#"emails[value ne "work"]"#,
            "emails",
            &[("value", "string")]
        )
        .is_err()
    );
    let atom = format!(r#"externalId ne "{}""#, "é".repeat(600));
    assert!(parse_user_filter(&atom, &[]).is_ok());
    assert!(parse_group_filter(&atom).is_ok());
    assert!(parse_user_filter(&format!("{atom} or {atom}"), &[]).is_err());
}

#[test]
fn substring_operators_reject_unsupported_terms_and_equality_selectors() {
    for op in ["co", "sw", "ew"] {
        let term = format!(r#"externalId {op} "a""#);
        let selector = format!(r#"emails[value {op} "a"]"#);
        for filter in [
            format!("not {term}"),
            format!(r#"externalId {op} eq "a""#),
            format!(r#"externalId {op} "unterminated"#),
            selector.clone(),
            format!(r#"externalId {op} true and unknown {op} "a""#),
        ] {
            assert!(parse_user_filter(&filter, &[]).is_err(), "{filter}");
            assert!(parse_group_filter(&filter).is_err(), "{filter}");
        }
        for filter in [
            format!(r#"active {op} "true""#),
            format!("userName {op} false or active {op} true"),
        ] {
            assert!(parse_user_filter(&filter, &[]).is_err(), "{filter}");
        }
        assert!(parse_eq_filter(&term, &["externalId"]).is_err());
        assert!(parse_value_path(&selector, "emails", &[("value", "string")]).is_err());
    }
}

#[test]
fn numeric_ranges_are_limited_to_readable_custom_user_list_attributes() {
    use qid_core::error::QidError;
    use serde_json::json;

    let schema = serde_json::from_value(json!({
        "id": "urn:example:Profile", "name": "Profile", "description": "",
        "attributes": [
            {"name": "Rank", "type": "integer"},
            {"name": "Amount", "type": "decimal", "multi_valued": true},
            {"name": "Label", "type": "string"},
            {"name": "Enabled", "type": "boolean"},
            {"name": "When", "type": "dateTime"},
            {"name": "Blob", "type": "binary"},
            {"name": "Link", "type": "reference"},
            {"name": "Complex", "type": "complex"},
            {"name": "Hidden", "type": "integer", "returned": "never"},
            {"name": "WriteOnly", "type": "decimal", "mutability": "writeOnly"}
        ]
    }))
    .unwrap();
    let schemas = [schema];
    for op in ["Gt", "gE", "Lt", "lE"] {
        for (attribute, literal) in [
            ("Rank", "-9223372036854775808"),
            ("Amount", "1e-99999999999999999999"),
        ] {
            let filter = format!("urn:example:profile:{attribute} {op} {literal}");
            assert!(
                matches!(parse_user_filter(&filter, &schemas), Ok(Atom(_))),
                "{filter}"
            );
            assert!(
                matches!(
                    parse_group_filter(&filter),
                    Err(QidError::BadRequest { .. })
                ),
                "{filter}"
            );
        }
        for (attribute, literal) in [
            ("Label", r#""x""#),
            ("Enabled", "true"),
            ("When", r#""2026-12-01T00:00:00Z""#),
            ("Blob", r#""YQ==""#),
            ("Link", r#""/Users/alice""#),
            ("Complex", "1"),
            ("Hidden", "1"),
            ("WriteOnly", "1"),
            ("Unknown", "1"),
        ] {
            let filter = format!("urn:example:profile:{attribute} {op} {literal}");
            assert!(
                matches!(
                    parse_user_filter(&filter, &schemas),
                    Err(QidError::BadRequest { .. })
                ),
                "{filter}"
            );
        }
        assert!(parse_user_filter(&format!(r#"userName {op} "x""#), &schemas).is_err());
        assert!(parse_user_filter(&format!("active {op} true"), &schemas).is_err());
        assert!(
            parse_user_filter(&format!(r#"enterprise.employeeNumber {op} "1""#), &schemas).is_err()
        );
        assert!(parse_group_filter(&format!(r#"displayName {op} "x""#)).is_err());
        assert!(
            parse_value_path(
                &format!(r#"emails[value {op} "a"]"#),
                "emails",
                &[("value", "string")]
            )
            .is_err()
        );
    }
    for (attribute, suffix) in [
        ("Rank", "gt 1.0"),
        ("Rank", "ge 1e0"),
        ("Rank", "lt -9223372036854775809"),
        ("Rank", "le 18446744073709551616"),
        ("Amount", "gt 1e"),
        ("Amount", "gt 01"),
        ("Amount", "lt null"),
        ("Amount", "le [1]"),
        ("Amount", r#"ge "1""#),
        ("Amount", "between 1"),
        (
            "Amount",
            "gt 0 or not (urn:example:profile:Rank gt 1.0 and active pr)",
        ),
    ] {
        let filter = format!("urn:example:profile:{attribute} {suffix}");
        assert!(
            matches!(
                parse_user_filter(&filter, &schemas),
                Err(QidError::BadRequest { .. })
            ),
            "{filter}"
        );
    }
}

#[test]
fn substring_operators_require_readable_flat_custom_user_strings() {
    let schema = serde_json::from_value(serde_json::json!({
        "id": "urn:example:Profile", "name": "Profile", "description": "",
        "attributes": [
            {"name": "Label", "type": "string", "case_exact": true},
            {"name": "Labels", "type": "string", "multi_valued": true},
            {"name": "Hidden", "type": "string", "returned": "never"},
            {"name": "WriteOnly", "type": "string", "mutability": "writeOnly"},
            {"name": "Complex", "type": "complex"},
            {"name": "Enabled", "type": "boolean"},
            {"name": "Rank", "type": "integer"},
            {"name": "Amount", "type": "decimal"},
            {"name": "When", "type": "dateTime"},
            {"name": "Blob", "type": "binary"},
            {"name": "Link", "type": "reference"}
        ]
    }))
    .unwrap();
    let schemas = [schema];
    for op in ["Co", "sW", "EW"] {
        for (attribute, literal) in [("Label", r#""and \"or\" \u0000""#), ("Labels", r#""""#)] {
            let filter = format!("urn:example:PROFILE:{attribute} {op} {literal}");
            assert!(matches!(parse_user_filter(&filter, &schemas), Ok(Atom(_))));
            assert!(parse_user_filter(&filter, &[]).is_err());
            assert!(parse_group_filter(&filter).is_err());
        }
        for (attribute, literal) in [
            ("Hidden", r#""x""#),
            ("WriteOnly", r#""x""#),
            ("Unknown", r#""x""#),
            ("Complex", r#""x""#),
            ("Enabled", "true"),
            ("Rank", "7"),
            ("Amount", "7.5"),
            ("When", r#""2026-12-01T00:00:00Z""#),
            ("Blob", r#""YQ==""#),
            ("Link", r#""/Users/alice""#),
            ("Labels.value", r#""x""#),
            ("Label", "null"),
            ("Label", "true"),
            ("Labels", r#"["x"]"#),
            ("Label", r#""\q""#),
            ("Label", r#""x" trailing"#),
        ] {
            let filter = format!("urn:example:profile:{attribute} {op} {literal}");
            assert!(parse_user_filter(&filter, &schemas).is_err(), "{filter}");
        }
        let path = format!(r#"labels[value {op} "x"]"#);
        assert!(parse_value_path(&path, "labels", &[("value", "string")]).is_err());
    }
}

#[test]
fn custom_inequality_is_limited_to_user_list_primitive_atoms() {
    use qid_storage::ScimCustomFilter;

    let schema = serde_json::from_value(serde_json::json!({
        "id": "urn:example:Profile", "name": "Profile", "description": "",
        "attributes": [{"name": "Labels", "multi_valued": true}]
    }))
    .unwrap();
    let schemas = [schema];
    let atom = r#"URN:example:Profile:lABELS Ne "a or b""#;
    assert!(matches!(
        parse_user_filter(&format!("userName sw false or {atom}"), &schemas).unwrap(),
        Any(terms) if matches!(terms.as_slice(), [Atom(ScimUserFilter::Custom {
            schema,
            attribute,
            multi_valued: true,
            predicate: ScimCustomFilter::Ne(_)
        })] if schema == "urn:example:profile" && attribute == "labels")
    ));
    assert!(parse_user_filter(atom, &[]).is_err());
    assert!(parse_group_filter(atom).is_err());
    assert!(parse_eq_filter(atom, &["urn:example:Profile:labels"]).is_err());
    assert!(
        parse_value_path(
            r#"emails[value ne "work"]"#,
            "emails",
            &[("value", "string")]
        )
        .is_err()
    );
    for filter in [
        format!("not {atom}"),
        "active eq \"false\" and not (urn:example:profile:labels eq 1)".into(),
        r#"urn:example:profile:labels[value ne "a"]"#.into(),
        r#"urn:example:profile:labels.value ne "a""#.into(),
        "active eq true or urn:example:profile:labels ne null".into(),
        r#"urn:example:profile:labels ne ["a"]"#.into(),
    ] {
        assert!(parse_user_filter(&filter, &schemas).is_err(), "{filter}");
    }
}
