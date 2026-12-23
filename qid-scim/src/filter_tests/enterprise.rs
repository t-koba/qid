use super::*;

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
