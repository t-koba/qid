use super::*;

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
