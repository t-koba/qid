use super::*;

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
