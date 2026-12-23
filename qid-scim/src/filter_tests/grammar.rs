use super::*;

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
