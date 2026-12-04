use crate::filter::{
    EqFilterValue, parse_eq_filter, parse_group_filter, parse_user_filter, parse_value_path,
};
use qid_storage::{ScimEnterpriseAttribute, ScimGroupFilter, ScimUserFilter};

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
fn a_compound_filter_is_rejected() {
    let error = parse_eq_filter(
        "displayName eq \"a\" and userName eq \"b\"",
        &["displayName", "userName"],
    )
    .expect_err("a compound filter is rejected");
    assert!(error.message().contains("unsupported SCIM filter operator"));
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
fn presence_resolves_each_enterprise_attribute_in_both_forms() {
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
                Some(ScimUserFilter::Present(Enterprise(parsed))) if parsed.key() == field.key()
            ));
        }
    }
}

#[test]
fn presence_does_not_expand_the_filter_grammar() {
    for filter in [
        r#"externalId pr "value""#,
        "externalId pr and externalId pr",
        r#"externalId eq "value" or externalId pr"#,
        "(externalId pr)",
        "not externalId pr",
        r#"externalId co "value""#,
        "id pr",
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
        Some(ScimGroupFilter::DisplayName(value)) if value == "team pr"
    ));
}
