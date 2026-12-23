use super::*;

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
fn a_quoted_value_decodes_its_escapes() {
    let filter = parse_eq_filter("displayName eq \"a \\\" b\"", &["displayName"])
        .expect("a quoted value is accepted");
    assert!(matches!(filter.value, EqFilterValue::String(value) if value == "a \" b"));
}
