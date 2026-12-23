use super::*;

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
