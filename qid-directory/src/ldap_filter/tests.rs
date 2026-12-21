use super::*;

#[test]
fn parse_equality() {
    let ast = parse_ldap_filter("(uid=alice)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Equality("uid".to_string(), "alice".to_string())
    );
    assert_eq!(ast.to_filter_string(), "(uid=alice)");
}

#[test]
fn parse_present() {
    let ast = parse_ldap_filter("(uid=*)").unwrap();
    assert_eq!(ast, LdapFilter::Present("uid".to_string()));
    assert_eq!(ast.to_filter_string(), "(uid=*)");
}

#[test]
fn parse_and() {
    let ast = parse_ldap_filter("(&(uid=alice)(objectClass=user))").unwrap();
    assert_eq!(
        ast,
        LdapFilter::And(vec![
            LdapFilter::Equality("uid".to_string(), "alice".to_string()),
            LdapFilter::Equality("objectClass".to_string(), "user".to_string()),
        ])
    );
}

#[test]
fn parse_or() {
    let ast = parse_ldap_filter("(|(uid=alice)(uid=bob))").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Or(vec![
            LdapFilter::Equality("uid".to_string(), "alice".to_string()),
            LdapFilter::Equality("uid".to_string(), "bob".to_string()),
        ])
    );
}

#[test]
fn parse_not() {
    let ast = parse_ldap_filter("(!(uid=admin))").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Not(Box::new(LdapFilter::Equality(
            "uid".to_string(),
            "admin".to_string()
        )))
    );
}

#[test]
fn parse_greater_or_equal() {
    let ast = parse_ldap_filter("(uid>=a)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::GreaterOrEqual("uid".to_string(), "a".to_string())
    );
}

#[test]
fn parse_less_or_equal() {
    let ast = parse_ldap_filter("(uid<=z)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::LessOrEqual("uid".to_string(), "z".to_string())
    );
}

#[test]
fn parse_substring_initial() {
    let ast = parse_ldap_filter("(uid=abc*)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Substring(
            "uid".to_string(),
            SubstringValue {
                initial: Some("abc".to_string()),
                any: vec![],
                final_: None,
            }
        )
    );
}

#[test]
fn parse_substring_any() {
    let ast = parse_ldap_filter("(uid=*abc*)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Substring(
            "uid".to_string(),
            SubstringValue {
                initial: None,
                any: vec!["abc".to_string()],
                final_: None,
            }
        )
    );
}

#[test]
fn parse_substring_final() {
    let ast = parse_ldap_filter("(uid=*abc)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Substring(
            "uid".to_string(),
            SubstringValue {
                initial: None,
                any: vec![],
                final_: Some("abc".to_string()),
            }
        )
    );
}

#[test]
fn parse_substring_all_parts() {
    let ast = parse_ldap_filter("(uid=a*b*c)").unwrap();
    assert_eq!(
        ast,
        LdapFilter::Substring(
            "uid".to_string(),
            SubstringValue {
                initial: Some("a".to_string()),
                any: vec!["b".to_string()],
                final_: Some("c".to_string()),
            }
        )
    );
}

#[test]
fn sanitize_preserves_substring_wildcard() {
    // In RFC 4515, `*` inside a value is a substring wildcard.
    let result = sanitize_admin_search_filter("(uid=admin*)").unwrap();
    assert_eq!(result, "(uid=admin*)");
}

#[test]
fn sanitize_preserves_complex_filter() {
    let input = "(&(objectClass=user)(!(mail=*)))";
    let result = sanitize_admin_search_filter(input).unwrap();
    assert_eq!(result, input);
}

#[test]
fn reject_empty_filter() {
    assert!(parse_ldap_filter("").is_err());
}

#[test]
fn reject_mismatched_parens() {
    assert!(parse_ldap_filter("(uid=alice").is_err());
}

#[test]
fn and_requires_children() {
    assert!(parse_ldap_filter("(&)").is_err());
}

#[test]
fn or_requires_children() {
    assert!(parse_ldap_filter("(|)").is_err());
}

#[test]
fn escape_special_chars_in_value() {
    // Parentheses in values must be escaped per RFC 4515.
    let result = sanitize_admin_search_filter("(cn=foo\\28bar\\29)").unwrap();
    assert_eq!(result, "(cn=foo\\28bar\\29)");
}

#[test]
fn decodes_escaped_utf8_octets() {
    let escaped = parse_ldap_filter("(cn=\\c3\\a9)").unwrap();
    assert_eq!(
        escaped,
        LdapFilter::Equality("cn".to_string(), "é".to_string())
    );
    // The escaped and the literal form are the same value.
    assert_eq!(escaped, parse_ldap_filter("(cn=é)").unwrap());
    // The value round-trips through its escaped form.
    assert_eq!(
        sanitize_admin_search_filter("(cn=é)").unwrap(),
        "(cn=\\c3\\a9)"
    );
}

#[test]
fn rejects_an_escaped_value_that_is_not_utf8() {
    let err = parse_ldap_filter("(cn=\\ff)").unwrap_err();
    assert!(err.message().contains("UTF-8"), "{}", err.message());
}

#[test]
fn parses_a_non_ascii_value_before_another_sibling() {
    let ast = parse_ldap_filter("(&(cn=é)(uid=bob))").unwrap();
    assert_eq!(
        ast,
        LdapFilter::And(vec![
            LdapFilter::Equality("cn".to_string(), "é".to_string()),
            LdapFilter::Equality("uid".to_string(), "bob".to_string()),
        ])
    );
}

#[test]
fn rejects_an_extensible_match() {
    let err = parse_ldap_filter("(cn:dn:=alice)").unwrap_err();
    assert!(err.message().contains("extensible"), "{}", err.message());
}

#[test]
fn rejects_an_approximate_match() {
    let err = parse_ldap_filter("(cn~=alice)").unwrap_err();
    assert!(err.message().contains("approximate"), "{}", err.message());
    let err = parse_ldap_filter("(cn≈alice)").unwrap_err();
    assert!(err.message().contains("LDAP filter"), "{}", err.message());
}

#[test]
fn rejects_an_invalid_escape_on_the_ordering_path() {
    let err = parse_ldap_filter("(cn>=\\ff)").unwrap_err();
    assert!(err.message().contains("UTF-8"), "{}", err.message());
    let err = parse_ldap_filter("(cn<=\\ff)").unwrap_err();
    assert!(err.message().contains("UTF-8"), "{}", err.message());
}

#[test]
fn rejects_unescaped_parens_in_value() {
    // Without escaping, `(` is treated as a sub-filter start.
    let err = sanitize_admin_search_filter("(cn=foo(bar))").unwrap_err();
    assert!(err.message().contains("LDAP filter"));
}
