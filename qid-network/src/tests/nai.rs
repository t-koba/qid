use super::*;

#[test]
fn nai_parses_user_realm() {
    let nai = parse_nai("alice@example.com");
    assert_eq!(nai.user, "alice");
    assert_eq!(nai.realm, Some("example.com"));
}

#[test]
fn nai_parses_user_only() {
    let nai = parse_nai("bob");
    assert_eq!(nai.user, "bob");
    assert_eq!(nai.realm, None);
}

#[test]
fn nai_parses_user_empty_realm() {
    let nai = parse_nai("alice@");
    assert_eq!(nai.user, "alice");
    assert_eq!(nai.realm, None);
}
