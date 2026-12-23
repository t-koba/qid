use super::*;

#[test]
fn a_filter_over_the_length_cap_is_rejected() {
    let filter = format!("displayName eq \"{}\"", "a".repeat(2100));
    let error =
        parse_eq_filter(&filter, &["displayName"]).expect_err("an over-long filter is rejected");
    assert!(error.message().contains("maximum length"));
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
