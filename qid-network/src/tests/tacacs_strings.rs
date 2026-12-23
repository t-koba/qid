use super::*;

#[test]
fn tacacs_split_argument_cases() {
    assert_eq!(
        split_tacacs_argument("a=b"),
        Some(("a".to_string(), "b".to_string(), true))
    );
    assert_eq!(
        split_tacacs_argument("a*b"),
        Some(("a".to_string(), "b".to_string(), false))
    );
    assert_eq!(
        split_tacacs_argument("a="),
        Some(("a".to_string(), String::new(), true))
    );
    assert_eq!(
        split_tacacs_argument("a*b=c"),
        Some(("a".to_string(), "b=c".to_string(), false))
    );
    assert_eq!(
        split_tacacs_argument("a=b*c"),
        Some(("a".to_string(), "b*c".to_string(), true))
    );
    assert_eq!(split_tacacs_argument("noseparator"), None);
    assert_eq!(split_tacacs_argument("=x"), None);
    assert_eq!(split_tacacs_argument(""), None);
}

#[test]
fn tacacs_strings_decode_lossy_but_data_stays_bytes() {
    // Non-UTF8 port bytes still decode with replacement, without an error.
    let body = vec![0x01, 0x01, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0xff, b'a'];
    let parsed = parse_tacacs_authentication_start(&body).unwrap();
    assert_eq!(parsed.port, "\u{fffd}a");
    // Password-bearing continue data keeps its raw bytes.
    let mut cont = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0xff, 0xfe];
    let parsed_cont = parse_tacacs_authentication_continue(&cont).unwrap();
    assert_eq!(parsed_cont.data, vec![0xff, 0xfe]);
    let mut trailing = body.clone();
    trailing.push(0x00);
    assert!(parse_tacacs_authentication_start(&trailing).is_err());
    cont.push(0x00);
    assert!(parse_tacacs_authentication_continue(&cont).is_err());
}
