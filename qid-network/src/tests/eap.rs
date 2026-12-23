use super::*;

#[test]
fn eap_parses_identity() {
    // Code=1 (Request), Identifier=5, Length=6, Type=1 (Identity), Data="a"
    let frame = parse_eap_frame(&[1, 5, 0, 6, 1, b'a']).unwrap();
    assert_eq!(frame.code, EapCode::Request);
    assert_eq!(frame.method, Some(EapMethod::Identity));
}
