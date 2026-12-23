use super::*;

#[test]
fn extract_valid_dpop_header() {
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJhIn0.AAAA";
    let result = extract_dpop_jkt(token);
    assert!(result.is_ok(), "valid DPoP header should succeed");
    assert_eq!(result.unwrap(), token);
}

#[test]
fn extract_prefixed_dpop_header_rejected() {
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJhIn0.AAAA";
    let result = extract_dpop_jkt(&format!("DPoP {token}"));
    assert!(result.is_err(), "DPoP prefix is not RFC 9449 wire format");
}

#[test]
fn extract_dpop_header_empty_token() {
    let result = extract_dpop_jkt("DPoP ");
    assert!(result.is_err(), "empty token should fail");
}

#[test]
fn extract_dpop_header_no_space() {
    let result = extract_dpop_jkt("DPoPtoken");
    assert!(result.is_err(), "non-JWT proof should fail");
}

#[test]
fn non_utf8_dpop_header_is_rejected() {
    let mut headers = HeaderMap::new();
    headers.insert("dpop", HeaderValue::from_bytes(&[0xff]).unwrap());
    assert!(matches!(
        extract_dpop_header(&headers),
        Err(QidError::BadRequest { .. })
    ));
}
