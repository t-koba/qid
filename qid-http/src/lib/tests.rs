use super::*;
use axum::http::header::{AUTHORIZATION, COOKIE};

#[test]
fn sole_header_value_accepts_one_field_and_rejects_duplicates() {
    let mut headers = HeaderMap::new();
    assert_eq!(sole_header_value(&headers, &AUTHORIZATION).unwrap(), None);

    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer first"));
    assert_eq!(
        sole_header_value(&headers, &AUTHORIZATION).unwrap(),
        Some("Bearer first")
    );
    // The helper also covers custom credential headers by static name.
    headers.insert(
        "x-qid-pep-adapter-authorization",
        HeaderValue::from_static("Bearer pep"),
    );
    assert_eq!(
        sole_header_value(&headers, "x-qid-pep-adapter-authorization").unwrap(),
        Some("Bearer pep")
    );

    headers.append(AUTHORIZATION, HeaderValue::from_static("Basic second"));
    assert_eq!(
        sole_header_value(&headers, &AUTHORIZATION).unwrap_err(),
        QidError::BadRequest {
            message: "multiple authorization headers are not allowed".to_string()
        }
    );
    assert_eq!(
        sole_header_value(&headers, &COOKIE).unwrap(),
        None,
        "an ambiguous Authorization field must not affect other headers"
    );
}

#[test]
fn basic_credentials_ignore_scheme_case_and_require_separation() {
    assert_eq!(basic_credentials("Basic abc"), Some("abc"));
    assert_eq!(basic_credentials("basic abc"), Some("abc"));
    assert_eq!(basic_credentials("BASIC   abc"), Some("abc"));
    assert_eq!(basic_credentials("Bearer abc"), None);
    assert_eq!(basic_credentials("Basic"), None);
    assert_eq!(basic_credentials("Basic "), None);
}

#[test]
fn combined_header_value_recombines_list_fields_and_fails_closed() {
    let mut headers = HeaderMap::new();
    assert_eq!(combined_header_value(&headers, &COOKIE, ", "), Ok(None));

    headers.insert(COOKIE, HeaderValue::from_static("first"));
    assert_eq!(
        combined_header_value(&headers, &COOKIE, ", ")
            .unwrap()
            .as_deref(),
        Some("first")
    );

    headers.append(COOKIE, HeaderValue::from_static("second"));
    assert_eq!(
        combined_header_value(&headers, &COOKIE, ", ")
            .unwrap()
            .as_deref(),
        Some("first, second")
    );

    headers.append(COOKIE, HeaderValue::from_bytes(b"\xff").unwrap());
    assert!(combined_header_value(&headers, &COOKIE, ", ").is_err());
}

#[test]
fn sole_header_value_rejects_non_utf8_values() {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_bytes(&[0xff]).unwrap());
    assert_eq!(
        sole_header_value(&headers, &AUTHORIZATION).unwrap_err(),
        QidError::BadRequest {
            message: "authorization header is not valid UTF-8".to_string()
        }
    );
}
