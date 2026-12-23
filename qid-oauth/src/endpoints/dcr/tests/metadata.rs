use super::super::management::*;
use super::*;

#[test]
fn dcr_bearer_extractor_rejects_ambiguous_authorization_fields() {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
    assert_eq!(extract_bearer_token(&headers).unwrap(), Some("token"));

    headers.append(AUTHORIZATION, HeaderValue::from_static("Basic other"));
    assert!(extract_bearer_token(&headers).is_err());
}

#[test]
fn dcr_rejects_rsa_jwk_by_actual_modulus_bits() {
    let weak_modulus = URL_SAFE_NO_PAD.encode([0x7fu8; 192]);
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "n": weak_modulus,
            "e": "AQAB"
        }]
    });
    let err = validate_client_jwks(&jwks).unwrap_err();
    assert!(err.to_string().contains("1535"));
}

fn dcr_request_with_subject_type(subject_type: Option<&str>) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "subject_type": subject_type,
    }))
    .unwrap()
}

fn dcr_request_with_redirect_uri(redirect_uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": [redirect_uri],
    }))
    .unwrap()
}

#[test]
fn dcr_rejects_client_introspection_algorithm_overrides() {
    let req = serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "introspection_signed_response_alg": "RS256",
    }))
    .unwrap();
    let error = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(error.message().contains("realm introspection policy"));
}

#[test]
fn dcr_rejects_redirect_uri_with_fragment() {
    let req = dcr_request_with_redirect_uri("https://client.example.com/cb#frag");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must not contain a fragment"));
}

#[test]
fn dcr_rejects_redirect_uri_with_wildcard() {
    let req = dcr_request_with_redirect_uri("https://*.example.com/cb");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must not contain wildcards"));
}

#[test]
fn dcr_rejects_spoofed_loopback_redirect_uri() {
    let req = dcr_request_with_redirect_uri("http://127.evil.example/cb");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must use https"));
}

#[test]
fn dcr_accepts_https_and_localhost_http_redirect_uris() {
    for redirect_uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
        let req = dcr_request_with_redirect_uri(redirect_uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_post_logout_redirect_uri(uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "post_logout_redirect_uris": [uri],
    }))
    .unwrap()
}

#[test]
fn dcr_rejects_unsafe_post_logout_redirect_uri() {
    for (uri, reason) in [
        (
            "https://client.example.com/cb#frag",
            "must not contain a fragment",
        ),
        ("https://*.example.com/cb", "must not contain wildcards"),
        ("http://127.evil.example/cb", "must use https"),
        ("not a url", "is not a valid URL"),
    ] {
        let req = dcr_request_with_post_logout_redirect_uri(uri);
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("post_logout_redirect_uri"),
            "{uri}: {err}"
        );
        assert!(err.to_string().contains(reason), "{uri}: {err}");
    }
}

#[test]
fn dcr_accepts_https_and_localhost_http_post_logout_redirect_uris() {
    for uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
        let req = dcr_request_with_post_logout_redirect_uri(uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_frontchannel_logout_uri(uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "frontchannel_logout_uri": uri,
    }))
    .unwrap()
}

#[test]
fn dcr_validates_frontchannel_logout_uri() {
    for (uri, reason) in [
        (
            "https://client.example.com/logout#frag",
            "must not contain a fragment",
        ),
        ("https://*.example.com/logout", "must not contain wildcards"),
        ("http://127.evil.example/logout", "must use https"),
        ("javascript:alert(1)", "must use https"),
        ("data:text/html,logout", "must use https"),
        ("not a url", "is not a valid URL"),
    ] {
        let req = dcr_request_with_frontchannel_logout_uri(uri);
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("frontchannel_logout_uri"),
            "{uri}: {err}"
        );
        assert!(err.to_string().contains(reason), "{uri}: {err}");
    }
    for uri in [
        "https://client.example.com/logout?tenant=1",
        "http://localhost:3000/logout",
    ] {
        let req = dcr_request_with_frontchannel_logout_uri(uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

#[test]
fn dcr_rejects_ephemeral_subject_type() {
    let req = dcr_request_with_subject_type(Some("ephemeral"));
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("unsupported subject_type"));
}

#[test]
fn dcr_rejects_unknown_subject_type() {
    let req = dcr_request_with_subject_type(Some("other"));
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("unsupported subject_type"));
}

#[test]
fn dcr_accepts_public_pairwise_and_default_subject_type() {
    for subject_type in [None, Some("public"), Some("pairwise")] {
        let req = dcr_request_with_subject_type(subject_type);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_sector_metadata(
    subject_type: Option<&str>,
    sector_identifier_uri: Option<&str>,
    redirect_uris: &[&str],
) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": redirect_uris,
        "subject_type": subject_type,
        "sector_identifier_uri": sector_identifier_uri,
    }))
    .unwrap()
}

#[test]
fn dcr_accepts_https_sector_identifier_uri() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        Some("https://sector.example.net/sector.json"),
        &["https://client.example.com/cb"],
    );
    validate_dynamic_client_metadata(&req).unwrap();
}

#[test]
fn dcr_rejects_malformed_and_non_https_sector_identifier_uri() {
    for uri in [
        "::not-a-url::",
        "http://sector.example.net/sector.json",
        "https://",
    ] {
        let req = dcr_request_with_sector_metadata(
            Some("public"),
            Some(uri),
            &["https://client.example.com/cb"],
        );
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("sector_identifier_uri"),
            "{uri}: {err}"
        );
        assert!(!err.to_string().contains(uri), "{uri}: {err}");
    }
}

#[test]
fn dcr_requires_sector_uri_for_multi_host_pairwise() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        None,
        &["https://one.example.com/cb", "https://two.example.org/cb"],
    );
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("sector_identifier_uri"), "{err}");
    assert!(err.to_string().contains("required"), "{err}");
}

#[test]
fn dcr_accepts_multi_host_pairwise_with_valid_sector_uri() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        Some("https://sector.example.net/sector.json"),
        &["https://one.example.com/cb", "https://two.example.org/cb"],
    );
    validate_dynamic_client_metadata(&req).unwrap();
}

#[test]
fn dcr_allows_multi_host_public_and_single_host_pairwise_without_sector_uri() {
    for (subject_type, redirect_uris) in [
        (
            None,
            &["https://one.example.com/cb", "https://two.example.org/cb"][..],
        ),
        (
            Some("public"),
            &["https://one.example.com/cb", "https://two.example.org/cb"][..],
        ),
        (
            Some("pairwise"),
            &[
                "https://client.example.com/cb",
                "https://client.example.com/other",
            ][..],
        ),
    ] {
        let req = dcr_request_with_sector_metadata(subject_type, None, redirect_uris);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

#[test]
fn dcr_accepts_rsa_jwk_with_2048_bit_modulus() {
    let mut modulus = vec![0u8; 256];
    modulus[0] = 0x80;
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(modulus),
            "e": "AQAB"
        }]
    });
    validate_client_jwks(&jwks).unwrap();
}
