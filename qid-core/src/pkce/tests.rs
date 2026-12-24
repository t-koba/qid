use super::*;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

#[test]
fn accepts_rfc_conforming_verifiers_and_challenges() {
    assert!(valid_code_verifier(VERIFIER));
    assert!(valid_code_verifier(&"a".repeat(128)));
    let challenge = crate::util::base64_url_encode(&Sha256::digest(VERIFIER.as_bytes()));
    assert!(valid_code_challenge(Some("S256"), &challenge));
    assert!(verify_code_verifier(
        Some(&challenge),
        Some("S256"),
        VERIFIER
    ));
}

#[test]
fn rejects_verifiers_outside_the_rfc_abnf() {
    for verifier in [
        "short",
        &"a".repeat(42),
        &"a".repeat(129),
        &format!("{}!", "a".repeat(42)),
        "a/b+c=d",
    ] {
        assert!(!valid_code_verifier(verifier), "accepted {verifier}");
    }
    let challenge = crate::util::base64_url_encode(&Sha256::digest(b"anything"));
    assert!(!verify_code_verifier(
        Some(&challenge),
        Some("S256"),
        "short"
    ));
}

#[test]
fn rejects_invalid_s256_challenge_encodings() {
    assert!(!valid_code_challenge(Some("S256"), "short"));
    assert!(!valid_code_challenge(Some("S256"), &"a".repeat(43)));
    assert!(!valid_code_challenge(Some("S256"), &"a".repeat(44)));
    assert!(!valid_code_challenge(Some("S256"), &"a".repeat(129)));
    assert!(!valid_code_challenge(
        Some("S256"),
        &format!("{}.", "a".repeat(42))
    ));
    assert!(!valid_code_challenge(Some("S256"), "a+b/c=d"));
    assert!(!verify_code_verifier(Some("short"), Some("S256"), VERIFIER));
}

#[test]
fn absent_challenge_still_means_pkce_not_used() {
    assert!(verify_code_verifier(None, None, "short"));
}

#[test]
fn plain_and_unknown_methods_remain_refused() {
    let challenge = crate::util::base64_url_encode(&Sha256::digest(VERIFIER.as_bytes()));
    assert!(!verify_code_verifier(
        Some(&challenge),
        Some("plain"),
        VERIFIER
    ));
    assert!(!verify_code_verifier(
        Some(&challenge),
        Some("S256+"),
        VERIFIER
    ));
}
