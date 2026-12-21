use super::*;

#[test]
fn test_totp_secret_generation() {
    let secret = TotpVerifier::generate_secret();
    assert_eq!(secret.len(), 32);
    BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
}

#[test]
fn test_totp_code_format() {
    let verifier = TotpVerifier::default();
    let secret = TotpVerifier::generate_secret();
    let code = verifier.current_code(&secret).unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn test_totp_verify_self() {
    let verifier = TotpVerifier::default();
    let secret = TotpVerifier::generate_secret();
    let code = verifier.current_code(&secret).unwrap();
    assert!(verifier.verify(&secret, &code).unwrap());
}

#[test]
fn test_totp_wrong_code_rejected() {
    let verifier = TotpVerifier::default();
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert!(!verifier.verify(secret, "0000000").unwrap());
}

#[test]
fn test_totp_deterministic() {
    let verifier = TotpVerifier::default();
    let secret = TotpVerifier::generate_secret();
    let first = verifier.generate_code(&secret, 1000000).unwrap();
    let second = verifier.generate_code(&secret, 1000000).unwrap();
    assert_eq!(first, second);
}

#[test]
fn test_totp_different_timestamps_different_codes() {
    let verifier = TotpVerifier::default();
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let code_a = verifier.generate_code(secret, 59).unwrap();
    let code_b = verifier.generate_code(secret, 1111111109).unwrap();
    assert_eq!(code_a, "287082");
    assert_eq!(code_b, "081804");
}

#[test]
fn test_totp_rfc6238_sha1_vectors() {
    // RFC 6238 Appendix B test vectors (SHA-1)
    // Secret: 12345678901234567890 (20 bytes)
    // Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let verifier = TotpVerifier::new(8, 30);
    assert_eq!(verifier.generate_code(secret, 59).unwrap(), "94287082");
    assert_eq!(
        verifier.generate_code(secret, 1111111109).unwrap(),
        "07081804"
    );
    assert_eq!(
        verifier.generate_code(secret, 1111111111).unwrap(),
        "14050471"
    );
    assert_eq!(
        verifier.generate_code(secret, 1234567890).unwrap(),
        "89005924"
    );
    assert_eq!(
        verifier.generate_code(secret, 2000000000).unwrap(),
        "69279037"
    );
}

#[test]
fn test_totp_invalid_base32_rejected() {
    let verifier = TotpVerifier::default();
    assert!(
        verifier
            .generate_code("!!!invalid-base32!!!", 1000000)
            .is_err()
    );
}
