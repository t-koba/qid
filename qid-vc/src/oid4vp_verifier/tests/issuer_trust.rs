use super::super::*;
use super::fixtures::{build_fixture, rebuild_kb, requested, test_policy};
use super::*;

#[test]
fn rejects_invalid_issuer_signature() {
    let fixture = build_fixture();
    let policy = test_policy();
    let other_key = generate_es256("other-issuer").expect("key");
    let other_signer =
        LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes()).expect("signer");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &other_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    // Tampered issuer JWT with the trusted signer must also fail.
    let mut tampered = fixture.presentation.clone();
    tampered.replace_range(10..11, "A");
    let tampered_result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &tampered,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(tampered_result.is_err());
}

#[test]
fn does_not_classify_unverified_issuer_as_expired() {
    // An unverified issuer JWT must fail as an invalid signature even
    // when its payload claims to be expired.
    let fixture = build_fixture();
    let policy = test_policy();
    let other_key = generate_es256("other-issuer").expect("key");
    let other_signer =
        LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes()).expect("signer");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &other_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.status.expires_at + 1,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(
        message.contains("invalid issuer credential signature"),
        "unverified JWT must not be classified as expired, got: {message}"
    );
}

#[test]
fn rejects_expired_credential() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.status.expires_at + 1,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_revoked_status() {
    let fixture = build_fixture();
    let policy = test_policy();
    let mut revoked = fixture.status.clone();
    revoked.revoked = true;
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &revoked,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    assert!(
        result
            .expect_err("must fail")
            .to_string()
            .contains("revoked")
    );
}

#[test]
fn verifies_signature_before_trusting_kb_claims() {
    // A KB-JWT with both an invalid signature and a wrong audience must
    // fail as an invalid signature, proving claims are not trusted first.
    let fixture = build_fixture();
    let policy = test_policy();
    let attacker = generate_es256("attacker-holder").expect("key");
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &attacker.private_pem,
        "https://other-verifier.example.com/cb",
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(
        message.contains("key binding signature is invalid"),
        "KB claims must not be trusted before signature, got: {message}"
    );
}
