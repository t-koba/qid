use super::super::*;
use super::fixtures::{build_fixture, rebuild_kb, requested, test_policy};
use super::*;

#[test]
fn rejects_wrong_holder_key_signature() {
    let fixture = build_fixture();
    let policy = test_policy();
    let attacker = generate_es256("attacker-holder").expect("key");
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &attacker.private_pem,
        &fixture.audience,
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
}

#[test]
fn rejects_wrong_audience() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        "https://other-verifier.example.com/cb",
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_wrong_nonce() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        "wrong-nonce",
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_stale_key_binding() {
    let fixture = build_fixture();
    let policy = test_policy();
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let stale_iat = fixture.now.saturating_sub(1000);
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        stale_iat,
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
}

#[test]
fn enforces_configured_freshness_boundary() {
    let fixture = build_fixture();
    let policy = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: 32_768,
        key_binding_max_age_seconds: 120,
        clock_skew_seconds: 30,
    };
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    // Boundary passes: exactly max age old and exactly skew in the future.
    for iat in [
        fixture.now.saturating_sub(120),
        fixture.now.saturating_add(30),
    ] {
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            iat,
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
        assert!(result.is_ok(), "freshness boundary iat={iat} must verify");
    }
    // Just outside the configured window fails.
    for iat in [
        fixture.now.saturating_sub(121),
        fixture.now.saturating_add(31),
    ] {
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            iat,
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
        assert!(result.is_err(), "stale/future iat={iat} must fail");
    }
}
