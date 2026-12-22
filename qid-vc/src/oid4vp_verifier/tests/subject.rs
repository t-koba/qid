use super::super::*;
use super::fixtures::{build_fixture, rebuild_kb, requested, test_policy};

#[test]
fn rejects_disclosed_mismatched_sub_even_when_unrequested() {
    // A disclosed `sub` that does not match status must fail even when
    // only `email` was requested.
    let fixture = build_fixture();
    let policy = test_policy();
    let mut mismatched = fixture.status.clone();
    mismatched.subject = "someone-else".to_string();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &mismatched,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err(), "mismatched disclosed sub must fail");
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user-123"));
    assert!(!message.contains("someone-else"));
}

#[test]
fn rejects_missing_sub_disclosure() {
    let fixture = build_fixture();
    let policy = test_policy();
    // Keep only email/name; recompute sd_hash and re-sign KB so the only
    // failure is the missing explicitly requested `sub`.
    let kept: Vec<String> = fixture
        .disclosures
        .iter()
        .filter(|d| {
            let decoded = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                d.as_bytes(),
            )
            .expect("decode");
            let parsed: Value = serde_json::from_slice(&decoded).expect("json");
            parsed.as_array().expect("array")[1] != Value::String("sub".to_string())
        })
        .cloned()
        .collect();
    assert!(!kept.is_empty());
    let mut sd_part = format!("{}~", fixture.issuer_jwt);
    for disclosure in &kept {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{sd_part}{kb_jwt}");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err(), "requested-but-missing sub must fail");
}

#[test]
fn rejects_mismatched_sub() {
    let fixture = build_fixture();
    let policy = test_policy();
    let mut mismatched = fixture.status.clone();
    mismatched.subject = "someone-else".to_string();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &mismatched,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user-123"));
    assert!(!message.contains("someone-else"));
}
