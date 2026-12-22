use super::super::*;
use super::fixtures::{
    build_fixture, rebuild_kb, requested, salt_for, selective_presentation, test_policy,
};
use super::*;

#[test]
fn accepts_valid_presentation_with_only_requested_claims() {
    let fixture = build_fixture();
    let policy = test_policy();
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    )
    .expect("valid presentation must verify");
    assert_eq!(verification.issuer, fixture.issuer);
    assert_eq!(verification.credential_id, fixture.status.credential_id);
    assert_eq!(verification.expires_at, fixture.status.expires_at);
    assert_eq!(verification.status_endpoint, fixture.status.status_list_uri);
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("email"),
        Some(&Value::String("user@example.com".to_string()))
    );
    // Only requested claims are returned; disclosed sub was validated
    // but must not be returned when unrequested.
    assert!(!verification.verified_claims.contains_key("sub"));
    assert!(!verification.verified_claims.contains_key("name"));
    // No status subject is exposed outside explicitly requested claims.
    let json = serde_json::to_value(&verification).expect("serializes");
    assert!(json.get("subject").is_none(), "subject field must be gone");
    assert!(!json.to_string().contains(&fixture.status.subject));
}

#[test]
fn accepts_email_only_disclosure_for_email_only_request() {
    // Selective disclosure: only `email` is disclosed and only `email`
    // is requested; absent `sub` must be allowed.
    let fixture = build_fixture();
    let policy = test_policy();
    let presentation = selective_presentation(&fixture, &["email"]);
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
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
    )
    .expect("email-only disclosure must verify for email-only request");
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("email"),
        Some(&Value::String("user@example.com".to_string()))
    );
    assert!(!verification.verified_claims.contains_key("sub"));
    let json = serde_json::to_value(&verification).expect("serializes");
    assert!(json.get("subject").is_none());
    assert!(!json.to_string().contains(&fixture.status.subject));
}

#[test]
fn returns_subject_only_when_explicitly_requested() {
    let fixture = build_fixture();
    let policy = test_policy();
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    )
    .expect("requested subject must verify");
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("sub"),
        Some(&Value::String(fixture.status.subject.clone()))
    );
    let result = serde_json::to_value(&verification).expect("serializes");
    assert!(result.get("subject").is_none());
}

#[test]
fn rejects_malformed_presentations() {
    let fixture = build_fixture();
    let policy = test_policy();
    let requested = requested(&["email"]);
    for presentation in [
        String::new(),
        "not-a-presentation".to_string(),
        format!("{}~", fixture.issuer_jwt),
        format!("{}~~{}", fixture.issuer_jwt, fixture.kb_jwt),
        format!("{}~ ~{}", fixture.issuer_jwt, fixture.kb_jwt),
        format!("{}~{}~", fixture.issuer_jwt, "!!!not-base64!!!"),
        // Disclosure decodes but is not a [salt, name, value] triple.
        {
            let bad = qid_core::util::base64_url_encode(b"{}");
            format!("{}~{}~{}", fixture.issuer_jwt, bad, fixture.kb_jwt)
        },
    ] {
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested,
            &policy,
            fixture.now,
        );
        assert!(result.is_err(), "must reject {presentation:?}");
        let message = result.expect_err("must fail").to_string();
        assert!(
            !message.contains(&fixture.issuer_jwt),
            "error must not echo credential"
        );
    }
}

#[test]
fn rejects_disclosure_mismatch() {
    let fixture = build_fixture();
    let policy = test_policy();
    let forged_value = Value::String("attacker@example.com".to_string());
    let (forged, _) =
        crate::issuer::rfc9901_object_disclosure(&salt_for("email-x"), "email", &forged_value)
            .expect("forged disclosure");
    let forged_presentation = format!("{}~{}~{}", fixture.issuer_jwt, forged, fixture.kb_jwt);
    // sd_hash is now wrong too, but disclosure membership must fail first
    // or at least the presentation must fail without leaking the value.
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &forged_presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("attacker@example.com"));
}

#[test]
fn rejects_wrong_sd_hash() {
    let fixture = build_fixture();
    let policy = test_policy();
    let wrong_hash = qid_core::util::sha256_base64url(b"wrong-sd-part");
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &wrong_hash,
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
fn rejects_duplicate_requested_claims() {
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
        &requested(&["email", "email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_unsupported_requested_claim() {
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
        &requested(&["email", "phone_number"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user@example.com"));
    assert!(!message.contains(&fixture.presentation));
    for disclosure in &fixture.disclosures {
        assert!(!message.contains(disclosure));
    }
}

#[test]
fn rejects_presentation_exceeding_policy_byte_bound() {
    let fixture = build_fixture();
    let exact = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: fixture.presentation.len(),
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    };
    let ok = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &exact,
        fixture.now,
    );
    assert!(ok.is_ok(), "exact byte bound must verify");
    let tight = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: fixture.presentation.len().saturating_sub(1),
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    };
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &tight,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains(&fixture.presentation));
}

#[test]
fn rejects_missing_requested_claim_without_leaking_values() {
    let fixture = build_fixture();
    let policy = test_policy();
    // `sub` is disclosed but not requested here; requesting an unsupported
    // name must fail without leaking values. Use a supported-but-undisclosed
    // case via a presentation missing `name`? Instead request `name` after
    // removing it from the presentation.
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
            parsed.as_array().expect("array")[1] != Value::String("name".to_string())
        })
        .cloned()
        .collect();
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
        &requested(&["name"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("Test User"));
    assert!(!message.contains(&fixture.presentation));
}
