use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_metered_token_requires_jti() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for token in [
        dcr_iat(&state, "missing-jti"),
        dcr_iat_with_jti(&state, "blank-jti", ""),
        dcr_iat_with_jti(&state, "spaces-jti", "   "),
    ] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata("jti-required-one"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // Rejected `jti` failures consume no quota: a well-formed grant still has its full limit.
    let valid = dcr_iat_with_jti(&state, "valid", "jti-required-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-two"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&valid),
            &dcr_metadata("jti-required-three")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_by_stable_jti_identity() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let claims = JwtClaims {
        iss: Some(issuer),
        sub: Some("stable-subject".to_string()),
        aud: Some(Audience::single(audience)),
        exp: Some((util::now_seconds() + 600) as usize),
        nbf: None,
        iat: None,
        jti: Some("stable-grant".to_string()),
        extra: HashMap::new(),
    };
    let first_encoding = state.signer.sign_with_typ(&claims, "JWT").unwrap();
    let second_encoding = state.signer.sign_with_typ(&claims, "at+jwt").unwrap();
    assert_ne!(first_encoding, second_encoding);
    // Both encodings verify and carry the same verified `jti`.
    assert_eq!(
        decode_claims(&state, &first_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        decode_claims(&state, &second_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&first_encoding),
            &dcr_metadata("stable-one")
        )
        .await
        .status(),
        StatusCode::OK
    );
    // An equivalent valid representation shares the single quota entry.
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&second_encoding),
            &dcr_metadata("stable-two")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // A fresh `jti` is a distinct grant with its own quota.
    let fresh = dcr_iat_with_jti(&state, "stable-subject", "fresh-stable-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh), &dcr_metadata("stable-two"))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_jti_shares_quota_across_exp() {
    use qid_storage::ClientRepository;
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let now = util::now_seconds();
    let exp_early = now + 600;
    let exp_later = now + 1200;
    let exp_latest = now + 1800;
    let token_for = |jti: &str, exp: u64| {
        state
            .signer
            .sign(&JwtClaims {
                iss: Some(issuer.clone()),
                sub: Some("exp-subject".to_string()),
                aud: Some(Audience::single(audience.clone())),
                exp: Some(exp as usize),
                nbf: None,
                iat: None,
                jti: Some(jti.to_string()),
                extra: HashMap::new(),
            })
            .unwrap()
    };
    let early = token_for("shared-exp-grant", exp_early);
    let later = token_for("shared-exp-grant", exp_later);
    let latest = token_for("shared-exp-grant", exp_latest);
    // Same verified `jti` with a different valid `exp` shares one quota entry.
    assert_eq!(
        dcr_register(&app, path, Some(&early), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&later), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "same jti with a different exp must not exceed one quota"
    );
    // The exhausted attempt extended the row: cleanup at the old exp retains it.
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_early, 10)
            .await
            .unwrap(),
        0
    );
    // A conflicting valid token with a later exp still extends without consuming.
    assert_eq!(
        dcr_register(&app, path, Some(&latest), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_later, 10)
            .await
            .unwrap(),
        0,
        "cleanup at the superseded exp must retain the extended row"
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_latest, 10)
            .await
            .unwrap(),
        1,
        "cleanup at the latest observed exp removes the row"
    );
    // A fresh jti has its own quota. A first conflict records retention, but
    // leaves that quota available to a shorter-lived token with the same jti.
    let fresh_later = token_for("fresh-exp-grant", exp_latest);
    let fresh_earlier = token_for("fresh-exp-grant", exp_later);
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_later), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_earlier), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::OK
    );
    for (expiry, expected) in [(exp_later, 0), (exp_latest, 1)] {
        assert_eq!(
            state
                .repo
                .cleanup_expired_dcr_iat_uses(expiry, 10)
                .await
                .unwrap(),
            expected
        );
    }
}
