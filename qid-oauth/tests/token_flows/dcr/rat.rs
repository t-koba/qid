use super::super::common::*;
use super::registration::{dcr_open_config, test_config_with_dcr};

#[tokio::test]
async fn dynamic_client_registration_management_omits_client_id_issued_at() {
    const CLIENT_ID: &str = "dcr-issued-at-client";
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", CLIENT_ID);
    let metadata = format!(
        r#"{{"client_id":"{CLIENT_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}}"#
    );
    let registration = register_dcr_client(&app, &register_path, &metadata).await;
    assert!(registration["client_id_issued_at"].as_u64().is_some());
    let rat = registration["registration_access_token"].as_str().unwrap();

    let update_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::from(metadata))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    let update_json = json_body(update_response).await;
    assert!(update_json.get("client_id_issued_at").is_none());
    assert!(update_json.get("client_secret_expires_at").is_none());

    let get_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_json = json_body(get_response).await;
    assert!(get_json.get("client_id_issued_at").is_none());
    assert!(get_json.get("client_secret_expires_at").is_none());
    assert!(
        get_json["registration_access_token"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
}

pub(crate) async fn register_dcr_client(
    app: &Router,
    path: &str,
    metadata: &str,
) -> serde_json::Value {
    let response = dcr_register(app, path, None, metadata).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(crate) async fn dcr_register(
    app: &Router,
    path: &str,
    iat: Option<&str>,
    metadata: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json");
    if let Some(iat) = iat {
        req = req.header("Authorization", format!("Bearer {iat}"));
    }
    app.clone()
        .oneshot(req.body(Body::from(metadata.to_string())).unwrap())
        .await
        .unwrap()
}

pub(crate) fn dcr_iat(state: &SharedState<SqlRepository>, subject: &str) -> String {
    dcr_iat_with_jti_opt(state, subject, None)
}

pub(crate) fn dcr_iat_with_jti_opt(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: Option<&str>,
) -> String {
    let issuer = &state.plan.realms[0].issuer;
    state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: Some(subject.to_string()),
            aud: Some(Audience::single(format!(
                "{}{}",
                issuer.trim_end_matches('/'),
                state.paths.dynamic_client_registration
            ))),
            exp: Some((util::now_seconds() + 600) as usize),
            nbf: None,
            iat: None,
            jti: jti.map(str::to_string),
            extra: HashMap::new(),
        })
        .unwrap()
}

pub(crate) fn dcr_iat_with_jti(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: &str,
) -> String {
    dcr_iat_with_jti_opt(state, subject, Some(jti))
}

pub(crate) fn dcr_metadata(client_id: &str) -> String {
    serde_json::json!({
        "client_id": client_id,
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_is_reusable_by_default() {
    let (app, _, state) = setup_with_config(test_config_with_dcr()).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat(&state, "default");
    for id in ["default-one", "default-two", "default-three"] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(u64::MAX, 10)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_limits_successes_only() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat_with_jti(&state, "limited", "limited-grant");
    let first = dcr_metadata("limited-one");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &first.replace("https://", "http://")
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = dcr_register(&app, path, Some(&token), &first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::OK
    );
    let blocked = dcr_metadata("limited-three");
    assert_eq!(
        dcr_register(&app, path, Some(&token), &blocked)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Open creation and RAT-based deletion are independent of the exhausted IAT.
    assert_eq!(
        dcr_register(&app, path, None, &blocked).await.status(),
        StatusCode::OK
    );
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "limited-one");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(management_path)
                .header(
                    "Authorization",
                    format!(
                        "Bearer {}",
                        registration["registration_access_token"].as_str().unwrap()
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let fresh_token = dcr_iat_with_jti(&state, "fresh", "fresh-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_token), &first)
            .await
            .status(),
        StatusCode::OK
    );
}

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

#[tokio::test]
async fn dynamic_client_registration_rat_is_bound_to_client_record() {
    const PUBLIC_ID: &str = "dcr-rebound-client";
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", PUBLIC_ID);
    let metadata = format!(
        r#"{{"client_id":"{PUBLIC_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}}"#
    );
    let management_request = |method: Method, token: &str, body: Option<&str>| {
        let mut builder = Request::builder()
            .method(method)
            .uri(&management_path)
            .header("Authorization", format!("Bearer {token}"));
        if let Some(body) = body {
            builder = builder.header("Content-Type", "application/json");
            builder.body(Body::from(body.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        }
    };

    let registration_a = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_a = registration_a["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    // The claim is the storage-independent contract: every backend must bind
    // the RAT to the internal record it was issued for, not just the public id.
    let claims = decode_claims(&state, &rat_a);
    assert_eq!(claims.sub.as_deref(), Some(PUBLIC_ID));
    assert_eq!(
        claims
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_a.id.as_str())
    );
    let get_a = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(get_a.status(), StatusCode::OK);

    let delete_a = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(delete_a.status(), StatusCode::NO_CONTENT);
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .is_none()
    );

    let registration_b = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_b = registration_b["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_b = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(client_a.id, client_b.id);
    assert_eq!(
        decode_claims(&state, &rat_b)
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_b.id.as_str())
    );

    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(metadata.as_str())),
        (Method::DELETE, None),
    ] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_a, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} must reject the deleted client's RAT"
        );
    }
    assert_eq!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .unwrap()
            .id,
        client_b.id
    );

    let now = util::now_seconds();
    let rat_without_record = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(PUBLIC_ID.to_string()),
            aud: Some(Audience::single(management_path.clone())),
            exp: Some((now + 3600) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some("rat-without-record".to_string()),
            extra: HashMap::new(),
        })
        .unwrap();
    let response = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_without_record, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    for (method, body) in [(Method::GET, None), (Method::PUT, Some(metadata.as_str()))] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_b, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{method} must accept the current client's RAT"
        );
    }
    // PUT replaced the RAT; deleting with the original one still works because
    // the record id is unchanged.
    let delete_b = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_b, None))
        .await
        .unwrap();
    assert_eq!(delete_b.status(), StatusCode::NO_CONTENT);
}
