use super::common::*;
use super::dcr::*;

const PAIRWISE_TEST_SECRET: &str = "0123456789abcdef0123456789abcdef";

const PAIRWISE_USER: &str = "pairwise-user";
const PAIRWISE_REDIRECT: &str = "https://app.example.com/callback";

async fn pairwise_code_app(config: QidConfig) -> (Router, Arc<SharedState<SqlRepository>>) {
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user(PAIRWISE_USER, "pairwise-user@example.com"))
        .await
        .unwrap();
    (app, state)
}

async fn redeem_pairwise_code(
    app: &Router,
    state: &SharedState<SqlRepository>,
    client_id: &str,
) -> axum::response::Response {
    let code = format!("pairwise-code-{client_id}");
    let verifier = "9102a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some(
                state
                    .repo
                    .get_client_by_client_id(&RealmId::from("test"), client_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
            ),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(&code),
            client_id: client_id.into(),
            user_id: PAIRWISE_USER.into(),
            realm_id: "test".into(),
            redirect_uri: PAIRWISE_REDIRECT.into(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: vec![],
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".into()),
            scopes: vec!["openid".into()],
            resource: vec![],
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    post_form(
        app.clone(),
        &state.paths.token,
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}&code_verifier={verifier}",
            urlencoding::encode(PAIRWISE_REDIRECT),
        ),
    )
    .await
}

/// Persist metadata directly to exercise issuance independently of DCR.
async fn persisted_subject_code_token(
    config: QidConfig,
    subject_type: &str,
    sector_uri: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let (app, state) = pairwise_code_app(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "test-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some(subject_type.into());
    client.sector_identifier_uri = sector_uri.map(str::to_owned);
    state.repo.update_client(&client).await.unwrap();
    let response = redeem_pairwise_code(&app, &state, &client.client_id).await;
    (response, state)
}

#[tokio::test]
async fn persisted_pairwise_client_fails_closed_without_a_matching_binding_and_secret() {
    for (binding, sector_uri, secret, diagnostic) in [
        (
            Some("rp.example.com"),
            "https://rp.example.com/sector.json",
            None,
            "pairwise_subject_secret",
        ),
        (
            None,
            "https://rp.example.com/sector.json",
            Some(PAIRWISE_TEST_SECRET),
            "must bind this pairwise client record",
        ),
        (
            Some("app.example.com"),
            "https://rp.example.com/sector.json",
            Some(PAIRWISE_TEST_SECRET),
            "does not match",
        ),
        (
            Some("app.example.com"),
            "invalid-sector-uri",
            Some(PAIRWISE_TEST_SECRET),
            "does not match",
        ),
    ] {
        let mut config = test_helpers::test_config();
        if let Some(host) = binding {
            // Record id for seeded `test-client` is `client-test-client`.
            config.realms[0]
                .pairwise_sector_memberships
                .insert("client-test-client".into(), host.into());
        }
        config.realms[0].pairwise_subject_secret =
            secret.map(qid_core::config::PairwiseSubjectSecret::new);
        let (response, state) =
            persisted_subject_code_token(config, "pairwise", Some(sector_uri)).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = json_body(response).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
        assert!(body.get("access_token").is_none());
        assert!(body.get("id_token").is_none());
        assert!(
            state
                .repo
                .list_token_families("test", Some(PAIRWISE_USER), None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn public_subject_does_not_require_a_pairwise_binding_or_secret() {
    let (response, state) =
        persisted_subject_code_token(test_helpers::test_config(), "public", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    let claims = decode_claims(&state, body["id_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some(PAIRWISE_USER));
}

#[tokio::test]
async fn dynamic_client_registration_checks_pairwise_binding_on_create_and_update() {
    let mut config = test_config_with_dcr();
    let realm = &mut config.realms[0];
    // Decoy keyed by the public name: it must not authorize any record, even
    // when the requested `client_id` matches it byte-for-byte.
    realm.pairwise_sector_memberships =
        HashMap::from([("dcr-other".into(), "app.example.com".into())]);
    let (app, _, state) = setup_with_config(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let path = state.paths.dynamic_client_registration.clone();
    let metadata = |client_id: &str, redirect_uris: &[&str], sector_uri: Option<&str>| {
        serde_json::json!({
            "client_id": client_id,
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": redirect_uris,
            "sector_identifier_uri": sector_uri,
        })
        .to_string()
    };
    // A fresh POST with `subject_type: pairwise` fails closed even though the
    // public name is mapped; only an enrolled record id could authorize it,
    // and a fresh record id is random.
    for (redirects, sector, diagnostic) in [
        (
            vec![PAIRWISE_REDIRECT],
            Some("https://app.example.com/sector.json"),
            "must bind this pairwise client record",
        ),
        (
            vec![PAIRWISE_REDIRECT],
            Some("https://owner.example.com/sector.json"),
            "must bind this pairwise client record",
        ),
        (
            vec![PAIRWISE_REDIRECT],
            Some("http://app.example.com/sector.json"),
            "must use https",
        ),
        (
            vec![PAIRWISE_REDIRECT, "https://owner.example.com/callback"],
            None,
            "multiple redirect URI hosts",
        ),
    ] {
        let response = dcr_register(
            &app,
            &path,
            Some(&iat),
            &metadata("dcr-other", &redirects, sector),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
    }
    // Case alone does not help either: the decoy is a public name, not a record.
    let response = dcr_register(
        &app,
        &path,
        Some(&iat),
        &metadata(
            "Dcr-other",
            &[PAIRWISE_REDIRECT],
            Some("https://app.example.com/sector.json"),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Safe step one: register as an ordinary public client.
    let response = dcr_register(&app, &path, Some(&iat), &dcr_metadata("dcr-other")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registered = json_body(response).await;
    let rat = registered["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-other")
        .await
        .unwrap()
        .unwrap();
    let record_id = stored.id.clone();
    assert_ne!(record_id, "dcr-other");
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-other");
    let build_put = |rat: &str, body: String| {
        Request::builder()
            .method(Method::PUT)
            .uri(management_path.clone())
            .header("Authorization", format!("Bearer {rat}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    // Before operator enrollment the authenticated record still fails closed.
    let response = app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata("dcr-other", &[PAIRWISE_REDIRECT], None),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Safe step two: the operator reviews the exact record `id` (as exposed
    // via the admin clients listing) and maps that id to the intended host.
    let mut enrolled_config = state.config.clone();
    enrolled_config.realms[0]
        .pairwise_sector_memberships
        .insert(record_id.clone(), "app.example.com".into());
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    // A mismatched host for the enrolled record fails with the metadata diagnostic.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT],
                Some("https://owner.example.com/sector.json"),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    // Syntax checks still apply on the enrolled path.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT],
                Some("http://app.example.com/sector.json"),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must use https")
    );
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT, "https://owner.example.com/callback"],
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("multiple redirect URI hosts")
    );
    // With the enrolled binding and matching metadata the update succeeds.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata("dcr-other", &[PAIRWISE_REDIRECT], None),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["subject_type"], "pairwise");
    let stored = enrolled_state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-other")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, record_id);
    assert_eq!(stored.subject_type.as_deref(), Some("pairwise"));
}

#[tokio::test]
async fn dynamic_client_registration_explicit_pairwise_members_share_the_keyed_subject() {
    let mut config = test_config_with_dcr();
    let realm = &mut config.realms[0];
    realm.pairwise_subject_secret = Some(qid_core::config::PairwiseSubjectSecret::new(
        PAIRWISE_TEST_SECRET,
    ));
    // Start with no memberships: both records enroll via the two-step flow.
    let (app, state) = pairwise_code_app(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let register_path = state.paths.dynamic_client_registration.clone();
    // Step one: ordinary public registrations for both future members.
    let mut rats = Vec::new();
    let mut record_ids = Vec::new();
    for (client_id, redirects) in [
        ("dcr-member-one", vec![PAIRWISE_REDIRECT]),
        (
            "dcr-member-two",
            vec!["https://other.example.com/callback", PAIRWISE_REDIRECT],
        ),
    ] {
        let registration = dcr_register(
            &app,
            &register_path,
            Some(&iat),
            &serde_json::json!({
                "client_id": client_id,
                "token_endpoint_auth_method": "none",
                "redirect_uris": redirects,
            })
            .to_string(),
        )
        .await;
        assert_eq!(registration.status(), StatusCode::OK, "{client_id}");
        let body = json_body(registration).await;
        rats.push(
            body["registration_access_token"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        let stored = state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), client_id)
            .await
            .unwrap()
            .unwrap();
        record_ids.push(stored.id.clone());
    }
    assert_ne!(record_ids[0], record_ids[1]);
    // A fresh pairwise POST for another public name still fails: the decoy
    // of matching redirect hosts is not membership.
    let fresh_pairwise = dcr_register(
        &app,
        &register_path,
        Some(&iat),
        &serde_json::json!({
            "client_id": "dcr-member-fresh",
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [PAIRWISE_REDIRECT],
        })
        .to_string(),
    )
    .await;
    assert_eq!(fresh_pairwise.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(fresh_pairwise).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Step two: the operator maps both record ids to the same host.
    // Sharing requires a separate entry for each record id.
    let mut enrolled_config = state.config.clone();
    for record_id in &record_ids {
        enrolled_config.realms[0]
            .pairwise_sector_memberships
            .insert(record_id.clone(), "app.example.com".into());
    }
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    let expected = qid_core::compute_pairwise_sub(
        PAIRWISE_USER,
        "app.example.com",
        &enrolled_state.config.realms[0].issuer,
        PAIRWISE_TEST_SECRET.as_bytes(),
    );
    for ((client_id, sector_uri), (rat, record_id)) in [
        (("dcr-member-one", None), (&rats[0], &record_ids[0])),
        (
            (
                "dcr-member-two",
                Some("https://app.example.com/sector.json"),
            ),
            (&rats[1], &record_ids[1]),
        ),
    ] {
        let management_path = enrolled_state
            .paths
            .dynamic_client_registration_management
            .replace(":client_id", client_id);
        let update = serde_json::json!({
            "client_id": client_id,
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": if client_id == "dcr-member-one" {
                vec![PAIRWISE_REDIRECT]
            } else {
                vec!["https://other.example.com/callback", PAIRWISE_REDIRECT]
            },
            "sector_identifier_uri": sector_uri,
        })
        .to_string();
        let response = enrolled_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(&management_path)
                    .header("Authorization", format!("Bearer {rat}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(update))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{client_id}");
        assert_eq!(json_body(response).await["subject_type"], "pairwise");
        let stored = enrolled_state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), client_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&stored.id, record_id);
        let response = redeem_pairwise_code(&enrolled_app, &enrolled_state, client_id).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let claims = decode_claims(&enrolled_state, body["id_token"].as_str().unwrap());
        assert_eq!(claims.sub.as_deref(), Some(expected.as_str()));
        assert_ne!(claims.sub.as_deref(), Some(PAIRWISE_USER));
    }
}

async fn pairwise_ciba_token(
    secret: Option<&str>,
    binding: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    if let Some(secret) = secret {
        config.realms[0].pairwise_subject_secret =
            Some(qid_core::config::PairwiseSubjectSecret::new(secret));
    }
    if let Some(host) = binding {
        // Record id for seeded `ciba-client` is `client-ciba-client`.
        config.realms[0]
            .pairwise_sector_memberships
            .insert("client-ciba-client".into(), host.into());
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "ciba-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    client.sector_identifier_uri = Some("https://rp.example.com/callback".to_string());
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&verified_user(
            "ciba-pairwise-user",
            "ciba-pairwise@example.com",
        ))
        .await
        .unwrap();
    let now = util::now_seconds();
    state
        .repo
        .store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url("ciba-pairwise-request"),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "ciba-pairwise@example.com".to_string(),
            binding_message: None,
            scopes: vec!["openid".to_string()],
            resource: vec![],
            audience: vec![],
            user_id: Some("ciba-pairwise-user".to_string()),
            expires_at: now + 300,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
    let response = post_form(
        app,
        &token_path,
        "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id=ciba-pairwise-request",
    )
    .await;
    (response, state)
}

#[tokio::test]
async fn ciba_pairwise_issuance_requires_a_matching_binding_and_secret() {
    for (secret, binding, diagnostic) in [
        (None, Some("rp.example.com"), "pairwise_subject_secret"),
        (
            Some(PAIRWISE_TEST_SECRET),
            None,
            "must bind this pairwise client record",
        ),
        (
            Some(PAIRWISE_TEST_SECRET),
            Some("other.example.com"),
            "does not match",
        ),
    ] {
        let (denied, state) = pairwise_ciba_token(secret, binding).await;
        assert_eq!(denied.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = json_body(denied).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
        assert!(body.get("access_token").is_none());
        assert!(body.get("id_token").is_none());
        assert!(
            !state
                .repo
                .get_backchannel_authentication_grant(&util::sha256_base64url(
                    "ciba-pairwise-request"
                ))
                .await
                .unwrap()
                .unwrap()
                .consumed,
            "pairwise configuration failure must not consume the grant"
        );
    }

    let (issued, state) =
        pairwise_ciba_token(Some(PAIRWISE_TEST_SECRET), Some("rp.example.com")).await;
    assert_eq!(issued.status(), StatusCode::OK);
    let body = json_body(issued).await;
    let claims = decode_claims(&state, body["id_token"].as_str().unwrap());
    assert_eq!(
        claims.sub.as_deref(),
        Some(
            qid_core::compute_pairwise_sub(
                "ciba-pairwise-user",
                "rp.example.com",
                &state.config.realms[0].issuer,
                PAIRWISE_TEST_SECRET.as_bytes(),
            )
            .as_str()
        )
    );
}

#[tokio::test]
async fn pairwise_membership_does_not_survive_public_id_reuse() {
    // Deleting a pairwise registration and re-registering the same public
    // `client_id` yields a different record `id` that inherits no membership.
    let mut config = test_config_with_dcr();
    config.realms[0].pairwise_subject_secret = Some(qid_core::config::PairwiseSubjectSecret::new(
        PAIRWISE_TEST_SECRET,
    ));
    let (app, state) = pairwise_code_app(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let path = state.paths.dynamic_client_registration.clone();
    let public_id = "reuse-client";
    let first = dcr_register(&app, &path, Some(&iat), &dcr_metadata(public_id)).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = json_body(first).await;
    let first_rat = first_body["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let first_record = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), public_id)
        .await
        .unwrap()
        .unwrap();
    let first_id = first_record.id.clone();
    let mut enrolled_config = state.config.clone();
    enrolled_config.realms[0]
        .pairwise_sector_memberships
        .insert(first_id.clone(), "app.example.com".into());
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    let management_path = enrolled_state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", public_id);
    let pairwise_payload = serde_json::json!({
        "client_id": public_id,
        "subject_type": "pairwise",
        "token_endpoint_auth_method": "none",
        "redirect_uris": [PAIRWISE_REDIRECT],
    })
    .to_string();
    let upgraded = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {first_rat}"))
                .header("Content-Type", "application/json")
                .body(Body::from(pairwise_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upgraded.status(), StatusCode::OK);
    let issued = redeem_pairwise_code(&enrolled_app, &enrolled_state, public_id).await;
    assert_eq!(issued.status(), StatusCode::OK);
    // Delete the registration with its RAT.
    let deleted = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {first_rat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(
        enrolled_state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), public_id)
            .await
            .unwrap()
            .is_none()
    );
    // Re-registering the same public id is allowed but creates a new record.
    let second = dcr_register(
        &enrolled_app,
        &enrolled_state.paths.dynamic_client_registration,
        Some(&iat),
        &dcr_metadata(public_id),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = json_body(second).await;
    let second_rat = second_body["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let second_record = enrolled_state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), public_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(second_record.id, first_id);
    // The old record binding does not authorize the new record: PUT still fails.
    let retry = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {second_rat}"))
                .header("Content-Type", "application/json")
                .body(Body::from(pairwise_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(retry).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // A fresh pairwise POST for an unused name also fails despite the stale mapping.
    let fresh = dcr_register(
        &enrolled_app,
        &enrolled_state.paths.dynamic_client_registration,
        Some(&iat),
        &serde_json::json!({
            "client_id": "reuse-fresh",
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [PAIRWISE_REDIRECT],
        })
        .to_string(),
    )
    .await;
    assert_eq!(fresh.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(fresh).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
}
