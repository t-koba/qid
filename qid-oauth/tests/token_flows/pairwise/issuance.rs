use super::super::common::*;
use super::super::dcr::*;
use super::*;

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
