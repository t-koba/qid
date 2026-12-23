use super::super::common::*;
use super::super::dcr::*;
use super::*;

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
