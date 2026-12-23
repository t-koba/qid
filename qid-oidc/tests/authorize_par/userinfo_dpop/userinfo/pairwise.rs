use super::*;

#[tokio::test]
async fn userinfo_pairwise_subject_matches_id_token_and_separates_sectors() {
    let first_record_id = "par-client-id";
    let second_record_id = "pairwise-other-record";
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert(first_record_id.to_string(), "app.example.com".to_string());
    config.realms[0].pairwise_sector_memberships.insert(
        second_record_id.to_string(),
        "other.example.net".to_string(),
    );
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut first = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    first.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&first).await.unwrap();

    let mut second = first.clone();
    second.id = second_record_id.to_string();
    second.client_id = "other-pairwise-client".to_string();
    second.redirect_uris = vec!["https://other.example.net/callback".to_string()];
    second.post_logout_redirect_uris = second.redirect_uris.clone();
    state.repo.create_client(&second).await.unwrap();

    let mut subjects = Vec::new();
    for client in [&first, &second] {
        let (access_token, id_token, _) = issue_pairwise_userinfo_tokens(&state, client).await;
        let id_claims = state
            .signer
            .decode_signature_only(&id_token)
            .unwrap()
            .claims;
        let id_sub = id_claims.sub.expect("ID token subject");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let userinfo = json_body(response).await;
        assert_eq!(userinfo["sub"], id_sub);
        assert_eq!(userinfo["email"], "par@example.com");
        assert_eq!(userinfo["name"], "PAR User");
        subjects.push(id_sub);
    }
    assert_ne!(subjects[0], subjects[1]);
}

#[tokio::test]
async fn userinfo_pairwise_subject_stays_bound_to_issued_token_after_sector_change() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();

    let (access_token, id_token, refresh_token) =
        issue_pairwise_userinfo_tokens(&state, &client).await;
    let id_sub = state
        .signer
        .decode_signature_only(&id_token)
        .unwrap()
        .claims
        .sub
        .expect("ID token subject");

    // An operator-approved sector change is bound to the same immutable
    // client record. The already-issued access token remains live.
    client.sector_identifier_uri = Some("https://login.example.net/sectors.json".to_string());
    state.repo.update_client(&client).await.unwrap();
    let mut updated_config = state.config.clone();
    updated_config.realms[0]
        .pairwise_sector_memberships
        .insert(client.id.clone(), "login.example.net".to_string());
    drop(app);
    let updated_state = Arc::new(
        SharedState::new(
            updated_config,
            Arc::clone(&state.repo),
            Arc::clone(&state.signer),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let refresh_pair = qid_oauth::endpoints::refresh_token_grant(
        &updated_state,
        &qid_oauth::endpoints::TokenRequest {
            grant_type: "refresh_token".to_string(),
            refresh_token: Some(refresh_token),
            ..Default::default()
        },
        &client,
        None,
    )
    .await
    .unwrap();
    let app = qid_oidc::routes(&updated_state.paths)
        .merge(qid_oauth::routes(
            &updated_state.paths,
            updated_state.config.server.max_dcr_request_bytes,
        ))
        .with_state(updated_state.clone());

    for token in [&access_token, &refresh_pair.access_token] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&updated_state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let userinfo = json_body(response).await;
        assert_eq!(userinfo["sub"], id_sub);
    }
}

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_for_missing_or_stale_enrollment() {
    for membership in [None, Some("other.example.com")] {
        let mut config = test_helpers::test_config();
        config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
            "pairwise-subject-secret-for-userinfo-tests",
        ));
        if let Some(host) = membership {
            config.realms[0]
                .pairwise_sector_memberships
                .insert("par-client-id".to_string(), host.to_string());
        }
        let (app, state) = setup_with_config(config).await;
        let realm_id = "test".into();
        let mut client = state
            .repo
            .get_client_by_client_id(&realm_id, "par-client")
            .await
            .unwrap()
            .unwrap();
        client.subject_type = Some("pairwise".to_string());
        state.repo.update_client(&client).await.unwrap();
        let token = issue_userinfo_token(&state, Default::default()).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_token");
        for claim in ["sub", "email", "name"] {
            assert!(body.get(claim).is_none());
        }
    }
}

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_for_unbound_access_token() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();
    let token = issue_userinfo_token(&state, Default::default()).await;

    let response = app
        .oneshot(
            Request::builder()
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_token");
    assert!(body.get("sub").is_none());
}
