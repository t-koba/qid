use super::*;

#[tokio::test]
async fn userinfo_public_token_fails_closed_after_switch_to_pairwise() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let token = issue_userinfo_token(&state, Default::default()).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();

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

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_after_switch_to_public() {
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
    let (access_token, _, _) = issue_pairwise_userinfo_tokens(&state, &client).await;

    // An old pairwise token is never reinterpreted as a public token.
    client.subject_type = None;
    state.repo.update_client(&client).await.unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {access_token}"))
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
