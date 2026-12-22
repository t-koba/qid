use super::super::*;

#[tokio::test]
async fn userinfo_401_omits_pointer_when_userinfo_unconfigured() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://one".to_string(),
            resources: vec!["https://api.example.com/one".to_string()],
            scopes: vec!["one".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://two".to_string(),
            resources: vec!["https://api.example.com/two".to_string()],
            scopes: vec!["two".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    let response = get_uri(app, &state.paths.userinfo, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        !challenge.contains("resource_metadata"),
        "unexpected challenge: {challenge}"
    );
}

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

#[tokio::test]
async fn userinfo_checks_realm_resource_and_audience_before_claims() {
    let userinfo_url = "https://id.example.com/oidc/userinfo";
    let foreign_url = "https://api.example.com/data";
    let server = |audience: &str, resource: &str| OAuthResourceServerConfig {
        audience: audience.into(),
        resources: vec![resource.into()],
        scopes: Vec::new(),
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    };
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        server("api://userinfo", userinfo_url),
        server("api://foreign", foreign_url),
    ];
    // Another realm's mapping must not make the token realm's mapping ambiguous.
    let mut other_realm = config.realms[0].clone();
    other_realm.id = "other".into();
    other_realm.issuer = "https://other.example.com".into();
    config.realms.push(other_realm);
    let (app, state) = setup_with_config(config).await;
    for (audiences, resources, allowed) in [
        (vec!["par-client"], vec![], true),
        (vec!["api://userinfo"], vec![], true),
        (vec!["api://userinfo", "par-client"], vec![], true),
        (vec!["api://foreign"], vec![], false),
        (vec!["api://foreign", "par-client"], vec![], false),
        (vec!["unknown"], vec![], false),
        (vec!["unknown", "par-client"], vec![], false),
        (vec!["api://userinfo", "api://foreign"], vec![], false),
        (
            vec!["api://foreign", "par-client"],
            vec![foreign_url],
            false,
        ),
        (
            vec!["api://userinfo", "par-client"],
            vec![foreign_url],
            false,
        ),
        (vec!["par-client"], vec![userinfo_url], false),
        (vec!["api://userinfo"], vec![userinfo_url], true),
        (
            vec!["api://userinfo"],
            vec!["https://id.example.com/oidc/userinfo/"],
            false,
        ),
    ] {
        let audience: Vec<String> = audiences.iter().map(|s| (*s).into()).collect();
        let resource: Vec<String> = resources.iter().map(|s| (*s).into()).collect();
        let token = issue_userinfo_token(
            &state,
            qid_oauth::endpoints::TokenIssueClaims {
                audience: Some(&audience),
                resource: Some(&resource),
                ..Default::default()
            },
        )
        .await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            },
            "aud={audiences:?}, resource={resources:?}"
        );
        let body = json_body(response).await;
        if allowed {
            assert_eq!(
                body,
                serde_json::json!({
                    "sub": "par-user", "email": "par@example.com", "name": "PAR User",
                })
            );
        } else {
            assert_eq!(body["error"], "invalid_token");
            assert_eq!(
                body["error_description"],
                "access token is not valid for UserInfo"
            );
            for claim in ["sub", "email", "name"] {
                assert!(body.get(claim).is_none());
            }
        }
    }
}

#[tokio::test]
async fn userinfo_rejects_duplicate_authorization_headers() {
    let (app, state) = setup().await;
    let token = issue_userinfo_token(&state, Default::default()).await;

    let single = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert_eq!(json_body(single_response).await["sub"], "par-user");

    let duplicate = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .header("Authorization", format!("Bearer {token}"))
        .header("Authorization", "Bearer second-token")
        .body(Body::empty())
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);
    let json = json_body(duplicate_response).await;
    assert_eq!(json["error"], "invalid_token");
    assert!(json.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_requires_unique_mapping_for_explicit_resource() {
    let userinfo_url = "https://id.example.com/oidc/userinfo";
    for mapping_count in [0, 1, 2] {
        let mut config = test_helpers::test_config();
        // Matching the URL as the audience is also a valid mapping; two matches are not.
        config.realms[0].protocols.oauth.resource_servers = (0..mapping_count)
            .map(|_| OAuthResourceServerConfig {
                audience: userinfo_url.into(),
                resources: Vec::new(),
                scopes: Vec::new(),
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            })
            .collect();
        let (app, state) = setup_with_config(config).await;
        for explicit in [false, true] {
            let audience = vec![userinfo_url.to_string()];
            let resource = vec![userinfo_url.to_string()];
            let token = issue_userinfo_token(
                &state,
                qid_oauth::endpoints::TokenIssueClaims {
                    audience: explicit.then_some(audience.as_slice()),
                    resource: explicit.then_some(resource.as_slice()),
                    ..Default::default()
                },
            )
            .await;
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&state.paths.userinfo)
                        .header("Authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let allowed = !explicit || mapping_count == 1;
            assert_eq!(
                response.status(),
                if allowed {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            let body = json_body(response).await;
            if allowed {
                assert_eq!(body["sub"], "par-user");
            } else {
                assert_eq!(body["error"], "invalid_token");
                assert!(body.get("sub").is_none());
            }
        }
    }
}
