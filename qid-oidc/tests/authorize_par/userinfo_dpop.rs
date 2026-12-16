use super::*;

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

#[tokio::test]
async fn userinfo_enforces_dpop_scheme_for_bound_tokens() {
    // RFC 9449 section 7.1: an issued DPoP-bound token must work with the
    // DPoP authorization scheme, with proof, key, and ath enforced.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;

    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |scheme: &str, token: &str, proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("{scheme} {token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };
    let valid_proof = || dpop_proof("userinfo-use", "GET", &userinfo_htu, Some(&ath), None);

    // DPoP scheme with a correct proof succeeds.
    let response = get_userinfo("DPoP", &bound_token, Some(valid_proof()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");

    // Missing proof, wrong key, and wrong ath all fail without disclosing.
    let response = get_userinfo("DPoP", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let other_key = generate_es256("userinfo-other-key").unwrap();
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-key",
            "GET",
            &userinfo_htu,
            Some(&ath),
            Some((other_key.private_pem, other_key.public_jwk)),
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-ath",
            "GET",
            &userinfo_htu,
            Some("nope"),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The DPoP scheme requires a sender-constrained token.
    let plain_token = issue_userinfo_token(&state, Default::default()).await;
    let plain_ath = util::sha256_base64url(&plain_token);
    let response = get_userinfo(
        "DPoP",
        &plain_token,
        Some(dpop_proof(
            "userinfo-plain",
            "GET",
            &userinfo_htu,
            Some(&plain_ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // RFC 9449 section 7.1: a bound token cannot be presented with the
    // Bearer scheme, with or without an otherwise valid DPoP proof.
    // A fresh jti is essential: reusing the successful proof's jti would make
    // the replay guard reject this request before the scheme decision.
    let response = get_userinfo(
        "Bearer",
        &bound_token,
        Some(dpop_proof(
            "userinfo-bound-bearer",
            "GET",
            &userinfo_htu,
            Some(&ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );
    let response = get_userinfo("Bearer", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );

    // Ordinary Bearer presentation of the unbound token still works.
    let bearer_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {plain_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer_response.status(), StatusCode::OK);
    assert_eq!(json_body(bearer_response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_challenge_and_retry() {
    // RFC 9449 section 9: a nonce-required realm challenges a DPoP UserInfo
    // proof without a nonce, and the retry carrying the challenged nonce
    // succeeds with the same key.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("DPoP {bound_token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };

    // Proof without a nonce is challenged, never answered with claims.
    let proof_no_nonce = dpop_proof_with_nonce(
        "userinfo-nonce-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = get_userinfo(Some(proof_no_nonce)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .expect("DPoP nonce challenge must carry WWW-Authenticate")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(challenge.contains("DPoP"), "challenge: {challenge}");
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let nonce = response
        .headers()
        .get("DPoP-Nonce")
        .expect("DPoP nonce challenge must carry a fresh nonce")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(nonce.starts_with("dpop_nonce_"), "nonce: {nonce}");
    let body = json_body(response).await;
    assert!(
        body.get("sub").is_none(),
        "challenged response must not carry claims"
    );
    assert_eq!(body["error"], "invalid_token");

    // Bearer presentation of the same bound token keeps its existing
    // rejection and never mints a nonce challenge.
    let bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {bound_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::UNAUTHORIZED);
    assert!(bearer.headers().get("DPoP-Nonce").is_none());

    // Retry with the challenged nonce and a fresh jti succeeds.
    let retry_proof = dpop_proof_with_nonce(
        "userinfo-nonce-retry",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let response = get_userinfo(Some(retry_proof)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_replay_and_unknown_are_rejected() {
    // A consumed nonce cannot be reused, and an unknown nonce is challenged
    // again; neither replay returns claims.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: String| {
        app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let first = dpop_proof_with_nonce(
        "userinfo-nonce-replay-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let challenged = get_userinfo(first).await.unwrap();
    assert_eq!(challenged.status(), StatusCode::UNAUTHORIZED);
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-replay-use",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let ok = get_userinfo(proof.clone()).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Replaying the exact proof (same jti and consumed nonce) fails.
    let replay = get_userinfo(proof).await.unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let challenge = replay
        .headers()
        .get("www-authenticate")
        .expect("replay must carry a fresh nonce challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let fresh = replay
        .headers()
        .get("DPoP-Nonce")
        .expect("replay must carry a fresh nonce");
    assert_ne!(fresh.to_str().unwrap(), nonce);
    assert!(json_body(replay).await.get("sub").is_none());

    // A proof carrying an unknown nonce is challenged with a fresh nonce.
    let unknown = dpop_proof_with_nonce(
        "userinfo-nonce-unknown",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some("dpop_nonce_bogus"),
        None,
    );
    let response = get_userinfo(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    assert!(response.headers().get("DPoP-Nonce").is_some());
    assert!(json_body(response).await.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_dpop_nonce_not_required_when_disabled() {
    // Without `oauth.dpop.nonce` the UserInfo DPoP behavior is unchanged: a
    // proof without a nonce still succeeds and no nonce challenge is emitted.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    assert!(!config.realms[0].protocols.oauth.dpop.nonce);
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-disabled",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("DPoP-Nonce").is_none());
    assert_eq!(json_body(response).await["sub"], "par-user");
}

#[tokio::test]
async fn direct_authorize_binds_dpop_jkt_and_requires_matching_redemption_proof() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();

    // Bound code records the thumbprint.
    let code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));

    // Missing proof spends the code and stays generic invalid_grant.
    let response =
        redeem_with_dpop(app.clone(), &state.paths.token, &code, PKCE_VERIFIER, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // The spent code cannot be retried even with the right key.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-retry-after-missing", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Wrong key spends its own code.
    let wrong_key = generate_es256("dpop-wrong-key").unwrap();
    let wrong_code =
        login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &wrong_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof(
            "dpop-wrong-key-proof",
            Some((wrong_key.private_pem, wrong_key.public_jwk)),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Matching key redeems and binds cnf.jkt on the issued tokens.
    let good_code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &good_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-matching-proof", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["token_type"], "DPoP");
    let claims = state
        .signer
        .decode_signature_only(body["access_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert_eq!(claims.extra["cnf"]["jkt"], jkt);
}

#[tokio::test]
async fn direct_authorize_rejects_dpop_jkt_when_dpop_is_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = false;
    let (app, state) = setup_with_config(config).await;
    let query = direct_authorize_query(&state, &dpop_bound_jkt());
    let response = get_uri(app, query, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn signed_request_object_dpop_jkt_binds_authorization_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(jkt));
    let request_object = signed_request_object(&state, "dpop-jar-jkt", "dpop-jar-key", extra).await;
    let authorize_url = format!(
        "{}?request={}",
        state.paths.authorize,
        urlencoding::encode(&request_object)
    );
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    let response = redeem_with_dpop(
        app,
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-jar-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
}

#[tokio::test]
async fn signed_request_object_rejects_non_string_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(32));
    let request_object = signed_request_object(
        &state,
        "dpop-jar-invalid-jkt",
        "dpop-jar-invalid-key",
        extra,
    )
    .await;
    let response = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn direct_authorize_rejects_invalid_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let query = direct_authorize_query(&state, "not-a-thumbprint");
    let challenge = get_uri(app.clone(), query.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, query, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unbound_code_stays_redeemable_without_dpop() {
    // No dpop_jkt on the request means no binding: the existing bearer
    // behavior is preserved and no proof is required.
    let (app, state) = setup_with_dpop().await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
    );
    let code = login_and_extract_code(app.clone(), query).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt, None);
    let body = redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], "Bearer");
}

#[tokio::test]
async fn par_pushed_dpop_jkt_binds_the_issued_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-par-jkt";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "state": "par-dpop",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let authorize_url = par_authorize_url(&state, request_uri);
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    // Matching proof redeems; replay of the same request_uri stays rejected.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-par-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
    let replay = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_with_request_uri_rejects_conflicting_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let other =
        qid_crypto::jwk::jwk_thumbprint(&generate_es256("dpop-other").unwrap().public_jwk).unwrap();
    assert_ne!(jkt, other);
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-conflict";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let conflicting = format!(
        "{}?request_uri={}&client_id=par-client&dpop_jkt={}",
        state.paths.authorize,
        urlencoding::encode(request_uri),
        urlencoding::encode(&other),
    );
    let challenge = get_uri(app.clone(), conflicting.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, conflicting, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}
