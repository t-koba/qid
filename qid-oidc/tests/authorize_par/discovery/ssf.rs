use super::super::*;

#[tokio::test]
async fn ssf_requires_scoped_metadata_and_signed_set_events() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (_base_app, state) = setup_with_config(config).await;
    let app = qid_oidc::shared_signals::ssf_routes::<SqlRepository>().with_state(state.clone());

    let global_response = get_uri(app.clone(), "/.well-known/ssf-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/ssf-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
    assert_eq!(
        metadata["delivery_methods_supported"][0]["url"],
        "https://id.example.com/realms/test/ssf/events"
    );

    let unsigned_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "iss": "https://id.example.com/realms/test",
                        "jti": "unsigned-set",
                        "iat": util::now_seconds(),
                        "events": {
                            "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned_response.status(), StatusCode::BAD_REQUEST);

    let transmitter_key = generate_es256("ssf-transmitter").unwrap();
    let stream_id = format!("stream-{}", ulid::Ulid::new());
    let stream_request = serde_json::json!({
        "stream_id": stream_id,
        "delivery": {
            "delivery_method": "http_post",
            "url": "http://receiver.example.com/ssf"
        },
        "events_requested": [
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        ],
        "transmitter_issuer": "https://transmitter.example.com",
        "transmitter_jwks": {
            "keys": [transmitter_key.public_jwk.clone()]
        },
        "transmitter_alg": "ES256",
        "audience": "qid-ssf"
    });
    let unauthenticated_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthenticated_create.status(), StatusCode::UNAUTHORIZED);

    let admin_now = util::now_seconds();
    seed_ssf_source(&state.repo, "test", "admin@example.com", "ssf-source").await;
    state
        .repo
        .upsert_admin(&Admin {
            id: "ssf-admin".to_string(),
            tenant_id: "tenant-1".to_string(),
            subject: "admin@example.com".to_string(),
            roles: vec!["security.admin".to_string()],
            created_at: admin_now,
        })
        .await
        .unwrap();
    state
        .repo
        .store_admin_elevation(&AdminElevation {
            id: "ssf-elevation".to_string(),
            tenant_id: "tenant-1".to_string(),
            admin_id: "ssf-admin".to_string(),
            source_session_id: Some("ssf-source".into()),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            elevation_expires_at: admin_now + 300,
            created_at: admin_now,
        })
        .await
        .unwrap();
    let mut admin_extra = HashMap::new();
    admin_extra.insert("scope".to_string(), serde_json::json!("ssf.manage"));
    admin_extra.insert("realm_id".to_string(), serde_json::json!("test"));
    let admin_token_jti = format!("ssf-admin-{}", ulid::Ulid::new());
    let admin_token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com/realms/test".to_string()),
            sub: Some("ssf-admin".to_string()),
            aud: Some(Audience::single("qid-ssf-admin")),
            exp: Some((admin_now + 300) as usize),
            nbf: None,
            iat: Some(admin_now as usize),
            jti: Some(admin_token_jti.clone()),
            extra: admin_extra,
        })
        .unwrap();
    state
        .repo
        .create_access_token(&AccessToken {
            jti: admin_token_jti,
            family_id: None,
            user_id: "ssf-admin".to_string(),
            client_id: "ssf-admin-client".to_string(),
            client_registration_id: None,
            realm_id: "test".to_string(),
            pairwise_subject: None,
            scopes: vec!["ssf.manage".to_string()],
            audience: vec!["qid-ssf-admin".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: Some(admin_now),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            nonce: None,
            sender_constraint: None,
            token_format: TokenFormat::Jwt,
            expires_at: admin_now + 300,
            revoked: false,
            issued_at: admin_now,
        })
        .await
        .unwrap();
    let baseline = state
        .repo
        .get_admin_elevation("ssf-elevation")
        .await
        .unwrap()
        .unwrap();
    let source = state.repo.get_session("ssf-source").await.unwrap().unwrap();
    for case in [
        "unbound", "empty", "missing", "foreign", "revoked", "idle", "absolute",
    ] {
        let mut elevation = baseline.clone();
        elevation.id = format!("elevation-{case}");
        let mut invalid = source.clone();
        invalid.id = format!("source-{case}");
        match case {
            "unbound" => elevation.source_session_id = None,
            "empty" => elevation.source_session_id = Some(String::new()),
            "missing" => elevation.source_session_id = Some("not-stored".into()),
            _ => {
                match case {
                    "foreign" => invalid.user_id = "ssf-other-user".into(),
                    "revoked" => invalid.revoked = true,
                    "idle" => invalid.idle_expires_at = 0,
                    "absolute" => invalid.absolute_expires_at = 0,
                    _ => unreachable!(),
                }
                if case == "foreign" {
                    seed_ssf_source(&state.repo, "test", "ssf-other-user", "ssf-other-source")
                        .await;
                }
                state.repo.create_session(&invalid).await.unwrap();
                elevation.source_session_id = Some(invalid.id);
            }
        }
        state.repo.store_admin_elevation(&elevation).await.unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", &elevation.id)
                    .body(Body::from(stream_request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert!(
            state
                .repo
                .get_ssf_stream("test", &stream_id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut outbound = stream_request.clone();
    outbound["outbound_transmission"] = true.into();
    for (payload, expected) in [
        (&outbound, StatusCode::BAD_REQUEST),
        (&stream_request, StatusCode::CREATED),
    ] {
        let authenticated_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", "ssf-elevation")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated_create.status(), expected);
        if expected == StatusCode::CREATED {
            assert_eq!(
                json_body(authenticated_create).await["outbound_transmission"],
                false
            );
        }
    }

    state
        .repo
        .revoke_session("ssf-source", Some("test"))
        .await
        .unwrap();
    let revoked_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("x-qid-admin-session-id", "ssf-elevation")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_response.status(), StatusCode::UNAUTHORIZED);

    let now = util::now_seconds();
    let token = qid_oidc::shared_signals::encode_security_event_token(
        transmitter_key.private_pem.as_bytes(),
        &transmitter_key.public_jwk,
        &qid_oidc::shared_signals::SecurityEventToken {
            iss: "https://transmitter.example.com".to_string(),
            jti: "signed-set-1".to_string(),
            iat: now,
            aud: Some("qid-ssf".to_string()),
            exp: Some(now + 300),
            stream_id: Some(stream_request["stream_id"].as_str().unwrap().to_string()),
            events: serde_json::from_value(serde_json::json!({
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                    "subject": {
                        "format": "iss_sub",
                        "iss": "https://transmitter.example.com",
                        "sub": "alice"
                    }
                }
            }))
            .unwrap(),
        },
    )
    .unwrap();

    // Duplicate members in the SET header and payload are rejected at the
    // intake boundary. A permissive last-wins payload decoder would select the
    // unregistered stream ID, so compare its lookup error with the intake error
    // and the explicit unregistered-stream control. The signed token remains
    // valid and is accepted below.
    let parts: Vec<&str> = token.split('.').collect();
    let payload =
        serde_json::to_string(&qid_core::jwt::decode_jwt_json_part(parts[1]).unwrap()).unwrap();
    let needle = format!("\"stream_id\":\"{}\"", stream_id);
    let duplicate_payload = payload.replacen(
        &needle,
        &format!("{needle},\"stream_id\":\"attacker-stream\""),
        1,
    );
    assert_ne!(payload, duplicate_payload, "stream_id must be present once");
    let signing_key = SigningKey::from_pkcs8_pem(transmitter_key.private_pem.as_str()).unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut duplicate_tokens = Vec::new();
    for (header, body) in [
        (parts[0].to_string(), encode(duplicate_payload.as_bytes())),
        (
            encode(br#"{"alg":"ES256","typ":"secevent+jwt","alg":"none"}"#),
            parts[1].to_string(),
        ),
    ] {
        let input = format!("{header}.{body}");
        let signature: Signature = signing_key.sign(input.as_bytes());
        duplicate_tokens.push(format!("{input}.{}", encode(&signature.to_bytes())));
    }

    // A signed, structurally valid token with one unknown stream ID must reach
    // stream lookup. This control distinguishes the lookup response from the
    // boundary rejection returned for a duplicate stream_id below.
    let mut unregistered_payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    unregistered_payload["stream_id"] =
        serde_json::Value::String("unregistered-stream".to_string());
    let unregistered_body = encode(&serde_json::to_vec(&unregistered_payload).unwrap());
    let unregistered_input = format!("{}.{}", parts[0], unregistered_body);
    let unregistered_signature: Signature = signing_key.sign(unregistered_input.as_bytes());
    let unregistered_token = format!(
        "{unregistered_input}.{}",
        encode(&unregistered_signature.to_bytes())
    );
    let unregistered_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(unregistered_token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unregistered_response.status(), StatusCode::UNAUTHORIZED);
    let unregistered_body = unregistered_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let unregistered_error: serde_json::Value = serde_json::from_slice(&unregistered_body).unwrap();
    assert_eq!(
        unregistered_error["error"],
        "unauthorized: SET stream is not registered for realm"
    );

    for (index, duplicate_token) in duplicate_tokens.into_iter().enumerate() {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/events")
                    .header("content-type", "application/secevent+jwt")
                    .body(Body::from(duplicate_token))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        if index == 0 {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"], "unauthorized: SET stream_id is required");
            assert_ne!(error["error"], unregistered_error["error"]);
        }
    }

    // Ambiguous Content-Type is rejected before the SET is decoded: the very
    // same token is still accepted below, and only the next use is a replay.
    let duplicate_content_type = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_content_type.status(), StatusCode::BAD_REQUEST);
    let bytes = duplicate_content_type
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        body.contains("SSF events require Content-Type application/secevent+jwt"),
        "unexpected response body: {body}"
    );

    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let replay = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}
