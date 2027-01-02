use super::*;

#[tokio::test]
async fn real_webauthn_login_can_obtain_elevation_but_weaker_login_cannot() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.realms[0].authentication.passkeys.enabled = true;
        config.realms[0].authentication.passkeys.rp_id = Some("id.example.com".to_string());
        config.realms[0].authentication.passkeys.rp_origin =
            Some("https://id.example.com".to_string());
        // Keep synthetic credential creation fast without changing production defaults.
        config.realms[0].authentication.password.argon2id.memory_kib = 8;
        config.realms[0].authentication.password.argon2id.time_cost = 1;
        config.realms[0]
            .authentication
            .password
            .argon2id
            .parallelism = 1;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        let email = "operator@example.com".to_string();
        let (_, user) = f
            .state
            .repo
            .update_user(
                "test",
                "operator",
                qid_storage::UserPatch::mailbox(Some(email.clone()), Some(true)),
            )
            .await
            .unwrap();
        f.state
            .repo
            .store_password_credential(&PasswordCredential {
                user_id: user.id.clone(),
                hash: hash_password_with_params(
                    "correct horse battery staple",
                    &Argon2idParams::new(8, 1, 1),
                )
                .unwrap(),
                algorithm: ARGON2ID_ALGORITHM.into(),
            })
            .await
            .unwrap();

        // The weak login is a real password authentication through qid-session,
        // not a hand-built Session; it also supplies the login session WebAuthn
        // enrollment requires. Both logins use the admin router's repository.
        let auth = webauthn_login::auth_router(&f.state);
        let (weak_cookie, weak_id) =
            webauthn_login::password_login(&auth, "correct horse battery staple").await;
        let weak = f.state.repo.get_session(&weak_id).await.unwrap().unwrap();
        assert_eq!(weak.acr.as_deref(), Some("urn:qid:acr:password"));
        assert_eq!(weak.amr, ["pwd"]);
        let authenticator = webauthn_login::WebAuthnTestConfig {
            rp_id: f.state.config.realms[0]
                .authentication
                .passkeys
                .rp_id
                .clone()
                .expect("test config sets a WebAuthn RP ID"),
            origin: f.state.config.realms[0]
                .authentication
                .passkeys
                .rp_origin
                .clone()
                .expect("test config sets a WebAuthn RP origin"),
        };
        webauthn_login::register(&auth, &weak_cookie, &authenticator).await;
        let (strong_cookie, strong_id) = webauthn_login::webauthn_login(&auth).await;
        drop(auth);
        let strong = f.state.repo.get_session(&strong_id).await.unwrap().unwrap();
        assert_eq!(strong.acr.as_deref(), Some("phr"));
        assert_eq!(strong.amr, ["webauthn"]);
        assert_ne!(strong_id, weak_id);

        // No caller-supplied assurance headers: only the production cookies
        // reach the exchange, under the same admin security configuration.
        let exchange = |cookie: String| async {
            let request = Request::builder()
                .method("POST")
                .uri(EXCHANGE)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-qid-admin-reason", "real-login")
                .body(Body::from("{}"))
                .unwrap();
            admin_routes(&f.state.paths)
                .with_state(f.state.clone())
                .oneshot(request)
                .await
                .unwrap()
        };
        let response = exchange(weak_cookie).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        no_store(&response);
        assert_eq!(f.elevation_count().await, 0);

        let response = exchange(strong_cookie).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a real configured strong-auth login must obtain elevation"
        );
        no_store(&response);
        let json = body(response).await;
        let bearer = json["admin_session_id"].as_str().unwrap();
        let stored = f
            .state
            .repo
            .get_admin_elevation(bearer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.source_session_id.as_deref(),
            Some(strong_id.as_str())
        );
        assert_eq!(stored.admin_id, f.admin.id);
        assert_eq!(stored.acr.as_deref(), Some("phr"));
        assert_eq!(stored.amr, ["webauthn"]);
        assert_eq!(f.elevation_count().await, 1);
        f.close().await;
    }
}

#[tokio::test]
async fn ciam_attestation_requires_trusted_directory_admin_and_exact_account() {
    for (enabled, trusted) in [(true, "operator"), (false, "admin"), (true, "admin")] {
        let mut config = test_config();
        let ciam = &mut config.realms[0].protocols.ciam;
        ciam.identity_proofing = enabled;
        ciam.attestation.trusted_admin_ids = vec![trusted.into()];
        ciam.attestation.allowed_frameworks = vec!["local".into()];
        ciam.attestation.allowed_claims = vec!["name".into()];
        let f = Fixture::new(false, config, Some("tenant")).await;
        let session = body(f.exchange(SOURCE).await).await;
        let bearer = session["admin_session_id"].as_str().unwrap();
        let send = |user: &str, data: Option<String>| {
            let request = Request::builder()
                .method(if data.is_some() { "PUT" } else { "DELETE" })
                .uri(format!("/admin/api/v1/test/users/{user}/attestation"))
                .header("content-type", "application/json")
                .header("x-qid-admin-session-id", bearer)
                .header("x-qid-admin-reason", "ticket-42")
                .body(Body::from(data.unwrap_or_default()))
                .unwrap();
            let app = admin_routes(&f.state.paths).with_state(f.state.clone());
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("private-value"));
                status
            }
        };
        let now = now_seconds();
        let payload = json!({"trust_framework":"local", "expires_at_epoch_seconds":now+600,"claims":{"name":"private-value"}}).to_string();
        let put = |data| send("ordinary", Some(data));
        assert_eq!(put(payload.clone()).await, StatusCode::UNAUTHORIZED);
        let mut admin = f.admin.clone();
        admin.roles.push("directory.admin".into());
        f.state.repo.upsert_admin(&admin).await.unwrap();
        if !enabled || trusted != admin.id {
            assert_eq!(put(payload.clone()).await, StatusCode::FORBIDDEN);
            assert_eq!(
                send("ordinary", None).await,
                if enabled {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::NO_CONTENT
                }
            );
        } else {
            assert_eq!(
                send("operator", Some(payload.clone())).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                send("foreign", Some(payload.clone())).await,
                StatusCode::NOT_FOUND
            );
            for invalid in [
                payload.replace("local", "Local"),
                payload.replace("name", "email"),
            ] {
                assert_eq!(put(invalid).await, StatusCode::FORBIDDEN);
            }
            for invalid in [
                payload.replace("\"name\":", "\"name\":\"duplicate\",\"name\":"),
                payload.replace("\"claims\":", "\"verified_at_epoch_seconds\":1,\"claims\":"),
                payload.replace(&(now + 600).to_string(), "0"),
                payload.replace(&(now + 600).to_string(), "\"private-value\""),
                payload.replace("\"private-value\"", "true"),
            ] {
                assert_eq!(put(invalid).await, StatusCode::BAD_REQUEST);
            }
            let realm = "test".into();
            for empty in [false, true] {
                let data = if empty {
                    payload.replace("\"name\":\"private-value\"", "")
                } else {
                    payload.clone()
                };
                assert_eq!(put(data).await, StatusCode::NO_CONTENT);
                let stored = f
                    .state
                    .repo
                    .current_ciam_attestation(&realm, "ordinary", now_seconds())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(stored.verified_at_epoch_seconds >= now);
                assert_eq!(stored.claims.is_empty(), empty);
            }
            assert_eq!(send("ordinary", None).await, StatusCode::NO_CONTENT);
            assert!(
                f.state
                    .repo
                    .current_ciam_attestation(&realm, "ordinary", now_seconds())
                    .await
                    .unwrap()
                    .is_none()
            );
            let events = f
                .state
                .repo
                .list_audit_events(Some(&realm), 20)
                .await
                .unwrap();
            assert!(
                !serde_json::to_string(&events)
                    .unwrap()
                    .contains("private-value")
            );
            for (action, count) in [("ciam.attestation.put", 2), ("ciam.attestation.revoke", 1)] {
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| e.action == action
                            && e.target_type == "user"
                            && e.target_id == "ordinary")
                        .count(),
                    count
                );
            }
        }
        f.close().await;
    }
}
