use super::*;

#[tokio::test]
async fn exchange_stores_only_server_provenance_and_bounded_assurance() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.realms[0].sessions.browser.cookie_name = "__Host-admin-browser".into();
        config.admin.security.max_elevation_seconds = 120;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        // Default cookie name and elevation headers alone cannot authenticate.
        assert_eq!(
            f.request(
                EXCHANGE,
                Some(&format!("__Host-qid={SOURCE}")),
                Some("forged"),
                true,
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        for (id, idle, absolute) in [
            (SOURCE, 3600, 7200),
            ("idle-bound", 60, 90),
            ("absolute-bound", 90, 60),
        ] {
            let mut session = f.source.clone();
            if id != SOURCE {
                session.id = id.into();
                session.idle_expires_at = now_seconds() + idle;
                session.absolute_expires_at = now_seconds() + absolute;
                f.state.repo.create_session(&session).await.unwrap();
            }
            let previous_audit_ids = f
                .state
                .repo
                .list_audit_events(Some(&"test".into()), 500)
                .await
                .unwrap()
                .into_iter()
                .map(|event| event.id)
                .collect::<std::collections::HashSet<_>>();
            let response = f.exchange(id).await;
            assert_eq!(response.status(), StatusCode::OK);
            no_store(&response);
            let json = body(response).await;
            assert_eq!(json.as_object().unwrap().len(), 2);
            let bearer = json["admin_session_id"].as_str().unwrap();
            assert_ne!(bearer, id);
            let stored = f
                .state
                .repo
                .get_admin_elevation(bearer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.source_session_id.as_deref(), Some(id));
            assert_eq!(stored.admin_id, f.admin.id);
            assert_eq!(stored.tenant_id, "tenant");
            assert_eq!(stored.acr, session.acr);
            assert_eq!(stored.amr, session.amr);
            assert_eq!(
                stored.elevation_expires_at,
                (stored.created_at + 120)
                    .min(session.idle_expires_at)
                    .min(session.absolute_expires_at)
            );
            assert_eq!(json["expires_at"], stored.elevation_expires_at);
            let events = f
                .state
                .repo
                .list_audit_events(Some(&"test".into()), 500)
                .await
                .unwrap();
            let event = events
                .iter()
                .find(|event| !previous_audit_ids.contains(&event.id))
                .unwrap();
            assert_eq!(event.action, "admin.elevation.issue.intent");
            assert_eq!(
                event.metadata_json["admin_session"]["elevation_expires_at"],
                stored.elevation_expires_at
            );
            assert_eq!(event.actor, "operator");
            assert_eq!(event.target_type, "admin");
            assert_eq!(event.target_id, "admin");
            assert_eq!(event.reason, "ticket-42");
            assert_eq!(
                event.metadata_json["operation"]["auth_time"],
                session.auth_time
            );
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(!serialized.contains(bearer));
            assert!(!serialized.contains(id));
        }
        assert_eq!(f.elevation_count().await, 3);
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_rejects_invalid_sources_and_ignores_caller_claims() {
    for sqlite in [false, true] {
        let f = Fixture::new(sqlite, test_config(), Some("tenant")).await;
        for (cookie, reason, status) in [
            (None, true, StatusCode::UNAUTHORIZED),
            (Some(f.cookie("missing")), true, StatusCode::UNAUTHORIZED),
            (Some(f.cookie(SOURCE)), false, StatusCode::BAD_REQUEST),
        ] {
            let response = f
                .request(EXCHANGE, cookie.as_deref(), None, reason, None)
                .await;
            assert_eq!(response.status(), status);
            no_store(&response);
        }
        for variant in [
            "expired-idle",
            "expired-absolute",
            "revoked",
            "no-lifetime",
            "wrong-realm",
            "wrong-user",
            "user-realm",
            "weak-acr",
            "weak-amr",
            "no-acr",
        ] {
            let mut session = f.source.clone();
            session.id = variant.into();
            match variant {
                "expired-idle" => session.idle_expires_at = now_seconds() - 1,
                "expired-absolute" => session.absolute_expires_at = now_seconds() - 1,
                "revoked" => session.revoked = true,
                "no-lifetime" => session.idle_expires_at = now_seconds(),
                "wrong-realm" => session.realm_id = "other".into(),
                "wrong-user" => session.user_id = "ordinary".into(),
                "user-realm" => session.user_id = "foreign".into(),
                "weak-acr" => session.acr = Some("pwd".into()),
                "weak-amr" => session.amr = vec!["pwd".into()],
                "no-acr" => session.acr = None,
                _ => unreachable!(),
            }
            // A real Admin for the foreign user isolates user-realm validation.
            if variant == "user-realm" {
                let mut admin = f.admin.clone();
                admin.id = "foreign-admin".into();
                admin.subject = "foreign".into();
                f.state.repo.upsert_admin(&admin).await.unwrap();
            }
            f.state.repo.create_session(&session).await.unwrap();
            let response = f.exchange(variant).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{variant} sqlite={sqlite}"
            );
            no_store(&response);
        }
        // Even a stored realm and valid source do not enable an unconfigured path.
        let mut session = f.source.clone();
        session.id = "unconfigured-source".into();
        session.realm_id = "unconfigured".into();
        f.state.repo.create_session(&session).await.unwrap();
        assert_eq!(
            f.request(
                "/admin/api/v1/unconfigured/elevation",
                Some(&f.cookie(&session.id)),
                None,
                true,
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(f.elevation_count().await, 0);
        assert!(
            f.state
                .repo
                .list_audit_events(None, 20)
                .await
                .unwrap()
                .is_empty()
        );
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_requires_stored_tenant_and_admin_binding_not_config_fallback() {
    for sqlite in [false, true] {
        for binding in [None, Some("foreign-tenant")] {
            let mut config = test_config();
            config.realms[0].tenant_id = Some("tenant".into());
            let f = Fixture::new(sqlite, config, binding).await;
            assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(f.elevation_count().await, 0);
            f.close().await;
        }
    }
}

#[tokio::test]
async fn exchange_keeps_current_roles_and_mutation_approval_policy() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.admin.security.require_approval = true;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        let approval = AdminApproval {
            id: "approval".into(),
            tenant_id: "tenant".into(),
            approver_admin_id: f.admin.id.clone(),
            target_admin_id: f.admin.id.clone(),
            reason: Some("ticket-42".into()),
            approved_at: now_seconds(),
            expires_at: now_seconds() + 600,
            consumed: false,
        };
        f.state.repo.store_admin_approval(&approval).await.unwrap();
        let response = f
            .request(
                EXCHANGE,
                Some(&f.cookie(SOURCE)),
                None,
                true,
                Some(&approval.id),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body(response).await;
        let bearer = json["admin_session_id"].as_str().unwrap();
        assert!(
            !f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !f.state
                .repo
                .get_session("target")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        // Remove the role after issuance: a valid elevation and approval are insufficient.
        let mut admin = f.admin.clone();
        admin.roles.clear();
        f.state.repo.upsert_admin(&admin).await.unwrap();
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, Some(&approval.id))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        assert!(
            !f.state
                .repo
                .get_session("target")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        f.state.repo.upsert_admin(&f.admin).await.unwrap();
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, Some(&approval.id))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_and_authorization_share_configured_assurance() {
    for sqlite in [false, true] {
        for require_step_up in [true, false] {
            let mut config = test_config();
            config.admin.security.require_step_up = require_step_up;
            config.admin.security.required_acr = "custom-strong".into();
            config.admin.security.required_amr = vec!["custom-method".into()];
            let f = Fixture::new(sqlite, config, Some("tenant")).await;
            if require_step_up {
                assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::UNAUTHORIZED);
            }
            let mut session = f.source.clone();
            session.id = "custom-source".into();
            session.acr = if require_step_up {
                Some("custom-strong".into())
            } else {
                None
            };
            session.amr = if require_step_up {
                vec!["custom-method".into()]
            } else {
                vec!["pwd".into()]
            };
            f.state.repo.create_session(&session).await.unwrap();
            let response = f.exchange(&session.id).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body(response).await;
            let bearer = json["admin_session_id"].as_str().unwrap();
            assert_eq!(
                f.request(MUTATION, None, Some(bearer), true, None)
                    .await
                    .status(),
                StatusCode::NO_CONTENT
            );
            f.close().await;
        }
    }
}
