use super::*;

#[tokio::test]
async fn sql_authentication_ownership_migration_drops_orphans_and_preserves_live_context() {
    let path = std::env::temp_dir().join(format!("qid-auth-migration-{}.db", ulid::Ulid::new()));
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    for sql in [
        include_str!("../../migrations/20250101000001_initial_schema.sql"),
        include_str!("../../migrations/20250618000003_authorization_details.sql"),
        include_str!("../../migrations/20250618000009_authorization_code_context.sql"),
        include_str!("../../migrations/20250618000025_device_authorization_polling.sql"),
        include_str!("../../migrations/20250618000026_ciba_polling.sql"),
        include_str!("../../migrations/20250630000006_authorization_code_session.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    sqlx::raw_sql("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://id.example.com');
        INSERT INTO users (id, realm_id) VALUES ('live', 'realm');
        INSERT INTO authorization_codes (code_hash, client_id, user_id, realm_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, used, created_at, state, nonce, auth_time, acr, amr, resource, authorization_details, session_id) VALUES
            ('live', 'client', 'live', 'realm', 'https://app.example.com/cb', 'challenge', 'S256', '[\"openid\"]', 1000, 0, 100, 'state', 'nonce', 100, 'acr', '[\"pwd\"]', '[\"resource\"]', '[{\"type\":\"example\"}]', 'session'),
            ('orphan', 'client', 'missing', 'realm', 'https://app.example.com/cb', NULL, NULL, '[]', 1000, 0, 100, NULL, NULL, NULL, NULL, '[]', '[]', NULL, NULL);
        INSERT INTO device_authorization_grants VALUES
            ('live', 'live', 'client', 'realm', '[\"openid\"]', 'live', 1000, 150, 0, 100, 120, 10),
            ('orphan', 'orphan', 'client', 'realm', '[]', 'missing', 1000, 150, 0, 100, NULL, 5),
            ('pending', 'pending', 'client', 'realm', '[]', NULL, 1000, NULL, 0, 100, 120, 10);
        INSERT INTO backchannel_authentication_grants VALUES
            ('live', 'client', 'realm', 'hint', 'binding', '[\"openid\"]', 'live', 1000, 150, 0, 100, 120, 10),
            ('orphan', 'client', 'realm', 'hint', NULL, '[]', 'missing', 1000, 150, 0, 100, NULL, 5),
            ('pending', 'client', 'realm', 'hint', NULL, '[]', NULL, 1000, NULL, 0, 100, 120, 10);")
        .execute(&pool).await.unwrap();
    let code = serde_json::to_value(AuthorizationCode {
        client_registration_id: None,
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "live".into(),
        client_id: "client".into(),
        user_id: "live".into(),
        realm_id: "realm".into(),
        redirect_uri: "https://app.example.com/cb".into(),
        state: Some("state".into()),
        nonce: Some("nonce".into()),
        auth_time: Some(100),
        acr: Some("acr".into()),
        amr: vec!["pwd".into()],
        code_challenge: Some("challenge".into()),
        code_challenge_method: Some("S256".into()),
        scopes: vec!["openid".into()],
        resource: vec!["resource".into()],
        authorization_details: Some(json!([{"type": "example"}])),
        expires_at: 1000,
        used: true,
        redemption: None,
        created_at: 100,
        session_id: Some("session".into()),
        dpop_jkt: None,
    })
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20250630000012_user_authentication_lifecycle.sql"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // This fixture deliberately stops at the pre-target schema. Apply newer
    // migrations after the historical ownership rewrite before using current rows.
    sqlx::raw_sql(include_str!(
        "../../migrations/20261026000001_grant_targets.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20261211000001_authorization_code_dpop_jkt.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20250630000004_token_family_refresh_deadline.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20261212000003_verified_claims_selectors.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    for sql in [
        include_str!("../../migrations/20250618000029_ciam_records.sql"),
        include_str!("../../migrations/20261215000001_client_registration_fence.sql"),
        include_str!("../../migrations/20261215000002_client_registration_access_tokens.sql"),
        include_str!("../../migrations/20261215000003_registration_explicit_form.sql"),
        include_str!("../../migrations/20261225000001_ciba_notification_token.sql"),
        include_str!("../../migrations/20261225000002_grant_denial.sql"),
        include_str!("../../migrations/20270102000001_authorization_code_redemption.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    assert_eq!(
        serde_json::to_value(repo.get_authorization_code("live").await.unwrap()).unwrap(),
        code
    );
    assert!(
        repo.get_authorization_code("orphan")
            .await
            .unwrap()
            .is_none()
    );
    for id in ["live", "pending"] {
        let live = id == "live";
        assert_eq!(
            serde_json::to_value(
                repo.get_device_authorization_grant(id)
                    .await
                    .unwrap()
                    .unwrap()
            )
            .unwrap(),
            json!({
                "device_code_hash": id,
                "user_code": id,
                "client_id": "client", "client_registration_id": null,
                "realm_id": "realm",
                "scopes": if live { json!(["openid"]) } else { json!([]) },
                "resource": [],
                "audience": [],
                "user_id": if live { Some("live") } else { None },
                "expires_at": 1000,
                "approved_at": if live { Some(150) } else { None },
                "consumed": true,
                "last_poll_at": 120,
                "poll_interval_seconds": 10,
                "created_at": 100
            })
        );
        assert_eq!(
            serde_json::to_value(
                repo.get_backchannel_authentication_grant(id)
                    .await
                    .unwrap()
                    .unwrap()
            )
            .unwrap(),
            json!({
                "auth_req_id_hash": id,
                "client_id": "client", "client_registration_id": null,
                "realm_id": "realm",
                "login_hint": "hint",
                "binding_message": if live { Some("binding") } else { None },
                "scopes": if live { json!(["openid"]) } else { json!([]) },
                "resource": [],
                "audience": [],
                "user_id": if live { Some("live") } else { None },
                "expires_at": 1000,
                "approved_at": if live { Some(150) } else { None },
                "consumed": true,
                "last_poll_at": 120,
                "poll_interval_seconds": 10,
                "created_at": 100
            })
        );
    }
    assert!(
        repo.get_device_authorization_grant("orphan")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_backchannel_authentication_grant("orphan")
            .await
            .unwrap()
            .is_none()
    );
    let index_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('idx_auth_codes_client', 'idx_auth_codes_user', 'idx_auth_codes_realm_expires', 'idx_device_auth_user_code', 'idx_device_auth_expires', 'idx_ciba_grants_expires', 'idx_ciba_grants_client')")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(index_count, 7);
    // The DB must reject dangling owners both at code issuance and grant approval.
    assert!(
        sqlx::query("UPDATE authorization_codes SET user_id = 'missing' WHERE code_hash = 'live'")
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        repo.decide_device_authorization_grant("pending", "pending", "missing", 200, true)
            .await
            .is_err()
    );
    assert!(
        repo.decide_backchannel_authentication_grant("pending", "missing", 200, true)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM users WHERE id = 'live'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(repo.get_authorization_code("live").await.unwrap().is_none());
    for id in ["live", "pending"] {
        assert_eq!(
            repo.get_device_authorization_grant(id)
                .await
                .unwrap()
                .is_some(),
            id == "pending"
        );
        assert_eq!(
            repo.get_backchannel_authentication_grant(id)
                .await
                .unwrap()
                .is_some(),
            id == "pending"
        );
    }
    pool.close().await;
    repo.close().await;
    std::fs::remove_file(path).unwrap();
}
