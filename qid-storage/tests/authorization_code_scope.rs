#![cfg(test)]

mod support;

use qid_core::{
    error::QidError,
    models::{
        AccessToken, AuthorizationCode, AuthorizationCodeRedemption, TokenFamily, TokenFormat, User,
    },
};
use qid_storage::prelude::*;

fn auth_code(hash: &str, realm: &str, client: &str, user: &str, now: u64) -> AuthorizationCode {
    AuthorizationCode {
        client_registration_id: Some(client.into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: hash.into(),
        client_id: client.into(),
        user_id: user.into(),
        realm_id: realm.into(),
        redirect_uri: "https://app.example.com/callback".into(),
        state: Some("state".into()),
        nonce: Some("nonce".into()),
        auth_time: Some(100),
        acr: Some("urn:qid:acr:password".into()),
        amr: vec!["pwd".into()],
        code_challenge: Some("challenge".into()),
        code_challenge_method: Some("S256".into()),
        scopes: vec!["openid".into(), "profile".into()],
        resource: vec!["https://api.example.com".into()],
        authorization_details: Some(serde_json::json!([{"type": "example"}])),
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: Some("session-b".into()),
        dpop_jkt: None,
    }
}

fn family_for_code(code: &AuthorizationCode, id: &str, now: u64) -> TokenFamily {
    TokenFamily {
        userinfo_verified_claims: None,
        id: id.into(),
        user_id: code.user_id.clone(),
        client_id: code.client_id.clone(),
        client_registration_id: code.client_registration_id.clone(),
        realm_id: code.realm_id.clone(),
        current_refresh_hash: format!("refresh-{id}"),
        scopes: code.scopes.clone(),
        auth_time: code.auth_time,
        acr: code.acr.clone(),
        amr: code.amr.clone(),
        audience: code.resource.clone(),
        resource: code.resource.clone(),
        authorization_details: code.authorization_details.clone(),
        sender_constraint: None,
        issued_at: now,
        refresh_expires_at: now + 3600,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

fn access_for_code(
    code: &AuthorizationCode,
    jti: &str,
    family_id: Option<&str>,
    now: u64,
) -> AccessToken {
    AccessToken {
        jti: jti.into(),
        family_id: family_id.map(str::to_owned),
        user_id: code.user_id.clone(),
        client_id: code.client_id.clone(),
        client_registration_id: code.client_registration_id.clone(),
        realm_id: code.realm_id.clone(),
        pairwise_subject: None,
        scopes: code.scopes.clone(),
        audience: code.resource.clone(),
        resource: code.resource.clone(),
        authorization_details: code.authorization_details.clone(),
        cnf: None,
        auth_time: code.auth_time,
        acr: code.acr.clone(),
        amr: code.amr.clone(),
        nonce: code.nonce.clone(),
        sender_constraint: None,
        token_format: TokenFormat::default(),
        expires_at: now + 1800,
        revoked: false,
        issued_at: now,
    }
}

async fn assert_row(repo: &impl Repository, expected: &AuthorizationCode) {
    assert_eq!(
        serde_json::to_value(
            repo.get_authorization_code(&expected.code_hash)
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

async fn assert_scope(repo: &impl Repository) {
    repo.create_realm(&"tenant".into(), &"b".into(), "https://b.example.com", None)
        .await
        .unwrap();
    repo.create_user(&User {
        id: "user-b".into(),
        realm_id: "b".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let now = qid_core::util::now_seconds();
    // A missing identity is NotFound and never creates a row.
    assert!(matches!(
        repo.mark_authorization_code_used(
            &auth_code("missing", "b", "client-b", "user-b", now),
            now
        )
        .await,
        Err(QidError::NotFound { .. })
    ));
    assert!(
        repo.get_authorization_code("missing")
            .await
            .unwrap()
            .is_none()
    );
    repo.create_client(&qid_core::test_helpers::sample_cross_realm_client(
        "client-b", "b", "client-b",
    ))
    .await
    .unwrap();
    let mut expected = auth_code("code-b", "b", "client-b", "user-b", now);
    let invalid = AuthorizationCode {
        expires_at: u64::MAX,
        ..expected.clone()
    };
    assert!(matches!(
        repo.create_authorization_code(&invalid).await,
        Err(QidError::Storage { .. })
    ));
    expected.id_token_verified_claims =
        Some(serde_json::from_str(r#"{"claims":{"private_id":null}}"#).unwrap());
    expected.userinfo_verified_claims =
        Some(serde_json::from_str(r#"{"claims":{"private_info":null}}"#).unwrap());
    assert!(!format!("{expected:?}").contains("private_"));
    repo.create_authorization_code(&expected).await.unwrap();
    // Compare the complete stored code, not just the consumed flag.
    assert_row(repo, &expected).await;
    let mut duplicate = expected.clone();
    duplicate.nonce = None;
    duplicate.expires_at += 1;
    assert!(matches!(
        repo.create_authorization_code(&duplicate).await,
        Err(QidError::Storage { .. })
    ));
    assert_row(repo, &expected).await;
    // A stale owner after the grant's pre-read cannot consume: realm, client
    // and user replacements are all NotFound and leave the row unchanged.
    for foreign in [
        AuthorizationCode {
            realm_id: "a".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            client_id: "other-client".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            user_id: "other-user".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            client_registration_id: Some("replacement".into()),
            ..expected.clone()
        },
        AuthorizationCode {
            client_registration_id: None,
            ..expected.clone()
        },
    ] {
        assert!(
            matches!(
                repo.mark_authorization_code_used(&foreign, now).await,
                Err(QidError::NotFound { .. })
            ),
            "wrong owner must be NotFound"
        );
        assert_row(repo, &expected).await;
    }
    for at in [expected.created_at - 1, expected.expires_at] {
        assert!(matches!(
            repo.mark_authorization_code_used(&expected, at).await,
            Err(QidError::Unauthorized { .. })
        ));
        assert_row(repo, &expected).await;
    }
    // The validated owner consumes exactly once.
    repo.mark_authorization_code_used(&expected, now)
        .await
        .unwrap();
    expected.used = true;
    expected.id_token_verified_claims = None;
    expected.userinfo_verified_claims = None;
    assert_row(repo, &expected).await;
    let mut expiring = auth_code("expired", "b", "client-b", "user-b", now);
    expiring.expires_at -= 1;
    expiring.id_token_verified_claims = Some(serde_json::from_str("{}").unwrap());
    repo.create_authorization_code(&expiring).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expiring.expires_at - 1, 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expiring.expires_at, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_authorization_code(&expiring.code_hash)
            .await
            .unwrap()
            .is_none()
    );
    // Sequential reuse is refused by the one shared decision.
    let reuse = repo.mark_authorization_code_used(&expected, now).await;
    assert!(
        matches!(reuse, Err(QidError::BadRequest { .. })),
        "sequential reuse must be BadRequest, got {reuse:?}"
    );
    assert_row(repo, &expected).await;
    // Concurrent single-use: one winner consumes and no interleaving can
    // consume twice; the loser is told the code is already used.
    let race = auth_code("code-race", "b", "client-b", "user-b", now);
    repo.create_authorization_code(&race).await.unwrap();
    let (first, second) = tokio::join!(
        repo.mark_authorization_code_used(&race, now),
        repo.mark_authorization_code_used(&race, now)
    );
    assert!(matches!(
        (first, second),
        (Ok(()), Err(QidError::BadRequest { .. })) | (Err(QidError::BadRequest { .. }), Ok(()))
    ));
    let mut raced = race.clone();
    raced.used = true;
    assert_row(repo, &raced).await;
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expected.expires_at, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_authorization_code(&expected.code_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_row(repo, &raced).await;

    // A valid replay revokes the entire refresh family and its access token.
    let mut replay = auth_code("code-valid-replay", "b", "client-b", "user-b", now);
    replay.session_id = None;
    repo.create_authorization_code(&replay).await.unwrap();
    assert_eq!(
        repo.claim_authorization_code(&replay, now).await.unwrap(),
        AuthorizationCodeClaimResult::Claimed
    );
    let family = family_for_code(&replay, "family-valid-replay", now);
    let family_access = access_for_code(&replay, "access-valid-replay", Some(&family.id), now);
    repo.create_token_family_for_authorization_code(&replay, &family, &family_access)
        .await
        .unwrap();
    let saved = repo
        .get_authorization_code(&replay.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.redemption,
        Some(AuthorizationCodeRedemption::TokenFamily {
            id: family.id.clone()
        })
    );
    assert_eq!(
        repo.claim_authorization_code(&replay, now).await.unwrap(),
        AuthorizationCodeClaimResult::Replayed
    );
    assert!(
        repo.get_token_family(&family.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        repo.get_access_token(&family_access.jti)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // CIMD grants do not have a family: the standalone access-token row is the
    // revocation target recorded with the code.
    let mut cimd = auth_code(
        "code-cimd-replay",
        "b",
        "https://cimd.example.com/client.json",
        "user-b",
        now,
    );
    cimd.client_registration_id = None;
    cimd.session_id = None;
    repo.create_cimd_authorization_code(&cimd).await.unwrap();
    assert_eq!(
        repo.claim_authorization_code(&cimd, now).await.unwrap(),
        AuthorizationCodeClaimResult::Claimed
    );
    let cimd_access = access_for_code(&cimd, "access-cimd-replay", None, now);
    repo.create_access_token_for_authorization_code(&cimd, &cimd_access)
        .await
        .unwrap();
    assert_eq!(
        repo.claim_authorization_code(&cimd, now).await.unwrap(),
        AuthorizationCodeClaimResult::Replayed
    );
    assert!(
        repo.get_access_token(&cimd_access.jti)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // A concurrent replay observed during pending issuance prevents the first
    // claimant from creating a token family.
    let mut pending = auth_code("code-pending-replay", "b", "client-b", "user-b", now);
    pending.session_id = None;
    repo.create_authorization_code(&pending).await.unwrap();
    let (first, second) = tokio::join!(
        repo.claim_authorization_code(&pending, now),
        repo.claim_authorization_code(&pending, now)
    );
    assert!(matches!(
        (first, second),
        (
            Ok(AuthorizationCodeClaimResult::Claimed),
            Ok(AuthorizationCodeClaimResult::Replayed)
        ) | (
            Ok(AuthorizationCodeClaimResult::Replayed),
            Ok(AuthorizationCodeClaimResult::Claimed)
        )
    ));
    let pending_family = family_for_code(&pending, "family-pending-replay", now);
    let pending_access = access_for_code(
        &pending,
        "access-pending-replay",
        Some(&pending_family.id),
        now,
    );
    assert!(matches!(
        repo.create_token_family_for_authorization_code(&pending, &pending_family, &pending_access)
            .await,
        Err(QidError::Conflict { .. })
    ));
    assert!(
        repo.get_token_family(&pending_family.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn authorization_code_consumption_is_owner_bound_file_and_sql() {
    let (sql, url) = support::sql_repo_with_url().await;
    assert_scope(&sql).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE authorization_codes SET expires_at = -1 WHERE code_hash = 'code-race'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        sql.get_authorization_code("code-race").await,
        Err(QidError::Internal { .. })
    ));
    pool.close().await;
    sql.close().await;
    let file = support::file_repo("authorization-code-scope").await;
    assert_scope(&file).await;
}
