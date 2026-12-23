use super::super::*;
use super::*;

#[tokio::test]
async fn file_and_sqlite_aauth_enrollment_thumbprint_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("thumb.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        let thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap();
        // The seeded enrollment resolves by thumbprint.
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        // Wrong thumbprint, realm, or issuer misses.
        for (realm_id, issuer, candidate) in [
            (RealmId::from("r"), ISSUER, "no-such-thumbprint"),
            (RealmId::from("peer"), ISSUER, thumbprint.as_str()),
            (RealmId::from("r"), OTHER_ISSUER, thumbprint.as_str()),
        ] {
            assert!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm_id, issuer, candidate)
                    .await
                    .unwrap()
                    .is_none(),
                "{url} {realm_id:?} {issuer} {candidate}"
            );
        }
        // Shared key material resolves to the smallest agent_id on both backends.
        let bob = AgentEnrollment {
            agent_id: "aauth:bob@example.com".into(),
            expires_at_epoch_seconds: 30,
            ..enrollment()
        };
        repo.put_aauth_agent_enrollment(&bob, &audit("seed-bob", "put"))
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        // Revocation is reported, not filtered: deleting the expired alice
        // hands the lookup to the revoked bob, revocation state included.
        repo.revoke_aauth_agent_enrollment(
            &realm,
            ISSUER,
            "aauth:bob@example.com",
            12,
            &audit("revoke-bob", "revoke"),
        )
        .await
        .unwrap();
        repo.delete_expired_aauth_agent_enrollments(21, 100)
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| (enrollment.agent_id, enrollment.revoked_at_epoch_seconds)),
            Some(("aauth:bob@example.com".to_string(), Some(12)))
        );
        if matches!(repo, AnyRepository::Sql(_)) {
            // Rows predating the thumbprint column carry NULL and stay
            // invisible until a re-put recomputes the column.
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at) VALUES ('r','https://ps.example.com','aauth:aardvark@example.com','u','{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"abc\"}',10,60,NULL)")
                .execute(&mut conn)
                .await
                .unwrap();
            assert_eq!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                    .await
                    .unwrap()
                    .map(|enrollment| enrollment.agent_id),
                Some("aauth:bob@example.com".to_string())
            );
            let aardvark = AgentEnrollment {
                agent_id: "aauth:aardvark@example.com".into(),
                expires_at_epoch_seconds: 60,
                ..enrollment()
            };
            repo.put_aauth_agent_enrollment(&aardvark, &audit("reput-aardvark", "put"))
                .await
                .unwrap();
            assert_eq!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                    .await
                    .unwrap()
                    .map(|enrollment| enrollment.agent_id),
                Some("aauth:aardvark@example.com".to_string())
            );
        }
        // Rotating alice's key moves only her binding to the new thumbprint.
        let mut rotated = enrollment();
        rotated.expires_at_epoch_seconds = 40;
        rotated.public_key_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
        let rotated_thumbprint = qid_core::aauth::jwk_thumbprint(&rotated.public_key_jwk).unwrap();
        assert_ne!(rotated_thumbprint, thumbprint);
        repo.put_aauth_agent_enrollment(&rotated, &audit("rotate", "put"))
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &rotated_thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        let legacy = repo
            .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id);
        if matches!(repo, AnyRepository::Sql(_)) {
            assert_eq!(legacy, Some("aauth:aardvark@example.com".to_string()));
        } else {
            assert_eq!(legacy, Some("aauth:bob@example.com".to_string()));
        }
    }
}

#[tokio::test]
async fn sqlite_unservable_stored_key_is_not_served_but_stays_revocable() {
    // A key an earlier release accepted, rejected by the current rules,
    // must never authenticate - but it must also stay visible and
    // revocable, so tightening the rules can never strand a credential.
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("unservable.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    let thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap();
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query(
        "UPDATE aauth_agent_enrollments SET public_key_jwk = $1 WHERE realm_id = 'r' AND person_server_issuer = $2 AND agent_id = 'aauth:alice@example.com'",
    )
    .bind(r#"{"kty":"RSA","n":"x","e":"AQAB","oth":[]}"#)
    .bind(ISSUER)
    .execute(&mut conn)
    .await
    .unwrap();
    assert!(
        repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
            .await
            .unwrap()
            .is_none(),
        "unservable stored key must not authenticate"
    );
    // A valid enrollment sharing the same key material is still served:
    // current validity decides before the smallest `agent_id` does, so the
    // unservable row cannot hide it.
    let zoe = AgentEnrollment {
        agent_id: "aauth:zoe@example.com".into(),
        expires_at_epoch_seconds: 60,
        ..enrollment()
    };
    repo.put_aauth_agent_enrollment(&zoe, &audit("seed-zoe", "put"))
        .await
        .unwrap();
    assert_eq!(
        repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id),
        Some("aauth:zoe@example.com".to_string())
    );
    assert!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
            .await
            .unwrap()
            .is_some(),
        "unservable stored key stays admin-visible"
    );
    assert!(
        repo.revoke_aauth_agent_enrollment(
            &realm,
            ISSUER,
            "aauth:alice@example.com",
            15,
            &audit("revoke-unservable", "revoke"),
        )
        .await
        .unwrap()
    );
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
            .await
            .unwrap()
            .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
        Some(15)
    );
}

#[tokio::test]
async fn sqlite_unservable_enrollment_cannot_back_an_interaction() {
    // An earlier writer could store an enrollment whose revocation predates
    // its creation while its key and thumbprint are fine. Current rules
    // reject the record, so it must not create a person-token interaction -
    // the same guarantee the file backend asserts for its stored rows.
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("gate.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap();
    let mut interaction = qid_core::aauth::PersonTokenInteraction {
        id: "servable-i".into(),
        code_hash: "servable-h".into(),
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        agent_key_thumbprint: thumbprint,
        user_id: "u".into(),
        resource: "https://api.example.com".into(),
        status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
        created_at: 1000,
        expires_at: 1600,
        decided_at: None,
    };
    repo.put_aauth_person_token_interaction(&interaction)
        .await
        .unwrap();
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query(
        "UPDATE aauth_agent_enrollments SET revoked_at = 5 WHERE realm_id = 'r' AND person_server_issuer = $1 AND agent_id = 'aauth:alice@example.com'",
    )
    .bind(ISSUER)
    .execute(&mut conn)
    .await
    .unwrap();
    interaction.id = "unservable-i".into();
    interaction.code_hash = "unservable-h".into();
    assert!(
        repo.put_aauth_person_token_interaction(&interaction)
            .await
            .is_err(),
        "unservable stored enrollment must not back a new interaction"
    );
}
