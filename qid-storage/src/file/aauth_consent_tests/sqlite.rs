use super::super::*;
use super::*;

#[tokio::test]
async fn sqlite_consent_decide_audit_failure_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("audit.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    repo.put_aauth_person_token_interaction(&interaction("a1", "ha1", RESOURCE, 1000))
        .await
        .unwrap();
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_consent_audit BEFORE INSERT ON audit_events WHEN NEW.action = 'aauth.person_token_consent.granted' BEGIN SELECT RAISE(ABORT, 'injected consent audit failure'); END",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    let error = repo
        .decide_aauth_person_token_interaction(
            &realm,
            ISSUER,
            "ha1",
            "u",
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit("audit-fail", "granted"),
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("injected consent audit failure"),
        "{error}"
    );
    let still = repo
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "a1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still.status, PersonTokenInteractionStatus::Pending);
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm,
            ISSUER,
            "aauth:alice@example.com",
            &thumbprint(),
            "u",
            RESOURCE,
            1501
        )
        .await
        .unwrap()
        .is_none()
    );
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query("DROP TRIGGER fail_consent_audit")
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let outcome = repo
        .decide_aauth_person_token_interaction(
            &realm,
            ISSUER,
            "ha1",
            "u",
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit("audit-retry", "granted"),
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        PersonTokenConsentDecisionOutcome::Decided { .. }
    ));
}

#[tokio::test]
async fn sqlite_concurrent_same_tuple_puts_serialize_to_single_pending() {
    // Two writers racing the same (realm, issuer, agent, key, user, resource)
    // tuple must leave exactly one pending row. SQLite writers serialize
    // (`BEGIN IMMEDIATE`), so the later committer supersedes the earlier one;
    // the PostgreSQL path takes the same ordering through a transaction-scoped
    // advisory lock keyed by the tuple (compile-reviewed here, no live PG run).
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("concurrent.db").display());
    let repo_a = AnyRepository::connect(&url).await.unwrap();
    seed(&repo_a).await;
    let repo_b = AnyRepository::connect(&url).await.unwrap();
    let realm = RealmId::from("r");
    // Same `created_at`: the supersede `decided_at` (the winner's `created_at`)
    // always satisfies `decided_at >= created_at` regardless of commit order.
    let first = interaction("c1", "hc1", RESOURCE, 2000);
    let second = interaction("c2", "hc2", RESOURCE, 2000);
    let (a, b) = tokio::join!(
        repo_a.put_aauth_person_token_interaction(&first),
        repo_b.put_aauth_person_token_interaction(&second),
    );
    a.unwrap();
    b.unwrap();
    let one = repo_a
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "c1")
        .await
        .unwrap()
        .unwrap();
    let two = repo_a
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "c2")
        .await
        .unwrap()
        .unwrap();
    // Exactly one row stays pending; the other is superseded with a decision
    // timestamp. Commit order decides the winner, so either outcome is valid.
    let pending_count = [&one, &two]
        .iter()
        .filter(|row| row.status == PersonTokenInteractionStatus::Pending)
        .count();
    assert_eq!(pending_count, 1, "one={one:?} two={two:?}");
    for row in [&one, &two] {
        if row.status == PersonTokenInteractionStatus::Superseded {
            assert!(row.decided_at.is_some(), "{row:?}");
        } else {
            assert!(row.decided_at.is_none(), "{row:?}");
        }
    }
    // Code-hash lookups stay consistent with the id lookups.
    for (id, hash) in [("c1", "hc1"), ("c2", "hc2")] {
        let by_hash = repo_a
            .aauth_person_token_interaction_by_code_hash(&realm, ISSUER, hash)
            .await
            .unwrap()
            .unwrap();
        let by_id = repo_a
            .aauth_person_token_interaction_by_id(&realm, ISSUER, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_hash.id, by_id.id, "{id}");
        assert_eq!(by_hash.status, by_id.status, "{id}");
    }
    // Duplicate id and duplicate code hash still conflict.
    assert!(
        repo_a
            .put_aauth_person_token_interaction(&interaction("c1", "hc-new", RESOURCE, 2200))
            .await
            .is_err()
    );
    assert!(
        repo_a
            .put_aauth_person_token_interaction(&interaction("c-new", "hc1", RESOURCE, 2200))
            .await
            .is_err()
    );
}
