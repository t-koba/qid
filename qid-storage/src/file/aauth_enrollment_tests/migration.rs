use super::super::*;
use super::*;

#[tokio::test]
async fn sqlite_migrate_backfills_aauth_enrollment_thumbprints() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite:{}",
        dir.path().join("migrate-backfill.db").display()
    );
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    let valid_jwk =
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "migrate-backfill-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&valid_jwk).expect("thumbprint");
    assert_ne!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap()
    );
    let invalid_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519"});
    assert!(qid_core::aauth::jwk_thumbprint(&invalid_jwk).is_none());
    let valid_agent = "aauth:legacy-zzzz@example.com";
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    for index in 0..1001 {
        let agent_id = format!("aauth:legacy-{index:04}@example.com");
        assert!(agent_id.as_str() < valid_agent);
        sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
            .bind("r").bind(ISSUER).bind(agent_id).bind("u")
            .bind(invalid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
            .execute(&mut conn).await.unwrap();
    }
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind(valid_agent).bind("u")
        .bind(valid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    drop(conn);
    // Startup migration repairs every pending row, so the first lookup hits
    // the indexed thumbprint directly instead of paging.
    repo.migrate().await.unwrap();
    let found = repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
        .unwrap()
        .expect("migrate backfill must repair the valid legacy row");
    assert_eq!(found.agent_id, valid_agent);
    assert_eq!(found.user_id, "u");
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let stored: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind(valid_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored, (Some(thumbprint), 1));
    let marked: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint IS NULL AND key_thumbprint_checked = 1")
            .bind("r").bind(ISSUER)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(marked.0, 1001);
    drop(conn);
}
