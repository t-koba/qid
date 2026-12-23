use super::*;

#[tokio::test]
async fn fail_closed_audit_failure_precedes_elevation_persistence() {
    let mut config = test_config();
    config.admin.audit_fail_closed = true;
    let f = Fixture::new(true, config, Some("tenant")).await;
    let mut conn = SqliteConnection::connect(&f.location).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_elevation_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(FAIL, 'deterministic audit failure'); END").execute(&mut conn).await.unwrap();
    let response = f.exchange(SOURCE).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    no_store(&response);
    assert_eq!(f.elevation_count().await, 0);
    assert!(
        f.state
            .repo
            .list_audit_events(None, 20)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query("DROP TRIGGER reject_elevation_audit")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::OK);
    assert_eq!(f.elevation_count().await, 1);
    f.close().await;
}
