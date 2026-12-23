use super::*;

#[tokio::test]
async fn postgres_registration_deletion_serializes_access_token_issuance() {
    use std::time::Duration;
    use tokio::time::timeout;

    // Keep the body deadline inside the spawned fixture so teardown runs on timeout.
    timeout(
        Duration::from_secs(60),
        with_postgres_schema(|url| async move {
            timeout(Duration::from_secs(40), registration_overlap(&url))
                .await
                .unwrap_or_else(|_| panic!("registration overlap timed out"));
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("PostgreSQL registration fence fixture timed out"));
}
