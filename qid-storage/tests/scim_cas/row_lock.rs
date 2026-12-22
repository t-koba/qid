use super::create_conflict::scim_user;
use super::*;

fn scim_row_lock_repository_url(options: &PgConnectOptions, app: &str) -> String {
    // PgConnectOptions::to_url_lossy omits application_name and custom options.
    let mut url = options.to_url_lossy();
    url.query_pairs_mut()
        .append_pair("application_name", app)
        .append_pair(
            "options",
            r"-c default_transaction_isolation=read\ committed",
        );
    url.to_string()
}

#[test]
fn scim_row_lock_repository_url_sets_isolation_and_application_name() {
    let options: PgConnectOptions = "postgres://qid_test:qid_test@localhost/qid_test"
        .parse()
        .unwrap();
    let url = scim_row_lock_repository_url(&options, "qid-scim-row-lock-test");
    let parsed: PgConnectOptions = url.parse().unwrap();

    assert_eq!(
        parsed.get_application_name(),
        Some("qid-scim-row-lock-test")
    );
    assert_eq!(
        parsed.get_options(),
        Some(r"-c default_transaction_isolation=read\ committed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_scim_user_mutation_blocks_on_row_lock() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM row-lock evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let pool = PgPool::connect_with(options.clone()).await.unwrap();
    let app = format!("qid-scim-cas-{}", ulid::Ulid::new());
    let repo = SqlRepository::connect(&scim_row_lock_repository_url(&options, &app))
        .await
        .unwrap();
    repo.migrate().await.unwrap();

    let tag = ulid::Ulid::new().to_string();
    let tenant_name = format!("rowlock-{tag}-tenant");
    let tenant = TenantId::from(tenant_name.as_str());
    let realm_name = format!("rowlock-{tag}-corp");
    let realm_id = RealmId::from(realm_name.as_str());
    let user_id = format!("rowlock-{tag}-user");
    repo.create_realm(
        &tenant,
        &realm_id,
        &format!("https://id.example.com/{realm_name}"),
        None,
    )
    .await
    .unwrap();
    let user = scim_user(&user_id, &realm_name, "alice");
    repo.create_scim_user(&user).await.unwrap();

    // A separate control transaction holds the row lock that the repository
    // mutation must wait for. The lock is held before the mutation starts so
    // the blocked SELECT is the only possible outcome.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM scim_users WHERE id = $1 FOR UPDATE")
        .bind(&user_id)
        .fetch_one(&mut *holder)
        .await
        .unwrap();

    let wanted_user_name = "blocked-winner".to_string();
    let mutation = repo.mutate_scim_user(
        &user_id,
        Box::new(move |current| {
            let mut next = current.clone();
            next.user_name = wanted_user_name.clone();
            Ok(ScimMutation::Replace(next))
        }),
    );
    let release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock' AND query LIKE 'SELECT * FROM scim_users WHERE id = $1 FOR UPDATE%'",
                )
                .bind(&app)
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SCIM user mutation must block on the held row lock");
        holder.commit().await.unwrap();
    };
    let (mutated, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(mutation, release)
    })
    .await
    .expect("blocked mutation and lock release must complete");
    let result = mutated
        .unwrap()
        .expect("mutation must succeed after release");
    assert!(result.changed);
    assert_eq!(result.resource.user_name, "blocked-winner");
    assert_eq!(
        repo.get_scim_user(&user_id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "blocked-winner"
    );

    repo.delete_scim_user(&user_id, Some(&realm_name))
        .await
        .unwrap();
    repo.delete_realm(&realm_id, &tenant).await.unwrap();
    repo.close().await;
    pool.close().await;
}
