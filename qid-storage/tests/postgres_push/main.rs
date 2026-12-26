#![cfg(test)]

//! Server-backed storage evidence. CI supplies a disposable database; local
//! runs skip unless QID_TEST_POSTGRES_URL is set. Never use a production database.
//! Push verification booleans stand in for signatures already checked by qid-mfa.
use qid_core::{QidError, QidResult, models::*, util::now_seconds};
use qid_storage::{SqlRepository, prelude::*};
use sqlx::{ConnectOptions, PgPool, Postgres, Transaction, postgres::PgConnectOptions};
use std::{future::Future, time::Duration};

fn registration(realm: &str, user: &str) -> PushRegistrationChallenge {
    let now = now_seconds();
    PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: ulid::Ulid::new().to_string(),
            realm_id: realm.into(),
            user_id: user.into(),
            destination: "disposable-test-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::OKP {
                crv: "Ed25519".into(),
                x: "public-test-key".into(),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: "a".repeat(64),
        expires_at: now + 3600,
        max_attempts: 2,
        attempt_count: 0,
    }
}

fn login(a: &PushAuthenticator) -> PushLoginChallenge {
    let now = now_seconds();
    PushLoginChallenge {
        id: ulid::Ulid::new().to_string(),
        realm_id: a.realm_id.clone(),
        user_id: a.user_id.clone(),
        authenticator_id: a.id.clone(),
        purpose: PushPurpose::PasswordLogin,
        nonce_verifier: "b".repeat(64),
        browser_binding_verifier: "c".repeat(64),
        resend_admitted_at: Vec::new(),
        created_at: now,
        expires_at: now + 600,
        max_attempts: 2,
        attempt_count: 0,
        decision: None,
        decided_at: None,
        consumed_at: None,
    }
}

async fn enroll(repo: &SqlRepository, realm: &str, user: &str) -> PushAuthenticator {
    let c = registration(realm, user);
    assert!(
        repo.try_issue_push_registration(&c, 100, 86400)
            .await
            .unwrap()
    );
    assert!(
        repo.attempt_push_registration(&c, true, now_seconds())
            .await
            .unwrap()
    );
    repo.get_push_authenticator(&realm.into(), user, &c.authenticator.id)
        .await
        .unwrap()
        .unwrap()
}

async fn issue(repo: &SqlRepository, a: &PushAuthenticator) -> PushLoginChallenge {
    let c = login(a);
    assert!(repo.try_issue_push_login(&c, 100, 86400).await.unwrap());
    c
}

async fn row_lock<'a>(pool: &'a PgPool, a: &PushAuthenticator) -> Transaction<'a, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM push_authenticators WHERE id = $1 FOR UPDATE")
        .bind(&a.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx
}

// The control connection holds the relevant advisory/row lock until BOTH
// independent repository sessions are waiting inside PostgreSQL. No scheduler
// timing assumptions, shared SQLite connection, or process-local mutex race.
async fn contend(
    pool: &PgPool,
    app: &str,
    lock: Transaction<'_, Postgres>,
    left: impl Future<Output = QidResult<bool>>,
    right: impl Future<Output = QidResult<bool>>,
) -> (bool, bool) {
    let release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'",
                ).bind(app).fetch_one(pool).await.unwrap();
                if waiting == 2 { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("both repository sessions must contend on a database lock");
        lock.commit().await.unwrap();
    };
    let (a, b, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(left, right, release)
    })
    .await
    .expect("push database race must complete without deadlock");
    (a.unwrap(), b.unwrap())
}

async fn quota_lock<'a>(
    pool: &'a PgPool,
    realm: &str,
    user: &str,
    purpose: &str,
) -> Transaction<'a, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(serde_json::json!([realm, user, purpose]).to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

fn repository_url(options: &PgConnectOptions, app: &str, isolation: &str) -> String {
    // PgConnectOptions::to_url_lossy omits application_name and custom options.
    let mut url = options.to_url_lossy();
    let startup_options = format!(
        "-c default_transaction_isolation={}",
        isolation.replace(' ', r"\ ")
    );
    url.query_pairs_mut()
        .append_pair("application_name", app)
        .append_pair("options", &startup_options);
    url.to_string()
}

mod delivery;
#[path = "../support/delivery_challenge_expiry.rs"]
mod delivery_challenge_expiry;
mod migrations;
mod provisioning;
mod push_quota;
#[path = "scim/mod.rs"]
mod scim;
mod tenancy;
