//! Storage tests deliberately supply verification outcomes, not signatures. The
//! service must perform cryptographic verification before requesting transitions.
#[cfg(windows)]
#[path = "../../tests/support/windows_sqlite_cleanup_diagnostic.rs"]
mod windows_sqlite_cleanup_diagnostic;

use crate::sql::iga_tests::test_support::IsolatedDb;
use crate::{FileRepository, SqlRepository, prelude::*};
use qid_core::{QidError, models::*, tenant::RealmId};

fn registration(id: &str) -> PushRegistrationChallenge {
    PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: id.into(),
            realm_id: "realm".into(),
            user_id: "owner".into(),
            destination: "private-provider-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::EC {
                crv: "P-256".into(),
                x: "public-x".into(),
                y: "public-y".into(),
            },
            created_at: 100,
            revoked_at: None,
        },
        nonce_verifier: "a".repeat(64),
        expires_at: 200,
        max_attempts: 2,
        attempt_count: 0,
    }
}
fn login(id: &str, auth: &str) -> PushLoginChallenge {
    PushLoginChallenge {
        id: id.into(),
        realm_id: "realm".into(),
        user_id: "owner".into(),
        authenticator_id: auth.into(),
        purpose: PushPurpose::PasswordLogin,
        nonce_verifier: "b".repeat(64),
        browser_binding_verifier: "c".repeat(64),
        resend_admitted_at: Vec::new(),
        created_at: 120,
        expires_at: 190,
        max_attempts: 2,
        attempt_count: 0,
        decision: None,
        decided_at: None,
        consumed_at: None,
    }
}
// Lifecycle fixtures use an explicit 10000-issuance / 86400-second budget.
// Quota tests below use small budgets and assert suppression directly.
async fn seed(repo: &impl FixtureRepository) {
    for r in ["realm", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &r.into(),
            &format!("https://id.example.com/{r}"),
            None,
        )
        .await
        .unwrap();
    }
    for (u, r) in [("owner", "realm"), ("peer", "realm"), ("foreign", "other")] {
        repo.create_user(&User {
            id: u.into(),
            realm_id: r.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }
}
async fn active(repo: &impl FixtureRepository, id: &str) -> PushRegistrationChallenge {
    let c = registration(id);
    expect_true(repo.fixture_registration(&c, 10_000, 86_400)).await;
    assert!(repo.attempt_push_registration(&c, true, 110).await.unwrap());
    c
}
async fn stored_login(repo: &impl FixtureRepository, c: &PushLoginChallenge) -> PushLoginChallenge {
    repo.get_push_login(&c.realm_id.clone().into(), &c.user_id, &c.id)
        .await
        .unwrap()
        .unwrap()
}

async fn expect_none<T>(value: impl std::future::Future<Output = qid_core::QidResult<Option<T>>>) {
    assert!(value.await.unwrap().is_none());
}
async fn expect_refused(future: impl std::future::Future<Output = qid_core::QidResult<bool>>) {
    assert!(!future.await.unwrap());
}
async fn expect_some<T>(
    value: impl std::future::Future<Output = qid_core::QidResult<Option<T>>>,
) -> T {
    value.await.unwrap().unwrap()
}
async fn expect_true(future: impl std::future::Future<Output = qid_core::QidResult<bool>>) {
    assert!(future.await.unwrap());
}
async fn expect_err<T>(future: impl std::future::Future<Output = qid_core::QidResult<T>>) {
    assert!(future.await.is_err());
}
async fn expect_empty<T>(future: impl std::future::Future<Output = qid_core::QidResult<Vec<T>>>) {
    assert!(future.await.unwrap().is_empty());
}
fn expect_badrequest<T>(result: qid_core::QidResult<T>) {
    assert!(matches!(result, Err(QidError::BadRequest { .. })));
}
fn expect_conflict<T>(result: qid_core::QidResult<T>) {
    assert!(matches!(result, Err(QidError::Conflict { .. })));
}
fn expect_internal<T>(result: qid_core::QidResult<T>) {
    assert!(matches!(result, Err(QidError::Internal { .. })));
}

/// The file and SQL backends share every contract; run each against both.
macro_rules! push_backend_tests {
    ($file:ident, $sql:ident, $contract:ident, $prefix:literal) => {
        #[tokio::test]
        async fn $file() {
            let dir = std::env::temp_dir().join(format!("{}-{}", $prefix, ulid::Ulid::new()));
            let repo = FileRepository::new(dir.join("store.json").to_str().unwrap())
                .await
                .unwrap();
            repo.migrate().await.unwrap();
            $contract(&repo).await;
            drop(repo);
            std::fs::remove_dir_all(dir).unwrap();
        }
        #[tokio::test]
        async fn $sql() {
            let db = IsolatedDb::setup().await;
            $contract(db.repo()).await;
            db.cleanup().await;
        }
    };
}

async fn contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    let realm: RealmId = "realm".into();
    // A global registration ID cannot be claimed by two account owners.
    let race_a = registration("owner-race");
    let mut race_b = race_a.clone();
    race_b.authenticator.user_id = "peer".into();
    let (a, b) = tokio::join!(
        repo.fixture_registration(&race_a, 10_000, 86_400),
        repo.fixture_registration(&race_b, 10_000, 86_400)
    );
    let owner_won = matches!(a, Ok(true));
    assert_ne!(owner_won, matches!(b, Ok(true)));
    for result in [a, b] {
        assert!(matches!(result, Ok(true) | Err(QidError::Conflict { .. })));
    }
    assert_eq!(
        repo.get_push_registration(&realm, "owner", "owner-race")
            .await
            .unwrap()
            .is_some(),
        owner_won
    );
    assert_eq!(
        repo.get_push_registration(&realm, "peer", "owner-race")
            .await
            .unwrap()
            .is_some(),
        !owner_won
    );
    let base = registration("device");
    // Shape validation refuses invalid initial state, raw secrets or no cap.
    for i in 0..7 {
        let mut c = base.clone();
        match i {
            0 => c.nonce_verifier = "raw nonce".into(),
            1 => c.max_attempts = 0,
            2 => c.attempt_count = 1,
            3 => c.authenticator.created_at = 0,
            4 => c.authenticator.revoked_at = Some(110),
            5 => c.expires_at = 100,
            _ => c.authenticator.destination.clear(),
        }
        assert!(matches!(
            repo.fixture_registration(&c, 10_000, 86_400)
                .await
                .map(|issued| assert!(issued)),
            Err(QidError::BadRequest { .. })
        ));
    }
    for (r, u) in [
        ("other", "owner"),
        ("realm", "foreign"),
        ("realm", "missing"),
    ] {
        let mut c = base.clone();
        c.authenticator.realm_id = r.into();
        c.authenticator.user_id = u.into();
        expect_conflict(repo.fixture_registration(&c, 10_000, 86_400).await);
    }
    expect_true(repo.fixture_registration(&base, 10_000, 86_400)).await;
    expect_none(repo.get_push_authenticator(&realm, "owner", "device")).await;
    expect_empty(repo.list_push_authenticators(&realm, "owner")).await;
    // Pending records are never login authority.
    assert!(
        repo.fixture_login(&login("pending", "device"), 10_000, 86_400)
            .await
            .map(|issued| assert!(issued))
            .is_err()
    );
    // A repeated ID cannot replace even the same owner's immutable binding.
    for i in 0..5 {
        let mut c = base.clone();
        match i {
            0 => c.authenticator.destination = "replacement".into(),
            1 => c.authenticator.user_id = "peer".into(),
            2 => c.authenticator.realm_id = "other".into(),
            3 => c.nonce_verifier = "d".repeat(64),
            _ => (),
        }
        expect_conflict(repo.fixture_registration(&c, 10_000, 86_400).await);
    }
    for (r, u) in [("other", "owner"), ("realm", "peer")] {
        expect_none(repo.get_push_registration(&r.into(), u, "device")).await;
    }
    for i in 0..6 {
        let mut c = base.clone();
        match i {
            0 => c.authenticator.destination = "other-destination".into(),
            1 => c.authenticator.user_id = "peer".into(),
            2 => c.authenticator.realm_id = "other".into(),
            3 => c.nonce_verifier = "d".repeat(64),
            4 => {
                c.authenticator.public_jwk = PushPublicJwk::RSA {
                    n: "n".into(),
                    e: "e".into(),
                }
            }
            _ => c.max_attempts += 1,
        }
        expect_refused(repo.attempt_push_registration(&c, true, 110)).await;
    }
    expect_refused(repo.attempt_push_registration(&base, true, 99)).await;
    expect_refused(repo.attempt_push_registration(&base, true, 200)).await;
    // A bad signature counts, but cannot activate a registration.
    expect_true(repo.attempt_push_registration(&base, false, 110)).await;
    expect_none(repo.get_push_authenticator(&realm, "owner", "device")).await;
    assert_eq!(
        expect_some(repo.get_push_registration(&realm, "owner", "device"))
            .await
            .attempt_count,
        1
    );
    let (a, b) = tokio::join!(
        repo.attempt_push_registration(&base, true, 111),
        repo.attempt_push_registration(&base, true, 111)
    );
    assert_ne!(a.unwrap(), b.unwrap());
    expect_refused(repo.attempt_push_registration(&base, true, 112)).await;
    // Successful proof replaces the pending row; its verifier is no longer readable.
    expect_none(repo.get_push_registration(&realm, "owner", "device")).await;
    let auth = repo
        .get_push_authenticator(&realm, "owner", "device")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(auth.created_at, 111);
    assert_eq!(auth.destination, base.authenticator.destination);
    assert_eq!(auth.public_jwk, base.authenticator.public_jwk);
    for (r, u) in [("other", "owner"), ("realm", "peer")] {
        expect_none(repo.get_push_authenticator(&r.into(), u, "device")).await;
        expect_empty(repo.list_push_authenticators(&r.into(), u)).await;
        expect_refused(repo.revoke_push_authenticator(&r.into(), u, "device", 130)).await;
    }
    // Expired proof remains pending, but never supplies login authority.
    let expired = registration("expired");
    expect_true(repo.fixture_registration(&expired, 10_000, 86_400)).await;
    expect_refused(repo.attempt_push_registration(&expired, true, 200)).await;
    expect_refused(repo.attempt_push_registration(&expired, true, 201)).await;
    assert_eq!(
        expect_some(repo.get_push_registration(&realm, "owner", "expired")).await,
        expired
    );
    expect_none(repo.get_push_authenticator(&realm, "owner", "expired")).await;
    expect_refused(repo.revoke_push_authenticator(&realm, "owner", "expired", 201)).await;
    assert!(
        repo.fixture_login(&login("expired-proof", "expired"), 10_000, 86_400)
            .await
            .map(|issued| assert!(issued))
            .is_err()
    );
    let exhausted = registration("exhausted");
    expect_true(repo.fixture_registration(&exhausted, 10_000, 86_400)).await;
    let (a, b) = tokio::join!(
        repo.attempt_push_registration(&exhausted, false, 110),
        repo.attempt_push_registration(&exhausted, false, 110)
    );
    assert!(a.unwrap() && b.unwrap());
    expect_refused(repo.attempt_push_registration(&exhausted, true, 110)).await;
    assert_eq!(
        expect_some(repo.get_push_registration(&realm, "owner", "exhausted"))
            .await
            .attempt_count,
        2
    );
    expect_none(repo.get_push_authenticator(&realm, "owner", "exhausted")).await;

    let c = login("login", "device");
    for i in 0..8 {
        let mut invalid = c.clone();
        match i {
            0 => invalid.browser_binding_verifier = "raw browser secret".into(),
            1 => invalid.nonce_verifier.clear(),
            2 => invalid.id.clear(),
            3 => invalid.max_attempts = 0,
            4 => invalid.attempt_count = 1,
            5 => invalid.decision = Some(PushDecision::Approve),
            6 => invalid.decided_at = Some(130),
            _ => invalid.consumed_at = Some(140),
        }
        expect_badrequest(repo.fixture_login(&invalid, 10_000, 86_400).await);
    }
    for i in 0..4 {
        let mut invalid = c.clone();
        match i {
            0 => invalid.realm_id = "other".into(),
            1 => invalid.user_id = "peer".into(),
            2 => invalid.authenticator_id = "missing".into(),
            _ => invalid.created_at = 110,
        }
        expect_conflict(repo.fixture_login(&invalid, 10_000, 86_400).await);
    }
    expect_true(repo.fixture_login(&c, 10_000, 86_400)).await;
    assert!(
        repo.fixture_login(&c, 10_000, 86_400)
            .await
            .map(|issued| assert!(issued))
            .is_err()
    );
    for (r, u) in [("other", "owner"), ("realm", "peer")] {
        expect_none(repo.get_push_login(&r.into(), u, "login")).await;
    }
    for i in 0..9 {
        let mut wrong = c.clone();
        match i {
            0 => wrong.realm_id = "other".into(),
            1 => wrong.user_id = "peer".into(),
            2 => wrong.authenticator_id = "missing".into(),
            3 => wrong.nonce_verifier = "e".repeat(64),
            4 => wrong.browser_binding_verifier = "f".repeat(64),
            5 => wrong.max_attempts += 1,
            6 => wrong.expires_at += 1,
            7 => wrong.created_at += 1,
            _ => wrong.id = "missing".into(),
        }
        expect_refused(repo.attempt_push_login(&wrong, Some(PushDecision::Approve), 130)).await;
        expect_refused(repo.redeem_push_login(&wrong, &c.browser_binding_verifier, 140)).await;
    }
    assert_eq!(stored_login(repo, &c).await, c);
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 130)).await;
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Approve), 119)).await;
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Approve), 190)).await;
    expect_true(repo.attempt_push_login(&c, None, 130)).await;
    assert_eq!(stored_login(repo, &c).await.decision, None);
    expect_true(repo.attempt_push_login(&c, Some(PushDecision::Approve), 131)).await;
    assert_eq!(stored_login(repo, &c).await.attempt_count, 2);
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Deny), 132)).await;
    expect_refused(repo.redeem_push_login(&c, &"d".repeat(64), 140)).await;
    expect_refused(repo.redeem_push_login(&c, "", 140)).await;
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 130)).await;
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 190)).await;
    let (a, b) = tokio::join!(
        repo.redeem_push_login(&c, &c.browser_binding_verifier, 140),
        repo.redeem_push_login(&c, &c.browser_binding_verifier, 140)
    );
    assert_ne!(a.unwrap(), b.unwrap());
    assert_eq!(stored_login(repo, &c).await.consumed_at, Some(140));
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 141)).await;

    let denied = login("deny", "device");
    expect_true(repo.fixture_login(&denied, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_login(&denied, Some(PushDecision::Deny), 130)).await;
    expect_refused(repo.redeem_push_login(&denied, &denied.browser_binding_verifier, 140)).await;
    expect_refused(repo.attempt_push_login(&denied, Some(PushDecision::Approve), 140)).await;
    let race = login("decision-race", "device");
    expect_true(repo.fixture_login(&race, 10_000, 86_400)).await;
    let (a, b) = tokio::join!(
        repo.attempt_push_login(&race, Some(PushDecision::Approve), 130),
        repo.attempt_push_login(&race, Some(PushDecision::Deny), 130)
    );
    let approved = a.unwrap();
    assert_ne!(approved, b.unwrap());
    let result = stored_login(repo, &race).await;
    assert_eq!(result.attempt_count, 1);
    assert_eq!(
        result.decision,
        Some(if approved {
            PushDecision::Approve
        } else {
            PushDecision::Deny
        })
    );
    assert_eq!(
        repo.redeem_push_login(&race, &race.browser_binding_verifier, 140)
            .await
            .unwrap(),
        approved
    );
    let capped = login("bad-signature-race", "device");
    expect_true(repo.fixture_login(&capped, 10_000, 86_400)).await;
    let (a, b) = tokio::join!(
        repo.attempt_push_login(&capped, None, 130),
        repo.attempt_push_login(&capped, None, 130)
    );
    assert!(a.unwrap() && b.unwrap());
    expect_refused(repo.attempt_push_login(&capped, Some(PushDecision::Approve), 140)).await;
    let result = stored_login(repo, &capped).await;
    assert_eq!(result.attempt_count, 2);
    assert_eq!(result.decision, None);

    // Revocation invalidates pending decisions and already approved challenges.
    let approved = login("revoked-approval", "device");
    let pending = login("revoked-pending", "device");
    expect_true(repo.fixture_login(&approved, 10_000, 86_400)).await;
    expect_true(repo.fixture_login(&pending, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_login(&approved, Some(PushDecision::Approve), 130)).await;
    expect_true(repo.revoke_push_authenticator(&realm, "owner", "device", 135)).await;
    expect_refused(repo.revoke_push_authenticator(&realm, "owner", "device", 136)).await;
    expect_refused(repo.redeem_push_login(&approved, &approved.browser_binding_verifier, 140))
        .await;
    expect_refused(repo.attempt_push_login(&pending, Some(PushDecision::Approve), 140)).await;
    expect_refused(repo.attempt_push_registration(&base, true, 140)).await;
    assert!(
        repo.fixture_registration(&base, 10_000, 86_400)
            .await
            .map(|issued| assert!(issued))
            .is_err()
    );
    assert!(
        repo.fixture_login(&login("stale", "device"), 10_000, 86_400)
            .await
            .map(|issued| assert!(issued))
            .is_err()
    );
    assert_eq!(
        repo.list_push_authenticators(&realm, "owner")
            .await
            .unwrap()[0]
            .revoked_at,
        Some(135)
    );

    // Competing revocation and redemption serialize on the current authenticator.
    active(repo, "revocation-race").await;
    let c = login("revoke-race", "revocation-race");
    expect_true(repo.fixture_login(&c, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_login(&c, Some(PushDecision::Approve), 130)).await;
    let (revoked, redeemed) = tokio::join!(
        repo.revoke_push_authenticator(&realm, "owner", "revocation-race", 140),
        repo.redeem_push_login(&c, &c.browser_binding_verifier, 140)
    );
    assert!(revoked.unwrap());
    assert_eq!(
        stored_login(repo, &c).await.consumed_at.is_some(),
        redeemed.unwrap()
    );
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 141)).await;

    active(repo, "decision-revoke-race").await;
    let c = login("decision-revoke-race", "decision-revoke-race");
    expect_true(repo.fixture_login(&c, 10_000, 86_400)).await;
    let (revoked, decided) = tokio::join!(
        repo.revoke_push_authenticator(&realm, "owner", "decision-revoke-race", 140),
        repo.attempt_push_login(&c, Some(PushDecision::Approve), 140)
    );
    assert!(revoked.unwrap());
    assert_eq!(
        stored_login(repo, &c).await.decision.is_some(),
        decided.unwrap()
    );
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Approve), 141)).await;
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 141)).await;

    // Creation must not reclaim an ID while its pending proof is activated.
    // Check both same-owner replacement and cross-owner/realm collisions.
    for (r, u) in [("realm", "owner"), ("realm", "peer"), ("other", "foreign")] {
        let id = format!("activation-create-{u}");
        let pending = registration(&id);
        expect_true(repo.fixture_registration(&pending, 10_000, 86_400)).await;
        let mut collision = pending.clone();
        collision.authenticator.realm_id = r.into();
        collision.authenticator.user_id = u.into();
        collision.authenticator.destination = "replacement-destination".into();
        collision.nonce_verifier = "d".repeat(64);
        let (activated, created) = tokio::join!(
            repo.attempt_push_registration(&pending, true, 150),
            repo.fixture_registration(&collision, 10_000, 86_400)
        );
        assert!(activated.unwrap());
        expect_conflict(created);
        for (realm, user) in [(&realm, "owner"), (&r.into(), u)] {
            expect_none(repo.get_push_registration(realm, user, &id)).await;
        }
        let mut expected = pending.authenticator.clone();
        expected.created_at = 150;
        assert_eq!(
            expect_some(repo.get_push_authenticator(&realm, "owner", &id)).await,
            expected.clone()
        );
        assert_eq!(
            repo.list_push_authenticators(&realm, "owner")
                .await
                .unwrap()
                .into_iter()
                .filter(|a| a.id == id)
                .collect::<Vec<_>>(),
            vec![expected]
        );
        for proof in [&pending, &collision] {
            expect_refused(repo.attempt_push_registration(proof, true, 151)).await;
            expect_conflict(repo.fixture_registration(proof, 10_000, 86_400).await);
        }
    }

    // Activation and revocation use the same row/lock. Revocation either sees
    // pending state (false) or the enrolled row (true); proof can never replay.
    let racing = registration("activation-revoke-race");
    expect_true(repo.fixture_registration(&racing, 10_000, 86_400)).await;
    let (activated, revoked) = tokio::join!(
        repo.attempt_push_registration(&racing, true, 150),
        repo.revoke_push_authenticator(&realm, "owner", "activation-revoke-race", 150)
    );
    assert!(activated.unwrap());
    let row = repo
        .get_push_authenticator(&realm, "owner", "activation-revoke-race")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.revoked_at.is_some(), revoked.unwrap());
    expect_refused(repo.attempt_push_registration(&racing, true, 151)).await;
    expect_none(repo.get_push_registration(&realm, "owner", "activation-revoke-race")).await;

    // Deletion cascades pending/enrolled lifecycles and logins, without factor authority.
    repo.delete_user("owner", None).await.unwrap();
    expect_none(repo.get_push_registration(&realm, "owner", "device")).await;
    expect_none(repo.get_push_authenticator(&realm, "owner", "device")).await;
    for id in ["expired", "exhausted"] {
        expect_none(repo.get_push_registration(&realm, "owner", id)).await;
    }
    expect_none(repo.get_push_login(&realm, "owner", "login")).await;
}

push_backend_tests!(file_push_contract, sql_push_contract, contract, "qid-push");

use quota::FixtureRepository;

mod durability;
mod quota;
