//! Exercise local termination failures and observe realm-scoped sub-logout writes.
use super::*;
use axum::http::StatusCode;
use qid_core::{
    models::{Client, ClientType, Session},
    test_helpers::test_config,
};
use qid_crypto::LocalSigner;

thread_local! {
    static REVOKES: std::cell::RefCell<Vec<(String, Option<String>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

// The handler's repository receiver is replaced only in unit tests. Record the
// exact arguments and delegate to the real backend, not a helper-only imitation.
pub(super) struct ObservedSessions<'a, R>(pub &'a R);

impl<R: SessionRepository> ObservedSessions<'_, R> {
    pub async fn revoke_session(&self, id: &str, scope: Option<&str>) -> QidResult<bool> {
        REVOKES.with(|calls| {
            calls
                .borrow_mut()
                .push((id.into(), scope.map(str::to_owned)))
        });
        self.0.revoke_session(id, scope).await
    }
}

async fn logout_state() -> (TestFile, Arc<SharedState<qid_storage::FileRepository>>) {
    let file =
        TestFile(std::env::temp_dir().join(format!("qid-oidc-logout-{}.json", ulid::Ulid::new())));
    let repo = Arc::new(
        qid_storage::FileRepository::new(file.0.to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let realm_id = "logout-issuer";
    repo.create_realm(
        &"tenant-1".into(),
        &realm_id.into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&Client {
        id: "client-id".to_string(),
        realm_id: realm_id.into(),
        client_id: "par-client".to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: vec!["https://app.example.com/callback".to_string()],
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    })
    .await
    .expect("client creation failed");

    let mut config = test_config();
    config.realms[0].id = realm_id.into();
    config.realms[0].protocols.oidc.logout.backchannel = true;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state =
        Arc::new(SharedState::new(config, repo.clone(), signer.clone(), json!({})).unwrap());
    (file, state)
}

async fn faulty_sessions(state: &SharedState<qid_storage::FileRepository>) -> FaultySessions {
    let repo = FaultySessions::default();
    let now = util::now_seconds();
    for (id, realm, user, revoked) in [
        ("local-a", "logout-issuer", "user", false),
        ("local-b", "logout-issuer", "user", false),
        ("already-revoked", "logout-issuer", "user", true),
        ("foreign", "other-realm", "user", false),
        ("other-user", "logout-issuer", "other-user", false),
    ] {
        repo.create_session(&Session {
            id: id.into(),
            realm_id: realm.into(),
            user_id: user.into(),
            auth_time: now,
            acr: None,
            amr: vec!["pwd".into()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 600,
            revoked,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();
        state
            .session_cache_put(id.into(), id.as_bytes().to_vec(), 60)
            .unwrap();
    }
    repo
}

fn logout_claims(state: &SharedState<qid_storage::FileRepository>) -> JwtClaims {
    let now = util::now_seconds() as usize;
    JwtClaims {
        iss: Some(state.config.realms[0].issuer.clone()),
        sub: Some("user".into()),
        aud: Some(Audience::single("par-client")),
        exp: Some(now + 300),
        nbf: Some(now),
        iat: Some(now),
        jti: Some(ulid::Ulid::new().to_string()),
        extra: HashMap::from([(
            "events".into(),
            json!({
                "http://schemas.openid.net/event/backchannel-logout": {}
            }),
        )]),
    }
}

async fn assert_session_failure(response: Response) {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert!(
        !String::from_utf8(body.to_vec())
            .unwrap()
            .contains("acknowledged")
    );
}

async fn browser_logout_with_headers(
    state: &SharedState<qid_storage::FileRepository>,
    sessions: &FaultySessions,
    headers: axum::http::HeaderMap,
) -> Response {
    logout_with_sessions(
        state,
        sessions,
        headers,
        LogoutRequest {
            id_token_hint: Some(state.signer.sign(&logout_claims(state)).unwrap()),
            client_id: Some("par-client".into()),
            post_logout_redirect_uri: None,
        },
        None,
    )
    .await
}

async fn browser_logout_with_cookie(
    state: &SharedState<qid_storage::FileRepository>,
    sessions: &FaultySessions,
    cookie: &str,
) -> Response {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    browser_logout_with_headers(state, sessions, headers).await
}

async fn browser_logout(
    state: &SharedState<qid_storage::FileRepository>,
    sessions: &FaultySessions,
    sid: &str,
) -> Response {
    let cookie = &state
        .realm("logout-issuer")
        .unwrap()
        .browser_session
        .cookie_name;
    browser_logout_with_cookie(state, sessions, &format!("{cookie}={sid}")).await
}

mod backchannel;
mod browser;
mod local;
mod retry;

struct TestFile(std::path::PathBuf);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Get,
    List,
    Revoke(&'static str),
}

#[derive(Default)]

struct FaultySessions {
    sessions: std::sync::Mutex<Vec<Session>>,
    deliveries: std::sync::Mutex<Vec<OidcLogoutDeliveryRecord>>,
    fault: std::sync::Mutex<Option<Fault>>,
    participants_changed_once: std::sync::atomic::AtomicBool,
    revocation_attempts: std::sync::atomic::AtomicUsize,
}

impl FaultySessions {
    fn check(&self, operation: Fault) -> QidResult<()> {
        if *self.fault.lock().unwrap() == Some(operation) {
            return Err(qid_core::error::QidError::Storage {
                message: "injected session repository outage".into(),
            });
        }
        Ok(())
    }

    fn revoked(&self, id: &str) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .find(|session| session.id == id)
            .unwrap()
            .revoked
    }
}
