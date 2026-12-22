use super::*;

type CapturedCalls = Arc<std::sync::Mutex<Vec<(String, String)>>>;

async fn wait_for_callback_count(expected: usize, count: impl Fn() -> usize) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while count() < expected {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background callback delivery should complete");
}

async fn create_logout_participation(
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
    client_id: &str,
    pairwise_subject: Option<&str>,
) {
    let session = state
        .repo
        .get_session(session_id)
        .await
        .unwrap()
        .expect("logout test session exists");
    let client = state
        .repo
        .get_client_by_client_id(&session.realm_id.clone().into(), client_id)
        .await
        .unwrap()
        .expect("logout test client exists");
    let issued_at = util::now_seconds();
    state
        .repo
        .create_token_family(&TokenFamily {
            userinfo_verified_claims: None,
            id: format!("logout-family-{session_id}-{}", client.id),
            user_id: session.user_id,
            client_id: client.client_id,
            client_registration_id: Some(client.id),
            realm_id: session.realm_id,
            current_refresh_hash: format!("logout-refresh-{session_id}-{client_id}"),
            scopes: vec!["openid".into()],
            auth_time: Some(session.auth_time),
            acr: session.acr,
            amr: session.amr,
            audience: vec![client_id.into()],
            resource: Vec::new(),
            authorization_details: None,
            sender_constraint: None,
            issued_at,
            refresh_expires_at: Some(issued_at + 3_600),
            session_id: Some(session_id.into()),
            pairwise_subject: pairwise_subject.map(str::to_owned),
            revoked: false,
        })
        .await
        .unwrap();
}

async fn create_participating_session(
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
    client_id: &str,
) {
    create_browser_session(state, session_id).await;
    create_logout_participation(state, session_id, client_id, None).await;
}

async fn par_client(state: &Arc<SharedState<SqlRepository>>) -> Client {
    state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap()
}

fn session_cookie(
    state: &Arc<SharedState<SqlRepository>>,
    realm_id: &str,
    session_id: &str,
) -> String {
    format!(
        "{}={session_id}",
        state.realm(realm_id).unwrap().browser_session.cookie_name
    )
}

fn logout_body(client_id: &str) -> String {
    format!(
        "client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
    )
}

async fn response_html(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn captured_count(calls: &CapturedCalls) -> usize {
    calls.lock().unwrap().len()
}

/// Serve any POST on an ephemeral port, recording its path and body.
async fn spawn_capture_server() -> (String, CapturedCalls, tokio::task::JoinHandle<()>) {
    let calls: CapturedCalls = Arc::default();
    let sink = calls.clone();
    let app = Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let sink = sink.clone();
        async move {
            sink.lock().unwrap().push((uri.path().to_owned(), body));
            StatusCode::NO_CONTENT
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, calls, server)
}

fn cache_session(state: &Arc<SharedState<SqlRepository>>, session: &Session) -> Vec<u8> {
    let cache = qid_session::browser::session_cache_put(session, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(session.id.clone(), cache.value.clone(), cache.ttl_seconds)
        .unwrap();
    cache.value
}

async fn assert_session_unchanged(state: &Arc<SharedState<SqlRepository>>, expected: &Session) {
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&expected.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

pub(super) async fn post_logout_for_worker(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
) {
    create_participating_session(state, session_id, "par-client").await;
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &session_cookie(state, "test", session_id),
        &logout_body("par-client"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
}

pub(super) async fn run_worker_and_assert_no_delivery(
    state: &Arc<SharedState<SqlRepository>>,
    worker_state: Arc<SharedState<SqlRepository>>,
    calls: &CapturedCalls,
) {
    let worker = qid_oidc::start_logout_delivery_worker(worker_state).unwrap();
    // Give the worker time to pick up and reject the queued delivery.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    assert_eq!(captured_count(calls), 0);
    let now = util::now_seconds();
    assert!(
        state
            .repo
            .claim_oidc_logout_deliveries(now, now + 15, 1)
            .await
            .unwrap()
            .is_empty()
    );
}

pub(super) async fn assert_worker_skips_delivery(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
    worker_state: Arc<SharedState<SqlRepository>>,
    calls: &CapturedCalls,
) {
    post_logout_for_worker(app, state, session_id).await;
    run_worker_and_assert_no_delivery(state, worker_state, calls).await;
}

mod completion;
mod frontchannel;
mod worker;
