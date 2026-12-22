use super::*;
use crate::test_support::callback_headers;
use axum::{
    Router,
    extract::State as AxumState,
    http::{HeaderMap, HeaderValue, header},
    routing::{any, get, post},
};
use http_body_util::BodyExt;
use qid_core::tenant::RealmId;
use serde_json::Value;

use super::super::transaction::test_support as tx_test;

mod id_token;
mod issuer_selection;
mod remote_jwks;
mod response_limits;
mod transaction;

fn redirect_response(status: StatusCode, location: String) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(&location).expect("redirect location"),
    );
    (status, headers)
}

async fn record_redirect_target(
    AxumState(hits): AxumState<Arc<std::sync::atomic::AtomicUsize>>,
) -> axum::Json<Value> {
    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    axum::Json(serde_json::json!({
        "access_token": "redirected-token",
        "sub": "redirected-subject"
    }))
}

async fn oversized_json_stub(
    path: &str,
    padding_len: usize,
) -> (String, tokio::task::JoinHandle<()>) {
    let body = serde_json::json!({
        "access_token": "stub-access-token",
        "sub": "user-123",
        "padding": "p".repeat(padding_len),
    });
    let route = path.to_string();
    let app = if route == "/token" {
        Router::new().route(
            "/token",
            post(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        )
    } else {
        Router::new().route(
            "/userinfo",
            get(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("oversized stub listener");
    let address = listener.local_addr().expect("oversized stub address");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), task)
}

async fn chunked_stub(chunks: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("chunked stub listener");
    let address = listener.local_addr().expect("chunked stub address");
    let task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut request = vec![0u8; 8192];
        let _ = socket.read(&mut request).await;
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
            )
            .await;
        for chunk in chunks {
            let header = format!("{:X}\r\n", chunk.len());
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&chunk).await;
            let _ = socket.write_all(b"\r\n").await;
        }
        let _ = socket.write_all(b"0\r\n\r\n").await;
    });
    (format!("http://{address}"), task)
}

fn set_provider_kinds(fixture: &mut tx_test::Fixture, kinds: &[&str]) {
    let state = Arc::get_mut(&mut fixture.state).expect("fixture state is unique");
    let providers = &mut state.config.realms[0]
        .protocols
        .federation
        .inbound_providers;
    assert_eq!(providers.len(), kinds.len());
    for (provider, kind) in providers.iter_mut().zip(kinds) {
        provider.kind = (*kind).to_string();
    }
}

async fn callback(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    proof: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    callback_with_iss(state, proof, cookie, None).await
}

async fn callback_with_iss(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
) -> (StatusCode, Value) {
    let response = oidc_inbound_callback(
        State(state.clone()),
        Path("test".to_string()),
        Query(OidcCallbackQuery {
            code: "provider-code".to_string(),
            state: proof.map(str::to_string),
            iss: issuer.map(str::to_string),
        }),
        callback_headers(cookie),
    )
    .await;
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn routed_callback(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    path: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
) -> (StatusCode, Value) {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let mut uri = format!("/federation/test{path}?code=provider-code");
    if let Some(proof) = proof {
        uri.push_str(&format!("&state={}", urlencoding::encode(proof)));
    }
    if let Some(issuer) = issuer {
        uri.push_str(&format!("&iss={}", urlencoding::encode(issuer)));
    }
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let app =
        super::super::federation_routes::<qid_storage::FileRepository>().with_state(state.clone());
    let response = app
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("route response");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}
