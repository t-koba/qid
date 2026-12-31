use super::super::*;
use super::{signed_post, signed_route_config};

#[test]
fn route_body_limit_selects_first_match_and_clamps_to_global_cap() {
    let config = HttpMessageSignatureConfig {
        max_body_bytes: usize::MAX,
        route_max_body_bytes: vec![
            HttpMessageSignatureRouteBodyLimit {
                path_template: "/thing/:id".to_string(),
                max_body_bytes: 64,
            },
            HttpMessageSignatureRouteBodyLimit {
                path_template: "/thing/:id".to_string(),
                max_body_bytes: 4096,
            },
            HttpMessageSignatureRouteBodyLimit {
                path_template: "/empty".to_string(),
                max_body_bytes: 0,
            },
        ],
        ..HttpMessageSignatureConfig::default()
    };
    // First matching override wins.
    assert_eq!(effective_body_limit(&config, "/thing/123"), 64);
    // Segment counts must match; the override does not leak sideways.
    assert_eq!(
        effective_body_limit(&config, "/thing/123/extra"),
        CONTENT_DIGEST_MAX_BODY_BYTES
    );
    // A zero budget fails closed for any non-empty body.
    assert_eq!(effective_body_limit(&config, "/empty"), 0);
    // Overrides above the global buffering cap clamp to the cap.
    let uncapped = HttpMessageSignatureConfig {
        route_max_body_bytes: vec![HttpMessageSignatureRouteBodyLimit {
            path_template: "/big".to_string(),
            max_body_bytes: usize::MAX,
        }],
        ..HttpMessageSignatureConfig::default()
    };
    assert_eq!(
        effective_body_limit(&uncapped, "/big"),
        CONTENT_DIGEST_MAX_BODY_BYTES
    );
    assert_eq!(
        effective_body_limit(&uncapped, "/other"),
        CONTENT_DIGEST_MAX_BODY_BYTES
    );
}
#[tokio::test]
async fn signed_ingress_route_body_limit_returns_413_before_handler() {
    use axum::Router;
    use axum::routing::post;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tower::ServiceExt;

    let thing_reached = Arc::new(AtomicBool::new(false));
    let other_reached = Arc::new(AtomicBool::new(false));
    let thing_flag = thing_reached.clone();
    let other_flag = other_reached.clone();
    let app = Router::new()
        .route(
            "/thing/:id",
            post(move || {
                let flag = thing_flag.clone();
                async move {
                    flag.store(true, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .route(
            "/other",
            post(move || {
                let flag = other_flag.clone();
                async move {
                    flag.store(true, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            signed_route_config(),
            http_message_signatures_layer,
        ));

    // Over budget with a declared Content-Length fails fast with 413.
    let over = vec![b'x'; 128];
    let response = app
        .clone()
        .oneshot(signed_post(
            "http://example.com/thing/123",
            over.clone(),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        !thing_reached.load(Ordering::SeqCst),
        "over-budget body must not reach the handler"
    );

    // Over budget without a declared length is capped while streaming.
    let response = app
        .clone()
        .oneshot(signed_post(
            "http://example.com/thing/123",
            over.clone(),
            false,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        !thing_reached.load(Ordering::SeqCst),
        "chunked over-budget body must not reach the handler"
    );

    // Within budget a correctly signed body still reaches the handler.
    let within = vec![b'y'; 32];
    let response = app
        .clone()
        .oneshot(signed_post("http://example.com/thing/123", within, true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        thing_reached.load(Ordering::SeqCst),
        "within-budget body must reach the handler"
    );

    // The same body size on a route without an override still reaches
    // its handler, preserving every other endpoint.
    let response = app
        .oneshot(signed_post("http://example.com/other", over, true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        other_reached.load(Ordering::SeqCst),
        "non-override routes keep the previous budget"
    );
}
#[tokio::test]
async fn production_signed_assembly_stops_first_read_at_dcr_budget() {
    // The production daemon builds its signed-ingress layer through
    // `for_server_config`; exercise exactly that assembly with a
    // frame-counting body (no declared length, far more bytes than
    // the DCR budget) and prove the first reader stops at the route
    // budget instead of buffering the offered stream.
    use axum::Router;
    use axum::routing::post;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tower::ServiceExt;

    const FRAME: usize = 8192;
    const BUDGET: usize = 10_000;
    let server = qid_core::config::ServerConfig {
        listen: "127.0.0.1:0".to_string(),
        public_base_url: "https://id.example.com".to_string(),
        tls: None,
        notification: None,
        http_message_signatures: qid_core::config::HttpMessageSignaturesConfig::default(),
        cors: CorsConfig::default(),
        paths: ServerPaths::default(),
        hsts: Default::default(),
        quic: Default::default(),
        max_dcr_request_bytes: BUDGET,
        dcr_registration_access_token_ttl_seconds:
            qid_core::config::DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
        device_verification_user_code_rate_limit: Default::default(),
        trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
    };
    let assembly = HttpMessageSignatureConfig::for_server_config(&server).unwrap();
    assert_eq!(assembly.max_body_bytes, CONTENT_DIGEST_MAX_BODY_BYTES);
    assert_eq!(assembly.route_max_body_bytes.len(), 2);
    assert!(
        assembly
            .route_max_body_bytes
            .iter()
            .all(|entry| entry.max_body_bytes == BUDGET),
        "both DCR routes carry the configured request-byte budget"
    );
    assert!(assembly.require_content_digest);

    let reached = Arc::new(AtomicBool::new(false));
    let reached_flag = reached.clone();
    let dcr_path = server.paths.dynamic_client_registration.clone();
    let app = Router::new()
        .route(
            &dcr_path,
            post(move || {
                let flag = reached_flag.clone();
                async move {
                    flag.store(true, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            assembly,
            http_message_signatures_layer,
        ));

    let yielded = Arc::new(AtomicUsize::new(0));
    let yielded_counter = yielded.clone();
    let stream = futures_util::stream::unfold(
        (yielded_counter.clone(), 0usize),
        |(counter, produced)| async move {
            // Offer 64 frames (512 KiB) unless the reader stops first.
            const MAX_FRAMES: usize = 64;
            if produced >= MAX_FRAMES {
                return None;
            }
            counter.fetch_add(FRAME, Ordering::SeqCst);
            Some((
                Ok::<Vec<u8>, std::io::Error>(vec![b'x'; FRAME]),
                (counter, produced + 1),
            ))
        },
    );
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("http://example.com{dcr_path}"))
        .header("signature-input", "sig1=(\"@method\")")
        .header("signature", "sig1=:aGk=:")
        .body(axum::body::Body::from_stream(stream))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        !reached.load(Ordering::SeqCst),
        "over-budget stream must not reach the handler"
    );
    let drawn = yielded.load(Ordering::SeqCst);
    assert!(
        drawn > 0 && drawn <= BUDGET + FRAME,
        "first read must stop at the route budget (drawn {drawn} bytes, budget {BUDGET}, frame {FRAME})"
    );
}
