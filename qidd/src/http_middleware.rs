//! HTTP middleware stack shared by every qidd listener.

use axum::{
    Router,
    extract::{ConnectInfo, MatchedPath, State},
    http::{Method, header},
    middleware,
    response::{IntoResponse, Response},
};
use qid_core::{
    config::{QidConfig, effective_hsts_config, public_url_scheme},
    error::QidError,
};
use qid_http::{
    middleware::request_id_layer,
    ratelimit::{RateLimitConfig, RateLimiter},
};
use std::{net::SocketAddr, sync::Arc, time::Instant};

use crate::AppState;
use crate::tls;

#[derive(Clone)]
struct DeviceVerificationRateLimitState {
    path: String,
    limiter: Arc<RateLimiter>,
}

fn no_store(response: &mut Response) {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
}

async fn device_verification_user_code_rate_limit_layer(
    State(state): State<DeviceVerificationRateLimitState>,
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let is_lookup = request.uri().path() == state.path
        && (request.method() == Method::GET || request.method() == Method::HEAD)
        && request.uri().query().is_some_and(|query| {
            url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "user_code")
        });
    if !is_lookup {
        return next.run(request).await;
    }

    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        let mut response = qid_http::error_response(QidError::PublicInternal {
            message: "device verification is unavailable".to_string(),
        });
        no_store(&mut response);
        return response;
    };
    let peer_ip = peer.ip().to_string();
    if !state.limiter.check(None, Some(&peer_ip), None, None, None) {
        let mut response = qid_http::error_response(QidError::TooManyRequests {
            message: "device verification rate limit exceeded".to_string(),
        });
        no_store(&mut response);
        return response;
    }

    next.run(request).await
}

pub(crate) async fn http_metrics_layer(
    req: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> impl IntoResponse {
    let method = req.method().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let start = Instant::now();
    metrics::counter!("qid_http_requests_total", "method" => method.clone(), "route" => route.clone())
        .increment(1);
    let response = next.run(req).await;
    metrics::histogram!("qid_http_request_duration_seconds", "method" => method, "route" => route)
        .record(start.elapsed().as_secs_f64());
    response
}

pub(crate) async fn native_mtls_boundary_layer(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let thumbprint = request
        .extensions()
        .get::<tls::NativeTlsPeer>()
        .map(|peer| peer.leaf_x5t_s256.clone());
    if let Err(error) = qid_oauth::mtls::bind_native_mtls_headers(
        request.headers_mut(),
        &state,
        thumbprint.as_deref(),
    ) {
        return qid_http::error_response(error);
    }
    next.run(request).await
}

pub(crate) fn with_http_middleware(
    app: Router<AppState>,
    config: &QidConfig,
    state: AppState,
) -> Router<()> {
    let policy = &config.server.device_verification_user_code_rate_limit;
    let device_verification_limiter = DeviceVerificationRateLimitState {
        path: config.server.paths.device_verification.clone(),
        limiter: Arc::new(RateLimiter::new(RateLimitConfig {
            max_per_ip: policy.max_attempts_per_ip,
            window_seconds: policy.window_seconds,
            ..RateLimitConfig::default()
        })),
    };

    let app = app.layer(axum::middleware::from_fn_with_state(
        device_verification_limiter,
        device_verification_user_code_rate_limit_layer,
    ));

    app.layer(axum::middleware::from_fn(http_metrics_layer))
        .layer(axum::middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(
                config.server.paths.clone(),
                public_url_scheme(&config.server.public_base_url),
                config
                    .realms
                    .iter()
                    .map(|realm| realm.sessions.browser.cookie_name.clone()),
            ),
            qid_http::csrf_protection_layer,
        ))
        .layer(axum::middleware::from_fn(qid_http::csp_headers_layer))
        .layer(axum::middleware::from_fn(
            qid_http::zero_rtt_rejection_layer,
        ))
        .layer(axum::middleware::from_fn_with_state(
            effective_hsts_config(&config.server.hsts, &config.server.public_base_url),
            qid_http::hsts_layer,
        ))
        .layer(axum::middleware::from_fn(
            qid_http::security_headers_middleware,
        ))
        .layer(qid_http::cors_layer(&config.server.cors))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            native_mtls_boundary_layer,
        ))
        // Outermost: even layers that reject before reaching the handler must
        // carry the request ID on their response.
        .layer(axum::middleware::from_fn(request_id_layer))
        .with_state(state)
}

#[cfg(test)]
mod device_verification_rate_limit_tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get};
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    fn request(uri: &str, peer: Option<SocketAddr>, forwarded_for: &str) -> Request<Body> {
        let mut request = Request::builder()
            .uri(uri)
            .header("x-forwarded-for", forwarded_for)
            .body(Body::empty())
            .expect("request");
        if let Some(peer) = peer {
            request.extensions_mut().insert(ConnectInfo(peer));
        }
        request
    }

    fn peer(last_octet: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)), port)
    }

    #[tokio::test]
    async fn code_lookups_are_limited_by_tcp_peer_not_forwarded_headers() {
        let limiter = DeviceVerificationRateLimitState {
            path: "/oauth2/device".to_string(),
            limiter: Arc::new(RateLimiter::new(RateLimitConfig {
                max_per_ip: 2,
                window_seconds: 300,
                ..RateLimitConfig::default()
            })),
        };
        let app = Router::new()
            .route("/oauth2/device", get(|| async { "verification" }))
            .layer(middleware::from_fn_with_state(
                limiter,
                device_verification_user_code_rate_limit_layer,
            ));

        // The blank entry form has no code lookup and does not need peer metadata.
        assert_eq!(
            app.clone()
                .oneshot(request("/oauth2/device", None, "198.51.100.90"))
                .await
                .expect("blank form response")
                .status(),
            axum::http::StatusCode::OK
        );

        // Encoded parameter names are recognized; source ports and untrusted
        // forwarding headers cannot multiply the per-peer attempt budget.
        let first = app
            .clone()
            .oneshot(request(
                "/oauth2/device?%75ser_code=invalid",
                Some(peer(10, 1000)),
                "198.51.100.10",
            ))
            .await
            .expect("first lookup response");
        assert_eq!(first.status(), axum::http::StatusCode::OK);
        let mut head = request(
            "/oauth2/device?user_code=invalid",
            Some(peer(10, 2000)),
            "198.51.100.11",
        );
        *head.method_mut() = Method::HEAD;
        let second = app
            .clone()
            .oneshot(head)
            .await
            .expect("second lookup response");
        assert_eq!(second.status(), axum::http::StatusCode::OK);

        let third = app
            .clone()
            .oneshot(request(
                "/oauth2/device?user_code=another",
                Some(peer(10, 3000)),
                "203.0.113.5",
            ))
            .await
            .expect("limited lookup response");
        assert_eq!(third.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(third.headers()[header::CACHE_CONTROL], "no-store");

        let other_peer = app
            .clone()
            .oneshot(request(
                "/oauth2/device?user_code=invalid",
                Some(peer(11, 1000)),
                "198.51.100.10",
            ))
            .await
            .expect("other peer response");
        assert_eq!(other_peer.status(), axum::http::StatusCode::OK);

        let missing_peer = app
            .oneshot(request(
                "/oauth2/device?user_code=invalid",
                None,
                "192.0.2.1",
            ))
            .await
            .expect("missing peer response");
        assert_eq!(
            missing_peer.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(missing_peer.headers()[header::CACHE_CONTROL], "no-store");
    }
}
