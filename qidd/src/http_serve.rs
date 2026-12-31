//! HTTP router assembly, listener binding and serving for qidd.

use axum::{Router, routing::get};
use qid_core::config::{DeploymentProfile, QidConfig};
use qid_oauth::{
    routes as oauth_routes, signed_routes as signed_oauth_routes,
    unsigned_routes as unsigned_oauth_routes,
};
use qid_oidc::routes_with_password_attempt_limiter as oidc_routes_with_password_attempt_limiter;
use qid_proxy::{capport_routes_enabled, captive_portal_routes};
use qid_session::{
    PasswordAttemptLimiter, TotpAttemptLimiter, auth_routes_with_password_attempt_limiter,
};
use qid_storage::AnyRepository;
use std::sync::Arc;
use tokio::sync::oneshot;
use tracing::info;

use crate::http_middleware::with_http_middleware;
use crate::network_aaa::{self, stop_network_aaa_listeners};
use crate::quic_listener::{QuicListenerShutdown, start_quic_listener, stop_quic_listener};
use crate::tls;
use crate::{
    AppState, health_handler, jwks_handler, merge_optional_protocol_routes, ready_handler,
};

/// Assemble the complete HTTP router, including protocol surfaces and middleware.
pub(crate) fn build_http_app(
    config: &QidConfig,
    state: &AppState,
    http_signature_config: Option<qid_http::middleware::HttpMessageSignatureConfig>,
) -> Router<()> {
    let paths = &config.server.paths;
    let oauth_router = if let Some(sig_config) = http_signature_config {
        signed_oauth_routes::<AnyRepository>(paths, config.server.max_dcr_request_bytes)
            .route_layer(axum::middleware::from_fn_with_state(
                sig_config,
                qid_http::middleware::http_message_signatures_layer,
            ))
            .merge(unsigned_oauth_routes::<AnyRepository>(paths))
    } else {
        oauth_routes::<AnyRepository>(paths, config.server.max_dcr_request_bytes)
    };

    // One password admission limiter serves both password login paths, so
    // the session API and the OIDC authorization endpoint enforce the same
    // admission numbers. The limiter reserves in the configured shared
    // cache, so replicas sharing one Redis/Valkey cache enforce one
    // account budget and one realm budget together.
    let password_limiter = Arc::new(PasswordAttemptLimiter::with_shared_cache(Arc::clone(
        &state.shared_cache,
    )));
    // One TOTP admission limiter serves both TOTP proof paths, so enrolment
    // confirmation and primary authentication enforce the same budget.
    let totp_limiter = Arc::new(TotpAttemptLimiter::new());

    let mut app = Router::<AppState>::new()
        .route(&paths.health, get(health_handler))
        .route(&paths.ready, get(ready_handler))
        .route(&paths.jwks, get(jwks_handler))
        .merge(oidc_routes_with_password_attempt_limiter::<AnyRepository>(
            paths,
            password_limiter.clone(),
        ))
        .merge(oauth_router)
        .merge(qid_admin::admin_routes::<AnyRepository>(paths))
        .merge(auth_routes_with_password_attempt_limiter::<AnyRepository>(
            paths,
            password_limiter.clone(),
        ))
        .merge(qid_session::totp_api::totp_routes_with_attempt_limiter::<
            AnyRepository,
        >(paths, totp_limiter))
        .merge(qid_directory::directory_routes::<AnyRepository>())
        .merge(qid_risk::risk_routes::<AnyRepository>())
        .merge(qid_iga::iga_routes::<AnyRepository>());

    // CAPPORT stays off unless at least one realm enables network_aaa.capport.
    if capport_routes_enabled(config) {
        app = app.merge(captive_portal_routes::<AnyRepository>());
    }

    app = merge_optional_protocol_routes(app, config, state);

    if matches!(config.profile, DeploymentProfile::Vc) {
        app = app.merge(qid_vc::vc_routes::<AnyRepository>());
    }

    with_http_middleware(app, config, state.clone())
}

/// Bind the TCP and optional QUIC listeners. On failure, stop the already
/// started network-AAA listeners before returning the startup error.
pub(crate) async fn bind_http_listeners(
    config: &QidConfig,
    addr: &std::net::SocketAddr,
    network_aaa_listeners: Vec<network_aaa::NetworkAaaListenerHandle>,
) -> anyhow::Result<(
    tokio::net::TcpListener,
    Option<QuicListenerShutdown>,
    Vec<network_aaa::NetworkAaaListenerHandle>,
)> {
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            stop_network_aaa_listeners(network_aaa_listeners).await;
            return Err(qid_core::error::QidError::Internal {
                message: format!("failed to bind to {addr}: {e}"),
            }
            .into());
        }
    };

    let quic_listener = match start_quic_listener(config).await {
        Ok(quic_listener) => quic_listener,
        Err(error) => {
            stop_network_aaa_listeners(network_aaa_listeners).await;
            return Err(error.context("failed to start QUIC listener"));
        }
    };

    Ok((listener, quic_listener, network_aaa_listeners))
}

pub(crate) fn split_network_aaa_handles(
    handles: Vec<network_aaa::NetworkAaaListenerHandle>,
) -> (Vec<oneshot::Sender<()>>, Vec<tokio::task::JoinHandle<()>>) {
    let mut shutdown_senders = Vec::with_capacity(handles.len());
    let mut listener_tasks = Vec::with_capacity(handles.len());
    for handle in handles {
        shutdown_senders.push(handle.shutdown);
        listener_tasks.push(handle.task);
    }
    (shutdown_senders, listener_tasks)
}

/// Signal network-AAA listeners and stop the QUIC listener once the process
/// receives a shutdown signal.
pub(crate) async fn shutdown_future(
    signal: impl std::future::Future<Output = ()> + Send + 'static,
    network_aaa_shutdown_senders: Vec<oneshot::Sender<()>>,
    quic_listener: Option<QuicListenerShutdown>,
) {
    signal.await;
    for sender in network_aaa_shutdown_senders {
        let _ = sender.send(());
    }
    stop_quic_listener(quic_listener).await;
}

pub(crate) async fn serve_http(
    config: &QidConfig,
    listener: tokio::net::TcpListener,
    app: Router<()>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    if let Some(tls) = &config.server.tls {
        tls::serve_https(tls, listener, app, shutdown).await
    } else {
        info!(tls = false, "listening without TLS");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.await;
            info!("initiating graceful shutdown");
        })
        .await
        .map_err(|e| qid_core::error::QidError::Internal {
            message: format!("server error: {e}"),
        })
        .map_err(anyhow::Error::from)
    }
}
