use anyhow::{Context, bail};
use axum::{
    Json, Router,
    extract::{MatchedPath, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use clap::Parser;
use qid_core::config::{
    DeploymentProfile, QidConfig, RadiusTlsProfile, StaticClientConfig, effective_hsts_config,
    public_url_scheme,
};
use qid_core::jwt::Signer;
use qid_core::models::{Client, PolicyBundle};
use qid_core::state::{SharedState, WorkloadCaMaterial};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::{MemoryCache, QidError, QidResult, SharedCache};
use qid_crypto::jwk::{generate_eddsa, generate_es256};
use qid_crypto::{
    KeyProtector, Keyring, PassphraseProtector, parse_encrypted_key, serialize_encrypted_key,
};
use qid_diagnostics::{CheckItem, CheckStatus, build_check_report, check_storage_saas_with_repo};
use qid_http::middleware::request_id_layer;
use qid_oauth::{
    routes as oauth_routes, signed_routes as signed_oauth_routes,
    unsigned_routes as unsigned_oauth_routes,
};
use qid_oidc::routes_with_password_attempt_limiter as oidc_routes_with_password_attempt_limiter;
use qid_policy::NativePolicyEngine;
use qid_proxy::{
    capport_routes_enabled, captive_portal_routes, issue_assertion, pep_decision_routes,
};
use qid_session::{
    PasswordAttemptLimiter, TotpAttemptLimiter, auth_routes_with_password_attempt_limiter,
};
use qid_storage::prelude::*;
use qid_storage::{AnyRepository, FileFlushMode};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use zeroize::{Zeroize, Zeroizing};

mod radius_eap_tls;
mod radius_eap_tls_policy;
mod tacacs;
mod tls;
mod workload_ca;
#[cfg(test)]
mod workload_ca_tests;

#[cfg(test)]
mod tenant_binding_tests;

type AppState = Arc<SharedState<AnyRepository>>;

struct PrefixedSharedCache {
    prefix: String,
    inner: Arc<dyn SharedCache>,
}

impl PrefixedSharedCache {
    fn new(prefix: &str, inner: Arc<dyn SharedCache>) -> Self {
        Self {
            prefix: prefix.trim_matches(':').to_string(),
            inner,
        }
    }

    fn key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}:{key}", self.prefix)
        }
    }
}

impl SharedCache for PrefixedSharedCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(&self.key(key))
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(&self.key(key), value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.inner.set_if_absent(&self.key(key), value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(&self.key(key));
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(&self.key(key))
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        self.inner.take_and_replace_if_matches(
            &self.key(take_key),
            &self.key(match_key),
            expected_match_value,
            replacement_value,
            replacement_ttl_seconds,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: qid_core::Ulid,
        second_candidate: qid_core::Ulid,
    ) -> QidResult<Option<qid_core::CounterPairWindows>> {
        self.inner.reserve_counter_pair(
            &self.key(first_key),
            first_max,
            &self.key(second_key),
            second_max,
            window_seconds,
            first_candidate,
            second_candidate,
        )
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: qid_core::Ulid,
        second_key: &str,
        second_generation: qid_core::Ulid,
        window_seconds: u64,
    ) -> QidResult<()> {
        self.inner.release_counter_pair(
            &self.key(first_key),
            first_generation,
            &self.key(second_key),
            second_generation,
            window_seconds,
        )
    }
}

#[derive(Parser)]
#[command(name = "qidd")]
#[command(about = "qid identity daemon")]
struct Args {
    /// Path to qid configuration file. May be repeated; later files override earlier files.
    #[arg(short, long, default_value = "/etc/qid/qid.yaml")]
    config: Vec<PathBuf>,
}

async fn http_metrics_layer(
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

async fn native_mtls_boundary_layer(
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

fn with_http_middleware(app: Router<AppState>, config: &QidConfig, state: AppState) -> Router<()> {
    app.layer(axum::middleware::from_fn(http_metrics_layer))
        .layer(axum::middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(
                config.server.paths.clone(),
                public_url_scheme(&config.server.public_base_url),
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

fn log_and_reject_diagnostic_checks(checks: &[CheckItem], phase: &str) -> anyhow::Result<()> {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    for check in checks {
        match check.status {
            CheckStatus::Error => {
                errors += 1;
                error!(
                    phase,
                    diagnostic = %check.name,
                    message = %check.message,
                    "configuration diagnostic error"
                );
            }
            CheckStatus::Warning => {
                warnings += 1;
                warn!(
                    phase,
                    diagnostic = %check.name,
                    message = %check.message,
                    "configuration diagnostic warning"
                );
            }
            CheckStatus::Ok | CheckStatus::NotApplicable => {}
        }
    }
    if errors > 0 {
        bail!(
            "configuration diagnostics failed during {phase}: {errors} error(s), {warnings} warning(s)"
        );
    }
    Ok(())
}

/// Intrinsic bound on waiting for straggler blocking tasks at exit.
///
/// After `block_on` returns, `shutdown_timeout` bounds how long runtime teardown
/// waits for blocking threads before the process exits and abandons them. It
/// covers only runtime teardown, never request handling.
const RUNTIME_SHUTDOWN_TIMEOUT_SECS: u64 = 5;

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let args = Args::parse();
        tls::startup_guard()?;

        let config = QidConfig::from_files(&args.config).context("failed to load config")?;
        // Tonic uses the process default. Select the same provider as native TLS;
        // dependency feature unification can otherwise enable both ring and AWS-LC.
        #[cfg(feature = "otel-otlp")]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let logging = qid_observability::init_logging(&config.observability).await?;
        let result = run(&args, config).await;
        // Also flush on startup/serve errors, before the Tokio runtime is shut down.
        let shutdown_result = logging.shutdown().await;
        result.and(shutdown_result)
    });
    runtime.shutdown_timeout(Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS));
    result
}

async fn run(args: &Args, config: QidConfig) -> anyhow::Result<()> {
    let primary_config_path = args
        .config
        .last()
        .context("at least one config path is required")?;
    let plan = qid_core::plan::RuntimePlan::from_config(&config)
        .context("runtime plan validation failed")?;
    let diagnostics = build_check_report(&config, &plan, primary_config_path);
    log_and_reject_diagnostic_checks(&diagnostics.checks, "preflight")?;

    let password_contexts = qid_crypto::resolve_password_contexts(&config)?;

    // Start Prometheus metrics exporter if configured.
    if let Err(e) = qid_observability::metrics::init_metrics(&config.observability.metrics.listen) {
        tracing::warn!(error = %e, "failed to start metrics exporter");
    }

    // Initialize storage.
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("sqlite:qid.db")
        .context("failed to resolve storage URL")?;
    warn_when_file_storage_uses_distributed_cache(&config, &storage_url);
    let repo = Arc::new(
        AnyRepository::connect_with_file_flush_mode(&storage_url, file_flush_mode(&config)?)
            .await
            .context("failed to connect to storage")?,
    );
    seed_configured_realms_and_clients(&repo, &config, primary_config_path)
        .await
        .context("failed to seed configured realms and clients")?;
    let storage_diagnostics = match check_storage_saas_with_repo(&config, repo.as_ref()).await {
        Ok(checks) => checks,
        Err(message) => vec![CheckItem {
            name: "storage.saas".to_string(),
            status: CheckStatus::Error,
            message,
        }],
    };
    log_and_reject_diagnostic_checks(&storage_diagnostics, "storage")?;

    // Initialize signing key.
    let state_dir = state_dir(primary_config_path);
    let signing_material = initialize_signing_material(&config, &state_dir)
        .context("failed to initialize signing key")?;

    // Build shared state.
    let mut shared_state = SharedState::new_with_pep_assertion_signers(
        config.clone(),
        repo.clone(),
        signing_material.signer.clone(),
        signing_material.pep_assertion_signers,
        signing_material.jwks,
    )?;
    shared_state.vc_issuer_signers = signing_material.vc_issuer_signers;
    shared_state.vc_verifier_signers = signing_material.vc_verifier_signers;
    shared_state.password_credentials = password_contexts;
    shared_state = shared_state.with_shared_cache(
        build_shared_cache(&config).context("failed to initialize shared cache")?,
    );
    shared_state.workload_cas = signing_material.workload_cas;
    if let Some(transport) =
        compose_notification_transport(&config).context("invalid server.notification")?
    {
        shared_state = shared_state.with_notification_transport(transport);
    }
    let state: AppState = Arc::new(shared_state);

    let signal = shutdown_signal().context("failed to install shutdown signal handler")?;
    let network_aaa_shutdown = start_network_aaa_listeners(&config, repo.clone())
        .await
        .context("failed to start network-aaa listeners")?;

    info!(listen = %state.plan.listen, "starting qidd");

    // Load a default policy engine if none is configured.
    let _policy_engine = NativePolicyEngine::new();

    let paths = &config.server.paths;
    let oauth_router = if config.server.http_message_signatures.enabled {
        let sig_config =
            qid_http::middleware::HttpMessageSignatureConfig::for_server_config(&config.server)?;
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
    if capport_routes_enabled(&config) {
        app = app.merge(captive_portal_routes::<AnyRepository>(paths));
    }

    app = merge_optional_protocol_routes(app, &config, &state);

    if matches!(config.profile, DeploymentProfile::Vc) {
        app = app.merge(qid_vc::vc_routes::<AnyRepository>());
    }

    let app = with_http_middleware(app, &config, state.clone());

    let addr: std::net::SocketAddr =
        state
            .plan
            .listen
            .parse()
            .map_err(|e| qid_core::error::QidError::Config {
                message: format!("invalid listen address {}: {e}", state.plan.listen),
            })?;
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| {
        qid_core::error::QidError::Internal {
            message: format!("failed to bind to {addr}: {e}"),
        }
    })?;

    let quic_listener = start_quic_listener(&config)
        .await
        .context("failed to start QUIC listener")?;

    let shutdown = async move {
        signal.await;
        for sender in network_aaa_shutdown {
            let _ = sender.send(());
        }
        stop_quic_listener(quic_listener).await;
    };

    if let Some(tls) = &config.server.tls {
        tls::serve_https(tls, listener, app, shutdown).await?;
    } else {
        info!(tls = false, "listening without TLS");
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown.await;
                info!("initiating graceful shutdown");
            })
            .await
            .map_err(|e| qid_core::error::QidError::Internal {
                message: format!("server error: {e}"),
            })?;
    }

    repo.flush()
        .await
        .context("failed to flush storage during shutdown")?;

    Ok(())
}

fn build_shared_cache(config: &QidConfig) -> anyhow::Result<Arc<dyn SharedCache>> {
    let cache_config = &config.ops.cache;
    let inner: Arc<dyn SharedCache> = match cache_config.kind.as_str() {
        "disabled" => Arc::new(MemoryCache::new()),
        "redis" | "valkey" => {
            let endpoint = cache_config
                .endpoints
                .first()
                .context("ops.cache endpoints must not be empty")?;
            Arc::new(
                qid_core::redis_cache::RedisCache::new(endpoint).with_context(|| {
                    format!("failed to connect shared cache endpoint {endpoint}")
                })?,
            )
        }
        other => bail!("unsupported ops.cache.kind: {other}"),
    };
    Ok(Arc::new(PrefixedSharedCache::new(
        &cache_config.key_prefix,
        inner,
    )))
}

fn file_flush_mode(config: &QidConfig) -> anyhow::Result<FileFlushMode> {
    match config.storage.file.flush_interval_ms()? {
        Some(interval_ms) => Ok(FileFlushMode::Interval(std::time::Duration::from_millis(
            interval_ms,
        ))),
        None => Ok(FileFlushMode::Immediate),
    }
}

fn warn_when_file_storage_uses_distributed_cache(config: &QidConfig, storage_url: &str) {
    if !file_storage_uses_distributed_cache(config, storage_url) {
        return;
    }
    let cache_kind = config.ops.cache.kind.as_str();
    let storage_type = config.storage.primary.r#type.as_str();
    tracing::warn!(
        storage_type,
        cache_kind,
        "file storage with distributed cache is not multi-process safe; use SQL storage for multi-instance deployments"
    );
}

fn file_storage_uses_distributed_cache(config: &QidConfig, storage_url: &str) -> bool {
    let cache_kind = config.ops.cache.kind.as_str();
    if !matches!(cache_kind, "redis" | "valkey") {
        return false;
    }
    let storage_type = config.storage.primary.r#type.as_str();
    storage_type == "file"
        || (!storage_url.starts_with("sqlite:") && !storage_url.starts_with("postgres:"))
}

fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    #[cfg(unix)]
    let mut sigterm_stream =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT (Ctrl+C), shutting down");
            }
            _ = sigterm_stream.recv() => {
                info!("received SIGTERM, shutting down");
            }
        }
        #[cfg(not(unix))]
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("received interrupt signal, shutting down");
        }
    })
}

/// Shutdown handle for the opt-in QUIC listener.
#[derive(Debug)]
struct QuicListenerShutdown {
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<QidResult<()>>,
}

/// Start the opt-in QUIC listener after config validation (fail-closed).
///
/// Without the `quic` feature an enabled `server.quic` is a startup error,
/// never a silent no-op. With the feature, TLS/socket setup binds
/// synchronously so startup reports failures, and the serve task is stopped
/// (not detached) during shutdown.
#[cfg(not(feature = "quic"))]
async fn start_quic_listener(config: &QidConfig) -> anyhow::Result<Option<QuicListenerShutdown>> {
    if config.server.quic.enabled {
        bail!("server.quic is enabled but qidd was built without the `quic` feature");
    }
    Ok(None)
}

/// Start the opt-in QUIC listener after config validation (fail-closed).
#[cfg(feature = "quic")]
async fn start_quic_listener(config: &QidConfig) -> anyhow::Result<Option<QuicListenerShutdown>> {
    if !config.server.quic.enabled {
        return Ok(None);
    }
    let quic = &config.server.quic;
    let certificate_path = quic.certificate_path.as_deref().unwrap_or_default();
    let private_key_path = quic.private_key_path.as_deref().unwrap_or_default();
    let certificate_der = tokio::fs::read(certificate_path).await.with_context(|| {
        format!("failed to read server.quic.certificate_path: {certificate_path}")
    })?;
    let private_key_der = tokio::fs::read(private_key_path).await.with_context(|| {
        format!("failed to read server.quic.private_key_path: {private_key_path}")
    })?;
    let listener = qid_network::quic::QuicListener::new(qid_network::quic::QuicListenerConfig {
        bind_address: quic.bind.clone(),
        certificate_der,
        private_key_der,
        max_concurrent_bidi_streams: quic.max_bidi_streams,
    });
    let bound = listener
        .bind()
        .map_err(|error| anyhow::anyhow!("failed to bind QUIC listener: {}", error.message()))?;
    info!(bind = %quic.bind, "starting QUIC listener");
    let (shutdown, receiver) = oneshot::channel();
    let task = tokio::spawn(async move { bound.serve_with_shutdown(receiver).await });
    Ok(Some(QuicListenerShutdown { shutdown, task }))
}

async fn stop_quic_listener(handle: Option<QuicListenerShutdown>) {
    let Some(handle) = handle else {
        return;
    };
    let _ = handle.shutdown.send(());
    match handle.task.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(error = %error.message(), "QUIC listener stopped with error"),
        Err(error) => warn!(%error, "QUIC listener task failed"),
    }
}

async fn start_network_aaa_listeners(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
) -> anyhow::Result<Vec<oneshot::Sender<()>>> {
    if !matches!(config.profile, DeploymentProfile::NetworkAaa) {
        return Ok(Vec::new());
    }

    let mut shutdown_senders = Vec::new();
    for realm in &config.realms {
        let network_aaa = &realm.protocols.network_aaa;
        let sink: Arc<dyn qid_network::AccountingLineSink> =
            Arc::new(qid_network::StdoutAccountingLineSink::stdout_with(
                usize::try_from(network_aaa.accounting_sink_queue_capacity).map_err(|_| {
                    anyhow::anyhow!(
                        "accounting_sink_queue_capacity for realm {} must fit in usize on this platform",
                        realm.id
                    )
                })?,
                std::time::Duration::from_secs(network_aaa.accounting_sink_record_timeout_seconds),
            ));
        if !(network_aaa.radius || network_aaa.radius_tls) {
            anyhow::bail!(
                "profile network-aaa requires an authentication transport for realm {}",
                realm.id
            );
        }
        let shared_secret = || {
            network_aaa
                .shared_secret
                .as_deref()
                .map(|secret| secret.as_bytes().to_vec())
                .context("network-aaa shared_secret is required for legacy RADIUS")
        };
        let authorizer = build_radius_authorizer(repo.clone(), &realm.id, network_aaa.eap_tls)
            .await
            .with_context(|| format!("failed to build RADIUS authorizer for realm {}", realm.id))?;
        let eap_tls = radius_eap_tls::RadiusEapTls::new(realm).with_context(|| {
            format!("failed to configure RADIUS EAP-TLS for realm {}", realm.id)
        })?;

        let (radsec_eap_tx, radsec_eap_rx) = if network_aaa.radius_tls && eap_tls.is_some() {
            // One pending handoff; additional TLS requests wait in their connection task.
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let auth_socket = if network_aaa.radius {
            let secret = shared_secret()?;
            let auth_bind = parse_network_bind(
                network_aaa.radius_authentication_bind.as_deref(),
                "radius_authentication_bind",
                &realm.id,
            )?;
            let socket = tokio::net::UdpSocket::bind(auth_bind)
                .await
                .with_context(|| {
                    format!(
                        "failed to bind RADIUS authentication listener for realm {}",
                        realm.id
                    )
                })?;
            info!(realm = %realm.id, bind = %auth_bind, "starting RADIUS authentication listener");
            Some((socket, secret))
        } else {
            None
        };
        if eap_tls.is_some() || auth_socket.is_some() {
            let (auth_tx, auth_rx) = oneshot::channel();
            shutdown_senders.push(auth_tx);
            let auth_realm = realm.id.clone();
            let auth_repo = repo.clone();
            let auth_authorizer = authorizer.clone();
            let auth_cache_config = network_aaa.radius_udp_duplicate_cache;
            tokio::spawn(async move {
                if let Some(eap_tls) = eap_tls {
                    eap_tls
                        .serve(
                            auth_socket,
                            auth_authorizer,
                            auth_repo,
                            radsec_eap_rx,
                            auth_rx,
                        )
                        .await;
                } else if let Some((auth_socket, auth_secret)) = auth_socket
                    && let Err(error) =
                        qid_network::server::run_radius_server_with_socket_and_cache_config(
                            auth_socket,
                            auth_secret,
                            auth_authorizer,
                            auth_cache_config,
                            auth_rx,
                        )
                        .await
                {
                    tracing::error!(realm = %auth_realm, error = %error, "RADIUS authentication listener stopped");
                }
            });
        }

        if network_aaa.accounting {
            let accounting_secret = shared_secret()?;
            let accounting_bind = parse_network_bind(
                network_aaa.accounting_bind.as_deref(),
                "accounting_bind",
                &realm.id,
            )?;
            let accounting_socket = tokio::net::UdpSocket::bind(accounting_bind)
                .await
                .with_context(|| {
                    format!(
                        "failed to bind RADIUS accounting listener for realm {}",
                        realm.id
                    )
                })?;
            let (accounting_tx, accounting_rx) = oneshot::channel();
            shutdown_senders.push(accounting_tx);
            let accounting_realm = realm.id.clone();
            let accounting_sink = sink.clone();
            tokio::spawn(async move {
                info!(realm = %accounting_realm, bind = %accounting_bind, "starting RADIUS accounting listener");
                if let Err(error) = qid_network::server::run_radius_accounting_server_with_socket(
                    accounting_socket,
                    accounting_secret,
                    accounting_sink,
                    accounting_rx,
                )
                .await
                {
                    tracing::error!(realm = %accounting_realm, error = %error, "RADIUS accounting listener stopped");
                }
            });
        }

        if network_aaa.tacacs_plus {
            let secret = shared_secret()?;
            let bind = parse_network_bind(
                network_aaa.tacacs_plus_bind.as_deref(),
                "tacacs_plus_bind",
                &realm.id,
            )?;
            let listener = tokio::net::TcpListener::bind(bind).await.with_context(|| {
                format!("failed to bind TACACS+ listener for realm {}", realm.id)
            })?;
            let password_contexts =
                qid_crypto::resolve_password_contexts(config).with_context(|| {
                    format!(
                        "failed to resolve password contexts for TACACS+ realm {}",
                        realm.id
                    )
                })?;
            let (tx, rx) = oneshot::channel();
            shutdown_senders.push(tx);
            let tacacs_realm = realm.id.clone();
            let tacacs_repo = repo.clone();
            let tacacs_max_priv_lvl = network_aaa.tacacs_plus_max_priv_lvl;
            let tacacs_single_connect_idle_timeout = std::time::Duration::from_secs(
                network_aaa.tacacs_plus_single_connect_idle_timeout_seconds,
            );
            let tacacs_password_policy =
                qid_session::auth::PasswordPolicy::from_config(&realm.authentication.password);
            let accounting_sink = sink.clone();
            tokio::spawn(async move {
                info!(realm = %tacacs_realm, bind = %bind, "starting TACACS+ listener");
                tacacs::serve_tacacs(
                    listener,
                    secret,
                    tacacs_realm,
                    tacacs_repo,
                    password_contexts,
                    tacacs_max_priv_lvl,
                    tacacs_single_connect_idle_timeout,
                    tacacs_password_policy,
                    accounting_sink,
                    rx,
                )
                .await;
            });
        }

        if network_aaa.coa {
            let coa_secret = shared_secret()?;
            let coa_bind =
                parse_network_bind(network_aaa.coa_bind.as_deref(), "coa_bind", &realm.id)?;
            let coa_socket = tokio::net::UdpSocket::bind(coa_bind)
                .await
                .with_context(|| {
                    format!("failed to bind RADIUS CoA listener for realm {}", realm.id)
                })?;
            let (coa_tx, coa_rx) = oneshot::channel();
            shutdown_senders.push(coa_tx);
            let coa_realm = realm.id.clone();
            tokio::spawn(async move {
                info!(realm = %coa_realm, bind = %coa_bind, "starting RADIUS CoA listener");
                if let Err(error) = qid_network::server::run_radius_coa_server_with_socket(
                    coa_socket, coa_secret, coa_rx,
                )
                .await
                {
                    tracing::error!(realm = %coa_realm, error = %error, "RADIUS CoA listener stopped");
                }
            });
        }

        if network_aaa.radius_tls {
            let tls_client_pins = network_aaa.radius_tls_client_pins(&realm.id)?;
            let tls_bind = network_aaa
                .radius_tls_bind
                .clone()
                .context("network-aaa radius_tls_bind is required")?;
            let tls_listener = tokio::net::TcpListener::bind(&tls_bind)
                .await
                .with_context(|| {
                    format!("failed to bind RADIUS/TLS listener for realm {}", realm.id)
                })?;
            let certificate_der = read_network_aaa_material(
                network_aaa.radius_tls_certificate_path.as_deref(),
                "radius_tls_certificate_path",
                &realm.id,
            )
            .await?;
            let private_key_der = read_network_aaa_material(
                network_aaa.radius_tls_private_key_path.as_deref(),
                "radius_tls_private_key_path",
                &realm.id,
            )
            .await?;
            let client_ca_certificate_der = read_network_aaa_material(
                network_aaa.radius_tls_client_ca_path.as_deref(),
                "radius_tls_client_ca_path",
                &realm.id,
            )
            .await?;
            let (tls_tx, tls_rx) = oneshot::channel();
            shutdown_senders.push(tls_tx);
            let tls_realm = realm.id.clone();
            let limits = network_aaa.radius_tls_connection_limits;
            let tls_config = qid_network::radius_tls::RadiusTlsServerConfig {
                bind_address: tls_bind.clone(),
                profile: network_aaa.radius_tls_profile,
                certificate_der,
                private_key_der,
                client_ca_certificate_der,
                client_fingerprints: tls_client_pins,
                max_connections: limits.max_connections,
                handshake_timeout: std::time::Duration::from_secs(limits.handshake_timeout_seconds),
                idle_timeout: std::time::Duration::from_secs(limits.idle_timeout_seconds),
                frame_timeout: std::time::Duration::from_secs(limits.frame_timeout_seconds),
                write_timeout: std::time::Duration::from_secs(limits.write_timeout_seconds),
            };
            qid_network::radius_tls::validate_radius_tls_server_config(&tls_config).with_context(
                || format!("invalid RADIUS/TLS configuration for realm {}", realm.id),
            )?;
            let legacy_secret = match tls_config.profile {
                RadiusTlsProfile::Rfc6614 => Some(shared_secret()?),
                RadiusTlsProfile::RadiusV11 => None,
            };
            let accounting_enabled = network_aaa.accounting;
            let coa_tls_enabled = network_aaa.coa_tls;
            let accounting_sink = sink.clone();
            tokio::spawn(async move {
                info!(realm = %tls_realm, bind = %tls_bind, "starting RADIUS/TLS listener");
                if let Err(error) = radius_eap_tls::serve_radsec(
                    tls_config,
                    tls_listener,
                    legacy_secret,
                    accounting_enabled,
                    coa_tls_enabled,
                    authorizer,
                    radsec_eap_tx,
                    accounting_sink,
                    tls_rx,
                )
                .await
                {
                    tracing::error!(realm = %tls_realm, error = %error, "RADIUS/TLS listener stopped");
                }
            });
        }
    }

    Ok(shutdown_senders)
}

async fn build_radius_authorizer(
    repo: Arc<AnyRepository>,
    realm_id: &str,
    require_eap_tls: bool,
) -> anyhow::Result<qid_network::server::RadiusAccessAuthorizer> {
    let realm = RealmId::from(realm_id);
    let users = repo.list_users(&realm).await?;
    let mut allowed_subjects = HashSet::new();
    for user in users {
        allowed_subjects.insert(user.id);
        if let Some(email) = user.email {
            allowed_subjects.insert(email);
        }
    }
    use qid_network::server::{RadiusAccessDecision, RadiusAccessRequest, attrs};

    Ok(Arc::new(move |_, user_name, request| {
        let attributes = request.attributes();
        if matches!(request, RadiusAccessRequest::Legacy(_))
            && !attributes
                .iter()
                .any(|attr| attr.kind == attrs::MESSAGE_AUTHENTICATOR)
        {
            return RadiusAccessDecision::Reject {
                reply_message: "RADIUS Access-Request requires Message-Authenticator".to_string(),
            };
        }
        let has_eap = attributes
            .iter()
            .any(|attr| attr.kind == attrs::EAP_MESSAGE);
        if has_eap || require_eap_tls {
            return RadiusAccessDecision::Reject {
                reply_message: "EAP method authentication is not implemented".to_string(),
            };
        }

        // The transport has verified the legacy Message-Authenticator or a
        // pinned RADIUS/1.1 TLS leaf. This policy trusts that client to assert
        // the subject; it does not verify User-Password or another user secret.
        if allowed_subjects.contains(user_name) {
            RadiusAccessDecision::Accept {
                reply_message: "access accepted by directory authority".to_string(),
                session_timeout_seconds: Some(3600),
            }
        } else {
            RadiusAccessDecision::Reject {
                reply_message: "subject is not present in directory authority".to_string(),
            }
        }
    }))
}

fn parse_network_bind(
    value: Option<&str>,
    field: &str,
    realm_id: &str,
) -> anyhow::Result<std::net::SocketAddr> {
    let value =
        value.with_context(|| format!("network-aaa {field} is required for realm {realm_id}"))?;
    value.parse().with_context(|| {
        format!("network-aaa {field} is not a valid socket address for realm {realm_id}: {value}")
    })
}

async fn read_network_aaa_material(
    path: Option<&str>,
    field: &str,
    realm_id: &str,
) -> anyhow::Result<Vec<u8>> {
    let path =
        path.with_context(|| format!("network-aaa {field} is required for realm {realm_id}"))?;
    tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read network-aaa {field} for realm {realm_id}: {path}"))
}

fn merge_optional_protocol_routes(
    mut app: Router<AppState>,
    config: &QidConfig,
    state: &AppState,
) -> Router<AppState> {
    let paths = &config.server.paths;
    let surfaces = optional_protocol_route_surfaces(config);
    app = app.merge(qid_resource::device_routes::<AnyRepository>());
    if matches!(config.profile, DeploymentProfile::Workload) {
        app = app.merge(qid_resource::workload_routes::<AnyRepository>());
        app = app.merge(qid_resource::spiffe_routes::<AnyRepository>(paths));
    }

    if surfaces.proxy {
        app = app
            .route(&paths.assertion, get(issue_assertion::<AnyRepository>))
            .merge(pep_decision_routes::<AnyRepository>(
                paths,
                &config.server.public_base_url,
            ));
    }
    if surfaces.saml {
        app = app.merge(qid_saml::saml_routes::<AnyRepository>());
    }
    if surfaces.scim {
        let mut scim_base_paths = config
            .realms
            .iter()
            .filter(|realm| realm.protocols.scim.enabled)
            .map(|realm| realm.protocols.scim.base_path.clone())
            .collect::<Vec<_>>();
        scim_base_paths.sort();
        scim_base_paths.dedup();
        for scim_base_path in scim_base_paths {
            let scim_router = qid_scim::scim_routes_at::<AnyRepository>(&scim_base_path).layer(
                middleware::from_fn_with_state(state.clone(), scim_resource_server_auth),
            );
            app = app.merge(scim_router);
        }
    }
    if surfaces.fedcm {
        app = app.merge(qid_resource::fedcm_routes::<AnyRepository>());
    }
    if surfaces.federation {
        app = app.merge(qid_federation::federation_routes::<AnyRepository>());
    }
    if surfaces.par {
        app = app.merge(qid_resource::par_routes::<AnyRepository>(paths));
    }
    if surfaces.ssf {
        qid_oidc::shared_signals::install_scim_set_publisher(state.clone());
        qid_oidc::shared_signals::install_caep_session_revoked_publisher(state.clone());
        app = app.merge(qid_oidc::shared_signals::ssf_routes::<AnyRepository>());
    }
    app
}

#[derive(Debug, PartialEq, Eq)]
enum ScimScopeDenial {
    Missing,
    Read,
    Write,
}

enum ScimAuthRejection {
    Auth(QidError),
    MissingCredentials,
    Scope(ScimScopeDenial),
}

impl From<QidError> for ScimAuthRejection {
    fn from(error: QidError) -> Self {
        Self::Auth(error)
    }
}

impl IntoResponse for ScimAuthRejection {
    fn into_response(self) -> Response {
        let (status, challenge) = match self {
            Self::Auth(error) => return qid_http::error_response(error),
            Self::MissingCredentials => (StatusCode::UNAUTHORIZED, r#"Bearer realm="qid""#),
            Self::Scope(ScimScopeDenial::Missing) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope""#,
            ),
            Self::Scope(ScimScopeDenial::Read) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#,
            ),
            Self::Scope(ScimScopeDenial::Write) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope", scope="scim.write""#,
            ),
        };
        (status, [(header::WWW_AUTHENTICATE, challenge)]).into_response()
    }
}

fn scim_scope_denial(
    method: &Method,
    path: &str,
    scopes: &HashSet<&str>,
) -> Option<ScimScopeDenial> {
    let has_scim = scopes.contains("scim");
    let path = path.trim_end_matches('/');
    // SearchRequest uses POST for a read; all other POST operations mutate.
    let is_search_post = method.as_str() == "POST" && path.ends_with("/.search");
    let write_operation =
        !is_search_post && matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

    if !has_scim && !scopes.contains("scim.read") && !scopes.contains("scim.write") {
        Some(ScimScopeDenial::Missing)
    } else if write_operation && !(has_scim || scopes.contains("scim.write")) {
        Some(ScimScopeDenial::Write)
    } else if !(write_operation || has_scim || scopes.contains("scim.read")) {
        Some(ScimScopeDenial::Read)
    } else {
        None
    }
}

async fn scim_resource_server_auth(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    match authorize_scim_request(
        &state,
        request.method(),
        request.uri().path(),
        request.headers(),
    )
    .await
    {
        Ok(context) => {
            request.extensions_mut().insert(context);
            next.run(request).await
        }
        Err(error) => qid_scim::scim_auth_error_response(request.headers(), error.into_response()),
    }
}

fn has_bearer_authorization(headers: &HeaderMap) -> Result<bool, QidError> {
    let value = qid_http::sole_header_value(headers, &header::AUTHORIZATION).map_err(|_| {
        QidError::Unauthorized {
            message: "ambiguous Authorization header".to_string(),
        }
    })?;
    Ok(value
        .and_then(|value| value.split_ascii_whitespace().next())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Bearer")))
}

async fn authorize_scim_request(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<qid_scim::ScimRequestContext, ScimAuthRejection> {
    if !has_bearer_authorization(headers)? {
        return Err(ScimAuthRejection::MissingCredentials);
    }
    let htu = format!("{}{path}", state.plan.public_base_url.trim_end_matches('/'));
    let token = qid_oauth::endpoints::extract_bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state, token).await?;
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state, headers, method, &htu, token, &decoded,
    )?;
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "SCIM token realm is not configured".to_string(),
        })?;
    if !realm.protocols.scim.enabled {
        return Err(QidError::Unauthorized {
            message: "SCIM is disabled for token realm".to_string(),
        }
        .into());
    }
    let bound_resource_server = realm.protocols.oauth.resource_servers.iter().any(|server| {
        let scope_allowed = server
            .scopes
            .iter()
            .any(|scope| matches!(scope.as_str(), "scim" | "scim.read" | "scim.write"));
        scope_allowed
            && (decoded
                .aud
                .iter()
                .any(|audience| audience == &server.audience)
                || decoded
                    .resource
                    .iter()
                    .any(|resource| server.resources.iter().any(|allowed| allowed == resource)))
    });
    if !bound_resource_server {
        return Err(QidError::Unauthorized {
            message: "SCIM token is not bound to a configured SCIM resource server".to_string(),
        }
        .into());
    }
    let scopes = decoded.scope.split_whitespace().collect::<HashSet<_>>();
    if let Some(denial) = scim_scope_denial(method, path, &scopes) {
        return Err(ScimAuthRejection::Scope(denial));
    }
    Ok(qid_scim::ScimRequestContext {
        realm_id: decoded.realm_id,
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct OptionalProtocolRouteSurfaces {
    proxy: bool,
    saml: bool,
    scim: bool,
    fedcm: bool,
    federation: bool,
    par: bool,
    ssf: bool,
}

fn optional_protocol_route_surfaces(config: &QidConfig) -> OptionalProtocolRouteSurfaces {
    OptionalProtocolRouteSurfaces {
        proxy: config
            .realms
            .iter()
            .any(|realm| realm.pep_registrations.enabled),
        saml: config
            .realms
            .iter()
            .any(|realm| realm.protocols.saml.enabled),
        scim: config
            .realms
            .iter()
            .any(|realm| realm.protocols.scim.enabled),
        fedcm: config
            .realms
            .iter()
            .any(|realm| realm.protocols.fedcm.enabled),
        federation: config
            .realms
            .iter()
            .any(|realm| realm.protocols.federation.enabled),
        par: config
            .realms
            .iter()
            .any(|realm| realm.protocols.oauth.par.enabled),
        ssf: matches!(config.profile, DeploymentProfile::EdgePep)
            || config
                .realms
                .iter()
                .any(|realm| realm.pep_registrations.enabled),
    }
}

async fn health_handler() -> &'static str {
    "ok"
}

async fn ready_handler() -> &'static str {
    "ready"
}

async fn jwks_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.jwks.clone())
}

async fn seed_configured_realms_and_clients(
    repo: &AnyRepository,
    config: &QidConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    let existing_realms = repo
        .list_realms()
        .await
        .context("failed to list configured realms")?;
    let served_realm_ids: Vec<RealmId> = config
        .realms
        .iter()
        .map(|realm| RealmId::from(realm.id.clone()))
        .collect();
    for realm in &config.realms {
        let Some((_, issuer)) = existing_realms.iter().find(|(id, _)| id == &realm.id) else {
            continue;
        };
        if issuer != &realm.issuer {
            bail!(
                "configured realm {} issuer mismatch: storage has {issuer}, config has {}",
                realm.id,
                realm.issuer
            );
        }
        let tenant = repo
            .get_realm_tenant(&RealmId::from(realm.id.clone()))
            .await?
            .with_context(|| format!("configured realm {} has no tenant binding", realm.id))?;
        if let Some(expected) = &realm.tenant_id
            && expected != &tenant
        {
            bail!(
                "configured realm {} tenant mismatch: storage has {tenant}, config has {expected}",
                realm.id
            );
        }
    }
    for realm in &config.realms {
        match existing_realms
            .iter()
            .find(|(realm_id, _)| realm_id == &realm.id)
        {
            Some(_) => {}
            None => {
                repo.create_realm(
                    &TenantId::from(realm.tenant_id.as_deref().unwrap_or("default")),
                    &RealmId::from(realm.id.clone()),
                    &realm.issuer,
                    realm.display_name.as_deref(),
                )
                .await
                .with_context(|| format!("failed to create configured realm {}", realm.id))?;
            }
        }

        for client_config in &realm.clients {
            let expected = static_client_to_model(&realm.id, client_config);
            match repo
                .get_client_by_client_id(&RealmId::from(realm.id.clone()), &expected.client_id)
                .await
                .with_context(|| {
                    format!(
                        "failed to read configured client {} in realm {}",
                        expected.client_id, realm.id
                    )
                })? {
                Some(existing) if client_matches_static_config(&existing, &expected) => {}
                Some(existing) => {
                    bail!(
                        "configured client {} in realm {} differs from storage record {}",
                        expected.client_id,
                        realm.id,
                        existing.id
                    );
                }
                None => {
                    qid_storage::ensure_client_id_unambiguous(
                        repo,
                        &served_realm_ids,
                        &expected.client_id,
                        &RealmId::from(realm.id.clone()),
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed to create configured client {} in realm {}",
                            expected.client_id, realm.id
                        )
                    })?;
                    repo.create_client(&expected).await.with_context(|| {
                        format!(
                            "failed to create configured client {} in realm {}",
                            expected.client_id, realm.id
                        )
                    })?;
                }
            }
        }

        if qid_policy::Decision::parse(&realm.policy.default_decision).is_none() {
            bail!(
                "realm {} has invalid policy default_decision: {}",
                realm.id,
                realm.policy.default_decision
            );
        }
        for bundle_config in &realm.policy.bundles {
            let compiled_json = read_policy_bundle_source(config_path, &bundle_config.source)
                .await
                .with_context(|| {
                    format!(
                        "failed to read configured policy bundle {} in realm {}",
                        bundle_config.name, realm.id
                    )
                })?;
            let source_hash = stable_source_hash(&compiled_json);
            let expected_active = bundle_config.mode == "enforce";
            let existing = repo
                .list_policy_bundles(&RealmId::from(realm.id.clone()))
                .await
                .with_context(|| format!("failed to list policy bundles in realm {}", realm.id))?
                .into_iter()
                .find(|bundle| bundle.name == bundle_config.name);
            match existing {
                // Idempotence includes runtime enforcement state; the hash is only
                // a fingerprint (algorithm-rotated to SHA-256), so legacy 16-hex
                // fingerprints still match the same stored document.
                Some(bundle)
                    if bundle.compiled_json == compiled_json
                        && bundle.active == expected_active => {}
                Some(bundle) => {
                    bail!(
                        "configured policy bundle {} in realm {} has content or enforcement-mode drift from storage record {}; repair the stored record or configuration explicitly",
                        bundle_config.name,
                        realm.id,
                        bundle.id
                    );
                }
                None => {
                    repo.create_policy_bundle(&PolicyBundle {
                        id: format!("{}:{}", realm.id, bundle_config.name),
                        realm_id: realm.id.clone(),
                        name: bundle_config.name.clone(),
                        source_hash,
                        compiled_json,
                        version: 1,
                        active: expected_active,
                    })
                    .await
                    .with_context(|| {
                        format!(
                            "failed to create configured policy bundle {} in realm {}",
                            bundle_config.name, realm.id
                        )
                    })?;
                }
            }
        }
    }
    Ok(())
}

async fn read_policy_bundle_source(
    config_path: &Path,
    source: &str,
) -> anyhow::Result<serde_json::Value> {
    let path = qid_policy::resolve_policy_bundle_path(config_path, source)
        .map_err(|e| anyhow::anyhow!(e))?;
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read policy bundle {}", path.display()))?;
    let value = qid_policy::parse_native_policy_bundle(&raw)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("failed to parse policy bundle {}", path.display()))?;
    Ok(value)
}

fn stable_source_hash(value: &serde_json::Value) -> String {
    let digest = Sha256::digest(value.to_string().as_bytes());
    format!("{digest:x}")
}

fn static_client_to_model(realm_id: &str, config: &StaticClientConfig) -> Client {
    Client {
        id: config
            .id
            .clone()
            .unwrap_or_else(|| format!("{realm_id}:{}", config.client_id)),
        realm_id: realm_id.to_string(),
        client_id: config.client_id.clone(),
        client_type: config.client_type.clone(),
        token_endpoint_auth_method: config.token_endpoint_auth_method.clone(),
        client_secret_hash: config.client_secret_hash.clone().or_else(|| {
            config
                .client_secret
                .as_deref()
                .map(qid_core::util::client_secret_hash)
        }),
        mtls_certificate_thumbprints: config.mtls_certificate_thumbprints.clone(),
        jwks: config.jwks.clone(),
        redirect_uris: config.redirect_uris.clone(),
        grant_types: config.grant_types.clone(),
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

fn client_matches_static_config(existing: &Client, expected: &Client) -> bool {
    existing.realm_id == expected.realm_id
        && existing.client_id == expected.client_id
        && existing.client_type == expected.client_type
        && existing.token_endpoint_auth_method == expected.token_endpoint_auth_method
        && existing.client_secret_hash == expected.client_secret_hash
        && existing.mtls_certificate_thumbprints == expected.mtls_certificate_thumbprints
        && existing.jwks == expected.jwks
        && existing.redirect_uris == expected.redirect_uris
        && existing.grant_types == expected.grant_types
}

/// Compose the optional notification transport at the daemon boundary.
///
/// Absent configuration leaves the transport absent. A configured provider
/// uses the worker HTTPS delivery or SMTP transport; unsupported or malformed
/// providers and zero timeouts fail instead of creating a dry-run.
fn compose_notification_transport(
    config: &QidConfig,
) -> anyhow::Result<Option<Arc<dyn qid_core::notification::NotificationTransport>>> {
    let Some(notification) = &config.server.notification else {
        return Ok(None);
    };
    notification.validate()?;
    if qid_worker::is_smtp_provider(&notification.provider) {
        let transport = qid_worker::SmtpTransport::from_env(
            &notification.provider,
            notification.timeout_seconds,
        )
        .map_err(|message| anyhow::anyhow!("{message}"))?;
        return Ok(Some(Arc::new(transport)));
    }
    let transport = qid_worker::DeliveryTransport::https_for_notification(
        notification.timeout_seconds,
        notification.provider.clone(),
    )
    .map_err(|message| anyhow::anyhow!("{message}"))?;
    Ok(Some(Arc::new(transport)))
}

fn state_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("qid-state")
}

struct SigningMaterial {
    vc_issuer_signers: BTreeMap<String, Arc<dyn Signer>>,
    vc_verifier_signers: BTreeMap<String, Arc<dyn Signer>>,
    signer: Arc<dyn Signer>,
    pep_assertion_signers: BTreeMap<String, Arc<dyn Signer>>,
    jwks: serde_json::Value,
    workload_cas: BTreeMap<String, WorkloadCaMaterial>,
}

fn initialize_signing_material(
    config: &QidConfig,
    state_dir: &Path,
) -> anyhow::Result<SigningMaterial> {
    config.validate_vc_issuer_keys()?;
    config.validate_vc_verifier_keys()?;
    config.validate_workload_ca_keys()?;
    let key_protector = key_protector_from_config(config, state_dir)
        .context("failed to initialize signing key protector")?;
    // Dedicated audit rings belong to the worker and never supply server signing
    // material. Mixed-purpose rings keep their pre-existing token use; the
    // worker rejects them for audit signing because audit requires a dedicated key.
    let server_keyrings = config
        .crypto
        .keyrings
        .iter()
        .filter(|keyring| !(keyring.purposes.len() == 1 && keyring.purposes[0] == "audit_log"));
    // Distinct configured references must not alias the same sanitized key file.
    let mut key_paths = std::collections::HashSet::new();
    for keyring in server_keyrings.clone() {
        let (private, public) =
            signing_key_paths(state_dir, &keyring.name, &config.crypto.default_alg);
        // Windows and common macOS filesystems are case-insensitive.
        let identity = (
            private.to_string_lossy().to_ascii_lowercase(),
            public.to_string_lossy().to_ascii_lowercase(),
        );
        if !key_paths.insert(identity) {
            anyhow::bail!("configured signing keyrings resolve to the same local key path");
        }
    }

    let workload_cas = workload_ca::initialize(config, state_dir, key_protector.as_ref())?;
    if server_keyrings.clone().next().is_none() {
        let keyring = load_or_generate_local_keyring(
            state_dir,
            "default",
            &config.crypto.default_alg,
            key_protector.as_ref(),
        )
        .context("failed to initialize local signing key")?;
        let signer: Arc<dyn Signer> =
            Arc::new(keyring.active_signer().context("no active signer")?.clone());
        let jwks = serde_json::to_value(keyring.jwks()).unwrap_or_else(|_| json!({ "keys": [] }));
        return Ok(SigningMaterial {
            signer,
            pep_assertion_signers: BTreeMap::new(),
            vc_issuer_signers: BTreeMap::new(),
            vc_verifier_signers: BTreeMap::new(),
            jwks,
            workload_cas,
        });
    }

    let ca_thumbprints = workload_cas
        .values()
        .map(|ca| {
            let jwk = qid_crypto::jwk::es256_jwk_from_pem("workload-ca", &ca.private_key_pem)?;
            Ok(qid_crypto::jwk::jwk_thumbprint(&jwk)?)
        })
        .collect::<anyhow::Result<HashSet<_>>>()?;
    let primary_index = server_keyrings
        .clone()
        .position(|keyring| {
            keyring
                .purposes
                .iter()
                .any(|purpose| purpose == "oidc_token")
                && (!matches!(config.profile, DeploymentProfile::Workload)
                    || keyring.realm_id.is_none())
        })
        .unwrap_or(0);
    let mut vc_issuer_signers = BTreeMap::new();
    let mut vc_verifier_signers: BTreeMap<String, Arc<dyn Signer>> = BTreeMap::new();
    let mut vc_verifier_jwks: BTreeMap<String, qid_crypto::jwk::Jwk> = BTreeMap::new();
    let mut primary_signer: Option<Arc<dyn Signer>> = None;
    let mut pep_assertion_signers: BTreeMap<String, Arc<dyn Signer>> = BTreeMap::new();
    let mut jwks = Vec::new();

    for (idx, configured) in server_keyrings.enumerate() {
        // CA keys must never become a JWT signer or enter the public JWKS.
        if configured
            .purposes
            .iter()
            .any(|purpose| purpose == "other:workload_ca")
        {
            continue;
        }
        let (signer, kr_jwks, active_jwk) = match configured.signer.r#type.as_str() {
            "local" => {
                let keyring = load_or_generate_local_keyring(
                    state_dir,
                    &configured.name,
                    &config.crypto.default_alg,
                    key_protector.as_ref(),
                )
                .context("failed to initialize local signing key")?;
                let signer: Arc<dyn Signer> =
                    Arc::new(keyring.active_signer().context("no active signer")?.clone());
                let active_kid = keyring.active_kid().to_string();
                let jwks = keyring.jwks();
                let active_jwk = jwks
                    .keys
                    .iter()
                    .find(|jwk| jwk.kid == active_kid)
                    .cloned()
                    .context("local signing keyring has no active JWK")?;
                (signer, jwks, active_jwk)
            }
            "kms" => {
                #[cfg(feature = "aws-kms-signer")]
                {
                    let (signer, jwks) = initialize_aws_kms_signer(configured)?;
                    let active_jwk = jwks
                        .keys
                        .first()
                        .cloned()
                        .context("AWS KMS keyring has no configured public JWK")?;
                    (signer, jwks, active_jwk)
                }
                #[cfg(not(feature = "aws-kms-signer"))]
                {
                    anyhow::bail!(
                        "AWS KMS signer for keyring {} requires qidd built with the aws-kms-signer feature",
                        configured.name
                    );
                }
            }
            other => anyhow::bail!(
                "remote signer type {other} for keyring {} is not supported by qidd",
                configured.name
            ),
        };
        if idx == primary_index {
            primary_signer = Some(signer.clone());
        }
        if configured.purposes.len() == 1
            && is_pep_assertion_purpose(&configured.purposes[0])
            && let Some(realm_id) = configured.realm_id.as_deref()
        {
            pep_assertion_signers.insert(realm_id.to_string(), signer.clone());
        }
        for realm in &config.realms {
            if realm.protocols.vc.issuer_key_ref.as_deref() == Some(&configured.name) {
                vc_issuer_signers.insert(realm.id.clone(), signer.clone());
            }
            if realm.protocols.vc.verifier.enabled
                && realm.protocols.vc.verifier.verifier_key_ref.as_deref() == Some(&configured.name)
            {
                vc_verifier_signers.insert(realm.id.clone(), signer.clone());
                vc_verifier_jwks.insert(realm.id.clone(), active_jwk.clone());
            }
        }
        for jwk in &kr_jwks.keys {
            if ca_thumbprints.contains(&qid_crypto::jwk::jwk_thumbprint(jwk)?) {
                bail!(
                    "workload CA key material is reused by JWT keyring {}; provision a separate JWT signing key",
                    configured.name
                );
            }
        }
        append_keyring_jwks(&mut jwks, &kr_jwks)?;
    }

    validate_vc_verifier_signing_material(
        config,
        &vc_issuer_signers,
        &vc_verifier_signers,
        &vc_verifier_jwks,
    )?;
    Ok(SigningMaterial {
        signer: primary_signer.context("no primary signing key")?,
        vc_issuer_signers,
        vc_verifier_signers,
        pep_assertion_signers,
        jwks: json!({ "keys": jwks }),
        workload_cas,
    })
}

/// Bind the configured leaf certificate to the active request-signer key.
///
/// Supports the `ES256` (P-256), `EdDSA` (Ed25519) and `RS256` capability set
/// by comparing the leaf SubjectPublicKeyInfo to the active JWK (`local`:
/// the active `kid` JWK, AWS KMS: the configured public JWK). P-256 points
/// are normalized from either valid SEC1 compressed or uncompressed encoding
/// and validated to be on the curve before comparing affine coordinates.
/// No CA trust or chain validation is performed; parsing failures and
/// mismatches fail closed with generic errors that expose no key material.
fn verifier_leaf_key_matches_jwk(leaf_der: &[u8], jwk: &qid_crypto::jwk::Jwk) -> bool {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let Ok((rem, cert)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    if !rem.is_empty() {
        return false;
    }
    let spki = cert.public_key();
    let Ok(parsed) = spki.parsed() else {
        return false;
    };
    match (jwk.kty.as_str(), jwk.crv.as_deref(), jwk.alg.as_deref()) {
        ("EC", Some("P-256"), Some("ES256")) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok());
            if spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
                || curve_oid.is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
            {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
            else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let x509_parser::public_key::PublicKey::EC(point) = parsed else {
                return false;
            };
            let data = point.data();
            // Accept only SEC1 compressed (`0x02`/`0x03`, 33 bytes) or
            // uncompressed (`0x04`, 65 bytes) P-256 points; hybrid and other
            // encodings are malformed for this binding.
            let is_compressed = data.len() == 33 && (data[0] == 0x02 || data[0] == 0x03);
            let is_uncompressed = data.len() == 65 && data[0] == 0x04;
            if !is_compressed && !is_uncompressed {
                return false;
            }
            // Validates SEC1 encoding and that the point is on the P-256
            // curve; malformed and off-curve points fail closed here.
            let Ok(verifying_key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(data) else {
                return false;
            };
            let normalized = verifying_key.to_sec1_point(false);
            let (Some(px), Some(py)) = (normalized.x(), normalized.y()) else {
                return false;
            };
            px.as_slice() == x.as_slice() && py.as_slice() == y.as_slice()
        }
        ("OKP", Some("Ed25519"), Some("EdDSA")) => {
            if spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
                || spki.algorithm.parameters.is_some()
            {
                return false;
            }
            let Some(x_b64) = jwk.x.as_deref() else {
                return false;
            };
            let Ok(x) = URL_SAFE_NO_PAD.decode(x_b64) else {
                return false;
            };
            if x.len() != 32 {
                return false;
            }
            let x509_parser::public_key::PublicKey::Unknown(raw) = parsed else {
                return false;
            };
            raw.len() == 32 && raw == &x[..]
        }
        ("RSA", None, Some("RS256")) => {
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                return false;
            };
            if n.is_empty() || e.is_empty() {
                return false;
            }
            let x509_parser::public_key::PublicKey::RSA(rsa) = parsed else {
                return false;
            };
            fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
                let mut trimmed = bytes;
                while trimmed.len() > 1 && trimmed[0] == 0 {
                    trimmed = &trimmed[1..];
                }
                trimmed
            }
            trim_leading_zeros(rsa.modulus) == trim_leading_zeros(&n)
                && trim_leading_zeros(rsa.exponent) == trim_leading_zeros(&e)
        }
        _ => false,
    }
}

fn decode_verifier_leaf_der(x5c: &[String]) -> anyhow::Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let leaf_b64 = x5c
        .first()
        .context("OID4VP verifier x5c chain is malformed")?;
    let der = STANDARD
        .decode(leaf_b64)
        .map_err(|_| anyhow::anyhow!("OID4VP verifier certificate is malformed"))?;
    if der.is_empty() {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    let (rem, _) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| anyhow::anyhow!("OID4VP verifier certificate is malformed"))?;
    if !rem.is_empty() {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    // Enforce canonical base64 without exposing certificate bytes.
    if STANDARD.encode(&der) != *leaf_b64 {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    Ok(der)
}

/// Refuse request configurations that cannot interoperate with the loaded
/// issuer/verifier signing material. The request signer must be asymmetric,
/// the verifier's advertised SD-JWT algorithms must include the trusted
/// qid issuer's actual signing algorithm, and the configured leaf
/// certificate public key must match the active request-signer key.
fn validate_vc_verifier_signing_material(
    config: &QidConfig,
    issuer_signers: &BTreeMap<String, Arc<dyn Signer>>,
    verifier_signers: &BTreeMap<String, Arc<dyn Signer>>,
    verifier_jwks: &BTreeMap<String, qid_crypto::jwk::Jwk>,
) -> anyhow::Result<()> {
    for realm in config
        .realms
        .iter()
        .filter(|realm| realm.protocols.vc.verifier.enabled)
    {
        let verifier = &realm.protocols.vc.verifier;
        let request_signer = verifier_signers
            .get(&realm.id)
            .context("OID4VP verifier signer is not loaded for its realm")?;
        if !qid_vc::is_supported_vc_issuer_signing_alg(request_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP verifier keyring for realm {} must use a supported asymmetric JWT algorithm",
                realm.id
            );
        }
        let issuer_realm_id = verifier
            .issuer_realm_id
            .as_deref()
            .context("OID4VP trusted issuer realm is not configured")?;
        let issuer_signer = issuer_signers
            .get(issuer_realm_id)
            .context("OID4VP trusted issuer signer is not loaded")?;
        if !qid_vc::is_supported_vc_issuer_signing_alg(issuer_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP trusted issuer realm {} must use a supported asymmetric JWT algorithm",
                issuer_realm_id
            );
        }
        let sd_jwt_algorithms = verifier
            .client_metadata
            .as_ref()
            .and_then(|metadata| {
                metadata.pointer("/vp_formats_supported/dc+sd-jwt/sd-jwt_alg_values")
            })
            .and_then(serde_json::Value::as_array)
            .context("OID4VP SD-JWT algorithm metadata is malformed")?;
        if !sd_jwt_algorithms
            .iter()
            .any(|algorithm| algorithm.as_str() == Some(issuer_signer.algorithm()))
        {
            anyhow::bail!(
                "OID4VP client metadata for realm {} must accept its trusted issuer signing algorithm",
                realm.id
            );
        }
        let verifier_jwk = verifier_jwks
            .get(&realm.id)
            .context("OID4VP verifier signer key is not loaded for its realm")?;
        if verifier_jwk.alg.as_deref() != Some(request_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP verifier key metadata for realm {} does not match its request signer",
                realm.id
            );
        }
        let leaf_der = decode_verifier_leaf_der(&verifier.x5c)?;
        if !verifier_leaf_key_matches_jwk(&leaf_der, verifier_jwk) {
            anyhow::bail!(
                "OID4VP verifier certificate for realm {} does not match its request signer",
                realm.id
            );
        }
    }
    Ok(())
}

#[cfg(feature = "aws-kms-signer")]
fn initialize_aws_kms_signer(
    configured: &qid_core::config::KeyringConfig,
) -> anyhow::Result<(Arc<dyn Signer>, qid_crypto::jwk::JwkSet)> {
    let uri = configured
        .signer
        .uri
        .as_deref()
        .context("AWS KMS keyring requires a signer URI")?;
    let jwk_value = configured
        .signer
        .public_jwk
        .as_ref()
        .context("AWS KMS keyring requires a public JWK")?;
    let jwk: qid_crypto::jwk::Jwk =
        serde_json::from_value(jwk_value.clone()).context("AWS KMS public JWK is invalid")?;
    let remote_config = qid_crypto::keyring::RemoteSignerConfig {
        provider: qid_crypto::keyring::RemoteSignerProvider::Kms,
        key_id: jwk.kid.clone(),
        algorithm: jwk
            .alg
            .as_deref()
            .context("AWS KMS public JWK requires alg")?
            .to_owned(),
        endpoint: uri.to_owned(),
        health_check_required: false,
        timeout_ms: configured.signer.effective_timeout_ms(),
    };
    let transport = qid_crypto::aws_kms::connect(&remote_config, &jwk)
        .map_err(anyhow::Error::msg)
        .context("failed to initialize AWS KMS signer")?;
    let signer = qid_crypto::RemoteJwtSigner::new(transport, remote_config, &jwk)
        .context("failed to bind AWS KMS signer to its public JWK")?;
    Ok((Arc::new(signer), qid_crypto::jwk::JwkSet::new(vec![jwk])))
}

fn is_pep_assertion_purpose(purpose: &str) -> bool {
    matches!(purpose, "pep_assertion")
}

fn append_keyring_jwks(
    jwks: &mut Vec<serde_json::Value>,
    keyring_jwks: &qid_crypto::jwk::JwkSet,
) -> anyhow::Result<()> {
    let value = serde_json::to_value(keyring_jwks)?;
    let keys = value
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .context("keyring JWKS must contain keys array")?;
    jwks.extend(keys.iter().cloned());
    Ok(())
}

fn load_or_generate_local_keyring(
    state_dir: &Path,
    name: &str,
    algorithm: &str,
    key_protector: Option<&PassphraseProtector>,
) -> anyhow::Result<Keyring> {
    std::fs::create_dir_all(state_dir)?;
    let (private_path, public_path) = signing_key_paths(state_dir, name, algorithm);
    let encrypted_path = encrypted_key_path(&private_path);

    let mut keyring = Keyring::new(name);
    if encrypted_path.exists() {
        let protector = key_protector.with_context(|| {
            format!(
                "encrypted signing key {} requires QID_KEY_PASSPHRASE or crypto.key_passphrase_file",
                encrypted_path.display()
            )
        })?;
        let encrypted = parse_encrypted_key(&std::fs::read_to_string(&encrypted_path)?)
            .context("failed to parse encrypted signing key")?;
        if encrypted.alg != algorithm {
            anyhow::bail!(
                "encrypted signing key {} algorithm {} does not match configured algorithm {}",
                encrypted_path.display(),
                encrypted.alg,
                algorithm
            );
        }
        let private_pem = protector
            .unseal(&encrypted)
            .context("failed to decrypt signing key")?;
        load_local_key(&mut keyring, name, algorithm, &private_pem)?;
    } else if private_path.exists() {
        let private_pem = Zeroizing::new(std::fs::read_to_string(&private_path)?);
        if let Some(protector) = key_protector {
            let encrypted = protector
                .seal(&private_pem, name, algorithm)
                .context("failed to encrypt existing signing key")?;
            std::fs::write(&encrypted_path, serialize_encrypted_key(&encrypted)?)
                .context("failed to write encrypted signing key")?;
            let backup_path = backup_key_path(&private_path);
            std::fs::rename(&private_path, &backup_path)
                .context("failed to move plaintext signing key to backup")?;
            tracing::warn!(
                plaintext_key = %private_path.display(),
                encrypted_key = %encrypted_path.display(),
                backup_key = %backup_path.display(),
                "migrated plaintext signing key to encrypted storage"
            );
        }
        load_local_key(&mut keyring, name, algorithm, &private_pem)?;
    } else {
        let mut generated = match algorithm {
            "ES256" => generate_es256(name)?,
            "EdDSA" => generate_eddsa(name)?,
            other => anyhow::bail!("local signer algorithm {other} is not supported"),
        };
        if let Some(protector) = key_protector {
            let encrypted = protector
                .seal(&generated.private_pem, name, algorithm)
                .context("failed to encrypt generated signing key")?;
            std::fs::write(&encrypted_path, serialize_encrypted_key(&encrypted)?)
                .context("failed to write encrypted signing key")?;
        } else {
            std::fs::write(&private_path, &generated.private_pem)?;
        }
        std::fs::write(&public_path, &generated.public_pem)?;
        load_local_key(&mut keyring, name, algorithm, &generated.private_pem)?;
        generated.private_pem.zeroize();
    }
    load_successor_keyring_key(state_dir, name, algorithm, key_protector, &mut keyring)?;
    Ok(keyring)
}

fn load_successor_keyring_key(
    state_dir: &Path,
    name: &str,
    algorithm: &str,
    key_protector: Option<&PassphraseProtector>,
    keyring: &mut Keyring,
) -> anyhow::Result<()> {
    let safe_name = safe_keyring_file_component(name);
    let safe_algorithm = safe_keyring_file_component(algorithm);
    let prefix = format!("signing-key-{safe_name}-{safe_algorithm}-");
    let suffix = ".pem.enc";
    let successor_paths = std::fs::read_dir(state_dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(suffix))
        })
        .collect::<Vec<_>>();
    if successor_paths.is_empty() {
        return Ok(());
    }
    if successor_paths.len() > 1 {
        anyhow::bail!(
            "multiple successor signing keys found for keyring {name}; keep exactly one successor file"
        );
    }
    let successor_path = &successor_paths[0];
    let protector = key_protector.with_context(|| {
        format!(
            "successor signing key {} requires QID_KEY_PASSPHRASE or crypto.key_passphrase_file",
            successor_path.display()
        )
    })?;
    let encrypted = parse_encrypted_key(&std::fs::read_to_string(successor_path)?)
        .context("failed to parse encrypted successor signing key")?;
    if encrypted.alg != algorithm {
        anyhow::bail!(
            "successor signing key {} algorithm {} does not match configured algorithm {}",
            successor_path.display(),
            encrypted.alg,
            algorithm
        );
    }
    if encrypted.kid == keyring.active_kid() {
        return Ok(());
    }
    let private_pem = protector
        .unseal(&encrypted)
        .context("failed to decrypt successor signing key")?;
    load_local_successor_key(keyring, &encrypted.kid, algorithm, &private_pem)?;
    tracing::info!(
        keyring = name,
        kid = %encrypted.kid,
        "loaded successor signing key"
    );
    Ok(())
}

fn key_protector_from_config(
    config: &QidConfig,
    state_dir: &Path,
) -> anyhow::Result<Option<PassphraseProtector>> {
    if let Ok(passphrase) = std::env::var("QID_KEY_PASSPHRASE")
        && !passphrase.is_empty()
    {
        return Ok(Some(PassphraseProtector::new(passphrase.into_bytes())?));
    }
    let Some(path) = config.crypto.key_passphrase_file.as_deref() else {
        return Ok(None);
    };
    let path = resolve_config_relative_path(state_dir, path);
    let passphrase = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read key passphrase file {}", path.display()))?;
    let passphrase = passphrase
        .trim_end_matches(['\r', '\n'])
        .as_bytes()
        .to_vec();
    Ok(Some(PassphraseProtector::new(passphrase)?))
}

fn resolve_config_relative_path(state_dir: &Path, path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        return path;
    }
    state_dir
        .parent()
        .map(|parent| parent.join(&path))
        .unwrap_or(path)
}

fn load_local_key(
    keyring: &mut Keyring,
    kid: &str,
    algorithm: &str,
    private_pem: &str,
) -> anyhow::Result<()> {
    match algorithm {
        "ES256" => {
            keyring.load_es256(kid, private_pem)?;
            Ok(())
        }
        "EdDSA" => {
            keyring.load_eddsa(kid, private_pem)?;
            Ok(())
        }
        other => anyhow::bail!("local signer algorithm {other} is not supported"),
    }
}

fn load_local_successor_key(
    keyring: &mut Keyring,
    kid: &str,
    algorithm: &str,
    private_pem: &str,
) -> anyhow::Result<()> {
    match algorithm {
        "ES256" => {
            keyring.load_next_es256(kid, private_pem)?;
            Ok(())
        }
        "EdDSA" => {
            keyring.load_next_eddsa(kid, private_pem)?;
            Ok(())
        }
        other => anyhow::bail!("local signer algorithm {other} is not supported"),
    }
}

fn signing_key_paths(state_dir: &Path, name: &str, algorithm: &str) -> (PathBuf, PathBuf) {
    if name == "default" && algorithm == "ES256" {
        return (
            state_dir.join("signing-key.pem"),
            state_dir.join("signing-key.pub.pem"),
        );
    }
    let safe_name = safe_keyring_file_component(name);
    let safe_algorithm = safe_keyring_file_component(algorithm);
    (
        state_dir.join(format!("signing-key-{safe_name}-{safe_algorithm}.pem")),
        state_dir.join(format!("signing-key-{safe_name}-{safe_algorithm}.pub.pem")),
    )
}

fn encrypted_key_path(private_path: &Path) -> PathBuf {
    let mut path = private_path.as_os_str().to_os_string();
    path.push(".enc");
    PathBuf::from(path)
}

fn backup_key_path(private_path: &Path) -> PathBuf {
    let mut path = private_path.as_os_str().to_os_string();
    path.push(".bak");
    PathBuf::from(path)
}

fn safe_keyring_file_component(value: &str) -> String {
    let safe = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    if safe.is_empty() {
        "default".to_string()
    } else {
        safe
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
