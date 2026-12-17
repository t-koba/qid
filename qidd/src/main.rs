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
use qid_core::models::{Client, PolicyBundle};
use qid_core::state::{SharedState, WorkloadCaMaterial};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::{MemoryCache, QidError, QidResult, SharedCache};
#[cfg(test)]
use qid_crypto::jwk::generate_es256;
#[cfg(test)]
use qid_crypto::serialize_encrypted_key;
use qid_crypto::{KeyProtector, PassphraseProtector, parse_encrypted_key};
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
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio::time::Instant as TokioInstant;
use tracing::{error, info, warn};

mod radius_eap_tls;
mod radius_eap_tls_policy;
mod signing_material;
mod tacacs;
mod tls;
mod workload_ca;
#[cfg(test)]
use signing_material::key_protector_from_config;
use signing_material::{
    backup_key_path, encrypted_key_path, initialize_signing_material,
    load_or_generate_local_keyring, safe_keyring_file_component, signing_key_paths,
};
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

/// Existing five-second grace period for background work during shutdown.
///
/// Shared Signals publishers use it to drain best-effort deliveries before
/// storage closes; runtime teardown uses the same bound for blocking threads.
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

    // Verifier-grade ingress-key preflight before any metrics, storage,
    // signing or listener side effects; parsed once and reused below.
    let http_signature_config = if config.server.http_message_signatures.enabled {
        Some(qid_http::middleware::HttpMessageSignatureConfig::for_server_config(&config.server)?)
    } else {
        None
    };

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
    let addr: std::net::SocketAddr =
        state
            .plan
            .listen
            .parse()
            .map_err(|e| qid_core::error::QidError::Config {
                message: format!("invalid listen address {}: {e}", state.plan.listen),
            })?;

    let signal = shutdown_signal().context("failed to install shutdown signal handler")?;
    let network_aaa_listeners = start_network_aaa_listeners(&config, repo.clone())
        .await
        .context("failed to start network-aaa listeners")?;

    info!(listen = %state.plan.listen, "starting qidd");

    // Load a default policy engine if none is configured.
    let _policy_engine = NativePolicyEngine::new();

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
    if capport_routes_enabled(&config) {
        app = app.merge(captive_portal_routes::<AnyRepository>(paths));
    }

    app = merge_optional_protocol_routes(app, &config, &state);

    if matches!(config.profile, DeploymentProfile::Vc) {
        app = app.merge(qid_vc::vc_routes::<AnyRepository>());
    }

    let app = with_http_middleware(app, &config, state.clone());

    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(e) => {
            stop_network_aaa_listeners(network_aaa_listeners).await;
            return Err(qid_core::error::QidError::Internal {
                message: format!("failed to bind to {addr}: {e}"),
            }
            .into());
        }
    };

    let quic_listener = match start_quic_listener(&config).await {
        Ok(quic_listener) => quic_listener,
        Err(error) => {
            stop_network_aaa_listeners(network_aaa_listeners).await;
            return Err(error.context("failed to start QUIC listener"));
        }
    };

    let mut network_aaa_shutdown_senders = Vec::with_capacity(network_aaa_listeners.len());
    let mut network_aaa_listener_tasks = Vec::with_capacity(network_aaa_listeners.len());
    for handle in network_aaa_listeners {
        network_aaa_shutdown_senders.push(handle.shutdown);
        network_aaa_listener_tasks.push(handle.task);
    }
    // Route construction must be side-effect free: retain publisher owners
    // only after every listener started successfully.
    let shared_signal_publishers = install_shared_signal_publishers(&config, &state);
    let logout_delivery_worker = qid_oidc::start_logout_delivery_worker(state.clone())
        .context("failed to initialize OIDC logout delivery worker")?;
    let shutdown = async move {
        signal.await;
        for sender in network_aaa_shutdown_senders {
            let _ = sender.send(());
        }
        stop_quic_listener(quic_listener).await;
    };

    let serve_result: anyhow::Result<()> = if let Some(tls) = &config.server.tls {
        tls::serve_https(tls, listener, app, shutdown).await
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
            })
            .map_err(anyhow::Error::from)
    };

    // Stop network listeners and publishers even if serving returned with an
    // error. Their tasks can retain repository state, so join them before
    // dropping AppState and closing storage.
    let publisher_deadline =
        TokioInstant::now() + Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS);
    logout_delivery_worker
        .shutdown_until(publisher_deadline)
        .await;
    for publisher in shared_signal_publishers {
        publisher.shutdown_until(publisher_deadline).await;
    }
    join_network_aaa_listener_tasks(network_aaa_listener_tasks).await;
    drop(state);
    let repo = Arc::try_unwrap(repo)
        .map_err(|_| anyhow::anyhow!("repository references still held during shutdown"))?;
    repo.close()
        .await
        .context("failed to close storage during shutdown")?;
    serve_result?;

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

/// One network-AAA listener: its shutdown signal plus the task serving it.
///
/// The task holds its own repository clone and exits when the shutdown
/// signal fires (or the sender is dropped); awaiting the task releases that
/// clone, so all handles must be awaited before the repository is closed.
#[derive(Debug)]
struct NetworkAaaListenerHandle {
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

/// Signal every listener, then await every task. Tasks are awaited in order;
/// each one releases its repository clone on exit.
async fn stop_network_aaa_listeners(handles: Vec<NetworkAaaListenerHandle>) {
    let mut tasks = Vec::with_capacity(handles.len());
    for handle in handles {
        let _ = handle.shutdown.send(());
        tasks.push(handle.task);
    }
    join_network_aaa_listener_tasks(tasks).await;
}

async fn join_network_aaa_listener_tasks(tasks: Vec<tokio::task::JoinHandle<()>>) {
    for task in tasks {
        if let Err(error) = task.await {
            warn!(%error, "network-AAA listener task failed during shutdown");
        }
    }
}

async fn start_network_aaa_listeners(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
) -> anyhow::Result<Vec<NetworkAaaListenerHandle>> {
    if !matches!(config.profile, DeploymentProfile::NetworkAaa) {
        return Ok(Vec::new());
    }

    let mut handles = Vec::new();
    if let Err(error) = start_network_aaa_listeners_inner(config, repo, &mut handles).await {
        stop_network_aaa_listeners(handles).await;
        return Err(error);
    }
    Ok(handles)
}

async fn start_network_aaa_listeners_inner(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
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
        let authorizer = build_radius_authorizer(repo.clone(), &realm.id, network_aaa.eap_tls);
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
            let auth_realm = realm.id.clone();
            let auth_repo = repo.clone();
            let auth_authorizer = authorizer.clone();
            let auth_cache_config = network_aaa.radius_udp_duplicate_cache;
            let auth_task = tokio::spawn(async move {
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
            handles.push(NetworkAaaListenerHandle {
                shutdown: auth_tx,
                task: auth_task,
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
            let accounting_realm = realm.id.clone();
            let accounting_sink = sink.clone();
            let accounting_task = tokio::spawn(async move {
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
            handles.push(NetworkAaaListenerHandle {
                shutdown: accounting_tx,
                task: accounting_task,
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
            let tacacs_realm = realm.id.clone();
            let tacacs_repo = repo.clone();
            let tacacs_max_priv_lvl = network_aaa.tacacs_plus_max_priv_lvl;
            let tacacs_single_connect_idle_timeout = std::time::Duration::from_secs(
                network_aaa.tacacs_plus_single_connect_idle_timeout_seconds,
            );
            let tacacs_password_policy =
                qid_session::auth::PasswordPolicy::from_config(&realm.authentication.password);
            let accounting_sink = sink.clone();
            let tacacs_task = tokio::spawn(async move {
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
            handles.push(NetworkAaaListenerHandle {
                shutdown: tx,
                task: tacacs_task,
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
            let coa_realm = realm.id.clone();
            let coa_task = tokio::spawn(async move {
                info!(realm = %coa_realm, bind = %coa_bind, "starting RADIUS CoA listener");
                if let Err(error) = qid_network::server::run_radius_coa_server_with_socket(
                    coa_socket, coa_secret, coa_rx,
                )
                .await
                {
                    tracing::error!(realm = %coa_realm, error = %error, "RADIUS CoA listener stopped");
                }
            });
            handles.push(NetworkAaaListenerHandle {
                shutdown: coa_tx,
                task: coa_task,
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
            let tls_task = tokio::spawn(async move {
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
            handles.push(NetworkAaaListenerHandle {
                shutdown: tls_tx,
                task: tls_task,
            });
        }
    }

    Ok(())
}

fn build_radius_authorizer(
    repo: Arc<AnyRepository>,
    realm_id: &str,
    require_eap_tls: bool,
) -> qid_network::server::RadiusAccessAuthorizer {
    use qid_network::server::{RadiusAccessDecision, RadiusAccessRequest, attrs};
    let realm = RealmId::from(realm_id);
    Arc::new(move |_, user_name, request| {
        let repo = repo.clone();
        let realm = realm.clone();
        Box::pin(async move {
            let attributes = request.attributes();
            if matches!(request, RadiusAccessRequest::Legacy(_))
                && !attributes
                    .iter()
                    .any(|attr| attr.kind == attrs::MESSAGE_AUTHENTICATOR)
            {
                return RadiusAccessDecision::Reject {
                    reply_message: "RADIUS Access-Request requires Message-Authenticator"
                        .to_string(),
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
            let present = match repo.get_user_by_id_in_realm(&realm, user_name).await {
                Ok(Some(user)) => user.id == user_name,
                Ok(None) => match repo.get_user_by_email(&realm, user_name).await {
                    Ok(Some(user)) => user.email.as_deref() == Some(user_name),
                    Ok(None) => false,
                    Err(error) => {
                        warn!(realm = realm.as_str(), %error, "RADIUS email lookup failed; denying access");
                        false
                    }
                },
                Err(error) => {
                    warn!(realm = realm.as_str(), %error, "RADIUS user ID lookup failed; denying access");
                    false
                }
            };
            if present {
                RadiusAccessDecision::Accept {
                    reply_message: "access accepted by directory authority".to_string(),
                    session_timeout_seconds: Some(3600),
                }
            } else {
                RadiusAccessDecision::Reject {
                    reply_message: "subject is not present in directory authority".to_string(),
                }
            }
        })
    })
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

fn install_shared_signal_publishers(
    config: &QidConfig,
    state: &AppState,
) -> Vec<qid_oidc::shared_signals::PublisherRegistration> {
    if !optional_protocol_route_surfaces(config).ssf {
        return Vec::new();
    }
    vec![
        qid_oidc::shared_signals::install_scim_set_publisher(state.clone()),
        qid_oidc::shared_signals::install_caep_session_revoked_publisher(state.clone()),
    ]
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

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
