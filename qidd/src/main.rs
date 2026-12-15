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
            qid_http::middleware::HttpMessageSignatureConfig::for_server_config(&config.server);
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
mod tests {
    use super::*;
    use qid_core::config::{
        AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig,
        DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_MAX_DCR_REQUEST_BYTES,
        DeploymentProfile, KeyringConfig, ObservabilityConfig, OpsConfig, PepRegistrationsConfig,
        ProtocolConfig, RealmConfig, RotationConfig, ServerConfig, ServerPaths, SignerConfig,
        StaticClientConfig, StorageConfig,
    };
    use qid_core::models::{AccessToken, ClientType, TokenFormat, User};
    use qid_network::server::RadiusAccessRequestContext;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tempfile::TempDir;

    pub(super) fn minimal_config() -> QidConfig {
        QidConfig {
            include: Vec::new(),
            profile: DeploymentProfile::Oidc,
            server: ServerConfig {
                listen: "127.0.0.1:0".to_string(),
                public_base_url: "https://id.example.com".to_string(),
                tls: None,
                http_message_signatures: Default::default(),
                cors: CorsConfig::default(),
                paths: ServerPaths::default(),
                hsts: Default::default(),
                notification: None,
                quic: Default::default(),
                max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
                dcr_registration_access_token_ttl_seconds:
                    DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
                trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
            },
            admin: AdminConfig::default(),
            storage: StorageConfig::default(),
            crypto: CryptoConfig::default(),
            realms: vec![RealmConfig {
                client_callback_destinations: Default::default(),
                pairwise_subject_secret: None,
                pairwise_sector_memberships: Default::default(),

                id: "corp".to_string(),
                issuer: "https://id.example.com/realms/corp".to_string(),
                display_name: None,
                tenant_id: None,
                clients: Vec::new(),
                protocols: ProtocolConfig::default(),
                authentication: AuthenticationConfig::default(),
                sessions: Default::default(),
                pep_registrations: PepRegistrationsConfig::default(),
                policy: Default::default(),
            }],
            observability: ObservabilityConfig::default(),
            iga: Default::default(),
            ops: OpsConfig::default(),
        }
    }

    // Declared first in every test so repositories, state and listeners drop
    // before the directory, including on panic or early return.
    fn test_state_dir(name: &str) -> TempDir {
        tempfile::Builder::new()
            .prefix(&format!("qid-qidd-{name}-"))
            .tempdir()
            .expect("temporary state directory")
    }

    #[test]
    fn scim_search_post_uses_read_scope_while_create_post_uses_write_scope() {
        let read = HashSet::from(["scim.read"]);
        let write = HashSet::from(["scim.write"]);
        let general = HashSet::from(["scim"]);

        for path in [
            "/scim/v2/.search",
            "/scim/v2/Users/.search",
            "/scim/v2/Groups/.search",
            "/scim/v2/Devices/.search",
            "/scim/v2/EventSubscriptions/.search",
        ] {
            assert_eq!(
                scim_scope_denial(&axum::http::Method::POST, path, &read),
                None
            );
            assert_eq!(
                scim_scope_denial(&axum::http::Method::POST, path, &write),
                Some(ScimScopeDenial::Read)
            );
        }
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &read),
            Some(ScimScopeDenial::Write)
        );
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &write),
            None
        );
        assert_eq!(
            scim_scope_denial(
                &axum::http::Method::POST,
                "/scim/v2/Users/.search",
                &general,
            ),
            None
        );
    }

    #[tokio::test]
    async fn scim_auth_rejections_use_scim_errors_before_accept_or_body_validation() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode, header},
        };
        use qid_oauth::endpoints::encode_opaque_access_token;
        use tower::ServiceExt;

        let config = scim_auth_test_config();
        let realm = &config.realms[0];

        let (_state_dir, repo) = test_repo("scim-auth-error").await;
        let now = qid_core::util::now_seconds();
        for (jti, scope, audience) in [
            ("read-only", "scim.read", "scim-api"),
            ("write-only", "scim.write", "scim-api"),
            ("non-scim", "openid", "scim-api"),
            ("unbound", "scim.read", "another-api"),
            ("unbound-openid", "openid", "another-api"),
        ] {
            let token = scim_test_access_token(jti, &realm.id, &[scope], audience, now, 60);
            repo.create_access_token(&token).await.unwrap();
        }
        let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
        let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
        let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);

        let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
        let read_bearer = bearer("read-only");
        for (method, credential, accept, media_type, status, challenge) in [
            (
                Method::POST,
                None,
                Some("text/html"),
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(r#"Bearer realm="qid""#),
            ),
            (
                Method::POST,
                Some("Basic dGVzdDp0ZXN0".into()),
                None,
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(r#"Bearer realm="qid""#),
            ),
            (
                Method::POST,
                Some(bearer("unknown")),
                None,
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(
                    r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: token not found""#,
                ),
            ),
            (
                Method::POST,
                Some("Bearer malformed".into()),
                Some("application/scim+json"),
                "application/scim+json",
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                Method::POST,
                Some(read_bearer.clone()),
                Some("application/scim+json;q=0.5, application/json"),
                "application/json",
                StatusCode::FORBIDDEN,
                Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.write""#),
            ),
            (
                Method::GET,
                Some(bearer("write-only")),
                None,
                "application/scim+json",
                StatusCode::FORBIDDEN,
                Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#),
            ),
            (
                Method::GET,
                Some(bearer("non-scim")),
                Some("text/html"),
                "application/scim+json",
                StatusCode::FORBIDDEN,
                Some(r#"Bearer realm="qid", error="insufficient_scope""#),
            ),
            (
                Method::GET,
                Some(bearer("unbound")),
                None,
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(
                    r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
                ),
            ),
            (
                Method::POST,
                Some(bearer("unbound")),
                None,
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(
                    r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
                ),
            ),
            (
                Method::GET,
                Some(bearer("unbound-openid")),
                None,
                "application/scim+json",
                StatusCode::UNAUTHORIZED,
                Some(
                    r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
                ),
            ),
        ] {
            let mut request = Request::builder().method(method).uri("/scim/v2/Users");
            if let Some(credential) = credential {
                request = request.header(header::AUTHORIZATION, credential);
            }
            if let Some(accept) = accept {
                request = request.header(header::ACCEPT, accept);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CONTENT_TYPE], media_type);
            assert_eq!(response.headers()[header::VARY], "Accept");
            assert_eq!(
                response
                    .headers()
                    .get(header::WWW_AUTHENTICATE)
                    .map(|value| value.to_str().unwrap()),
                challenge
            );
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap())
                    .unwrap();
            assert_eq!(
                body,
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                    "status": status.as_str(),
                    "detail": "SCIM authorization failed",
                })
            );
        }

        let authorized_read = Request::get("/scim/v2/Users")
            .header(header::AUTHORIZATION, read_bearer)
            .header(header::ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(authorized_read).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
    }

    #[tokio::test]
    async fn scim_valid_bearer_requests_are_bound_to_token_realm() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode, header},
        };
        use qid_oauth::endpoints::encode_opaque_access_token;
        use tower::ServiceExt;

        let mut config = scim_auth_test_config();
        let mut partner = config.realms[0].clone();
        partner.id = "partner".to_string();
        partner.issuer = "https://id.example.com/realms/partner".to_string();
        config.realms.push(partner);

        let (_state_dir, repo) = test_repo("scim-auth-realm").await;
        let tenant_id = TenantId::from("default");
        for realm in &config.realms {
            let realm_id = RealmId::from(realm.id.clone());
            repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
                .await
                .unwrap();
        }

        let now = qid_core::util::now_seconds();
        for (jti, realm_id) in [("scim-corp", "corp"), ("scim-partner", "partner")] {
            let token = scim_test_access_token(
                jti,
                realm_id,
                &["scim.read", "scim.write"],
                "scim-api",
                now,
                3600,
            );
            repo.create_access_token(&token).await.unwrap();
        }

        let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
        let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
        let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
        let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
        let create = Request::post("/scim/v2/Users")
            .header(header::AUTHORIZATION, bearer("scim-corp"))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(
                json!({"userName": "realm-bound@example.test"}).to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(create).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(created["userName"], "realm-bound@example.test");
        let user_id = created["id"].as_str().expect("created user id");

        for (jti, expected_status) in [
            ("scim-corp", StatusCode::OK),
            ("scim-partner", StatusCode::NOT_FOUND),
        ] {
            let request = Request::get(format!("/scim/v2/Users/{user_id}"))
                .header(header::AUTHORIZATION, bearer(jti))
                .header(header::ACCEPT, "application/scim+json")
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected_status, "token realm: {jti}");
            if expected_status == StatusCode::OK {
                let body: serde_json::Value =
                    serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                        .unwrap();
                assert_eq!(body["id"], user_id);
                assert_eq!(body["userName"], "realm-bound@example.test");
            }
        }
    }

    #[tokio::test]
    async fn scim_root_search_uses_bearer_read_scope_and_token_realm() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode, header},
        };
        use qid_oauth::endpoints::encode_opaque_access_token;
        use tower::ServiceExt;

        let mut config = scim_auth_test_config();
        let mut partner = config.realms[0].clone();
        partner.id = "partner".to_string();
        partner.issuer = "https://id.example.com/realms/partner".to_string();
        config.realms.push(partner);

        let (_state_dir, repo) = test_repo("scim-root-search-auth").await;
        let tenant_id = TenantId::from("default");
        for realm in &config.realms {
            let realm_id = RealmId::from(realm.id.clone());
            repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
                .await
                .unwrap();
        }

        let now = qid_core::util::now_seconds();
        for (jti, realm_id, scope) in [
            ("corp-write", "corp", "scim.write"),
            ("corp-read", "corp", "scim.read"),
            ("partner-write", "partner", "scim.write"),
            ("partner-read", "partner", "scim.read"),
        ] {
            let token = scim_test_access_token(jti, realm_id, &[scope], "scim-api", now, 3600);
            repo.create_access_token(&token).await.unwrap();
        }

        let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
        let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
        let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
        let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));

        for (jti, path, body) in [
            (
                "corp-write",
                "/scim/v2/Users",
                json!({"userName": "corp-root-search@example.test"}),
            ),
            (
                "corp-write",
                "/scim/v2/Groups",
                json!({"displayName": "corp-search-group"}),
            ),
            (
                "partner-write",
                "/scim/v2/Users",
                json!({"userName": "partner-root-search@example.test"}),
            ),
        ] {
            let request = Request::post(path)
                .header(header::AUTHORIZATION, bearer(jti))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .header(header::ACCEPT, "application/scim+json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "create via {jti}");
        }

        let search_body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "count": 100
        })
        .to_string();
        for (jti, requested_realm, expected_total, expected_user, expected_group) in [
            (
                "corp-read",
                "partner",
                2,
                "corp-root-search@example.test",
                Some("corp-search-group"),
            ),
            (
                "partner-read",
                "corp",
                1,
                "partner-root-search@example.test",
                None,
            ),
        ] {
            let request = Request::post(format!("/scim/v2/.search?realm={requested_realm}"))
                .header(header::AUTHORIZATION, bearer(jti))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .header(header::ACCEPT, "application/scim+json")
                .body(Body::from(search_body.clone()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "search via {jti}");
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(body["totalResults"], expected_total);
            let resources = body["Resources"].as_array().expect("SCIM resources");
            let users = resources
                .iter()
                .filter_map(|resource| resource["userName"].as_str())
                .collect::<HashSet<_>>();
            let groups = resources
                .iter()
                .filter_map(|resource| resource["displayName"].as_str())
                .collect::<HashSet<_>>();
            assert_eq!(users, HashSet::from([expected_user]));
            assert_eq!(groups, expected_group.into_iter().collect());
        }

        for credential in [None, Some(bearer("unknown"))] {
            let mut request = Request::post("/scim/v2/.search");
            if let Some(credential) = credential {
                request = request.header(header::AUTHORIZATION, credential);
            }
            let request = request
                .header(header::CONTENT_TYPE, "application/scim+json")
                .header(header::ACCEPT, "application/scim+json")
                .body(Body::from(search_body.clone()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        let filtered_body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "filter": "meta.resourceType eq \"Group\"",
        })
        .to_string();
        let request = Request::post("/scim/v2/.search?realm=partner")
            .header(header::AUTHORIZATION, bearer("corp-read"))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(filtered_body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(body["totalResults"], 1);
        let resources = body["Resources"].as_array().expect("SCIM resources");
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0]["displayName"], "corp-search-group");

        let denied_search = Request::post("/scim/v2/.search")
            .header(header::AUTHORIZATION, bearer("corp-write"))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(search_body))
            .unwrap();
        let response = app.oneshot(denied_search).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#
        );
    }

    fn configure_policy_bundle(config: &mut QidConfig, state_dir: &Path, mode: &str) {
        std::fs::create_dir_all(state_dir.join("policies")).expect("policy directory");
        std::fs::write(
            state_dir.join("policies/authenticated-read.json"),
            serde_json::json!({
                "version": "1",
                "default_decision": "deny",
                "rules": [{
                    "name": "allow-qpx-e2e",
                    "type": "allow",
                    "action": "forward.direct",
                    "resource_host": "*"
                }]
            })
            .to_string(),
        )
        .expect("policy file");
        config.realms[0].policy.bundles = vec![qid_core::config::PolicyBundleConfig {
            name: "authenticated-read".to_string(),
            source: "file://policies/authenticated-read.json".to_string(),
            mode: mode.to_string(),
        }];
    }

    #[cfg(feature = "otel-otlp")]
    #[tokio::test]
    async fn https_tracing_uses_the_daemon_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut config = ObservabilityConfig::default();
        config.tracing.endpoint = Some("https://localhost:4317".into());
        let logging = qid_observability::init_logging(&config).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), logging.shutdown())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn file_storage_distributed_cache_warning_detection() {
        let mut config = minimal_config();
        config.ops.cache.kind = "redis".to_string();
        config.ops.cache.endpoints = vec!["redis://127.0.0.1:6379".to_string()];
        config.storage.primary.r#type = "file".to_string();

        assert!(file_storage_uses_distributed_cache(
            &config,
            "/var/lib/qid/store.json"
        ));

        config.storage.primary.r#type = "sqlite".to_string();
        assert!(!file_storage_uses_distributed_cache(
            &config,
            "sqlite:/var/lib/qid/qid.db"
        ));

        config.ops.cache.kind = "disabled".to_string();
        assert!(!file_storage_uses_distributed_cache(
            &config,
            "/var/lib/qid/store.json"
        ));
    }

    fn network_aaa_config(auth_bind: String) -> QidConfig {
        let mut config = minimal_config();
        config.profile = DeploymentProfile::NetworkAaa;
        let network_aaa = &mut config.realms[0].protocols.network_aaa;
        network_aaa.radius = true;
        network_aaa.radius_authentication_bind = Some(auth_bind);
        network_aaa.shared_secret = Some("0123456789abcdef".to_string());
        config
    }

    async fn test_repo(name: &str) -> (TempDir, Arc<AnyRepository>) {
        let state_dir = test_state_dir(name);
        let store_path = state_dir.path().join("store.json");
        let repo = Arc::new(
            AnyRepository::connect(store_path.to_str().expect("valid store path"))
                .await
                .expect("repository should initialize"),
        );
        (state_dir, repo)
    }

    fn scim_auth_test_config() -> QidConfig {
        let mut config = minimal_config();
        let realm = &mut config.realms[0];
        realm.protocols.scim.enabled = true;
        realm.protocols.scim.cursor_secret = Some("0123456789abcdef0123456789abcdef".into());
        realm.protocols.oauth.resource_servers = vec![
            serde_json::from_value(json!({
                "audience": "scim-api",
                "scopes": ["scim.read", "scim.write"],
            }))
            .unwrap(),
        ];
        config
    }

    fn scim_test_access_token(
        jti: &str,
        realm_id: &str,
        scopes: &[&str],
        audience: &str,
        now: u64,
        lifetime_seconds: u64,
    ) -> AccessToken {
        AccessToken {
            jti: jti.into(),
            family_id: None,
            user_id: "test-user".into(),
            client_id: "test-client".into(),
            client_registration_id: None,
            realm_id: realm_id.into(),
            pairwise_subject: None,
            scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
            audience: vec![audience.into()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            token_format: TokenFormat::Opaque,
            expires_at: now + lifetime_seconds,
            revoked: false,
            issued_at: now,
        }
    }

    #[tokio::test]
    async fn request_id_is_echoed_on_early_rejection() {
        use qid_crypto::LocalSigner;
        use tower::ServiceExt;

        let config = minimal_config();
        let (_state_dir, repo) = test_repo("request-id-early-rejection").await;
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        let state: AppState = Arc::new(
            SharedState::new(config.clone(), repo, signer, json!({}))
                .expect("state should initialize"),
        );
        let app = with_http_middleware(
            Router::<AppState>::new().route("/health", get(|| async { "ok" })),
            &config,
            state,
        );

        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/health")
            .header("early-data", "1")
            .header("x-request-id", "req+daemon/reject")
            .body(axum::body::Body::empty())
            .expect("request");
        let response = app.oneshot(request).await.expect("response");

        assert_eq!(response.status(), axum::http::StatusCode::TOO_EARLY);
        assert_eq!(
            response
                .headers()
                .get("early-data")
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            response
                .headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some("req+daemon/reject")
        );
    }

    fn free_udp_bind() -> Option<String> {
        let socket = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return None,
            Err(error) => panic!("free UDP port: {error}"),
        };
        Some(socket.local_addr().expect("local UDP address").to_string())
    }

    fn rcgen_self_signed_cert_b64(key_pair: &rcgen::KeyPair, domain: &str) -> String {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).expect("cert params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        let cert = params.self_signed(key_pair).expect("self-signed cert");
        STANDARD.encode(cert.der())
    }

    fn es256_cert_and_jwk(domain: &str, kid: &str) -> (String, String, qid_crypto::jwk::Jwk) {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("es256 key");
        let private_pem = key_pair.serialize_pem();
        let cert_b64 = rcgen_self_signed_cert_b64(&key_pair, domain);
        let jwk = qid_crypto::jwk::es256_jwk_from_pem(kid, &private_pem).expect("es256 jwk");
        (cert_b64, private_pem, jwk)
    }

    fn eddsa_cert_and_jwk(domain: &str, kid: &str) -> (String, String, qid_crypto::jwk::Jwk) {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("eddsa key");
        let private_pem = key_pair.serialize_pem();
        let cert_b64 = rcgen_self_signed_cert_b64(&key_pair, domain);
        let jwk = qid_crypto::jwk::eddsa_jwk_from_pem(kid, &private_pem).expect("eddsa jwk");
        (cert_b64, private_pem, jwk)
    }

    fn oid4vp_test_config_with_x5c(x5c: Vec<String>) -> QidConfig {
        let mut config = minimal_config();
        let mut issuer = config.realms[0].clone();
        issuer.id = "issuer".to_string();
        issuer.issuer = "https://id.example.com/realms/issuer".to_string();
        config.realms[0].protocols.vc.verifier.enabled = true;
        config.realms[0].protocols.vc.verifier.client_id =
            Some("x509_san_dns:verifier.example.com".to_string());
        config.realms[0].protocols.vc.verifier.verifier_key_ref = Some("vc-verifier".to_string());
        config.realms[0].protocols.vc.verifier.x5c = x5c;
        config.realms[0].protocols.vc.verifier.issuer_realm_id = Some("issuer".to_string());
        config.realms[0].protocols.vc.verifier.vct =
            Some("https://id.example.com/vc/v1/types/qid_identity/v1".to_string());
        config.realms[0].protocols.vc.verifier.requested_claims = vec!["email".to_string()];
        config.realms[0].protocols.vc.verifier.request_uri_base =
            Some("https://id.example.com/vc/v1/verifier/request".to_string());
        config.realms[0].protocols.vc.verifier.response_uri =
            Some("https://verifier.example.com/direct_post".to_string());
        config.realms[0].protocols.vc.verifier.session_ttl_seconds = Some(600);
        config.realms[0].protocols.vc.verifier.request_audience =
            Some("api://qid/vc-verifier-request".to_string());
        config.realms[0]
            .protocols
            .vc
            .verifier
            .max_presentation_bytes = Some(65_536);
        config.realms[0]
            .protocols
            .vc
            .verifier
            .key_binding_max_age_seconds = Some(300);
        config.realms[0].protocols.vc.verifier.clock_skew_seconds = Some(60);
        config.realms[0].protocols.vc.verifier.client_metadata = Some(json!({
            "vp_formats_supported": {"dc+sd-jwt": {
                "sd-jwt_alg_values": ["ES256", "EdDSA", "RS256"],
                "kb-jwt_alg_values": ["ES256", "EdDSA", "RS256"]
            }}
        }));
        config.realms.push(issuer);
        config
    }

    #[test]
    fn oid4vp_signing_material_requires_supported_request_and_issuer_algorithms() {
        let (cert_b64, request_pem, request_jwk) =
            es256_cert_and_jwk("verifier.example.com", "request");
        let config = oid4vp_test_config_with_x5c(vec![cert_b64]);

        let issuer_key = qid_crypto::jwk::generate_es256("issuer").unwrap();
        let request_signer: Arc<dyn Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("request", request_pem.as_bytes()).unwrap(),
        );
        let issuer_signer: Arc<dyn Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("issuer", issuer_key.private_pem.as_bytes())
                .unwrap(),
        );
        let issuer_signers = BTreeMap::from([("issuer".to_string(), issuer_signer.clone())]);
        let verifier_signers = BTreeMap::from([("corp".to_string(), request_signer.clone())]);
        let verifier_jwks = BTreeMap::from([("corp".to_string(), request_jwk.clone())]);
        validate_vc_verifier_signing_material(
            &config,
            &issuer_signers,
            &verifier_signers,
            &verifier_jwks,
        )
        .unwrap();

        let unsupported: Arc<dyn Signer> = Arc::new(qid_crypto::LocalSigner::from_secret(
            "request",
            b"test secret",
        ));
        let invalid_verifier = BTreeMap::from([("corp".to_string(), unsupported.clone())]);
        // Unsupported signer fails even when the JWK map still matches the leaf.
        assert!(
            validate_vc_verifier_signing_material(
                &config,
                &issuer_signers,
                &invalid_verifier,
                &verifier_jwks,
            )
            .is_err()
        );
        let invalid_issuer = BTreeMap::from([("issuer".to_string(), unsupported)]);
        assert!(
            validate_vc_verifier_signing_material(
                &config,
                &invalid_issuer,
                &verifier_signers,
                &verifier_jwks,
            )
            .is_err()
        );

        let mut bad_metadata = config.clone();
        bad_metadata.realms[0].protocols.vc.verifier.client_metadata = Some(json!({
            "vp_formats_supported": {"dc+sd-jwt": {
                "sd-jwt_alg_values": ["EdDSA"],
                "kb-jwt_alg_values": ["ES256"]
            }}
        }));
        assert!(
            validate_vc_verifier_signing_material(
                &bad_metadata,
                &issuer_signers,
                &verifier_signers,
                &verifier_jwks,
            )
            .is_err()
        );
    }

    #[test]
    fn oid4vp_verifier_leaf_binding_matches_active_key() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        // ES256: matching leaf passes, mismatched key fails.
        let (cert_b64, request_pem, request_jwk) =
            es256_cert_and_jwk("verifier.example.com", "request");
        let config = oid4vp_test_config_with_x5c(vec![cert_b64.clone()]);
        let request_signer: Arc<dyn Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("request", request_pem.as_bytes()).unwrap(),
        );
        let issuer_key = qid_crypto::jwk::generate_es256("issuer").unwrap();
        let issuer_signer: Arc<dyn Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("issuer", issuer_key.private_pem.as_bytes())
                .unwrap(),
        );
        let issuer_signers = BTreeMap::from([("issuer".to_string(), issuer_signer)]);
        let verifier_signers = BTreeMap::from([("corp".to_string(), request_signer)]);
        let verifier_jwks = BTreeMap::from([("corp".to_string(), request_jwk.clone())]);
        validate_vc_verifier_signing_material(
            &config,
            &issuer_signers,
            &verifier_signers,
            &verifier_jwks,
        )
        .unwrap();

        // Signer mismatch: same cert, different active JWK fails closed.
        let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
        let mismatched_jwks = BTreeMap::from([("corp".to_string(), other_jwk)]);
        let err = validate_vc_verifier_signing_material(
            &config,
            &issuer_signers,
            &verifier_signers,
            &mismatched_jwks,
        )
        .expect_err("signer mismatch must fail");
        assert!(
            err.to_string().contains("does not match"),
            "mismatch must be actionable, got: {err}"
        );

        // Malformed DER fails closed without exposing key material.
        let mut malformed = config.clone();
        malformed.realms[0].protocols.vc.verifier.x5c =
            vec![STANDARD.encode(b"not a DER certificate")];
        assert!(
            validate_vc_verifier_signing_material(
                &malformed,
                &issuer_signers,
                &verifier_signers,
                &verifier_jwks,
            )
            .is_err()
        );

        // EdDSA: matching leaf passes, mismatched key fails.
        let (eddsa_b64, eddsa_pem, eddsa_jwk) =
            eddsa_cert_and_jwk("verifier.example.com", "eddsa-request");
        let eddsa_config = oid4vp_test_config_with_x5c(vec![eddsa_b64]);
        let eddsa_signer: Arc<dyn Signer> = Arc::new(
            qid_crypto::LocalSigner::from_eddsa_pem("eddsa-request", eddsa_pem.as_bytes()).unwrap(),
        );
        let eddsa_signers = BTreeMap::from([("corp".to_string(), eddsa_signer.clone())]);
        let eddsa_jwks = BTreeMap::from([("corp".to_string(), eddsa_jwk)]);
        validate_vc_verifier_signing_material(
            &eddsa_config,
            &issuer_signers,
            &eddsa_signers,
            &eddsa_jwks,
        )
        .unwrap();
        let (_, _, other_eddsa_jwk) = eddsa_cert_and_jwk("verifier.example.com", "other-eddsa");
        let mismatched_eddsa = BTreeMap::from([("corp".to_string(), other_eddsa_jwk)]);
        assert!(
            validate_vc_verifier_signing_material(
                &eddsa_config,
                &issuer_signers,
                &eddsa_signers,
                &mismatched_eddsa,
            )
            .is_err()
        );

        // RS256 (KMS-style public JWK): matching leaf passes, mismatched key fails.
        struct Rs256StubSigner;
        impl Signer for Rs256StubSigner {
            fn sign(&self, _claims: &qid_core::jwt::JwtClaims) -> anyhow::Result<String> {
                anyhow::bail!("stub signer does not sign")
            }
            fn sign_with_typ(
                &self,
                _claims: &qid_core::jwt::JwtClaims,
                _typ: &str,
            ) -> anyhow::Result<String> {
                anyhow::bail!("stub signer does not sign")
            }
            fn decode_signature_only(
                &self,
                _token: &str,
            ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
                anyhow::bail!("stub signer does not verify")
            }
            fn decode_with_aud(
                &self,
                _token: &str,
                _expected_audience: &str,
            ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
                anyhow::bail!("stub signer does not verify")
            }
            fn algorithm(&self) -> &'static str {
                "RS256"
            }
        }
        let rsa_cert_b64 = "MIIDQDCCAiigAwIBAgIUeQBE02ifYcLJl5nIFHWorLTB9RwwDQYJKoZIhvcNAQELBQAwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAxWhcNMzYxMjA4MTczMTAxWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJEQPC0IV1rUL/L0us0Pomn4RgqjCVRkILn2KkpzVWHa7l2erd7QSfNY0+o5lLWVWYJQmBTGGyl/AFiGPNuZ5N4nIOuCBMungiGNWZmKYknLxqbR19BVv+u4U8TLTHJ0LAh0MJetvRqsKEkRWN/3UmygkHuQGsnbpzIaH8r125kg4G/pmXNzwcW58ysKLv3Ndc6xJR3j/Tli7iu0QoSPNrGSgyY1ZAovArtozHU15D35yTTQS21vSzVQSv8IgIZdNX3lNGxlhKj6F1O0gK4SheR1S0yHNdgLeyi3Ps88LBoqmDGpuM8n7gUkZFuBgMLg8O5YC2A3dFKmSgSRIn/4AI8CAwEAAaN0MHIwHQYDVR0OBBYEFArG1dMMOkdGinOU+UiEI0S87WfGMB8GA1UdIwQYMBaAFArG1dMMOkdGinOU+UiEI0S87WfGMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBAE1uGFDZNwfEuIlDkC7ZxuH42m8R4xnDSzgpBHFkKAGvgCIEuP+gZ2JtCxS31KJKpW7qE7m+H4YN9/hu/Ie/Ni4sixVUKtXeA9oMmSFNVGQiXk0RNm9GyjUCQRcyLs16mQkv6FQm58LFBHyTGiLQDJgM+/85UEo5iSxi/at/lXD1Lp1LHIgXpx3HIkQasoE7bokIxREZ8n9IaqZGtMppEU2lcLKAC/u15uE7ydmeYkfh4fIwuJeuZz+cPenKH5BPe0bes/2IIQXqWApJgp2VeQT3P0rGlVHLqqV/bOS7SNhTwAuqJN8hHfPVhd2LDt3/CTggBQbJcsT7y+lUU/ZCJhg=";
        let rsa_n = "kRA8LQhXWtQv8vS6zQ-iafhGCqMJVGQgufYqSnNVYdruXZ6t3tBJ81jT6jmUtZVZglCYFMYbKX8AWIY825nk3icg64IEy6eCIY1ZmYpiScvGptHX0FW_67hTxMtMcnQsCHQwl629GqwoSRFY3_dSbKCQe5AaydunMhofyvXbmSDgb-mZc3PBxbnzKwou_c11zrElHeP9OWLuK7RChI82sZKDJjVkCi8Cu2jMdTXkPfnJNNBLbW9LNVBK_wiAhl01feU0bGWEqPoXU7SArhKF5HVLTIc12At7KLc-zzwsGiqYMam4zyfuBSRkW4GAwuDw7lgLYDd0UqZKBJEif_gAjw";
        let rsa_jwk = qid_crypto::jwk::Jwk {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: Some(rsa_n.to_string()),
            e: Some("AQAB".to_string()),
            kid: "rsa-request".to_string(),
            use_: Some("sig".to_string()),
            alg: Some("RS256".to_string()),
        };
        let rsa_config = oid4vp_test_config_with_x5c(vec![rsa_cert_b64.to_string()]);
        // KMS-style: the request signer is the configured public JWK's algorithm
        // view; key match is enforced through the JWK map.
        let rsa_signer: Arc<dyn Signer> = Arc::new(Rs256StubSigner);
        let rsa_signers = BTreeMap::from([("corp".to_string(), rsa_signer.clone())]);
        let rsa_jwks = BTreeMap::from([("corp".to_string(), rsa_jwk.clone())]);
        validate_vc_verifier_signing_material(
            &rsa_config,
            &issuer_signers,
            &rsa_signers,
            &rsa_jwks,
        )
        .unwrap();
        assert!(verifier_leaf_key_matches_jwk(
            &STANDARD.decode(rsa_cert_b64).expect("rsa der"),
            &rsa_jwk
        ));
        let mut wrong_rsa_jwk = rsa_jwk.clone();
        wrong_rsa_jwk.n = Some("AQAB".to_string());
        assert!(!verifier_leaf_key_matches_jwk(
            &STANDARD.decode(rsa_cert_b64).expect("rsa der"),
            &wrong_rsa_jwk
        ));
        let wrong_rsa_jwks = BTreeMap::from([("corp".to_string(), wrong_rsa_jwk)]);
        assert!(
            validate_vc_verifier_signing_material(
                &rsa_config,
                &issuer_signers,
                &rsa_signers,
                &wrong_rsa_jwks,
            )
            .is_err()
        );
        // Key-type mismatch (RSA leaf with ES256 JWK) must also fail.
        let rsa_mismatch_jwks = BTreeMap::from([("corp".to_string(), request_jwk)]);
        assert!(
            validate_vc_verifier_signing_material(
                &rsa_config,
                &issuer_signers,
                &rsa_signers,
                &rsa_mismatch_jwks,
            )
            .is_err()
        );
    }

    #[test]
    fn oid4vp_verifier_leaf_binding_accepts_compressed_p256_point() {
        use base64::{
            Engine,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };

        // Self-signed P-256 x5c fixture with a compressed SPKI point and DNS SAN.
        const CERT: &str = "MIIBlTCCATygAwIBAgIUdcRSlmPandPGv7aIlBjTUj22l38wCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wIBcNMjYxMjExMTkzODMwWhgPMjEyNjExMTcxOTM4MzBaMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADz/tFsyCO0CiRmAZGnNp6d7lh6b36iMROIp0QfK5Un3WjdDByMB0GA1UdDgQWBBRmULJTzPA6M3Guo8JZGfi+8jqE9TAfBgNVHSMEGDAWgBRmULJTzPA6M3Guo8JZGfi+8jqE9TAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIEQDV/dsfptuPjpQZCNribyYY3S/OT8BJnfe0AnhBjovAiAOO8mvoxI/N/BoMq3V2zbOhMP4SbpGOiX64uHG8/psMA==";
        let certificate = STANDARD
            .decode(CERT)
            .expect("compressed certificate fixture");
        let (remaining, parsed) =
            x509_parser::parse_x509_certificate(&certificate).expect("certificate parses");
        assert!(remaining.is_empty());
        let x509_parser::public_key::PublicKey::EC(point) = parsed.public_key().parsed().unwrap()
        else {
            panic!("fixture must have an EC public key");
        };
        let point = point.data().to_vec();
        assert_eq!(point.len(), 33);
        assert!(point[0] == 0x02 || point[0] == 0x03);
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("valid P-256 point");
        let normalized = key.to_sec1_point(false);
        let (Some(x), Some(y)) = (normalized.x(), normalized.y()) else {
            panic!("P-256 coordinates must be present");
        };
        let jwk = qid_crypto::jwk::Jwk {
            kty: "EC".to_string(),
            crv: Some("P-256".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
            n: None,
            e: None,
            kid: "compressed-test".to_string(),
            use_: None,
            alg: Some("ES256".to_string()),
        };
        assert!(verifier_leaf_key_matches_jwk(&certificate, &jwk));

        // Test altered points in place: this helper checks only SPKI key
        // binding, not certificate signatures or trust paths.
        fn with_replaced_point(certificate: &[u8], previous: &[u8], next: &[u8]) -> Vec<u8> {
            assert_eq!(previous.len(), next.len());
            let mut matches = certificate
                .windows(previous.len())
                .enumerate()
                .filter(|(_, bytes)| *bytes == previous);
            let (offset, _) = matches.next().expect("SPKI point occurs in certificate");
            assert!(matches.next().is_none(), "SPKI point must be unique");
            let mut changed = certificate.to_vec();
            changed[offset..offset + next.len()].copy_from_slice(next);
            changed
        }

        let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
        assert!(!verifier_leaf_key_matches_jwk(&certificate, &other_jwk));

        for prefix in [0x04, 0x05, 0x06] {
            let mut malformed = point.clone();
            malformed[0] = prefix;
            let changed = with_replaced_point(&certificate, &point, &malformed);
            assert!(!verifier_leaf_key_matches_jwk(&changed, &jwk));
        }

        let mut off_curve = None;
        for delta in 1u16..=255 {
            let mut candidate = point.clone();
            candidate[0] = 0x02;
            candidate[32] = candidate[32].wrapping_add(delta as u8);
            if p256::ecdsa::VerifyingKey::from_sec1_bytes(&candidate).is_err() {
                off_curve = Some(candidate);
                break;
            }
        }
        let off_curve = off_curve.expect("compressed off-curve test point");
        let changed = with_replaced_point(&certificate, &point, &off_curve);
        assert!(!verifier_leaf_key_matches_jwk(&changed, &jwk));

        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
        let wrong_curve = STANDARD
            .decode(rcgen_self_signed_cert_b64(&p384, "verifier.example.com"))
            .expect("P-384 certificate");
        assert!(!verifier_leaf_key_matches_jwk(&wrong_curve, &jwk));
    }

    #[test]
    fn default_local_signer_writes_es256_key_path() {
        let config = minimal_config();
        let state_dir = test_state_dir("default");

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert!(state_dir.path().join("signing-key.pem").exists());
        assert_eq!(material.signer.algorithm(), "ES256");
        assert_eq!(material.jwks["keys"][0]["kid"], "default");
    }

    #[test]
    fn audit_keyrings_never_supply_primary_tokens_or_jwks() {
        let mut config = minimal_config();
        let audit_jwk = generate_es256("ha-audit").unwrap().public_jwk;
        config.crypto.keyrings.push(KeyringConfig {
            name: "ha-audit".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["audit_log".into()],
            signer: SignerConfig {
                r#type: "kms".into(),
                // Cannot reach AWS even if a regression attempts to connect to this ring.
                uri: Some("aws-kms://invalid-test-key-id".into()),
                public_jwk: Some(serde_json::to_value(audit_jwk).unwrap()),
                ..Default::default()
            },
            rotation: Default::default(),
        });
        let token_ring = KeyringConfig {
            name: "ha-oidc".into(),
            realm_id: Some("corp".into()),
            purposes: Vec::new(), // Exercise the first eligible ring fallback.
            signer: Default::default(),
            rotation: Default::default(),
        };
        for token_ring in [None, Some(token_ring)] {
            let kid = match token_ring {
                Some(ring) => {
                    config.crypto.keyrings.push(ring);
                    "ha-oidc"
                }
                None => "default",
            };
            let state_dir = test_state_dir(kid);
            let material = initialize_signing_material(&config, state_dir.path()).unwrap();
            let keys = material.jwks["keys"].as_array().unwrap();
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0]["kid"], kid);
            let claims =
                serde_json::from_value(json!({"exp": qid_core::util::now_seconds() + 600}))
                    .unwrap();
            let token = material.signer.sign(&claims).unwrap();
            let token_data = material.signer.decode_signature_only(&token).unwrap();
            assert_eq!(token_data.header.kid.as_deref(), Some(kid));
        }
    }

    #[test]
    fn dedicated_audit_rings_stay_out_while_mixed_rings_remain_available() {
        // A dedicated single-purpose audit ring never supplies tokens or JWKS,
        // while a mixed-purpose ring keeps its pre-existing token use. The
        // worker rejects the mixed ring for audit signing because audit
        // requires a dedicated key.
        let audit_jwk = generate_es256("ha-audit").unwrap().public_jwk;
        let dedicated = KeyringConfig {
            name: "ha-audit".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["audit_log".into()],
            signer: SignerConfig {
                r#type: "kms".into(),
                // Cannot reach AWS even if a regression attempts to connect to this ring.
                uri: Some("aws-kms://invalid-test-key-id".into()),
                public_jwk: Some(serde_json::to_value(audit_jwk).unwrap()),
                ..Default::default()
            },
            rotation: Default::default(),
        };
        let mixed = KeyringConfig {
            name: "ha-mixed".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["audit_log".into(), "oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        };
        for order in ["dedicated-first", "mixed-first"] {
            let mut config = minimal_config();
            // Exercise both orderings, including an audit ring preceding the token ring.
            if order == "dedicated-first" {
                config.crypto.keyrings.push(dedicated.clone());
                config.crypto.keyrings.push(mixed.clone());
            } else {
                config.crypto.keyrings.push(mixed.clone());
                config.crypto.keyrings.push(dedicated.clone());
            }
            let state_dir = test_state_dir(order);
            let material = initialize_signing_material(&config, state_dir.path()).unwrap();
            let kids: Vec<&str> = material.jwks["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| key["kid"].as_str().unwrap())
                .collect();
            assert_eq!(kids, vec!["ha-mixed"], "order {order}");
            let claims =
                serde_json::from_value(json!({"exp": qid_core::util::now_seconds() + 600}))
                    .unwrap();
            let token = material.signer.sign(&claims).unwrap();
            let token_data = material.signer.decode_signature_only(&token).unwrap();
            assert_eq!(token_data.header.kid.as_deref(), Some("ha-mixed"));
        }
    }

    #[test]
    fn configured_local_eddsa_keyring_is_used() {
        let mut config = minimal_config();
        config.crypto.default_alg = "EdDSA".to_string();
        config.crypto.keyrings = vec![KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        }];
        let state_dir = test_state_dir("eddsa");

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert!(
            state_dir
                .path()
                .join("signing-key-corp-main-EdDSA.pem")
                .exists()
        );
        assert_eq!(material.signer.algorithm(), "EdDSA");
        assert_eq!(material.jwks["keys"][0]["kid"], "corp-main");
        assert_eq!(material.jwks["keys"][0]["alg"], "EdDSA");
        assert!(material.pep_assertion_signers.is_empty());
    }

    #[test]
    fn vc_keys_are_realm_isolated_and_published_without_changing_primary() {
        let mut config = minimal_config();
        config.crypto.default_alg = "EdDSA".into();
        let mut second = config.realms[0].clone();
        second.id = "wallet".into();
        second.issuer = "https://id.example.com/realms/wallet".into();
        config.realms.push(second);
        for realm in &mut config.realms {
            let name = format!("{}-vc", realm.id);
            realm.protocols.vc.issuer_key_ref = Some(name.clone());
            config.crypto.keyrings.push(KeyringConfig {
                name,
                realm_id: Some(realm.id.clone()),
                purposes: vec!["other:vc_issuer".into()],
                signer: Default::default(),
                rotation: Default::default(),
            });
        }
        config.crypto.keyrings.push(KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        });
        let state_dir = test_state_dir("vc-realms");
        let material = initialize_signing_material(&config, state_dir.path()).unwrap();
        let claims: qid_core::jwt::JwtClaims = serde_json::from_value(
            json!({"iss": "test", "exp": qid_core::util::now_seconds() + 600}),
        )
        .unwrap();
        let primary_token = material.signer.sign(&claims).unwrap();
        assert_eq!(
            material
                .signer
                .decode_signature_only(&primary_token)
                .unwrap()
                .header
                .kid
                .as_deref(),
            Some("oidc-primary")
        );
        for realm in &config.realms {
            let signer = &material.vc_issuer_signers[&realm.id];
            assert!(signer.decode_signature_only(&primary_token).is_err());
            let token = signer.sign(&claims).unwrap();
            assert!(material.signer.decode_signature_only(&token).is_err());
            let key = material.jwks["keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["kid"] == format!("{}-vc", realm.id))
                .unwrap();
            let jwk = serde_json::from_value(key.clone()).unwrap();
            qid_crypto::jwt::verify_jwt_signature_with_jwk(&token, &jwk, "EdDSA").unwrap();
            for (other, signer) in &material.vc_issuer_signers {
                if other != &realm.id {
                    assert!(signer.decode_signature_only(&token).is_err());
                }
            }
        }
        // Missing/ambiguous references fail before creating or loading any keys.
        config.realms[0].protocols.vc.issuer_key_ref = Some("missing".into());
        assert!(initialize_signing_material(&config, state_dir.path()).is_err());
        config.realms[0].protocols.vc.issuer_key_ref = Some("corp-vc".into());
        config.crypto.keyrings[1].name = "corp/vc".into();
        config.crypto.keyrings[0].name = "corp_vc".into();
        config.realms[0].protocols.vc.issuer_key_ref = Some("corp_vc".into());
        config.realms[1].protocols.vc.issuer_key_ref = Some("corp/vc".into());
        assert!(
            initialize_signing_material(&config, state_dir.path())
                .err()
                .unwrap()
                .to_string()
                .contains("same local key path")
        );
        config.crypto.keyrings[0].name = "Corp-vc".into();
        config.crypto.keyrings[1].name = "corp-vc".into();
        config.realms[0].protocols.vc.issuer_key_ref = Some("Corp-vc".into());
        config.realms[1].protocols.vc.issuer_key_ref = Some("corp-vc".into());
        assert!(
            initialize_signing_material(&config, state_dir.path())
                .err()
                .unwrap()
                .to_string()
                .contains("same local key path")
        );
    }

    #[test]
    fn configured_pep_assertion_keyring_is_loaded_as_realm_signer_and_published() {
        let mut config = minimal_config();
        config.crypto.default_alg = "EdDSA".to_string();
        config.crypto.keyrings = vec![
            KeyringConfig {
                name: "corp-main".to_string(),
                realm_id: Some("corp".to_string()),
                purposes: vec!["oidc_token".to_string()],
                signer: SignerConfig::default(),
                rotation: RotationConfig::default(),
            },
            KeyringConfig {
                name: "corp-pep-assertion".to_string(),
                realm_id: Some("corp".to_string()),
                purposes: vec!["pep_assertion".to_string()],
                signer: SignerConfig::default(),
                rotation: RotationConfig::default(),
            },
        ];
        let state_dir = test_state_dir("pep-assertion");

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert_eq!(material.signer.algorithm(), "EdDSA");
        assert!(material.pep_assertion_signers.contains_key("corp"));
        assert_eq!(
            material
                .pep_assertion_signers
                .get("corp")
                .expect("PEP signer")
                .algorithm(),
            "EdDSA"
        );
        let kids = material.jwks["keys"]
            .as_array()
            .expect("jwks keys")
            .iter()
            .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>();
        assert!(kids.contains(&"corp-main"));
        assert!(kids.contains(&"corp-pep-assertion"));
    }

    #[test]
    fn passphrase_config_writes_encrypted_local_signing_key() {
        let mut config = minimal_config();
        let state_dir = test_state_dir("encrypted-generate");
        let passphrase_path = state_dir.path().join("passphrase.txt");
        std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
        config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert_eq!(material.signer.algorithm(), "ES256");
        assert!(state_dir.path().join("signing-key.pem.enc").exists());
        assert!(!state_dir.path().join("signing-key.pem").exists());
        assert!(state_dir.path().join("signing-key.pub.pem").exists());
        let encrypted = std::fs::read_to_string(state_dir.path().join("signing-key.pem.enc"))
            .expect("encrypted key");
        assert!(!encrypted.contains("PRIVATE KEY"));
    }

    #[test]
    fn encrypted_successor_key_is_published_for_jwks_overlap() {
        let mut config = minimal_config();
        config.crypto.keyrings = vec![KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        }];
        let state_dir = test_state_dir("encrypted-successor");
        let passphrase_path = state_dir.path().join("passphrase.txt");
        std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
        config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

        let protector = PassphraseProtector::new(b"test-passphrase".to_vec()).expect("protector");
        let successor = generate_es256("corp-main-next").expect("successor key");
        let encrypted = protector
            .seal(&successor.private_pem, &successor.kid, "ES256")
            .expect("encrypted successor");
        std::fs::write(
            state_dir
                .path()
                .join("signing-key-corp-main-ES256-corp-main-next.pem.enc"),
            serialize_encrypted_key(&encrypted).expect("successor serialization"),
        )
        .expect("successor key file");

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");
        let kids = material.jwks["keys"]
            .as_array()
            .expect("jwks keys")
            .iter()
            .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>();

        assert_eq!(material.signer.algorithm(), "ES256");
        assert!(kids.contains(&"corp-main"));
        assert!(kids.contains(&"corp-main-next"));
    }

    #[test]
    fn passphrase_config_migrates_plaintext_local_signing_key() {
        let mut config = minimal_config();
        let state_dir = test_state_dir("encrypted-migrate");
        let passphrase_path = state_dir.path().join("passphrase.txt");
        std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
        let generated = generate_es256("default").expect("generated key");
        std::fs::write(
            state_dir.path().join("signing-key.pem"),
            &generated.private_pem,
        )
        .expect("plaintext key");
        std::fs::write(
            state_dir.path().join("signing-key.pub.pem"),
            &generated.public_pem,
        )
        .expect("public key");
        config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert_eq!(material.signer.algorithm(), "ES256");
        assert!(state_dir.path().join("signing-key.pem.enc").exists());
        assert!(state_dir.path().join("signing-key.pem.bak").exists());
        assert!(!state_dir.path().join("signing-key.pem").exists());
    }

    #[test]
    fn notification_transport_is_absent_without_configuration() {
        let config = minimal_config();
        assert!(
            compose_notification_transport(&config)
                .expect("absent notification composes")
                .is_none()
        );
    }

    #[test]
    fn notification_transport_composes_https_and_rejects_bad_provider() {
        let mut config = minimal_config();
        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: "https://hooks.example.com/notify".to_string(),
            timeout_seconds: 5,
            max_concurrent_deliveries: 16,
        });
        assert!(
            compose_notification_transport(&config)
                .expect("https notification composes")
                .is_some()
        );

        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: "https://hooks.example.com/notify".to_string(),
            timeout_seconds: 0,
            max_concurrent_deliveries: 16,
        });
        assert!(compose_notification_transport(&config).is_err());

        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: "http://hooks.example.com/notify".to_string(),
            timeout_seconds: 5,
            max_concurrent_deliveries: 16,
        });
        let err = match compose_notification_transport(&config) {
            Ok(_) => panic!("http must fail"),
            Err(err) => err,
        };
        assert!(!err.to_string().contains("secret"));

        for provider in [
            "https://hooks.example.com/notify?access_token=secret",
            "https://hooks.example.com/notify#fragment",
            " https://hooks.example.com/notify",
        ] {
            config.server.notification = Some(qid_core::config::ServerNotificationConfig {
                provider: provider.to_string(),
                timeout_seconds: 5,
                max_concurrent_deliveries: 16,
            });
            assert!(compose_notification_transport(&config).is_err());
        }
    }

    #[cfg(not(feature = "aws-kms-signer"))]
    #[test]
    fn remote_signer_configuration_requires_kms_feature_at_startup() {
        let mut config = minimal_config();
        config.crypto.keyrings = vec![KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig {
                r#type: "kms".to_string(),
                uri: Some("kms://alias/qid-corp".to_string()),
                public_jwk: Some(serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "kid": "corp-main",
                    "use": "sig",
                    "alg": "ES256"
                })),
                timeout_ms: None,
            },
            rotation: RotationConfig::default(),
        }];
        let state_dir = test_state_dir("remote");

        let err = match initialize_signing_material(&config, state_dir.path()) {
            Ok(_) => panic!("remote signer configuration should fail closed"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("aws-kms-signer feature"));
    }

    #[cfg(feature = "aws-kms-signer")]
    #[test]
    fn aws_kms_signer_rejects_non_aws_uri_before_sdk_initialization() {
        let mut config = minimal_config();
        config.crypto.keyrings = vec![KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig {
                r#type: "kms".to_string(),
                uri: Some("kms://alias/qid-corp".to_string()),
                public_jwk: Some(serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "kid": "corp-main",
                    "use": "sig",
                    "alg": "ES256"
                })),
                timeout_ms: None,
            },
            rotation: RotationConfig::default(),
        }];
        let state_dir = test_state_dir("aws-kms-invalid-uri");

        let err = match initialize_signing_material(&config, state_dir.path()) {
            Ok(_) => panic!("non-AWS KMS URI must fail before SDK initialization"),
            Err(err) => err,
        };

        assert!(format!("{err:#}").contains("aws-kms://"));
        assert!(!format!("{err:#}").contains("AWS KMS region is not configured"));
    }

    #[test]
    fn optional_protocol_route_surfaces_follow_realm_capabilities() {
        let mut config = minimal_config();

        assert_eq!(
            optional_protocol_route_surfaces(&config),
            OptionalProtocolRouteSurfaces::default()
        );

        config.realms[0].pep_registrations.enabled = true;
        config.realms[0].protocols.saml.enabled = true;
        config.realms[0].protocols.scim.enabled = true;
        config.realms[0].protocols.scim.cursor_secret =
            Some("0123456789abcdef0123456789abcdef".to_string());
        config.realms[0].protocols.fedcm.enabled = true;
        config.realms[0].protocols.federation.enabled = true;
        config.realms[0].protocols.oauth.par.enabled = true;

        assert_eq!(
            optional_protocol_route_surfaces(&config),
            OptionalProtocolRouteSurfaces {
                proxy: true,
                saml: true,
                scim: true,
                fedcm: true,
                federation: true,
                par: true,
                ssf: true,
            }
        );
    }

    #[tokio::test]
    async fn discovered_par_endpoint_preserves_authorize_parameters() {
        use axum::{
            Form,
            body::{Body, to_bytes},
            http::{Request, StatusCode, Uri, header},
        };
        use qid_core::{
            jwt::decode_jwt_json_part,
            models::{PasswordCredential, Session},
            util::{now_seconds, sha256_base64url},
        };
        use tower::ServiceExt;

        const SECRET: &str = "par-client-fixture";
        const VERIFIER: &str = "par-test-pkce-verifier-123456789012345678901";
        const NONCE: &str = "café + tea";
        const RESOURCE: &str = "https://api.example.com/orders";
        const PASSWORD_ACR: &str = "urn:qid:acr:password";
        const OTHER_ACR: &str = "urn:qid:acr:phishing-resistant";
        const FORM: &str = "application/x-www-form-urlencoded";

        async fn response_json(response: Response) -> serde_json::Value {
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap()
        }

        fn jwt_payload(token: &serde_json::Value) -> serde_json::Value {
            decode_jwt_json_part(token.as_str().unwrap().split('.').nth(1).unwrap()).unwrap()
        }

        let mut config = minimal_config();
        config.server.paths.par = "/test/pushed-request".into();
        config.realms[0].protocols.oauth.par.enabled = true;
        config.realms[0].protocols.oauth.resource_servers.push(
            qid_core::config::OAuthResourceServerConfig {
                audience: "orders-api".into(),
                resources: vec![RESOURCE.into()],
                scopes: Vec::new(),
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
        );
        config.realms[0].clients.push(StaticClientConfig {
            client_id: "web".into(),
            id: None,
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: "client_secret_post".into(),
            client_secret: Some(SECRET.into()),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".into()],
            grant_types: vec!["authorization_code".into()],
        });
        let (state_dir, repo) = test_repo("par-authorize").await;
        seed_configured_realms_and_clients(&repo, &config, &state_dir.path().join("qid.yaml"))
            .await
            .unwrap();
        repo.create_user(&User {
            id: "par-user".into(),
            realm_id: "corp".into(),
            email: Some("par@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.store_password_credential(&PasswordCredential {
            user_id: "par-user".into(),
            hash: qid_crypto::hash_password_with_params(
                "par-test-password",
                &qid_crypto::Argon2idParams::new(8, 1, 1),
            )
            .unwrap(),
            algorithm: "argon2id".into(),
        })
        .await
        .unwrap();
        let now = now_seconds();
        repo.create_session(&Session {
            id: "par-browser-session".into(),
            realm_id: "corp".into(),
            user_id: "par-user".into(),
            auth_time: now - 60,
            acr: Some(PASSWORD_ACR.into()),
            amr: vec!["pwd".into()],
            idle_expires_at: now + 3600,
            absolute_expires_at: now + 3600,
            revoked: false,
            created_at: now - 60,
            cnf: None,
        })
        .await
        .unwrap();
        let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
            "test",
            b"test-secret-for-tests",
        ));
        let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
        let paths = &state.paths;
        let routes =
            qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
        let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
        let metadata = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server/realms/corp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metadata.status(), StatusCode::OK);
        let metadata = response_json(metadata).await;
        let par_endpoint = metadata["pushed_authorization_request_endpoint"]
            .as_str()
            .unwrap();
        let authorize_endpoint = metadata["authorization_endpoint"].as_str().unwrap();
        let cookie = format!(
            "{}=par-browser-session",
            state.realm("corp").unwrap().browser_session.cookie_name,
        );
        let essential_acr =
            |acr| json!({"id_token":{"acr":{"essential":true,"value":acr}}}).to_string();
        let push = async |form: bool, overrides: serde_json::Value| {
            let mut params = json!({
                "client_id":"web", "client_secret":SECRET, "response_type":"code",
                "redirect_uri":"https://app.example.com/callback", "scope":"openid profile",
                "nonce":NONCE, "state":NONCE, "code_challenge":sha256_base64url(VERIFIER),
                "code_challenge_method":"S256", "resource":RESOURCE,
                "max_age":u64::MAX, "acr_values":OTHER_ACR, "claims":essential_acr(PASSWORD_ACR)
            });
            params
                .as_object_mut()
                .unwrap()
                .extend(overrides.as_object().unwrap().clone());
            let (content_type, body) = if form {
                let fields: BTreeMap<_, _> = params
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(name, value)| {
                        (
                            name,
                            value
                                .as_str()
                                .map_or_else(|| value.to_string(), str::to_owned),
                        )
                    })
                    .collect();
                (
                    "application/x-www-form-urlencoded; charset=UTF-8",
                    Form(fields).into_response().into_body(),
                )
            } else {
                ("application/json", Body::from(params.to_string()))
            };
            let pushed = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(par_endpoint)
                        .header(header::CONTENT_TYPE, content_type)
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = pushed.status();
            let pushed = response_json(pushed).await;
            assert_eq!(status, StatusCode::CREATED, "{pushed}");
            assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
            let reference = pushed["request_uri"].as_str().unwrap();
            let stored = state
                .repo
                .get_par_request(reference)
                .await
                .unwrap()
                .unwrap();
            assert!(stored.params_json.get("client_secret").is_none());
            assert!(stored.params_json.get("request_uri").is_none());
            format!("{authorize_endpoint}?client_id=web&request_uri={reference}")
        };
        let authorize = async |uri: String, login: bool| {
            let mut request = Request::builder().uri(uri).header(header::COOKIE, &cookie);
            let body = if login {
                request = request.method("POST").header(header::CONTENT_TYPE, FORM);
                Body::from("email=par%40example.com&password=par-test-password")
            } else {
                Body::empty()
            };
            app.clone()
                .oneshot(request.body(body).unwrap())
                .await
                .unwrap()
        };

        for form in [false, true] {
            // The essential claim matches the session. Voluntary acr_values do not block reuse.
            let authorized = authorize(push(form, json!({})).await, false).await;
            assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
            let location: Uri = authorized.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let code = location
                .query()
                .unwrap()
                .split('&')
                .find_map(|field| field.strip_prefix("code="))
                .unwrap();
            let tokens = app.clone().oneshot(Request::builder().method("POST").uri(&paths.token)
                .header(header::CONTENT_TYPE, FORM).body(Body::from(format!(
                    "grant_type=authorization_code&client_id=web&client_secret={SECRET}&code={code}&code_verifier={VERIFIER}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
                ))).unwrap()).await.unwrap();
            let status = tokens.status();
            let tokens = response_json(tokens).await;
            assert_eq!(status, StatusCode::OK, "{tokens}");
            assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
            assert_eq!(jwt_payload(&tokens["access_token"])["aud"], "orders-api");

            // Each parameter independently prevents reuse of the same active session.
            for overrides in [
                json!({"prompt":"login"}),
                json!({"max_age":0}),
                json!({"claims":essential_acr(OTHER_ACR)}),
            ] {
                let challenged = authorize(push(form, overrides.clone()).await, false).await;
                assert_eq!(challenged.status(), StatusCode::OK, "{overrides}");
                let login = response_json(challenged).await;
                assert_eq!(login["challenge"], "login_required");
                assert_eq!(login["state"], NONCE);
            }

            // Unlike session reuse, the password flow rejects a mismatched acr_values list.
            let denied = authorize(push(form, json!({})).await, true).await;
            assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
            let location = denied.headers()[header::LOCATION].to_str().unwrap();
            assert!(
                location.contains("error=unmet_authentication_requirements"),
                "{location}"
            );
        }
    }

    /// The `oid4vci-jwt-vc-json` sample's public `wallet-app` completes a
    /// PAR-pushed signed request object through authorize to an
    /// authorization-code outcome.
    ///
    /// The sample keeps `require_signed_request_object` and
    /// `require_pushed_authorization_requests` on, and `wallet-app` stays a
    /// public client with no secret: the test provisions an ephemeral ES256
    /// wallet key in memory (only its public JWK reaches the seeded client
    /// record, mirroring the inline-`jwks` provisioning documented in the
    /// sample). The wallet's private key never leaves this test. This covers
    /// the PAR/authorize/code path for the sample's flow only; it claims no
    /// broader OIDC or OID4VCI conformance.
    #[tokio::test]
    async fn oid4vci_wallet_app_par_signed_request_object_issues_code() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode, Uri, header},
        };
        use qid_core::{
            jwt::decode_jwt_json_part,
            models::{Session, User},
            tenant::RealmId,
            util::{now_seconds, sha256_base64url},
        };
        use qid_crypto::jwt::sign_es256_jwt_with_jwk_header;
        use tower::ServiceExt;

        const VERIFIER: &str = "wallet-test-pkce-verifier-1234567890123456789";
        const STATE: &str = "wallet-state-123";
        const NONCE: &str = "wallet-nonce-456";
        const FORM: &str = "application/x-www-form-urlencoded";
        const ISSUER: &str = "https://id.example.com/realms/wallet";
        const REDIRECT_URI: &str = "https://wallet.example.com/callback";

        async fn response_json(response: Response) -> serde_json::Value {
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap()
        }

        fn jwt_payload(token: &serde_json::Value) -> serde_json::Value {
            decode_jwt_json_part(token.as_str().unwrap().split('.').nth(1).unwrap()).unwrap()
        }

        // Load the shipped sample unchanged: the regression must follow the
        // realm policies the sample declares, not a weakened copy.
        let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../config/usecases/08-verifiable-credentials/oid4vci-jwt-vc-json.yaml");
        let mut config =
            QidConfig::from_files([&sample_path]).expect("OID4VCI sample config must load");
        let realm_index = config
            .realms
            .iter()
            .position(|realm| realm.id == "wallet")
            .expect("sample must declare the wallet realm");
        let realm = &config.realms[realm_index];
        assert!(
            realm
                .protocols
                .oidc
                .authorization_code
                .require_signed_request_object,
            "sample must keep signed request objects required"
        );
        assert!(
            realm.protocols.oauth.require_pushed_authorization_requests,
            "sample must keep pushed authorization requests required"
        );
        assert!(
            realm.protocols.oauth.par.enabled,
            "sample must keep the PAR endpoint enabled"
        );
        let wallet_index = realm
            .clients
            .iter()
            .position(|client| client.client_id == "wallet-app")
            .expect("sample must declare wallet-app");
        let wallet = &realm.clients[wallet_index];
        assert_eq!(wallet.client_type, ClientType::Public);
        assert_eq!(wallet.token_endpoint_auth_method, "none");
        let sample_keys = wallet.jwks["keys"]
            .as_array()
            .expect("sample wallet must declare its public JWK set");
        assert!(
            !sample_keys.is_empty(),
            "sample wallet JWKS placeholder must be replaced with the wallet's public key"
        );
        assert!(
            sample_keys.iter().all(|key| key.get("d").is_none()),
            "sample wallet JWKS must not contain private key material"
        );

        // Provision the ephemeral wallet key in an in-memory sample config
        // before seeding, matching the documented replacement of the public
        // JWK placeholder. Only the public key is configured; the private key
        // stays in this function's memory.
        let wallet_key = generate_es256("wallet-app-test-key").expect("wallet key");
        config.realms[realm_index].clients[wallet_index].jwks = serde_json::json!({
            "keys": [serde_json::to_value(&wallet_key.public_jwk).unwrap()]
        });

        let (_state_dir, repo) = test_repo("oid4vci-wallet-par").await;
        seed_configured_realms_and_clients(&repo, &config, &sample_path)
            .await
            .expect("sample realms and clients must seed");

        let stored = repo
            .get_client_by_client_id(&RealmId::from("wallet"), "wallet-app")
            .await
            .expect("seeded wallet-app lookup")
            .expect("seeded wallet-app must exist");
        assert_eq!(
            stored.jwks["keys"][0]["kid"], "wallet-app-test-key",
            "seeded record must carry the provisioned wallet key"
        );

        repo.create_user(&User {
            id: "wallet-user".into(),
            realm_id: "wallet".into(),
            email: Some("wallet@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("wallet user must create");
        let now = now_seconds();
        repo.create_session(&Session {
            id: "wallet-browser-session".into(),
            realm_id: "wallet".into(),
            user_id: "wallet-user".into(),
            auth_time: now - 60,
            acr: Some("urn:qid:acr:password".into()),
            amr: vec!["pwd".into()],
            idle_expires_at: now + 3600,
            absolute_expires_at: now + 3600,
            revoked: false,
            created_at: now - 60,
            cnf: None,
        })
        .await
        .expect("wallet session must create");

        let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
            "test",
            b"test-secret-for-tests",
        ));
        let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
        let paths = &state.paths;
        let routes =
            qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
        let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
        let cookie = format!(
            "{}=wallet-browser-session",
            state.realm("wallet").unwrap().browser_session.cookie_name,
        );

        // A public client pushes with `client_id` alone: any confidential
        // credential must fail.
        let secret_push = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&state.paths.par)
                    .header(header::CONTENT_TYPE, FORM)
                    .body(Body::from(
                        "client_id=wallet-app&client_secret=not-a-secret&response_type=code",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            secret_push.status(),
            StatusCode::UNAUTHORIZED,
            "{}",
            String::from_utf8_lossy(&to_bytes(secret_push.into_body(), 64 * 1024).await.unwrap())
        );

        // Without the signed request object the realm policy must refuse to
        // push, even for the known public client.
        let bare_push = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&state.paths.par)
                    .header(header::CONTENT_TYPE, FORM)
                    .body(Body::from(concat!(
                        "client_id=wallet-app&response_type=code",
                        "&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback",
                        "&scope=openid",
                        "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                        "&code_challenge_method=S256",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bare_push.status(), StatusCode::BAD_REQUEST);
        assert!(
            String::from_utf8_lossy(&to_bytes(bare_push.into_body(), 64 * 1024).await.unwrap())
                .contains("signed request object is required for PAR")
        );

        // The wallet signs its authorization request with the ephemeral key.
        let request_object = sign_es256_jwt_with_jwk_header(
            wallet_key.private_pem.as_bytes(),
            &wallet_key.public_jwk,
            "oauth-authz-req+jwt",
            &serde_json::json!({
                "iss": "wallet-app",
                "sub": "wallet-app",
                "client_id": "wallet-app",
                "aud": ISSUER,
                "exp": now_seconds() + 300,
                "nbf": now_seconds(),
                "iat": now_seconds(),
                "jti": "wallet-request-1",
                "response_type": "code",
                "response_mode": "jwt",
                "redirect_uri": REDIRECT_URI,
                "scope": "openid",
                "resource": "https://id.example.com/vc/v1",
                "state": STATE,
                "nonce": NONCE,
                "code_challenge": sha256_base64url(VERIFIER),
                "code_challenge_method": "S256",
            }),
        )
        .expect("wallet request object must sign");
        let pushed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&state.paths.par)
                    .header(header::CONTENT_TYPE, FORM)
                    .body(Body::from(format!(
                        "client_id=wallet-app&request={request_object}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = pushed.status();
        let pushed = response_json(pushed).await;
        assert_eq!(status, StatusCode::CREATED, "{pushed}");
        assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
        let request_uri = pushed["request_uri"].as_str().unwrap();
        let stored = state
            .repo
            .get_par_request(request_uri)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.client_id, "wallet-app");
        assert!(stored.params_json.get("client_secret").is_none());
        assert!(
            stored.params_json["request"]
                .as_str()
                .is_some_and(|request| !request.is_empty())
        );

        // Authorize the pushed request with the wallet's session: the flow
        // must complete with an authorization code.
        let authorized = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "{}?client_id=wallet-app&request_uri={request_uri}",
                        state.paths.authorize
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
        let location: Uri = authorized.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        // The sample enables JARM, so the authorization response (including
        // the code) arrives as a signed `response` JWT, not a plain query
        // `code` parameter. The JWT uses unreserved characters only, so the
        // raw query field decodes without URL-unescaping.
        let response = location
            .query()
            .unwrap()
            .split('&')
            .find_map(|field| field.strip_prefix("response="))
            .expect("authorize must issue a JARM response");
        let response_payload = jwt_payload(&serde_json::Value::String(response.to_string()));
        let code = response_payload["code"]
            .as_str()
            .expect("JARM response must carry a code");
        assert!(!code.is_empty());
        assert_eq!(response_payload["state"], STATE);
        assert_eq!(response_payload["iss"], ISSUER);

        // Redeem the code with PKCE as the public client (no secret). The
        // sample's VC resource servers are sender-constrained, so the token
        // request carries a DPoP proof from an ephemeral wallet key; the
        // private key stays in this test.
        let dpop_key = generate_es256("wallet-dpop-key").expect("DPoP key");
        let token_htu = format!(
            "{}{}",
            state.plan.public_base_url.trim_end_matches('/'),
            state.paths.token
        );
        let dpop_proof = |jti: &str, nonce: Option<&str>| {
            let mut claims = serde_json::json!({
                "jti": jti,
                "htm": "POST",
                "htu": token_htu,
                "iat": now_seconds(),
            });
            if let Some(nonce) = nonce {
                claims["nonce"] = serde_json::Value::String(nonce.to_string());
            }
            sign_es256_jwt_with_jwk_header(
                dpop_key.private_pem.as_bytes(),
                &dpop_key.public_jwk,
                "dpop+jwt",
                &claims,
            )
            .expect("DPoP proof must sign")
        };
        let token_body = format!(
            "grant_type=authorization_code&client_id=wallet-app&code={code}&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback&code_verifier={VERIFIER}"
        );
        let redeem = |proof: String| {
            let app = app.clone();
            let token_body = token_body.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(&paths.token)
                        .header(header::CONTENT_TYPE, FORM)
                        .header("DPoP", proof)
                        .body(Body::from(token_body))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };
        // The sample requires DPoP nonces, so the first proof draws the
        // `use_dpop_nonce` challenge and the retry answers it. Neither
        // attempt may consume the authorization code before proof succeeds.
        let challenged = redeem(dpop_proof("wallet-dpop-1", None)).await;
        assert_eq!(challenged.status(), StatusCode::BAD_REQUEST);
        let nonce = challenged
            .headers()
            .get("DPoP-Nonce")
            .and_then(|value| value.to_str().ok())
            .expect("DPoP nonce challenge header should be present")
            .to_string();
        let tokens = redeem(dpop_proof("wallet-dpop-2", Some(&nonce))).await;
        let status = tokens.status();
        let tokens = response_json(tokens).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        assert!(
            tokens["access_token"]
                .as_str()
                .is_some_and(|token| !token.is_empty())
        );
        assert_eq!(tokens["token_type"], "DPoP");
        assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
        assert_eq!(jwt_payload(&tokens["id_token"])["iss"], ISSUER);
    }

    #[tokio::test]
    async fn configured_realms_and_static_clients_are_seeded() {
        let mut config = minimal_config();
        config.realms[0].clients = vec![StaticClientConfig {
            client_id: "web".to_string(),
            id: Some("client-web".to_string()),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret: None,
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
        }];
        let state_dir = test_state_dir("seed");
        let store_path = state_dir.path().join("store.json");
        let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize");

        let config_path = state_dir.path().join("qid.yaml");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("configured seed should succeed");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("configured seed should be idempotent");

        let issuer = repo
            .get_realm_issuer(&RealmId::from("corp"))
            .await
            .expect("realm lookup should succeed");
        assert_eq!(
            issuer.as_deref(),
            Some("https://id.example.com/realms/corp")
        );
        let client = repo
            .get_client_by_client_id(&RealmId::from("corp"), "web")
            .await
            .expect("client lookup should succeed")
            .expect("client should be seeded");
        assert_eq!(client.id, "client-web");
        assert_eq!(
            client.redirect_uris,
            vec!["https://app.example.com/callback"]
        );
    }

    #[tokio::test]
    async fn a_client_id_two_configured_realms_share_is_refused() {
        let mut config = minimal_config();
        let mut other = config.realms[0].clone();
        other.id = "other".to_string();
        other.issuer = "https://id.example.com/realms/other".to_string();
        config.realms.push(other);
        for realm in &mut config.realms {
            realm.clients = vec![StaticClientConfig {
                client_id: "web".to_string(),
                id: Some(format!("client-{}", realm.id)),
                client_type: ClientType::Public,
                token_endpoint_auth_method: "none".to_string(),
                client_secret: None,
                client_secret_hash: None,
                mtls_certificate_thumbprints: Vec::new(),
                jwks: qid_core::models::default_client_jwks(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
            }];
        }
        let state_dir = test_state_dir("seed-ambiguous-client");
        let store_path = state_dir.path().join("store.json");
        let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize");
        let config_path = state_dir.path().join("qid.yaml");

        // The client id names a client of two realms the deployment
        // serves, so the daemon refuses to seed it and names the realm
        // that holds it.
        let error = seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect_err("a shared client id must be refused");
        let message = format!("{error:#}");
        assert!(
            message.contains("web"),
            "the refusal must name the client id, got: {message}"
        );
        assert!(
            message.contains("corp") || message.contains("other"),
            "the refusal must name the realm that holds the id, got: {message}"
        );
    }

    #[tokio::test]
    async fn configured_policy_bundles_are_seeded_from_config_sources() {
        let mut config = minimal_config();
        let state_dir = test_state_dir("policy-seed");
        configure_policy_bundle(&mut config, state_dir.path(), "enforce");

        let store_path = state_dir.path().join("store.json");
        let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize");
        let config_path = state_dir.path().join("qid.yaml");

        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("configured seed should succeed");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("configured seed should be idempotent");

        let bundle = repo
            .get_active_policy_bundle(&RealmId::from("corp"))
            .await
            .expect("policy lookup should succeed")
            .expect("policy bundle should be seeded");
        assert_eq!(bundle.name, "authenticated-read");
        assert_eq!(bundle.compiled_json["rules"][0]["name"], "allow-qpx-e2e");
        assert_eq!(bundle.version, 1);
        assert!(bundle.active);
    }

    #[tokio::test]
    async fn configured_policy_bundle_mode_drift_is_rejected_without_mutation() {
        for (stored_mode, configured_mode) in [("enforce", "monitor"), ("monitor", "enforce")] {
            let mut config = minimal_config();
            let state_dir = test_state_dir(&format!("policy-mode-{stored_mode}"));
            configure_policy_bundle(&mut config, state_dir.path(), stored_mode);

            let store_path = state_dir.path().join("store.json");
            let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
                .await
                .expect("repository should initialize");
            let config_path = state_dir.path().join("qid.yaml");
            seed_configured_realms_and_clients(&repo, &config, &config_path)
                .await
                .expect("initial configured seed should succeed");
            seed_configured_realms_and_clients(&repo, &config, &config_path)
                .await
                .expect("same-mode seed should be idempotent");
            let before = repo
                .list_policy_bundles(&RealmId::from("corp"))
                .await
                .expect("list incumbent policy bundle");
            assert_eq!(before.len(), 1);
            assert_eq!(before[0].active, stored_mode == "enforce");

            config.realms[0].policy.bundles[0].mode = configured_mode.to_string();
            let err = seed_configured_realms_and_clients(&repo, &config, &config_path)
                .await
                .expect_err("mode drift must fail startup seeding");
            assert!(err.to_string().contains("enforcement-mode drift"), "{err}");

            let after = repo
                .list_policy_bundles(&RealmId::from("corp"))
                .await
                .expect("list policy bundle after drift refusal");
            assert_eq!(
                serde_json::to_value(after).expect("serialize after state"),
                serde_json::to_value(before).expect("serialize incumbent state"),
                "mode drift refusal must leave the incumbent record unchanged"
            );
        }
    }

    #[tokio::test]
    async fn network_aaa_listener_bind_failure_fails_startup() {
        let config = network_aaa_config("192.0.2.1:1812".to_string());
        let (_state_dir, repo) = test_repo("network-aaa-bind-failure").await;

        let err = start_network_aaa_listeners(&config, repo)
            .await
            .expect_err("bind conflict must fail startup");
        assert!(
            err.to_string()
                .contains("failed to bind RADIUS authentication listener"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn network_aaa_listener_shutdown_releases_udp_bind() {
        let Some(bind) = free_udp_bind() else {
            return;
        };
        let config = network_aaa_config(bind.clone());
        let (_state_dir, repo) = test_repo("network-aaa-shutdown").await;

        let senders = start_network_aaa_listeners(&config, repo)
            .await
            .expect("network-aaa listener should start");
        assert_eq!(senders.len(), 1);
        for sender in senders {
            let _ = sender.send(());
        }

        let mut released = false;
        for _ in 0..20 {
            if tokio::net::UdpSocket::bind(&bind).await.is_ok() {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(released, "network-aaa shutdown did not release {bind}");
    }

    #[tokio::test]
    async fn network_aaa_listener_missing_config_fails_startup() {
        let bind = "127.0.0.1:1812".to_string();
        let mut config = network_aaa_config(bind);
        config.realms[0].protocols.network_aaa.shared_secret = None;
        let (_state_dir, repo) = test_repo("network-aaa-missing-config").await;

        let err = start_network_aaa_listeners(&config, repo)
            .await
            .expect_err("missing shared secret must fail startup");
        assert!(err.to_string().contains("shared_secret"), "{err}");
    }

    #[tokio::test]
    async fn network_aaa_listener_requires_eap_tls_material_when_enabled() {
        let mut config = network_aaa_config("127.0.0.1:0".into());
        config.realms[0].protocols.network_aaa.eap_tls = true;
        let (_state_dir, repo) = test_repo("network-aaa-eap-tls-material").await;
        let err = start_network_aaa_listeners(&config, repo)
            .await
            .expect_err("missing EAP-TLS material must fail startup");
        assert!(
            format!("{err:#}").contains("eap_tls_certificate_path"),
            "{err:#}"
        );
    }

    const RADIUS_TEST_CONTEXT: RadiusAccessRequestContext =
        RadiusAccessRequestContext::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41812));

    #[tokio::test]
    async fn network_aaa_authorizer_requires_message_authenticator_for_nas_assertions() {
        let (_state_dir, repo) = test_repo("network-aaa-authorizer").await;
        repo.create_user(&User {
            id: "user-alice".to_string(),
            realm_id: "corp".to_string(),
            email: Some("alice@example.com".to_string()),
            email_verified: true,
            display_name: Some("Alice".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("user should be stored");

        let authorizer = build_radius_authorizer(repo.clone(), "corp", false)
            .await
            .expect("authorizer should build");
        let unauthenticated = qid_network::RadiusPacket {
            code: qid_network::RadiusCode::AccessRequest,
            identifier: 1,
            authenticator: [0u8; 16],
            attributes: Vec::new(),
        };
        assert!(matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                "alice@example.com",
                qid_network::server::RadiusAccessRequest::Legacy(&unauthenticated)
            ),
            qid_network::server::RadiusAccessDecision::Reject { .. }
        ));

        let message_authenticator = [0u8; 16];
        let request_with_message_authenticator = qid_network::RadiusPacket {
            attributes: vec![qid_network::RadiusAttribute {
                kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
                value: &message_authenticator,
            }],
            ..unauthenticated
        };
        assert!(matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                "alice@example.com",
                qid_network::server::RadiusAccessRequest::Legacy(
                    &request_with_message_authenticator
                )
            ),
            qid_network::server::RadiusAccessDecision::Accept { .. }
        ));
        assert!(matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                "mallory@example.com",
                qid_network::server::RadiusAccessRequest::Legacy(
                    &request_with_message_authenticator
                )
            ),
            qid_network::server::RadiusAccessDecision::Reject { .. }
        ));
    }

    #[tokio::test]
    async fn network_aaa_legacy_authorizer_rejects_eap() {
        let (_state_dir, repo) = test_repo("network-aaa-eap-not-implemented").await;
        repo.create_user(&User {
            id: "user-alice".to_string(),
            realm_id: "corp".to_string(),
            email: Some("alice@example.com".to_string()),
            email_verified: true,
            display_name: Some("Alice".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("user should be stored");
        let authorizer = build_radius_authorizer(repo, "corp", false)
            .await
            .expect("authorizer should build");
        let message_authenticator = [0u8; 16];
        let eap_identity = [2u8, 1, 0, 5, b'a'];
        let request = qid_network::RadiusPacket {
            code: qid_network::RadiusCode::AccessRequest,
            identifier: 1,
            authenticator: [0u8; 16],
            attributes: vec![
                qid_network::RadiusAttribute {
                    kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
                    value: &message_authenticator,
                },
                qid_network::RadiusAttribute {
                    kind: qid_network::server::attrs::EAP_MESSAGE,
                    value: &eap_identity,
                },
            ],
        };
        assert!(matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                "alice@example.com",
                qid_network::server::RadiusAccessRequest::Legacy(&request)
            ),
            qid_network::server::RadiusAccessDecision::Reject { .. }
        ));
    }

    #[test]
    fn capport_routes_stay_off_without_opt_in() {
        let config = minimal_config();
        assert!(!capport_routes_enabled(&config));

        let mut enabled = minimal_config();
        enabled.realms[0].protocols.network_aaa.capport = true;
        assert!(capport_routes_enabled(&enabled));
    }

    #[tokio::test]
    async fn quic_listener_stays_disabled_by_default() {
        let config = minimal_config();
        assert!(!config.server.quic.enabled);
        assert!(start_quic_listener(&config).await.unwrap().is_none());
    }

    #[cfg(not(feature = "quic"))]
    #[tokio::test]
    async fn quic_listener_enabled_without_feature_is_startup_error() {
        let mut config = minimal_config();
        config.server.quic.enabled = true;
        let err = start_quic_listener(&config).await.unwrap_err();
        assert!(err.to_string().contains("without the `quic` feature"));
    }

    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn quic_listener_enabled_with_missing_material_fails_early() {
        let mut config = minimal_config();
        config.server.quic.enabled = true;
        config.server.quic.certificate_path = Some("/nonexistent/qid-quic-cert.pem".to_string());
        config.server.quic.private_key_path = Some("/nonexistent/qid-quic-key.pem".to_string());
        let err = start_quic_listener(&config).await.unwrap_err();
        assert!(err.to_string().contains("certificate_path"));
    }
}
