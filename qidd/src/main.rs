use anyhow::{Context, bail};
use axum::{Json, Router, extract::State, middleware, response::IntoResponse, routing::post};
use clap::{Parser, Subcommand};
use qid_core::config::{DeploymentProfile, QidConfig, push_retention_seconds};
use qid_core::state::{SharedState, WorkloadCaMaterial};
#[cfg(test)]
use qid_crypto::jwk::generate_es256;
#[cfg(test)]
use qid_crypto::serialize_encrypted_key;
use qid_crypto::{KeyProtector, PassphraseProtector, parse_encrypted_key};
use qid_diagnostics::{CheckItem, CheckStatus, build_check_report};
use qid_policy::NativePolicyEngine;
use qid_proxy::{issue_assertion, pep_decision_routes};
use qid_storage::AnyRepository;
#[cfg(test)]
use qid_storage::prelude::*;
use qid_storage::prelude::{OidcContinuationRepository, PushRepository, TokenRepository};
#[cfg(test)]
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant as TokioInstant;
use tracing::{error, info, warn};

mod configured_state;
mod http_middleware;
mod http_serve;
mod network_aaa;
mod policy_maintenance;
mod prefixed_cache;
mod quic_listener;
mod radius_eap_tls;
mod radius_eap_tls_policy;
mod scim_auth;
mod shared_cache;
mod signing_material;
mod startup;
mod tacacs;
mod tls;
mod workload_ca;
#[cfg(test)]
use configured_state::seed_configured_realms_and_clients;
#[cfg(test)]
use http_middleware::with_http_middleware;
use http_serve::{
    bind_http_listeners, build_http_app, serve_http, shutdown_future, split_network_aaa_handles,
};
#[cfg(test)]
use network_aaa::stop_network_aaa_listeners;
#[cfg(test)]
use network_aaa::{NetworkAaaListenerHandle, build_radius_authorizer};
use network_aaa::{join_network_aaa_listener_tasks, start_network_aaa_listeners};
#[cfg(test)]
use qid_oauth::routes as oauth_routes;
#[cfg(test)]
use quic_listener::start_quic_listener;
#[cfg(test)]
use scim_auth::{ScimScopeDenial, scim_scope_denial};
#[cfg(test)]
use signing_material::initialize_signing_material;
#[cfg(test)]
use signing_material::key_protector_from_config;
use signing_material::{
    backup_key_path, encrypted_key_path, load_or_generate_local_keyring,
    safe_keyring_file_component, signing_key_paths,
};
use startup::{build_shared_state, initialize_signing_keys, initialize_storage, listen_address};
#[cfg(test)]
mod workload_ca_tests;

#[cfg(test)]
mod tenant_binding_tests;

type AppState = Arc<SharedState<AnyRepository>>;

#[derive(Parser)]
#[command(name = "qidd")]
#[command(about = "qid identity daemon")]
struct Args {
    /// Path to qid configuration file. May be repeated; later files override earlier files.
    #[arg(short, long, default_value = "/etc/qid/qid.yaml", global = true)]
    config: Vec<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run an explicit policy maintenance operation.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Atomically apply this realm's configured bundles; stop qidd and restart it afterwards.
    Apply {
        /// Existing configured realm to update.
        #[arg(long)]
        realm: String,
    },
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
        let result = match &args.command {
            Some(Command::Policy {
                command: PolicyCommand::Apply { realm },
            }) => policy_maintenance::apply_policy_bundles(&args, config, realm).await,
            None => run(&args, config).await,
        };
        // Also flush on startup/serve errors, before the Tokio runtime is shut down.
        let shutdown_result = logging.shutdown().await;
        result.and(shutdown_result)
    });
    runtime.shutdown_timeout(Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS));
    result
}

async fn run(args: &Args, config: QidConfig) -> anyhow::Result<()> {
    let primary_config_path = preflight_config(args, &config)?;
    let http_signature_config = ingress_signature_config(&config)?;
    let password_contexts = qid_crypto::resolve_password_contexts(&config)?;
    start_metrics_exporter(&config);

    let repo = initialize_storage(&config, primary_config_path).await?;
    let signing_material = initialize_signing_keys(&config, primary_config_path)?;
    let state = build_shared_state(&config, repo.clone(), signing_material, password_contexts)?;
    let addr = listen_address(&state)?;

    let signal = shutdown_signal().context("failed to install shutdown signal handler")?;
    let network_aaa_listeners = start_network_aaa_listeners(&config, repo.clone())
        .await
        .context("failed to start network-aaa listeners")?;

    info!(listen = %state.plan.listen, "starting qidd");

    // Load a default policy engine if none is configured.
    let _policy_engine = NativePolicyEngine::new();

    let app = build_http_app(&config, &state, http_signature_config);
    let (listener, quic_listener, network_aaa_listeners) =
        bind_http_listeners(&config, &addr, network_aaa_listeners).await?;

    let (network_aaa_shutdown_senders, network_aaa_listener_tasks) =
        split_network_aaa_handles(network_aaa_listeners);
    // Route construction must be side-effect free: retain publisher owners
    // only after every listener started successfully.
    let shared_signal_publishers = install_shared_signal_publishers(&config, &state);
    let logout_delivery_worker = qid_oidc::start_logout_delivery_worker(state.clone())
        .context("failed to initialize OIDC logout delivery worker")?;
    let push_retention_seconds = push_retention_seconds(
        config
            .realms
            .iter()
            .map(|realm| &realm.authentication.mfa.push),
    );
    let file_protocol_cleanup_worker = matches!(repo.as_ref(), AnyRepository::File(_)).then(|| {
        start_file_protocol_cleanup_worker(
            repo.clone(),
            Duration::from_secs(config.ops.cleanup.file_protocol_state_interval_seconds),
            config.ops.cleanup.file_protocol_state_batch_limit,
            push_retention_seconds,
        )
    });
    let shutdown = shutdown_future(signal, network_aaa_shutdown_senders, quic_listener);

    let serve_result = serve_http(&config, listener, app, shutdown).await;

    // Stop network listeners and publishers even if serving returned with an
    // error. Their tasks can retain repository state, so join them before
    // dropping AppState and closing storage.
    shutdown_background_services(
        logout_delivery_worker,
        file_protocol_cleanup_worker,
        shared_signal_publishers,
        network_aaa_listener_tasks,
        state,
        repo,
    )
    .await?;
    serve_result
}

/// Validate the runtime configuration and return the primary config path.
fn preflight_config<'a>(args: &'a Args, config: &QidConfig) -> anyhow::Result<&'a Path> {
    let primary_config_path = args
        .config
        .last()
        .context("at least one config path is required")?;
    let plan = qid_core::plan::RuntimePlan::from_config(config)
        .context("runtime plan validation failed")?;
    let diagnostics = build_check_report(config, &plan, primary_config_path);
    log_and_reject_diagnostic_checks(&diagnostics.checks, "preflight")?;
    Ok(primary_config_path)
}

/// Verifier-grade ingress-key preflight before any metrics, storage, signing or
/// listener side effects; parsed once and reused when building routes.
fn ingress_signature_config(
    config: &QidConfig,
) -> anyhow::Result<Option<qid_http::middleware::HttpMessageSignatureConfig>> {
    if config.server.http_message_signatures.enabled {
        Ok(Some(
            qid_http::middleware::HttpMessageSignatureConfig::for_server_config(&config.server)?,
        ))
    } else {
        Ok(None)
    }
}

fn start_metrics_exporter(config: &QidConfig) {
    if let Err(e) = qid_observability::metrics::init_metrics(&config.observability.metrics.listen) {
        tracing::warn!(error = %e, "failed to start metrics exporter");
    }
}

struct FileProtocolCleanupWorker {
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl FileProtocolCleanupWorker {
    async fn shutdown(self) {
        let _ = self.shutdown.send(());
        if let Err(error) = self.task.await {
            warn!(%error, "file-backed protocol cleanup worker did not stop cleanly");
        }
    }
}

async fn cleanup_file_protocol_state(
    repo: &AnyRepository,
    now: u64,
    batch_limit: u32,
    push_retention_seconds: u64,
) {
    let report = |category: &str, result: qid_core::QidResult<u64>| match result {
        Ok(deleted) if deleted > 0 => {
            info!(category, deleted, "removed expired file-backed records")
        }
        Ok(_) => {}
        Err(error) => warn!(category, %error, "failed to clean expired file-backed records"),
    };
    report(
        "push",
        repo.cleanup_expired_push_records(now, batch_limit, push_retention_seconds)
            .await,
    );
    report(
        "authorization codes",
        repo.cleanup_expired_authorization_codes(now, batch_limit)
            .await,
    );
    report(
        "access tokens",
        repo.cleanup_expired_access_tokens(now, batch_limit).await,
    );
    report(
        "sessions",
        repo.cleanup_expired_sessions(now, batch_limit).await,
    );
    report(
        "refresh families",
        repo.cleanup_expired_token_families(now, batch_limit).await,
    );
    report(
        "refresh selectors",
        repo.cleanup_expired_verified_claims_selectors(now, batch_limit)
            .await,
    );
    report(
        "pushed authorization requests",
        repo.cleanup_expired_par_requests(now, batch_limit).await,
    );
    report(
        "device grants",
        repo.cleanup_expired_device_authorization_grants(now, batch_limit)
            .await,
    );
    report(
        "OIDC continuations",
        repo.cleanup_expired_oidc_continuations(now, batch_limit)
            .await,
    );
    report(
        "CIBA grants",
        repo.cleanup_expired_backchannel_authentication_grants(now, batch_limit)
            .await,
    );
}

fn start_file_protocol_cleanup_worker(
    repo: Arc<AnyRepository>,
    interval: Duration,
    batch_limit: u32,
    push_retention_seconds: u64,
) -> FileProtocolCleanupWorker {
    let (shutdown, mut stop) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut ticks = tokio::time::interval(interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = ticks.tick() => {
                    cleanup_file_protocol_state(
                        repo.as_ref(),
                        qid_core::util::now_seconds(),
                        batch_limit,
                        push_retention_seconds,
                    )
                    .await;
                }
            }
        }
    });
    FileProtocolCleanupWorker { shutdown, task }
}

/// Stop background workers, join network-AAA tasks, then drop the application
/// state and close storage. Runs even when serving returned an error.
async fn shutdown_background_services(
    logout_delivery_worker: qid_oidc::LogoutDeliveryWorker,
    file_protocol_cleanup_worker: Option<FileProtocolCleanupWorker>,
    shared_signal_publishers: Vec<qid_oidc::shared_signals::PublisherRegistration>,
    network_aaa_listener_tasks: Vec<tokio::task::JoinHandle<()>>,
    state: AppState,
    repo: Arc<AnyRepository>,
) -> anyhow::Result<()> {
    let publisher_deadline =
        TokioInstant::now() + Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS);
    logout_delivery_worker
        .shutdown_until(publisher_deadline)
        .await;
    if let Some(worker) = file_protocol_cleanup_worker {
        worker.shutdown().await;
    }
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
    Ok(())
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
            .route(&paths.assertion, post(issue_assertion::<AnyRepository>))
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
                middleware::from_fn_with_state(state.clone(), scim_auth::scim_resource_server_auth),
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
        app = app.merge(qid_oidc::provider::par_routes::<AnyRepository>(paths));
    }
    if surfaces.ssf {
        app = app.merge(qid_oidc::shared_signals::ssf_routes::<AnyRepository>());
    }
    app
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
#[path = "main_tests/mod.rs"]
mod tests;
