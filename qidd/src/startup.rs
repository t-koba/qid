//! Storage, signing material, shared state and listen-address startup for qidd.

use anyhow::Context;
use qid_core::config::QidConfig;
use qid_core::state::SharedState;
use qid_diagnostics::{CheckItem, CheckStatus, check_storage_saas_with_repo};
use qid_storage::{AnyRepository, FileFlushMode};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use crate::configured_state::seed_configured_realms_and_clients;
use crate::shared_cache::{
    build_shared_cache, file_flush_mode, warn_when_file_storage_uses_distributed_cache,
};
use crate::signing_material::{self, initialize_signing_material};
use crate::{
    AppState, compose_notification_transport, log_and_reject_diagnostic_checks, state_dir,
};

pub(crate) async fn connect_storage(
    config: &QidConfig,
    file_mode: FileFlushMode,
) -> anyhow::Result<Arc<AnyRepository>> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("sqlite:qid.db")
        .context("failed to resolve storage URL")?;
    warn_when_file_storage_uses_distributed_cache(config, &storage_url);
    Ok(Arc::new(
        AnyRepository::connect_with_file_flush_mode(&storage_url, file_mode)
            .await
            .context("failed to connect to storage")?,
    ))
}

pub(crate) async fn initialize_storage(
    config: &QidConfig,
    primary_config_path: &Path,
) -> anyhow::Result<Arc<AnyRepository>> {
    let repo = connect_storage(config, file_flush_mode(config)?).await?;
    seed_configured_realms_and_clients(&repo, config, primary_config_path)
        .await
        .context("failed to seed configured realms and clients")?;
    let storage_diagnostics = match check_storage_saas_with_repo(config, repo.as_ref()).await {
        Ok(checks) => checks,
        Err(message) => vec![CheckItem {
            name: "storage.saas".to_string(),
            status: CheckStatus::Error,
            message,
        }],
    };
    log_and_reject_diagnostic_checks(&storage_diagnostics, "storage")?;
    Ok(repo)
}

pub(crate) fn initialize_signing_keys(
    config: &QidConfig,
    primary_config_path: &Path,
) -> anyhow::Result<signing_material::SigningMaterial> {
    let state_dir = state_dir(primary_config_path);
    initialize_signing_material(config, &state_dir).context("failed to initialize signing key")
}

pub(crate) fn build_shared_state(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
    signing_material: signing_material::SigningMaterial,
    password_contexts: BTreeMap<String, Arc<dyn qid_core::state::PasswordCredentials>>,
) -> anyhow::Result<AppState> {
    let mut shared_state = SharedState::new_with_pep_assertion_signers(
        config.clone(),
        repo,
        signing_material.signer.clone(),
        signing_material.pep_assertion_signers,
        signing_material.jwks,
    )?;
    shared_state.vc_issuer_signers = signing_material.vc_issuer_signers;
    shared_state.vc_verifier_signers = signing_material.vc_verifier_signers;
    shared_state.password_credentials = password_contexts;
    shared_state = shared_state.with_shared_cache(
        build_shared_cache(config).context("failed to initialize shared cache")?,
    );
    shared_state.workload_cas = signing_material.workload_cas;
    if let Some(transport) =
        compose_notification_transport(config).context("invalid server.notification")?
    {
        shared_state = shared_state.with_notification_transport(transport);
    }
    Ok(Arc::new(shared_state))
}

pub(crate) fn listen_address(state: &AppState) -> anyhow::Result<std::net::SocketAddr> {
    let addr = state
        .plan
        .listen
        .parse()
        .map_err(|e| qid_core::error::QidError::Config {
            message: format!("invalid listen address {}: {e}", state.plan.listen),
        })?;
    Ok(addr)
}
