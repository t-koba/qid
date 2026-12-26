use super::support::{
    LocalWormArchive, deliver_notification_via_smtp, load_timestamp_config,
    parse_notification_channel, read_key_rotation_plan,
};
use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_scim_outbound_sync(
    repo: &AnyRepository,
    realm: String,
    endpoint: String,
    token_file: PathBuf,
    apply: bool,
    orphan_action: ScimOrphanAction,
    page_size: u32,
    max_resources: u32,
    actor: String,
    reason: String,
) -> anyhow::Result<serde_json::Value> {
    let token = scim_token(&endpoint, &token_file)?;
    let report = qid_worker::run_scim_outbound_sync_job_with_options(
        repo,
        qid_worker::ScimOutboundSyncConfig {
            realm_id: realm,
            actor,
            reason,
            now_epoch: now_seconds(),
            record_audit_event: true,
            scim_base_url: endpoint,
            scim_bearer_token: Some(token),
            dry_run: !apply,
        },
        qid_worker::ScimOutboundSyncOptions {
            inventory: qid_scim::OutboundInventoryLimits {
                page_size: page_size as usize,
                max_resources: max_resources as usize,
            },
            orphan_action: match orphan_action {
                ScimOrphanAction::None => None,
                ScimOrphanAction::Deactivate => Some(qid_scim::OutboundOrphanAction::Deactivate),
                ScimOrphanAction::Delete => Some(qid_scim::OutboundOrphanAction::Delete),
            },
        },
    )
    .await?;
    Ok(serde_json::json!({"command": "scim_outbound_sync", "report": report}))
}

pub(crate) async fn run_push_cleanup(
    repo: &AnyRepository,
    config: &QidConfig,
    limit: u32,
) -> anyhow::Result<serde_json::Value> {
    use qid_storage::{
        AdminRepository, CiamRepository, ClientRepository, OidcContinuationRepository,
        PushRepository, TokenRepository,
    };
    let now = now_seconds();
    let retention_seconds = push_retention_seconds(
        config
            .realms
            .iter()
            .map(|realm| &realm.authentication.mfa.push),
    );
    let authorization_codes_deleted = repo.cleanup_expired_authorization_codes(now, limit).await?;
    let access_tokens_deleted = repo.cleanup_expired_access_tokens(now, limit).await?;
    let push_deleted = repo
        .cleanup_expired_push_records(now, limit, retention_seconds)
        .await?;
    let par_requests_deleted = repo.cleanup_expired_par_requests(now, limit).await?;
    let device_authorization_grants_deleted = repo
        .cleanup_expired_device_authorization_grants(now, limit)
        .await?;
    let oidc_continuations_deleted = repo.cleanup_expired_oidc_continuations(now, limit).await?;
    let ciam_attestations_deleted = repo.cleanup_expired_ciam_attestations(now, limit).await?;
    let aauth_agent_enrollments_deleted = repo
        .delete_expired_aauth_agent_enrollments(now, limit)
        .await?;
    let admin_elevations_deleted = repo.cleanup_expired_admin_elevations(now, limit).await?;
    let sessions_deleted = repo.cleanup_expired_sessions(now, limit).await?;
    let token_families_deleted = repo.cleanup_expired_token_families(now, limit).await?;
    let selector_rows_cleared = repo
        .cleanup_expired_verified_claims_selectors(now, limit)
        .await?;
    let ciba_grants_deleted = repo
        .cleanup_expired_backchannel_authentication_grants(now, limit)
        .await?;
    let dcr_iat_uses_deleted = repo.cleanup_expired_dcr_iat_uses(now, limit).await?;
    let aauth_person_token_records_deleted = repo
        .cleanup_expired_aauth_person_token_records(now, limit)
        .await?;
    Ok(serde_json::json!({
        "command": "push_cleanup",
        "selector_rows_cleared":selector_rows_cleared,
        "ciba_grants_deleted": ciba_grants_deleted,
        "ciam_attestations_deleted": ciam_attestations_deleted,
        "aauth_agent_enrollments_deleted": aauth_agent_enrollments_deleted,
        "aauth_person_token_records_deleted": aauth_person_token_records_deleted,
        "authorization_codes_deleted": authorization_codes_deleted,
        "access_tokens_deleted": access_tokens_deleted,
        "sessions_deleted": sessions_deleted,
        "token_families_deleted": token_families_deleted,
        "par_requests_deleted":par_requests_deleted,
        "deleted": par_requests_deleted + sessions_deleted + token_families_deleted + authorization_codes_deleted + access_tokens_deleted + ciam_attestations_deleted + aauth_agent_enrollments_deleted + aauth_person_token_records_deleted + push_deleted + oidc_continuations_deleted + device_authorization_grants_deleted + admin_elevations_deleted + dcr_iat_uses_deleted + ciba_grants_deleted,
        "push_deleted": push_deleted,
        "oidc_continuations_deleted": oidc_continuations_deleted,
        "device_authorization_grants_deleted": device_authorization_grants_deleted,
        "admin_elevations_deleted": admin_elevations_deleted,
        "dcr_iat_uses_deleted": dcr_iat_uses_deleted
    }))
}

pub(crate) async fn run_retention_evaluate(
    repo: &AnyRepository,
    realm: Option<String>,
    actor: String,
    reason: String,
    now: Option<u64>,
    record_audit_event: bool,
) -> anyhow::Result<serde_json::Value> {
    let report = run_audit_retention_job(
        repo,
        AuditRetentionJobConfig {
            realm_id: realm,
            actor,
            reason,
            now_epoch: now.unwrap_or_else(now_seconds),
            record_audit_event,
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "audit_retention_evaluate",
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_retention_execute(
    repo: &AnyRepository,
    config: &QidConfig,
    realm: Option<String>,
    archive_dir: PathBuf,
    actor: String,
    reason: String,
    now: Option<u64>,
    archive_required: bool,
    include_metadata_in_archive: bool,
    record_audit_event: bool,
    tsa_url: Option<String>,
    tsa_ca: Vec<PathBuf>,
    tsa_timeout_seconds: u64,
) -> anyhow::Result<serde_json::Value> {
    let archive = LocalWormArchive::new(archive_dir)?;
    let timestamp = load_timestamp_config(tsa_url, tsa_ca, tsa_timeout_seconds)?;
    let signer = connect_audit_manifest_signer(&config.crypto.keyrings, realm.as_deref())?;
    let report = run_audit_retention_execution_job(
        repo,
        &archive,
        AuditRetentionExecutionConfig {
            realm_id: realm,
            now_epoch: now.unwrap_or_else(now_seconds),
            actor,
            reason,
            archive_required,
            include_metadata_in_archive,
            record_audit_event,
            timestamp,
        },
        signer.as_ref(),
    )
    .await?;
    Ok(serde_json::json!({
        "command": "audit_retention_execute",
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_worm_archive(
    repo: &AnyRepository,
    config: &QidConfig,
    realm: Option<String>,
    archive_dir: PathBuf,
    limit: usize,
    actor: String,
    reason: String,
    now: Option<u64>,
    include_metadata: bool,
    record_audit_event: bool,
    tsa_url: Option<String>,
    tsa_ca: Vec<PathBuf>,
    tsa_timeout_seconds: u64,
) -> anyhow::Result<serde_json::Value> {
    ensure!(limit > 0, "limit must be greater than zero");
    let archive = LocalWormArchive::new(archive_dir)?;
    let timestamp = load_timestamp_config(tsa_url, tsa_ca, tsa_timeout_seconds)?;
    let signer = connect_audit_manifest_signer(&config.crypto.keyrings, realm.as_deref())?;
    let report = run_audit_worm_archive_job(
        repo,
        &archive,
        AuditWormArchiveConfig {
            realm_id: realm,
            limit,
            now_epoch: now.unwrap_or_else(now_seconds),
            include_metadata,
            actor,
            reason,
            record_audit_event,
            timestamp,
        },
        signer.as_ref(),
    )
    .await?;
    Ok(serde_json::json!({
        "command": "audit_worm_archive",
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_siem_deliver(
    repo: &AnyRepository,
    realm: Option<String>,
    endpoint_url: String,
    request_output: Option<PathBuf>,
    dry_run: bool,
    timeout_seconds: u64,
    limit: usize,
    now: Option<u64>,
    traceparent: Option<String>,
    audit_correlation_id: Option<String>,
    include_metadata: bool,
    actor: String,
    reason: String,
    record_audit_event: bool,
    completed_attempts: u32,
    max_attempts: u32,
    base_delay_ms: u64,
    max_delay_ms: u64,
) -> anyhow::Result<serde_json::Value> {
    ensure!(limit > 0, "limit must be greater than zero");
    let transport = if dry_run {
        DeliveryTransport::dry_run(request_output)
    } else {
        DeliveryTransport::https(timeout_seconds, request_output).map_err(anyhow::Error::msg)?
    };
    let report = run_audit_siem_delivery_job(
        repo,
        &transport,
        AuditSiemDeliveryConfig {
            realm_id: realm,
            endpoint_url,
            limit,
            now_epoch: now.unwrap_or_else(now_seconds),
            traceparent,
            audit_correlation_id,
            include_metadata,
            actor,
            reason,
            record_audit_event,
            completed_attempts,
            retry_policy: AuditSiemRetryPolicy {
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            },
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "audit_siem_deliver",
        "request_output": transport.output_path(),
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_notification_deliver(
    repo: &AnyRepository,
    realm: Option<String>,
    channel: String,
    provider: String,
    recipient: String,
    subject: Option<String>,
    body: String,
    template_id: Option<String>,
    data_json: String,
    request_output: Option<PathBuf>,
    dry_run: bool,
    timeout_seconds: u64,
    now: Option<u64>,
    actor: String,
    reason: String,
    record_audit_event: bool,
    completed_attempts: u32,
    max_attempts: u32,
    base_delay_ms: u64,
    max_delay_ms: u64,
) -> anyhow::Result<serde_json::Value> {
    let config = NotificationDeliveryConfig {
        realm_id: realm,
        channel: parse_notification_channel(&channel)?,
        provider,
        recipient,
        subject,
        body,
        template_id,
        data_json: serde_json::from_str(&data_json).context("invalid data_json")?,
        now_epoch: now.unwrap_or_else(now_seconds),
        actor,
        reason,
        record_audit_event,
        completed_attempts,
        retry_policy: NotificationRetryPolicy {
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        },
    };
    let report = if dry_run {
        let transport = DeliveryTransport::dry_run(request_output.clone());
        run_notification_delivery_job(repo, &transport, config).await?
    } else if qid_worker::is_smtp_provider(config.provider.as_str()) {
        deliver_notification_via_smtp(repo, config, timeout_seconds).await?
    } else {
        let transport = DeliveryTransport::https(timeout_seconds, request_output.clone())
            .map_err(anyhow::Error::msg)?;
        run_notification_delivery_job(repo, &transport, config).await?
    };
    Ok(serde_json::json!({
        "command": "notification_deliver",
        "request_output": request_output,
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_siem_redrive(
    repo: &AnyRepository,
    id: String,
    request_output: Option<PathBuf>,
    dry_run: bool,
    timeout_seconds: u64,
    now: Option<u64>,
    actor: String,
    reason: String,
    record_audit_event: bool,
    max_attempts: u32,
    base_delay_ms: u64,
    max_delay_ms: u64,
) -> anyhow::Result<serde_json::Value> {
    let transport = if dry_run {
        DeliveryTransport::dry_run(request_output)
    } else {
        DeliveryTransport::https(timeout_seconds, request_output).map_err(anyhow::Error::msg)?
    };
    let report = run_audit_siem_redrive_job(
        repo,
        &transport,
        AuditSiemRedriveConfig {
            delivery_id: id,
            now_epoch: now.unwrap_or_else(now_seconds),
            actor,
            reason,
            record_audit_event,
            retry_policy: AuditSiemRetryPolicy {
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            },
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "audit_siem_redrive",
        "request_output": transport.output_path(),
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_directory_sync(
    repo: Arc<AnyRepository>,
    config: &QidConfig,
    realm: String,
    provider_id: String,
    actor: String,
    reason: String,
    now: Option<u64>,
    record_audit_event: bool,
    dry_run: bool,
) -> anyhow::Result<serde_json::Value> {
    let report = run_directory_sync_job(
        repo.clone(),
        config,
        DirectorySyncJobConfig {
            realm_id: realm,
            provider_id,
            actor,
            reason,
            now_epoch: now.unwrap_or_else(now_seconds),
            record_audit_event,
            dry_run,
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "directory_sync",
        "report": report,
    }))
}

pub(crate) async fn run_key_rotation_plan(
    repo: &AnyRepository,
    inventory: Vec<String>,
    requirement: Vec<String>,
    actor: String,
    reason: String,
    now: Option<u64>,
    record_audit_event: bool,
) -> anyhow::Result<serde_json::Value> {
    let inventory = inventory
        .iter()
        .map(|raw| parse_keyring_inventory_record(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let requirements = requirement
        .iter()
        .map(|raw| parse_key_rotation_requirement(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let report = run_key_rotation_planning_job(
        repo,
        KeyRotationPlanningJobConfig {
            inventory,
            requirements,
            now_epoch: now.unwrap_or_else(now_seconds),
            actor,
            reason,
            record_audit_event,
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "key_rotation_plan",
        "report": report,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_key_rotation_execute(
    repo: &AnyRepository,
    plan_json: PathBuf,
    output_dir: PathBuf,
    algorithm: String,
    passphrase_file: Option<PathBuf>,
    actor: String,
    reason: String,
    now: Option<u64>,
    record_audit_event: bool,
    force: bool,
) -> anyhow::Result<serde_json::Value> {
    let plan = read_key_rotation_plan(&plan_json)?;
    let key_passphrase = read_key_passphrase(passphrase_file.as_deref())?;
    let report = run_key_rotation_execution_job(
        repo,
        KeyRotationExecutionJobConfig {
            plan,
            output_dir,
            algorithm,
            key_passphrase,
            now_epoch: now.unwrap_or_else(now_seconds),
            actor,
            reason,
            record_audit_event,
            force,
        },
    )
    .await?;
    Ok(serde_json::json!({
        "command": "key_rotation_execute",
        "report": report,
    }))
}
