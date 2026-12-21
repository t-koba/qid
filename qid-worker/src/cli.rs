use anyhow::{Context, ensure};
use clap::{Parser, Subcommand};
use qid_core::{
    config::{PushConfig, QidConfig},
    util::now_seconds,
};
use qid_ops::{
    KeyRotationPlan, parse_key_rotation_requirement, parse_keyring_inventory_record,
    read_key_passphrase,
};
use qid_storage::AnyRepository;
use qid_worker::{
    AuditEvidenceManifest, AuditRetentionExecutionConfig, AuditRetentionJobConfig,
    AuditSiemDeliveryConfig, AuditSiemRedriveConfig, AuditSiemRetryPolicy, AuditTimestampConfig,
    AuditWormArchiveConfig, AuditWormObject, AuditWormPutResult, DeliveryTransport,
    DirectorySyncJobConfig, KeyRotationExecutionJobConfig, KeyRotationPlanningJobConfig,
    NotificationChannel, NotificationDeliveryConfig, NotificationRetryPolicy, WormArchiveTransport,
    connect_audit_manifest_signer, parse_pinned_audit_jwk, run_audit_retention_execution_job,
    run_audit_retention_job, run_audit_siem_delivery_job, run_audit_siem_redrive_job,
    run_audit_worm_archive_job, run_directory_sync_job, run_key_rotation_execution_job,
    run_key_rotation_planning_job, run_notification_delivery_job, verify_audit_evidence_archive,
    verify_audit_manifest_signature,
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{
    cell::RefCell,
    fs::{self, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(name = "qid-worker")]
#[command(about = "qid asynchronous job worker")]
pub(crate) struct Args {
    #[arg(short, long, global = true, default_value = "/etc/qid/qid.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Delete bounded batches of expired push, OIDC, CIAM attestation, AAuth agent enrollment, AAuth person token, admin elevation, and DCR usage records.
    /// Also clear expired verified_claims request selectors.
    /// Schedule repeated invocations externally; never deletes authenticator tombstones.
    PushCleanup {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Evaluate audit retention policy and optionally record an audit event.
    #[command(name = "audit-retention-evaluate")]
    RetentionEvaluate {
        #[arg(long)]
        realm: Option<String>,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled retention evaluation")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
    },
    /// Evaluate retention, archive when required, and report purge-ready ids.
    #[command(name = "audit-retention-execute")]
    RetentionExecute {
        #[arg(long)]
        realm: Option<String>,
        #[arg(long)]
        archive_dir: PathBuf,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled retention execution")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        archive_required: bool,
        #[arg(long, default_value_t = true)]
        include_metadata_in_archive: bool,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long)]
        tsa_url: Option<String>,
        #[arg(long = "tsa-ca")]
        tsa_ca: Vec<PathBuf>,
        #[arg(long, default_value_t = 10)]
        tsa_timeout_seconds: u64,
    },
    /// Export recent audit events to an append-only local WORM archive directory.
    #[command(name = "audit-worm-archive")]
    WormArchive {
        #[arg(long)]
        realm: Option<String>,
        #[arg(long)]
        archive_dir: PathBuf,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled audit archive")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        include_metadata: bool,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long)]
        tsa_url: Option<String>,
        #[arg(long = "tsa-ca")]
        tsa_ca: Vec<PathBuf>,
        #[arg(long, default_value_t = 10)]
        tsa_timeout_seconds: u64,
    },
    /// Verify an archived manifest signature and audit body offline.
    #[command(name = "audit-worm-verify")]
    WormVerify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        body: PathBuf,
        #[arg(long)]
        pinned_jwk: PathBuf,
    },
    /// Send a SIEM webhook over HTTPS; --dry-run records without sending.
    #[command(name = "audit-siem-deliver")]
    SiemDeliver {
        #[arg(long)]
        realm: Option<String>,
        #[arg(long)]
        endpoint_url: String,
        #[arg(long)]
        request_output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = 10)]
        timeout_seconds: u64,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long)]
        traceparent: Option<String>,
        #[arg(long)]
        audit_correlation_id: Option<String>,
        #[arg(long, default_value_t = true)]
        include_metadata: bool,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled siem delivery")]
        reason: String,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long, default_value_t = 0)]
        completed_attempts: u32,
        #[arg(long, default_value_t = 5)]
        max_attempts: u32,
        #[arg(long, default_value_t = 1000)]
        base_delay_ms: u64,
        #[arg(long, default_value_t = 60000)]
        max_delay_ms: u64,
    },
    /// Redrive a persistent SIEM delivery queue entry.
    #[command(name = "audit-siem-redrive")]
    SiemRedrive {
        #[arg(long)]
        id: String,
        #[arg(long)]
        request_output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = 10)]
        timeout_seconds: u64,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled siem redrive")]
        reason: String,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long, default_value_t = 5)]
        max_attempts: u32,
        #[arg(long, default_value_t = 1000)]
        base_delay_ms: u64,
        #[arg(long, default_value_t = 60000)]
        max_delay_ms: u64,
    },
    /// Send an email, SMS or push notification; HTTPS providers receive JSON, smtp(s) providers send email.
    #[command(name = "notification-deliver")]
    NotificationDeliver {
        #[arg(long)]
        realm: Option<String>,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        body: String,
        #[arg(long)]
        template_id: Option<String>,
        #[arg(long, default_value = "{}")]
        data_json: String,
        #[arg(long)]
        request_output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = 10)]
        timeout_seconds: u64,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled notification delivery")]
        reason: String,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long, default_value_t = 0)]
        completed_attempts: u32,
        #[arg(long, default_value_t = 5)]
        max_attempts: u32,
        #[arg(long, default_value_t = 1000)]
        base_delay_ms: u64,
        #[arg(long, default_value_t = 60000)]
        max_delay_ms: u64,
    },
    /// Reconcile a realm SCIM registry to an external endpoint (read-only unless --apply).
    ScimOutboundSync {
        #[arg(long)]
        realm: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long, value_enum, default_value = "none")]
        orphan_action: ScimOrphanAction,
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
        page_size: u32,
        #[arg(long, default_value_t = 10_000, value_parser = clap::value_parser!(u32).range(1..))]
        max_resources: u32,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled SCIM outbound sync")]
        reason: String,
    },
    /// Synchronize a directory provider (LDAP/AD) into the local user store.
    #[command(name = "directory-sync")]
    DirectorySync {
        #[arg(long)]
        realm: String,
        #[arg(long)]
        provider_id: String,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled directory sync")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(
            long,
            default_value_t = false,
            help = "Fetch and plan only; prints the planned counts without writing users or audit events"
        )]
        dry_run: bool,
    },
    /// Plan key rotation actions and record an operational audit event.
    #[command(name = "key-rotation-plan")]
    KeyRotationPlan {
        /// Inventory record: realm,keyring,kid,purpose,signer_type,created,not_before,retire_after[,revoked].
        #[arg(long = "inventory", required = true)]
        inventory: Vec<String>,
        /// Requirement: realm,purpose,max_age_days,overlap_days,require_remote,require_dedicated.
        #[arg(long = "requirement", required = true)]
        requirement: Vec<String>,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled key rotation planning")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
    },
    /// Execute supported key rotation actions from a plan JSON file.
    #[command(name = "key-rotation-execute")]
    KeyRotationExecute {
        #[arg(long)]
        plan_json: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, default_value = "ES256")]
        algorithm: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, default_value = "qid-worker")]
        actor: String,
        #[arg(long, default_value = "scheduled key rotation execution")]
        reason: String,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, default_value_t = true)]
        record_audit_event: bool,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Clone, clap::ValueEnum)]
pub(crate) enum ScimOrphanAction {
    None,
    Deactivate,
    Delete,
}

fn scim_token(endpoint: &str, path: &Path) -> anyhow::Result<String> {
    let url =
        reqwest::Url::parse(endpoint).map_err(|_| anyhow::anyhow!("invalid SCIM endpoint"))?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "SCIM endpoint must be HTTPS without credentials, query or fragment"
    );
    let token =
        fs::read_to_string(path).map_err(|_| anyhow::anyhow!("cannot read SCIM token file"))?;
    let token = token.trim();
    ensure!(
        !token.is_empty() && !token.chars().any(char::is_whitespace) && token.is_ascii(),
        "invalid SCIM token file"
    );
    Ok(token.to_string())
}

pub(crate) async fn run(args: Args) -> anyhow::Result<serde_json::Value> {
    let command = match args.command {
        Command::WormVerify {
            manifest,
            signature,
            body,
            pinned_jwk,
        } => {
            return verify_worm_files(&manifest, &signature, &body, &pinned_jwk);
        }
        command => command,
    };
    let config = open_config(&args.config)?;
    let repo = open_command_repo(&config, &command).await?;
    dispatch_command(command, repo, &config).await
}

/// Opens the repository with the access mode the command needs.
async fn open_command_repo(
    config: &QidConfig,
    command: &Command,
) -> anyhow::Result<Arc<AnyRepository>> {
    // A directory-sync dry run must never invoke a mutating open: decide the
    // repository mode from the already-parsed command before touching storage.
    let dry_run_preview = matches!(command, Command::DirectorySync { dry_run: true, .. });
    if dry_run_preview {
        open_repo_read_only(config).await
    } else {
        open_repo(config).await
    }
}

async fn dispatch_command(
    command: Command,
    repo: Arc<AnyRepository>,
    config: &QidConfig,
) -> anyhow::Result<serde_json::Value> {
    match command {
        Command::WormVerify { .. } => unreachable!("offline command already handled"),
        Command::ScimOutboundSync {
            realm,
            endpoint,
            token_file,
            apply,
            orphan_action,
            page_size,
            max_resources,
            actor,
            reason,
        } => {
            run_scim_outbound_sync(
                repo.as_ref(),
                realm,
                endpoint,
                token_file,
                apply,
                orphan_action,
                page_size,
                max_resources,
                actor,
                reason,
            )
            .await
        }
        Command::PushCleanup { limit } => run_push_cleanup(repo.as_ref(), config, limit).await,
        Command::RetentionEvaluate {
            realm,
            actor,
            reason,
            now,
            record_audit_event,
        } => {
            run_retention_evaluate(repo.as_ref(), realm, actor, reason, now, record_audit_event)
                .await
        }
        Command::RetentionExecute {
            realm,
            archive_dir,
            actor,
            reason,
            now,
            archive_required,
            include_metadata_in_archive,
            record_audit_event,
            tsa_url,
            tsa_ca,
            tsa_timeout_seconds,
        } => {
            run_retention_execute(
                repo.as_ref(),
                config,
                realm,
                archive_dir,
                actor,
                reason,
                now,
                archive_required,
                include_metadata_in_archive,
                record_audit_event,
                tsa_url,
                tsa_ca,
                tsa_timeout_seconds,
            )
            .await
        }
        Command::WormArchive {
            realm,
            archive_dir,
            limit,
            actor,
            reason,
            now,
            include_metadata,
            record_audit_event,
            tsa_url,
            tsa_ca,
            tsa_timeout_seconds,
        } => {
            run_worm_archive(
                repo.as_ref(),
                config,
                realm,
                archive_dir,
                limit,
                actor,
                reason,
                now,
                include_metadata,
                record_audit_event,
                tsa_url,
                tsa_ca,
                tsa_timeout_seconds,
            )
            .await
        }
        Command::SiemDeliver {
            realm,
            endpoint_url,
            request_output,
            dry_run,
            timeout_seconds,
            limit,
            now,
            traceparent,
            audit_correlation_id,
            include_metadata,
            actor,
            reason,
            record_audit_event,
            completed_attempts,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_siem_deliver(
                repo.as_ref(),
                realm,
                endpoint_url,
                request_output,
                dry_run,
                timeout_seconds,
                limit,
                now,
                traceparent,
                audit_correlation_id,
                include_metadata,
                actor,
                reason,
                record_audit_event,
                completed_attempts,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::NotificationDeliver {
            realm,
            channel,
            provider,
            recipient,
            subject,
            body,
            template_id,
            data_json,
            request_output,
            dry_run,
            timeout_seconds,
            now,
            actor,
            reason,
            record_audit_event,
            completed_attempts,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_notification_deliver(
                repo.as_ref(),
                realm,
                channel,
                provider,
                recipient,
                subject,
                body,
                template_id,
                data_json,
                request_output,
                dry_run,
                timeout_seconds,
                now,
                actor,
                reason,
                record_audit_event,
                completed_attempts,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::SiemRedrive {
            id,
            request_output,
            dry_run,
            timeout_seconds,
            now,
            actor,
            reason,
            record_audit_event,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_siem_redrive(
                repo.as_ref(),
                id,
                request_output,
                dry_run,
                timeout_seconds,
                now,
                actor,
                reason,
                record_audit_event,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::DirectorySync {
            realm,
            provider_id,
            actor,
            reason,
            now,
            record_audit_event,
            dry_run,
        } => {
            run_directory_sync(
                repo,
                config,
                realm,
                provider_id,
                actor,
                reason,
                now,
                record_audit_event,
                dry_run,
            )
            .await
        }
        Command::KeyRotationPlan {
            inventory,
            requirement,
            actor,
            reason,
            now,
            record_audit_event,
        } => {
            run_key_rotation_plan(
                repo.as_ref(),
                inventory,
                requirement,
                actor,
                reason,
                now,
                record_audit_event,
            )
            .await
        }
        Command::KeyRotationExecute {
            plan_json,
            output_dir,
            algorithm,
            passphrase_file,
            actor,
            reason,
            now,
            record_audit_event,
            force,
        } => {
            run_key_rotation_execute(
                repo.as_ref(),
                plan_json,
                output_dir,
                algorithm,
                passphrase_file,
                actor,
                reason,
                now,
                record_audit_event,
                force,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_scim_outbound_sync(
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

async fn run_push_cleanup(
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
    let push_deleted = repo
        .cleanup_expired_push_records(now, limit, retention_seconds)
        .await?;
    let oidc_continuations_deleted = repo.cleanup_expired_oidc_continuations(now, limit).await?;
    let ciam_attestations_deleted = repo.cleanup_expired_ciam_attestations(now, limit).await?;
    let aauth_agent_enrollments_deleted = repo
        .delete_expired_aauth_agent_enrollments(now, limit)
        .await?;
    let admin_elevations_deleted = repo.cleanup_expired_admin_elevations(now, limit).await?;
    let selector_rows_cleared = repo
        .cleanup_expired_verified_claims_selectors(now, limit)
        .await?;
    let dcr_iat_uses_deleted = repo.cleanup_expired_dcr_iat_uses(now, limit).await?;
    let aauth_person_token_records_deleted = repo
        .cleanup_expired_aauth_person_token_records(now, limit)
        .await?;
    Ok(serde_json::json!({
        "command": "push_cleanup",
        "selector_rows_cleared":selector_rows_cleared,
        "ciam_attestations_deleted": ciam_attestations_deleted,
        "aauth_agent_enrollments_deleted": aauth_agent_enrollments_deleted,
        "aauth_person_token_records_deleted": aauth_person_token_records_deleted,
        "deleted": ciam_attestations_deleted + aauth_agent_enrollments_deleted + aauth_person_token_records_deleted + push_deleted + oidc_continuations_deleted + admin_elevations_deleted + dcr_iat_uses_deleted,
        "push_deleted": push_deleted,
        "oidc_continuations_deleted": oidc_continuations_deleted,
        "admin_elevations_deleted": admin_elevations_deleted,
        "dcr_iat_uses_deleted": dcr_iat_uses_deleted
    }))
}

async fn run_retention_evaluate(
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
async fn run_retention_execute(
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
async fn run_worm_archive(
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
async fn run_siem_deliver(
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
async fn run_notification_deliver(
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
async fn run_siem_redrive(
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
async fn run_directory_sync(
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

async fn run_key_rotation_plan(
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
async fn run_key_rotation_execute(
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

fn verify_worm_files(
    manifest_path: &Path,
    signature_path: &Path,
    body_path: &Path,
    pinned_jwk_path: &Path,
) -> anyhow::Result<serde_json::Value> {
    let read =
        |path: &Path| fs::read(path).with_context(|| format!("failed to read {}", path.display()));
    let manifest_bytes = read(manifest_path)?;
    let signature = read(signature_path)?;
    let pinned_jwk = parse_pinned_audit_jwk(&read(pinned_jwk_path)?)?;
    verify_audit_manifest_signature(
        &manifest_bytes,
        std::str::from_utf8(&signature)?,
        &pinned_jwk,
    )?;

    let manifest: AuditEvidenceManifest =
        serde_json::from_slice(&manifest_bytes).context("invalid audit manifest JSON")?;
    ensure!(
        manifest.schema_version == AuditEvidenceManifest::SCHEMA_VERSION,
        "unsupported audit evidence manifest version"
    );
    let report = verify_audit_evidence_archive(&manifest, &read(body_path)?);
    ensure!(
        report.valid,
        "audit evidence verification failed: {}",
        report.error.as_deref().unwrap_or("invalid archive")
    );
    Ok(serde_json::json!({"command": "audit_worm_verify", "report": report}))
}

fn push_retention_seconds<'a>(policies: impl Iterator<Item = &'a PushConfig>) -> u64 {
    const DEFAULT_FLOOR: u64 = 86_400;
    policies
        .map(|push| {
            push.issuance_window_seconds
                .max(push.retention_seconds.unwrap_or(DEFAULT_FLOOR))
        })
        .max()
        .unwrap_or(DEFAULT_FLOOR)
}

fn open_config(config_path: &Path) -> anyhow::Result<QidConfig> {
    QidConfig::from_file(config_path.to_str().context("invalid config path")?)
        .context("failed to load config")
}

fn load_timestamp_config(
    url: Option<String>,
    ca_paths: Vec<PathBuf>,
    timeout_seconds: u64,
) -> anyhow::Result<Option<AuditTimestampConfig>> {
    match (url.as_ref(), ca_paths.is_empty()) {
        (None, true) => return Ok(None),
        (None, false) => anyhow::bail!("--tsa-ca requires --tsa-url"),
        (Some(_), true) => anyhow::bail!("--tsa-url requires at least one --tsa-ca"),
        (Some(_), false) => {}
    }
    ensure!(
        timeout_seconds > 0,
        "--tsa-timeout-seconds must be greater than zero"
    );
    let url = url.context("--tsa-url is required")?;
    let parsed = reqwest::Url::parse(&url).context("--tsa-url is invalid")?;
    ensure!(
        parsed.scheme() == "https" && parsed.host_str().is_some(),
        "--tsa-url must be an absolute https:// URL"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "--tsa-url must not contain user information"
    );

    let mut trusted_roots_der = Vec::new();
    for path in ca_paths {
        let bytes = fs::read(&path)
            .with_context(|| format!("failed to read TSA CA bundle {}", path.display()))?;
        let certificates = CertificateDer::pem_slice_iter(&bytes)
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse TSA CA bundle {}", path.display()))?;
        ensure!(
            !certificates.is_empty(),
            "TSA CA bundle contains no certificates: {}",
            path.display()
        );
        trusted_roots_der.extend(
            certificates
                .into_iter()
                .map(|certificate| certificate.as_ref().to_vec()),
        );
    }
    Ok(Some(AuditTimestampConfig {
        url,
        trusted_roots_der,
        timeout_seconds,
    }))
}

async fn open_repo(config: &QidConfig) -> anyhow::Result<Arc<AnyRepository>> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    Ok(Arc::new(
        AnyRepository::connect(&storage_url)
            .await
            .context("failed to connect to storage")?,
    ))
}

async fn open_repo_read_only(config: &QidConfig) -> anyhow::Result<Arc<AnyRepository>> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    Ok(Arc::new(
        AnyRepository::connect_read_only(&storage_url)
            .await
            .context("failed to connect to storage")?,
    ))
}

async fn deliver_notification_via_smtp(
    repo: &AnyRepository,
    config: NotificationDeliveryConfig,
    timeout_seconds: u64,
) -> anyhow::Result<qid_worker::NotificationDeliveryReport> {
    #[cfg(feature = "smtp-transport")]
    {
        let transport =
            qid_worker::SmtpTransport::from_env(config.provider.as_str(), timeout_seconds)
                .map_err(anyhow::Error::msg)?;
        Ok(run_notification_delivery_job(repo, &transport, config).await?)
    }
    #[cfg(not(feature = "smtp-transport"))]
    {
        let _ = (repo, config, timeout_seconds);
        anyhow::bail!(
            "SMTP notification provider requires qid-worker built with --features smtp-transport"
        )
    }
}

fn parse_notification_channel(raw: &str) -> anyhow::Result<NotificationChannel> {
    match raw {
        "email" => Ok(NotificationChannel::Email),
        "push" => Ok(NotificationChannel::Push),
        "sms" => Ok(NotificationChannel::Sms),
        other => anyhow::bail!("unsupported notification channel: {other}"),
    }
}

fn read_key_rotation_plan(path: &Path) -> anyhow::Result<KeyRotationPlan> {
    let body = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read key rotation plan {}", path.display()))?;
    serde_json::from_str(&body)
        .with_context(|| format!("failed to parse key rotation plan {}", path.display()))
}

struct LocalWormArchive {
    root: PathBuf,
    written: RefCell<Vec<AuditWormPutResult>>,
}

impl LocalWormArchive {
    fn new(root: PathBuf) -> anyhow::Result<Self> {
        fs::create_dir_all(&root)
            .with_context(|| format!("failed to create archive dir {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(&root).with_context(|| {
                format!("failed to read archive dir metadata {}", root.display())
            })?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o700 {
                anyhow::bail!(
                    "archive directory {} has permissions {:#o}, expected 0o700 (owner-only)",
                    root.display(),
                    mode,
                );
            }
        }
        Ok(Self {
            root,
            written: RefCell::new(Vec::new()),
        })
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, String> {
        let path = Path::new(key);
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            return Err("archive object key must be relative and stay inside archive root".into());
        }
        Ok(self.root.join(path))
    }
}

impl WormArchiveTransport for LocalWormArchive {
    fn put_once(&self, object: AuditWormObject) -> Result<AuditWormPutResult, String> {
        let path = self.object_path(&object.key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        file.write_all(&object.body).map_err(|e| e.to_string())?;
        let result = AuditWormPutResult {
            key: object.key,
            version_id: None,
            location: format!("file://{}", path.display()),
        };
        self.written.borrow_mut().push(result.clone());
        Ok(result)
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
