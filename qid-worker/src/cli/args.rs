use super::*;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "qid-worker")]
#[command(about = "qid asynchronous job worker")]
pub(crate) struct Args {
    #[arg(short, long, global = true, default_value = "/etc/qid/qid.yaml")]
    pub(crate) config: PathBuf,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Delete bounded batches of expired authorization codes, access tokens, sessions, refresh families, push, device grants, CIBA, OIDC, CIAM attestation, AAuth agent enrollment, AAuth person token, admin elevation, and DCR usage records.
    /// Also clear verified_claims request selectors from expired token families.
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

pub(crate) fn scim_token(endpoint: &str, path: &Path) -> anyhow::Result<String> {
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
