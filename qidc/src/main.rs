use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use qid_core::{
    config::QidConfig,
    models::{
        Admin, AuditEvent, Client, ClientType, PasswordCredential, Session, TotpCredential, User,
    },
    state::PasswordCredentials,
    tenant::{RealmId, TenantId},
};
use qid_crypto::{
    ARGON2ID_ALGORITHM, CredentialContext, KeyProtector, PassphraseProtector,
    jwk::{GeneratedKeyPair, generate_eddsa, generate_es256},
    parse_encrypted_key, serialize_encrypted_key,
    totp::TotpVerifier,
};
use qid_diagnostics::{build_check_report, check_storage_saas};
use qid_ops::{
    CacheKey, RestoreExecutionConfig, build_backup_manifest, parse_key_purpose,
    parse_key_rotation_requirement, parse_keyring_inventory_record, plan_key_rotation,
    plan_restore as ops_plan_restore, read_key_passphrase, rotation_key_paths,
    run_restore_execution,
};
use qid_policy::{NativePolicyEngine, PolicyContext, PolicyEngine};
use qid_risk::{
    DestinationReputation, DeviceTrustState, PepSignal, RiskInput, TokenSignal, evaluate_risk,
};
use qid_storage::{AnyRepository, prelude::*};
use qid_storage::{SiemDeliveryStatus, traits::SiemDeliveryRecord};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

mod explain;
mod ops;

use explain::*;
use ops::*;

mod cli;
mod commands;
use cli::*;
use commands::*;

/// Whether a qidc JSON report describes an authoritative failure that must
/// abort the command. Informational and warning reports still exit zero.
fn report_failed(report: &serde_json::Value) -> bool {
    matches!(
        report["status"].as_str(),
        Some("error" | "rejected" | "failed")
    )
}

/// Verifier-grade ingress-key preflight for `qidc check`.
///
/// `QidConfig::from_files` already ran the JSON/key-shape validation in
/// `qid-core`; this re-parses each configured public JWK with the same
/// verifier-grade parser the enforcement path uses and fails closed with a
/// sanitized `key_id` error. Key material never appears in errors.
fn check_ingress_signature_keys(config: &QidConfig) -> anyhow::Result<()> {
    if !config.server.http_message_signatures.enabled {
        return Ok(());
    }
    for key in &config.server.http_message_signatures.keys {
        if let Some(raw) = key.public_key_jwk.as_deref() {
            let invalid = || {
                anyhow::anyhow!(
                    "server.http_message_signatures.keys key_id '{}' public_key_jwk is not a usable Ed25519/P-256 public key",
                    key.key_id
                )
            };
            let value: serde_json::Value = serde_json::from_str(raw).map_err(|_| invalid())?;
            qid_crypto::jwk::parse_http_message_signature_public_key(&value)
                .map_err(|_| invalid())?;
        }
    }
    Ok(())
}

fn primary_config_path(config_paths: &[PathBuf]) -> anyhow::Result<&Path> {
    config_paths
        .last()
        .map(PathBuf::as_path)
        .context("at least one config path is required")
}

fn load_config(config_paths: &[PathBuf]) -> anyhow::Result<QidConfig> {
    QidConfig::from_files(config_paths).context("failed to load config")
}

fn encrypted_key_path(input: &Path) -> PathBuf {
    let mut path = input.as_os_str().to_os_string();
    path.push(".enc");
    PathBuf::from(path)
}

fn generate_local_signing_key(kid: &str, alg: &str) -> anyhow::Result<GeneratedKeyPair> {
    match alg {
        "ES256" => generate_es256(kid).context("failed to generate ES256 key"),
        "EdDSA" => generate_eddsa(kid).context("failed to generate EdDSA key"),
        other => anyhow::bail!("local key rotation algorithm {other} is not supported"),
    }
}

fn parse_siem_delivery_status(value: &str) -> anyhow::Result<SiemDeliveryStatus> {
    match value {
        "pending" => Ok(SiemDeliveryStatus::Pending),
        "delivered" => Ok(SiemDeliveryStatus::Delivered),
        "dead" => Ok(SiemDeliveryStatus::Dead),
        other => anyhow::bail!("unsupported SIEM delivery status: {other}"),
    }
}

fn summarize_siem_delivery(record: &SiemDeliveryRecord) -> serde_json::Value {
    serde_json::json!({
        "id": record.id,
        "realm_id": record.realm_id,
        "endpoint_url": record.endpoint_url,
        "attempts": record.attempts,
        "next_retry_at": record.next_retry_at,
        "status": record.status,
        "last_error": record.last_error,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "payload_event_count": record.payload_json.get("event_count").cloned().unwrap_or(serde_json::Value::Null),
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    let config_paths = args.config.clone();

    match args.command {
        Command::Check => run_check(config_paths).await?,
        Command::Plan => run_plan(config_paths).await?,
        Command::Keys { command } => run_keys(command).await?,
        Command::Ops { command } => run_ops(config_paths, command).await?,
        Command::Realm { command } => run_realm(config_paths, command).await?,
        Command::Client { command } => run_client(config_paths, command).await?,
        Command::Admin {
            command: AdminCommand::Grant(args),
        } => run_admin_grant(config_paths, args).await?,
        Command::User { command } => run_user(config_paths, command).await?,
        Command::Session { command } => run_session(config_paths, command).await?,
        Command::Explain {
            realm,
            subject,
            resource_host,
            action,
            pep_registration,
            destination_category,
            destination_reputation,
            device_trust,
            anonymous_network,
            high_risk_asn,
            phishing_resistant_mfa,
            sender_constrained_token,
            token_age_seconds,
            auth_age_seconds,
            acr,
            amr,
            format,
        } => {
            run_explain(
                config_paths,
                realm,
                subject,
                resource_host,
                action,
                pep_registration,
                destination_category,
                destination_reputation,
                device_trust,
                anonymous_network,
                high_risk_asn,
                phishing_resistant_mfa,
                sender_constrained_token,
                token_age_seconds,
                auth_age_seconds,
                acr,
                amr,
                format,
            )
            .await?
        }
        Command::Totp { command } => run_totp(config_paths, command).await?,
    }

    Ok(())
}

async fn run_check(config_paths: Vec<PathBuf>) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("config validation failed")?;
    check_ingress_signature_keys(&config)?;
    let plan = qid_core::plan::RuntimePlan::from_config(&config)
        .context("runtime plan validation failed")?;
    let report = build_check_report(&config, &plan, primary_config_path(&config_paths)?);
    let mut report = report;
    report.extend_checks(check_storage_saas(&config).await);
    let report = serde_json::to_value(&report)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report_failed(&report) {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_plan(config_paths: Vec<PathBuf>) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let plan = qid_core::plan::RuntimePlan::from_config(&config)
        .context("failed to build runtime plan")?;
    println!("{plan:#?}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_explain(
    config_paths: Vec<PathBuf>,
    realm: String,
    subject: String,
    resource_host: Option<String>,
    action: String,
    pep_registration: Option<String>,
    destination_category: Option<String>,
    destination_reputation: CliDestinationReputation,
    device_trust: CliDeviceTrust,
    anonymous_network: bool,
    high_risk_asn: bool,
    phishing_resistant_mfa: bool,
    sender_constrained_token: bool,
    token_age_seconds: Option<u64>,
    auth_age_seconds: Option<u64>,
    acr: Option<String>,
    amr: Vec<String>,
    format: String,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let realm_config = config.realms.iter().find(|r| r.id == realm);
    let repo = open_repo(&config).await?;
    let bundle = repo
        .get_active_policy_bundle(&RealmId::from(realm.clone()))
        .await?;
    let mut engine = NativePolicyEngine::new();
    if let Some(ref b) = bundle {
        let pb: qid_policy::PolicyBundle = serde_json::from_value(b.compiled_json.clone())
            .with_context(|| format!("invalid policy bundle: {}", b.name))?;
        engine.load(pb, b.name.clone());
    }
    let risk_input = RiskInput {
        subject: Some(subject.clone()),
        high_risk_asn,
        anonymous_network,
        destination_reputation: destination_reputation.into(),
        phishing_resistant_mfa_satisfied: phishing_resistant_mfa,
        device_trust: device_trust.into(),
        pep: Some(PepSignal {
            edge_name: pep_registration.clone(),
            host: resource_host.clone(),
            destination_category: destination_category.clone(),
            destination_reputation: Some(destination_reputation.into()),
            ..PepSignal::default()
        }),
        token: Some(TokenSignal {
            sender_constrained: sender_constrained_token,
            token_age_seconds,
            auth_time_age_seconds: auth_age_seconds,
            acr: acr.clone(),
            amr: amr.clone(),
        }),
        ..RiskInput::default()
    };
    let risk_evaluation = evaluate_risk(&risk_input);
    let ctx = PolicyContext {
        subject_id: Some(subject.clone()),
        groups: vec![],
        roles: vec![],
        entitlements: vec![],
        device_id: None,
        posture: vec![],
        acr: acr.clone(),
        auth_age_seconds,
        risk_score: Some(risk_evaluation.score),
        resource_host: resource_host.clone(),
        resource_action: Some(action.clone()),
        pep_registration: pep_registration.clone(),
    };
    let result = engine.explain(&ctx).await;
    match format.as_str() {
        "json" => {
            let explanation = build_explain_json(
                config.profile,
                realm_config,
                &ctx,
                &result,
                bundle.as_ref().map(|b| b.name.as_str()),
                Some(&risk_evaluation),
            )?;
            println!("{}", serde_json::to_string_pretty(&explanation)?)
        }
        _ => println!("{:#?}", result),
    }
    Ok(())
}

async fn open_repo(config: &QidConfig) -> anyhow::Result<AnyRepository> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    let repo = AnyRepository::connect(&storage_url)
        .await
        .context("failed to connect to storage")?;
    Ok(repo)
}

/// A realm that does not offer the TOTP factor refuses every enrolment,
/// whatever performs it.
fn ensure_totp_offered(plan: &qid_core::plan::RuntimePlan, realm_id: &str) -> anyhow::Result<()> {
    let realm = plan
        .realm(realm_id)
        .context("the user's realm is not configured")?;
    if !realm.accepts_totp() {
        anyhow::bail!("TOTP is not enabled for realm {}", realm.id);
    }
    Ok(())
}

fn new_id() -> String {
    ulid::Ulid::new().to_string()
}

/// The Argon2id calibration a realm's password credentials are hashed with.
///
/// The realm's own cost is the deployment's calibration, so a credential the
/// product creates carries it. A realm the configuration does not declare has
/// no cost the product may apply, and the product does not choose one on the
/// operator's behalf, so the realm is named as missing rather than the
/// credential being hashed with a fallback cost.
fn realm_password_context(config: &QidConfig, realm_id: &str) -> anyhow::Result<CredentialContext> {
    let realm = config
        .realms
        .iter()
        .find(|candidate| candidate.id == realm_id)
        .with_context(|| {
            format!(
                "realm {realm_id} is not declared in the configuration; the credential is hashed \
                 with that realm's Argon2id calibration, so declare the realm in the \
                 configuration file"
            )
        })?;
    Ok(CredentialContext::resolve(&realm.authentication.password)?)
}

/// The realm the configuration declares, if it declares one.
fn declared_realm<'a>(
    config: &'a QidConfig,
    realm_id: &str,
) -> Option<&'a qid_core::config::RealmConfig> {
    config.realms.iter().find(|realm| realm.id == realm_id)
}

/// Why a realm the configuration declares refuses the issuer the operator
/// named, if it refuses it.
///
/// The daemon serves a declared realm with the issuer the configuration
/// names and refuses to start when the stored issuer differs, so the CLI
/// refuses an issuer that would break the next start.
fn realm_issuer_conflict(config: &QidConfig, realm_id: &str, issuer: &str) -> Option<String> {
    let declared = declared_realm(config, realm_id)?;
    if declared.issuer == issuer {
        return None;
    }
    Some(format!(
        "realm {realm_id} is declared in the configuration with issuer {}; the daemon serves that \
         realm with the configured issuer",
        declared.issuer
    ))
}

/// Why a client id the configuration declares refuses the CLI's client, if
/// it refuses it.
///
/// The daemon serves a declared client from the configuration and refuses
/// to start when the stored record differs, so the CLI refuses a client id
/// the configuration owns.
fn configured_client_conflict(
    config: &QidConfig,
    realm_id: &str,
    client_id: &str,
) -> Option<String> {
    let declared = declared_realm(config, realm_id)?;
    if !declared
        .clients
        .iter()
        .any(|client| client.client_id == client_id)
    {
        return None;
    }
    Some(format!(
        "client {client_id} is declared in the configuration for realm {realm_id}; the daemon serves \
         that client from the configuration"
    ))
}

/// Audit the local grant intent before attempting membership: an audit failure must not grant.
/// These writes are not transactional; a later upsert failure can leave an intent audit alone.
async fn grant_admin(
    repo: &AnyRepository,
    config: &QidConfig,
    args: &GrantAdmin,
    audit_id: &str,
) -> anyhow::Result<Admin> {
    // Vocabulary from qid-admin::authz::role_allows; granting never bypasses its policy gates.
    if args.roles.is_empty()
        || args.roles.iter().any(|role| {
            !matches!(
                role.as_str(),
                "tenant.owner"
                    | "realm.admin"
                    | "app.admin"
                    | "directory.admin"
                    | "security.admin"
                    | "auditor"
                    | "platform.admin"
                    | "platform.security.admin"
                    | "platform.auditor"
                    | "breakglass"
            )
        })
    {
        bail!("an explicit nonempty list of allowed Admin roles is required");
    }
    if args.reason.trim().is_empty() {
        bail!("a nonblank audit reason is required");
    }
    let declared = declared_realm(config, &args.realm).context("realm must be configured")?;
    let realm = RealmId::from(args.realm.clone());
    let issuer = repo
        .get_realm_issuer(&realm)
        .await?
        .context("realm must already be stored")?;
    if issuer != declared.issuer {
        bail!("stored realm issuer differs from configuration");
    }
    let tenant = repo
        .get_realm_tenant(&realm)
        .await?
        .context("realm has no stored tenant binding")?;
    if declared
        .tenant_id
        .as_ref()
        .is_some_and(|expected| expected != &tenant)
    {
        bail!("realm tenant mismatch");
    }
    let user = repo
        .get_user_by_id(&args.subject)
        .await?
        .context("subject must be an existing user")?;
    if user.realm_id != args.realm {
        bail!("subject does not belong to the configured realm");
    }
    let mut admin = repo
        .get_admin(&tenant, &args.subject)
        .await?
        .unwrap_or_else(|| Admin {
            id: new_id(),
            tenant_id: tenant,
            subject: args.subject.clone(),
            roles: Vec::new(),
            created_at: qid_core::util::now_seconds(),
        });
    admin.roles.clone_from(&args.roles);
    repo.append_audit_event(&AuditEvent {
        id: audit_id.to_owned(),
        realm_id: Some(args.realm.clone()),
        actor: "qidc:local-operator".into(),
        action: "admin.grant.intent".into(),
        target_type: "admin".into(),
        target_id: admin.id.clone(),
        reason: args.reason.clone(),
        metadata_json: serde_json::json!({
            "tenant_id": admin.tenant_id,
            "subject": admin.subject,
            "roles": admin.roles,
        }),
        created_at: qid_core::util::now_seconds(),
        previous_hash: None,
        event_hash: None,
    })
    .await
    .context("required grant audit failed; Admin membership was not written")?;
    repo.upsert_admin(&admin)
        .await
        .context("Admin grant failed after intent audit was stored")?;
    repo.get_admin(&admin.tenant_id, &admin.subject)
        .await?
        .context("granted Admin not found")
}

/// Make sure the repository holds the realm a write belongs to.
///
/// The daemon seeds the realms the configuration declares at startup and
/// refuses to start when a stored issuer differs from the configured one,
/// and the SQL backend's foreign keys require the realm row before a user
/// or a client can be written. The command therefore writes the realm the
/// configuration describes and refuses a realm that differs from it, so
/// the two backends answer the same way.
async fn ensure_realm_row(
    repo: &AnyRepository,
    config: &QidConfig,
    realm_id: &str,
) -> anyhow::Result<()> {
    let realm = RealmId::from(realm_id.to_string());
    let stored = repo.get_realm_issuer(&realm).await?;
    let Some(declared) = declared_realm(config, realm_id) else {
        if stored.is_none() {
            bail!(
                "realm {realm_id} is not in the repository; create it with `qidc realm create` \
                 or declare it in the configuration file"
            );
        }
        if repo.get_realm_tenant(&realm).await?.is_none() {
            bail!("realm {realm_id} has no stored tenant binding");
        }
        return Ok(());
    };
    match stored {
        Some(issuer) if issuer == declared.issuer => {
            let tenant = repo
                .get_realm_tenant(&realm)
                .await?
                .with_context(|| format!("realm {realm_id} has no stored tenant binding"))?;
            if let Some(expected) = &declared.tenant_id
                && expected != &tenant
            {
                bail!(
                    "realm {realm_id} tenant mismatch: storage has {tenant}, config has {expected}"
                );
            }
            Ok(())
        }
        Some(issuer) => bail!(
            "realm {realm_id} is stored with issuer {issuer} but the configuration declares {}; \
             the daemon refuses to start when the two differ",
            declared.issuer
        ),
        None => {
            repo.create_realm(
                &TenantId::from(declared.tenant_id.as_deref().unwrap_or("default")),
                &realm,
                &declared.issuer,
                declared.display_name.as_deref(),
            )
            .await?;
            Ok(())
        }
    }
}

/// What the operator must know about a realm the CLI created in the
/// repository: the product serves the realms the configuration declares, so a
/// realm that only the repository knows is not served and holds no user the
/// CLI can create.
fn realm_declaration_note(config: &QidConfig, realm_id: &str) -> Option<String> {
    if config.realms.iter().any(|realm| realm.id == realm_id) {
        return None;
    }
    Some(format!(
        "realm {realm_id} is stored in the repository only; declare it in the configuration file \
         to serve it and to create users in it"
    ))
}

#[cfg(test)]
mod tests;
