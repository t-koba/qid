//! Storage abstraction for qid.
#![forbid(unsafe_code)]
//!
//! The `Repository` trait hides the underlying storage implementation so that
//! SQL databases, file-backed JSON stores, CockroachDB, or other backends can
//! be plugged in later. The trait is split into domain-specific sub-traits to
//! keep implementations maintainable.

use async_trait::async_trait;
use qid_core::error::{QidError, QidResult};
use qid_core::models::TotpCredential;

mod domain;
#[cfg(test)]
mod federated_provisioning_tests;
mod file;
mod hr;
mod iga_grants;
pub use hr::{HrBatch, HrBatchResult, HrReceipt, HrSummary, HrUserChange, hr_order};
mod oidc_continuation;
#[cfg(test)]
mod oidc_logout_contract;
mod ownership;
mod policy_rollout;
mod push;
#[cfg(test)]
mod push_tests;
mod saml;
mod scim_filter;
mod sql;
#[cfg(test)]
mod test_support;
pub mod traits;

pub use file::{FileFlushMode, FileRepository, retire_invalid_aauth_enrollments};
pub use scim_filter::{
    ScimCustomFilter, ScimCustomFilterKind, ScimCustomFilterValue, ScimCustomSubstringFilter,
    ScimNumericComparison, ScimNumericFilter, ScimNumericKind,
};
pub use sql::SqlRepository;
pub use traits::*;

/// Convenience module that re-exports all repository traits.
pub mod prelude {
    pub use crate::{
        AdminRepository, AuditRepository, AuthorizationCodeClaimResult, CiamRepository,
        ClientRepository, CredentialRepository, DeviceRepository, FedCmRepository, FileFlushMode,
        IgaRepository, OidcContinuationRepository, OidcLogoutDeliveryRecord,
        OidcLogoutDeliveryRepository, OidcLogoutRevocationResult, PolicyRepository, PushRepository,
        RealmRepository, RebacRepository, Repository, SaasRepository, SamlRepository,
        ScimRepository, ServiceAccountRepository, SessionRepository, SiemDeliveryRecord,
        SiemDeliveryRepository, SiemDeliveryStatus, SsfRepository, TokenRepository, UserRepository,
        VcRepository, WorkloadRepository,
    };
}

/// Runtime-selected repository: SQL or file-backed.
///
/// Parses the connection URL to determine which backend to use.
/// URLs starting with `sqlite:` or `postgres:` use SQL; everything
/// else is treated as a file path for `FileRepository`.
pub enum AnyRepository {
    Sql(SqlRepository),
    File(FileRepository),
}

impl AnyRepository {
    pub async fn connect(url_or_path: &str) -> QidResult<Self> {
        Self::connect_with_file_flush_mode(url_or_path, FileFlushMode::Immediate).await
    }

    pub async fn connect_with_file_flush_mode(
        url_or_path: &str,
        file_flush_mode: FileFlushMode,
    ) -> QidResult<Self> {
        if url_or_path.starts_with("sqlite:") || url_or_path.starts_with("postgres:") {
            let repo =
                SqlRepository::connect(url_or_path)
                    .await
                    .map_err(|e| QidError::Internal {
                        message: format!("database connection failed: {e}"),
                    })?;
            SqlRepository::migrate(&repo)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("database migration failed: {e}"),
                })?;
            Ok(AnyRepository::Sql(repo))
        } else {
            let repo = FileRepository::new_with_flush_mode(url_or_path, file_flush_mode).await?;
            FileRepository::migrate(&repo).await?;
            Ok(AnyRepository::File(repo))
        }
    }

    /// Open storage without any startup maintenance for dry runs.
    ///
    /// File stores load bytes in memory only: no stage recovery, no persisted
    /// rekey/DCR-migration, no lock or directory creation. SQL stores connect
    /// without running migrations or backfills; a missing SQLite file is a
    /// configuration error instead of an empty database created on disk.
    pub async fn connect_read_only(url_or_path: &str) -> QidResult<Self> {
        if url_or_path.starts_with("sqlite:") || url_or_path.starts_with("postgres:") {
            // Validate every SQLite `mode` value before any filesystem
            // effect: an unknown value (e.g. `mode=typo`) is a configuration
            // error even when a valid pair is also present, mirroring the
            // driver's rejection. Validation runs before the memory-target
            // check, so `mode=memory&mode=typo` still fails as an unknown
            // value rather than as an unsupported target.
            let effective_mode =
                crate::sql::sqlite_effective_mode(url_or_path).map_err(|err| QidError::Config {
                    message: format!("invalid SQLite storage URL: {err}"),
                })?;
            // Fail closed on memory targets (raw `:memory:` filename or ANY
            // `mode=memory` pair, mirroring the driver's cumulative flags
            // where `memory` is never cleared): this stack's SQLite accepts
            // writes on a shared-cache in-memory database despite `mode=ro`
            // (pinned by
            // `memory_readonly_flag_does_not_block_writes_on_this_stack`), so
            // no read-only open can serve them. Reject here — before the
            // existence precheck, so the user-facing error is the unsupported
            // target rather than a misleading missing-file error — and
            // `SqlRepository::connect_read_only` rejects them again at the
            // rewrite boundary, so no path can bypass this check. The memory
            // existence skip from seq 931 is moot (memory can no longer reach
            // the file check) and is intentionally not kept as a separate
            // branch. Note `sqlite_path_from_url` still decodes `file:`-URI
            // filenames (e.g. `sqlite:file:name?...`) to a literal
            // `file:name` path; that quirk is out of scope and unchanged —
            // memory URLs never reach it now.
            if effective_mode.as_deref() == Some("memory") {
                return Err(QidError::Config {
                    message: "in-memory SQLite targets are unsupported for read-only connect; use a file-backed database"
                        .to_string(),
                });
            }
            // Strict filename decoding rejects undecodable escapes (e.g.
            // `%FF`) as a configuration error before opening anything, with
            // no filesystem side effect.
            let path_opt =
                crate::sql::sqlite_path_from_url(url_or_path).map_err(|err| QidError::Config {
                    message: format!("invalid SQLite storage URL: {err}"),
                })?;
            if let Some(path) = path_opt
                && !std::path::Path::new(&path).exists()
            {
                return Err(QidError::Config {
                    message: format!(
                        "storage file '{path}' does not exist; dry run requires an existing store"
                    ),
                });
            }
            let repo = SqlRepository::connect_read_only(url_or_path)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("database connection failed: {e}"),
                })?;
            Ok(AnyRepository::Sql(repo))
        } else {
            let repo = FileRepository::open_read_only(url_or_path).await?;
            Ok(AnyRepository::File(repo))
        }
    }

    pub async fn migrate(&self) -> QidResult<()> {
        match self {
            AnyRepository::Sql(r) => r.migrate().await.map_err(|e| QidError::Internal {
                message: format!("migration failed: {e}"),
            }),
            AnyRepository::File(r) => r.migrate().await,
        }
    }

    pub async fn flush(&self) -> QidResult<()> {
        match self {
            AnyRepository::Sql(_) => Ok(()),
            AnyRepository::File(r) => r.flush().await,
        }
    }

    /// Consuming close for deterministic shutdown. Closes the SQL pool or
    /// joins the file flusher, flushes the store, and releases its process lock.
    pub async fn close(self) -> QidResult<()> {
        match self {
            AnyRepository::Sql(r) => {
                r.close().await;
                Ok(())
            }
            AnyRepository::File(r) => r.close().await,
        }
    }
}

macro_rules! delegate {
    ($trait:ident { $($method:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty);* $(;)? }) => {
        #[async_trait]
        impl $trait for AnyRepository {
            $(
                async fn $method(&self $(, $arg: $ty)*) -> $ret {
                    match self {
                        AnyRepository::Sql(r) => r.$method($($arg),*).await,
                        AnyRepository::File(r) => r.$method($($arg),*).await,
                    }
                }
            )*
        }
    };
}

delegate!(RealmRepository {
    create_realm(&self, tenant: &qid_core::tenant::TenantId, realm_id: &qid_core::tenant::RealmId, issuer: &str, display_name: Option<&str>) -> QidResult<()>;
    get_realm_issuer(&self, id: &qid_core::tenant::RealmId) -> QidResult<Option<String>>;
    get_realm_tenant(&self, id: &qid_core::tenant::RealmId) -> QidResult<Option<String>>;
    list_realms(&self) -> QidResult<Vec<(String, String)>>;
    delete_realm(&self, id: &qid_core::tenant::RealmId, expected_tenant: &qid_core::tenant::TenantId) -> QidResult<()>;
});

delegate!(UserRepository {
    create_user(&self, user: &qid_core::models::User) -> QidResult<()>;
    get_user_by_id(&self, id: &str) -> QidResult<Option<qid_core::models::User>>;
    get_user_by_id_in_realm(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<Option<qid_core::models::User>>;
    get_user_by_email(&self, realm_id: &qid_core::tenant::RealmId, email: &str) -> QidResult<Option<qid_core::models::User>>;
    list_users(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::User>>;
    list_user_ids_after(&self, realm_id: &qid_core::tenant::RealmId, after_id: Option<&str>, limit: usize) -> QidResult<Vec<String>>;
    list_user_emails_after(&self, realm_id: &qid_core::tenant::RealmId, after_id: Option<&str>, limit: usize) -> QidResult<Vec<String>>;
    list_users_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<Vec<qid_core::models::User>>;
    count_users(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<u64>;
    delete_user(&self, id: &str, realm: Option<&str>) -> QidResult<()>;
    update_user(&self, realm: &str, id: &str, patch: UserPatch) -> QidResult<(qid_core::models::User, qid_core::models::User)>;
    store_password_credential(&self, cred: &qid_core::models::PasswordCredential) -> QidResult<()>;
    finish_password_login(&self, attempt: PasswordAttempt) -> QidResult<Option<qid_core::models::User>>;
    get_password_credential(&self, user_id: &str) -> QidResult<Option<qid_core::models::PasswordCredential>>;
});

delegate!(ClientRepository {
    create_client_with_dcr_admission(&self, client: &qid_core::models::Client, token_use: Option<DcrInitialAccessTokenUse>, open_registration_max_clients: Option<usize>) -> QidResult<()>;
    cleanup_expired_dcr_iat_uses(&self, now: u64, limit: u32) -> QidResult<u64>;
    update_client(&self, client: &qid_core::models::Client) -> QidResult<()>;
    get_client_by_client_id(&self, realm_id: &qid_core::tenant::RealmId, client_id: &str) -> QidResult<Option<qid_core::models::Client>>;
    find_clients_by_client_id(&self, realm_ids: &[qid_core::tenant::RealmId], client_id: &str) -> QidResult<Vec<qid_core::models::Client>>;
    list_clients(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::Client>>;
    list_clients_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<Vec<qid_core::models::Client>>;
    count_clients(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<u64>;
    delete_client(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<()>;
});

delegate!(SessionRepository {
    create_session(&self, session: &qid_core::models::Session) -> QidResult<()>;
    get_session(&self, id: &str) -> QidResult<Option<qid_core::models::Session>>;
    update_session_idle_expiry(&self, id: &str, realm: &str, now: u64, idle_expires_at: u64) -> QidResult<bool>;
    revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool>;
    list_sessions(&self, realm_id: &str, user_id: Option<&str>) -> QidResult<Vec<qid_core::models::Session>>;
});

delegate!(TokenRepository {
    cleanup_expired_sessions(&self, now: u64, limit: u32) -> QidResult<u64>;
    cleanup_expired_token_families(&self, now: u64, limit: u32) -> QidResult<u64>;
    cleanup_expired_authorization_codes(&self, now:u64, limit:u32) -> QidResult<u64>;
    cleanup_expired_verified_claims_selectors(&self, now:u64, limit:u32) -> QidResult<u64>;
    cleanup_expired_device_authorization_grants(&self, now:u64, limit:u32) -> QidResult<u64>;
    cleanup_expired_backchannel_authentication_grants(&self, now:u64, limit:u32) -> QidResult<u64>;
    create_authorization_code(&self, code: &qid_core::models::AuthorizationCode) -> QidResult<()>;
    create_cimd_authorization_code(&self, code: &qid_core::models::AuthorizationCode) -> QidResult<()>;
    get_authorization_code(&self, code_hash: &str) -> QidResult<Option<qid_core::models::AuthorizationCode>>;
    mark_authorization_code_used(&self, code: &qid_core::models::AuthorizationCode, now: u64) -> QidResult<()>;
    claim_authorization_code(&self, code: &qid_core::models::AuthorizationCode, now: u64) -> QidResult<AuthorizationCodeClaimResult>;
    create_token_family_for_authorization_code(&self, code: &qid_core::models::AuthorizationCode, family: &qid_core::models::TokenFamily, initial: &qid_core::models::AccessToken) -> QidResult<()>;
    create_access_token_for_authorization_code(&self, code: &qid_core::models::AuthorizationCode, token: &qid_core::models::AccessToken) -> QidResult<()>;
    create_token_family(&self, family: &qid_core::models::TokenFamily, initial: Option<&qid_core::models::AccessToken>) -> QidResult<()>;
    get_token_family(&self, id: &str) -> QidResult<Option<qid_core::models::TokenFamily>>;
    rotate_refresh_token(&self, token: &qid_core::models::AccessToken, expected_refresh_hash: &str, refresh_hash: &str) -> QidResult<()>;
    revoke_token_family(&self, id: &str, realm_id: &str) -> QidResult<()>;
    list_token_families(&self, realm_id: &str, user_id: Option<&str>, client_id: Option<&str>) -> QidResult<Vec<qid_core::models::TokenFamily>>;
    list_token_families_for_session(&self, realm_id: &str, session_id: &str) -> QidResult<Vec<qid_core::models::TokenFamily>>;
    create_access_token(&self, token: &qid_core::models::AccessToken) -> QidResult<()>;
    get_access_token(&self, jti: &str) -> QidResult<Option<qid_core::models::AccessToken>>;
    cleanup_expired_access_tokens(&self, now:u64, limit:u32) -> QidResult<u64>;
    revoke_access_token(&self, jti: &str, realm_id: &str) -> QidResult<()>;
    store_par_request(&self, req: &qid_core::models::ParRequest) -> QidResult<()>;
    get_par_request(&self, request_uri: &str) -> QidResult<Option<qid_core::models::ParRequest>>;
    mark_par_request_used(&self, request_uri: &str, now: u64) -> QidResult<()>;
    cleanup_expired_par_requests(&self, now:u64, limit:u32) -> QidResult<u64>;
    store_device_authorization_grant(&self, grant: &qid_core::models::DeviceAuthorizationGrant) -> QidResult<()>;
    get_device_authorization_grant(&self, device_code_hash: &str) -> QidResult<Option<qid_core::models::DeviceAuthorizationGrant>>;
    get_device_authorization_grant_by_user_code(&self, user_code: &str) -> QidResult<Option<qid_core::models::DeviceAuthorizationGrant>>;
    decide_device_authorization_grant(&self, hash: &str, user_code: &str, user_id: &str, decided_at: u64, approved: bool) -> QidResult<()>;
    record_pending_poll(&self, target: GrantKey, now: u64) -> QidResult<PollOutcome>;
    consume_approved_grant(&self, target: GrantKey, user: &str, now: u64) -> QidResult<()>;
    store_backchannel_authentication_grant(&self, grant: &qid_core::models::BackchannelAuthenticationGrant) -> QidResult<()>;
    get_backchannel_authentication_grant(&self, auth_req_id_hash: &str) -> QidResult<Option<qid_core::models::BackchannelAuthenticationGrant>>;
    decide_backchannel_authentication_grant(&self, auth_req_id_hash: &str, user_id: &str, decided_at: u64, approved: bool) -> QidResult<Option<qid_core::models::ClientNotificationToken>>;
});

delegate!(CredentialRepository {
    get_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<qid_core::models::WebAuthnCredential>>;
    store_webauthn_credential(&self, cred: &qid_core::models::WebAuthnCredential) -> QidResult<()>;
    accept_webauthn_credential_counter(&self, user_id: &str, id: &str, credential_id: &[u8], counter: u64) -> QidResult<bool>;
    delete_webauthn_credential(&self, user_id: &str, id: &str) -> QidResult<()>;
    list_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<qid_core::models::WebAuthnCredential>>;
    store_totp_credential(&self, cred: &qid_core::models::TotpCredential) -> QidResult<()>;
    get_totp_credential(&self, user_id: &str) -> QidResult<Option<qid_core::models::TotpCredential>>;
    consume_totp_step(&self, cred: &TotpCredential, step: u64) -> QidResult<bool>;
});

delegate!(VcRepository {
    store_vc_credential_status(&self, status: &qid_core::models::VcCredentialStatusRecord) -> QidResult<u64>;
    get_vc_credential_status(&self, credential_id: &str) -> QidResult<Option<qid_core::models::VcCredentialStatusRecord>>;
    revoke_vc_credential(&self, credential_id: &str, reason: &str, revoked_at: u64) -> QidResult<()>;
    list_vc_credential_statuses_by_issuer(&self, issuer: &str) -> QidResult<Vec<qid_core::models::VcCredentialStatusRecord>>;
});

delegate!(ServiceAccountRepository {
    create_service_account(&self, sa: &qid_core::models::ServiceAccount) -> QidResult<()>;
    get_service_account_by_client_id(&self, realm_id: &str, client_id: &str) -> QidResult<Option<qid_core::models::ServiceAccount>>;
    list_service_accounts(&self, realm_id: &str) -> QidResult<Vec<qid_core::models::ServiceAccount>>;
    list_service_account_ids_after(&self, realm_id: &str, after_id: Option<&str>, limit: usize) -> QidResult<Vec<String>>;
    list_service_account_client_ids_after(&self, realm_id: &str, after_id: Option<&str>, limit: usize) -> QidResult<Vec<String>>;
    list_service_accounts_page(&self, realm_id: &str, offset: usize, limit: usize) -> QidResult<Vec<qid_core::models::ServiceAccount>>;
    delete_service_account(&self, realm: Option<&str>, id: &str) -> QidResult<()>;
});

delegate!(PolicyRepository {
    create_policy_bundle(&self, bundle: &qid_core::models::PolicyBundle) -> QidResult<()>;
    get_active_policy_bundle(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Option<qid_core::models::PolicyBundle>>;
    list_policy_bundles(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::PolicyBundle>>;
    delete_policy_bundle(&self, id: &str) -> QidResult<()>;
    replace_policy_bundles(&self, realm_id: &qid_core::tenant::RealmId, desired: &[qid_core::models::PolicyBundle], audit_event: &qid_core::models::AuditEvent) -> QidResult<(Vec<qid_core::models::PolicyBundle>, bool)>;
});

delegate!(AuditRepository {
    append_audit_event(&self, event: &qid_core::models::AuditEvent) -> QidResult<()>;
    list_audit_events(&self, realm_id: Option<&qid_core::tenant::RealmId>, limit: usize) -> QidResult<Vec<qid_core::models::AuditEvent>>;
    count_audit_events(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<u64>;
    audit_retention_snapshot(&self, realm_id: Option<&qid_core::tenant::RealmId>) -> QidResult<Vec<qid_core::models::AuditEvent>>;
    verify_audit_chain(&self, realm_id: Option<&qid_core::tenant::RealmId>) -> QidResult<qid_core::models::AuditChainVerification>;
    set_audit_retention_config(&self, config: &qid_core::models::AuditRetentionConfig) -> QidResult<()>;
    get_audit_retention_config(&self, realm_id: Option<&qid_core::tenant::RealmId>) -> QidResult<Option<qid_core::models::AuditRetentionConfig>>;
    plan_audit_retention(&self, realm_id: Option<&qid_core::tenant::RealmId>, now_epoch: u64) -> QidResult<Option<qid_core::models::AuditRetentionEnforcementPlan>>;
});

delegate!(DeviceRepository {
    register_device(&self, device: &qid_core::models::Device) -> QidResult<()>;
    get_device(&self, device_id: &str) -> QidResult<Option<qid_core::models::Device>>;
    get_user_devices(&self, user_id: &str) -> QidResult<Vec<qid_core::models::Device>>;
    update_device_last_seen(&self, device: &qid_core::models::Device) -> QidResult<()>;
});

delegate!(ScimRepository {
    get_hr_receipt(&self, realm_id: &str, provider_id: &str) -> QidResult<Option<HrReceipt>>;
    apply_hr_batch(&self, batch: &HrBatch) -> QidResult<HrBatchResult>;
    create_scim_batch(&self, records: &[ScimCreate<'_>]) -> Result<(), ScimCreateError>;
    create_scim_user(&self, user: &qid_core::models::ScimUser) -> QidResult<()>;
    get_scim_user(&self, id: &str) -> QidResult<Option<qid_core::models::ScimUser>>;
    list_scim_users(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::ScimUser>>;
    list_scim_users_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<Vec<qid_core::models::ScimUser>>;
    query_scim_users(&self, realm_id: &qid_core::tenant::RealmId, filter: Option<&ScimListFilter<ScimUserFilter>>, sort: ScimUserSort, offset: usize, limit: usize) -> QidResult<(usize, Vec<qid_core::models::ScimUser>)>;
    count_scim_users(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<usize>;
    update_scim_user(&self, user: &qid_core::models::ScimUser) -> QidResult<()>;
    delete_scim_user(&self, id: &str, realm: Option<&str>) -> QidResult<Option<qid_core::models::ScimUser>>;
    mutate_scim_user(&self, id: &str, mutation: ScimMutator<'_, qid_core::models::ScimUser>) -> QidResult<Option<ScimMutationResult<qid_core::models::ScimUser>>>;
    create_scim_group(&self, group: &qid_core::models::ScimGroup) -> QidResult<()>;
    list_scim_groups(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::ScimGroup>>;
    list_scim_groups_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<Vec<qid_core::models::ScimGroup>>;
    query_scim_groups(&self, realm_id: &qid_core::tenant::RealmId, filter: Option<&ScimListFilter<ScimGroupFilter>>, sort: ScimGroupSort, offset: usize, limit: usize) -> QidResult<(usize, Vec<qid_core::models::ScimGroup>)>;
    count_scim_groups(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<usize>;
    get_scim_group(&self, id: &str) -> QidResult<Option<qid_core::models::ScimGroup>>;
    update_scim_group(&self, group: &qid_core::models::ScimGroup) -> QidResult<()>;
    delete_scim_group(&self, id: &str, realm: Option<&str>) -> QidResult<Option<qid_core::models::ScimGroup>>;
    mutate_scim_group(&self, id: &str, mutation: ScimMutator<'_, qid_core::models::ScimGroup>) -> QidResult<Option<ScimMutationResult<qid_core::models::ScimGroup>>>;
    create_scim_device(&self, device: &crate::traits::ScimDeviceRecord) -> QidResult<()>;
    upsert_scim_device(&self, device: &crate::traits::ScimDeviceRecord) -> QidResult<()>;
    get_scim_device(&self, id: &str) -> QidResult<Option<crate::traits::ScimDeviceRecord>>;
    list_scim_devices(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<crate::traits::ScimDeviceRecord>>;
    list_scim_devices_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<(usize, Vec<crate::traits::ScimDeviceRecord>)>;
    mutate_scim_device(&self, id: &str, mutation: ScimMutator<'_, crate::traits::ScimDeviceRecord>) -> QidResult<Option<ScimMutationResult<crate::traits::ScimDeviceRecord>>>;
    delete_scim_device(&self, id: &str, realm: Option<&str>) -> QidResult<bool>;
    delete_scim_device_if(&self, id: &str, realm: Option<&str>, condition: ScimDeleteCondition<'_, crate::traits::ScimDeviceRecord>) -> QidResult<ScimDeleteOutcome>;
    create_scim_event_subscription(&self, subscription: &crate::traits::ScimEventSubscriptionRecord) -> QidResult<()>;
    upsert_scim_event_subscription(&self, subscription: &crate::traits::ScimEventSubscriptionRecord) -> QidResult<()>;
    get_scim_event_subscription(&self, id: &str) -> QidResult<Option<crate::traits::ScimEventSubscriptionRecord>>;
    list_scim_event_subscriptions(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<crate::traits::ScimEventSubscriptionRecord>>;
    list_scim_event_subscriptions_page(&self, realm_id: &qid_core::tenant::RealmId, offset: usize, limit: usize) -> QidResult<(usize, Vec<crate::traits::ScimEventSubscriptionRecord>)>;
    mutate_scim_event_subscription(&self, id: &str, mutation: ScimMutator<'_, crate::traits::ScimEventSubscriptionRecord>) -> QidResult<Option<ScimMutationResult<crate::traits::ScimEventSubscriptionRecord>>>;
    delete_scim_event_subscription(&self, id: &str, realm: Option<&str>) -> QidResult<bool>;
    delete_scim_event_subscription_if(&self, id: &str, realm: Option<&str>, condition: ScimDeleteCondition<'_, crate::traits::ScimEventSubscriptionRecord>) -> QidResult<ScimDeleteOutcome>;
    query_scim_resources_page(&self, realm_id: &qid_core::tenant::RealmId, sort: crate::traits::ScimResourceSort, filter: Option<&crate::traits::ScimResourceFilter>, offset: usize, limit: usize) -> QidResult<(usize, Vec<crate::traits::ScimResource>)>;
    query_scim_resources_page_after(&self, realm_id: &qid_core::tenant::RealmId, sort: crate::traits::ScimResourceSort, filter: Option<&crate::traits::ScimResourceFilter>, after: &crate::traits::ScimResourceCursor, limit: usize) -> QidResult<(usize, Vec<crate::traits::ScimResource>)>;
});

delegate!(FedCmRepository {
    store_fedcm_identity(&self, identity: &qid_core::models::FedCmIdentity) -> QidResult<()>;
    get_fedcm_identities(&self, realm_id: &qid_core::tenant::RealmId, account_id: &str) -> QidResult<Vec<qid_core::models::FedCmIdentity>>;
    delete_fedcm_identity(&self, id: &str) -> QidResult<()>;
});

delegate!(CiamRepository {
    put_ciam_attestation(&self, snapshot: &qid_core::identity_assurance::Attestation, now: u64, audit: &qid_core::models::AuditEvent) -> QidResult<()>;
    current_ciam_attestation(&self, realm: &qid_core::tenant::RealmId, user: &str, now: u64) -> QidResult<Option<qid_core::identity_assurance::Attestation>>;
    revoke_ciam_attestation(&self, realm: &qid_core::tenant::RealmId, user: &str, audit: &qid_core::models::AuditEvent) -> QidResult<()>;
    cleanup_expired_ciam_attestations(&self, now: u64, limit: u32) -> QidResult<u64>;
    put_aauth_agent_enrollment(&self, enrollment: &qid_core::aauth::AgentEnrollment, audit: &qid_core::models::AuditEvent) -> QidResult<()>;
    aauth_agent_enrollment(&self, realm: &qid_core::tenant::RealmId, issuer: &str, agent_id: &str) -> QidResult<Option<qid_core::aauth::AgentEnrollment>>;
    aauth_agent_enrollment_by_thumbprint(&self, realm: &qid_core::tenant::RealmId, issuer: &str, thumbprint: &str) -> QidResult<Option<qid_core::aauth::AgentEnrollment>>;
    list_aauth_agent_enrollments(&self, realm: &qid_core::tenant::RealmId, issuer: &str, user_id: &str) -> QidResult<Vec<qid_core::aauth::AgentEnrollment>>;
    list_aauth_agent_enrollments_by_issuer(&self, realm: &qid_core::tenant::RealmId, issuer: &str) -> QidResult<Vec<qid_core::aauth::AgentEnrollment>>;
    revoke_aauth_agent_enrollment(&self, realm: &qid_core::tenant::RealmId, issuer: &str, agent_id: &str, revoked_at_epoch_seconds: u64, audit: &qid_core::models::AuditEvent) -> QidResult<bool>;
    delete_expired_aauth_agent_enrollments(&self, now: u64, limit: u32) -> QidResult<u64>;
    put_aauth_person_token_interaction(&self, interaction: &qid_core::aauth::PersonTokenInteraction) -> QidResult<()>;
    aauth_person_token_interaction_by_id(&self, realm: &qid_core::tenant::RealmId, issuer: &str, id: &str) -> QidResult<Option<qid_core::aauth::PersonTokenInteraction>>;
    aauth_person_token_interaction_by_code_hash(&self, realm: &qid_core::tenant::RealmId, issuer: &str, code_hash: &str) -> QidResult<Option<qid_core::aauth::PersonTokenInteraction>>;
    decide_aauth_person_token_interaction(&self, realm: &qid_core::tenant::RealmId, issuer: &str, code_hash: &str, expected_user: &str, decision: qid_core::aauth::PersonTokenConsentDecision, now: u64, audit: &qid_core::models::AuditEvent) -> QidResult<qid_core::aauth::PersonTokenConsentDecisionOutcome>;
    aauth_person_token_consent_grant(&self, realm: &qid_core::tenant::RealmId, issuer: &str, agent_id: &str, agent_key_thumbprint: &str, user_id: &str, resource: &str, now: u64) -> QidResult<Option<qid_core::aauth::PersonTokenConsentGrant>>;
    list_aauth_person_token_consent_grants(&self, realm: &qid_core::tenant::RealmId, issuer: &str, user_id: &str) -> QidResult<Vec<qid_core::aauth::PersonTokenConsentGrant>>;
    revoke_aauth_person_token_consent_grant(&self, realm: &qid_core::tenant::RealmId, issuer: &str, agent_id: &str, agent_key_thumbprint: &str, user_id: &str, resource: &str, revoked_at: u64, audit: &qid_core::models::AuditEvent) -> QidResult<bool>;
    cleanup_expired_aauth_person_token_records(&self, now: u64, limit: u32) -> QidResult<u64>;
    record_aauth_replay_signature(&self, realm_id: &str, issuer: &str, thumbprint: &str, signature_digest: &[u8; 32], expires_at: u64, now: u64) -> QidResult<bool>;

    store_ciam_consent_grant(&self, grant: &qid_core::models::CiamConsentGrant) -> QidResult<()>;
    list_ciam_consent_grants(&self, realm_id: &qid_core::tenant::RealmId, user_id: &str, client_id: Option<&str>) -> QidResult<Vec<qid_core::models::CiamConsentGrant>>;
    revoke_ciam_consent_grant(&self, id: &str, revoked_at: u64) -> QidResult<()>;
    store_ciam_verification_challenge(&self, challenge: &qid_core::models::CiamVerificationChallengeRecord) -> QidResult<()>;
    get_ciam_verification_challenge(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<Option<qid_core::models::CiamVerificationChallengeRecord>>;
    confirm_ciam_email_verification(&self, realm_id: &qid_core::tenant::RealmId, id: &str, user_id: &str, candidate_hash: &str, attempted_at: u64, max_attempts: u32) -> QidResult<bool>;
    try_issue_email_challenge(&self, challenge: &qid_core::models::CiamVerificationChallengeRecord, max_issuances: u32, window_seconds: u64) -> QidResult<bool>;
    try_issue_delivery_challenge(&self, challenge: &qid_core::models::CiamVerificationChallengeRecord, max_issuances: u32, window_seconds: u64) -> QidResult<bool>;
    redeem_email_magic_link_challenge(&self, realm_id: &qid_core::tenant::RealmId, id: &str, candidate_hash: &str, attempted_at: u64, max_attempts: u32) -> QidResult<Option<qid_core::models::User>>;
    redeem_delivery_challenge(&self, realm_id: &qid_core::tenant::RealmId, id: &str, candidate_hash: &str, attempted_at: u64, max_attempts: u32, purpose: &str) -> QidResult<Option<qid_core::models::User>>;
    provision_federated_identity(&self, user: &qid_core::models::User, link: &qid_core::models::CiamIdentityLink, account_created_audit: &qid_core::models::AuditEvent, link_stored_audit: &qid_core::models::AuditEvent) -> QidResult<()>;
    store_ciam_identity_link(&self, link: &qid_core::models::CiamIdentityLink) -> QidResult<()>;
    list_ciam_identity_links(&self, realm_id: &qid_core::tenant::RealmId, user_id: &str) -> QidResult<Vec<qid_core::models::CiamIdentityLink>>;
    get_ciam_identity_link(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<Option<qid_core::models::CiamIdentityLink>>;
    get_ciam_identity_link_by_external_subject(&self, realm_id: &qid_core::tenant::RealmId, provider: &str, external_subject: &str) -> QidResult<Option<qid_core::models::CiamIdentityLink>>;
    delete_ciam_identity_link(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<()>;
    store_password_reset_token(&self, token: &qid_core::models::PasswordResetToken) -> QidResult<()>;
    try_issue_password_reset_token(&self, token: &qid_core::models::PasswordResetToken, max_issuances: u32, window_seconds: u64) -> QidResult<bool>;
    get_password_reset_token(&self, id: &str) -> QidResult<Option<qid_core::models::PasswordResetToken>>;
    replace_password_with_reset_token(&self, id: &str, realm_id: &qid_core::tenant::RealmId, token_hash: &str, device_id: Option<&str>, credential: &qid_core::models::PasswordCredential, consumed_at: u64) -> QidResult<()>;
    get_ciam_progressive_profile(&self, realm_id: &qid_core::tenant::RealmId, user_id: &str) -> QidResult<Option<qid_core::models::CiamProgressiveProfile>>;
    store_ciam_progressive_profile(&self, profile: &qid_core::models::CiamProgressiveProfile) -> QidResult<()>;
    delete_ciam_progressive_profile(&self, realm_id: &qid_core::tenant::RealmId, user_id: &str) -> QidResult<()>;
    list_ciam_passwordless_migrations(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::CiamProgressiveProfile>>;
});

delegate!(WorkloadRepository {
    create_workload_identity(&self, wi: &qid_core::models::WorkloadIdentity) -> QidResult<()>;
    get_workload_identity_by_spiffe(&self, realm_id: &qid_core::tenant::RealmId, spiffe_id: &str) -> QidResult<Option<qid_core::models::WorkloadIdentity>>;
    list_workload_identities(&self, realm_id: &qid_core::tenant::RealmId) -> QidResult<Vec<qid_core::models::WorkloadIdentity>>;
    delete_workload_identity(&self, realm_id: &qid_core::tenant::RealmId, id: &str) -> QidResult<()>;
    store_workload_certificate(&self, certificate: &qid_core::models::WorkloadCertificate) -> QidResult<()>;
    list_workload_certificates(&self, realm_id: &qid_core::tenant::RealmId, workload_id: Option<&str>) -> QidResult<Vec<qid_core::models::WorkloadCertificate>>;
    has_eligible_cert(&self, workload: &qid_core::models::WorkloadIdentity, now: u64) -> QidResult<bool>;
    revoke_workload_certificate(&self, realm_id: &qid_core::tenant::RealmId, id: &str, revoked_at: u64) -> QidResult<()>;
});

delegate!(SaasRepository {
    list_saas_tenant_ids(&self) -> QidResult<Vec<String>>;
    store_custom_domain(&self, domain: &qid_core::models::CustomDomain) -> QidResult<()>;
    list_custom_domains(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::CustomDomain>>;
    delete_custom_domain(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_ciam_brand(&self, brand: &qid_core::models::CiamBrand) -> QidResult<()>;
    list_ciam_brands(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::CiamBrand>>;
    delete_ciam_brand(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_app_catalog_entry(&self, entry: &qid_core::models::AppCatalogEntry) -> QidResult<()>;
    list_app_catalog_entries(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::AppCatalogEntry>>;
    delete_app_catalog_entry(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_marketplace_connector(&self, connector: &qid_core::models::MarketplaceConnector) -> QidResult<()>;
    list_marketplace_connectors(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::MarketplaceConnector>>;
    delete_marketplace_connector(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_usage_billing_event(&self, event: &qid_core::models::UsageBillingEvent) -> QidResult<()>;
    list_usage_billing_events(&self, tenant_id: &str, limit: usize) -> QidResult<Vec<qid_core::models::UsageBillingEvent>>;
    store_compliance_evidence_pack(&self, pack: &qid_core::models::ComplianceEvidencePack) -> QidResult<()>;
    list_compliance_evidence_packs(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::ComplianceEvidencePack>>;
    store_delegated_tenant_admin(&self, admin: &qid_core::models::DelegatedTenantAdmin) -> QidResult<()>;
    list_delegated_tenant_admins(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::DelegatedTenantAdmin>>;
    revoke_delegated_tenant_admin(&self, tenant_id: &str, id: &str) -> QidResult<()>;
});

delegate!(IgaRepository {
    store_iga_entitlement(&self, entitlement: &qid_core::models::IgaEntitlementRecord) -> QidResult<()>;
    list_iga_entitlements(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::IgaEntitlementRecord>>;
    delete_iga_entitlement(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_iga_access_package(&self, package: &qid_core::models::IgaAccessPackageRecord) -> QidResult<()>;
    list_iga_access_packages(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::IgaAccessPackageRecord>>;
    delete_iga_access_package(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_iga_access_request(&self, request: &qid_core::models::IgaAccessRequestRecord) -> QidResult<()>;
    get_iga_access_request(&self, tenant_id: &str, id: &str) -> QidResult<Option<qid_core::models::IgaAccessRequestRecord>>;
    update_iga_access_request_status(&self, tenant_id: &str, id: &str, status: &str) -> QidResult<()>;
    list_iga_access_requests(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::IgaAccessRequestRecord>>;
    store_iga_approval(&self, approval: &qid_core::models::IgaApprovalRecord) -> QidResult<()>;
    list_iga_approvals(&self, tenant_id: &str, request_id: &str) -> QidResult<Vec<qid_core::models::IgaApprovalRecord>>;
    store_iga_access_grant(&self, grant: &qid_core::models::IgaAccessGrantRecord) -> QidResult<()>;
    ensure_iga_access_grants(&self, candidates: &[qid_core::models::IgaAccessGrantRecord]) -> QidResult<Vec<qid_core::models::IgaAccessGrantRecord>>;
    list_iga_access_grants(&self, tenant_id: &str, subject: Option<&str>) -> QidResult<Vec<qid_core::models::IgaAccessGrantRecord>>;
    revoke_iga_access_grant(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_iga_jit_privilege_grant(&self, grant: &qid_core::models::IgaJitPrivilegeGrantRecord) -> QidResult<()>;
    list_iga_jit_privilege_grants(&self, tenant_id: &str, subject: Option<&str>) -> QidResult<Vec<qid_core::models::IgaJitPrivilegeGrantRecord>>;
    revoke_iga_jit_privilege_grant(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    store_iga_access_review_campaign(&self, campaign: &qid_core::models::IgaAccessReviewCampaignRecord) -> QidResult<()>;
    get_iga_access_review_campaign(&self, tenant_id: &str, id: &str) -> QidResult<Option<qid_core::models::IgaAccessReviewCampaignRecord>>;
    list_iga_access_review_campaigns(&self, tenant_id: &str) -> QidResult<Vec<qid_core::models::IgaAccessReviewCampaignRecord>>;
    close_iga_access_review_campaign(&self, tenant_id: &str, id: &str) -> QidResult<bool>;
    store_iga_access_review_decision(&self, decision: &qid_core::models::IgaAccessReviewDecisionRecord) -> QidResult<()>;
    list_iga_access_review_decisions(&self, tenant_id: &str, campaign_id: &str) -> QidResult<Vec<qid_core::models::IgaAccessReviewDecisionRecord>>;
    store_iga_certification(&self, certification: &qid_core::models::IgaCertificationRecord) -> QidResult<()>;
    list_iga_certifications(&self, tenant_id: &str, certification_type: Option<&str>) -> QidResult<Vec<qid_core::models::IgaCertificationRecord>>;
    store_iga_finding(&self, finding: &qid_core::models::IgaFindingRecord) -> QidResult<()>;
    list_iga_findings(&self, tenant_id: &str, finding_type: Option<&str>) -> QidResult<Vec<qid_core::models::IgaFindingRecord>>;
    resolve_iga_finding(&self, tenant_id: &str, id: &str) -> QidResult<()>;
});

delegate!(AdminRepository {
    get_admin(&self, tenant_id: &str, subject: &str) -> QidResult<Option<qid_core::models::Admin>>;
    get_admin_by_id(&self, id: &str) -> QidResult<Option<qid_core::models::Admin>>;
    upsert_admin(&self, admin: &qid_core::models::Admin) -> QidResult<()>;
    get_admin_elevation(&self, id: &str) -> QidResult<Option<qid_core::models::AdminElevation>>;
    store_admin_elevation(&self, elevation: &qid_core::models::AdminElevation) -> QidResult<()>;
    cleanup_expired_admin_elevations(&self, now: u64, limit: u32) -> QidResult<u64>;
    get_admin_approval(&self, id: &str) -> QidResult<Option<qid_core::models::AdminApproval>>;
    store_admin_approval(&self, approval: &qid_core::models::AdminApproval) -> QidResult<()>;
    consume_admin_approval_if_unconsumed(&self, id: &str) -> QidResult<bool>;
});

delegate!(SsfRepository {
    upsert_ssf_stream(&self, stream: &crate::traits::SsfStreamRecord) -> QidResult<()>;
    list_ssf_streams(&self, realm_id: &str) -> QidResult<Vec<crate::traits::SsfStreamRecord>>;
    get_ssf_stream(&self, realm_id: &str, stream_id: &str) -> QidResult<Option<crate::traits::SsfStreamRecord>>;
    delete_ssf_stream(&self, realm_id: &str, stream_id: &str) -> QidResult<bool>;
    record_ssf_set_jti(&self, realm_id: &str, issuer: &str, stream_id: &str, jti: &str, expires_at: u64, now: u64) -> QidResult<bool>;
});

delegate!(SiemDeliveryRepository {
    upsert_siem_delivery(&self, delivery: &crate::traits::SiemDeliveryRecord) -> QidResult<()>;
    get_siem_delivery(&self, id: &str) -> QidResult<Option<crate::traits::SiemDeliveryRecord>>;
    list_siem_deliveries(&self, realm_id: Option<&str>, status: Option<crate::traits::SiemDeliveryStatus>, limit: usize) -> QidResult<Vec<crate::traits::SiemDeliveryRecord>>;
    mark_siem_delivery_status(&self, id: &str, status: crate::traits::SiemDeliveryStatus, attempts: u32, next_retry_at: Option<u64>, last_error: Option<&str>, updated_at: u64) -> QidResult<()>;
});

delegate!(OidcLogoutDeliveryRepository {
    revoke_session_and_enqueue_oidc_logout_deliveries(&self, session_id: &str, realm_id: &str, expected_family_ids: Option<&[String]>, deliveries: &[crate::traits::OidcLogoutDeliveryRecord], max_pending_deliveries: usize) -> QidResult<crate::traits::OidcLogoutRevocationResult>;
    claim_oidc_logout_deliveries(&self, now: u64, lease_until: u64, limit: usize) -> QidResult<Vec<crate::traits::OidcLogoutDeliveryRecord>>;
    retry_oidc_logout_delivery(&self, id: &str, lease_token: &str, available_at: u64) -> QidResult<bool>;
    delete_oidc_logout_delivery(&self, id: &str, lease_token: &str) -> QidResult<bool>;
    cleanup_expired_oidc_logout_deliveries(&self, now: u64, limit: usize) -> QidResult<u64>;
});

delegate!(RebacRepository {
    create_relationship_tuple(&self, tuple: &qid_core::models::RelationshipTuple) -> QidResult<()>;
    delete_relationship_tuple(&self, tuple: &qid_core::models::RelationshipTuple) -> QidResult<()>;
    list_relationship_tuples_bounded(&self, namespace: &str, object_id: &str, relation: Option<&str>, limit: usize) -> QidResult<Vec<qid_core::models::RelationshipTuple>>;
    list_relationship_tuples_by_subject(&self, namespace: &str, object_id: &str, relation: &str, subject_namespace: &str, subject_id: &str, subject_relation: Option<&str>) -> QidResult<Vec<qid_core::models::RelationshipTuple>>;
});

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
}

impl From<sqlx::Error> for StorageError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => StorageError::NotFound("row not found".to_string()),
            _ => StorageError::Database(err.to_string()),
        }
    }
}

impl From<StorageError> for QidError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::NotFound(resource) => Self::NotFound { resource },
            StorageError::Conflict(message) => Self::BadRequest { message },
            StorageError::Database(message) => Self::Storage { message },
        }
    }
}

delegate!(PushRepository {
    get_push_registration(&self, realm: &qid_core::tenant::RealmId, user: &str, id: &str) -> QidResult<Option<qid_core::models::PushRegistrationChallenge>>;
    attempt_push_registration(&self, expected: &qid_core::models::PushRegistrationChallenge, verified: bool, now: u64) -> QidResult<bool>;
    get_push_authenticator(&self, realm: &qid_core::tenant::RealmId, user: &str, id: &str) -> QidResult<Option<qid_core::models::PushAuthenticator>>;
    list_push_authenticators(&self, realm: &qid_core::tenant::RealmId, user: &str) -> QidResult<Vec<qid_core::models::PushAuthenticator>>;
    revoke_push_authenticator(&self, realm: &qid_core::tenant::RealmId, user: &str, id: &str, now: u64) -> QidResult<bool>;
    get_push_login(&self, realm: &qid_core::tenant::RealmId, user: &str, id: &str) -> QidResult<Option<qid_core::models::PushLoginChallenge>>;
    attempt_push_login(&self, expected: &qid_core::models::PushLoginChallenge, decision: Option<qid_core::models::PushDecision>, now: u64) -> QidResult<bool>;
    redeem_push_login(&self, expected: &qid_core::models::PushLoginChallenge, binding_verifier: &str, now: u64) -> QidResult<bool>;
    try_issue_push_registration(&self, challenge: &qid_core::models::PushRegistrationChallenge, max_issuances: u32, window_seconds: u64) -> QidResult<bool>;
    try_issue_push_login(&self, challenge: &qid_core::models::PushLoginChallenge, max_issuances: u32, window_seconds: u64) -> QidResult<bool>;
    try_resend_push_login(&self, expected: &qid_core::models::PushLoginChallenge, binding_verifier: &str, nonce_verifier: &str, max_issuances: u32, window_seconds: u64, cooldown_seconds: u64) -> QidResult<Option<qid_core::models::PushLoginChallenge>>;
    cleanup_expired_push_records(&self, now: u64, limit: u32, retention_seconds: u64) -> QidResult<u64>;
});

delegate!(SamlRepository {
    store_saml_persistent_name_id(&self, binding: &qid_core::models::SamlPersistentNameIdBinding, now: u64) -> QidResult<()>;
    get_saml_persistent_name_id(&self, realm: &qid_core::tenant::RealmId, sp_entity_id: &str, lookup_key: &str, now: u64) -> QidResult<Option<qid_core::models::SamlPersistentNameIdBinding>>;
    cleanup_expired_saml_persistent_name_ids(&self, now: u64, limit: u32) -> QidResult<u64>;
});

delegate!(OidcContinuationRepository {
    create_oidc_continuation(&self, record: &qid_core::models::OidcAuthorizationContinuation, now: u64) -> QidResult<()>;
    consume_oidc_continuation(&self, realm: &qid_core::tenant::RealmId, user: &str, client: &str, id: &str, browser_binding_sha256: &[u8; 32], now: u64) -> QidResult<Option<qid_core::models::OidcAuthorizationContinuation>>;
    cleanup_expired_oidc_continuations(&self, now: u64, limit: u32) -> QidResult<u64>;
});
