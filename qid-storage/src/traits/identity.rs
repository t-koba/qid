//! Repository traits for realms, users, sessions, tokens and credentials.

use async_trait::async_trait;
use qid_core::{
    error::QidResult,
    models::*,
    tenant::{RealmId, TenantId},
};

#[async_trait]
pub trait RealmRepository: Send + Sync + 'static {
    async fn create_realm(
        &self,
        tenant: &TenantId,
        realm_id: &RealmId,
        issuer: &str,
        display_name: Option<&str>,
    ) -> QidResult<()>;
    async fn get_realm_issuer(&self, id: &RealmId) -> QidResult<Option<String>>;
    async fn get_realm_tenant(&self, id: &RealmId) -> QidResult<Option<String>>;
    /// Every backend returns realms by realm ID ascending.
    async fn list_realms(&self) -> QidResult<Vec<(String, String)>>;
    /// Idempotently remove realm-owned live state and user dependents; preserve
    /// audit/retention/delivery history and tenant/global records. ID reuse clears
    /// orphans before exposure; deletion checks expected-tenant ownership atomically.
    /// Unknown or foreign IDs are no-ops, even if orphaned data remains.
    async fn delete_realm(&self, id: &RealmId, expected_tenant: &TenantId) -> QidResult<()>;
}

/// An omitted field stays unchanged. Some(None) removes the address.
#[derive(Default)]
pub struct UserPatch {
    pub email: Option<Option<String>>,
    pub display_name: Option<String>,
    pub email_verified: Option<bool>,
}

impl UserPatch {
    /// Replace or remove the address, optionally attesting its verification state.
    pub fn mailbox(email: Option<String>, email_verified: Option<bool>) -> Self {
        Self {
            email: Some(email),
            email_verified,
            ..Self::default()
        }
    }
}

/// The password check runs outside storage locks. Commit only against the
/// account, login address and credential that were actually checked.
pub struct PasswordAttempt {
    pub selected: User,
    pub credential: Option<PasswordCredential>,
    pub now: u64,
    pub outcome: PasswordOutcome,
}

pub enum PasswordOutcome {
    Verified {
        rehash: Option<String>,
    },
    Failed {
        max_attempts: u32,
        lockout_seconds: u64,
    },
}

#[async_trait]
pub trait UserRepository: Send + Sync + 'static {
    async fn create_user(&self, user: &User) -> QidResult<()>;
    async fn get_user_by_id(&self, id: &str) -> QidResult<Option<User>>;
    /// A foreign-realm ID is indistinguishable from an unknown ID.
    async fn get_user_by_id_in_realm(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<User>>;
    async fn get_user_by_email(&self, realm_id: &RealmId, email: &str) -> QidResult<Option<User>>;
    async fn list_users(&self, realm_id: &RealmId) -> QidResult<Vec<User>> {
        self.list_users_page(realm_id, 0, usize::MAX).await
    }
    /// Up to `limit` canonical realm IDs in byte order, strictly after `after_id`.
    async fn list_user_ids_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>>;
    /// Distinct nonblank aliases in byte order, strictly after `after_id`, up to `limit`.
    async fn list_user_emails_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>>;
    async fn list_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<User>>;
    /// Delete a user and their live authentication state atomically, including
    /// codes/families bound to their sessions and tokens in those families.
    /// Preserve unrelated subjects, pending unowned grants and audit history.
    /// A supplied realm must own the current user or this returns NotFound without mutation;
    /// None permits unrestricted, idempotent cleanup, including orphaned state.
    async fn delete_user(&self, id: &str, realm: Option<&str>) -> QidResult<()>;
    /// Update profile fields only. The incumbent realm and password lockout are preserved.
    /// Return the before and after images for audit from the same transaction.
    async fn update_user(
        &self,
        realm: &str,
        id: &str,
        patch: crate::UserPatch,
    ) -> QidResult<(User, User)>;
    async fn store_password_credential(&self, cred: &PasswordCredential) -> QidResult<()>;
    /// Serialize account lockout and optional rehash. A failed check commits
    /// its counter and returns None. Only a current, unlocked success returns a user.
    async fn finish_password_login(&self, attempt: PasswordAttempt) -> QidResult<Option<User>>;
    async fn get_password_credential(&self, user_id: &str)
    -> QidResult<Option<PasswordCredential>>;
}

#[async_trait]
pub trait SessionRepository: Send + Sync + 'static {
    async fn create_session(&self, session: &Session) -> QidResult<()>;
    async fn get_session(&self, id: &str) -> QidResult<Option<Session>>;
    /// Update only if the stored session is active at `now` in this realm, atomically.
    async fn update_session_idle_expiry(
        &self,
        id: &str,
        realm: &str,
        now: u64,
        idle_expires_at: u64,
    ) -> QidResult<bool>;
    async fn revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool>;
    async fn list_sessions(&self, realm_id: &str, user_id: Option<&str>)
    -> QidResult<Vec<Session>>;
}

#[derive(Clone)]
pub enum PollTarget {
    Device(String),
    Backchannel(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum PollOutcome {
    Pending,
    SlowDown,
}

#[async_trait]
pub trait TokenRepository: Send + Sync + 'static {
    async fn cleanup_expired_sessions(&self, now: u64, limit: u32) -> QidResult<u64>;
    async fn cleanup_expired_token_families(&self, now: u64, limit: u32) -> QidResult<u64>;
    /// Delete up to `limit` expired codes, spent or not, ordered by expiry and hash.
    async fn cleanup_expired_authorization_codes(&self, now: u64, limit: u32) -> QidResult<u64>;
    /// Clear selectors on up to limit expired token families; return rows cleared.
    async fn cleanup_expired_verified_claims_selectors(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64>;
    /// Delete up to `limit` expired device grants, ordered by expiry (0 is a no-op).
    async fn cleanup_expired_device_authorization_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64>;
    /// Delete up to `limit` CIBA grants whose `expires_at` is at or before `now`.
    /// The bound is shared with other maintenance cleanup (0 is a no-op).
    async fn cleanup_expired_backchannel_authentication_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64>;
    async fn create_authorization_code(&self, code: &AuthorizationCode) -> QidResult<()>;
    /// Only for admitted metadata-document clients, which have no registration.
    async fn create_cimd_authorization_code(&self, code: &AuthorizationCode) -> QidResult<()>;
    async fn get_authorization_code(&self, code_hash: &str)
    -> QidResult<Option<AuthorizationCode>>;
    async fn mark_authorization_code_used(&self, code: &AuthorizationCode) -> QidResult<()>;
    async fn create_token_family(&self, family: &TokenFamily) -> QidResult<()>;
    async fn get_token_family(&self, id: &str) -> QidResult<Option<TokenFamily>>;
    /// Rotate only the hash of an owned family, preserving its initial deadline; missing/foreign IDs are NotFound, never reuse conflicts.
    async fn update_token_family_refresh_hash(
        &self,
        id: &str,
        realm_id: &str,
        expected_refresh_hash: &str,
        refresh_hash: &str,
    ) -> QidResult<()>;
    async fn revoke_token_family(&self, id: &str, realm_id: &str) -> QidResult<()>;
    async fn list_token_families(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
        client_id: Option<&str>,
    ) -> QidResult<Vec<TokenFamily>>;
    /// Token families issued in one browser session, used to identify the
    /// relying parties that actually participated in it.
    async fn list_token_families_for_session(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> QidResult<Vec<TokenFamily>>;
    async fn create_access_token(&self, token: &AccessToken) -> QidResult<()>;
    async fn get_access_token(&self, jti: &str) -> QidResult<Option<AccessToken>>;
    /// Delete up to `limit` access tokens with expiry <= now, including revoked
    /// records. Never delete their refresh families or rotation evidence.
    async fn cleanup_expired_access_tokens(&self, now: u64, limit: u32) -> QidResult<u64>;
    async fn revoke_access_token(&self, jti: &str, realm_id: &str) -> QidResult<()>;
    /// Store a unique `request_uri`; duplicates return `Conflict` without
    /// replacing the incumbent or resetting its single-use state.
    async fn store_par_request(&self, req: &ParRequest) -> QidResult<()>;
    async fn get_par_request(&self, request_uri: &str) -> QidResult<Option<ParRequest>>;
    async fn mark_par_request_used(&self, request_uri: &str) -> QidResult<()>;
    async fn store_device_authorization_grant(
        &self,
        grant: &DeviceAuthorizationGrant,
    ) -> QidResult<()>;
    async fn get_device_authorization_grant(
        &self,
        device_code_hash: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>>;
    async fn get_device_authorization_grant_by_user_code(
        &self,
        user_code: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>>;
    /// Approve a pending grant exactly once: the first caller becomes its
    /// owner. A grant that already has an approver, is consumed, is expired
    /// at `approved_at`, or whose client registration is not registered is
    /// refused with `Conflict` and left unchanged; an unknown `user_code` is
    /// `NotFound`. The check and write form one atomic transition, so a
    /// later approver cannot replace the first one before the device redeems
    /// its code.
    async fn approve_device_authorization_grant(
        &self,
        user_code: &str,
        user_id: &str,
        approved_at: u64,
    ) -> QidResult<()>;
    /// Deny a pending live grant exactly once. The check and write are one
    /// atomic transition, so an approval and denial cannot both win.
    async fn deny_device_authorization_grant(
        &self,
        user_code: &str,
        user_id: &str,
        denied_at: u64,
    ) -> QidResult<()>;
    /// Pace a previously observed pending grant. A concurrent decision leaves
    /// the pending response unchanged and does not update the grant.
    async fn record_pending_poll(
        &self,
        target: crate::PollTarget,
        now: u64,
    ) -> QidResult<crate::PollOutcome>;
    async fn consume_device_authorization_grant(&self, device_code_hash: &str) -> QidResult<()>;
    async fn store_backchannel_authentication_grant(
        &self,
        grant: &BackchannelAuthenticationGrant,
    ) -> QidResult<()>;
    async fn get_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<Option<BackchannelAuthenticationGrant>>;
    /// Approve a pending grant exactly once: the first caller becomes its
    /// approver. A grant already approved, consumed, or expired at
    /// `approved_at` is refused with `Conflict` and left unchanged; an
    /// unknown `auth_req_id_hash` is `NotFound`. The check and write form
    /// one atomic transition, so a later approver cannot replace the first
    /// one before the client redeems the grant. A stored Ping notification
    /// token is returned to the winning approver and cleared from storage.
    async fn approve_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        approved_at: u64,
    ) -> QidResult<Option<ClientNotificationToken>>;
    /// Deny a pending live grant exactly once. Any stored Ping credential is
    /// returned to the winning denial and cleared atomically, like approval.
    async fn deny_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        denied_at: u64,
    ) -> QidResult<Option<ClientNotificationToken>>;
    async fn consume_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<()>;
}

#[async_trait]
pub trait CredentialRepository: Send + Sync + 'static {
    /// Every backend returns credentials by (created_at, id) ascending.
    async fn get_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<WebAuthnCredential>>;
    async fn store_webauthn_credential(&self, cred: &WebAuthnCredential) -> QidResult<()>;
    /// Atomically accept a verified assertion only while the exact credential
    /// row remains current and its sign counter advances. Counterless 0→0
    /// authenticators are accepted while the stored counter remains zero.
    /// Returns false for a missing/mismatched credential or a stale counter.
    async fn accept_webauthn_credential_counter(
        &self,
        user_id: &str,
        id: &str,
        credential_id: &[u8],
        counter: u64,
    ) -> QidResult<bool>;
    async fn delete_webauthn_credential(&self, user_id: &str, id: &str) -> QidResult<()>;
    async fn list_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<WebAuthnCredential>> {
        self.get_webauthn_credentials(user_id).await
    }
    async fn store_totp_credential(&self, cred: &TotpCredential) -> QidResult<()>;
    async fn get_totp_credential(&self, user_id: &str) -> QidResult<Option<TotpCredential>>;
    /// Atomically advance `last_used_step` to `step` when it is still
    /// fresh. Returns whether this caller won the claim; losers and unknown
    /// credentials both fail closed; the credential binds its user and record ID.
    async fn consume_totp_step(&self, cred: &TotpCredential, step: u64) -> QidResult<bool>;
}
