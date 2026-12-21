//! Repository traits for SAML and OIDC continuation state.

use async_trait::async_trait;
use qid_core::{error::QidResult, models::*, tenant::RealmId};

/// OIDC-owned immutable validated request context, not proof of authentication.
/// Callers use a trusted server clock and SHA-256 of a browser-held secret.
/// No read/update API: the only retrieval consumes atomically. IDs remain reserved
/// after consumption until bounded expiry cleanup removes them. This contract neither
/// approves factors nor issues codes.
/// SAML-owned reverse index for persistent NameIDs issued at SSO.
///
/// Keys are server-derived digests of `(realm, SP, issued value)`, so neither
/// reads nor writes enumerate users or sessions. The caller must authenticate
/// the requesting SP and verify the returned value in constant time; this
/// trait only enforces key ownership, time validity and bounded cleanup.
#[async_trait]
pub trait SamlRepository: Send + Sync + 'static {
    /// Insert or refresh the same realm, SP, value, user and secret binding.
    /// The session and expiry are mutable: re-issuance for another live session
    /// of that user refreshes them. A different realm, SP, value, user or secret
    /// fingerprint is a Conflict; the incumbent is never replaced. `created_at`
    /// must equal the trusted `now`.
    async fn store_saml_persistent_name_id(
        &self,
        binding: &SamlPersistentNameIdBinding,
        now: u64,
    ) -> QidResult<()>;
    /// Read one currently issued binding by its exact key, realm and SP.
    /// Returns None for missing, foreign, expired or malformed rows; session
    /// state and pairwise-secret agreement remain caller checks.
    async fn get_saml_persistent_name_id(
        &self,
        realm: &RealmId,
        sp_entity_id: &str,
        lookup_key: &str,
        now: u64,
    ) -> QidResult<Option<SamlPersistentNameIdBinding>>;
    /// Remove at most `limit` expired bindings; `limit` is 1..=1000. The
    /// SSO writer calls this so bindings end with their session's expiry.
    async fn cleanup_expired_saml_persistent_name_ids(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64>;
}

#[async_trait]
pub trait OidcContinuationRepository: Send + Sync + 'static {
    /// Unique insert; even identical duplicate IDs are Conflict, never replacement.
    /// IDs/owner labels are nonempty, <=256 UTF-8 bytes, no whitespace/control.
    /// Context is a nonempty JSON object <=64 KiB. Requires created_at == now
    /// and created_at < expires_at <= i64::MAX. Invalid shape is BadRequest.
    async fn create_oidc_continuation(
        &self,
        record: &OidcAuthorizationContinuation,
        now: u64,
    ) -> QidResult<()>;
    /// Exactly one matching browser/realm/user/client may retrieve the original
    /// envelope while created_at <= now < expires_at. A mismatch, missing,
    /// expired or consumed ID returns None without consuming. now > i64::MAX
    /// is BadRequest. Caller must still verify completed authentication and
    /// current account/client policy before resuming protocol processing.
    async fn consume_oidc_continuation(
        &self,
        realm: &RealmId,
        user: &str,
        client: &str,
        id: &str,
        browser_binding_sha256: &[u8; 32],
        now: u64,
    ) -> QidResult<Option<OidcAuthorizationContinuation>>;
    /// Delete at most `limit` expired records (expiry is inclusive at `now`).
    /// The hard per-call bound is 1..=1000; expired IDs are no longer retained.
    async fn cleanup_expired_oidc_continuations(&self, now: u64, limit: u32) -> QidResult<u64>;
}
