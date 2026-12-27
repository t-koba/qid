//! Client registration, token and session repository traits.

use async_trait::async_trait;
use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::RealmId,
};
use std::num::NonZeroU32;

/// Metering data from a validated DCR initial access token, never the token itself.
///
/// The fingerprint is a domain-separated SHA-256 over the realm, the verified
/// issuer, and the exact verified `jti`; it alone is the quota key, independent
/// of `exp`. Neither bearer bytes nor the raw `jti` are persisted. `expires_at`
/// (the token `exp`) is separate mutable retention metadata extended to the max
/// observed valid `exp` for the fingerprint, while the registration
/// count is shared across all `exp` variants. Fresh grants need a unique `jti`,
/// while equivalent valid JWT header/signature encodings of the same
/// claims/`jti` share one quota entry. When the per-realm cap is absent there is
/// no metering and no `jti` is required.
#[derive(Debug, Clone, Copy)]
pub struct DcrInitialAccessTokenUse {
    /// Domain-separated digest of realm, verified issuer, and exact verified `jti`.
    pub fingerprint: [u8; 32],
    pub expires_at: u64,
    pub limit: NonZeroU32,
}

impl DcrInitialAccessTokenUse {
    /// Bounded opportunistic reclamation performed inside the file-store
    /// metered registration path. Matches the worker default (`push-cleanup --limit`).
    pub const OPPORTUNISTIC_CLEANUP_LIMIT: u32 = 100;
    pub(crate) fn live_expiry(self) -> QidResult<u64> {
        if self.expires_at <= qid_core::util::now_seconds() {
            return Err(QidError::Unauthorized {
                message: "initial access token has expired".into(),
            });
        }
        Ok(self.expires_at)
    }

    pub(crate) fn exhausted() -> QidError {
        QidError::Unauthorized {
            message: "initial access token registration limit reached".into(),
        }
    }

    pub(crate) fn validate_cleanup_limit(limit: u32) -> QidResult<()> {
        if !(1..=1000).contains(&limit) {
            return Err(QidError::BadRequest {
                message: "DCR initial access token cleanup limit must be in 1..=1000".into(),
            });
        }
        Ok(())
    }
}

#[async_trait]
pub trait ClientRepository: Send + Sync + 'static {
    /// Create a client.
    ///
    /// A client id names one client in a realm, so a client whose record ID
    /// is taken, or whose client id the realm already holds, is refused and
    /// the incumbent stays as it is.
    async fn create_client(&self, client: &Client) -> QidResult<()> {
        self.create_client_with_dcr_iat_use(client, None).await
    }
    /// Commit a client with tokenless (open) admission control and, when supplied,
    /// one successful IAT use together.
    ///
    /// The cap applies only when `token_use` is `None` and `open_registration_max_clients`
    /// is `Some`. It bounds live clients in `client.realm_id` (existing client records
    /// in that realm; deletion frees a slot). The count check and insert are atomic in
    /// the same unit. On exceed the registration is refused with [`QidError::Conflict`]
    /// naming the realm and the cap. Client-id conflicts surface as [`QidError::Conflict`]
    /// too; like the metered path, a client-id conflict takes precedence over the cap.
    async fn create_client_with_dcr_admission(
        &self,
        client: &Client,
        token_use: Option<DcrInitialAccessTokenUse>,
        open_registration_max_clients: Option<usize>,
    ) -> QidResult<()>;
    /// Commit a client and, when supplied, one successful IAT use together.
    /// The fingerprint alone is the quota key; expiry is max-observed retention,
    /// not part of the key. A valid same-`jti` token that is exhausted or
    /// conflicts still retains its expiry without consuming a registration. A
    /// first conflict creates a retention-only row with zero registrations.
    /// Unexpected errors and expired tokens retain nothing from the attempt.
    /// A missing or blank `jti` with a configured limit is unauthorized before
    /// storage. Deleting a client does not affect recorded uses.
    /// Cleanup deletes by current expiry and cannot remove the row before the
    /// latest observed `exp`. The file backend also reclaims up to
    /// [`DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT`] expired counters
    /// inside the same lock and single serialization as any persisted metered write;
    /// the scheduled `push-cleanup` command remains for idle cleanup.
    async fn create_client_with_dcr_iat_use(
        &self,
        client: &Client,
        token_use: Option<DcrInitialAccessTokenUse>,
    ) -> QidResult<()> {
        self.create_client_with_dcr_admission(client, token_use, None)
            .await
    }
    /// Remove at most `limit` (1..=1000) usage records with expiry at or before `now`.
    async fn cleanup_expired_dcr_iat_uses(&self, now: u64, limit: u32) -> QidResult<u64>;
    /// Update mutable metadata only when an existing record ID, realm and
    /// client ID match; mismatches conflict without mutation and a missing
    /// record is refused. Identical retries succeed.
    async fn update_client(&self, client: &Client) -> QidResult<()>;
    async fn get_client_by_client_id(
        &self,
        realm_id: &RealmId,
        client_id: &str,
    ) -> QidResult<Option<Client>>;
    /// Every client that carries this client id in the given realms.
    ///
    /// A client id is unique within a realm, so one id can name a client in
    /// more than one realm. The answer is every client the id names in the
    /// named realms, so a caller that needs a single client can see that the
    /// id is ambiguous. A realm outside the list is never read.
    async fn find_clients_by_client_id(
        &self,
        realm_ids: &[RealmId],
        client_id: &str,
    ) -> QidResult<Vec<Client>>;
    async fn list_clients(&self, realm_id: &RealmId) -> QidResult<Vec<Client>> {
        self.list_clients_page(realm_id, 0, usize::MAX).await
    }
    async fn list_clients_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<Client>>;
    /// Number of clients in the realm.
    async fn count_clients(&self, realm_id: &RealmId) -> QidResult<u64>;
    /// Delete only a client in this realm and end the credentials and pending
    /// grants that use its public client id in the same realm: refresh families
    /// and access tokens are revoked, while authorization codes and PAR requests
    /// are marked used and device and CIBA grants are marked consumed. Records
    /// stay for audit. A missing or foreign ID is a no-op that leaves them live.
    /// Other clients, realms and later grants are unaffected.
    ///
    /// Creation of registered-client codes, refresh families, PAR requests,
    /// device/CIBA grants and CIAM consent checks the same realm, public ID
    /// and internal `Client.id` at write time. Reusing a public ID does not
    /// admit writes authenticated against the old registration.
    async fn delete_client(&self, realm_id: &RealmId, id: &str) -> QidResult<()>;
}

pub(crate) fn publish_session_revoked(realm_id: String, user_id: String, session_id: &str) {
    use qid_core::event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS};
    GLOBAL_EVENT_BUS.publish(Event {
        kind: EventKind::SessionRevoked,
        realm_id: Some(realm_id),
        tenant_id: None,
        payload: serde_json::json!({"user_id": user_id, "session_id": session_id}),
        timestamp: qid_core::util::now_seconds(),
    });
}
