//! Repository traits for SSF, logout and SIEM delivery.

use async_trait::async_trait;
use qid_core::{
    error::{QidError, QidResult},
    models::*,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SsfStreamRecord {
    pub realm_id: String,
    pub stream_id: String,
    pub delivery_json: serde_json::Value,
    pub events_requested: Vec<String>,
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks_json: serde_json::Value,
    pub transmitter_alg: String,
    pub audience: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
}

/// One realm-scoped OIDC back-channel logout notification awaiting delivery.
/// The signed JWT is deliberately not stored; the dispatcher signs these fixed
/// claims on each attempt and never extends the original expiration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcLogoutDeliveryRecord {
    pub id: String,
    pub realm_id: String,
    pub session_id: String,
    pub client_registration_id: String,
    pub client_id: String,
    pub callback_uri: String,
    pub issuer: String,
    pub jti: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Next retry time, or the lease expiry while claimed.
    pub available_at: u64,
    pub attempts: u32,
    pub lease_until: Option<u64>,
    pub lease_token: Option<String>,
}

/// Outcome of atomically admitting an OIDC logout for a browser session.
#[derive(Debug, Clone)]
pub enum OidcLogoutRevocationResult {
    /// The live session was revoked and its callback intents were committed.
    Revoked(Box<Session>),
    /// The live session was revoked, but the back-channel callback batch was
    /// not admitted because it would exceed the realm queue limit. None of the
    /// batch was queued and the existing queue is unchanged.
    RevokedDeliveriesNotAdmitted(Box<Session>),
    /// The session was missing, foreign, or already revoked.
    SessionUnavailable,
    /// Token-family membership changed since the caller built the recipients.
    ParticipantsChanged,
}

impl OidcLogoutRevocationResult {
    pub fn is_revoked(&self) -> bool {
        matches!(
            self,
            Self::Revoked(_) | Self::RevokedDeliveriesNotAdmitted(_)
        )
    }

    pub fn is_session_unavailable(&self) -> bool {
        matches!(self, Self::SessionUnavailable)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SiemDeliveryStatus {
    Pending,
    Delivered,
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SiemDeliveryRecord {
    pub id: String,
    pub realm_id: Option<String>,
    pub endpoint_url: String,
    pub payload_json: serde_json::Value,
    pub attempts: u32,
    pub next_retry_at: Option<u64>,
    pub status: SiemDeliveryStatus,
    pub last_error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[async_trait]
pub trait SsfRepository: Send + Sync + 'static {
    async fn upsert_ssf_stream(&self, stream: &SsfStreamRecord) -> QidResult<()>;
    /// Every backend returns streams by stream ID ascending.
    async fn list_ssf_streams(&self, realm_id: &str) -> QidResult<Vec<SsfStreamRecord>>;
    async fn get_ssf_stream(
        &self,
        realm_id: &str,
        stream_id: &str,
    ) -> QidResult<Option<SsfStreamRecord>>;
    async fn delete_ssf_stream(&self, realm_id: &str, stream_id: &str) -> QidResult<bool>;
    async fn record_ssf_set_jti(
        &self,
        realm_id: &str,
        issuer: &str,
        stream_id: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
    ) -> QidResult<bool>;
}

pub(crate) fn validate_oidc_logout_delivery_batch(
    session_id: &str,
    realm_id: &str,
    deliveries: &[OidcLogoutDeliveryRecord],
) -> QidResult<()> {
    use std::collections::HashSet;

    if session_id.is_empty() || realm_id.is_empty() {
        return Err(QidError::BadRequest {
            message: "invalid OIDC logout delivery owner".into(),
        });
    }
    let mut ids = HashSet::with_capacity(deliveries.len());
    let mut registrations = HashSet::with_capacity(deliveries.len());
    for delivery in deliveries {
        if delivery.id.trim().is_empty()
            || delivery.realm_id != realm_id
            || delivery.session_id != session_id
            || delivery.client_registration_id.trim().is_empty()
            || delivery.client_id.trim().is_empty()
            || delivery.callback_uri.trim().is_empty()
            || delivery.issuer.trim().is_empty()
            || delivery.jti.trim().is_empty()
            || delivery.issued_at >= delivery.expires_at
            || delivery.available_at < delivery.issued_at
            || delivery.available_at >= delivery.expires_at
            || delivery.attempts != 0
            || delivery.lease_until.is_some()
            || delivery.lease_token.is_some()
            || delivery.expires_at > i64::MAX as u64
        {
            return Err(QidError::BadRequest {
                message: "invalid OIDC logout delivery record".into(),
            });
        }
        if !ids.insert(&delivery.id) || !registrations.insert(&delivery.client_registration_id) {
            return Err(QidError::Conflict {
                message: "duplicate OIDC logout delivery in batch".into(),
            });
        }
    }
    Ok(())
}

#[async_trait]
pub trait OidcLogoutDeliveryRepository: Send + Sync + 'static {
    /// Serialize against session-bound token-family admission, validate the
    /// caller's participant snapshot, and atomically revoke a live session and
    /// persist its callback intents. `None` skips the membership comparison;
    /// a changed snapshot leaves the session and deliveries unchanged so the
    /// caller can retry. An unavailable session creates no intents. When the
    /// batch would exceed `max_pending_deliveries`, the session is revoked but
    /// none of the batch is admitted: the existing queue is unchanged and
    /// [`OidcLogoutRevocationResult::RevokedDeliveriesNotAdmitted`] is
    /// returned. Storage, serialization and commit failures remain errors.
    async fn revoke_session_and_enqueue_oidc_logout_deliveries(
        &self,
        session_id: &str,
        realm_id: &str,
        expected_family_ids: Option<&[String]>,
        deliveries: &[OidcLogoutDeliveryRecord],
        max_pending_deliveries: usize,
    ) -> QidResult<OidcLogoutRevocationResult>;
    /// Atomically lease a bounded set of due, unexpired records.
    async fn claim_oidc_logout_deliveries(
        &self,
        now: u64,
        lease_until: u64,
        limit: usize,
    ) -> QidResult<Vec<OidcLogoutDeliveryRecord>>;
    /// Schedule another attempt only if `lease_token` still owns the row.
    async fn retry_oidc_logout_delivery(
        &self,
        id: &str,
        lease_token: &str,
        available_at: u64,
    ) -> QidResult<bool>;
    /// Delete a completed/permanently rejected row only if `lease_token`
    /// still owns it.
    async fn delete_oidc_logout_delivery(&self, id: &str, lease_token: &str) -> QidResult<bool>;
    /// Delete a bounded number of records at the end of their original token lifetime.
    async fn cleanup_expired_oidc_logout_deliveries(
        &self,
        now: u64,
        limit: usize,
    ) -> QidResult<u64>;
}

#[async_trait]
pub trait SiemDeliveryRepository: Send + Sync + 'static {
    /// Insert or update a queued delivery within its incumbent realm scope.
    /// The global ID is bound to the incumbent optional `realm_id`: `Some(realm)`
    /// and `None` (global scope) are distinct bindings. Reuse of an ID under a
    /// different binding returns `QidError::Conflict` and leaves the incumbent
    /// record and listings unchanged. Same-scope upserts retain their existing
    /// backend update behavior, with the original `created_at` retained; status
    /// transitions remain available separately.
    async fn upsert_siem_delivery(&self, delivery: &SiemDeliveryRecord) -> QidResult<()>;
    async fn get_siem_delivery(&self, id: &str) -> QidResult<Option<SiemDeliveryRecord>>;
    async fn list_siem_deliveries(
        &self,
        realm_id: Option<&str>,
        status: Option<SiemDeliveryStatus>,
        limit: usize,
    ) -> QidResult<Vec<SiemDeliveryRecord>>;
    async fn mark_siem_delivery_status(
        &self,
        id: &str,
        status: SiemDeliveryStatus,
        attempts: u32,
        next_retry_at: Option<u64>,
        last_error: Option<&str>,
        updated_at: u64,
    ) -> QidResult<()>;
}
