use qid_core::models::*;

struct StoredStrings(Vec<String>);

impl TryFrom<String> for StoredStrings {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

struct StoredJson(serde_json::Value);

impl TryFrom<String> for StoredJson {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct VcCredentialStatusRow {
    credential_id: String,
    realm_id: String,
    subject: String,
    issuer: String,
    status_list_uri: String,
    issued_at: i64,
    expires_at: i64,
    revoked: i64,
    revocation_reason: Option<String>,
    revoked_at: Option<i64>,
    status_list_index: Option<i64>,
}

impl From<VcCredentialStatusRow> for VcCredentialStatusRecord {
    fn from(row: VcCredentialStatusRow) -> Self {
        Self {
            credential_id: row.credential_id,
            realm_id: row.realm_id,
            subject: row.subject,
            issuer: row.issuer,
            status_list_uri: row.status_list_uri,
            issued_at: row.issued_at as u64,
            expires_at: row.expires_at as u64,
            revoked: row.revoked != 0,
            revocation_reason: row.revocation_reason,
            revoked_at: row.revoked_at.map(|value| value as u64),
            status_list_index: row.status_list_index.map(|value| value as u64),
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct CiamConsentGrantRow {
    id: String,
    realm_id: String,
    user_id: String,
    client_id: String,
    client_registration_id: Option<String>,
    #[sqlx(try_from = "String")]
    granted_claims_json: StoredStrings,
    terms_version: Option<String>,
    granted_at_epoch_seconds: i64,
    revoked: i64,
}

impl From<CiamConsentGrantRow> for CiamConsentGrant {
    fn from(row: CiamConsentGrantRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            granted_claims: row.granted_claims_json.0,
            terms_version: row.terms_version,
            granted_at_epoch_seconds: row.granted_at_epoch_seconds as u64,
            revoked: row.revoked != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct CiamVerificationChallengeRow {
    id: String,
    realm_id: String,
    user_id: String,
    channel: String,
    address: String,
    purpose: String,
    code_hash: String,
    attempt_count: i64,
    expires_at_epoch_seconds: i64,
    consumed_at_epoch_seconds: Option<i64>,
    created_at_epoch_seconds: i64,
}

impl From<CiamVerificationChallengeRow> for CiamVerificationChallengeRecord {
    fn from(row: CiamVerificationChallengeRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            channel: row.channel,
            address: row.address,
            purpose: row.purpose,
            code_hash: row.code_hash,
            attempt_count: u32::try_from(row.attempt_count).unwrap_or(u32::MAX),
            expires_at_epoch_seconds: row.expires_at_epoch_seconds as u64,
            consumed_at_epoch_seconds: row.consumed_at_epoch_seconds.map(|value| value as u64),
            created_at_epoch_seconds: row.created_at_epoch_seconds as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct CiamIdentityLinkRow {
    id: String,
    realm_id: String,
    user_id: String,
    provider: String,
    external_subject: String,
    external_email: Option<String>,
    #[sqlx(try_from = "String")]
    profile_json: StoredJson,
    linked_at_epoch_seconds: i64,
    verified: i64,
}

impl From<CiamIdentityLinkRow> for CiamIdentityLink {
    fn from(row: CiamIdentityLinkRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            provider: row.provider,
            external_subject: row.external_subject,
            external_email: row.external_email,
            profile_json: row.profile_json.0,
            linked_at_epoch_seconds: row.linked_at_epoch_seconds as u64,
            verified: row.verified != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct CiamProgressiveProfileRow {
    id: String,
    realm_id: String,
    user_id: String,
    #[sqlx(try_from = "String")]
    profile_json: StoredJson,
    passwordless_migrated_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl From<CiamProgressiveProfileRow> for CiamProgressiveProfile {
    fn from(row: CiamProgressiveProfileRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            profile_json: row.profile_json.0,
            passwordless_migrated_at: row.passwordless_migrated_at.map(|v| v as u64),
            created_at: row.created_at as u64,
            updated_at: row.updated_at as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct PasswordResetTokenRow {
    id: String,
    realm_id: String,
    user_id: String,
    token_hash: String,
    device_id: Option<String>,
    #[sqlx(try_from = "String")]
    risk_json: StoredJson,
    expires_at_epoch_seconds: i64,
    consumed_at_epoch_seconds: Option<i64>,
    created_at_epoch_seconds: i64,
}

impl From<PasswordResetTokenRow> for PasswordResetToken {
    fn from(row: PasswordResetTokenRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            token_hash: row.token_hash,
            device_id: row.device_id,
            risk_json: row.risk_json.0,
            expires_at_epoch_seconds: row.expires_at_epoch_seconds as u64,
            consumed_at_epoch_seconds: row.consumed_at_epoch_seconds.map(|value| value as u64),
            created_at_epoch_seconds: row.created_at_epoch_seconds as u64,
        }
    }
}
