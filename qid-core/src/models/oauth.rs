use serde::{Deserialize, Serialize};

// Plain Option deserialization would silently treat a missing field as CIMD.
pub(super) fn registration_id<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(d)?;
    if id.as_deref() == Some("") {
        return Err(serde::de::Error::custom("empty client registration id"));
    }
    Ok(id)
}

/// A browser/session record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub auth_time: u64,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub idle_expires_at: u64,
    pub absolute_expires_at: u64,
    pub revoked: bool,
    pub created_at: u64,
    #[serde(default)]
    pub cnf: Option<serde_json::Value>,
}

impl Session {
    /// Session deadlines are inclusive, matching browser-session validation.
    pub fn is_active(&self, now: u64) -> bool {
        !self.revoked && self.absolute_expires_at >= now && self.idle_expires_at >= now
    }
}

/// Server-only verified_claims request object for one destination, never attestation data.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct VerifiedClaimsSelector(pub serde_json::Map<String, serde_json::Value>);

impl std::fmt::Debug for VerifiedClaimsSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedClaimsSelector([redacted])")
    }
}

/// Persisted tokens that were issued from an authorization code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthorizationCodeRedemption {
    Pending { replay_seen: bool },
    TokenFamily { id: String },
    AccessToken { jti: String },
}

/// An authorization code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_verified_claims: Option<VerifiedClaimsSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_verified_claims: Option<VerifiedClaimsSelector>,
    pub code_hash: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub user_id: String,
    pub realm_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub auth_time: Option<u64>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scopes: Vec<String>,
    pub resource: Vec<String>,
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    pub expires_at: u64,
    pub used: bool,
    pub redemption: Option<AuthorizationCodeRedemption>,
    pub created_at: u64,
    /// Originating browser session, when the code was issued to one. Carried
    /// into the refresh family so logout ends its refresh lineage.
    #[serde(default)]
    pub session_id: Option<String>,
    /// RFC 9449 section 10 DPoP key thumbprint bound to this code. When set,
    /// redemption requires a token-endpoint DPoP proof with the same key.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

impl AuthorizationCode {
    pub fn is_live_at(&self, now: u64) -> bool {
        self.created_at <= now && now < self.expires_at
    }
}

/// A refresh token family.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenFamily {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_verified_claims: Option<VerifiedClaimsSelector>,
    pub id: String,
    pub user_id: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub realm_id: String,
    pub current_refresh_hash: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub auth_time: Option<u64>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
    pub audience: Vec<String>,
    pub resource: Vec<String>,
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    #[serde(default)]
    pub sender_constraint: Option<serde_json::Value>,
    pub issued_at: u64,
    /// Initial refresh expiration (RFC 10017 section 6.3.2.3): rotation must
    /// never extend past this deadline.
    pub refresh_expires_at: u64,
    /// Originating browser session, when one is known. Refresh fails closed
    /// once it is revoked, expired, or gone; families without one (service
    /// clients, offline grants) are unaffected.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Pairwise subject established for this grant, retained through refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairwise_subject: Option<String>,
    pub revoked: bool,
}

/// An access token record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessToken {
    pub jti: String,
    pub family_id: Option<String>,
    pub user_id: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub realm_id: String,
    /// Pairwise subject established when this access token was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairwise_subject: Option<String>,
    pub scopes: Vec<String>,
    pub audience: Vec<String>,
    pub resource: Vec<String>,
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    #[serde(default)]
    pub cnf: Option<serde_json::Value>,
    #[serde(default)]
    pub auth_time: Option<u64>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub sender_constraint: Option<serde_json::Value>,
    #[serde(default)]
    pub token_format: TokenFormat,
    pub expires_at: u64,
    pub revoked: bool,
    pub issued_at: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    #[default]
    Jwt,
    Opaque,
}

/// A WebAuthn credential record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub id: String,
    pub user_id: String,
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub counter: u64,
    pub aaguid: Vec<u8>,
    pub device_name: Option<String>,
    pub created_at: u64,
}

/// Persistent verifiable credential status record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VcCredentialStatusRecord {
    pub credential_id: String,
    pub realm_id: String,
    pub subject: String,
    pub issuer: String,
    pub status_list_uri: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<u64>,
    /// Per-issuer Token Status List index, allocated atomically on store.
    /// `None` only on insert requests, never in persisted records.
    pub status_list_index: Option<u64>,
}

/// A service account for client_credentials grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub id: String,
    pub client_id: String,
    pub realm_id: String,
    pub description: Option<String>,
    pub created_at: u64,
}

/// A TOTP credential for MFA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCredential {
    pub id: String,
    pub user_id: String,
    pub secret: String,
    pub algorithm: String,
    pub digits: u32,
    pub period: u64,
    pub enabled: bool,
    pub last_used_step: Option<u64>,
    pub created_at: u64,
}

/// A registered device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub user_id: String,
    pub realm_id: String,
    pub device_name: Option<String>,
    pub device_type: String,
    pub posture: Vec<String>,
    pub registered_at: u64,
    pub last_seen_at: u64,
}

/// A Pushed Authorization Request (RFC 9126).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParRequest {
    pub request_uri: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub realm_id: String,
    pub params_json: serde_json::Value,
    pub expires_at: u64,
    pub used: bool,
    pub created_at: u64,
}

impl ParRequest {
    pub fn is_live_at(&self, now: u64) -> bool {
        self.created_at <= now && now < self.expires_at
    }
}

/// An OAuth 2.0 Device Authorization Grant record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthorizationGrant {
    pub device_code_hash: String,
    pub user_code: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub realm_id: String,
    pub scopes: Vec<String>,
    pub resource: Vec<String>,
    pub audience: Vec<String>,
    pub user_id: Option<String>,
    pub expires_at: u64,
    pub approved_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_at: Option<u64>,
    pub consumed: bool,
    pub last_poll_at: Option<u64>,
    pub poll_interval_seconds: u64,
    pub created_at: u64,
}

/// Bearer credential returned to a CIBA Ping client notification endpoint.
/// The value is serialized only while its pending grant is live; Debug never
/// reveals the credential.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct ClientNotificationToken(String);

impl ClientNotificationToken {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ClientNotificationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientNotificationToken(<redacted>)")
    }
}

/// An OpenID Connect CIBA backchannel authentication grant record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackchannelAuthenticationGrant {
    pub auth_req_id_hash: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub realm_id: String,
    pub login_hint: String,
    pub binding_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_notification_token: Option<ClientNotificationToken>,
    pub scopes: Vec<String>,
    pub resource: Vec<String>,
    pub audience: Vec<String>,
    pub user_id: Option<String>,
    pub expires_at: u64,
    pub approved_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_at: Option<u64>,
    pub consumed: bool,
    pub last_poll_at: Option<u64>,
    pub poll_interval_seconds: u64,
    pub created_at: u64,
}

#[cfg(test)]
mod tests {
    use super::{AccessToken, AuthorizationCode, TokenFamily};

    fn stored_code(registration: &str) -> String {
        format!(
            r#"{{"code_hash":"h","client_id":"c","client_registration_id":{registration},"user_id":"u","realm_id":"r","redirect_uri":"https://client.example/cb","code_challenge":null,"code_challenge_method":null,"scopes":[],"resource":[],"expires_at":1,"used":false,"created_at":1}}"#
        )
    }

    #[test]
    fn stored_token_targets_are_explicit() {
        let code = serde_json::json!({"code_hash":"h", "client_id":"c", "client_registration_id":null,
            "user_id":"u", "realm_id":"r", "redirect_uri":"https://client.example/cb",
            "scopes":[], "resource":[], "expires_at":1, "used":false, "created_at":1});
        assert!(serde_json::from_value::<AuthorizationCode>(code.clone()).is_ok());
        let mut missing = code;
        missing.as_object_mut().unwrap().remove("resource");
        assert!(serde_json::from_value::<AuthorizationCode>(missing).is_err());

        let family = serde_json::json!({"id":"f", "user_id":"u", "client_id":"c",
            "client_registration_id":null, "realm_id":"r", "current_refresh_hash":"h",
            "audience":[], "resource":[], "issued_at":1, "refresh_expires_at":2, "revoked":false});
        assert!(serde_json::from_value::<TokenFamily>(family.clone()).is_ok());
        for field in ["audience", "resource"] {
            let mut missing = family.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<TokenFamily>(missing).is_err());
        }

        let token = serde_json::json!({"jti":"j", "family_id":null, "user_id":"u",
            "client_id":"c", "client_registration_id":null, "realm_id":"r", "scopes":[],
            "audience":[], "resource":[], "expires_at":2, "revoked":false, "issued_at":1});
        assert!(serde_json::from_value::<AccessToken>(token.clone()).is_ok());
        for field in ["audience", "resource"] {
            let mut missing = token.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<AccessToken>(missing).is_err());
        }
    }

    #[test]
    fn stored_issuance_identity_is_explicit() {
        let cimd = serde_json::from_str::<AuthorizationCode>(&stored_code("null")).unwrap();
        assert_eq!(cimd.client_registration_id, None);
        let registered =
            serde_json::from_str::<AuthorizationCode>(&stored_code(r#""reg""#)).unwrap();
        assert_eq!(registered.client_registration_id.as_deref(), Some("reg"));
        assert!(serde_json::from_str::<AuthorizationCode>(&stored_code(r#""""#)).is_err());
        let pre_fence = stored_code("null").replace(r#""client_registration_id":null,"#, "");
        assert!(serde_json::from_str::<AuthorizationCode>(&pre_fence).is_err());
    }
}
