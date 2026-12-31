//! Shared test utilities.
//!
//! Only available when feature `test-utils` is enabled.

use crate::config::{
    AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig,
    DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_MAX_DCR_REQUEST_BYTES,
    DeploymentProfile, KeyringConfig, ObservabilityConfig, OpsConfig, PepRegistrationsConfig,
    PolicyConfig, ProtocolConfig, QidConfig, RealmConfig, RotationConfig, ServerConfig,
    ServerPaths, SessionConfig, SignerConfig, StorageConfig,
};

/// Create a minimal valid `QidConfig` for testing.
///
/// The config has a single realm named `"test"` with issuer
/// `"https://id.example.com"` and sensible defaults for all sub-configs.
pub fn test_config() -> QidConfig {
    QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: ServerConfig {
            listen: "0.0.0.0:8080".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            http_message_signatures: Default::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            notification: None,
            quic: Default::default(),
            max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
            dcr_registration_access_token_ttl_seconds:
                DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            device_verification_user_code_rate_limit: Default::default(),
            trust_chain_max_depth: crate::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        },
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "test".to_string(),
            issuer: "https://id.example.com".to_string(),
            display_name: Some("Test Realm".to_string()),
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    }
}

use crate::models::{Client, ClientType};
pub fn sample_cross_realm_client(id: &str, realm_id: &str, client_id: &str) -> Client {
    Client {
        id: id.to_string(),
        realm_id: realm_id.to_string(),
        client_id: client_id.to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: crate::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

use crate::jwt::{JwtClaims, Signer, TokenData};

/// A [`Signer`] that mints an opaque token and refuses to decode.
pub struct TestSigner;

impl Signer for TestSigner {
    fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
        Ok("test-token".to_string())
    }

    fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
        Ok("test-token".to_string())
    }

    fn decode_signature_only(&self, _token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        anyhow::bail!("test signer does not decode tokens")
    }

    fn decode_with_aud(
        &self,
        _token: &str,
        _expected_audience: &str,
    ) -> anyhow::Result<TokenData<JwtClaims>> {
        anyhow::bail!("test signer does not decode tokens")
    }

    fn algorithm(&self) -> &'static str {
        "HS256"
    }
}

/// A minimal valid config whose single realm is `corp` with an `oidc_token` keyring.
///
/// Tests that assert on the `corp` realm, its issuer or the `corp-main`
/// keyring use this; [`test_config`] serves tests that need only any realm.
pub fn corp_config() -> QidConfig {
    QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: ServerConfig {
            listen: "127.0.0.1:8443".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            http_message_signatures: Default::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            notification: None,
            quic: Default::default(),
            max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
            dcr_registration_access_token_ttl_seconds:
                DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            device_verification_user_code_rate_limit: Default::default(),
            trust_chain_max_depth: crate::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        },
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig {
            default_alg: "ES256".to_string(),
            key_passphrase_file: None,
            keyrings: vec![KeyringConfig {
                name: "corp-main".to_string(),
                realm_id: Some("corp".to_string()),
                purposes: vec!["oidc_token".to_string()],
                signer: SignerConfig::default(),
                rotation: RotationConfig::default(),
            }],
        },
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "corp".to_string(),
            issuer: "https://id.example.com/realms/corp".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: Default::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig {
                bundles: Vec::new(),
                default_decision: "deny".to_string(),
            },
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    }
}
