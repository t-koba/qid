use super::*;

mod authentication_security;
mod federation_inbound;
mod network_aaa;
mod oauth_oidc_saml;
mod policy_pep;
mod scim_directory;
mod server_core;
mod server_paths;
mod verifiable_credentials;

fn test_server_config() -> ServerConfig {
    ServerConfig {
        listen: "0.0.0.0:8443".to_string(),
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
        trust_chain_max_depth: DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
    }
}

fn minimal_config() -> QidConfig {
    QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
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
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    }
}

fn es256_public_jwk(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "kid": kid,
        "use": "sig",
        "alg": "ES256"
    })
}

fn temp_config_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qid-config-test-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("temp config dir");
    dir.join(name)
}
