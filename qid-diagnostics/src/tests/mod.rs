use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use qid_core::config::{
    DeploymentProfile, InboundProviderConfig, KeyringConfig, OAuthResourceServerConfig,
    PepCapabilityConfig, PepRegistrationConfig, PolicyBundleConfig, RotationConfig, SignerConfig,
    StaticClientConfig,
};
use qid_core::models::ClientType;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_config_dir(name: &str) -> std::path::PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("qid-diagnostics-{name}-{suffix}"))
}
mod check_report;
mod ops_readiness;
mod policy_bundles;
mod profiles;
mod saml_certificate;
mod scim_schema;
mod storage_audit;
