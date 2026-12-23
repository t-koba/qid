#![cfg(test)]

use qid_core::models::TotpCredential;
use qid_core::models::{
    AccessToken, AppCatalogEntry, AuditEvent, AuditRetentionConfig, AuthorizationCode,
    BackchannelAuthenticationGrant, CiamBrand, CiamConsentGrant, CiamIdentityLink,
    CiamProgressiveProfile, CiamVerificationChallengeRecord, Client, ClientType,
    ComplianceEvidencePack, CustomDomain, DelegatedTenantAdmin, DeviceAuthorizationGrant,
    IgaAccessGrantRecord, IgaAccessPackageRecord, IgaAccessRequestRecord,
    IgaAccessReviewCampaignRecord, IgaAccessReviewDecisionRecord, IgaApprovalRecord,
    IgaCertificationRecord, IgaEntitlementRecord, IgaFindingRecord, IgaJitPrivilegeGrantRecord,
    MarketplaceConnector, MarketplaceConnectorType, PasswordCredential, PasswordResetToken,
    PolicyBundle, ScimGroup, ScimUser, Session, UsageBillingEvent, User, VcCredentialStatusRecord,
    WorkloadCertificate, WorkloadIdentity,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{
    FileRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, SqlRepository, prelude::*,
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

mod support;
use support::*;

/// Create a realm and its first user. Each test gets its own database, so
/// the realm's issuer URL only has to be unique and recognizable.
async fn realm_and_user(repo: &SqlRepository, realm: &str, user: &str, email: Option<&str>) {
    repo.create_realm(
        &"tenant-1".into(),
        &realm.into(),
        &format!("https://id.example.com/realms/{realm}"),
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: user.to_string(),
        realm_id: realm.to_string(),
        email: email.map(str::to_string),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
}

#[path = "sql_repository/audit.rs"]
mod audit;
#[path = "sql_repository/ciam/mod.rs"]
mod ciam;
#[path = "sql_repository/client.rs"]
mod client;
#[path = "sql_repository/connection/mod.rs"]
mod connection;
#[path = "sql_repository/credentials_grants_tokens/mod.rs"]
mod credentials_grants_tokens;
#[path = "sql_repository/governance_tenancy/mod.rs"]
mod governance_tenancy;
#[path = "sql_repository/identity/mod.rs"]
mod identity;
#[path = "sql_repository/migrations.rs"]
mod migrations;

fn sample_ciam_brand() -> CiamBrand {
    CiamBrand {
        id: "brand-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        realm_id: "realm-saas".to_string(),
        display_name: "Customer Blue".to_string(),
        primary_color: "#2f6fed".to_string(),
        logo_uri: Some("https://cdn.example.com/logo.svg".to_string()),
        privacy_policy_uri: Some("https://www.example.com/privacy".to_string()),
        support_uri: Some("https://support.example.com".to_string()),
        terms_version: Some("2026-06".to_string()),
        active: true,
    }
}

fn sample_saas_client() -> Client {
    Client {
        id: "client-saas".to_string(),
        realm_id: "realm-saas".to_string(),
        client_id: "crm-client".to_string(),
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        client_secret_hash: Some("hash".to_string()),
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({ "keys": [] }),
        redirect_uris: vec!["https://crm.example.com/callback".to_string()],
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
