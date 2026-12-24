//! Core data models for qid.

mod admin;
mod audit;
mod auth;
mod ciam;
mod iga;
mod oauth;
mod oidc_continuation;
mod push;
mod rebac;
mod saas;
mod saml;
mod scim;
mod subject;
mod validation;
mod workload;

pub use admin::{Admin, AdminApproval, AdminElevation};
pub use audit::{
    AuditChainVerification, AuditEvent, AuditRetentionConfig, AuditRetentionEnforcementPlan,
    plan_audit_retention_enforcement, verify_audit_chain_linked, verify_audit_chain_ordered,
    verify_audit_chains_by_realm,
};
pub use auth::{
    Client, ClientType, PasswordCredential, default_client_jwks, default_token_endpoint_auth_method,
};
pub use ciam::{
    CiamConsentGrant, CiamIdentityLink, CiamProgressiveProfile, CiamVerificationChallengeRecord,
    PasswordResetToken,
};
pub use iga::{
    IgaAccessGrantRecord, IgaAccessPackageRecord, IgaAccessRequestRecord,
    IgaAccessReviewCampaignRecord, IgaAccessReviewDecisionRecord, IgaApprovalRecord,
    IgaCertificationRecord, IgaEntitlementRecord, IgaFindingRecord, IgaJitPrivilegeGrantRecord,
};
pub use oauth::{
    AccessToken, AuthorizationCode, BackchannelAuthenticationGrant, ClientNotificationToken,
    Device, DeviceAuthorizationGrant, ParRequest, ServiceAccount, Session, TokenFamily,
    TokenFormat, TotpCredential, VcCredentialStatusRecord, VerifiedClaimsSelector,
    WebAuthnCredential, default_device_poll_interval_seconds,
};
pub use oidc_continuation::{OIDC_CONTINUATION_CONTEXT_MAX_BYTES, OidcAuthorizationContinuation};
pub use push::{
    PUSH_DEVICE_METADATA_MAX, PushAuthenticator, PushAuthenticatorRecord, PushDecision,
    PushLoginChallenge, PushPublicJwk, PushPurpose, PushRegistrationChallenge,
    valid_push_device_metadata,
};
pub use rebac::{
    CheckRequest, CheckResponse, ExpandNode, ExpandRequest, ExpandResponse, ReadRequest,
    ReadResponse, RelationshipTuple, SubjectRef, TupleDeleteRequest, TupleWriteRequest,
};
pub use saas::{
    AppCatalogEntry, CiamBrand, ComplianceEvidencePack, CustomDomain, DelegatedTenantAdmin,
    MarketplaceConnector, MarketplaceConnectorType, PolicyBundle, UsageBillingEvent,
    default_custom_domain_verification_status,
};
pub use saml::SamlPersistentNameIdBinding;
pub use scim::{FedCmIdentity, ScimCustomAttributes, ScimGroup, ScimUser};
pub use subject::{Subject, SubjectKind, User};
pub use workload::{WorkloadCertificate, WorkloadIdentity};

#[cfg(test)]
#[path = "models/iga_record_tests.rs"]
mod iga_record_tests;
