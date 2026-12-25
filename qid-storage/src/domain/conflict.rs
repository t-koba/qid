//! Conflict messages for records that already exist.
//!
//! Both backends reject the same duplicate write - the file store by
//! checking its maps, SQL by a unique constraint - so the message a caller
//! sees must not depend on where the data is stored. Each message is
//! therefore written here once and used from both sides.

/// A record whose primary ID is taken.
fn duplicate_id(record: &str, id: &str) -> String {
    format!("{record} ID {id} already exists")
}

/// A record identified by something other than its ID.
fn duplicate(what: &str) -> String {
    format!("{what} already exists")
}

pub(crate) fn admin_elevation(id: &str) -> String {
    duplicate_id("Admin elevation", id)
}

pub(crate) fn admin_approval(id: &str) -> String {
    duplicate_id("Admin approval", id)
}

pub(crate) fn audit_event(id: &str) -> String {
    duplicate_id("Audit event", id)
}

pub(crate) fn ciam_verification_challenge() -> String {
    duplicate("CIAM verification challenge ID")
}

pub(crate) fn aauth_person_token_interaction() -> String {
    duplicate("aauth person token interaction")
}

/// A CIAM verification challenge that was already used, expired or out of attempts.
pub(crate) fn ciam_verification_challenge_unavailable() -> String {
    "CIAM verification challenge unavailable".to_string()
}

/// Open dynamic client registration reached the realm's cap.
pub(crate) fn open_registration_limit(cap: usize, realm_id: &str) -> String {
    format!("open registration limit of {cap} clients reached in realm {realm_id}")
}

/// A device authorization grant already has a user approval.
pub(crate) fn device_grant_already_approved() -> String {
    "device authorization grant is already approved".to_string()
}

/// A device authorization grant already has a user denial.
pub(crate) fn device_grant_already_denied() -> String {
    "device authorization grant is already denied".to_string()
}

/// A backchannel authentication grant already has a user approval.
pub(crate) fn backchannel_grant_already_approved() -> String {
    "backchannel authentication grant is already approved".to_string()
}

/// A backchannel authentication grant already has a user denial.
pub(crate) fn backchannel_grant_already_denied() -> String {
    "backchannel authentication grant is already denied".to_string()
}

/// A token family whose browser session is no longer active.
pub(crate) fn browser_session_not_active() -> String {
    "token family browser session is not active".to_string()
}

/// More than one active policy bundle for a realm; the data needs repair.
pub(crate) const MULTIPLE_ACTIVE_POLICY_BUNDLES: &str =
    "multiple active policy bundles; repair externally";

pub(crate) fn password_reset_token(id: &str) -> String {
    duplicate_id("Password reset token", id)
}

pub(crate) fn iga_access_request(id: &str) -> String {
    duplicate_id("IGA access request", id)
}

pub(crate) fn iga_approval(id: &str) -> String {
    duplicate_id("IGA approval", id)
}

pub(crate) fn iga_access_review_campaign(id: &str) -> String {
    duplicate_id("IGA access review campaign", id)
}

pub(crate) fn iga_access_review_decision(id: &str) -> String {
    duplicate_id("IGA access review decision", id)
}

pub(crate) fn iga_certification(id: &str) -> String {
    duplicate_id("IGA certification", id)
}

pub(crate) fn iga_finding(id: &str) -> String {
    duplicate_id("IGA finding", id)
}

pub(crate) fn oidc_continuation() -> String {
    duplicate("OIDC continuation ID")
}

pub(crate) fn scim_identity() -> String {
    duplicate("SCIM identity")
}

pub(crate) fn app_catalog_entry() -> String {
    duplicate("app catalog entry ID")
}

pub(crate) fn marketplace_connector() -> String {
    duplicate("marketplace connector ID")
}

pub(crate) fn usage_billing_event() -> String {
    duplicate("usage billing event ID")
}

pub(crate) fn compliance_evidence_pack() -> String {
    duplicate("compliance evidence pack ID")
}

pub(crate) fn device(id: &str) -> String {
    duplicate_id("device record", id)
}

pub(crate) fn fedcm_identity(id: &str) -> String {
    duplicate_id("fedcm identity record", id)
}

pub(crate) fn realm() -> String {
    duplicate("realm ID or issuer")
}

pub(crate) fn relationship_tuple() -> String {
    duplicate("relationship tuple")
}

pub(crate) fn service_account() -> String {
    duplicate("service account ID or realm/client")
}

pub(crate) fn workload_certificate_thumbprint() -> String {
    duplicate("workload certificate thumbprint")
}

/// A record whose owner field is taken by another owner.
fn ownership(record: &str, owner: &str) -> String {
    format!("{record} belongs to {owner}")
}

pub(crate) fn iga_jit_privilege_grant(id: &str) -> String {
    duplicate_id("IGA JIT privilege grant", id)
}

pub(crate) fn scim_device() -> String {
    duplicate("SCIM device ID")
}

pub(crate) fn scim_device_other_realm() -> String {
    ownership("SCIM device ID", "another realm")
}

pub(crate) fn scim_event_subscription() -> String {
    duplicate("SCIM event subscription ID")
}

pub(crate) fn scim_event_subscription_other_realm() -> String {
    ownership("SCIM event subscription ID", "another realm")
}

pub(crate) fn saml_name_id_binding_other_issuer() -> String {
    ownership("SAML persistent NameID binding key", "another issuer")
}

pub(crate) fn siem_delivery_other_realm() -> String {
    ownership("SIEM delivery ID", "a different realm scope")
}

pub(crate) fn ciam_profile_identity() -> String {
    "CIAM progressive profile identity cannot change".to_string()
}

pub(crate) fn ciam_profile_owner(id: &str) -> String {
    format!("CIAM progressive profile {id} belongs to another owner")
}

pub(crate) fn par_request_consumed() -> String {
    "PAR request already consumed".to_string()
}

pub(crate) fn device_grant_consumed() -> String {
    "device authorization grant already consumed".to_string()
}

pub(crate) fn backchannel_grant_consumed() -> String {
    "backchannel authentication grant already consumed".to_string()
}

pub(crate) fn password_reset_consumed() -> String {
    "password reset token already consumed".to_string()
}

pub(crate) fn admin_other_identity(id: &str) -> String {
    format!("Admin ID {id} belongs to another identity")
}

pub(crate) fn ciam_brand_other_tenant() -> String {
    "CIAM brand ID already belongs to another tenant".to_string()
}

pub(crate) fn ciam_consent_grant_owner(id: &str) -> String {
    format!("CIAM consent grant {id} belongs to another owner")
}

pub(crate) fn client_other_identity() -> String {
    "client ID belongs to another identity".to_string()
}

pub(crate) fn custom_domain_other_tenant() -> String {
    "custom domain ID already belongs to another tenant".to_string()
}

pub(crate) fn delegated_admin_foreign_or_revoked() -> String {
    "delegated tenant admin ID is foreign or revoked".to_string()
}

pub(crate) fn iga_grant_other_binding() -> String {
    "IGA grant ID belongs to another binding".to_string()
}

pub(crate) fn spiffe_identity_registered() -> String {
    "SPIFFE identity already registered in this realm".to_string()
}

pub(crate) fn webauthn_credential_conflict(id: &str) -> String {
    format!("WebAuthn credential ID conflicts for record {id}")
}

pub(crate) fn workload_identity_other_identity() -> String {
    "workload identity ID belongs to another identity".to_string()
}

pub(crate) fn workload_certificate_conflict() -> String {
    "workload certificate ID is revoked or belongs to another identity".to_string()
}
