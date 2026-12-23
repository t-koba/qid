//! Names of records in "not found" answers.
//!
//! Either backend can be asked for the same record, so the name a caller
//! sees must not depend on where the data is stored. Each name is written
//! here once and used from both sides.

pub(crate) const CUSTOM_DOMAIN: &str = "custom domain";

pub(crate) const CIAM_BRAND: &str = "CIAM brand";

pub(crate) const DEVICE_AUTHORIZATION_GRANT: &str = "device authorization grant";

pub(crate) fn ciam_verification_challenge(id: &str) -> String {
    format!("CIAM verification challenge {id}")
}

pub(crate) fn par_request(request_uri: &str) -> String {
    format!("PAR request {request_uri}")
}

pub(crate) fn vc_credential_status() -> String {
    "VC credential status".to_string()
}

pub(crate) fn authorization_code(code_hash: &str) -> String {
    format!("authorization code {code_hash}")
}

pub(crate) fn device_authorization_grant(code_hash: &str) -> String {
    format!("{DEVICE_AUTHORIZATION_GRANT} {code_hash}")
}

pub(crate) fn backchannel_authentication_grant(auth_req_id_hash: &str) -> String {
    format!("backchannel authentication grant {auth_req_id_hash}")
}

pub(crate) fn delegated_tenant_admin(id: &str) -> String {
    format!("delegated tenant admin {id}")
}

pub(crate) fn password_credential(user_id: &str) -> String {
    format!("password credential {user_id}")
}

/// A reset token is named with its ID when the caller supplied one.
pub(crate) fn password_reset_token(id: Option<&str>) -> String {
    match id {
        Some(id) => format!("password reset token {id}"),
        None => "password reset token".to_string(),
    }
}

pub(crate) fn service_account(id: &str) -> String {
    format!("service account {id}")
}

pub(crate) fn siem_delivery(id: &str) -> String {
    format!("siem delivery {id}")
}

pub(crate) fn token_family(id: &str) -> String {
    format!("token family {id}")
}

pub(crate) fn user(id: &str) -> String {
    format!("user {id}")
}

pub(crate) fn client(id: &str) -> String {
    format!("client {id}")
}

pub(crate) fn workload_certificate(id: &str) -> String {
    format!("workload certificate {id}")
}

pub(crate) fn workload_identity(id: &str) -> String {
    format!("workload identity {id}")
}

pub(crate) fn attestation_owner() -> String {
    "attestation owner".to_string()
}

pub(crate) fn aauth_enrollment_owner() -> String {
    "aauth enrollment owner".to_string()
}

pub(crate) fn aauth_person_token_interaction_owner() -> String {
    "aauth person token interaction owner".to_string()
}
