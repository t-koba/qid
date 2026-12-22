use super::*;
use crate::verification::{ASSERTION_NS, attribute, children_named};
use uppsala::{Document, NodeId};

pub struct SamlRelayStatePolicy {
    pub max_len: usize,
    pub allowed_prefixes: Vec<String>,
}

impl Default for SamlRelayStatePolicy {
    fn default() -> Self {
        Self {
            max_len: 80,
            allowed_prefixes: vec!["/".to_string()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlResponseProfile {
    pub response_id: Option<String>,
    pub assertion_ids: Vec<String>,
    pub destination: Option<String>,
    pub in_response_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlNameId {
    pub value: String,
    pub format: Option<String>,
    pub name_qualifier: Option<String>,
    pub sp_name_qualifier: Option<String>,
    pub sp_provided_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlBearerAssertion {
    pub assertion_id: String,
    pub issuer: String,
    pub name_id: SamlNameId,
    pub audience: String,
    pub expires_at: u64,
    pub auth_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlSubject {
    pub user_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlAssertionRequest {
    pub issuer: String,
    pub sp_entity_id: String,
    pub acs_url: String,
    pub request_id: Option<String>,
    pub subject: SamlSubject,
    pub name_id_format: String,
    pub issued_at: u64,
    pub not_on_or_after: u64,
    pub session_index: Option<String>,
    #[serde(default)]
    pub attribute_release_policy: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlIssuedResponse {
    pub response_id: String,
    pub assertion_id: String,
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlIssuedLogoutResponse {
    pub response_id: String,
    pub in_response_to: String,
    pub destination: String,
    pub xml: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SamlPostBindingForm {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlAuthnRequest {
    pub id: String,
    pub issuer: String,
    pub assertion_consumer_service_url: Option<String>,
    pub destination: Option<String>,
    pub protocol_binding: Option<String>,
    pub name_id_policy_format: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
    pub relay_state: Option<String>,
    pub raw_xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlLogoutRequest {
    pub id: String,
    pub issuer: String,
    pub destination: Option<String>,
    pub name_id: Option<String>,
    pub name_id_format: Option<String>,
    pub session_indexes: Vec<String>,
    pub relay_state: Option<String>,
    pub raw_xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlXmlSignatureProfile {
    pub reference_uri: Option<String>,
    pub signature_method: Option<String>,
    pub digest_method: Option<String>,
    pub signing_certificate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlBrowserSubject {
    pub session: Session,
    pub user: User,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlPostResponse {
    pub acs_url: String,
    pub relay_state: Option<String>,
    pub saml_response: String,
    pub html: String,
}

pub fn validate_relay_state(
    relay_state: Option<&str>,
    policy: &SamlRelayStatePolicy,
) -> QidResult<()> {
    let Some(relay_state) = relay_state else {
        return Ok(());
    };
    if relay_state.len() > policy.max_len {
        return Err(QidError::BadRequest {
            message: "SAML RelayState exceeds configured length".to_string(),
        });
    }
    if relay_state.contains('\n') || relay_state.contains('\r') {
        return Err(QidError::BadRequest {
            message: "SAML RelayState must not contain control line breaks".to_string(),
        });
    }
    if policy
        .allowed_prefixes
        .iter()
        .any(|prefix| relay_state.starts_with(prefix))
    {
        Ok(())
    } else {
        Err(QidError::BadRequest {
            message: "SAML RelayState is not allowed".to_string(),
        })
    }
}

mod session_index;
pub use assertion::inspect_saml_response_profile;
pub use assertion::validate_saml_bearer_assertion;
pub use authn_request::{
    build_assertion_request_from_authn, build_saml_logout_post_response, build_saml_post_response,
    parse_post_binding_authn_request, parse_post_binding_logout_request,
    subject_from_browser_session, validate_authn_request_for_sp, validate_logout_request_for_sp,
};
pub use authn_request::{inspect_saml_authn_request, inspect_saml_logout_request};
pub use name_id::{name_id_value, persistent_name_id_value, select_name_id_format};
pub(crate) use name_id::{pairwise_secret_fingerprint, persistent_lookup_key};
pub use response::{build_saml_logout_response, build_saml_response};
pub(crate) use session_index::{bind_session_index_to_sp, resolve_session_index_for_sp};

mod assertion;
mod authn_request;
mod name_id;
mod response;

#[cfg(test)]
mod session_index_tests {
    use super::*;
    use crate::test_support::TEST_SP_KEY_PEM;

    #[test]
    fn session_index_requires_authenticated_sp_and_key_binding() {
        let key = TEST_SP_KEY_PEM.as_bytes();
        let session_id = "session.with.dots";
        let bound = bind_session_index_to_sp(session_id, "sp-a", key).unwrap();
        assert_eq!(
            resolve_session_index_for_sp(&bound, "sp-a", key).as_deref(),
            Some(session_id)
        );
        assert!(!bound.contains(session_id));
        assert_ne!(
            bound,
            bind_session_index_to_sp(session_id, "sp-a", key).unwrap()
        );
        assert_eq!(resolve_session_index_for_sp(&bound, "sp-b", key), None);
        assert_eq!(
            resolve_session_index_for_sp(&bound, "sp-a", b"wrong key"),
            None
        );
        let mut tampered = base64::engine::general_purpose::STANDARD
            .decode(&bound)
            .unwrap();
        tampered[12] ^= 1;
        for invalid in [
            "".to_owned(),
            session_id.to_owned(),
            "session.not-a-tag".to_owned(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 27]),
            base64::engine::general_purpose::STANDARD.encode(tampered),
            bind_session_index_to_sp("", "sp-a", key).unwrap(),
            format!("{bound}0"),
        ] {
            assert_eq!(resolve_session_index_for_sp(&invalid, "sp-a", key), None);
        }
    }
}
