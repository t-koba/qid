#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod bitstring_status_list;
pub mod haip;
pub mod issuer;
pub mod mdoc;
pub(crate) mod nonce_limit;
pub mod oid4vp;
pub mod oid4vp_request;
pub mod oid4vp_response;
mod oid4vp_result;
pub mod oid4vp_session;
pub mod oid4vp_verifier;
pub mod status;
pub mod verifier;

pub use bitstring_status_list::{
    BitstringStatusListCredential, decode_bitstring_status_entry, encode_bitstring_status_list,
    set_bitstring_status_entry,
};
pub use haip::{
    HaipReaderRegistration, HaipTransactionData, build_haip_reader_registration,
    validate_haip_transaction_data,
};
pub use issuer::{
    CredentialDisclosure, CredentialHolderBinding, CredentialProofs, CredentialRequest,
    CredentialResponse, DcSdJwtCredentialRequest, JwtVcJsonCredentialRequest,
    OID4VCI_NONCE_MAX_LENGTH, OID4VCI_NONCE_TTL_SECONDS, SdJwtCredential, SdJwtDisclosure,
    credential_claims_for_user, credential_status_record, holder_binding_from_jwk,
    issue_credential_from_bearer, issue_dc_sd_jwt_from_bearer, issue_jwt_vc_json_from_bearer,
    issue_sd_jwt_credential, oid4vci_nonce_key, sd_jwt_disclosure_hash,
};
pub use mdoc::{
    DataElementIdentifier, MdocCertificate, MdocCertificateUsage, MdocDataElement,
    MdocDataElementValue, MdocDocument, MdocIssuerSigned, MdocNamespace, Namespace,
    build_mdoc_document, decode_mdoc_document, encode_mdoc_document, require_mdoc_element,
};
pub use oid4vp::{
    DcqlClaim, DcqlCredential, DcqlMeta, DcqlQuery, OID4VP_CLIENT_ID_PREFIX,
    OID4VP_DC_SD_JWT_FORMAT, OID4VP_DCQL_CREDENTIAL_ID, OID4VP_REQUEST_OBJECT_TYP,
    OID4VP_SELF_ISSUED_AUDIENCE, Oid4VpRequestParams, SUPPORTED_OID4VP_CLAIM_NAMES,
    build_dcql_query, build_oid4vp_request_object,
};
pub use oid4vp_response::Oid4VpDirectPostResult;
pub use oid4vp_session::{
    NewOid4VpSession, Oid4VpSession, Oid4VpSessionTokens, create_oid4vp_session,
    peek_oid4vp_session, take_oid4vp_session,
};
pub use oid4vp_verifier::{
    DcSdJwtOid4VpPolicy, DcSdJwtOid4VpVerification, verify_dc_sd_jwt_oid4vp_presentation,
};
pub use status::{
    CredentialRevocationRequest, CredentialStatus, CredentialStatusPublic,
    CredentialStatusResponse, TokenStatusListRef, encode_token_status_list, revoke_credential,
    revoke_credential_from_bearer, token_status_list_uri,
};
pub use verifier::{
    PresentationProof, PresentationVerification, PresentationVerificationRequest,
    verify_presentation, verify_presentation_claims, verify_presentation_proof,
    verify_presentation_with_status,
};

pub fn vc_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(
            "/.well-known/openid-credential-issuer",
            get(issuer::credential_issuer_metadata::<R>),
        )
        .route(
            "/.well-known/openid-credential-issuer/",
            get(issuer::credential_issuer_metadata::<R>),
        )
        .route(
            "/.well-known/openid-credential-issuer/*path",
            get(issuer::credential_issuer_metadata::<R>),
        )
        .route("/vc/v1/nonce", post(issuer::credential_nonce::<R>))
        .route("/vc/v1/nonce/", post(issuer::credential_nonce::<R>))
        .route("/vc/v1/nonce/*path", post(issuer::credential_nonce::<R>))
        .route("/vc/v1/credential", post(issuer::credential_endpoint::<R>))
        .route(
            "/vc/v1/types/qid_identity/v1",
            get(issuer::dc_sd_jwt_type_metadata_endpoint::<R>),
        )
        .route(
            "/vc/v1/types/qid_identity/v1/",
            get(issuer::dc_sd_jwt_type_metadata_endpoint::<R>),
        )
        .route(
            "/vc/v1/status/:credential_id",
            get(status::credential_status::<R>),
        )
        .route(
            "/vc/v1/status-list/:realm_id",
            get(status::token_status_list::<R>),
        )
        .route(
            "/vc/v1/status/:credential_id/revoke",
            post(status::revoke_credential_status::<R>),
        )
        .route(
            "/vc/v1/presentation/verify",
            post(verifier::verify_presentation_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/request",
            post(oid4vp_request::request_initiation_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/request/",
            post(oid4vp_request::request_initiation_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/request/:state",
            get(oid4vp_request::request_object_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/response",
            post(oid4vp_response::direct_post_response_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/response/",
            post(oid4vp_response::direct_post_response_endpoint::<R>),
        )
        .route(
            "/vc/v1/verifier/result/:state",
            get(oid4vp_result::verifier_result_endpoint::<R>),
        )
}

pub const QID_IDENTITY_SD_JWT_CONFIGURATION_ID: &str = "qid_identity_sd_jwt";
pub const QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID: &str = "qid_identity_jwt_vc_json";
pub const QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID: &str = "qid_identity_dc_sd_jwt";
pub const JWT_VC_JSON_CREDENTIAL_TYPES: [&str; 2] =
    ["VerifiableCredential", "QidIdentityCredential"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialConfiguration {
    pub id: String,
    pub format: CredentialFormat,
    pub scope: String,
    pub cryptographic_binding_methods_supported: Vec<String>,
    pub credential_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_definition: Option<CredentialDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_types_supported: Option<ProofTypesSupported>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vct: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_metadata: Option<Oid4VciCredentialMetadata>,
}

/// OID4VCI Appendix A.3 `credential_metadata` for the `dc+sd-jwt` profile.
///
/// The `vct` lives at the configuration top level, never nested here, and
/// `sd` is a draft-28 Type Metadata concept that never appears here. Each
/// claim carries its `path` and optional `display` (`name`/`locale`);
/// `mandatory` is retained because Appendix A.3 defines it for these claims.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4VciCredentialMetadata {
    pub claims: Vec<Oid4VciClaimDescription>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4VciClaimDescription {
    pub path: Vec<String>,
    pub mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Vec<Oid4VciClaimDisplay>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4VciClaimDisplay {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Draft-28 SD-JWT VC Type Metadata document for the `dc+sd-jwt` identity
/// credential. Top-level `vct`, `name` and `description` identify the type;
/// each claim carries `path`, `sd`, `mandatory` and optional `display`
/// (`label`/`locale`, never `name`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcSdJwtTypeMetadata {
    pub vct: String,
    pub name: String,
    pub description: String,
    pub claims: Vec<DcSdJwtTypeClaimDescription>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcSdJwtTypeClaimDescription {
    pub path: Vec<String>,
    pub sd: String,
    pub mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Vec<DcSdJwtTypeClaimDisplay>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcSdJwtTypeClaimDisplay {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialDefinition {
    #[serde(rename = "type")]
    pub credential_type: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofTypesSupported {
    pub jwt: JwtProofType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtProofType {
    pub proof_signing_alg_values_supported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CredentialFormat {
    JwtVcJson,
    #[serde(rename = "qid_sd_jwt_vc")]
    SdJwtVc,
    #[serde(rename = "dc+sd-jwt")]
    DcSdJwt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialOffer {
    pub credential_issuer: String,
    pub credential_configuration_ids: Vec<String>,
    pub grants: CredentialOfferGrants,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialOfferGrants {
    #[serde(default)]
    pub authorization_code: Option<AuthorizationCodeGrant>,
    #[serde(default)]
    pub pre_authorized_code: Option<PreAuthorizedCodeGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationCodeGrant {
    pub issuer_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreAuthorizedCodeGrant {
    pub pre_authorized_code: String,
    pub tx_code_required: bool,
}

/// Asymmetric JWS algorithms a VC issuer signer may use for standard OID4VCI
/// `jwt_vc_json` and `dc+sd-jwt` credentials.
///
/// Symmetric (`HS256`) and unknown algorithms never qualify: the standard
/// credential is a public verifiable JWT, so its issuer key must be
/// asymmetric and resolvable through the advertised `jwks_uri`.
pub const SUPPORTED_VC_ISSUER_SIGNING_ALGS: [&str; 3] =
    qid_core::config::SUPPORTED_VC_JWT_ALGORITHMS;

/// Whether `alg` is a supported asymmetric issuer signing algorithm.
pub fn is_supported_vc_issuer_signing_alg(alg: &str) -> bool {
    SUPPORTED_VC_ISSUER_SIGNING_ALGS.contains(&alg)
}

/// Deployment-specific stable `vct` for the `dc+sd-jwt` identity credential.
///
/// Derived from the deployment base URL as-is (trailing `/` trimmed); the
/// scheme and port are never rewritten. Whether the resulting `vct` may be
/// advertised or issued is gated separately on the public base being HTTPS
/// (see [`ensure_dc_sd_jwt_available`]).
pub fn dc_sd_jwt_vct(public_base_url: &str) -> String {
    qid_core::config::oid4vci_dc_sd_jwt_vct(public_base_url)
}

fn oid4vci_claim_display(name: &str) -> Option<Vec<Oid4VciClaimDisplay>> {
    Some(vec![Oid4VciClaimDisplay {
        name: name.to_string(),
        locale: Some("en".to_string()),
    }])
}

fn dc_sd_jwt_type_claim_display(label: &str) -> Option<Vec<DcSdJwtTypeClaimDisplay>> {
    Some(vec![DcSdJwtTypeClaimDisplay {
        label: label.to_string(),
        locale: Some("en".to_string()),
    }])
}

/// OID4VCI `credential_metadata` claims: `path` plus optional `display`
/// (`name`/`locale`). No nested `vct`, no draft-specific `sd`.
pub fn oid4vci_claim_descriptions() -> Vec<Oid4VciClaimDescription> {
    vec![
        Oid4VciClaimDescription {
            path: vec!["sub".to_string()],
            mandatory: true,
            display: oid4vci_claim_display("Subject identifier"),
        },
        Oid4VciClaimDescription {
            path: vec!["email".to_string()],
            mandatory: false,
            display: oid4vci_claim_display("Email address"),
        },
        Oid4VciClaimDescription {
            path: vec!["name".to_string()],
            mandatory: false,
            display: oid4vci_claim_display("Display name"),
        },
        Oid4VciClaimDescription {
            path: vec!["qid_status".to_string()],
            mandatory: true,
            display: oid4vci_claim_display("qid status pointer"),
        },
    ]
}

/// Draft-28 Type Metadata claims: `path`, `sd`, `mandatory` and optional
/// `display` (`label`/`locale`, never `name`).
pub fn dc_sd_jwt_type_claim_descriptions() -> Vec<DcSdJwtTypeClaimDescription> {
    vec![
        DcSdJwtTypeClaimDescription {
            path: vec!["sub".to_string()],
            sd: "always".to_string(),
            mandatory: true,
            display: dc_sd_jwt_type_claim_display("Subject identifier"),
        },
        DcSdJwtTypeClaimDescription {
            path: vec!["email".to_string()],
            sd: "always".to_string(),
            mandatory: false,
            display: dc_sd_jwt_type_claim_display("Email address"),
        },
        DcSdJwtTypeClaimDescription {
            path: vec!["name".to_string()],
            sd: "always".to_string(),
            mandatory: false,
            display: dc_sd_jwt_type_claim_display("Display name"),
        },
        DcSdJwtTypeClaimDescription {
            path: vec!["qid_status".to_string()],
            sd: "never".to_string(),
            mandatory: true,
            display: dc_sd_jwt_type_claim_display("qid status pointer"),
        },
    ]
}

pub fn oid4vci_credential_metadata() -> Oid4VciCredentialMetadata {
    Oid4VciCredentialMetadata {
        claims: oid4vci_claim_descriptions(),
    }
}

pub fn dc_sd_jwt_type_metadata(public_base_url: &str) -> DcSdJwtTypeMetadata {
    DcSdJwtTypeMetadata {
        vct: dc_sd_jwt_vct(public_base_url),
        name: "Qid Identity".to_string(),
        description: "qid identity credential with qid-namespaced status pointer".to_string(),
        claims: dc_sd_jwt_type_claim_descriptions(),
    }
}

/// Credential configuration for the opt-in `dc+sd-jwt` issuance profile.
pub fn dc_sd_jwt_configuration(public_base_url: &str, issuer_alg: &str) -> CredentialConfiguration {
    CredentialConfiguration {
        id: QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID.to_string(),
        format: CredentialFormat::DcSdJwt,
        scope: "qid_identity".to_string(),
        cryptographic_binding_methods_supported: vec!["jwk".to_string()],
        credential_signing_alg_values_supported: vec![issuer_alg.to_string()],
        claim_names: Vec::new(),
        credential_definition: None,
        proof_types_supported: Some(ProofTypesSupported {
            jwt: JwtProofType {
                proof_signing_alg_values_supported: SUPPORTED_VC_ISSUER_SIGNING_ALGS
                    .iter()
                    .map(|alg| (*alg).to_string())
                    .collect(),
            },
        }),
        vct: Some(dc_sd_jwt_vct(public_base_url)),
        credential_metadata: Some(oid4vci_credential_metadata()),
    }
}

pub fn default_credential_configurations() -> Vec<CredentialConfiguration> {
    vec![
        CredentialConfiguration {
            id: QID_IDENTITY_SD_JWT_CONFIGURATION_ID.to_string(),
            format: CredentialFormat::SdJwtVc,
            scope: "openid qid_identity".to_string(),
            cryptographic_binding_methods_supported: vec!["jwk".to_string()],
            credential_signing_alg_values_supported: vec!["ES256".to_string(), "EdDSA".to_string()],
            claim_names: vec!["sub".to_string(), "email".to_string(), "name".to_string()],
            credential_definition: None,
            proof_types_supported: None,
            vct: None,
            credential_metadata: None,
        },
        CredentialConfiguration {
            id: QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID.to_string(),
            format: CredentialFormat::JwtVcJson,
            scope: "qid_identity".to_string(),
            cryptographic_binding_methods_supported: vec!["jwk".to_string()],
            credential_signing_alg_values_supported: SUPPORTED_VC_ISSUER_SIGNING_ALGS
                .iter()
                .map(|alg| (*alg).to_string())
                .collect(),
            claim_names: Vec::new(),
            credential_definition: Some(CredentialDefinition {
                credential_type: JWT_VC_JSON_CREDENTIAL_TYPES
                    .iter()
                    .map(|value| value.to_string())
                    .collect(),
            }),
            proof_types_supported: Some(ProofTypesSupported {
                jwt: JwtProofType {
                    proof_signing_alg_values_supported: SUPPORTED_VC_ISSUER_SIGNING_ALGS
                        .iter()
                        .map(|alg| (*alg).to_string())
                        .collect(),
                },
            }),
            vct: None,
            credential_metadata: None,
        },
    ]
}

/// Gate for `dc+sd-jwt` advertisement and issuance.
///
/// Returns `Ok` only when the public base is a valid HTTPS URL with a host
/// and no credentials, query, or fragment; otherwise returns a sanitized
/// `BadRequest` with no deployment URL. `jwt_vc_json` and private formats
/// are unaffected by this gate.
pub fn ensure_dc_sd_jwt_available(public_base_url: &str) -> QidResult<()> {
    if qid_core::config::oid4vci_dc_sd_jwt_base_is_https(public_base_url) {
        Ok(())
    } else {
        Err(QidError::BadRequest {
            message: "dc+sd-jwt issuance is not available".to_string(),
        })
    }
}

/// Credential configurations for a deployment base URL and issuer signer.
///
/// The private `qid_sd_jwt_vc` configuration is always present unchanged.
/// The standard `jwt_vc_json` configuration is present only when `issuer_alg`
/// is a supported asymmetric algorithm, with its
/// `credential_signing_alg_values_supported` set to exactly that algorithm.
/// The opt-in `dc+sd-jwt` configuration is additionally gated on the public
/// base being a valid HTTPS URL with host and no credentials/query/fragment,
/// with its `vct` derived from `public_base_url` via the canonical
/// [`dc_sd_jwt_configuration`] builder. No example VCTs are embedded here;
/// callers must supply the deployment base URL.
pub fn credential_configurations_for_issuer(
    public_base_url: &str,
    issuer_alg: &str,
) -> Vec<CredentialConfiguration> {
    let mut configurations = default_credential_configurations()
        .into_iter()
        .filter_map(|mut configuration| {
            if configuration.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID {
                if !is_supported_vc_issuer_signing_alg(issuer_alg) {
                    return None;
                }
                configuration.credential_signing_alg_values_supported =
                    vec![issuer_alg.to_string()];
            }
            Some(configuration)
        })
        .collect::<Vec<_>>();
    if is_supported_vc_issuer_signing_alg(issuer_alg)
        && qid_core::config::oid4vci_dc_sd_jwt_base_is_https(public_base_url)
    {
        configurations.push(dc_sd_jwt_configuration(public_base_url, issuer_alg));
    }
    configurations
}

pub fn build_credential_offer(
    issuer: &str,
    configuration_ids: Vec<String>,
    issuer_state: Option<String>,
    pre_authorized_code: Option<String>,
    tx_code_required: bool,
) -> QidResult<CredentialOffer> {
    if configuration_ids.is_empty() {
        return Err(bad_request(
            "Credential offer must include at least one credential configuration",
        ));
    }
    if issuer_state.is_none() && pre_authorized_code.is_none() {
        return Err(bad_request(
            "Credential offer must include an authorization grant",
        ));
    }
    Ok(CredentialOffer {
        credential_issuer: issuer.trim_end_matches('/').to_string(),
        credential_configuration_ids: configuration_ids,
        grants: CredentialOfferGrants {
            authorization_code: issuer_state.map(|state| AuthorizationCodeGrant {
                issuer_state: state,
            }),
            pre_authorized_code: pre_authorized_code.map(|code| PreAuthorizedCodeGrant {
                pre_authorized_code: code,
                tx_code_required,
            }),
        },
    })
}

fn require_target_audience(target: Option<&str>, audiences: &[String]) -> QidResult<()> {
    if target.is_some_and(|target| {
        !target.trim().is_empty() && audiences.iter().any(|audience| audience == target)
    }) {
        Ok(())
    } else {
        Err(QidError::Unauthorized {
            message: "credential access token requires the configured consumer audience".into(),
        })
    }
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> QidResult<&str> {
    qid_oauth::endpoints::extract_bearer_token(headers).map_err(|_| QidError::Unauthorized {
        message: "credential endpoint requires a bearer token".to_string(),
    })
}

pub(crate) fn error_response(error: QidError) -> Response {
    let status =
        StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        Json(serde_json::json!({
            "error": oauth_error_code(&error),
            "error_description": oauth_error_description(&error)
        })),
    )
        .into_response()
}

fn oauth_error_description(error: &QidError) -> String {
    match error {
        QidError::Config { .. }
        | QidError::Crypto { .. }
        | QidError::Storage { .. }
        | QidError::Internal { .. }
        | QidError::UniqueViolation { .. } => "The request could not be completed.".to_string(),
        _ => error.message(),
    }
}

pub(crate) fn oauth_error_code(error: &QidError) -> &'static str {
    match error {
        QidError::Unauthorized { .. } => "invalid_token",
        QidError::BadRequest { .. } => "invalid_request",
        QidError::DpopNonce { .. } => "use_dpop_nonce",
        QidError::NotFound { .. } => "invalid_request",
        QidError::TooManyRequests { .. } | QidError::AttemptBudgetSpent { .. } => {
            "too_many_requests"
        }
        QidError::Config { .. }
        | QidError::PublicConfig { .. }
        | QidError::Crypto { .. }
        | QidError::Storage { .. }
        | QidError::PublicStorage { .. }
        | QidError::Internal { .. }
        | QidError::PublicInternal { .. }
        | QidError::Conflict { .. }
        | QidError::UniqueViolation { .. } => "server_error",
    }
}

pub(crate) fn bad_request(message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

pub(crate) fn internal_error(message: impl Into<String>) -> QidError {
    QidError::Internal {
        message: message.into(),
    }
}

pub(crate) fn decode_base64url_json<T: for<'de> Deserialize<'de>>(
    value: &str,
    context: &str,
) -> QidResult<T> {
    let value =
        qid_core::jwt::decode_jwt_json_part(value).map_err(|error| QidError::BadRequest {
            message: error.into_message(
                format!("Failed to decode {context}"),
                format!("Failed to parse {context}"),
            ),
        })?;
    serde_json::from_value(value).map_err(|err| QidError::BadRequest {
        message: format!("Failed to parse {context}: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::models::User;
    use qid_crypto::{jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
    use serde_json::json;
    use std::collections::{BTreeMap, HashMap};

    #[tokio::test]
    async fn protocol_error_responses_redact_diagnostic_details() {
        let cases = [
            (
                QidError::Config {
                    message: "private configuration path".to_string(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                QidError::Crypto {
                    message: "signer private key diagnostic".to_string(),
                },
                StatusCode::BAD_REQUEST,
            ),
            (
                QidError::Storage {
                    message: "database endpoint details".to_string(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                QidError::Internal {
                    message: "backend stack trace".to_string(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                QidError::UniqueViolation {
                    message: "database constraint name".to_string(),
                },
                StatusCode::CONFLICT,
            ),
        ];

        for (error, expected_status) in cases {
            let response = error_response(error);
            assert_eq!(response.status(), expected_status);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"], "server_error");
            assert_eq!(
                value["error_description"],
                "The request could not be completed."
            );
        }
    }

    #[tokio::test]
    async fn protocol_error_responses_preserve_public_and_client_messages() {
        let cases = [
            (
                QidError::PublicConfig {
                    message: "realm test pairwise subject secret is required".to_string(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "server_error",
                "config error: realm test pairwise subject secret is required",
            ),
            (
                QidError::PublicStorage {
                    message: "password screening unavailable".to_string(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "storage error: password screening unavailable",
            ),
            (
                QidError::PublicInternal {
                    message: "JWT introspection signing is unavailable".to_string(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "internal error: JWT introspection signing is unavailable",
            ),
            (
                QidError::BadRequest {
                    message: "invalid presentation request".to_string(),
                },
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "bad request: invalid presentation request",
            ),
        ];

        for (error, expected_status, expected_code, expected_description) in cases {
            let response = error_response(error);
            assert_eq!(response.status(), expected_status);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"], expected_code);
            assert_eq!(value["error_description"], expected_description);
        }
    }

    #[test]
    fn issuer_algorithm_controls_standard_configuration_advertisement() {
        let default = default_credential_configurations();
        let private_default = default
            .iter()
            .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
            .unwrap();
        // Default helpers never embed fake example VCTs.
        assert_eq!(default.len(), 2, "only private and jwt_vc_json by default");
        assert!(
            !serde_json::to_string(&default)
                .unwrap()
                .contains("example.com"),
            "default configs must not contain example VCTs"
        );

        for alg in SUPPORTED_VC_ISSUER_SIGNING_ALGS {
            let base = "https://id.example.com";
            let configurations = credential_configurations_for_issuer(base, alg);
            let standard = configurations
                .iter()
                .find(|configuration| configuration.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
                .expect("supported asymmetric signer advertises jwt_vc_json");
            assert_eq!(
                standard.credential_signing_alg_values_supported,
                vec![alg.to_string()]
            );
            assert_eq!(
                configurations
                    .iter()
                    .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
                    .unwrap(),
                private_default,
                "private metadata remains unchanged"
            );
            let dc = configurations
                .iter()
                .find(|configuration| configuration.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
                .expect("supported asymmetric signer advertises dc+sd-jwt");
            assert_eq!(
                dc.credential_signing_alg_values_supported,
                vec![alg.to_string()]
            );
            let expected_vct = dc_sd_jwt_vct(base);
            assert_eq!(dc.vct.as_deref(), Some(expected_vct.as_str()));
            let metadata = dc.credential_metadata.as_ref().unwrap();
            assert!(
                !serde_json::to_value(metadata)
                    .unwrap()
                    .to_string()
                    .contains("example.com"),
                "canonical dc config must derive vct from base URL"
            );
        }

        for alg in ["HS256", "none", "unknown"] {
            let configurations =
                credential_configurations_for_issuer("https://id.example.com", alg);
            assert!(
                configurations
                    .iter()
                    .all(|configuration| configuration.id
                        != QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
            );
            assert!(
                configurations.iter().all(
                    |configuration| configuration.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID
                )
            );
            assert_eq!(configurations.len(), 1, "private config remains advertised");
        }
    }

    #[test]
    fn canonical_dc_configuration_derives_vct_from_base_url() {
        for base in ["https://id.example.com", "https://id.example.com/"] {
            let config = dc_sd_jwt_configuration(base, "ES256");
            assert_eq!(config.format, CredentialFormat::DcSdJwt);
            assert_eq!(
                config.vct.as_deref(),
                Some(dc_sd_jwt_vct("https://id.example.com").as_str())
            );
            assert_eq!(
                config.vct.as_deref(),
                Some("https://id.example.com/vc/v1/types/qid_identity/v1")
            );
            let metadata = config.credential_metadata.as_ref().unwrap();
            // OID4VCI: top-level vct only, never nested.
            let value = serde_json::to_value(&config).unwrap();
            assert!(value["credential_metadata"].get("vct").is_none());
            assert_eq!(
                value["vct"],
                "https://id.example.com/vc/v1/types/qid_identity/v1"
            );
            let _ = metadata;
        }
        // http base URLs are preserved as-is; gating decides issuance.
        assert_eq!(
            dc_sd_jwt_vct("http://id.example.com"),
            "http://id.example.com/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(
            dc_sd_jwt_vct("http://id.example.com:8080"),
            "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(
            dc_sd_jwt_vct("http://id.example.com:8080/"),
            "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
        );
    }

    #[test]
    fn http_base_preserves_vct_but_gates_dc_sd_jwt() {
        // VCT helper preserves scheme and port, trimming only trailing `/`.
        assert_eq!(
            dc_sd_jwt_vct("http://id.example.com:8080"),
            "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(
            qid_core::config::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080"),
            "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(
            dc_sd_jwt_vct("https://id.example.com"),
            "https://id.example.com/vc/v1/types/qid_identity/v1"
        );

        // HTTPS validity gate: host required, no credentials/query/fragment.
        assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
            "https://id.example.com"
        ));
        assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
            "https://id.example.com:8443"
        ));
        for bad in [
            "http://id.example.com:8080",
            "http://id.example.com",
            "https://user@id.example.com",
            "https://id.example.com/?query",
            "https://id.example.com/#fragment",
            "https://",
            "not-a-url",
        ] {
            assert!(
                !qid_core::config::oid4vci_dc_sd_jwt_base_is_https(bad),
                "{bad} must not qualify for dc+sd-jwt"
            );
            assert!(
                ensure_dc_sd_jwt_available(bad).is_err(),
                "{bad} issuance must fail"
            );
            let error = ensure_dc_sd_jwt_available(bad).unwrap_err();
            assert!(
                !error.to_string().contains(bad),
                "issuance error must stay sanitized, got: {error}"
            );
        }
        ensure_dc_sd_jwt_available("https://id.example.com").unwrap();

        // Advertisement: HTTP base omits dc+sd-jwt but retains jwt_vc_json
        // and the private format.
        let http_configs =
            credential_configurations_for_issuer("http://id.example.com:8080", "ES256");
        assert!(
            http_configs
                .iter()
                .all(|c| c.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID),
            "http base must not advertise dc+sd-jwt"
        );
        assert!(
            http_configs
                .iter()
                .any(|c| c.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID),
            "http base retains jwt_vc_json"
        );
        assert!(
            http_configs
                .iter()
                .any(|c| c.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID),
            "http base retains private format"
        );
        assert_eq!(http_configs.len(), 2);

        // HTTPS base retains all three issuance profiles.
        let https_configs = credential_configurations_for_issuer("https://id.example.com", "ES256");
        assert_eq!(https_configs.len(), 3);
        assert!(
            https_configs
                .iter()
                .any(|c| c.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
        );

        // Type Metadata error path stays sanitized.
        let error = ensure_dc_sd_jwt_available("http://id.example.com:8080").unwrap_err();
        let response = error_response(error);
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            oauth_error_code(&bad_request("dc+sd-jwt issuance is not available")),
            "invalid_request"
        );
    }

    #[test]
    fn oid4vci_and_type_metadata_use_distinct_claim_shapes() {
        // OID4VCI credential_metadata: claim path + display name/locale,
        // mandatory retained, but no nested vct and no draft-specific sd.
        let oid4vci = oid4vci_credential_metadata();
        let oid4vci_value = serde_json::to_value(&oid4vci).unwrap();
        assert!(oid4vci_value.get("vct").is_none(), "no nested vct");
        for claim in oid4vci_value["claims"].as_array().unwrap() {
            assert!(claim.get("path").is_some());
            assert!(claim.get("mandatory").is_some());
            assert!(claim.get("sd").is_none(), "sd is draft-specific");
            assert!(claim.get("vct").is_none());
            for display in claim["display"].as_array().unwrap() {
                assert!(display.get("name").is_some());
                assert!(
                    display.get("label").is_none(),
                    "label is type-metadata only"
                );
                assert!(display.get("locale").is_some());
            }
        }
        // Draft-28 Type Metadata: top-level vct/name/description, claim
        // path/sd/mandatory, display label/locale (never name).
        let type_meta = dc_sd_jwt_type_metadata("https://id.example.com");
        let type_value = serde_json::to_value(&type_meta).unwrap();
        assert_eq!(
            type_value["vct"],
            "https://id.example.com/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(type_value["name"], "Qid Identity");
        assert!(type_value.get("description").is_some());
        for claim in type_value["claims"].as_array().unwrap() {
            assert!(claim.get("path").is_some());
            assert!(claim.get("sd").is_some());
            assert!(claim.get("mandatory").is_some());
            for display in claim["display"].as_array().unwrap() {
                assert!(display.get("label").is_some());
                assert!(display.get("name").is_none(), "name is OID4VCI only");
            }
        }
        // Spot-check sd values: identity always disclosed, status never.
        let by_path = |name: &str| {
            type_meta
                .claims
                .iter()
                .find(|c| c.path == vec![name.to_string()])
                .unwrap()
        };
        assert_eq!(by_path("sub").sd, "always");
        assert_eq!(by_path("qid_status").sd, "never");
    }

    #[test]
    fn base64url_json_decode_rejects_duplicate_members() {
        use base64::Engine;
        let encode =
            |json: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
        let duplicate = encode(r#"{"sub":"a","proof":{"nonce":"1","nonce":"2"}}"#);
        let result: QidResult<serde_json::Value> =
            decode_base64url_json(&duplicate, "credential proof");
        assert!(
            result.is_err(),
            "a duplicate member must not be silently kept"
        );
        let valid = encode(r#"{"sub":"a","proof":{"nonce":"1"}}"#);
        let claims: serde_json::Value = decode_base64url_json(&valid, "credential proof")
            .expect("a part without duplicates must decode");
        assert_eq!(claims["proof"]["nonce"], "1");
    }

    #[test]
    fn credential_offer_requires_configuration_and_grant() {
        assert!(
            build_credential_offer("https://issuer.example", Vec::new(), None, None, false)
                .is_err()
        );
        assert!(
            build_credential_offer(
                "https://issuer.example",
                vec!["qid_identity_sd_jwt".to_string()],
                None,
                None,
                false,
            )
            .is_err()
        );

        let offer = build_credential_offer(
            "https://issuer.example/",
            vec!["qid_identity_sd_jwt".to_string()],
            Some("issuer-state".to_string()),
            None,
            false,
        )
        .unwrap();

        assert_eq!(offer.credential_issuer, "https://issuer.example");
        assert!(offer.grants.authorization_code.is_some());
    }

    #[test]
    fn credential_claims_for_user_releases_supported_claims_only() {
        let user = User {
            id: "user-1".to_string(),
            realm_id: "test".to_string(),
            email: Some("user@example.com".to_string()),
            email_verified: true,
            display_name: Some("Test User".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        };

        let claims = credential_claims_for_user(
            &user,
            &["sub".to_string(), "email".to_string(), "name".to_string()],
        )
        .unwrap();

        assert_eq!(claims["sub"], json!("user-1"));
        assert_eq!(claims["email"], json!("user@example.com"));
        assert_eq!(claims["email_verified"], json!(true));
        assert_eq!(claims["name"], json!("Test User"));

        for unsupported in ["phone_number", "groups", "roles"] {
            let err = credential_claims_for_user(&user, &[unsupported.to_string()]).unwrap_err();
            assert!(err.to_string().contains("unsupported credential claim"));
        }
    }

    #[test]
    fn sd_jwt_credential_hides_selective_claims_and_verifies_disclosure() {
        let claims = BTreeMap::from([
            ("sub".to_string(), json!("user-1")),
            ("email".to_string(), json!("user@example.com")),
            ("groups".to_string(), json!(["engineering"])),
        ]);
        let (credential, holder_disclosures) = issue_sd_jwt_credential(
            "https://issuer.example",
            "user-1",
            claims,
            &["email".to_string()],
            3600,
            86400,
            "https://issuer.example/status/1",
        )
        .unwrap();

        assert!(credential.visible_claims.contains_key("sub"));
        assert!(!credential.visible_claims.contains_key("email"));
        assert_eq!(credential.disclosures.len(), 1);

        // Guessing the value alone (or with the wrong salt) never verifies.
        let guessed = BTreeMap::from([("email".to_string(), json!("user@example.com"))]);
        assert!(
            verify_presentation(
                &credential,
                &guessed,
                &["sub".to_string(), "email".to_string()],
                credential.issued_at,
            )
            .is_err()
        );
        let wrong_salt = BTreeMap::from([(
            "email".to_string(),
            json!({"value": "user@example.com", "salt": "AAAAAAAAAAAAAAAAAAAAAA"}),
        )]);
        assert!(
            verify_presentation(
                &credential,
                &wrong_salt,
                &["sub".to_string(), "email".to_string()],
                credential.issued_at,
            )
            .is_err()
        );

        let disclosed = BTreeMap::from([(
            "email".to_string(),
            json!({
                "value": holder_disclosures[0].claim_value,
                "salt": holder_disclosures[0].salt,
            }),
        )]);
        let verification = verify_presentation(
            &credential,
            &disclosed,
            &["sub".to_string(), "email".to_string()],
            credential.issued_at,
        )
        .unwrap();

        assert_eq!(verification.subject, "user-1");
        assert_eq!(verification.issuer, "https://issuer.example");
        assert_eq!(verification.visible_claim_names, vec!["sub".to_string()]);
        assert_eq!(
            verification.disclosed_claim_names,
            vec!["email".to_string()]
        );
        assert_eq!(verification.verified_claims["sub"], json!("user-1"));
        assert_eq!(
            verification.verified_claims["email"],
            json!("user@example.com")
        );

        verify_presentation_claims(
            &credential,
            &disclosed,
            &["sub".to_string(), "email".to_string()],
            credential.issued_at,
        )
        .unwrap();
    }

    #[test]
    fn revoked_credential_rejects_presentation() {
        let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
        let (mut credential, _) = issue_sd_jwt_credential(
            "https://issuer.example",
            "user-1",
            claims,
            &[],
            3600,
            86400,
            "https://issuer.example/status/1",
        )
        .unwrap();
        let credential_id = credential.status.credential_id.clone();
        let registry = HashMap::from([(credential_id.clone(), credential.status.clone())]);
        let registry = revoke_credential(registry, &credential_id, "account_closed").unwrap();
        credential.status = registry.get(&credential_id).cloned().unwrap();

        let err = verify_presentation_claims(
            &credential,
            &BTreeMap::new(),
            &["sub".to_string()],
            credential.issued_at,
        )
        .unwrap_err();

        assert!(err.to_string().contains("revoked"));
    }

    #[test]
    fn holder_bound_presentation_requires_matching_proof() {
        let key = generate_es256("holder").unwrap();
        let binding = holder_binding_from_jwk(&key.public_jwk).unwrap();
        let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
        let (mut credential, _) = issue_sd_jwt_credential(
            "https://issuer.example",
            "user-1",
            claims,
            &[],
            3600,
            86400,
            "https://issuer.example/status/1",
        )
        .unwrap();
        credential.holder_binding = Some(binding.clone());

        let now = credential.issued_at;
        let proof = sign_es256_jwt_with_jwk_header(
            key.private_pem.as_bytes(),
            &key.public_jwk,
            "openid4vp-proof+jwt",
            &json!({
                "iss": binding.jwk_thumbprint,
                "aud": "https://verifier.example",
                "nonce": "nonce-1",
                "iat": now,
                "jti": "proof-1",
                "credential_id": credential.status.credential_id,
                "cnf": { "jkt": binding.jwk_thumbprint }
            }),
        )
        .unwrap();

        verify_presentation_proof(
            &credential,
            credential.holder_binding.as_ref().unwrap(),
            &PresentationProof { jwt: proof.clone() },
            "https://verifier.example",
            "nonce-1",
            now,
        )
        .unwrap();

        let err = verify_presentation_proof(
            &credential,
            credential.holder_binding.as_ref().unwrap(),
            &PresentationProof { jwt: proof },
            "https://other-verifier.example",
            "nonce-1",
            now,
        )
        .unwrap_err();
        assert!(err.to_string().contains("audience"));
    }
}
