use axum::{
    Json,
    extract::{OriginalUri, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::web::JsonObject;
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_crypto::Jwk;
use qid_crypto::jwt::verify_jwt_signature_with_jwk;
use qid_storage::prelude::*;
use rand::RngCore;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::status::CredentialStatus;
use crate::{
    CredentialFormat, bad_request, credential_configurations_for_issuer, decode_base64url_json,
    error_response, internal_error, is_supported_vc_issuer_signing_alg, nonce_limit,
};

pub use claims::credential_claims_for_user;
pub use dc_sd_jwt::issue_dc_sd_jwt_from_bearer;
pub use jwt_vc_json::issue_jwt_vc_json_from_bearer;
pub use nonce::{OID4VCI_NONCE_MAX_LENGTH, OID4VCI_NONCE_TTL_SECONDS, oid4vci_nonce_key};
pub use private_issuance::issue_credential_from_bearer;
pub use records::credential_status_record;
pub use sd_jwt::*;
pub use types::*;

pub(crate) use encoding::jwk_thumbprint;
pub(crate) use metadata::*;
pub(crate) use nonce::{nonce_endpoint_for_issuer, nonce_request_path_for_issuer};

use proof::*;
use records::new_credential_id;

pub(crate) async fn credential_issuer_metadata<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    issuer_metadata(&state, uri.path())
}

mod access;
mod claims;
mod credential_proof;
mod dc_sd_jwt;
mod encoding;
mod jwt_vc_json;
mod metadata;
mod nonce;
mod private_issuance;
mod proof;
mod records;
mod sd_jwt;
mod types;

#[cfg(test)]
mod tests;
