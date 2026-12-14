use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use qid_core::web::JsonObject;
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::VcCredentialStatusRecord,
    state::SharedState,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

use crate::{bearer_token, error_response};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialStatus {
    pub credential_id: String,
    pub status_list_uri: String,
    pub revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
    /// IETF draft Token Status List pointer. `None` for records written
    /// before index allocation existed (legacy); new issuances always
    /// carry it unless the caller overrode the status location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_list: Option<TokenStatusListRef>,
}

/// IETF draft Token Status List reference (`status_list` member):
/// per-issuer list position plus the list URI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenStatusListRef {
    pub idx: u64,
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialRevocationRequest {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialStatusResponse {
    pub credential_id: String,
    pub subject: String,
    pub issuer: String,
    pub status_list_uri: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

impl From<VcCredentialStatusRecord> for CredentialStatusResponse {
    fn from(status: VcCredentialStatusRecord) -> Self {
        Self {
            credential_id: status.credential_id,
            subject: status.subject,
            issuer: status.issuer,
            status_list_uri: status.status_list_uri,
            issued_at: status.issued_at,
            expires_at: status.expires_at,
            revoked: status.revoked,
            revocation_reason: status.revocation_reason,
            revoked_at: status.revoked_at,
        }
    }
}

/// Deliberately public status lookup: revocation and validity only. Subject
/// identity and revocation details stay in explicitly authorized management
/// responses (such as the owner-authenticated revoke response).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialStatusPublic {
    pub credential_id: String,
    pub revoked: bool,
    pub expires_at: u64,
}

impl From<VcCredentialStatusRecord> for CredentialStatusPublic {
    fn from(status: VcCredentialStatusRecord) -> Self {
        Self {
            credential_id: status.credential_id,
            revoked: status.revoked,
            expires_at: status.expires_at,
        }
    }
}

pub fn revoke_credential(
    mut status_registry: HashMap<String, CredentialStatus>,
    credential_id: &str,
    reason: impl Into<String>,
) -> QidResult<HashMap<String, CredentialStatus>> {
    let Some(status) = status_registry.get_mut(credential_id) else {
        return Err(QidError::NotFound {
            resource: "Credential status entry".to_string(),
        });
    };
    status.revoked = true;
    status.revocation_reason = Some(reason.into());
    Ok(status_registry)
}

pub async fn revoke_credential_from_bearer<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
    credential_id: &str,
    request: CredentialRevocationRequest,
) -> QidResult<VcCredentialStatusRecord> {
    if request.reason.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "credential revocation reason is required".to_string(),
        });
    }
    let token = bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state, token)
        .await
        .map_err(|_| QidError::Unauthorized {
            message: "invalid credential revocation access token".to_string(),
        })?;
    crate::require_target_audience(
        state
            .realm(&decoded.realm_id)
            .and_then(|realm| realm.vc_status_audience.as_deref()),
        &decoded.aud,
    )?;
    let htu = format!(
        "{}/vc/v1/status/{}/revoke",
        state.plan.public_base_url.trim_end_matches('/'),
        credential_id
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        &Method::POST,
        &htu,
        token,
        &decoded,
    )?;
    let scopes = decoded
        .scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect::<std::collections::HashSet<_>>();
    if !scopes.contains("qid_identity") {
        return Err(QidError::Unauthorized {
            message: "credential revocation requires qid_identity scope".to_string(),
        });
    }
    let status = state
        .repo
        .get_vc_credential_status(credential_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "VC credential status".to_string(),
        })?;
    if decoded.user_id != status.subject {
        return Err(QidError::Unauthorized {
            message: "credential revocation token subject does not own credential".to_string(),
        });
    }
    if decoded.realm_id != status.realm_id {
        return Err(QidError::Unauthorized {
            message: "credential revocation token realm does not match credential".to_string(),
        });
    }
    if let Some(realm) = state.realm(&status.realm_id)
        && status.issuer != realm.issuer
    {
        return Err(QidError::Unauthorized {
            message: "credential revocation token issuer does not match credential issuer"
                .to_string(),
        });
    }
    let revoked_at = qid_core::util::now_seconds();
    state
        .repo
        .revoke_vc_credential(credential_id, request.reason.trim(), revoked_at)
        .await?;
    state
        .repo
        .get_vc_credential_status(credential_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "VC credential status".to_string(),
        })
}

/// JWT `typ` and response media type for the Token Status List.
const TOKEN_STATUS_LIST_TYP: &str = "statuslist+jwt";
const TOKEN_STATUS_LIST_CONTENT_TYPE: &str = "application/statuslist+jwt";
/// Lifetime of a signed status list, in seconds.
const TOKEN_STATUS_LIST_TTL_SECONDS: u64 = 300;

/// List URI for a realm's Token Status List: a base URL plus the path
/// `/vc/v1/status-list/{realm_id}`, which is the single registered route;
/// the realm segment discriminates path-scoped issuers. The base must be
/// the deployment public base URL (the same base as the per-credential
/// status endpoint), not the realm issuer: path issuers such as
/// `https://id.example.com/realms/corp` have no route below their issuer
/// path, so an issuer-derived URI would be unreachable.
pub fn token_status_list_uri(base_url: &str, realm_id: &str) -> String {
    format!(
        "{}/vc/v1/status-list/{}",
        base_url.trim_end_matches('/'),
        realm_id
    )
}

/// Encode per-issuer `(index, revoked)` pairs as the draft `lst` value:
/// base64url-no-pad of the zlib-wrapped LSB-first bitstring where bit `i`
/// (byte `i / 8`, mask `1 << (i % 8)`) is the revoked flag of the record
/// with `status_list_index == i`, and unassigned positions read as 0.
///
/// This is the IETF draft `status-list` wire format (zlib + LSB-first),
/// not the W3C Bitstring Status List in `bitstring_status_list` (gzip +
/// MSB-first); the two encodings are not interchangeable.
///
/// An empty input still yields a valid list: one zero byte (`bits` stays
/// 1), so a realm with no indexed records serves a well-formed JWT
/// instead of an error.
pub fn encode_token_status_list(entries: &[(u64, bool)]) -> QidResult<String> {
    let max_index = entries.iter().map(|(index, _)| *index).max();
    let len = match max_index {
        // Empty list: a single zero byte keeps `bits: 1` well-formed.
        None => 1usize,
        Some(max) => usize::try_from(max / 8 + 1).map_err(|_| QidError::Internal {
            message: "Token Status List index is out of range".to_string(),
        })?,
    };
    let mut bitstring = vec![0u8; len];
    for (index, revoked) in entries {
        if *revoked {
            let position = usize::try_from(*index).map_err(|_| QidError::Internal {
                message: "Token Status List index is out of range".to_string(),
            })?;
            bitstring[position / 8] |= 1 << (position % 8);
        }
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &bitstring).map_err(|error| QidError::Internal {
        message: format!("Token Status List compression failed: {error}"),
    })?;
    let compressed = encoder.finish().map_err(|error| QidError::Internal {
        message: format!("Token Status List compression failed: {error}"),
    })?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&compressed))
}

pub(crate) async fn token_status_list<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm_id): Path<String>,
) -> Response {
    match serve_token_status_list(&state, &realm_id).await {
        Ok(list_jwt) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, TOKEN_STATUS_LIST_CONTENT_TYPE)],
            list_jwt,
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

async fn serve_token_status_list<R: Repository>(
    state: &Arc<SharedState<R>>,
    realm_id: &str,
) -> QidResult<String> {
    let not_found = || QidError::NotFound {
        resource: "VC status list".to_string(),
    };
    let realm = state.plan.realm(realm_id).ok_or_else(not_found)?;
    let signer = state
        .vc_issuer_signers
        .get(&realm.id)
        .ok_or_else(not_found)?;
    let records = state
        .repo
        .list_vc_credential_statuses_by_issuer(&realm.issuer)
        .await?;
    let entries: Vec<(u64, bool)> = records
        .iter()
        .filter_map(|record| {
            record
                .status_list_index
                .map(|index| (index, record.revoked))
        })
        .collect();
    let lst = encode_token_status_list(&entries)?;
    let now = qid_core::util::now_seconds();
    let mut extra = HashMap::new();
    extra.insert(
        "status_list".to_string(),
        serde_json::json!({ "bits": 1, "lst": lst }),
    );
    let claims = JwtClaims {
        iss: Some(realm.issuer.clone()),
        // Draft section 5.1: `sub` is the list URI as carried in issued
        // credentials; section 6 requires relying parties to check it.
        sub: Some(token_status_list_uri(
            &state.plan.public_base_url,
            &realm.id,
        )),
        aud: None,
        exp: Some((now + TOKEN_STATUS_LIST_TTL_SECONDS) as usize),
        nbf: None,
        iat: Some(now as usize),
        jti: None,
        extra,
    };
    signer
        .sign_with_typ(&claims, TOKEN_STATUS_LIST_TYP)
        .map_err(|error| crate::internal_error(format!("status list JWT signing: {error}")))
}

pub(crate) async fn credential_status<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(credential_id): Path<String>,
) -> Response {
    match state.repo.get_vc_credential_status(&credential_id).await {
        Ok(Some(status)) => Json(CredentialStatusPublic::from(status)).into_response(),
        Ok(None) => error_response(QidError::NotFound {
            resource: "VC credential status".to_string(),
        }),
        Err(error) => error_response(error),
    }
}

pub(crate) async fn revoke_credential_status<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(credential_id): Path<String>,
    headers: HeaderMap,
    JsonObject(request): JsonObject<CredentialRevocationRequest>,
) -> Response {
    match revoke_credential_from_bearer(&state, &headers, &credential_id, request).await {
        Ok(status) => Json(CredentialStatusResponse::from(status)).into_response(),
        Err(error) => error_response(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    fn inflate_lst(lst: &str) -> Vec<u8> {
        let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(lst)
            .unwrap();
        let mut decoder = ZlibDecoder::new(&compressed[..]);
        let mut bytes = Vec::new();
        decoder.read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn bit_is_set(bytes: &[u8], index: usize) -> bool {
        bytes[index / 8] & (1 << (index % 8)) != 0
    }

    #[test]
    fn encodes_lsb_first_with_gaps_as_zero() {
        let lst = encode_token_status_list(&[(0, false), (1, true), (7, true), (8, true)]).unwrap();
        let bytes = inflate_lst(&lst);
        // Known answer on the inflated bytes: bits 1 and 7 set the first
        // byte to 0x82; bit 8 sets the second byte to 0x01.
        assert_eq!(bytes, vec![0x82, 0x01]);
        assert!(!bit_is_set(&bytes, 0));
        assert!(bit_is_set(&bytes, 1));
        assert!(!bit_is_set(&bytes, 2));
        assert!(bit_is_set(&bytes, 7));
        assert!(bit_is_set(&bytes, 8));
        assert!(!bit_is_set(&bytes, 9));
    }

    #[test]
    fn empty_list_yields_single_zero_byte() {
        let lst = encode_token_status_list(&[]).unwrap();
        assert_eq!(inflate_lst(&lst), vec![0x00]);
    }

    #[test]
    fn byte_length_covers_highest_index() {
        // Highest index 9 needs two bytes; unlisted positions stay 0.
        let lst = encode_token_status_list(&[(9, false)]).unwrap();
        assert_eq!(inflate_lst(&lst), vec![0x00, 0x00]);
    }
}
