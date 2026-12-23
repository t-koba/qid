use axum::http::HeaderMap;
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    state::SharedState,
};
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::status::{TokenStatusListRef, token_status_list_uri};
use crate::{bad_request, default_credential_configurations, internal_error};

use super::access::validate_credential_access_token;
use super::claims::credential_claims_for_user;
use super::credential_proof::verify_credential_issuance_proof;
use super::records::credential_status_record;
use super::sd_jwt::{holder_binding_from_jwk, issue_sd_jwt_credential};
use super::types::{CredentialRequest, CredentialResponse};

pub async fn issue_credential_from_bearer<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
    request: CredentialRequest,
) -> QidResult<CredentialResponse> {
    let decoded = validate_credential_access_token(state, headers).await?;

    let configuration_id = request
        .credential_configuration_id
        .as_deref()
        .unwrap_or("qid_identity_sd_jwt");
    let configuration = default_credential_configurations()
        .into_iter()
        .find(|configuration| configuration.id == configuration_id)
        .ok_or_else(|| QidError::BadRequest {
            message: format!("unsupported credential configuration: {configuration_id}"),
        })?;
    let format = request.format.unwrap_or(configuration.format.clone());
    if format != configuration.format {
        return Err(QidError::BadRequest {
            message: "credential format does not match configuration".to_string(),
        });
    }
    if configuration.format != crate::CredentialFormat::SdJwtVc {
        return Err(QidError::BadRequest {
            message: "credential configuration requires a standard proofs request".to_string(),
        });
    }
    if request.proofs.is_some() {
        return Err(QidError::BadRequest {
            message: "credential proofs field does not belong to the private configuration"
                .to_string(),
        });
    }
    let holder_jwk = request
        .holder_jwk
        .as_ref()
        .ok_or_else(|| QidError::BadRequest {
            message: "credential issuance requires holder_jwk".to_string(),
        })?;
    let holder_binding = holder_binding_from_jwk(holder_jwk)?;
    let proof = request.proof.as_ref().ok_or_else(|| QidError::BadRequest {
        message: "credential issuance requires holder proof".to_string(),
    })?;
    let nonce = request
        .nonce
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| QidError::BadRequest {
            message: "credential issuance requires nonce".to_string(),
        })?;
    let user = state
        .repo
        .get_user_by_id(&decoded.user_id)
        .await?
        .filter(|user| user.realm_id == decoded.realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "credential subject does not belong to access token realm".to_string(),
        })?;
    let realm = state
        .plan
        .realm(&user.realm_id)
        .ok_or_else(|| bad_request("unknown VC realm"))?;
    let signer = state
        .vc_issuer_signers
        .get(&realm.id)
        .ok_or_else(|| bad_request("VC issuer key is not configured for this realm"))?;
    verify_credential_issuance_proof(
        proof,
        holder_jwk,
        &holder_binding,
        &realm.issuer,
        nonce,
        qid_core::util::now_seconds(),
    )?;

    let claim_names = if request.claims.is_empty() {
        configuration.claim_names
    } else {
        request.claims
    };
    let claims = credential_claims_for_user(&user, &claim_names)?;
    let default_status_list_uri = request.status_list_uri.is_none();
    let status_list_uri = request
        .status_list_uri
        .unwrap_or_else(|| state.plan.public_base_url.trim_end_matches('/').to_string());
    let lifetime_seconds = request.lifetime_seconds.unwrap_or(3600);
    let max_lifetime_seconds = realm.vc_max_credential_lifetime_seconds;
    let (mut credential, holder_disclosures) = issue_sd_jwt_credential(
        &realm.issuer,
        &decoded.user_id,
        claims,
        &request.selectively_disclosed_claims,
        lifetime_seconds,
        max_lifetime_seconds,
        &status_list_uri,
    )?;
    if default_status_list_uri {
        credential.status.status_list_uri = format!(
            "{}/vc/v1/status/{}",
            state.plan.public_base_url.trim_end_matches('/'),
            credential.status.credential_id
        );
    }
    credential.holder_binding = Some(holder_binding);
    let status = credential_status_record(&user.realm_id, &credential);
    state.repo.store_vc_credential_status(&status).await?;
    // The store assigned the per-issuer Token Status List index atomically;
    // read it back so the signed payload carries the final status object.
    // Store-then-read keeps today's error semantics: a store failure still
    // fails issuance before anything is signed.
    let assigned = state
        .repo
        .get_vc_credential_status(&credential.status.credential_id)
        .await?
        .ok_or_else(|| internal_error("credential status missing after store"))?;
    if default_status_list_uri {
        // Only credentials whose status this issuer serves (the default
        // per-credential status URI) carry a draft list pointer. A
        // caller-supplied `status_list_uri` override points status at an
        // external location this issuer does not own, so emitting our list
        // URI there would be a false pointer: omit `status_list` and keep
        // the caller's URI untouched.
        if let Some(idx) = assigned.status_list_index {
            credential.status.status_list = Some(TokenStatusListRef {
                idx,
                uri: token_status_list_uri(&state.plan.public_base_url, &realm.id),
            });
        }
    }

    let credential_json = serde_json::to_value(&credential)
        .map_err(|e| internal_error(format!("credential serialization: {e}")))?;
    let mut extra = std::collections::HashMap::new();
    extra.insert("vc".to_string(), credential_json);
    let claims = JwtClaims {
        iss: Some(credential.issuer.clone()),
        sub: Some(credential.subject.clone()),
        aud: None,
        exp: Some(credential.expires_at as usize),
        nbf: None,
        iat: Some(credential.issued_at as usize),
        jti: None,
        extra,
    };
    let jwt = signer
        .sign(&claims)
        .map_err(|e| internal_error(format!("credential JWT signing: {e}")))?;

    Ok(CredentialResponse {
        format,
        credential: jwt,
        disclosures: holder_disclosures,
    })
}
