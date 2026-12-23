use axum::http::HeaderMap;
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::VcCredentialStatusRecord,
    state::SharedState,
};
use qid_storage::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{bad_request, internal_error, is_supported_vc_issuer_signing_alg};

use super::access::validate_credential_access_token;
use super::claims::credential_claims_for_user;
use super::encoding::{object_disclosures, public_holder_jwk_value, sd_jwt_compact};
use super::proof::{consume_oid4vci_nonce, verify_standard_proof};
use super::records::new_credential_id;
use super::types::DcSdJwtCredentialRequest;

/// OID4VCI `dc+sd-jwt` issuance: draft-28 Type Metadata `vct`, RFC 9901
/// object disclosures, and the existing qid status record.
///
/// The issuer JWT carries `typ: dc+sd-jwt` via `sign_with_typ`; identity
/// claims are never in the clear and `sub` is only selectively disclosed.
/// The compact credential is `<jwt>~<disclosure>~...~` with a trailing `~`
/// and no key-binding JWT at issuance.
pub async fn issue_dc_sd_jwt_from_bearer<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
    request: DcSdJwtCredentialRequest,
) -> QidResult<String> {
    // `dc+sd-jwt` is issuable only from a valid HTTPS public base; HTTP bases
    // keep `jwt_vc_json`/private issuance working. Checked first so the gate
    // holds regardless of token validity, with a sanitized message.
    crate::ensure_dc_sd_jwt_available(&state.plan.public_base_url)?;
    let decoded = validate_credential_access_token(state, headers).await?;

    let proof_jwt = validated_proof_jwt(&request)?;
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
    if !is_supported_vc_issuer_signing_alg(signer.algorithm()) {
        return Err(bad_request(
            "VC issuer signing algorithm is not supported for dc+sd-jwt",
        ));
    }
    let now = qid_core::util::now_seconds();
    let (holder_jwk, _holder_thumbprint, proof_nonce) =
        verify_standard_proof(proof_jwt, &realm.issuer, &decoded.client_id, now)?;
    consume_oid4vci_nonce(state, &realm.id, &proof_nonce, now)?;

    // The request carries no `claims` member: issuance always includes each
    // available supported `sub`, `email` and `name`. Missing optional
    // identity attributes are omitted, never error.
    let claims = credential_claims_for_user(
        &user,
        &["sub".to_string(), "email".to_string(), "name".to_string()],
    )?;
    let mut disclosed: BTreeMap<String, Value> = BTreeMap::new();
    for name in ["sub", "email", "name"] {
        if let Some(value) = claims.get(name) {
            disclosed.insert(name.to_string(), value.clone());
        }
    }
    if disclosed.is_empty() {
        return Err(bad_request("no supported identity claims available"));
    }
    let expires_at = dc_sd_jwt_expires_at(now, realm.vc_max_credential_lifetime_seconds)?;
    let status_id = new_credential_id();
    // qid custom status pointer: an HTTPS endpoint URL. The persistent
    // record keeps the legacy `status_list_uri` storage column, but the
    // issued `qid_status` member is `status_endpoint`. Alongside it, the
    // credential carries the draft Token Status List `status` claim once
    // the store has assigned this credential its per-issuer index.
    let status_endpoint = format!(
        "{}/vc/v1/status/{}",
        state.plan.public_base_url.trim_end_matches('/'),
        status_id
    );

    let vct = crate::dc_sd_jwt_vct(&state.plan.public_base_url);
    let (disclosures, digests) = object_disclosures(&disclosed)?;
    // Persist before signing so the signed payload can carry the assigned
    // Token Status List index. A signing failure after this point leaves an
    // orphan record whose index bit stays 0 (not revoked) forever: harmless,
    // since no credential referencing it was ever issued.
    let record = VcCredentialStatusRecord {
        credential_id: status_id.clone(),
        realm_id: user.realm_id.clone(),
        subject: user.id.clone(),
        issuer: realm.issuer.clone(),
        status_list_uri: status_endpoint.clone(),
        issued_at: now,
        expires_at,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    };
    state.repo.store_vc_credential_status(&record).await?;
    let assigned = state
        .repo
        .get_vc_credential_status(&status_id)
        .await?
        .ok_or_else(|| internal_error("vc credential status record missing after store"))?;
    let holder_public_jwk = public_holder_jwk_value(&holder_jwk);
    let mut extra = std::collections::HashMap::new();
    extra.insert("vct".to_string(), Value::String(vct));
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jwk": holder_public_jwk }),
    );
    if let Some(idx) = assigned.status_list_index {
        extra.insert(
            "status".to_string(),
            serde_json::json!({
                "status_list": {
                    "idx": idx,
                    "uri": crate::status::token_status_list_uri(&state.plan.public_base_url, &realm.id),
                }
            }),
        );
    }
    extra.insert(
        "qid_status".to_string(),
        serde_json::json!({
            "credential_id": status_id,
            "status_endpoint": status_endpoint,
        }),
    );
    extra.insert("_sd_alg".to_string(), Value::String("sha-256".to_string()));
    extra.insert("_sd".to_string(), Value::Array(digests));
    let jwt_claims = JwtClaims {
        iss: Some(realm.issuer.clone()),
        sub: None,
        aud: None,
        exp: Some(expires_at as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: None,
        extra,
    };
    let issuer_jwt = signer
        .sign_with_typ(&jwt_claims, "dc+sd-jwt")
        .map_err(|e| internal_error(format!("credential JWT signing: {e}")))?;
    Ok(sd_jwt_compact(issuer_jwt, disclosures))
}

fn validated_proof_jwt(request: &DcSdJwtCredentialRequest) -> QidResult<&str> {
    if request.credential_configuration_id != crate::QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID {
        return Err(QidError::BadRequest {
            message: format!(
                "unsupported credential configuration: {}",
                request.credential_configuration_id
            ),
        });
    }
    if request.proofs.jwt.len() != 1 {
        return Err(QidError::BadRequest {
            message: "credential proofs.jwt must contain exactly one proof".to_string(),
        });
    }
    let proof_jwt = request.proofs.jwt[0].trim();
    if proof_jwt.is_empty() {
        return Err(QidError::BadRequest {
            message: "credential proof JWT is malformed".to_string(),
        });
    }

    Ok(request.proofs.jwt[0].trim())
}

fn dc_sd_jwt_expires_at(now: u64, max_lifetime_seconds: u64) -> QidResult<u64> {
    let lifetime_seconds = 3600.min(max_lifetime_seconds);
    if lifetime_seconds == 0 {
        return Err(bad_request("Credential lifetime must be greater than zero"));
    }
    now.checked_add(lifetime_seconds)
        .filter(|expires_at| *expires_at <= i64::MAX as u64)
        .ok_or_else(|| bad_request("Credential lifetime is out of range"))
}
