use axum::http::HeaderMap;
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::VcCredentialStatusRecord,
    state::SharedState,
};
use qid_storage::prelude::*;
use serde_json::Value;
use std::sync::Arc;

use crate::{
    bad_request, default_credential_configurations, internal_error,
    is_supported_vc_issuer_signing_alg,
};

use super::access::validate_credential_access_token;
use super::claims::{credential_claims_for_user, vc_subject_id};
use super::encoding::format_rfc3339_utc;
use super::proof::{consume_oid4vci_nonce, verify_standard_proof};
use super::records::new_credential_id;
use super::types::JwtVcJsonCredentialRequest;

/// OID4VCI 1.0 `jwt_vc_json` issuance: standard proofs request, W3C VC JWT
/// credential, and the existing qid status record for revocation.
///
/// The credential string is a compact JWT returned as-is; it is never
/// base64url-wrapped. The `vc` claim is a W3C VC structure, never qid's
/// private `SdJwtCredential` schema.
pub async fn issue_jwt_vc_json_from_bearer<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
    request: JwtVcJsonCredentialRequest,
) -> QidResult<String> {
    let decoded = validate_credential_access_token(state, headers).await?;

    let proof_jwt = validate_jwt_vc_json_request(&request)?;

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
            "VC issuer signing algorithm is not supported for jwt_vc_json",
        ));
    }
    let now = qid_core::util::now_seconds();
    let (_holder_jwk, holder_thumbprint, proof_nonce) =
        verify_standard_proof(proof_jwt, &realm.issuer, &decoded.client_id, now)?;
    // Single-use replay protection: consume after the proof validates and
    // before any credential or status record is stored.
    consume_oid4vci_nonce(state, &realm.id, &proof_nonce, now)?;

    let effective_claim_names = requested_claim_names(&request);
    let claims = credential_claims_for_user(&user, &effective_claim_names)?;
    let lifetime_seconds = 3600.min(realm.vc_max_credential_lifetime_seconds);
    if lifetime_seconds == 0 {
        return Err(bad_request("Credential lifetime must be greater than zero"));
    }
    if lifetime_seconds > realm.vc_max_credential_lifetime_seconds {
        return Err(bad_request(
            "Credential lifetime exceeds the configured maximum",
        ));
    }
    let expires_at = now
        .checked_add(lifetime_seconds)
        .filter(|expires_at| *expires_at <= i64::MAX as u64)
        .ok_or_else(|| bad_request("Credential lifetime is out of range"))?;
    // The verifiable credential identifier is a unique absolute URI shared by
    // `vc.id` and JWT `jti`. The revocation lookup key stays an independent
    // internal random so the status URL never aliases the credential URI.
    let status_id = new_credential_id();
    let credential_id = format!("urn:qid:vc:{}", new_credential_id());
    // The issuer owns its status endpoint; never embed a caller-selected URI
    // into a standard credential's status entry.
    let status_list_uri = format!(
        "{}/vc/v1/status/{}",
        state.plan.public_base_url.trim_end_matches('/'),
        status_id
    );

    let record = VcCredentialStatusRecord {
        credential_id: status_id.clone(),
        realm_id: user.realm_id.clone(),
        subject: user.id.clone(),
        issuer: realm.issuer.clone(),
        status_list_uri: status_list_uri.clone(),
        issued_at: now,
        expires_at,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    };
    state.repo.store_vc_credential_status(&record).await?;

    // W3C JWT mapping: `credentialSubject.id` is the subject identifier and
    // corresponds to JWT `sub`. Never emit the private `sub` member here.
    let mut subject_object = serde_json::Map::new();
    for (name, value) in claims {
        if name == "sub" {
            continue;
        }
        subject_object.insert(name, value);
    }
    let subject_id = vc_subject_id(&realm.issuer, &user.id);
    subject_object.insert("id".to_string(), Value::String(subject_id.clone()));
    let credential_subject = Value::Object(subject_object);
    let issuer_namespace = realm.issuer.trim_end_matches('/');
    let extension_context = serde_json::json!({
        "QidIdentityCredential": format!("{issuer_namespace}/credentials#QidIdentityCredential"),
        "QidCredentialStatusV1": format!("{issuer_namespace}/credentials#QidCredentialStatusV1"),
        "email": "https://schema.org/email",
        "email_verified": "https://schema.org/emailVerified",
        "name": "https://schema.org/name"
    });
    let vc = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1", extension_context],
        "id": credential_id,
        "type": crate::JWT_VC_JSON_CREDENTIAL_TYPES,
        "issuer": realm.issuer,
        "issuanceDate": format_rfc3339_utc(now),
        "expirationDate": format_rfc3339_utc(expires_at),
        "credentialSubject": credential_subject,
        "credentialStatus": {
            "id": status_list_uri,
            "type": "QidCredentialStatusV1"
        }
    });
    let mut extra = std::collections::HashMap::new();
    extra.insert("vc".to_string(), vc);
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jkt": holder_thumbprint }),
    );
    let jwt_claims = JwtClaims {
        iss: Some(realm.issuer.clone()),
        sub: Some(subject_id),
        aud: None,
        exp: Some(expires_at as usize),
        nbf: Some(now as usize),
        iat: None,
        jti: Some(credential_id),
        extra,
    };
    signer
        .sign(&jwt_claims)
        .map_err(|e| internal_error(format!("credential JWT signing: {e}")))
}

fn validate_jwt_vc_json_request(request: &JwtVcJsonCredentialRequest) -> QidResult<&str> {
    let configuration_id = request.credential_configuration_id.as_str();
    let configuration = default_credential_configurations()
        .into_iter()
        .find(|configuration| configuration.id == configuration_id)
        .ok_or_else(|| QidError::BadRequest {
            message: format!("unsupported credential configuration: {configuration_id}"),
        })?;
    if configuration.format != crate::CredentialFormat::JwtVcJson {
        return Err(QidError::BadRequest {
            message: "credential format does not match configuration".to_string(),
        });
    }
    let proofs = &request.proofs;
    if proofs.jwt.len() != 1 {
        return Err(QidError::BadRequest {
            message: "credential proofs.jwt must contain exactly one proof".to_string(),
        });
    }
    let proof_jwt = proofs.jwt[0].trim();
    if proof_jwt.is_empty() {
        return Err(QidError::BadRequest {
            message: "credential proof JWT is malformed".to_string(),
        });
    }
    Ok(proof_jwt)
}

fn requested_claim_names(request: &JwtVcJsonCredentialRequest) -> Vec<String> {
    let claim_names: Vec<String> = if request.claims.is_empty() {
        vec!["sub".to_string(), "email".to_string(), "name".to_string()]
    } else {
        request.claims.clone()
    };
    // The W3C VC data model identifies the subject with `credentialSubject.id`;
    // accept a requested `id` as an alias for qid's internal `sub` claim so a
    // standard wallet can ask for the identifier by its standard name without
    // changing the private `qid_sd_jwt_vc` claim handling.
    claim_names
        .iter()
        .map(|name| {
            if name == "id" {
                "sub".to_string()
            } else {
                name.clone()
            }
        })
        .collect()
}
