use axum::{
    Json,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::web::JsonObject;
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::{User, VcCredentialStatusRecord},
    state::SharedState,
};
use qid_crypto::Jwk;
use qid_crypto::jwt::verify_jwt_signature_with_jwk;
use qid_storage::prelude::*;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::status::{CredentialStatus, TokenStatusListRef, token_status_list_uri};
use crate::{
    CredentialFormat, bad_request, bearer_token, credential_configurations_for_issuer,
    decode_base64url_json, default_credential_configurations, error_response, internal_error,
    is_supported_vc_issuer_signing_alg, nonce_limit,
};

/// Bounded lifetime of an OID4VCI standard credential proof nonce (`c_nonce`).
/// Applies to both `jwt_vc_json` and `dc+sd-jwt`.
///
/// The Nonce Endpoint returns this value as `c_nonce_expires_in` and the
/// shared cache enforces the same TTL. Consumption additionally checks the
/// stored issue time so expiry does not depend on cache eviction timing.
pub const OID4VCI_NONCE_TTL_SECONDS: u64 = 300;

/// Upper bound for a presented `c_nonce` value.
///
/// Issued nonces are short base64url strings; the bound keeps attacker-sized
/// cache keys out of the shared cache. Longer values fail closed as unusable.
pub const OID4VCI_NONCE_MAX_LENGTH: usize = 256;

/// Cache key for a single-use OID4VCI proof nonce.
///
/// Length-prefixing keeps the encoding unambiguous when realm ids or nonce
/// values contain separator characters. The realm id scopes the nonce to its
/// issuer/realm so a nonce issued for one realm never validates in another.
pub fn oid4vci_nonce_key(realm_id: &str, nonce: &str) -> String {
    format!(
        "oid4vci:c_nonce:{}:{}:{}:{}",
        realm_id.len(),
        realm_id,
        nonce.len(),
        nonce
    )
}

/// Request path of the Nonce Endpoint for an issuer identifier.
///
/// The path appends the issuer's own path (if any) to `/vc/v1/nonce`, mirroring
/// how issuer metadata appends it to `/.well-known/openid-credential-issuer`.
/// The root issuer (`https://id.example.com`) maps to `/vc/v1/nonce`.
pub(crate) fn nonce_request_path_for_issuer(issuer: &str) -> Option<String> {
    let suffix = issuer_path_suffix(issuer)?;
    Some(format!("/vc/v1/nonce{suffix}"))
}

/// Absolute Nonce Endpoint URL advertised in issuer metadata.
pub(crate) fn nonce_endpoint_for_issuer(base_url: &str, issuer: &str) -> Option<String> {
    let suffix = issuer_path_suffix(issuer)?;
    Some(format!(
        "{}/vc/v1/nonce{suffix}",
        base_url.trim_end_matches('/')
    ))
}

fn issuer_path_suffix(issuer: &str) -> Option<String> {
    if issuer.contains('?') || issuer.contains('#') {
        return None;
    }
    let (_, authority_and_path) = issuer.split_once("://")?;
    let path = authority_and_path
        .find('/')
        .map(|path_start| &authority_and_path[path_start..])
        .unwrap_or("");
    Some(path.to_string())
}

/// Shared bearer/audience/sender-constraint/scope gate for all three
/// credential issuance profiles (private, `jwt_vc_json`, `dc+sd-jwt`).
///
/// Decodes the access token, requires the realm-configured VC consumer
/// audience, enforces sender-constrained binding on
/// `POST {base}/vc/v1/credential`, and requires the `qid_identity` scope.
/// Semantics match the previously duplicated blocks exactly.
async fn validate_credential_access_token<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
) -> QidResult<qid_oauth::endpoints::DecodedAccessToken> {
    let token = bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state, token)
        .await
        .map_err(|_| QidError::Unauthorized {
            message: "invalid credential access token".to_string(),
        })?;
    crate::require_target_audience(
        state
            .realm(&decoded.realm_id)
            .and_then(|realm| realm.vc_credential_audience.as_deref()),
        &decoded.aud,
    )?;
    let htu = format!(
        "{}/vc/v1/credential",
        state.plan.public_base_url.trim_end_matches('/')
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
        .collect::<HashSet<_>>();
    if !scopes.contains("qid_identity") {
        return Err(QidError::Unauthorized {
            message: "credential issuance requires qid_identity scope".to_string(),
        });
    }
    Ok(decoded)
}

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

fn sd_jwt_compact(issuer_jwt: String, disclosures: Vec<String>) -> String {
    let mut compact = issuer_jwt;
    compact.push('~');
    for disclosure in disclosures {
        compact.push_str(&disclosure);
        compact.push('~');
    }
    compact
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

fn object_disclosures(disclosed: &BTreeMap<String, Value>) -> QidResult<(Vec<String>, Vec<Value>)> {
    let mut seen_salts = HashSet::new();
    let mut disclosures: Vec<String> = Vec::new();
    let mut digests: Vec<Value> = Vec::new();
    for (claim_name, claim_value) in disclosed {
        let salt = loop {
            let candidate = new_disclosure_salt();
            if seen_salts.insert(candidate.clone()) {
                break candidate;
            }
        };
        let (disclosure, digest) = rfc9901_object_disclosure(&salt, claim_name, claim_value)?;
        disclosures.push(disclosure);
        digests.push(Value::String(digest));
    }
    disclosures.sort();
    digests.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    Ok((disclosures, digests))
}

/// Public JWK material for `cnf.jwk`: key members plus `kid` only when the
/// holder supplied one. Private members never appear here; the proof JWK
/// parser already rejects them fail-closed.
fn public_holder_jwk_value(holder_jwk: &Jwk) -> Value {
    let mut members = serde_json::Map::new();
    members.insert("kty".to_string(), Value::String(holder_jwk.kty.clone()));
    if let Some(crv) = holder_jwk.crv.as_deref().filter(|value| !value.is_empty()) {
        members.insert("crv".to_string(), Value::String(crv.to_string()));
    }
    if let Some(x) = holder_jwk.x.as_deref().filter(|value| !value.is_empty()) {
        members.insert("x".to_string(), Value::String(x.to_string()));
    }
    if let Some(y) = holder_jwk.y.as_deref().filter(|value| !value.is_empty()) {
        members.insert("y".to_string(), Value::String(y.to_string()));
    }
    if let Some(n) = holder_jwk.n.as_deref().filter(|value| !value.is_empty()) {
        members.insert("n".to_string(), Value::String(n.to_string()));
    }
    if let Some(e) = holder_jwk.e.as_deref().filter(|value| !value.is_empty()) {
        members.insert("e".to_string(), Value::String(e.to_string()));
    }
    if !holder_jwk.kid.trim().is_empty() {
        members.insert("kid".to_string(), Value::String(holder_jwk.kid.clone()));
    }
    Value::Object(members)
}

fn vc_subject_id(issuer: &str, user_id: &str) -> String {
    format!(
        "{}/subjects/{}",
        issuer.trim_end_matches('/'),
        qid_core::util::base64_url_encode(user_id.as_bytes())
    )
}

fn new_credential_id() -> String {
    let mut id_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id_bytes);
    qid_core::util::base64_url_encode(&id_bytes)
}

fn format_rfc3339_utc(epoch_seconds: u64) -> String {
    let days = (epoch_seconds / 86_400) as i64;
    let seconds_of_day = (epoch_seconds % 86_400) as i64;
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

pub fn credential_status_record(
    realm_id: &str,
    credential: &SdJwtCredential,
) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: credential.status.credential_id.clone(),
        realm_id: realm_id.to_string(),
        subject: credential.subject.clone(),
        issuer: credential.issuer.clone(),
        status_list_uri: credential.status.status_list_uri.clone(),
        issued_at: credential.issued_at,
        expires_at: credential.expires_at,
        revoked: credential.status.revoked,
        revocation_reason: credential.status.revocation_reason.clone(),
        revoked_at: None,
        status_list_index: None,
    }
}

pub fn credential_claims_for_user(
    user: &User,
    requested_claims: &[String],
) -> QidResult<BTreeMap<String, Value>> {
    let mut claims = BTreeMap::new();
    for claim in requested_claims {
        match claim.as_str() {
            "sub" => {
                claims.insert("sub".to_string(), Value::String(user.id.clone()));
            }
            "email" => {
                if let Some(email) = &user.email {
                    claims.insert("email".to_string(), Value::String(email.clone()));
                    claims.insert(
                        "email_verified".to_string(),
                        Value::Bool(user.email_verified),
                    );
                }
            }
            "name" => {
                if let Some(name) = &user.display_name {
                    claims.insert("name".to_string(), Value::String(name.clone()));
                }
            }
            unsupported => {
                return Err(QidError::BadRequest {
                    message: format!("unsupported credential claim: {unsupported}"),
                });
            }
        }
    }
    Ok(claims)
}

fn verify_credential_issuance_proof(
    proof: &CredentialProof,
    holder_jwk: &Jwk,
    binding: &CredentialHolderBinding,
    expected_audience: &str,
    nonce: &str,
    now_epoch_seconds: u64,
) -> QidResult<()> {
    let (header, claims) = decode_credential_proof(&proof.jwt)?;
    let proof_jwk = header.jwk.ok_or_else(|| QidError::BadRequest {
        message: "Credential proof JWT header must include holder JWK".to_string(),
    })?;
    let alg = header.alg.as_deref().ok_or_else(|| QidError::BadRequest {
        message: "Credential proof JWT header must include alg".to_string(),
    })?;
    if alg != binding.alg {
        return Err(QidError::BadRequest {
            message: "Credential proof alg does not match holder binding".to_string(),
        });
    }
    let header_thumbprint = jwk_thumbprint(&proof_jwk)?;
    let request_thumbprint = jwk_thumbprint(holder_jwk)?;
    if !qid_core::util::constant_time_eq(&header_thumbprint, &request_thumbprint)
        || !qid_core::util::constant_time_eq(&header_thumbprint, &binding.jwk_thumbprint)
    {
        return Err(QidError::BadRequest {
            message: "Credential proof holder key does not match holder_jwk".to_string(),
        });
    }
    verify_jwt_signature_with_jwk(&proof.jwt, &proof_jwk, alg).map_err(|_| {
        QidError::BadRequest {
            message: "Credential proof signature is invalid".to_string(),
        }
    })?;
    if !qid_core::util::constant_time_eq(&claims.iss, &binding.jwk_thumbprint) {
        return Err(QidError::BadRequest {
            message: "Credential proof issuer must be the holder key thumbprint".to_string(),
        });
    }
    if claims.aud != expected_audience {
        return Err(QidError::BadRequest {
            message: "Credential proof audience does not match issuer".to_string(),
        });
    }
    if !qid_core::util::constant_time_eq(&claims.nonce, nonce) {
        return Err(QidError::BadRequest {
            message: "Credential proof nonce does not match".to_string(),
        });
    }
    if claims.jti.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "Credential proof jti is required".to_string(),
        });
    }
    if !qid_core::util::constant_time_eq(&claims.cnf.jkt, &binding.jwk_thumbprint) {
        return Err(QidError::BadRequest {
            message: "Credential proof cnf does not match holder binding".to_string(),
        });
    }
    if claims.iat > now_epoch_seconds.saturating_add(60)
        || claims.iat < now_epoch_seconds.saturating_sub(300)
    {
        return Err(QidError::BadRequest {
            message: "Credential proof is outside the accepted time window".to_string(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct CredentialProofHeader {
    alg: Option<String>,
    jwk: Option<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct CredentialProofClaims {
    iss: String,
    aud: String,
    nonce: String,
    iat: u64,
    jti: String,
    cnf: CredentialProofConfirmation,
}

#[derive(Debug, Clone, Deserialize)]
struct CredentialProofConfirmation {
    jkt: String,
}

fn decode_credential_proof(jwt: &str) -> QidResult<(CredentialProofHeader, CredentialProofClaims)> {
    let [header, payload, _] = qid_core::jwt::split_compact_jwt(jwt)
        .map_err(|_| bad_request("Credential proof JWT is malformed"))?;
    let header = decode_base64url_json(header, "credential proof header")?;
    let claims = decode_base64url_json(payload, "credential proof claims")?;
    Ok((header, claims))
}

pub(crate) fn jwk_thumbprint(jwk: &Jwk) -> QidResult<String> {
    let value = serde_json::to_value(jwk).map_err(|err| QidError::BadRequest {
        message: format!("Failed to serialize holder JWK thumbprint input: {err}"),
    })?;
    qid_core::jwk::thumbprint(&value).ok_or_else(|| QidError::BadRequest {
        message: "Holder JWK is not a valid public key".to_string(),
    })
}

pub(crate) async fn credential_issuer_metadata<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    issuer_metadata(&state, uri.path())
}

pub(crate) use metadata::*;
use proof::*;
pub use sd_jwt::*;
pub use types::*;

mod metadata;
mod proof;
mod sd_jwt;
mod types;

#[cfg(test)]
mod tests;
