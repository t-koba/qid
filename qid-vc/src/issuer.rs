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
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRequest {
    #[serde(default)]
    pub credential_configuration_id: Option<String>,
    #[serde(default)]
    pub format: Option<CredentialFormat>,
    #[serde(default)]
    pub claims: Vec<String>,
    #[serde(default)]
    pub selectively_disclosed_claims: Vec<String>,
    #[serde(default)]
    pub lifetime_seconds: Option<u64>,
    #[serde(default)]
    pub status_list_uri: Option<String>,
    #[serde(default)]
    pub holder_jwk: Option<Jwk>,
    #[serde(default)]
    pub proof: Option<CredentialProof>,
    #[serde(default)]
    pub proofs: Option<CredentialProofs>,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialProof {
    pub jwt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProofs {
    #[serde(default)]
    pub jwt: Vec<String>,
}

/// The deliberately small OID4VCI 1.0 request subset supported by qid.
/// `claims` is a qid-specific extension; unsupported standard parameters such
/// as credential response encryption are rejected rather than ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtVcJsonCredentialRequest {
    pub credential_configuration_id: String,
    #[serde(default)]
    pub claims: Vec<String>,
    pub proofs: CredentialProofs,
}

/// OID4VCI request subset for the opt-in `dc+sd-jwt` profile: the
/// configuration id selects the credential and exactly one `proofs.jwt`
/// carries holder binding. The credential always includes each available
/// supported `sub`, `email` and `name`; any `claims` member or other
/// unsupported field is rejected fail-closed via `deny_unknown_fields`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcSdJwtCredentialRequest {
    pub credential_configuration_id: String,
    pub proofs: CredentialProofs,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdJwtCredential {
    pub issuer: String,
    pub subject: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub visible_claims: BTreeMap<String, Value>,
    pub disclosures: Vec<SdJwtDisclosure>,
    pub status: CredentialStatus,
    #[serde(default)]
    pub holder_binding: Option<CredentialHolderBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdJwtDisclosure {
    pub claim_name: String,
    pub claim_value_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialHolderBinding {
    pub method: String,
    pub jwk_thumbprint: String,
    pub alg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialResponse {
    pub format: CredentialFormat,
    /// Issuer-signed JWT containing the credential payload in the `vc` claim.
    pub credential: String,
    /// Hidden claims with their disclosure salts, delivered only to the
    /// holder. The credential itself carries commitments alone.
    #[serde(default)]
    pub disclosures: Vec<CredentialDisclosure>,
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

    let claim_names: Vec<String> = if request.claims.is_empty() {
        vec!["sub".to_string(), "email".to_string(), "name".to_string()]
    } else {
        request.claims.clone()
    };
    // The W3C VC data model identifies the subject with `credentialSubject.id`;
    // accept a requested `id` as an alias for qid's internal `sub` claim so a
    // standard wallet can ask for the identifier by its standard name without
    // changing the private `qid_sd_jwt_vc` claim handling.
    let effective_claim_names: Vec<String> = claim_names
        .iter()
        .map(|name| {
            if name == "id" {
                "sub".to_string()
            } else {
                name.clone()
            }
        })
        .collect();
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
    let mut seen_salts = HashSet::new();
    let mut disclosures: Vec<String> = Vec::new();
    let mut digests: Vec<Value> = Vec::new();
    for (claim_name, claim_value) in &disclosed {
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
    let mut compact = issuer_jwt;
    compact.push('~');
    for disclosure in disclosures {
        compact.push_str(&disclosure);
        compact.push('~');
    }
    Ok(compact)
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

fn verify_standard_proof(
    proof_jwt: &str,
    expected_audience: &str,
    client_id: &str,
    now_epoch_seconds: u64,
) -> QidResult<(Jwk, String, String)> {
    let mut parts = proof_jwt.split('.');
    let Some(header_part) = parts.next() else {
        return Err(bad_request("Credential proof JWT is malformed"));
    };
    let Some(payload_part) = parts.next() else {
        return Err(bad_request("Credential proof JWT is malformed"));
    };
    if parts.next().is_none() {
        return Err(bad_request("Credential proof JWT is malformed"));
    }
    if parts.next().is_some() {
        return Err(bad_request("Credential proof JWT is malformed"));
    }
    let header: Value = decode_base64url_json(header_part, "credential proof header")?;
    let payload: Value = decode_base64url_json(payload_part, "credential proof claims")?;
    let header_object = header
        .as_object()
        .ok_or_else(|| bad_request("Credential proof JOSE header must be an object"))?;
    if header_object
        .keys()
        .any(|name| !["alg", "typ", "jwk", "kid", "x5c"].contains(&name.as_str()))
    {
        return Err(bad_request(
            "Credential proof JOSE header parameter is not supported",
        ));
    }

    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if typ != "openid4vci-proof+jwt" {
        return Err(QidError::BadRequest {
            message: "Credential proof typ must be openid4vci-proof+jwt".to_string(),
        });
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !matches!(alg, "ES256" | "EdDSA" | "RS256") {
        return Err(QidError::BadRequest {
            message: "Credential proof alg is not supported".to_string(),
        });
    }
    // Count key references by presence: any `jwk`, `kid`, or `x5c` member
    // counts, even an empty string or null, so a header carrying both a JWK
    // and an (empty) `kid` still fails closed instead of silently ignoring it.
    let has_jwk = header.get("jwk").is_some();
    let has_kid = header.get("kid").is_some();
    let has_x5c = header.get("x5c").is_some();
    let key_count = [has_jwk, has_kid, has_x5c]
        .iter()
        .filter(|present| **present)
        .count();
    if key_count != 1 {
        return Err(QidError::BadRequest {
            message: "Credential proof must include exactly one of jwk, kid or x5c".to_string(),
        });
    }
    if !has_jwk {
        return Err(QidError::BadRequest {
            message: "Credential proof key reference is not supported".to_string(),
        });
    }
    let raw_jwk = header.get("jwk").cloned().unwrap_or(Value::Null);
    let (holder_jwk, holder_thumbprint) = parse_standard_proof_jwk(&raw_jwk, alg)?;
    verify_jwt_signature_with_jwk(proof_jwt, &holder_jwk, alg).map_err(|_| {
        QidError::BadRequest {
            message: "Credential proof signature is invalid".to_string(),
        }
    })?;

    let audience_ok = match payload.get("aud") {
        Some(Value::String(audience)) => audience == expected_audience,
        Some(Value::Array(audiences)) => audiences
            .iter()
            .any(|audience| audience.as_str() == Some(expected_audience)),
        _ => false,
    };
    if !audience_ok {
        return Err(QidError::BadRequest {
            message: "Credential proof audience does not match issuer".to_string(),
        });
    }
    let iat = payload
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| QidError::BadRequest {
            message: "Credential proof iat is required".to_string(),
        })?;
    if iat > now_epoch_seconds.saturating_add(60) || iat < now_epoch_seconds.saturating_sub(300) {
        return Err(QidError::BadRequest {
            message: "Credential proof is outside the accepted time window".to_string(),
        });
    }
    if let Some(exp_claim) = payload.get("exp") {
        let exp = exp_claim.as_u64().ok_or_else(|| QidError::BadRequest {
            message: "Credential proof exp must be a timestamp".to_string(),
        })?;
        if exp <= now_epoch_seconds || exp <= iat {
            return Err(QidError::BadRequest {
                message: "Credential proof is expired or has an invalid exp".to_string(),
            });
        }
    }
    if let Some(nbf_claim) = payload.get("nbf") {
        let nbf = nbf_claim.as_u64().ok_or_else(|| QidError::BadRequest {
            message: "Credential proof nbf must be a timestamp".to_string(),
        })?;
        if nbf > now_epoch_seconds {
            return Err(QidError::BadRequest {
                message: "Credential proof is not yet valid".to_string(),
            });
        }
    }
    match payload.get("iss") {
        None => {}
        Some(Value::String(issuer)) => {
            if issuer != client_id {
                return Err(QidError::BadRequest {
                    message: "Credential proof issuer does not match client".to_string(),
                });
            }
        }
        Some(_) => {
            return Err(QidError::BadRequest {
                message: "Credential proof issuer does not match client".to_string(),
            });
        }
    }
    let proof_nonce = payload
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|nonce| !nonce.is_empty())
        .ok_or_else(|| QidError::BadRequest {
            message: "Credential proof nonce is required".to_string(),
        })?;
    Ok((holder_jwk, holder_thumbprint, proof_nonce.to_string()))
}

/// Issue a fresh unpredictable `c_nonce` scoped to `realm_id`.
///
/// Retries on the negligible random collision; cache backend failures fail
/// closed without issuing a nonce the server could not later consume.
fn issue_oid4vci_nonce_value<R>(
    state: &SharedState<R>,
    realm_id: &str,
    now_epoch_seconds: u64,
) -> QidResult<String> {
    for _ in 0..4 {
        let nonce = new_credential_id();
        let key = oid4vci_nonce_key(realm_id, &nonce);
        let inserted = state.shared_cache.set_if_absent(
            &key,
            now_epoch_seconds.to_string().into_bytes(),
            OID4VCI_NONCE_TTL_SECONDS,
        )?;
        if inserted {
            return Ok(nonce);
        }
    }
    Err(internal_error("could not issue credential nonce"))
}

/// Consume a presented `c_nonce` exactly once for its issuing realm.
///
/// The atomic `take` runs after proof signature/audience/time validation and
/// before any credential/status storage mutation, so concurrent replays cannot
/// both succeed and failed validations never burn a nonce. Missing, expired,
/// oversized, or already-consumed values fail closed; cache entries that do
/// not decode fail closed as internal errors without issuing a credential.
fn consume_oid4vci_nonce<R>(
    state: &SharedState<R>,
    realm_id: &str,
    nonce: &str,
    now_epoch_seconds: u64,
) -> QidResult<()> {
    if nonce.is_empty() || nonce.len() > OID4VCI_NONCE_MAX_LENGTH {
        return Err(bad_request(
            "Credential proof nonce is missing, expired, or already used",
        ));
    }
    let key = oid4vci_nonce_key(realm_id, nonce);
    let Some(stored) = state.shared_cache.take(&key) else {
        return Err(bad_request(
            "Credential proof nonce is missing, expired, or already used",
        ));
    };
    let issued_at = String::from_utf8(stored)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| internal_error("Credential nonce cache entry is invalid"))?;
    if now_epoch_seconds.saturating_sub(issued_at) >= OID4VCI_NONCE_TTL_SECONDS {
        return Err(bad_request(
            "Credential proof nonce is missing, expired, or already used",
        ));
    }
    Ok(())
}

/// Parse the `jwk` header of an OID4VCI standard credential proof.
///
/// The proof JWK travels as raw JSON (never as `qid_crypto::Jwk`, whose `kid`
/// is required) so a conforming wallet may omit the optional `kid` and `alg`
/// members as in OID4VCI Appendix F. Private key parameters are rejected
/// fail-closed, an explicitly present `alg` must equal the proof `alg`, and
/// the remaining public shape must match that algorithm. The holder binding
/// is the RFC 7638 thumbprint of the public members alone; `alg` is not part
/// of the thumbprint input and is therefore not required.
fn parse_standard_proof_jwk(raw: &Value, proof_alg: &str) -> QidResult<(Jwk, String)> {
    let object = raw.as_object().ok_or_else(|| QidError::BadRequest {
        message: "Credential proof JWK is malformed".to_string(),
    })?;
    if object.keys().any(|name| {
        !["kty", "crv", "x", "y", "n", "e", "kid", "use", "alg"].contains(&name.as_str())
    }) {
        return Err(QidError::BadRequest {
            message: "Credential proof JWK member is not supported".to_string(),
        });
    }
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        if object.contains_key(private) {
            return Err(QidError::BadRequest {
                message: "Credential proof JWK contains private key material".to_string(),
            });
        }
    }
    if object
        .get("use")
        .is_some_and(|use_value| use_value.as_str() != Some("sig"))
    {
        return Err(QidError::BadRequest {
            message: "Credential proof JWK use must be sig".to_string(),
        });
    }
    if object
        .get("alg")
        .is_some_and(|alg_value| alg_value.as_str() != Some(proof_alg))
    {
        return Err(QidError::BadRequest {
            message: "Credential proof alg does not match holder binding".to_string(),
        });
    }
    if object
        .get("kid")
        .is_some_and(|kid_value| kid_value.as_str().is_none())
    {
        return Err(QidError::BadRequest {
            message: "Credential proof JWK is malformed: kid must be a string".to_string(),
        });
    }
    let non_empty = |name: &str| -> QidResult<String> {
        object
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .ok_or_else(|| QidError::BadRequest {
                message: format!("Holder JWK must include {name}"),
            })
    };
    let absent = |name: &str| -> QidResult<()> {
        if object.contains_key(name) {
            return Err(QidError::BadRequest {
                message: "Holder JWK kty is not supported".to_string(),
            });
        }
        Ok(())
    };
    let (kty, crv, x, y, n, e) = match proof_alg {
        "ES256" => {
            if object.get("kty").and_then(Value::as_str) != Some("EC") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            if object.get("crv").and_then(Value::as_str) != Some("P-256") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            let x = non_empty("x")?;
            let y = non_empty("y")?;
            absent("n")?;
            absent("e")?;
            (
                "EC".to_string(),
                Some("P-256".to_string()),
                Some(x),
                Some(y),
                None,
                None,
            )
        }
        "EdDSA" => {
            if object.get("kty").and_then(Value::as_str) != Some("OKP") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            if object.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            let x = non_empty("x")?;
            absent("y")?;
            absent("n")?;
            absent("e")?;
            (
                "OKP".to_string(),
                Some("Ed25519".to_string()),
                Some(x),
                None,
                None,
                None,
            )
        }
        "RS256" => {
            if object.get("kty").and_then(Value::as_str) != Some("RSA") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            let n = non_empty("n")?;
            let e = non_empty("e")?;
            absent("x")?;
            absent("y")?;
            if object.contains_key("crv") {
                return Err(QidError::BadRequest {
                    message: "Holder JWK kty is not supported".to_string(),
                });
            }
            ("RSA".to_string(), None, None, None, Some(n), Some(e))
        }
        _ => {
            return Err(QidError::BadRequest {
                message: "Credential proof alg is not supported".to_string(),
            });
        }
    };
    let kid = object
        .get("kid")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let use_ = object
        .get("use")
        .and_then(Value::as_str)
        .map(str::to_string);
    let alg = object
        .get("alg")
        .and_then(Value::as_str)
        .map(str::to_string);
    let holder_jwk = Jwk {
        kty,
        crv,
        x,
        y,
        n,
        e,
        kid,
        use_,
        alg,
    };
    let thumbprint = jwk_thumbprint(&holder_jwk)?;
    Ok((holder_jwk, thumbprint))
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

/// Commitment for one selectively disclosed claim. The per-disclosure random
/// salt keeps low-entropy values out of offline reach: verifiers learn it only
/// from the holder at presentation time, never from the credential itself.
pub fn sd_jwt_disclosure_hash(
    salt: &str,
    claim_name: &str,
    claim_value: &Value,
) -> QidResult<String> {
    let disclosure = serde_json::json!([salt, claim_name, claim_value]);
    let encoded = serde_json::to_vec(&disclosure)
        .map_err(|err| internal_error(format!("Failed to encode SD-JWT disclosure: {err}")))?;
    Ok(qid_core::util::sha256_base64url(encoded))
}

/// RFC 9901 §4.2.1 object-property disclosure for one claim.
///
/// Serializes `[salt, claim_name, claim_value]` as compact JSON UTF-8 with the
/// single spaces shown in the §4.2.1 examples, base64url-encodes it without
/// padding to form the disclosure, and digests the ASCII bytes of that
/// disclosure as unpadded base64url SHA-256 (§4.2.3). Each array element is
/// compact JSON so nested values stay canonical while the outer array matches
/// the published vectors byte for byte.
pub(crate) fn rfc9901_object_disclosure(
    salt: &str,
    claim_name: &str,
    claim_value: &Value,
) -> QidResult<(String, String)> {
    let salt_json = serde_json::to_string(salt)
        .map_err(|err| internal_error(format!("Failed to encode SD-JWT disclosure: {err}")))?;
    let name_json = serde_json::to_string(claim_name)
        .map_err(|err| internal_error(format!("Failed to encode SD-JWT disclosure: {err}")))?;
    let value_json = serde_json::to_string(claim_value)
        .map_err(|err| internal_error(format!("Failed to encode SD-JWT disclosure: {err}")))?;
    let disclosure_json = format!("[{salt_json}, {name_json}, {value_json}]");
    let disclosure = qid_core::util::base64_url_encode(disclosure_json.as_bytes());
    let digest = qid_core::util::sha256_base64url(disclosure.as_bytes());
    Ok((disclosure, digest))
}

/// One hidden claim as delivered to the holder at issuance. The holder stores
/// these alongside the credential and reveals them per claim at presentation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialDisclosure {
    pub claim_name: String,
    pub claim_value: Value,
    pub salt: String,
}

fn new_disclosure_salt() -> String {
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    qid_core::util::base64_url_encode(&salt_bytes)
}

pub fn issue_sd_jwt_credential(
    issuer: &str,
    subject: &str,
    claims: BTreeMap<String, Value>,
    selectively_disclosed_claims: &[String],
    lifetime_seconds: u64,
    max_lifetime_seconds: u64,
    status_list_uri: &str,
) -> QidResult<(SdJwtCredential, Vec<CredentialDisclosure>)> {
    if lifetime_seconds == 0 {
        return Err(bad_request("Credential lifetime must be greater than zero"));
    }
    if lifetime_seconds > max_lifetime_seconds {
        return Err(bad_request(
            "Credential lifetime exceeds the configured maximum",
        ));
    }

    let disclosure_set: HashSet<&str> = selectively_disclosed_claims
        .iter()
        .map(String::as_str)
        .collect();
    let mut visible_claims = BTreeMap::new();
    let mut disclosures = Vec::new();
    let mut holder_disclosures = Vec::new();
    for (claim_name, claim_value) in claims {
        if disclosure_set.contains(claim_name.as_str()) {
            let salt = new_disclosure_salt();
            let claim_value_hash = sd_jwt_disclosure_hash(&salt, &claim_name, &claim_value)?;
            holder_disclosures.push(CredentialDisclosure {
                claim_name: claim_name.clone(),
                claim_value: claim_value.clone(),
                salt,
            });
            disclosures.push(SdJwtDisclosure {
                claim_name,
                claim_value_hash,
            });
        } else {
            visible_claims.insert(claim_name, claim_value);
        }
    }
    disclosures.sort_by(|a, b| a.claim_name.cmp(&b.claim_name));
    holder_disclosures.sort_by(|a, b| a.claim_name.cmp(&b.claim_name));

    let issued_at = qid_core::util::now_seconds();
    // Physical bounds only beyond the policy ceiling above: checked addition
    // plus storage (i64) representability. The default lifetime stays 3600
    // at the issuance call site.
    let expires_at = issued_at
        .checked_add(lifetime_seconds)
        .filter(|expires_at| *expires_at <= i64::MAX as u64)
        .ok_or_else(|| bad_request("Credential lifetime is out of range"))?;
    // Independent unique identifier: never derived from claims or time, so
    // separate issuances (and retries) never collide or alias revocation.
    let mut id_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id_bytes);
    let credential_id = qid_core::util::base64_url_encode(&id_bytes);
    let credential = SdJwtCredential {
        issuer: issuer.to_string(),
        subject: subject.to_string(),
        issued_at,
        expires_at,
        visible_claims,
        disclosures,
        status: CredentialStatus {
            credential_id,
            status_list_uri: status_list_uri.to_string(),
            revoked: false,
            revocation_reason: None,
            // The Token Status List index is assigned atomically at store
            // time; the issuance call site reads it back and fills this in
            // before signing.
            status_list: None,
        },
        holder_binding: None,
    };
    Ok((credential, holder_disclosures))
}

pub fn holder_binding_from_jwk(jwk: &Jwk) -> QidResult<CredentialHolderBinding> {
    let alg = jwk.alg.clone().ok_or_else(|| QidError::BadRequest {
        message: "Holder JWK must include an alg".to_string(),
    })?;
    if !matches!(alg.as_str(), "ES256" | "EdDSA" | "RS256") {
        return Err(QidError::BadRequest {
            message: "Holder JWK alg is not supported".to_string(),
        });
    }
    Ok(CredentialHolderBinding {
        method: "jwk".to_string(),
        jwk_thumbprint: jwk_thumbprint(jwk)?,
        alg,
    })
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
    let mut parts = jwt.split('.');
    let Some(header) = parts.next() else {
        return Err(bad_request("Credential proof JWT is malformed"));
    };
    let Some(payload) = parts.next() else {
        return Err(bad_request("Credential proof JWT is malformed"));
    };
    if parts.next().is_none() {
        return Err(bad_request("Credential proof JWT is malformed"));
    }
    if parts.next().is_some() {
        return Err(bad_request("Credential proof JWT is malformed"));
    }
    let header = decode_base64url_json(header, "credential proof header")?;
    let claims = decode_base64url_json(payload, "credential proof claims")?;
    Ok((header, claims))
}

pub(crate) fn jwk_thumbprint(jwk: &Jwk) -> QidResult<String> {
    let mut members = BTreeMap::new();
    match jwk.kty.as_str() {
        "EC" => {
            members.insert("crv", required_jwk_member(jwk.crv.as_deref(), "crv")?);
            members.insert("kty", jwk.kty.clone());
            members.insert("x", required_jwk_member(jwk.x.as_deref(), "x")?);
            members.insert("y", required_jwk_member(jwk.y.as_deref(), "y")?);
        }
        "OKP" => {
            members.insert("crv", required_jwk_member(jwk.crv.as_deref(), "crv")?);
            members.insert("kty", jwk.kty.clone());
            members.insert("x", required_jwk_member(jwk.x.as_deref(), "x")?);
        }
        "RSA" => {
            members.insert("e", required_jwk_member(jwk.e.as_deref(), "e")?);
            members.insert("kty", jwk.kty.clone());
            members.insert("n", required_jwk_member(jwk.n.as_deref(), "n")?);
        }
        _ => {
            return Err(QidError::BadRequest {
                message: "Holder JWK kty is not supported".to_string(),
            });
        }
    }
    let json = serde_json::to_string(&members).map_err(|err| QidError::BadRequest {
        message: format!("Failed to serialize holder JWK thumbprint input: {err}"),
    })?;
    Ok(qid_core::util::sha256_base64url(json))
}

pub(crate) fn required_jwk_member(value: Option<&str>, name: &str) -> QidResult<String> {
    value
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| QidError::BadRequest {
            message: format!("Holder JWK must include {name}"),
        })
}

pub(crate) async fn credential_issuer_metadata<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    issuer_metadata(&state, uri.path())
}

fn issuer_metadata<R>(state: &SharedState<R>, request_path: &str) -> Response {
    let mut realms = state.plan.realms.iter().filter(|realm| {
        state.vc_issuer_signers.contains_key(&realm.id)
            && issuer_metadata_path(&realm.issuer).as_deref() == Some(request_path)
    });
    let Some(realm) = realms.next() else {
        return error_response(bad_request("VC issuer metadata path is not configured"));
    };
    if realms.next().is_some() {
        return error_response(bad_request(
            "VC issuer metadata path is ambiguous; configure distinct issuer paths",
        ));
    }
    let base = state.plan.public_base_url.trim_end_matches('/');
    let issuer_alg = state
        .vc_issuer_signers
        .get(&realm.id)
        .map(|signer| signer.algorithm())
        .unwrap_or("unknown");
    let credential_configurations_supported =
        credential_configurations_for_issuer(&state.plan.public_base_url, issuer_alg)
            .into_iter()
            .map(|configuration| (configuration.id.clone(), configuration))
            .collect::<BTreeMap<_, _>>();
    let display_name = if realm.display_name.trim().is_empty() {
        &realm.id
    } else {
        &realm.display_name
    };
    let mut metadata = serde_json::json!({
        "credential_issuer": realm.issuer,
        "credential_endpoint": format!("{base}/vc/v1/credential"),
        "jwks_uri": format!("{base}{}", state.paths.jwks),
        "credential_configurations_supported": credential_configurations_supported,
        "display": [{ "name": display_name }]
    });
    // The Nonce Endpoint is stable per issuer and advertised when the realm
    // can issue either standard format with its current asymmetric signer.
    if credential_configurations_supported
        .contains_key(crate::QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
        && let Some(nonce_endpoint) = nonce_endpoint_for_issuer(base, &realm.issuer)
    {
        metadata["nonce_endpoint"] = serde_json::Value::String(nonce_endpoint);
    }
    Json(metadata).into_response()
}

fn resolve_nonce_realm<R>(state: &SharedState<R>, request_path: &str) -> QidResult<String> {
    let mut matches = state.plan.realms.iter().filter(|realm| {
        state.vc_issuer_signers.contains_key(&realm.id)
            && nonce_request_path_for_issuer(&realm.issuer).as_deref() == Some(request_path)
            && state
                .vc_issuer_signers
                .get(&realm.id)
                .is_some_and(|signer| is_supported_vc_issuer_signing_alg(signer.algorithm()))
    });
    let Some(realm) = matches.next() else {
        return Err(bad_request("VC nonce endpoint is not configured"));
    };
    if matches.next().is_some() {
        return Err(bad_request(
            "VC nonce endpoint is ambiguous; configure distinct issuer paths",
        ));
    }
    Ok(realm.id.clone())
}

/// OID4VCI Nonce Endpoint for standard credential proof replay protection.
///
/// The OID4VCI 1.0 Nonce Endpoint (§7) mints an unpredictable single-use
/// `c_nonce` scoped to the resolved issuer/realm and returns the bounded
/// `c_nonce_expires_in`. The wallet presents the value as the proof `nonce`;
/// the credential endpoint consumes it atomically exactly once.
pub(crate) async fn credential_nonce<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let realm_id = match resolve_nonce_realm(&state, uri.path()) {
        Ok(realm_id) => realm_id,
        Err(error) => return error_response(error),
    };
    // Admission precedes generation and any shared-cache write, so a denied
    // request allocates nothing. The key is the configured realm alone: no
    // `X-Forwarded-For` or peer address participates.
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
    else {
        return error_response(bad_request("VC nonce endpoint is not configured"));
    };
    if let Err(error) = nonce_limit::enforce(&state, &realm.id, &realm.protocols.vc) {
        return error_response(error);
    }
    let now = qid_core::util::now_seconds();
    match issue_oid4vci_nonce_value(&state, &realm_id, now) {
        Ok(nonce) => (
            StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "c_nonce": nonce,
                "c_nonce_expires_in": OID4VCI_NONCE_TTL_SECONDS
            })),
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

/// Draft-28 SD-JWT VC Type Metadata document for the `dc+sd-jwt` identity
/// credential. The `vct` is the same deployment-specific URL advertised
/// in issuer metadata and embedded in issued tokens. Served only when the
/// public base is a valid HTTPS URL; otherwise the endpoint hides the type
/// with a sanitized 404 so an `http` base never leaks its URL. Issuance
/// keeps its own `BadRequest` gate via [`crate::ensure_dc_sd_jwt_available`].
pub(crate) async fn dc_sd_jwt_type_metadata_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    if !qid_core::config::oid4vci_dc_sd_jwt_base_is_https(&state.plan.public_base_url) {
        return error_response(QidError::NotFound {
            resource: "Credential type metadata".to_string(),
        });
    }
    Json(crate::dc_sd_jwt_type_metadata(&state.plan.public_base_url)).into_response()
}

fn issuer_metadata_path(issuer: &str) -> Option<String> {
    if issuer.contains('?') || issuer.contains('#') {
        return None;
    }
    let (_, authority_and_path) = issuer.split_once("://")?;
    let path = authority_and_path
        .find('/')
        .map(|path_start| &authority_and_path[path_start..])
        .unwrap_or("");
    Some(format!("/.well-known/openid-credential-issuer{path}"))
}

pub(crate) async fn credential_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(request): JsonObject<Value>,
) -> Response {
    let is_dc_sd_jwt = request
        .get("credential_configuration_id")
        .and_then(Value::as_str)
        == Some(crate::QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
        || request.get("format").and_then(Value::as_str) == Some("dc+sd-jwt");
    if is_dc_sd_jwt {
        let request = match serde_json::from_value::<DcSdJwtCredentialRequest>(request) {
            Ok(request) => request,
            Err(error) => {
                return error_response(bad_request(format!(
                    "Invalid dc+sd-jwt credential request: {error}"
                )));
            }
        };
        return match issue_dc_sd_jwt_from_bearer(&state, &headers, request).await {
            Ok(credential) => (
                StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "credentials": [{ "credential": credential }] })),
            )
                .into_response(),
            Err(error) => error_response(error),
        };
    }
    let is_standard = request.get("proofs").is_some()
        || request.get("format").and_then(Value::as_str) == Some("jwt_vc_json")
        || request
            .get("credential_configuration_id")
            .and_then(Value::as_str)
            == Some(crate::QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID);
    if is_standard {
        let request = match serde_json::from_value::<JwtVcJsonCredentialRequest>(request) {
            Ok(request) => request,
            Err(error) => {
                return error_response(bad_request(format!(
                    "Invalid jwt_vc_json credential request: {error}"
                )));
            }
        };
        return match issue_jwt_vc_json_from_bearer(&state, &headers, request).await {
            Ok(credential) => (
                StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "credentials": [{ "credential": credential }] })),
            )
                .into_response(),
            Err(error) => error_response(error),
        };
    }
    let request = match serde_json::from_value::<CredentialRequest>(request) {
        Ok(request) => request,
        Err(error) => {
            return error_response(bad_request(format!(
                "Invalid private credential request: {error}"
            )));
        }
    };
    match issue_credential_from_bearer(&state, &headers, request).await {
        Ok(response) => (
            StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(response),
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

#[cfg(test)]
mod tests {
    use super::issue_sd_jwt_credential;
    use std::collections::BTreeMap;

    fn test_claims() -> BTreeMap<String, serde_json::Value> {
        BTreeMap::from([
            ("sub".to_string(), serde_json::json!("user-1")),
            ("email".to_string(), serde_json::json!("user-1@example.com")),
        ])
    }

    #[test]
    fn standard_proof_jwk_requires_a_public_signature_key_shape() {
        let generated = qid_crypto::jwk::generate_es256("holder").unwrap();
        let mut jwk = serde_json::to_value(generated.public_jwk).unwrap();
        assert!(super::parse_standard_proof_jwk(&jwk, "ES256").is_ok());

        // OID4VCI Appendix F permits omitting the optional identifier and
        // algorithm; null is not omission and private members are not allowed.
        jwk.as_object_mut().unwrap().remove("kid");
        jwk.as_object_mut().unwrap().remove("alg");
        assert!(super::parse_standard_proof_jwk(&jwk, "ES256").is_ok());
        for (name, value) in [
            ("kid", serde_json::Value::Null),
            ("d", serde_json::Value::Null),
            ("use", serde_json::json!("enc")),
            ("n", serde_json::Value::Null),
        ] {
            let mut malformed = jwk.clone();
            malformed[name] = value;
            assert!(
                super::parse_standard_proof_jwk(&malformed, "ES256").is_err(),
                "malformed JWK member {name} must fail closed"
            );
        }
        let mut signing_key = jwk;
        signing_key["use"] = serde_json::json!("sig");
        assert!(super::parse_standard_proof_jwk(&signing_key, "ES256").is_ok());
    }

    #[test]
    fn issuance_identifiers_are_unique_per_issuance() {
        // Same subject, same second, different holders and lifetimes: the old
        // derived formula collided; independent randomness must not.
        let (first, _) = issue_sd_jwt_credential(
            "https://id.example.com",
            "user-1",
            test_claims(),
            &[],
            900,
            86400,
            "https://id.example.com",
        )
        .unwrap();
        let (second, _) = issue_sd_jwt_credential(
            "https://id.example.com",
            "user-1",
            test_claims(),
            &["email".to_string()],
            3600,
            86400,
            "https://id.example.com",
        )
        .unwrap();
        assert_ne!(
            first.status.credential_id, second.status.credential_id,
            "separate issuances must not share an identifier"
        );
        assert_eq!(second.expires_at - second.issued_at, 3600);
    }

    #[test]
    fn issuance_enforces_lifetime_ceiling_and_representability() {
        // Zero is rejected; a normal lifetime passes under the default
        // ceiling; above-ceiling requests fail closed; u64::MAX overflows
        // checked addition even with an unbounded ceiling; lifetimes pushing
        // expiry past i64::MAX are not storable.
        const CEILING: u64 = 86400;
        let issue = |lifetime: u64, max: u64| {
            issue_sd_jwt_credential(
                "https://id.example.com",
                "user-1",
                test_claims(),
                &[],
                lifetime,
                max,
                "https://id.example.com",
            )
        };
        assert!(issue(0, CEILING).is_err());
        let (normal, _) = issue(3600, CEILING).unwrap();
        assert_eq!(normal.expires_at - normal.issued_at, 3600);
        assert!(issue(CEILING + 1, CEILING).is_err());
        assert!(issue(u64::MAX, CEILING).is_err());
        assert!(issue(u64::MAX, u64::MAX).is_err());
        assert!(issue(i64::MAX as u64, u64::MAX).is_err());
        let (largest, _) = issue(
            i64::MAX as u64 - qid_core::util::now_seconds() - 3600,
            u64::MAX,
        )
        .unwrap();
        assert!(largest.expires_at <= i64::MAX as u64);
    }

    #[test]
    fn disclosure_commitments_are_salted_per_issuance() {
        // Identical hidden values must produce independent commitments, and
        // the holder disclosure must open its own commitment deterministically.
        let (first, first_holder) = issue_sd_jwt_credential(
            "https://id.example.com",
            "user-1",
            test_claims(),
            &["email".to_string()],
            900,
            86400,
            "https://id.example.com",
        )
        .unwrap();
        let (second, second_holder) = issue_sd_jwt_credential(
            "https://id.example.com",
            "user-1",
            test_claims(),
            &["email".to_string()],
            900,
            86400,
            "https://id.example.com",
        )
        .unwrap();
        assert_ne!(first_holder[0].salt, second_holder[0].salt);
        assert_ne!(
            first.disclosures[0].claim_value_hash, second.disclosures[0].claim_value_hash,
            "identical hidden values must commit independently"
        );
        let reopened = super::sd_jwt_disclosure_hash(
            &second_holder[0].salt,
            &second_holder[0].claim_name,
            &second_holder[0].claim_value,
        )
        .unwrap();
        assert_eq!(
            reopened, second.disclosures[0].claim_value_hash,
            "holder disclosure must open its own commitment"
        );
    }

    #[test]
    fn rfc9901_object_disclosure_matches_published_family_name_vector() {
        // RFC 9901 §4.2.1/§4.2.3 published vector: compact JSON UTF-8,
        // base64url without padding, then SHA-256 over the disclosure ASCII
        // bytes encoded as base64url without padding.
        let (disclosure, digest) = super::rfc9901_object_disclosure(
            "_26bc4LT-ac6q2KI6cBW5es",
            "family_name",
            &serde_json::json!("Möbius"),
        )
        .unwrap();
        assert_eq!(
            disclosure,
            "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
        );
        assert_eq!(digest, "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0");
    }
}
