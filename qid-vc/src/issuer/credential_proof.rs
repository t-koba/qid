use qid_core::error::{QidError, QidResult};
use qid_crypto::Jwk;
use qid_crypto::jwt::verify_jwt_signature_with_jwk;
use serde::Deserialize;

use crate::{bad_request, decode_base64url_json};

use super::encoding::jwk_thumbprint;
use super::types::{CredentialHolderBinding, CredentialProof};

pub(super) fn verify_credential_issuance_proof(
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
