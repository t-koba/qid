use super::*;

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

pub(super) fn new_disclosure_salt() -> String {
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
