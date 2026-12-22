use super::*;

pub(super) fn verify_standard_proof(
    proof_jwt: &str,
    expected_audience: &str,
    client_id: &str,
    now_epoch_seconds: u64,
) -> QidResult<(Jwk, String, String)> {
    let [header_part, payload_part, _] = qid_core::jwt::split_compact_jwt(proof_jwt)
        .map_err(|_| bad_request("Credential proof JWT is malformed"))?;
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
pub(super) fn issue_oid4vci_nonce_value<R>(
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
pub(super) fn consume_oid4vci_nonce<R>(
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
pub(super) fn parse_standard_proof_jwk(raw: &Value, proof_alg: &str) -> QidResult<(Jwk, String)> {
    let object = raw.as_object().ok_or_else(|| QidError::BadRequest {
        message: "Credential proof JWK is malformed".to_string(),
    })?;
    validate_standard_proof_members(object, proof_alg)?;
    let (kty, crv, x, y, n, e) = standard_proof_key_parts(object, proof_alg)?;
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

pub(super) fn validate_standard_proof_members(
    object: &Map<String, Value>,
    proof_alg: &str,
) -> QidResult<()> {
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
    Ok(())
}

/// kty, crv, x, y, n, e of the holder proof key.
type StandardProofKeyParts = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub(super) fn standard_proof_key_parts(
    object: &Map<String, Value>,
    proof_alg: &str,
) -> QidResult<StandardProofKeyParts> {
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
    Ok((kty, crv, x, y, n, e))
}
