use super::errors::coded_error;
use super::models::EntityStatement;
use super::*;

pub fn sign_entity_statement(
    signer: &dyn qid_core::jwt::Signer,
    statement: &EntityStatement,
) -> Result<String, QidError> {
    signer
        .sign_with_typ(&entity_statement_claims(statement)?, "entity-statement+jwt")
        .map_err(|err| jwt_error("entity_statement_sign_failed", format!("{err}")))
}

/// Strict-decode a token without verifying its signature.
///
/// Returns the JOSE `alg`, `typ`, `kid` and claims. Unverified output is
/// routing data only, never trusted.
pub(crate) fn decode_unverified(
    token: &str,
) -> Result<
    (
        jsonwebtoken::Algorithm,
        Option<String>,
        Option<String>,
        EntityStatement,
    ),
    QidError,
> {
    use jsonwebtoken::decode_header;

    qid_core::jwt::check_jwt_header(token)
        .map_err(|err| jwt_error("entity_statement_header_decode_failed", format!("{err}")))?;
    // Decode the payload unverified ONLY for routing and link checks.
    // Strict parsing rejects duplicate members before any decoder can
    // select one of two competing values for the same claim.
    let [_, payload_part, _] = qid_core::jwt::split_compact_jwt(token)
        .map_err(|err| jwt_error("entity_statement_payload_decode_failed", format!("{err}")))?;
    let routing_claims = qid_core::jwt::decode_jwt_json_part(payload_part)
        .map_err(|err| jwt_error("entity_statement_payload_decode_failed", format!("{err}")))?;
    let header = decode_header(token)
        .map_err(|err| jwt_error("entity_statement_header_decode_failed", format!("{err}")))?;

    let statement = entity_statement_from_verified_json(&routing_claims)?;
    Ok((header.alg, header.typ, header.kid, statement))
}

/// Verify one token against a chain-bound JWKS.
///
/// Keeps the broker verification rules: a `typ` header is rejected unless
/// it is `entity-statement+jwt`, HMAC algorithms are rejected fail-closed,
/// `kid` is required in the header and matched against the JWKS, the JWKS
/// must contain a `keys` array, and `jsonwebtoken`'s own `exp`/`nbf`/`aud`
/// enforcement stays disabled because [`validate_trust_chain`] applies the
/// `iat`/`exp` window against the injected clock.
pub(crate) fn verify_with_jwks(
    token: &str,
    jwks: &serde_json::Value,
) -> Result<EntityStatement, QidError> {
    let claims = verify_jwt_claims_with_jwks(token, jwks, "entity-statement+jwt")?;
    entity_statement_from_verified_json(&claims)
}

/// Verify one JWT against issuer-bound JWKS keys and return its claims.
///
/// This is the shared core behind entity-statement and trust-mark
/// verification: strict header/payload pre-checks (duplicate members
/// rejected before any decoder selects a value), required `typ` equal to
/// `expected_typ` (missing or different `typ` is rejected), fail-closed HMAC
/// rejection per RFC 8725 section 3.1, required `kid` matched tolerantly
/// against the JWKS `keys` array, asymmetric algs only
/// (RS256/RS384/RS512, ES256/ES384, EdDSA), and `jsonwebtoken` time/audience
/// enforcement disabled so callers apply their injected clock. Error codes
/// for the `entity-statement+jwt` path are unchanged from the previous
/// `verify_with_jwks` behavior.
pub(crate) fn verify_jwt_claims_with_jwks(
    token: &str,
    jwks: &serde_json::Value,
    expected_typ: &str,
) -> Result<serde_json::Value, QidError> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    let is_entity_statement = expected_typ == "entity-statement+jwt";
    let header_code = if is_entity_statement {
        "entity_statement_header_decode_failed"
    } else {
        "trust_mark_header_decode_failed"
    };
    let payload_code = if is_entity_statement {
        "entity_statement_payload_decode_failed"
    } else {
        "trust_mark_payload_decode_failed"
    };

    qid_core::jwt::check_jwt_header(token)
        .map_err(|err| jwt_error(header_code, format!("{err}")))?;
    // Strict-decode the payload before verification so duplicate members
    // fail closed instead of letting a decoder pick one competing value.
    let [_, payload_part, _] = qid_core::jwt::split_compact_jwt(token)
        .map_err(|err| jwt_error(payload_code, format!("{err}")))?;
    qid_core::jwt::decode_jwt_json_part(payload_part)
        .map_err(|err| jwt_error(payload_code, format!("{err}")))?;
    let header = decode_header(token).map_err(|err| jwt_error(header_code, format!("{err}")))?;
    let (alg, typ, kid) = (header.alg, header.typ, header.kid);
    if typ.as_deref() != Some(expected_typ) {
        if is_entity_statement {
            return Err(jwt_error(
                "entity_statement_unexpected_typ",
                format!("Unexpected entity statement typ {typ:?}"),
            ));
        }
        return Err(jwt_error(
            "trust_mark_unexpected_typ",
            format!("Unexpected trust mark typ {typ:?}"),
        ));
    }

    // RFC 8725 section 3.1: pin verification to asymmetric JWKS algs so a
    // crafted header can never reroute verification to an HMAC secret.
    if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        if is_entity_statement {
            return Err(jwt_error(
                "symmetric_alg_not_allowed",
                "Entity statements must use asymmetric JWKS algs; HMAC algs are rejected",
            ));
        }
        return Err(jwt_error(
            "trust_mark_symmetric_alg_not_allowed",
            "Trust marks must use asymmetric JWKS algs; HMAC algs are rejected",
        ));
    }

    let key: DecodingKey = match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::ES256
        | Algorithm::ES384
        | Algorithm::EdDSA => {
            let kid = kid.as_deref().ok_or_else(|| {
                jwt_error(
                    "missing_kid",
                    "Asymmetric algorithm requires kid in JWT header",
                )
            })?;
            // Parse the bound JWKS tolerantly per RFC 7517 robustness:
            // undecodable entries are skipped instead of aborting the whole
            // set, while unknown `kid` values still fail closed.
            let keys_value = jwks
                .get("keys")
                .and_then(|value| value.as_array())
                .ok_or_else(|| {
                    jwt_error("invalid_jwks", "Issuer JWKS must contain a `keys` array")
                })?;
            let mut usable: Vec<jsonwebtoken::jwk::Jwk> = Vec::new();
            for entry in keys_value {
                if let Ok(jwk) = serde_json::from_value::<jsonwebtoken::jwk::Jwk>(entry.clone()) {
                    usable.push(jwk);
                }
            }
            let jwk = usable
                .iter()
                .find(|jwk| {
                    jwk.common
                        .key_id
                        .as_deref()
                        .is_some_and(|candidate| candidate == kid)
                })
                .ok_or_else(|| {
                    jwt_error(
                        "key_not_found",
                        format!("No issuer JWK matches kid {kid:?}"),
                    )
                })?;
            DecodingKey::from_jwk(jwk)
                .map_err(|err| jwt_error("jwk_decode_failed", format!("{err}")))?
        }
        other => {
            if is_entity_statement {
                return Err(jwt_error(
                    "unsupported_algorithm",
                    format!("Unsupported entity statement algorithm: {other:?}"),
                ));
            }
            return Err(jwt_error(
                "trust_mark_unsupported_algorithm",
                format!("Unsupported trust mark algorithm: {other:?}"),
            ));
        }
    };

    let mut validation = Validation::new(alg);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims = HashSet::new();
    let verification_code = if is_entity_statement {
        "entity_statement_verification_failed"
    } else {
        "trust_mark_verification_failed"
    };
    let verified = decode::<serde_json::Value>(token, &key, &validation)
        .map_err(|err| jwt_error(verification_code, format!("{err}")))?;

    Ok(verified.claims)
}

/// Rebuild [`JwtClaims`] from already signature-verified JSON.
///
/// The verified value is the authority here; structural checks stay in
/// [`entity_statement_from_claims`].
fn entity_statement_from_verified_json(
    value: &serde_json::Value,
) -> Result<EntityStatement, QidError> {
    let object = value.as_object().ok_or_else(|| {
        jwt_error(
            "entity_statement_invalid_claims",
            "Entity statement claims must be a JSON object",
        )
    })?;
    let iss = object
        .get("iss")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let sub = object
        .get("sub")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let timestamp = |name: &str, code: &str| -> Result<Option<usize>, QidError> {
        match object.get(name) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .map(|number| Some(number as usize))
                .ok_or_else(|| jwt_error(code, format!("Entity statement has an invalid {name}"))),
        }
    };
    let aud = match object.get("aud") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<qid_core::jwt::Audience>(value.clone())
                .map_err(|err| jwt_error("entity_statement_invalid_aud", format!("{err}")))?,
        ),
    };
    let mut extra = HashMap::new();
    for (name, value) in object {
        if !matches!(
            name.as_str(),
            "iss" | "sub" | "aud" | "exp" | "nbf" | "iat" | "jti"
        ) {
            extra.insert(name.clone(), value.clone());
        }
    }
    entity_statement_from_claims(&JwtClaims {
        iss,
        sub,
        aud,
        exp: timestamp("exp", "entity_statement_invalid_exp")?,
        nbf: timestamp("nbf", "entity_statement_invalid_nbf")?,
        iat: timestamp("iat", "entity_statement_invalid_iat")?,
        jti: object
            .get("jti")
            .and_then(|value| value.as_str())
            .map(str::to_string),
        extra,
    })
}

fn entity_statement_claims(statement: &EntityStatement) -> Result<JwtClaims, QidError> {
    let mut extra = HashMap::new();
    extra.insert(
        "authority_hints".to_string(),
        serde_json::to_value(&statement.authority_hints)
            .map_err(|err| jwt_error("entity_statement_encode_failed", format!("{err}")))?,
    );
    if let Some(metadata) = &statement.metadata {
        extra.insert(
            "metadata".to_string(),
            serde_json::to_value(metadata)
                .map_err(|err| jwt_error("entity_statement_encode_failed", format!("{err}")))?,
        );
    }
    extra.insert(
        "trust_marks".to_string(),
        serde_json::to_value(&statement.trust_marks)
            .map_err(|err| jwt_error("entity_statement_encode_failed", format!("{err}")))?,
    );
    if let Some(jwks) = &statement.jwks {
        extra.insert("jwks".to_string(), jwks.clone());
    }
    if let Some(policy) = &statement.metadata_policy {
        extra.insert("metadata_policy".to_string(), policy.clone());
    }

    if !statement.metadata_policy_crit.is_empty() {
        extra.insert(
            "metadata_policy_crit".into(),
            serde_json::json!(statement.metadata_policy_crit),
        );
    }
    Ok(JwtClaims {
        iss: Some(statement.iss.clone()),
        sub: Some(statement.sub.clone()),
        aud: None,
        exp: Some(statement.exp as usize),
        nbf: Some(statement.iat as usize),
        iat: Some(statement.iat as usize),
        jti: None,
        extra,
    })
}

fn entity_statement_from_claims(claims: &JwtClaims) -> Result<EntityStatement, QidError> {
    let iss = claims
        .iss
        .clone()
        .ok_or_else(|| jwt_error("entity_statement_missing_iss", "missing iss"))?;
    let sub = claims
        .sub
        .clone()
        .ok_or_else(|| jwt_error("entity_statement_missing_sub", "missing sub"))?;
    let iat = claims
        .iat
        .ok_or_else(|| jwt_error("entity_statement_missing_iat", "missing iat"))?
        as u64;
    let exp = claims
        .exp
        .ok_or_else(|| jwt_error("entity_statement_missing_exp", "missing exp"))?
        as u64;
    let authority_hints = match claims.extra.get("authority_hints") {
        Some(value) => serde_json::from_value(value.clone()).map_err(|err| {
            jwt_error("entity_statement_invalid_authority_hints", format!("{err}"))
        })?,
        None => Vec::new(),
    };
    let metadata = match claims.extra.get("metadata") {
        Some(value) => Some(
            serde_json::from_value(value.clone())
                .map_err(|err| jwt_error("entity_statement_invalid_metadata", format!("{err}")))?,
        ),
        None => None,
    };
    let trust_marks = match claims.extra.get("trust_marks") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|err| jwt_error("entity_statement_invalid_trust_marks", format!("{err}")))?,
        None => Vec::new(),
    };

    let jwks = match claims.extra.get("jwks") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(value.clone()),
    };
    let metadata_policy = claims.extra.get("metadata_policy").cloned();
    let metadata_policy_crit = claims
        .extra
        .get("metadata_policy_crit")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid_policy())?
        .unwrap_or_default();

    Ok(EntityStatement {
        iss,
        sub,
        iat,
        exp,
        authority_hints,
        metadata,
        trust_marks,
        jwks,
        metadata_policy,
        metadata_policy_crit,
    })
}

pub(crate) fn jwt_error(code: &str, message: impl Into<String>) -> QidError {
    coded_error(code, message)
}
