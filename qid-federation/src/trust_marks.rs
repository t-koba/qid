use super::errors::{error, federation_error_description};
use super::models::{EntityStatement, TrustAnchor};
use super::statement::{jwt_error, verify_jwt_claims_with_jwks};
use super::*;

/// Verify every signed trust-mark JWT in an already verified chain.
///
/// OpenID Federation 1.0 Final profile (§7/§7.1): for each
/// statement `S` and each mark `M` in `S.trust_marks`, route by the JWT
/// `iss` (strict-unverified decode for routing only; missing `iss` is
/// `trust_mark_invalid`), resolve the issuer statement `I` with
/// `I.sub == iss` carrying bound `jwks` keys
/// (`trust_mark_unverifiable_issuer` otherwise), verify the JWT with those
/// keys under required `trust-mark+jwt` `typ` (`trust_mark_invalid` on
/// crypto failure, wrapping the inner reason the way
/// `signed_entity_statement_invalid` does), then bind the verified claims:
/// `iss == I.sub` (`trust_mark_invalid`), `sub == S.sub`
/// (`trust_mark_subject_mismatch`), `trust_mark_type == M.trust_mark_type`
/// (`trust_mark_type_mismatch`); `iat` is required numeric with
/// `iat <= now` (`trust_mark_invalid` for missing, non-numeric or future
/// values); `exp` is optional (absent means non-expiring), and when present
/// must be numeric and `> now` (`trust_mark_expired` when expired,
/// `trust_mark_invalid` when non-numeric).
pub(crate) fn verify_signed_trust_marks(
    chain: &[EntityStatement],
    anchor: &TrustAnchor,
    now_epoch_seconds: u64,
) -> Result<(), QidError> {
    for statement in chain {
        for mark in &statement.trust_marks {
            let token = mark.trust_mark.as_str();
            // Route by JWT `iss`: strict-unverified decode for routing only,
            // never trusted. Decode failures and a missing/non-string `iss`
            // fail closed as `trust_mark_invalid`.
            let routing_claims = (|| -> Result<serde_json::Value, QidError> {
                qid_core::jwt::check_jwt_header(token).map_err(|err| {
                    jwt_error("trust_mark_header_decode_failed", format!("{err}"))
                })?;
                let [_, payload_part, _] =
                    qid_core::jwt::split_compact_jwt(token).map_err(|err| {
                        jwt_error("trust_mark_payload_decode_failed", format!("{err}"))
                    })?;
                qid_core::jwt::decode_jwt_json_part(payload_part)
                    .map_err(|err| jwt_error("trust_mark_payload_decode_failed", format!("{err}")))
            })()
            .map_err(|err| {
                crate::coded_error(
                    "trust_mark_invalid",
                    format!(
                        "Trust mark is invalid: {}",
                        federation_error_description(&err)
                    ),
                )
            })?;
            let jwt_iss = routing_claims
                .get("iss")
                .and_then(|value| value.as_str())
                .ok_or_else(|| {
                    error(
                        "trust_mark_invalid",
                        "Trust mark JWT is missing its iss claim",
                    )
                })?;
            // Issuer policy first: the JWT `iss` must be trusted by the
            // anchor (anchor entity, configured trusted issuers, or a
            // chain subject) before any key source is consulted.
            let issuer_trusted = anchor.entity_id == jwt_iss
                || anchor
                    .trusted_trust_mark_issuers
                    .iter()
                    .any(|issuer| issuer == jwt_iss)
                || (anchor.trusted_trust_mark_issuers.is_empty()
                    && chain.iter().any(|candidate| candidate.sub == jwt_iss));
            if !issuer_trusted {
                return Err(error(
                    "untrusted_trust_mark_issuer",
                    "Trust mark issuer is not trusted by the selected anchor",
                ));
            }
            // Key resolution, in trust order: keys bound in the verified
            // chain (the issuer's own statement, authenticated top-down),
            // else the anchor operator's configured JWKS for this issuer.
            let issuer_jwks = chain
                .iter()
                .find(|candidate| candidate.sub == jwt_iss)
                .and_then(|issuer| issuer.jwks.as_ref())
                .or_else(|| {
                    anchor
                        .trust_mark_issuer_keys
                        .iter()
                        .find(|key| key.entity_id == jwt_iss)
                        .map(|key| &key.jwks)
                });
            let Some(issuer_jwks) = issuer_jwks else {
                return Err(error(
                    "trust_mark_unverifiable_issuer",
                    &format!(
                        "Trust mark issuer {jwt_iss:?} has no JWKS keys bound in the verified chain or configured on the anchor"
                    ),
                ));
            };
            let verified = verify_jwt_claims_with_jwks(token, issuer_jwks, "trust-mark+jwt")
                .map_err(|err| {
                    crate::coded_error(
                        "trust_mark_invalid",
                        format!(
                            "Trust mark is invalid: {}",
                            federation_error_description(&err)
                        ),
                    )
                })?;
            let verified_iss = verified.get("iss").and_then(|value| value.as_str());
            if verified_iss != Some(jwt_iss) {
                return Err(error(
                    "trust_mark_invalid",
                    "Trust mark JWT issuer does not match the resolved issuer",
                ));
            }
            let subject_matches = verified
                .get("sub")
                .and_then(|value| value.as_str())
                .is_some_and(|sub| sub == statement.sub);
            if !subject_matches {
                return Err(error(
                    "trust_mark_subject_mismatch",
                    "Trust mark JWT subject does not match the marked entity",
                ));
            }
            let type_matches = verified
                .get("trust_mark_type")
                .and_then(|value| value.as_str())
                .is_some_and(|mark_type| mark_type == mark.trust_mark_type);
            if !type_matches {
                return Err(error(
                    "trust_mark_type_mismatch",
                    "Trust mark JWT trust_mark_type does not match the marking claim",
                ));
            }
            match verified.get("iat") {
                Some(value) if value.as_u64().is_some_and(|iat| iat <= now_epoch_seconds) => {}
                _ => {
                    return Err(error(
                        "trust_mark_invalid",
                        "Trust mark JWT iat is required and must not be in the future",
                    ));
                }
            }
            match verified.get("exp") {
                None | Some(serde_json::Value::Null) => {}
                Some(value) => match value.as_u64() {
                    Some(exp) if exp > now_epoch_seconds => {}
                    Some(_) => {
                        return Err(error(
                            "trust_mark_expired",
                            "Trust mark is not valid at the evaluation time",
                        ));
                    }
                    None => {
                        return Err(error(
                            "trust_mark_invalid",
                            "Trust mark JWT exp must be numeric when present",
                        ));
                    }
                },
            }
        }
    }
    Ok(())
}

/// Validate a decoded trust chain structurally (no signatures) in the standard
/// OpenID Federation chain shape: `chain[0]` is the leaf Entity Configuration
/// (`iss == sub` == subject), each following statement is a subordinate statement
/// issued by a superior about the entity below, and the last statement is the
/// trust-anchor Entity Configuration. Effective metadata comes from `chain[0]`.
///
/// Trust marks are type checks only here: every required mark type must
/// appear in `{mark.trust_mark_type}` on statements whose `sub` equals the
/// requested subject. Issuer trust is not
/// decided here; it is enforced on the signed path only, where each
/// `trust_mark` JWT is verified against chain-bound issuer keys in
/// [`validate_signed_trust_chain`].
/// Read the `iss` claim of a trust-mark JWT by strict unverified
/// decoding (routing/policy input only, never trusted as authentication).
/// Returns None when the token is not a decodable JWT object or carries
/// no string `iss`.
fn trust_mark_jwt_iss(token: &str) -> Option<String> {
    qid_core::jwt::check_jwt_header(token).ok()?;
    let [_, payload_part, _] = qid_core::jwt::split_compact_jwt(token).ok()?;
    let claims = qid_core::jwt::decode_jwt_json_part(payload_part).ok()?;
    claims.get("iss")?.as_str().map(str::to_string)
}

/// Issuer-membership policy shared by both validation tiers: every
/// trust mark's JWT `iss` must be trusted by the selected anchor. The
/// anchor entity itself is always trusted. When
/// `trusted_trust_mark_issuers` is non-empty it is an allowlist: only
/// the anchor and listed issuers may issue marks, so a subordinate in
/// the chain cannot satisfy a required mark by issuing it itself. When
/// the list is empty, chain subjects are trusted as issuers (the prior
/// default). A mark whose JWT cannot be decoded establishes no issuer
/// and fails closed. Signatures are verified only on the signed path;
/// this fn reads the claim unverified by design.
pub(crate) fn validate_trust_mark_issuers(
    chain: &[EntityStatement],
    anchor: &TrustAnchor,
) -> Result<(), QidError> {
    let mut trusted = HashSet::from([anchor.entity_id.as_str()]);
    for issuer in &anchor.trusted_trust_mark_issuers {
        trusted.insert(issuer.as_str());
    }
    if anchor.trusted_trust_mark_issuers.is_empty() {
        for statement in chain {
            trusted.insert(statement.sub.as_str());
        }
    }
    for mark in chain
        .iter()
        .flat_map(|statement| statement.trust_marks.iter())
    {
        let member =
            trust_mark_jwt_iss(&mark.trust_mark).is_some_and(|iss| trusted.contains(iss.as_str()));
        if !member {
            return Err(error(
                "untrusted_trust_mark_issuer",
                "Trust mark issuer is not trusted by the selected anchor",
            ));
        }
    }
    Ok(())
}
