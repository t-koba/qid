//! OpenID Federation surface.
#![forbid(unsafe_code)]

use qid_core::{QidError, jwt::JwtClaims};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

mod broker;
pub(crate) mod jwks;
pub mod kerberos_acceptor;
pub mod kerberos_keytab;
mod kerberos_replay;
mod routes;

pub use broker::{
    BrokerAccountLink, BrokerLoginPlan, BrokerRouteDecision, ClaimMapping, ExternalIdentityClaims,
    HomeRealmDiscoveryRequest, InboundIdentityProvider, InboundProviderKind, KerberosSpnegoConfig,
    azure_ad_provider, google_workspace_provider, normalize_enterprise_claims, okta_provider,
    plan_inbound_login, route_inbound_provider, verify_inbound_idp_token,
};
pub use kerberos_replay::KerberosReplayStore;
pub use routes::{
    TrustChainValidationRequest, TrustChainValidationResponse, exchange_code_for_tokens,
    federation_routes, fetch_userinfo, providers_from_config,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustAnchor {
    pub entity_id: String,
    /// Explicit trust basis verifying the anchor's self-issued statement.
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    #[serde(default)]
    pub required_trust_marks: Vec<String>,
    #[serde(default)]
    pub trusted_trust_mark_issuers: Vec<String>,
    /// JWKS for trust-mark issuers that are trusted by this anchor but do
    /// not appear as subjects in the submitted chain. Like `jwks` above,
    /// this is operator-configured trust basis: keys here are accepted
    /// only for entity ids also listed in `trusted_trust_mark_issuers`.
    #[serde(default)]
    pub trust_mark_issuer_keys: Vec<TrustMarkIssuerKey>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
}

/// Operator-configured JWKS for one external trust-mark issuer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustMarkIssuerKey {
    pub entity_id: String,
    pub jwks: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustMark {
    /// OpenID Federation 1.0 Final §3.1.2 outer `trust_mark_type`: MUST
    /// equal the `trust_mark_type` claim inside the signed JWT.
    #[serde(rename = "trust_mark_type")]
    pub trust_mark_type: String,
    /// OpenID Federation 1.0 Final §3.1.2 outer `trust_mark`: the signed
    /// trust-mark JWT. The structural [`validate_trust_chain`] validator
    /// reads its `iss` claim unverified for issuer-membership policy but
    /// never verifies the signature;
    /// [`validate_signed_trust_chain`] verifies it against chain-bound
    /// issuer keys.
    pub trust_mark: String,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openid_provider: Option<OpenIdProviderMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openid_relying_party: Option<OpenIdRelyingPartyMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdProviderMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdRelyingPartyMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntityStatement {
    pub iss: String,
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(default)]
    pub authority_hints: Vec<String>,
    #[serde(default)]
    pub metadata: Option<FederationMetadata>,
    #[serde(default)]
    pub trust_marks: Vec<TrustMark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    /// Subordinate metadata policy by entity type, parameter and operator.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy"
    )]
    pub metadata_policy: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata_policy_crit: Vec<String>,
}

fn deserialize_policy<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

pub fn sign_entity_statement(
    signer: &dyn qid_core::jwt::Signer,
    statement: &EntityStatement,
) -> Result<String, QidError> {
    signer
        .sign_with_typ(&entity_statement_claims(statement)?, "entity-statement+jwt")
        .map_err(|err| jwt_error("entity_statement_sign_failed", format!("{err}")))
}

/// Validate a signed trust chain in the standard OpenID Federation chain
/// shape: `chain[0]` is the leaf Entity Configuration (`iss == sub` ==
/// subject, self-signed), `chain[i]` for `i >= 1` is a subordinate
/// statement issued by a superior about the entity below (`sub` names the
/// child, `iss` names the issuer), and the last statement is the
/// trust-anchor Entity Configuration (`iss == sub` == anchor).
///
/// Trust flows top-down from the configured [`TrustAnchor`]: the anchor EC
/// is verified with the configured anchor `jwks`, each subordinate
/// statement is verified with the issuer keys bound in the next statement's
/// `jwks` claim (which carries its subject's keys, equal to the issuer by
/// the `iss == sub` link checked first), and the leaf Entity Configuration
/// is verified with the subject keys bound by its superior's statement
/// (the `jwks` in the statement about the leaf). No caller-supplied issuer
/// keys are consulted, so an unbound key can never substitute for a bound
/// one.
///
/// Each token is first strict-decoded unverified (routing only, never
/// trusted) and then verified under the same asymmetric-JWKS rules as
/// inbound broker tokens: only RS256/RS384/RS512, ES256/ES384 and EdDSA
/// are accepted, HMAC algorithms are rejected fail-closed, `kid` is
/// required in the header and matched against the chain-bound JWKS (the next
/// statement's `jwks` for subordinate statements, the superior-bound subject
/// keys for the leaf Entity Configuration), the
/// JWKS must contain a `keys` array, and a `typ` header is rejected unless
/// it is `entity-statement+jwt`. `jsonwebtoken`'s own `exp`/`aud`
/// enforcement stays disabled because [`validate_trust_chain`] applies the
/// `iat`/`exp` window against the injected `now_epoch_seconds`.
///
/// Trust marks are verified cryptographically on this path only: after the
/// structural [`validate_trust_chain`] checks pass, every `trust_marks[]`
/// entry carries its required `trust_mark` JWT, which is verified with the
/// keys the JWT `iss` routes to in the verified chain (the statement whose
/// `sub` equals that `iss`) under required `trust-mark+jwt` `typ`, with
/// `iss`/`sub`/`trust_mark_type` binding and Final lifetime checks
/// (`iat` required, `exp` optional non-expiring). The structural validator
/// alone checks mark types only; issuer trust is enforced on this signed
/// path via chain-bound keys.
pub fn validate_signed_trust_chain(
    subject: &str,
    signed_chain: &[String],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
    max_depth: usize,
) -> Result<TrustChainValidation, QidError> {
    check_chain_depth(signed_chain.len(), max_depth)?;
    // Strict-decode every token unverified first; signature and decode
    // failures below are wrapped as `signed_entity_statement_invalid`
    // while trust-anchor, link and JWKS-binding errors pass through.
    let unverified = signed_chain
        .iter()
        .map(|token| {
            decode_unverified(token)
                .map(|decoded| decoded.3)
                .map_err(wrap_signed_error)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Some(root) = unverified.last() else {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    };
    let Some(anchor) = anchors.iter().find(|anchor| anchor.entity_id == root.sub) else {
        return Err(error(
            "unknown_trust_anchor",
            "Trust chain does not terminate at a configured trust anchor",
        ));
    };
    if root.iss != root.sub {
        return Err(error(
            "trust_anchor_not_self_issued",
            "Trust anchor entity statement must be self-issued",
        ));
    }
    let Some(anchor_jwks) = anchor.jwks.as_ref() else {
        return Err(error(
            "trust_anchor_missing_jwks",
            &format!(
                "Trust anchor {:?} has no configured JWKS to verify its statement",
                anchor.entity_id
            ),
        ));
    };
    // Verify top-down from the anchor: the loop invariant is that
    // `verified` holds the verified parent chain in root-first order. Each
    // subordinate statement `Ti` is verified with the issuer keys bound in
    // the next statement's `jwks` claim, which carries its subject's keys
    // (equal to `Ti`'s issuer by the link checked first); the leaf Entity
    // Configuration is verified with the superior-bound subject keys (the
    // verified `T1` `jwks` claim), never with self-claimed keys.
    let root_index = unverified.len() - 1;
    let mut verified = Vec::with_capacity(unverified.len());
    verified
        .push(verify_with_jwks(&signed_chain[root_index], anchor_jwks).map_err(wrap_signed_error)?);
    for index in (1..root_index).rev() {
        let parent = verified[verified.len() - 1].clone();
        let child = &unverified[index];
        if child.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
        let Some(parent_jwks) = parent.jwks.as_ref() else {
            return Err(error(
                "entity_statement_missing_jwks",
                &format!(
                    "Entity statement for {:?} carries no JWKS to verify its subordinate",
                    parent.sub
                ),
            ));
        };
        verified
            .push(verify_with_jwks(&signed_chain[index], parent_jwks).map_err(wrap_signed_error)?);
    }
    if root_index == 0 {
        // Single-token chain: token 0 is the anchor EC already verified
        // with the configured anchor keys; do not verify it again.
    } else {
        let leaf_unverified = &unverified[0];
        let parent = verified[verified.len() - 1].clone();
        if leaf_unverified.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
        let Some(superior_jwks) = parent.jwks.as_ref() else {
            return Err(error(
                "entity_statement_missing_jwks",
                &format!(
                    "Entity statement for {:?} carries no JWKS to verify its subordinate",
                    parent.sub
                ),
            ));
        };
        verified
            .push(verify_with_jwks(&signed_chain[0], superior_jwks).map_err(wrap_signed_error)?);
    }
    verified.reverse();
    // Structural checks first so existing structural codes win over mark
    // crypto failures; then every mark JWT is verified against the
    // chain-bound keys of its issuer statement.
    let validation =
        validate_trust_chain(subject, &verified, anchors, now_epoch_seconds, max_depth)?;
    verify_signed_trust_marks(&verified, anchor, now_epoch_seconds)?;
    Ok(validation)
}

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
fn verify_signed_trust_marks(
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

/// Wrap signature and decode failures as `signed_entity_statement_invalid`,
/// keeping the inner policy reason in the description. Structural
/// trust-anchor, issuer-link and JWKS-binding errors pass through
/// unwrapped so callers can distinguish them.
fn wrap_signed_error(error: QidError) -> QidError {
    let code = federation_error_code(&error);
    if matches!(
        code,
        "empty_trust_chain"
            | "unknown_trust_anchor"
            | "trust_anchor_not_self_issued"
            | "broken_issuer_link"
            | "trust_anchor_missing_jwks"
            | "entity_statement_missing_jwks"
    ) {
        return error;
    }
    crate::coded_error(
        "signed_entity_statement_invalid",
        format!(
            "Signed entity statement is invalid: {}",
            federation_error_description(&error)
        ),
    )
}

/// Strict-decode a token without verifying its signature.
///
/// Returns the JOSE `alg`, `typ`, `kid` and claims. Unverified output is
/// routing data only, never trusted.
fn decode_unverified(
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
fn verify_with_jwks(token: &str, jwks: &serde_json::Value) -> Result<EntityStatement, QidError> {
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
fn verify_jwt_claims_with_jwks(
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

fn jwt_error(code: &str, message: impl Into<String>) -> QidError {
    coded_error(code, message)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustChainValidation {
    pub subject: String,
    pub trust_anchor: String,
    pub issuers: Vec<String>,
    pub trust_marks: Vec<String>,
    pub automatic_client_trust: bool,
    #[serde(default)]
    pub effective_openid_relying_party: Option<OpenIdRelyingPartyMetadata>,
}

fn check_chain_depth(depth: usize, max_depth: usize) -> Result<(), QidError> {
    if depth == 0 {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    }
    if depth > max_depth {
        return Err(error(
            "trust_chain_too_deep",
            &format!("Trust chain depth {depth} exceeds maximum of {max_depth}"),
        ));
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
fn validate_trust_mark_issuers(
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

pub fn validate_trust_chain(
    subject: &str,
    chain: &[EntityStatement],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
    max_depth: usize,
) -> Result<TrustChainValidation, QidError> {
    check_chain_depth(chain.len(), max_depth)?;
    // Standard chain shape: `chain[0]` is the leaf Entity Configuration
    // (`iss == sub` == subject), each following statement is a subordinate
    // statement issued by a superior about the entity below, and the last
    // statement is the trust-anchor Entity Configuration.
    let leaf = &chain[0];
    if leaf.sub != subject {
        return Err(error(
            "subject_mismatch",
            "Leaf entity statement subject does not match requested subject",
        ));
    }
    if leaf.iss != leaf.sub {
        return Err(error(
            "leaf_ec_not_self_issued",
            "Leaf entity configuration must be self-issued",
        ));
    }

    for statement in chain {
        if statement.iat > now_epoch_seconds || statement.exp <= now_epoch_seconds {
            return Err(error(
                "expired_entity_statement",
                "Entity statement is not valid at the evaluation time",
            ));
        }
    }

    for pair in chain.windows(2) {
        let child = &pair[0];
        let parent = &pair[1];
        if child.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
    }
    // Authority hints are checked only on the leaf Entity Configuration:
    // when non-empty they must name the superior that issued the statement
    // about the leaf (`chain[1].iss`). Hints on Entity Configurations name
    // the issuer's own superiors, while subordinate statements carried in a
    // fetched chain name no authorities of their own, so per-pair hint
    // checks on the other statements would reject valid chains.
    if chain.len() > 1 {
        let superior_iss = &chain[1].iss;
        if !leaf.authority_hints.is_empty() && !leaf.authority_hints.contains(superior_iss) {
            return Err(error(
                "missing_authority_hint",
                "Authority hint does not name the issuing superior",
            ));
        }
    }

    let Some(root) = chain.last() else {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    };
    let Some(anchor) = anchors.iter().find(|anchor| anchor.entity_id == root.sub) else {
        return Err(error(
            "unknown_trust_anchor",
            "Trust chain does not terminate at a configured trust anchor",
        ));
    };
    if root.iss != root.sub {
        return Err(error(
            "trust_anchor_not_self_issued",
            "Trust anchor entity statement must be self-issued",
        ));
    }

    let trust_marks = chain
        .iter()
        .filter(|statement| statement.sub == subject)
        .flat_map(|statement| {
            statement
                .trust_marks
                .iter()
                .map(|mark| mark.trust_mark_type.clone())
        })
        .collect::<HashSet<_>>();
    for required in &anchor.required_trust_marks {
        if !trust_marks.contains(required) {
            return Err(error(
                "missing_required_trust_mark",
                "Trust chain is missing a required trust mark",
            ));
        }
    }
    validate_trust_mark_issuers(chain, anchor)?;

    let effective_openid_relying_party = apply_superior_metadata_policies(chain)?
        .openid_relying_party
        .as_ref()
        .map(|rp| apply_metadata_policy(rp, &anchor.allowed_redirect_hosts))
        .transpose()?;
    // Local filtering has already stripped weak grants.
    let automatic_client_trust = effective_openid_relying_party
        .as_ref()
        .and_then(|rp| rp.redirect_uris.as_ref())
        .is_some_and(|uris| !uris.is_empty());

    Ok(TrustChainValidation {
        subject: subject.to_string(),
        trust_anchor: anchor.entity_id.clone(),
        issuers: chain
            .iter()
            .map(|statement| statement.iss.clone())
            .collect(),
        trust_marks: trust_marks.into_iter().collect(),
        automatic_client_trust,
        effective_openid_relying_party,
    })
}

#[derive(Default)]
struct ParameterPolicy<'a> {
    value: Option<&'a Value>,
    default: Option<&'a Value>,
    add: Option<Vec<&'a str>>,
    one: Option<HashSet<&'a str>>,
    subset: Option<HashSet<&'a str>>,
    superset: Option<HashSet<&'a str>>,
    essential: bool,
}

fn invalid_policy() -> QidError {
    error(
        "metadata_policy_invalid",
        "Invalid metadata policy structure, parameter or operator value",
    )
}

fn supported_operator(name: &str) -> bool {
    matches!(
        name,
        "value" | "add" | "default" | "one_of" | "subset_of" | "superset_of" | "essential"
    )
}

fn string_array(value: &Value) -> Result<Vec<&str>, QidError> {
    value
        .as_array()
        .ok_or_else(invalid_policy)?
        .iter()
        .map(|item| item.as_str().ok_or_else(invalid_policy))
        .collect()
}

fn scope_tokens(scope: &str) -> impl Iterator<Item = &str> {
    scope.split(' ').filter(|s| !s.is_empty())
}

fn parameter_items<'a>(claim: &str, value: &'a Value) -> Result<Vec<&'a str>, QidError> {
    if claim == "scope" {
        Ok(scope_tokens(value.as_str().ok_or_else(invalid_policy)?).collect())
    } else {
        string_array(value)
    }
}

impl<'a> ParameterPolicy<'a> {
    fn merge(
        &mut self,
        entity: &str,
        claim: &str,
        operator: &str,
        operand: &'a Value,
    ) -> Result<(), QidError> {
        let json_array = match (entity, claim) {
            ("openid_relying_party", "redirect_uris" | "grant_types") => true,
            ("openid_relying_party", "scope") | ("openid_provider", "issuer" | "jwks_uri") => false,
            _ => return Err(invalid_policy()),
        };
        // Federation §§6.1.3.1.8 and 6.1.3.1.4: scope is array-typed
        // despite its string encoding, and one_of is scalar-only.
        let array = json_array || claim == "scope";
        match operator {
            "value" | "default" => {
                let valid = if json_array {
                    operand
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
                } else {
                    operand.is_string()
                };
                if operator == "value" {
                    if (!valid && !operand.is_null())
                        || self.value.is_some_and(|previous| previous != operand)
                    {
                        return Err(invalid_policy());
                    }
                    self.value = Some(operand);
                } else if valid {
                    if self.default.is_some_and(|previous| previous != operand) {
                        return Err(invalid_policy());
                    }
                    self.default = Some(operand);
                } else {
                    return Err(invalid_policy());
                }
            }
            "add" if array => {
                let items = string_array(operand)?;
                let add = self.add.get_or_insert_with(Vec::new);
                // Preserve superior-first order; deduplicate with the leaf at application.
                if claim == "scope" {
                    add.extend(items.into_iter().flat_map(scope_tokens));
                } else {
                    add.extend(items);
                }
            }
            "one_of" | "subset_of" if array == (operator == "subset_of") => {
                let mut allowed: HashSet<_> = string_array(operand)?.into_iter().collect();
                let target = if operator == "one_of" {
                    &mut self.one
                } else {
                    &mut self.subset
                };
                if let Some(current) = target {
                    allowed.retain(|item| current.contains(item));
                    if operator == "one_of" && allowed.is_empty() {
                        return Err(invalid_policy());
                    }
                }
                *target = Some(allowed);
            }
            "superset_of" if array => {
                self.superset
                    .get_or_insert_with(HashSet::new)
                    .extend(string_array(operand)?);
            }
            "essential" => self.essential |= operand.as_bool().ok_or_else(invalid_policy)?,
            _ => return Err(invalid_policy()),
        }
        Ok(())
    }

    fn validate(&self, claim: &str) -> Result<(), QidError> {
        if self.value.is_some_and(Value::is_null) && self.essential {
            return Err(invalid_policy());
        }
        if let Some(one) = &self.one {
            if self.add.is_some()
                || self.subset.is_some()
                || self.superset.is_some()
                || self
                    .value
                    .is_some_and(|v| !v.as_str().is_some_and(|s| one.contains(s)))
            {
                return Err(invalid_policy());
            }
        } else {
            let contains_required = |items: &HashSet<&str>| {
                self.add.iter().flatten().all(|s| items.contains(s))
                    && self
                        .superset
                        .as_ref()
                        .is_none_or(|required| required.is_subset(items))
            };
            if self
                .subset
                .as_ref()
                .is_some_and(|allowed| !contains_required(allowed))
            {
                return Err(invalid_policy());
            }
            if let Some(value) = self.value
                && (self.add.is_some()
                    || self.superset.is_some()
                    || (self.subset.is_some() && !value.is_null()))
            {
                let assigned = parameter_items(claim, value)?.into_iter().collect();
                if !contains_required(&assigned)
                    || self
                        .subset
                        .as_ref()
                        .is_some_and(|allowed| !assigned.is_subset(allowed))
                {
                    return Err(invalid_policy());
                }
            }
        }
        Ok(())
    }

    fn apply(
        self,
        parameters: &mut serde_json::Map<String, Value>,
        claim: &str,
    ) -> Result<(), QidError> {
        self.validate(claim)?;
        match self.value {
            Some(Value::Null) => {
                parameters.remove(claim);
            }
            Some(value) => {
                parameters.insert(claim.into(), value.clone());
            }
            None => {}
        }
        if let Some(add) = self.add {
            let mut items = parameters
                .get(claim)
                .map(|v| parameter_items(claim, v))
                .transpose()?
                .unwrap_or_default();
            items.extend(add);
            let mut seen = HashSet::new();
            items.retain(|s| seen.insert(*s));
            parameters.insert(
                claim.into(),
                if claim == "scope" {
                    Value::String(items.join(" "))
                } else {
                    Value::from(items)
                },
            );
        }
        if let Some(default) = self.default {
            parameters.entry(claim).or_insert_with(|| default.clone());
        }
        if let Some(current) = parameters.get_mut(claim) {
            if let Some(one) = self.one
                && !current.as_str().is_some_and(|s| one.contains(s))
            {
                return Err(invalid_policy());
            }
            if let Some(allowed) = self.subset {
                match current {
                    Value::String(scope) if claim == "scope" => {
                        *scope = scope_tokens(scope)
                            .filter(|s| allowed.contains(s))
                            .collect::<Vec<_>>()
                            .join(" ");
                    }
                    Value::Array(items) => {
                        items.retain(|item| item.as_str().is_some_and(|s| allowed.contains(s)))
                    }
                    _ => return Err(invalid_policy()),
                }
            }
            if let Some(required) = self.superset {
                let present = parameter_items(claim, current)?.into_iter().collect();
                if !required.is_subset(&present) {
                    return Err(invalid_policy());
                }
            }
        }
        if self.essential && !parameters.contains_key(claim) {
            return Err(error(
                "metadata_policy_essential_missing",
                &format!("Missing essential metadata parameter {claim}"),
            ));
        }
        Ok(())
    }
}

/// OpenID Federation Final §6.1.4: check critical names chain-wide, but
/// resolve policies only from subordinate statements, most superior first.
fn apply_superior_metadata_policies(
    chain: &[EntityStatement],
) -> Result<FederationMetadata, QidError> {
    for name in chain.iter().flat_map(|s| &s.metadata_policy_crit) {
        if !supported_operator(name) {
            return Err(error(
                "metadata_policy_unknown_operator",
                &format!("Unsupported critical metadata operator {name}"),
            ));
        }
    }
    let subordinates = match chain {
        [_, inner @ .., _] => inner,
        _ => &[],
    };
    let leaf = chain[0].metadata.as_ref();
    let overlay = subordinates.first().and_then(|s| s.metadata.as_ref());
    if overlay.is_none() && subordinates.iter().all(|s| s.metadata_policy.is_none()) {
        return Ok(leaf.cloned().unwrap_or_default());
    }
    let mut metadata = serde_json::to_value(leaf.unwrap_or(&FederationMetadata::default()))
        .map_err(|_| invalid_policy())?;
    // Only the immediate superior describes this subject. Preserve omitted
    // parameters when applying its overlay, including explicit empty arrays.
    if let Some(overlay) = overlay {
        let overlay = serde_json::to_value(overlay).map_err(|_| invalid_policy())?;
        for (entity, fields) in overlay.as_object().ok_or_else(invalid_policy)? {
            for (claim, value) in fields.as_object().ok_or_else(invalid_policy)? {
                metadata[entity][claim] = value.clone();
            }
        }
    }
    let mut resolved = std::collections::BTreeMap::new();
    for policy in subordinates
        .iter()
        .rev()
        .filter_map(|s| s.metadata_policy.as_ref())
    {
        for (entity, claims) in policy.as_object().ok_or_else(invalid_policy)? {
            for (claim, operators) in claims.as_object().ok_or_else(invalid_policy)? {
                for (operator, operand) in operators.as_object().ok_or_else(invalid_policy)? {
                    if metadata.get(entity).is_some() && supported_operator(operator) {
                        resolved
                            .entry((entity, claim))
                            .or_insert_with(ParameterPolicy::default)
                            .merge(entity, claim, operator, operand)?;
                    }
                }
            }
        }
    }
    for ((entity, claim), policy) in resolved {
        policy.apply(
            metadata[entity]
                .as_object_mut()
                .ok_or_else(invalid_policy)?,
            claim,
        )?;
    }
    serde_json::from_value(metadata).map_err(|_| invalid_policy())
}

pub fn apply_metadata_policy(
    metadata: &OpenIdRelyingPartyMetadata,
    allowed_redirect_hosts: &[String],
) -> Result<OpenIdRelyingPartyMetadata, QidError> {
    let allowed: HashSet<String> = allowed_redirect_hosts
        .iter()
        .map(|host| host.to_ascii_lowercase())
        .collect();
    for redirect_uri in metadata.redirect_uris.iter().flatten() {
        let parsed = match qid_core::oauth::validate_redirect_uri_url(redirect_uri) {
            Ok(parsed) => parsed,
            Err(reason) => {
                let code = match reason {
                    qid_core::oauth::RedirectUriError::InsecureScheme => {
                        "redirect_uri_scheme_not_allowed"
                    }
                    _ => "invalid_redirect_uri",
                };
                return Err(error(
                    code,
                    &format!("redirect_uri {redirect_uri} rejected: {reason:?}"),
                ));
            }
        };
        if !allowed.is_empty() {
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            if !allowed.contains(&host) {
                return Err(error(
                    "redirect_host_not_allowed",
                    "Relying party redirect URI host is not allowed by metadata policy",
                ));
            }
        }
    }

    let mut filtered = metadata.clone();
    if let Some(grants) = &mut filtered.grant_types {
        grants.retain(|grant| grant != "implicit" && grant != "password");
    }
    Ok(filtered)
}

fn error(code: &str, message: &str) -> QidError {
    coded_error(code, message)
}

pub fn federation_error_code(error: &QidError) -> &str {
    coded_error_parts(error).0
}

pub fn federation_error_description(error: &QidError) -> &str {
    coded_error_parts(error).1
}

pub(crate) fn coded_error(code: &str, message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: format!("{}: {}", code, message.into()),
    }
}

fn coded_error_parts(error: &QidError) -> (&str, &str) {
    let QidError::BadRequest { message } = error else {
        return ("server_error", "Internal server error");
    };
    message
        .split_once(": ")
        .unwrap_or(("bad_request", message.as_str()))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_support;
