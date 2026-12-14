//! OpenID Federation surface.
#![forbid(unsafe_code)]

use qid_core::{QidError, jwt::JwtClaims};
use serde::{Deserialize, Serialize};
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
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustMark {
    pub id: String,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationMetadata {
    #[serde(default)]
    pub openid_provider: Option<OpenIdProviderMetadata>,
    #[serde(default)]
    pub openid_relying_party: Option<OpenIdRelyingPartyMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdProviderMetadata {
    pub issuer: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdRelyingPartyMetadata {
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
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
}

pub fn sign_entity_statement(
    signer: &dyn qid_core::jwt::Signer,
    statement: &EntityStatement,
) -> Result<String, QidError> {
    signer
        .sign_with_typ(&entity_statement_claims(statement)?, "entity-statement+jwt")
        .map_err(|err| jwt_error("entity_statement_sign_failed", format!("{err}")))
}

/// Validate a signed trust chain, verifying every entity statement with the
/// keys its superior bound in a signed statement.
///
/// Trust flows top-down from the configured [`TrustAnchor`]: the anchor's
/// `jwks` is the explicit trust basis verifying the anchor's self-issued
/// statement, and each verified superior statement's `jwks` claim carries
/// the keys used to verify the statement issued by that subordinate. No
/// caller-supplied issuer keys are consulted, so an unbound key can never
/// substitute for a superior's binding.
///
/// Each token is first strict-decoded unverified (routing only, never
/// trusted) and then verified under the same asymmetric-JWKS rules as
/// inbound broker tokens: only RS256/RS384/RS512, ES256/ES384 and EdDSA
/// are accepted, HMAC algorithms are rejected fail-closed, `kid` is
/// required in the header and matched against the superior-bound JWKS, the
/// JWKS must contain a `keys` array, and a `typ` header is rejected unless
/// it is `entity-statement+jwt`. `jsonwebtoken`'s own `exp`/`aud`
/// enforcement stays disabled because [`validate_trust_chain`] applies the
/// `iat`/`exp` window against the injected `now_epoch_seconds`.
pub fn validate_signed_trust_chain(
    subject: &str,
    signed_chain: &[String],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
) -> Result<TrustChainValidation, QidError> {
    if signed_chain.is_empty() {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    }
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
    // `verified` holds the verified parent chain in root-first order.
    let root_index = unverified.len() - 1;
    let mut verified = Vec::with_capacity(unverified.len());
    verified
        .push(verify_with_jwks(&signed_chain[root_index], anchor_jwks).map_err(wrap_signed_error)?);
    for index in (0..root_index).rev() {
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
    verified.reverse();
    validate_trust_chain(subject, &verified, anchors, now_epoch_seconds)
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
    let payload_part = token.split('.').nth(1).unwrap_or_default();
    let routing_claims = qid_core::jwt::decode_jwt_json_part(payload_part)
        .map_err(|err| jwt_error("entity_statement_payload_decode_failed", format!("{err}")))?;
    let header = decode_header(token)
        .map_err(|err| jwt_error("entity_statement_header_decode_failed", format!("{err}")))?;

    let statement = entity_statement_from_verified_json(&routing_claims)?;
    Ok((header.alg, header.typ, header.kid, statement))
}

/// Verify one token against a superior-bound JWKS.
///
/// Keeps the broker verification rules: a `typ` header is rejected unless
/// it is `entity-statement+jwt`, HMAC algorithms are rejected fail-closed,
/// `kid` is required in the header and matched against the JWKS, the JWKS
/// must contain a `keys` array, and `jsonwebtoken`'s own `exp`/`nbf`/`aud`
/// enforcement stays disabled because [`validate_trust_chain`] applies the
/// `iat`/`exp` window against the injected clock.
fn verify_with_jwks(token: &str, jwks: &serde_json::Value) -> Result<EntityStatement, QidError> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};

    let (alg, typ, kid, _) = decode_unverified(token)?;
    if typ
        .as_deref()
        .is_some_and(|typ| typ != "entity-statement+jwt")
    {
        return Err(jwt_error(
            "entity_statement_unexpected_typ",
            format!("Unexpected entity statement typ {typ:?}"),
        ));
    }

    // RFC 8725 section 3.1: pin verification to asymmetric JWKS algs so a
    // crafted header can never reroute verification to an HMAC secret.
    if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        return Err(jwt_error(
            "symmetric_alg_not_allowed",
            "Entity statements must use asymmetric JWKS algs; HMAC algs are rejected",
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
            // Parse the superior-bound JWKS tolerantly per RFC 7517 robustness:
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
            return Err(jwt_error(
                "unsupported_algorithm",
                format!("Unsupported entity statement algorithm: {other:?}"),
            ));
        }
    };

    let mut validation = Validation::new(alg);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims = HashSet::new();
    let verified = decode::<serde_json::Value>(token, &key, &validation)
        .map_err(|err| jwt_error("entity_statement_verification_failed", format!("{err}")))?;

    entity_statement_from_verified_json(&verified.claims)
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

    Ok(EntityStatement {
        iss,
        sub,
        iat,
        exp,
        authority_hints,
        metadata,
        trust_marks,
        jwks,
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

const MAX_TRUST_CHAIN_DEPTH: usize = 5;

pub fn validate_trust_chain(
    subject: &str,
    chain: &[EntityStatement],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
) -> Result<TrustChainValidation, QidError> {
    if chain.is_empty() {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    }
    if chain.len() > MAX_TRUST_CHAIN_DEPTH {
        return Err(error(
            "trust_chain_too_deep",
            &format!(
                "Trust chain depth {} exceeds maximum of {MAX_TRUST_CHAIN_DEPTH}",
                chain.len()
            ),
        ));
    }
    let leaf = &chain[0];
    if leaf.sub != subject {
        return Err(error(
            "subject_mismatch",
            "Leaf entity statement subject does not match requested subject",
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
        if !child.authority_hints.is_empty() && !child.authority_hints.contains(&parent.sub) {
            return Err(error(
                "missing_authority_hint",
                "Authority hint does not name the next authority",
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
        .flat_map(|statement| statement.trust_marks.iter().map(|mark| mark.id.clone()))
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

    let effective_openid_relying_party = leaf
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.openid_relying_party.as_ref())
        .map(|rp| apply_metadata_policy(rp, &anchor.allowed_redirect_hosts))
        .transpose()?;
    let automatic_client_trust = effective_openid_relying_party
        .as_ref()
        .map(|rp| {
            !rp.redirect_uris.is_empty()
                && !rp
                    .grant_types
                    .iter()
                    .any(|grant| grant == "implicit" || grant == "password")
        })
        .unwrap_or(false);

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

fn validate_trust_mark_issuers(
    chain: &[EntityStatement],
    anchor: &TrustAnchor,
) -> Result<(), QidError> {
    let mut trusted_issuers = HashSet::from([anchor.entity_id.as_str()]);
    for issuer in &anchor.trusted_trust_mark_issuers {
        trusted_issuers.insert(issuer.as_str());
    }
    for statement in chain {
        trusted_issuers.insert(statement.sub.as_str());
    }
    for mark in chain
        .iter()
        .flat_map(|statement| statement.trust_marks.iter())
    {
        if !trusted_issuers.contains(mark.issuer.as_str()) {
            return Err(error(
                "untrusted_trust_mark_issuer",
                "Trust mark issuer is not trusted by the selected anchor",
            ));
        }
    }
    Ok(())
}

pub fn apply_metadata_policy(
    metadata: &OpenIdRelyingPartyMetadata,
    allowed_redirect_hosts: &[String],
) -> Result<OpenIdRelyingPartyMetadata, QidError> {
    let allowed: HashSet<String> = allowed_redirect_hosts
        .iter()
        .map(|host| host.to_ascii_lowercase())
        .collect();
    let mut redirect_uris = Vec::new();
    for redirect_uri in &metadata.redirect_uris {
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
        redirect_uris.push(redirect_uri.clone());
    }

    let mut grant_types = metadata.grant_types.clone();
    grant_types.retain(|grant| grant != "implicit" && grant != "password");
    Ok(OpenIdRelyingPartyMetadata {
        redirect_uris,
        grant_types,
    })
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
