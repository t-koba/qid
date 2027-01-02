//! OAuth 2.0 token issuance helpers.

use base64::Engine;
use qid_core::{
    error::{QidError, QidResult},
    models::{AccessToken, AuthorizationCode, TokenFamily, TokenFormat, User},
    state::SharedState,
};
use qid_crypto::{Audience, JwtClaims, TokenPair};
use qid_storage::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use super::token_ttl;

#[derive(Clone, Copy, Debug, Default)]
pub struct TokenIssueClaims<'a> {
    pub audience: Option<&'a [String]>,
    pub resource: Option<&'a [String]>,
    pub authorization_details: Option<&'a serde_json::Value>,
    pub cnf: Option<&'a serde_json::Value>,
    pub auth_time: Option<u64>,
    pub acr: Option<&'a str>,
    pub amr: Option<&'a [String]>,
    pub nonce: Option<&'a str>,
    pub act: Option<&'a serde_json::Value>,
    /// Authorization code issued alongside the id_token in hybrid/code flow.
    /// When present, the id_token receives a `c_hash` claim per OIDC Core §3.3.2.11.
    pub authorization_code: Option<&'a str>,
    /// Access token issued alongside the id_token. When present, the id_token
    /// receives an `at_hash` claim per OIDC Core §3.1.3.7 / §3.3.2.11.
    pub access_token: Option<&'a str>,
    /// Optional upper bound for standalone access-token issuance.
    pub access_expires_at: Option<u64>,
    /// Originating browser session, when the issuance was authorized in one.
    /// Persisted with the family; refresh fails closed once it ends.
    pub session_id: Option<&'a str>,
    /// Projected `verified_claims` envelope for the ID Token only. Never
    /// copied into access tokens, refresh tokens, or the stored family.
    pub verified_claims: Option<&'a serde_json::Value>,
}

/// Stored expiries are `i64` epoch seconds (bound as `i64` in SQL): fail
/// closed before storage when `now + ttl_seconds` leaves the signed range.
/// Saturating would persist a wrong expiry and wrapping would store a past
/// one, so issuance returns an error instead.
pub(crate) fn checked_token_expiry(now: u64, ttl_seconds: u64, what: &str) -> QidResult<u64> {
    now.checked_add(ttl_seconds)
        .filter(|expiry| i64::try_from(*expiry).is_ok())
        .ok_or_else(|| QidError::Internal {
            message: format!("{what} expiry is out of range"),
        })
}

/// Capped expiry for tokens bound by a family deadline (RFC 10017 rotation):
/// compute the uncapped `now + ttl` with saturating arithmetic, apply the
/// family cap, then fail closed only when the capped result leaves the
/// signed `i64` range. Capping first lets a near family deadline rescue an
/// otherwise unrepresentable TTL instead of rejecting issuance outright.
pub(crate) fn checked_capped_token_expiry(
    now: u64,
    ttl_seconds: u64,
    cap: u64,
    what: &str,
) -> QidResult<u64> {
    let capped = now.saturating_add(ttl_seconds).min(cap);
    i64::try_from(capped)
        .map(|_| capped)
        .map_err(|_| QidError::Internal {
            message: format!("{what} expiry is out of range"),
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "token pair issuance keeps protocol context explicit at call sites"
)]
pub async fn issue_token_pair<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    client_registration_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    userinfo_verified_claims: Option<qid_core::models::VerifiedClaimsSelector>,
) -> QidResult<TokenPair> {
    issue_token_pair_inner(
        state,
        issuer,
        user,
        client_id,
        realm_id,
        client_registration_id,
        scopes,
        claims,
        pairwise_subject,
        userinfo_verified_claims,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "code-bound token pair issuance keeps protocol context explicit at call sites"
)]
pub(crate) async fn issue_token_pair_bound_to_code<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    client_registration_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    userinfo_verified_claims: Option<qid_core::models::VerifiedClaimsSelector>,
    source_code: &AuthorizationCode,
) -> QidResult<TokenPair> {
    issue_token_pair_inner(
        state,
        issuer,
        user,
        client_id,
        realm_id,
        client_registration_id,
        scopes,
        claims,
        pairwise_subject,
        userinfo_verified_claims,
        Some(source_code),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "token pair persistence needs the optional source code for one atomic bind"
)]
async fn issue_token_pair_inner<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    client_registration_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    userinfo_verified_claims: Option<qid_core::models::VerifiedClaimsSelector>,
    source_code: Option<&AuthorizationCode>,
) -> QidResult<TokenPair> {
    let now = qid_core::util::now_seconds();
    let access_jti = generate_jti();
    let refresh_jti = generate_jti();
    let family_id = generate_jti();
    // RFC 10017 section 6.3.2.3: the family carries its initial refresh
    // expiration; later TTL changes must not extend existing grants.
    let ttl = token_ttl(state, realm_id);
    let refresh_expires_at =
        checked_token_expiry(now, ttl.refresh_token_ttl_seconds, "refresh token")?;
    let access_expires_at = checked_capped_token_expiry(
        now,
        ttl.access_token_ttl_seconds,
        refresh_expires_at,
        "access token",
    )?;

    let family = TokenFamily {
        userinfo_verified_claims,
        id: family_id.clone(),
        user_id: user.id.clone(),
        client_id: client_id.to_string(),
        client_registration_id: Some(client_registration_id.to_string()),
        realm_id: realm_id.to_string(),
        current_refresh_hash: qid_core::util::sha256_base64url(&refresh_jti),
        scopes: scopes.to_vec(),
        auth_time: claims.auth_time,
        acr: claims.acr.map(ToOwned::to_owned),
        amr: token_amr(claims),
        audience: token_audience(client_id, claims),
        resource: token_resource(claims),
        authorization_details: claims.authorization_details.cloned(),
        sender_constraint: claims.cnf.cloned(),
        issued_at: now,
        refresh_expires_at,
        session_id: claims.session_id.map(ToOwned::to_owned),
        pairwise_subject: pairwise_subject.map(ToOwned::to_owned),
        revoked: false,
    };

    let access_token = AccessToken {
        jti: access_jti.clone(),
        family_id: Some(family_id),
        user_id: user.id.clone(),
        client_id: client_id.to_string(),
        client_registration_id: family.client_registration_id.clone(),
        realm_id: realm_id.to_string(),
        pairwise_subject: pairwise_subject.map(ToOwned::to_owned),
        scopes: scopes.to_vec(),
        audience: token_audience(client_id, claims),
        resource: token_resource(claims),
        authorization_details: claims.authorization_details.cloned(),
        cnf: claims.cnf.cloned(),
        auth_time: claims.auth_time,
        acr: claims.acr.map(ToOwned::to_owned),
        amr: token_amr(claims),
        nonce: claims.nonce.map(ToOwned::to_owned),
        sender_constraint: claims.cnf.cloned(),
        token_format: ttl.access_token_format,
        expires_at: access_expires_at,
        revoked: false,
        issued_at: now,
    };

    let access = format_access_token(state, issuer, &access_token, claims)?;
    let refresh = sign_refresh_token(
        state,
        issuer,
        &refresh_jti,
        &family,
        now,
        refresh_expires_at,
    )?;

    if let Some(code) = source_code {
        state
            .repo
            .create_token_family_for_authorization_code(code, &family, &access_token)
            .await?;
    } else {
        state
            .repo
            .create_token_family(&family, Some(&access_token))
            .await?;
    }

    // Carry the absolute expiries actually signed; response builders
    // derive the draft durations sampled at response generation.
    Ok(TokenPair {
        access_token: access,
        refresh_token: refresh,
        access_jti,
        refresh_jti,
        access_expires_at,
        refresh_token_expires_at: refresh_expires_at,
        authorization_expires_at: refresh_expires_at,
    })
}

impl super::TokenResponse {
    // Sample once after storage and signing for all response lifetimes.
    pub(super) fn from_pair(
        pair: TokenPair,
        cnf: Option<&serde_json::Value>,
        id_token: Option<String>,
        scopes: &[String],
        now: u64,
    ) -> Self {
        let (timeout, authorization) = qid_crypto::jwt::refresh_expiration_values(
            now,
            pair.refresh_token_expires_at,
            pair.authorization_expires_at,
        );
        Self {
            access_token: pair.access_token,
            token_type: access_token_type_for_cnf(cnf).into(),
            expires_in: pair.access_expires_at.saturating_sub(now),
            refresh_token: Some(pair.refresh_token),
            refresh_token_timeout: Some(timeout),
            authorization_expires_in: Some(authorization),
            id_token,
            scope: Some(scopes.join(" ")),
            issued_token_type: None,
        }
    }
}

pub fn generate_jti() -> String {
    format!("oat_{}", ulid::Ulid::new())
}

pub fn sign_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    token: &AccessToken,
    claims: TokenIssueClaims<'_>,
) -> QidResult<String> {
    let client_id = &token.client_id;
    let token_type = access_token_type_for_cnf(claims.cnf);
    let mut extra = HashMap::new();
    extra.insert(
        "scope".to_string(),
        serde_json::Value::String(token.scopes.join(" ")),
    );
    extra.insert(
        "client_id".to_string(),
        serde_json::Value::String(client_id.to_string()),
    );
    extra.insert(
        "token_type".to_string(),
        serde_json::Value::String(token_type.to_string()),
    );
    if let Some(details) = claims.authorization_details {
        extra.insert("authorization_details".to_string(), details.clone());
    }
    if let Some(resource) = claims.resource.filter(|value| !value.is_empty()) {
        extra.insert("resource".to_string(), serde_json::json!(resource));
    }
    if let Some(auth_time) = claims.auth_time {
        extra.insert("auth_time".to_string(), serde_json::json!(auth_time));
    }
    if let Some(acr) = claims.acr {
        extra.insert(
            "acr".to_string(),
            serde_json::Value::String(acr.to_string()),
        );
    }
    if let Some(amr) = claims.amr.filter(|value| !value.is_empty()) {
        extra.insert("amr".to_string(), serde_json::json!(amr));
    }
    if let Some(nonce) = claims.nonce {
        extra.insert(
            "nonce".to_string(),
            serde_json::Value::String(nonce.to_string()),
        );
    }
    if let Some(cnf) = claims.cnf {
        extra.insert("cnf".to_string(), cnf.clone());
    }
    if let Some(act) = claims.act {
        extra.insert("act".to_string(), act.clone());
    }

    // Sign every resolved audience: array form when several, so each named
    // resource server can validate the token locally. Empty resolves to the
    // client itself, matching the stored audience fallback.
    let audiences = token_audience(client_id, claims);
    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: Some(token.user_id.clone()),
        aud: Audience::from_values(audiences),
        exp: Some(token.expires_at as usize),
        nbf: Some(token.issued_at as usize),
        iat: Some(token.issued_at as usize),
        jti: Some(token.jti.clone()),
        extra,
    };

    state
        .signer
        .sign_with_typ(&claims, "at+jwt")
        .map_err(|e| QidError::Crypto {
            message: format!("failed to sign access token: {e}"),
        })
}

pub fn access_token_type_for_cnf(cnf: Option<&serde_json::Value>) -> &'static str {
    if cnf.and_then(|value| value.get("jkt")).is_some() {
        "DPoP"
    } else {
        "Bearer"
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "access-token issuance keeps protocol context explicit at call sites"
)]
/// Return the encoded token and its absolute expiry in Unix seconds.
pub async fn issue_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    client_registration_id: Option<&str>,
) -> QidResult<(String, u64)> {
    issue_access_token_inner(
        state,
        issuer,
        user,
        client_id,
        realm_id,
        scopes,
        claims,
        pairwise_subject,
        client_registration_id,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "code-bound access-token issuance keeps protocol context explicit at call sites"
)]
pub(crate) async fn issue_access_token_bound_to_code<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    client_registration_id: Option<&str>,
    source_code: &AuthorizationCode,
) -> QidResult<(String, u64)> {
    issue_access_token_inner(
        state,
        issuer,
        user,
        client_id,
        realm_id,
        scopes,
        claims,
        pairwise_subject,
        client_registration_id,
        Some(source_code),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "token persistence needs the optional source code for one atomic bind"
)]
async fn issue_access_token_inner<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
    client_registration_id: Option<&str>,
    source_code: Option<&AuthorizationCode>,
) -> QidResult<(String, u64)> {
    let now = qid_core::util::now_seconds();
    let access_jti = generate_jti();
    let ttl = token_ttl(state, realm_id);
    let expires_at = match claims.access_expires_at {
        Some(cap) => {
            checked_capped_token_expiry(now, ttl.access_token_ttl_seconds, cap, "access token")?
        }
        None => checked_token_expiry(now, ttl.access_token_ttl_seconds, "access token")?,
    };

    let access_token = AccessToken {
        jti: access_jti,
        family_id: None,
        user_id: user.id.clone(),
        client_id: client_id.to_string(),
        client_registration_id: client_registration_id.map(str::to_owned),
        realm_id: realm_id.to_string(),
        pairwise_subject: pairwise_subject.map(ToOwned::to_owned),
        scopes: scopes.to_vec(),
        audience: token_audience(client_id, claims),
        resource: token_resource(claims),
        authorization_details: claims.authorization_details.cloned(),
        cnf: claims.cnf.cloned(),
        auth_time: claims.auth_time.or(Some(now)),
        acr: claims.acr.map(ToOwned::to_owned),
        amr: token_amr(claims),
        nonce: claims.nonce.map(ToOwned::to_owned),
        sender_constraint: claims.cnf.cloned(),
        token_format: ttl.access_token_format,
        expires_at,
        revoked: false,
        issued_at: now,
    };

    let access = format_access_token(state, issuer, &access_token, claims)?;
    if let Some(code) = source_code {
        state
            .repo
            .create_access_token_for_authorization_code(code, &access_token)
            .await?;
    } else {
        state.repo.create_access_token(&access_token).await?;
    }
    Ok((access, expires_at))
}

pub fn format_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    token: &AccessToken,
    claims: TokenIssueClaims<'_>,
) -> QidResult<String> {
    match token.token_format {
        TokenFormat::Jwt => sign_access_token(state, issuer, token, claims),
        TokenFormat::Opaque => Ok(encode_opaque_access_token(&token.jti)),
    }
}

pub fn encode_opaque_access_token(jti: &str) -> String {
    format!("oat_{jti}")
}

pub fn decode_opaque_access_token(token: &str) -> Option<&str> {
    token.strip_prefix("oat_")
}

pub fn sign_refresh_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    jti: &str,
    family: &TokenFamily,
    now: u64,
    expires_at: u64,
) -> QidResult<String> {
    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: Some(family.user_id.clone()),
        aud: Some(Audience::single(family.client_id.clone())),
        exp: Some(expires_at as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(jti.to_string()),
        extra: HashMap::from([(
            "family_id".into(),
            serde_json::Value::String(family.id.clone()),
        )]),
    };

    state.signer.sign(&claims).map_err(|e| QidError::Crypto {
        message: format!("failed to sign refresh token: {e}"),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "ID token issuance keeps protocol context explicit at call sites"
)]
pub fn issue_id_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    client_id: &str,
    realm_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    sub_override: Option<&str>,
) -> QidResult<String> {
    let now = qid_core::util::now_seconds();
    let mut extra = HashMap::new();
    if scopes.contains(&"email".to_string())
        && let Some(ref email) = user.email
    {
        extra.insert(
            "email".to_string(),
            serde_json::Value::String(email.clone()),
        );
    }
    if let Some(nonce) = claims.nonce {
        extra.insert(
            "nonce".to_string(),
            serde_json::Value::String(nonce.to_string()),
        );
    }
    if let Some(auth_time) = claims.auth_time {
        extra.insert("auth_time".to_string(), serde_json::json!(auth_time));
    }
    if let Some(acr) = claims.acr {
        extra.insert(
            "acr".to_string(),
            serde_json::Value::String(acr.to_string()),
        );
    }
    if let Some(amr) = claims.amr.filter(|value| !value.is_empty()) {
        extra.insert("amr".to_string(), serde_json::json!(amr));
    }
    if let Some(access) = claims.access_token {
        let at_hash = left_most_128_hash_base64url(access.as_bytes());
        extra.insert("at_hash".to_string(), serde_json::Value::String(at_hash));
    }
    if let Some(code) = claims.authorization_code {
        let c_hash = left_most_128_hash_base64url(code.as_bytes());
        extra.insert("c_hash".to_string(), serde_json::Value::String(c_hash));
    }
    if let Some(envelope) = claims.verified_claims {
        extra.insert("verified_claims".to_string(), envelope.clone());
    }

    let sub = sub_override.unwrap_or(&user.id);
    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: Some(sub.to_string()),
        aud: Some(Audience::single(client_id.to_string())),
        exp: Some(checked_token_expiry(
            now,
            token_ttl(state, realm_id).id_token_ttl_seconds,
            "id token",
        )? as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(generate_jti()),
        extra,
    };

    state.signer.sign(&claims).map_err(|e| QidError::Crypto {
        message: format!("failed to sign id token: {e}"),
    })
}

/// OIDC Core §3.1.3.7 / §3.3.2.11: `at_hash` and `c_hash` are the left-most
/// 128 bits of the SHA-256 digest of the ASCII bytes of the access token or
/// authorization code, base64url-encoded without padding.
fn left_most_128_hash_base64url(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
}

fn token_audience(client_id: &str, claims: TokenIssueClaims<'_>) -> Vec<String> {
    claims
        .audience
        .filter(|value| !value.is_empty())
        .map(|value| value.to_vec())
        .unwrap_or_else(|| vec![client_id.to_string()])
}

fn token_resource(claims: TokenIssueClaims<'_>) -> Vec<String> {
    claims
        .resource
        .filter(|value| !value.is_empty())
        .map(|value| value.to_vec())
        .unwrap_or_default()
}

fn token_amr(claims: TokenIssueClaims<'_>) -> Vec<String> {
    claims
        .amr
        .filter(|value| !value.is_empty())
        .map(|value| value.to_vec())
        .unwrap_or_default()
}

/// ID Token and UserInfo both narrow the stored selector under current policy.
/// Missing evidence or a failed lookup omits only the optional claim.
pub async fn release_verified_claims<R: Repository>(
    state: &SharedState<R>,
    client: &qid_core::models::Client,
    user_id: &str,
    selector: Option<&qid_core::models::VerifiedClaimsSelector>,
    policy: Option<&qid_core::config::AttestationPolicy>,
    now: u64,
) -> Option<serde_json::Value> {
    use qid_core::identity_assurance::{Release, release, select};
    let policy = policy?;
    let narrowed = select(selector?.0.clone(), policy)?;
    let realm = qid_core::tenant::RealmId::from(client.realm_id.as_str());
    let snapshot = state
        .repo
        .current_ciam_attestation(&realm, user_id, now)
        .await
        .ok()??;
    let grants = state
        .repo
        .list_ciam_consent_grants(&realm, user_id, Some(&client.client_id))
        .await
        .ok()?;
    release(
        &serde_json::Value::Object(narrowed.0),
        Some(&snapshot),
        &Release {
            realm_id: &client.realm_id,
            user_id,
            client_id: &client.client_id,
            client_registration_id: &client.id,
            allowed_frameworks: &policy
                .allowed_frameworks
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            allowed_claims: &policy
                .allowed_claims
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            grants: &grants,
            now_epoch_seconds: now,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::checked_capped_token_expiry;

    #[test]
    fn capped_expiry_prefers_family_deadline_over_unrepresentable_ttl() {
        // Access TTL `i64::MAX` overflows the signed range from any nonzero
        // `now`, but the near family deadline caps it first.
        let now = 1_700_000_000u64;
        let deadline = now + 3_600;
        assert_eq!(
            checked_capped_token_expiry(now, i64::MAX as u64, deadline, "access token")
                .expect("family cap rescues unrepresentable TTL"),
            deadline
        );
    }

    #[test]
    fn capped_expiry_still_fails_closed_beyond_i64_max() {
        // A cap beyond `i64::MAX` cannot be stored as an `i64` epoch.
        let capped = i64::MAX as u64 + 1;
        let err = checked_capped_token_expiry(0, u64::MAX, capped, "access token")
            .expect_err("capped result beyond i64::MAX must fail closed");
        assert!(
            err.to_string()
                .contains("access token expiry is out of range"),
            "{err:?}"
        );
    }
}
