//! JWT claims and signer abstraction.

use crate::error::{QidError, QidResult};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
pub use jsonwebtoken::TokenData;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// A compact JWT's base64url JSON part could not be decoded.
#[derive(Debug, Error)]
pub enum JwtJsonError {
    /// The part is not unpadded base64url.
    #[error("invalid base64url encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    /// The decoded part is not JSON, or has duplicate object member names.
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl JwtJsonError {
    /// Render the failure with the caller's existing wording for each stage.
    pub fn into_message(
        self,
        encoding_label: impl std::fmt::Display,
        json_label: impl std::fmt::Display,
    ) -> String {
        match self {
            Self::Base64(error) => format!("{encoding_label}: {error}"),
            Self::Json(error) => format!("{json_label}: {error}"),
        }
    }
}

/// A token does not follow the compact JWT serialization.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum JwtFormatError {
    /// The token contains a byte outside the compact serialization alphabet:
    /// only ASCII letters, digits, '-' and '_' may appear between dots.
    #[error("invalid JWT format: non-base64url character")]
    NonBase64Url,
    /// The token does not have exactly three dot-separated segments.
    #[error("invalid JWT format: expected 3 dot-separated segments")]
    SegmentCount,
}

/// Split a compact JWT into its header, payload and signature segments.
///
/// The compact serialization is dot-concatenated base64url: only ASCII
/// letters, digits, '-' and '_' between dots. Braces, quotes, whitespace or
/// padding would mean someone is handing a JSON serialization or a padded
/// encoding where a compact JWT is expected, so they are rejected before any
/// segment is interpreted.
pub fn split_compact_jwt(token: &str) -> Result<[&str; 3], JwtFormatError> {
    let mut parts = token.split('.');
    let header = parts.next().unwrap_or_default();
    let payload = parts.next().ok_or(JwtFormatError::SegmentCount)?;
    let signature = parts.next().ok_or(JwtFormatError::SegmentCount)?;
    if parts.next().is_some() {
        return Err(JwtFormatError::SegmentCount);
    }
    if [header, payload, signature].iter().any(|part| {
        !part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return Err(JwtFormatError::NonBase64Url);
    }
    Ok([header, payload, signature])
}

/// Decode one base64url JSON part of a compact JWT.
///
/// Duplicate object member names are rejected at any depth: plain
/// `serde_json::Value` keeps only the last one, so two readers of the same
/// token could otherwise see different values for the same name.
pub fn decode_jwt_json_part(part: &str) -> Result<serde_json::Value, JwtJsonError> {
    let bytes = URL_SAFE_NO_PAD.decode(part.as_bytes())?;
    Ok(crate::web::parse_strict_json_value(&bytes)?)
}

/// A compact JWT's header or payload could not be decoded.
#[derive(Debug, Error)]
pub enum JwtDecodeError {
    /// The compact serialization itself is malformed.
    #[error(transparent)]
    Format(#[from] JwtFormatError),
    /// The header is not base64url-encoded JSON.
    #[error("invalid JWT header: {0}")]
    Header(#[source] JwtJsonError),
    /// The payload is not base64url-encoded JSON.
    #[error("invalid JWT payload: {0}")]
    Payload(#[source] JwtJsonError),
}

/// Split a compact JWT and strict-decode its header and payload JSON without
/// verifying the signature.
///
/// Duplicate object member names are rejected at any depth in both parts, and
/// format, header and payload failures stay distinct so each caller can map
/// them to its own error contract.
pub fn decode_jwt_unverified(
    token: &str,
) -> Result<(serde_json::Value, serde_json::Value), JwtDecodeError> {
    let [header, payload, _signature] = split_compact_jwt(token)?;
    let header = decode_jwt_json_part(header).map_err(JwtDecodeError::Header)?;
    let payload = decode_jwt_json_part(payload).map_err(JwtDecodeError::Payload)?;
    Ok((header, payload))
}

/// Split a compact JWT into its header and payload JSON without verifying
/// the signature.
///
/// A token that is not three dot-separated segments is rejected as
/// unauthorized, as is a part that is not base64url-encoded JSON. Callers
/// must verify the signature and every claim before trusting either value.
pub fn parse_jwt_unverified(token: &str) -> QidResult<(serde_json::Value, serde_json::Value)> {
    decode_jwt_unverified(token).map_err(|error| QidError::Unauthorized {
        message: match error {
            JwtDecodeError::Format(_) => "invalid JWT format".to_string(),
            JwtDecodeError::Header(error) => {
                error.into_message("invalid JWT header encoding", "invalid JWT header")
            }
            JwtDecodeError::Payload(error) => {
                error.into_message("invalid JWT payload encoding", "invalid JWT payload")
            }
        },
    })
}

/// Pre-check a compact JWT's header before a decoder such as
/// `jsonwebtoken::decode_header` interprets it.
///
/// Those decoders accept duplicate members; a token that has them must fail
/// before any decoder can select one of the competing values.
pub fn check_jwt_header(token: &str) -> Result<(), JwtJsonError> {
    let header = token.split('.').next().unwrap_or_default();
    decode_jwt_json_part(header).map(|_| ())
}

/// JWT audience in either compact form: a single string for one audience
/// (RFC 7519 §4.1.3 `StringOrURI`), or an array for several. Array form is
/// required whenever a token names more than one audience — truncating to the
/// first would leave the other resource servers unable to validate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    /// A single audience value.
    pub fn single(value: impl Into<String>) -> Self {
        Audience::Single(value.into())
    }

    /// Build from resolved audiences: empty omits the claim, one stays a
    /// string, several serialize as an array.
    pub fn from_values(values: Vec<String>) -> Option<Self> {
        match values.len() {
            0 => None,
            1 => Some(Audience::Single(
                values.into_iter().next().unwrap_or_default(),
            )),
            _ => Some(Audience::Multiple(values)),
        }
    }

    /// Whether `audience` is among the named audiences.
    pub fn contains(&self, audience: &str) -> bool {
        match self {
            Audience::Single(value) => value == audience,
            Audience::Multiple(values) => values.iter().any(|value| value == audience),
        }
    }

    /// The first (primary) audience, if any.
    pub fn primary(&self) -> Option<&str> {
        match self {
            Audience::Single(value) => Some(value),
            Audience::Multiple(values) => values.first().map(String::as_str),
        }
    }

    /// Consume an audience claim into its primary value. Struct literals that
    /// move the claim alongside sibling fields use this instead of borrowing
    /// the whole claims value.
    pub fn primary_string(aud: Option<Self>) -> Option<String> {
        aud.and_then(|aud| aud.primary().map(str::to_string))
    }
}

/// Claims used for qid-issued JWTs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl JwtClaims {
    /// All audiences named by the token, empty when absent.
    pub fn audiences(&self) -> Vec<&str> {
        match &self.aud {
            None => Vec::new(),
            Some(Audience::Single(value)) => vec![value],
            Some(Audience::Multiple(values)) => values.iter().map(String::as_str).collect(),
        }
    }

    /// Whether `audience` is among the token audiences.
    pub fn aud_contains(&self, audience: &str) -> bool {
        self.aud.as_ref().is_some_and(|aud| aud.contains(audience))
    }

    /// The first (primary) audience, if any. Single-audience tokens round
    /// through here unchanged.
    pub fn aud_primary(&self) -> Option<&str> {
        self.aud.as_ref().and_then(Audience::primary)
    }
}

/// A signer that holds no key.
///
/// A binary that never issues a token needs no signing material, and a key
/// written in the source is a credential every reader of the source holds.
/// This signer refuses every signing and decoding attempt, so a path that
/// expects to sign reports that the process holds no key instead of
/// producing a token anyone could forge.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSigningKey;

impl Signer for NoSigningKey {
    fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
        anyhow::bail!("this process holds no signing key")
    }

    fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
        anyhow::bail!("this process holds no signing key")
    }

    fn decode_signature_only(&self, _token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        anyhow::bail!("this process holds no signing key")
    }

    fn decode_with_aud(
        &self,
        _token: &str,
        _expected_audience: &str,
    ) -> anyhow::Result<TokenData<JwtClaims>> {
        anyhow::bail!("this process holds no signing key")
    }

    fn algorithm(&self) -> &'static str {
        "none"
    }
}

/// Token signer abstraction.
pub trait Signer: Send + Sync {
    fn sign(&self, claims: &JwtClaims) -> anyhow::Result<String>;

    /// Sign with a custom `typ` header value (default `"JWT"`).
    fn sign_with_typ(&self, claims: &JwtClaims, typ: &str) -> anyhow::Result<String>;

    /// Sign with a custom `typ` and an `x5c` certificate chain, preserving
    /// the signer's configured `alg`/`kid`. The default refuses: signers
    /// without chain support must not silently drop the chain.
    fn sign_with_typ_and_x5c(
        &self,
        _claims: &JwtClaims,
        _typ: &str,
        _x5c: &[String],
    ) -> anyhow::Result<String> {
        anyhow::bail!("this signer does not support x5c headers")
    }

    /// Verify the signature and algorithm, require `exp` present, and reject
    /// tokens expired beyond the 60s leeway. `aud`, `iss`, `sub`, and `nbf`
    /// are not validated here. Callers MUST enforce audience/issuer binding
    /// via [`Signer::decode_with_aud`] where needed, and MUST NOT use this
    /// function to inspect expired tokens. Production token validation paths
    /// must use [`Signer::decode_with_aud`] so that audience binding is
    /// enforced by default.
    fn decode_signature_only(&self, token: &str) -> anyhow::Result<TokenData<JwtClaims>>;

    /// Verify the signature and enforce audience binding. The token's `aud` claim
    /// (string or array form) must be present and contain `expected_audience`.
    /// This is the preferred entry point for production token validation.
    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<TokenData<JwtClaims>>;

    fn algorithm(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(json: &str) -> String {
        URL_SAFE_NO_PAD.encode(json.as_bytes())
    }

    #[test]
    fn strict_jwt_part_decoder_rejects_duplicate_members_at_any_depth() {
        for json in [
            r#"{"alg":"ES256","alg":"none"}"#,
            r#"{"hdr":{"kid":"one","kid":"two"}}"#,
            r#"{"nested":[{"sub":"a","sub":"b"}]}"#,
            r#"{"sub":"a","\u0073ub":"b"}"#,
        ] {
            assert!(
                matches!(
                    decode_jwt_json_part(&encoded(json)),
                    Err(JwtJsonError::Json(_))
                ),
                "duplicate member must be rejected: {json}"
            );
        }
        let value =
            decode_jwt_json_part(&encoded(r#"{"alg":"ES256","nested":{"a":[1,true,null]}}"#))
                .expect("a part without duplicates must decode");
        assert_eq!(value["alg"], "ES256");
        assert_eq!(value["nested"]["a"][0], 1);
        assert!(
            matches!(
                decode_jwt_json_part("not*base64"),
                Err(JwtJsonError::Base64(_))
            ),
            "bad base64url must keep its own error category"
        );
    }

    #[test]
    fn compact_jwt_parser_accepts_only_base64url_segments() {
        let header = encoded(r#"{"alg":"ES256"}"#);
        let payload = encoded(r#"{"sub":"a"}"#);
        assert!(
            parse_jwt_unverified(&format!("{header}.{payload}.signature")).is_ok(),
            "a compact JWT made of base64url segments must parse"
        );
        for illegal in [
            format!("{header}.{payload}.{{signature}}"),
            format!("{header}.{payload}.\"signature\""),
            format!("{header} {payload}.signature"),
            format!("{header}.{payload}.signature="),
        ] {
            assert!(
                matches!(
                    parse_jwt_unverified(&illegal),
                    Err(QidError::Unauthorized { .. })
                ),
                "a token with a non-base64url character must be rejected: {illegal}"
            );
        }
    }

    #[test]
    fn compact_jwt_split_requires_three_base64url_segments() {
        assert!(
            split_compact_jwt("aGVhZGVy.cGF5bG9hZA.c2ln").is_ok(),
            "three base64url segments must split"
        );
        for malformed in ["", "a", "a.b", "a.b.c.d"] {
            assert!(
                matches!(
                    split_compact_jwt(malformed),
                    Err(JwtFormatError::SegmentCount)
                ),
                "wrong segment count must be rejected: {malformed:?}"
            );
        }
        for malformed in ["a.b.c=", "a b.c.d", "a.b.{c}", "a.b.c\"d"] {
            assert!(
                matches!(
                    split_compact_jwt(malformed),
                    Err(JwtFormatError::NonBase64Url)
                ),
                "non-base64url character must be rejected: {malformed:?}"
            );
        }
    }

    #[test]
    fn compact_jwt_header_pre_check_sees_only_the_header_segment() {
        let token = |header: &str| format!("{}.payload.signature", encoded(header));
        assert!(
            check_jwt_header(&token(r#"{"alg":"ES256","alg":"none"}"#)).is_err(),
            "a duplicate header member must be rejected"
        );
        assert!(
            check_jwt_header(&token(r#"{"nested":{"x":1,"x":2}}"#)).is_err(),
            "a duplicate nested header member must be rejected"
        );
        assert!(
            check_jwt_header(&token(r#"{"alg":"ES256","typ":"JWT"}"#)).is_ok(),
            "a valid header must pass"
        );
    }

    #[test]
    fn the_keyless_signer_refuses_every_operation() {
        let signer = NoSigningKey;
        let claims = JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: None,
            aud: None,
            exp: None,
            nbf: None,
            iat: None,
            jti: None,
            extra: HashMap::new(),
        };
        assert!(
            signer.sign(&claims).is_err(),
            "a process without a key must not sign"
        );
        assert!(
            signer.sign_with_typ(&claims, "JWT").is_err(),
            "a process without a key must not sign"
        );
        assert!(
            signer.decode_signature_only("token").is_err(),
            "a process without a key must not decode"
        );
        assert!(
            signer.decode_with_aud("token", "audience").is_err(),
            "a process without a key must not decode"
        );
        assert_eq!(signer.algorithm(), "none");
    }
}
