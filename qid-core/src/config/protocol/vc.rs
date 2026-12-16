use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VcProtocolConfig {
    #[serde(default)]
    /// Exact name of a dedicated `other:vc_issuer` keyring owned by this realm.
    /// Without a reference, credential issuance and verification fail closed.
    pub issuer_key_ref: Option<String>,
    /// Exact bearer-token audience for credential issuance; absent disables it.
    #[serde(default)]
    pub credential_audience: Option<String>,
    /// Exact bearer-token audience for holder status/revocation management.
    /// Absent disables revocation, not public status lookup.
    #[serde(default)]
    pub status_audience: Option<String>,
    /// Policy ceiling for requested credential lifetimes in seconds.
    /// Issuance rejects `lifetime_seconds` above this value fail-closed.
    /// Default: 86400 (24 hours, matching the default refresh-token TTL);
    /// the default issuance lifetime of 3600 stays well under it.
    #[serde(default = "default_vc_max_credential_lifetime")]
    pub max_credential_lifetime_seconds: u64,
    /// Maximum unauthenticated Nonce Endpoint issuances within one window,
    /// counted per configured realm in this process. Rejects fail closed
    /// with HTTP 429 before any nonce is generated or cached.
    /// Absent means [`DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS`].
    /// Must be positive when set.
    #[serde(default)]
    pub nonce_rate_limit_max_attempts: Option<u32>,
    /// Length in seconds of one Nonce Endpoint issuance window.
    /// Absent means [`DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS`].
    /// Must be positive when set.
    #[serde(default)]
    pub nonce_rate_limit_window_seconds: Option<u64>,
    /// Opt-in per-realm OID4VP verifier (request initiation plus public
    /// `request_uri` retrieval). Disabled by default; when `enabled` is
    /// false the remaining fields are ignored so existing configs keep
    /// working unchanged.
    #[serde(default)]
    pub verifier: VcVerifierConfig,
}

/// Opt-in OID4VP verifier for one realm: fixed `x509_san_dns` client id,
/// dedicated `other:vc_verifier` signer reference plus `x5c` chain, trusted
/// qid issuer realm, VCT, explicitly requested claim paths, client metadata
/// with selected algorithms, HTTPS `request_uri` base and `response_uri`,
/// positive session TTL, separate request-initiation bearer audience, and
/// the presentation size/freshness policy consumed by response verification.
///
/// All `Option` members are required when `enabled` is true; there is no
/// default-on behavior and no hard-coded deployment TTL or algorithm policy.
/// Validation happens at startup via `VcVerifierConfig::validate` plus the
/// realm/key-reference checks in `QidConfig::validate_vc_verifier`.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VcVerifierConfig {
    /// Master switch. `false` (default) disables the verifier endpoints.
    #[serde(default)]
    pub enabled: bool,
    /// Fixed verifier client id, e.g. `x509_san_dns:verifier.example.com`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Exact name of a dedicated `other:vc_verifier` keyring owned by this
    /// realm. Never shares a keyring with `other:vc_issuer`.
    #[serde(default)]
    pub verifier_key_ref: Option<String>,
    /// Standard-base64 DER certificates presented in the request-object
    /// `x5c` header, leaf first.
    #[serde(default)]
    pub x5c: Vec<String>,
    /// Id of the trusted qid issuer realm whose `issuer` identifiers and VCT
    /// the verifier requests.
    #[serde(default)]
    pub issuer_realm_id: Option<String>,
    /// Expected credential `vct` requested in the DCQL query.
    #[serde(default)]
    pub vct: Option<String>,
    /// Explicitly requested claim paths; subset of `sub`/`email`/`name`,
    /// non-empty, no duplicates. Nothing is added implicitly.
    #[serde(default)]
    pub requested_claims: Vec<String>,
    /// Client metadata advertised in the request object. Must carry
    /// `vp_formats_supported."dc+sd-jwt"` with non-empty
    /// `sd-jwt_alg_values` and `kb-jwt_alg_values`; other top-level fields
    /// are kept, other formats are filtered at request time.
    #[serde(default)]
    pub client_metadata: Option<serde_json::Value>,
    /// HTTPS base URL under which qid serves request objects, e.g.
    /// `https://id.example.com/vc/v1/verifier/request`. The state token is
    /// appended as one path segment.
    #[serde(default)]
    pub request_uri_base: Option<String>,
    /// HTTPS wallet `direct_post` endpoint on the verifier DNS domain.
    #[serde(default)]
    pub response_uri: Option<String>,
    /// Session cache TTL in seconds; also the request-object `exp - iat`.
    /// Must be positive; no deployment maximum is imposed by this profile.
    #[serde(default)]
    pub session_ttl_seconds: Option<u64>,
    /// Exact bearer-token audience authorizing request initiation. Must
    /// differ from the VC credential/status audiences.
    #[serde(default)]
    pub request_audience: Option<String>,
    /// Maximum accepted presentation size in bytes for response
    /// verification. Must be positive; no deployment maximum is imposed.
    #[serde(default)]
    pub max_presentation_bytes: Option<usize>,
    /// Maximum age of the Key Binding JWT `iat` relative to `now`.
    /// Zero permits only an `iat` in the current second; no maximum is imposed.
    #[serde(default)]
    pub key_binding_max_age_seconds: Option<u64>,
    /// Accepted future clock skew for Key Binding and issuer `iat`/`nbf`.
    /// Any nonnegative value is caller-selected policy.
    #[serde(default)]
    pub clock_skew_seconds: Option<u64>,
}

/// Claim names the qid-issued VCT supports for OID4VP requests.
pub const SUPPORTED_VC_VERIFIER_CLAIM_NAMES: [&str; 3] = ["sub", "email", "name"];

/// Asymmetric algorithms currently supported for qid VC JWT signatures and
/// OID4VP `dc+sd-jwt` / Key Binding JWT verification. This is an implementation
/// capability set, not a deployment default; client metadata selects a subset.
pub const SUPPORTED_VC_JWT_ALGORITHMS: [&str; 3] = ["ES256", "EdDSA", "RS256"];

/// Deployment-specific `vct` used by qid's `dc+sd-jwt` issuer and Type Metadata.
///
/// Derived from the configured `public_base_url` as-is, trimming only
/// trailing `/`. The scheme and port are never rewritten: an `http` base
/// yields an `http` `vct`, and gating elsewhere decides whether `dc+sd-jwt`
/// may be advertised or issued.
pub fn oid4vci_dc_sd_jwt_vct(public_base_url: &str) -> String {
    let base = public_base_url.trim_end_matches('/');
    format!("{base}/vc/v1/types/qid_identity/v1")
}

/// Whether `public_base_url` can host `dc+sd-jwt` Type Metadata: a valid
/// HTTPS URL with a host and no credentials, query, or fragment.
pub fn oid4vci_dc_sd_jwt_base_is_https(public_base_url: &str) -> bool {
    super::is_secure_https_url(public_base_url)
}

/// Required client-id prefix binding the verifier to its DNS name.
pub const VC_VERIFIER_CLIENT_ID_PREFIX: &str = "x509_san_dns:";

impl VcVerifierConfig {
    /// Validate one realm's verifier block. Disabled blocks always pass so
    /// existing configs without verifier settings keep loading unchanged.
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let config_error = |message: String| QidError::Config { message };
        let required = |name: &str, value: &Option<String>| -> QidResult<String> {
            value
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    config_error(format!(
                        "realm {realm_id} protocols.vc.verifier.{name} is required when the verifier is enabled"
                    ))
                })
        };
        let client_id = required("client_id", &self.client_id)?;
        let domain = vc_verifier_client_domain(&client_id).ok_or_else(|| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_id is malformed"
            ))
        })?;
        required("verifier_key_ref", &self.verifier_key_ref)?;
        if self.x5c.is_empty() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.x5c must list at least one certificate when the verifier is enabled"
            )));
        }
        if let Err(err) = validate_vc_verifier_x5c(&self.x5c, domain) {
            let leaf_mismatch =
                matches!(&err, QidError::Config { message } if message.contains("does not match"));
            if leaf_mismatch {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.x5c leaf certificate does not match client_id domain"
                )));
            }
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.x5c entry is malformed"
            )));
        }
        required("issuer_realm_id", &self.issuer_realm_id)?;
        let vct = required("vct", &self.vct)?;
        if vct.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.vct is malformed"
            )));
        }
        if self.requested_claims.is_empty()
            || self.requested_claims.len() > SUPPORTED_VC_VERIFIER_CLAIM_NAMES.len()
        {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.requested_claims must list one to three supported claims"
            )));
        }
        let mut seen = HashSet::new();
        for name in &self.requested_claims {
            if !SUPPORTED_VC_VERIFIER_CLAIM_NAMES.contains(&name.as_str())
                || !seen.insert(name.as_str())
            {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.requested_claims is malformed"
                )));
            }
        }
        let metadata = self.client_metadata.as_ref().ok_or_else(|| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_metadata is required when the verifier is enabled"
            ))
        })?;
        validate_vc_verifier_client_metadata(metadata).map_err(|_| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_metadata is malformed"
            ))
        })?;
        let request_uri_base = required("request_uri_base", &self.request_uri_base)?;
        if !super::is_secure_https_url(&request_uri_base) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.request_uri_base must be an HTTPS URL without credentials, query, or fragment"
            )));
        }
        let response_uri = required("response_uri", &self.response_uri)?;
        validate_vc_verifier_response_uri(&response_uri, domain).map_err(|_| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.response_uri is malformed"
            ))
        })?;
        match self.session_ttl_seconds {
            Some(ttl) if ttl > 0 => {}
            _ => {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.session_ttl_seconds must be positive"
                )));
            }
        }
        let audience = required("request_audience", &self.request_audience)?;
        if audience.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.request_audience is malformed"
            )));
        }
        if self.max_presentation_bytes.is_none_or(|max| max == 0) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.max_presentation_bytes must be positive"
            )));
        }
        if self.key_binding_max_age_seconds.is_none() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.key_binding_max_age_seconds is required when the verifier is enabled"
            )));
        }
        if self.clock_skew_seconds.is_none() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.clock_skew_seconds is required when the verifier is enabled"
            )));
        }
        Ok(())
    }
}

fn vc_verifier_client_domain(client_id: &str) -> Option<&str> {
    let domain = client_id.strip_prefix(VC_VERIFIER_CLIENT_ID_PREFIX)?;
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b':'))
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return None;
        }
    }
    Some(domain)
}

fn validate_vc_verifier_response_uri(response_uri: &str, client_domain: &str) -> QidResult<()> {
    let url = url::Url::parse(response_uri).map_err(|_| QidError::Config {
        message: "response_uri is malformed".to_string(),
    })?;
    if url.scheme() != "https"
        || url
            .host_str()
            .is_none_or(|host| !host.eq_ignore_ascii_case(client_domain))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(QidError::Config {
            message: "response_uri is malformed".to_string(),
        });
    }
    Ok(())
}

fn validate_vc_verifier_client_metadata(metadata: &serde_json::Value) -> QidResult<()> {
    let formats = metadata
        .as_object()
        .and_then(|obj| obj.get("vp_formats_supported"))
        .and_then(|v| v.as_object())
        .ok_or_else(|| QidError::Config {
            message: "client_metadata is malformed".to_string(),
        })?;
    let dc = formats
        .get("dc+sd-jwt")
        .and_then(|v| v.as_object())
        .ok_or_else(|| QidError::Config {
            message: "client_metadata is malformed".to_string(),
        })?;
    for key in ["sd-jwt_alg_values", "kb-jwt_alg_values"] {
        let algs = dc
            .get(key)
            .and_then(|v| v.as_array())
            .ok_or_else(|| QidError::Config {
                message: "client_metadata is malformed".to_string(),
            })?;
        if algs.is_empty() {
            return Err(QidError::Config {
                message: "client_metadata is malformed".to_string(),
            });
        }
        for alg in algs {
            let valid = alg
                .as_str()
                .is_some_and(|alg| SUPPORTED_VC_JWT_ALGORITHMS.contains(&alg));
            if !valid {
                return Err(QidError::Config {
                    message: "client_metadata is malformed".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn is_canonical_standard_base64(value: &str) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if value.is_empty()
        || !value.len().is_multiple_of(4)
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(value) else {
        return false;
    };
    if decoded.is_empty() {
        return false;
    }
    STANDARD.encode(&decoded) == value
}

/// Decode one `x5c` entry: canonical standard base64 containing exactly one
/// complete DER X.509 certificate with no trailing bytes.
fn decode_verifier_certificate(entry: &str) -> Option<Vec<u8>> {
    if !is_canonical_standard_base64(entry) {
        return None;
    }
    use base64::{Engine, engine::general_purpose::STANDARD};
    let der = STANDARD.decode(entry).ok()?;
    let (rem, _) = x509_parser::parse_x509_certificate(&der).ok()?;
    if !rem.is_empty() {
        return None;
    }
    Some(der)
}

/// Check that the leaf certificate carries a SAN DNS name equal to the
/// `x509_san_dns` client-id domain (case-insensitive). No trust-chain or
/// CA policy is applied here.
fn leaf_san_matches_domain(leaf_der: &[u8], domain: &str) -> bool {
    let Ok((rem, cert)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    if !rem.is_empty() {
        return false;
    }
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    san.value.general_names.iter().any(|name| match name {
        x509_parser::extensions::GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(domain),
        _ => false,
    })
}

/// Validate the configured `x5c` chain: each entry is canonical base64 with
/// exactly one parseable DER certificate, and the leaf SAN binds to the
/// client-id domain.
fn validate_vc_verifier_x5c(x5c: &[String], client_domain: &str) -> QidResult<()> {
    let mut leaf_der: Option<Vec<u8>> = None;
    for (index, entry) in x5c.iter().enumerate() {
        let Some(der) = decode_verifier_certificate(entry) else {
            return Err(QidError::Config {
                message: "x5c entry is malformed".to_string(),
            });
        };
        if index == 0 {
            leaf_der = Some(der);
        }
    }
    let Some(leaf) = leaf_der else {
        return Err(QidError::Config {
            message: "x5c entry is malformed".to_string(),
        });
    };
    if !leaf_san_matches_domain(&leaf, client_domain) {
        return Err(QidError::Config {
            message: "x5c leaf certificate does not match client_id domain".to_string(),
        });
    }
    Ok(())
}

/// Default cap on unauthenticated Nonce Endpoint issuances per realm and window.
pub const DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS: u32 = 5_000;

/// Default window for Nonce Endpoint issuance attempts.
pub const DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS: u64 = 300;

impl Default for VcProtocolConfig {
    fn default() -> Self {
        Self {
            issuer_key_ref: None,
            credential_audience: None,
            status_audience: None,
            max_credential_lifetime_seconds: default_vc_max_credential_lifetime(),
            nonce_rate_limit_max_attempts: None,
            nonce_rate_limit_window_seconds: None,
            verifier: VcVerifierConfig::default(),
        }
    }
}

fn default_vc_max_credential_lifetime() -> u64 {
    86400
}
