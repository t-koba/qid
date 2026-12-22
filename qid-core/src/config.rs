use crate::models::{ClientType, TokenFormat};
use crate::util::has_valid_percent_escapes;
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// YAML provider backed by `serde-saphyr`, configured to preserve the scalar
/// semantics of the `serde_yaml` parser it replaces (YAML 1.2 core booleans,
/// plain leading-zero/underscored numbers kept as strings, and the same
/// visitor-driven duplicate-key handling) so accepted configs load unchanged.
struct Yaml;

impl figment::providers::Format for Yaml {
    type Error = serde_saphyr::Error;
    const NAME: &'static str = "YAML";

    fn from_str<T: serde::de::DeserializeOwned>(string: &str) -> Result<T, Self::Error> {
        serde_saphyr::from_str_with_options(
            string,
            serde_saphyr::options! {
                with_snippet: false,
                strict_booleans: true,
                leading_zero_numbers_as_strings: true,
                underscored_numbers_as_strings: true,
                duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
                non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
            },
        )
    }
}

use crate::error::{QidError, QidResult};

/// Fixed CAPPORT route for binding a captive portal session.
pub const CAPPORT_BIND_PATH: &str = "/api/v1/:realm/captive-portal/bind";
/// Fixed CAPPORT route for unbinding a captive portal session.
pub const CAPPORT_UNBIND_PATH: &str = "/api/v1/:realm/captive-portal/unbind";
/// Fixed CAPPORT route for looking up a captive portal binding.
pub const CAPPORT_LOOKUP_PATH: &str = "/api/v1/:realm/captive-portal/lookup";

/// Required PEP capability effects for the edge-pep deployment profile.
pub const EDGE_PEP_REQUIRED_CAPABILITY_EFFECTS: &[&str] = &[
    "challenge",
    "inject_headers",
    "local_response",
    "override_upstream",
    "cache_bypass",
    "mirror_upstreams",
    "force_inspect",
    "force_tunnel",
    "rate_limit",
    "rate_limit_profile",
    "policy_tags",
];

/// Largest TTL that can ever yield a representable stored expiry. Stored
/// expiries are `i64` epoch seconds and issuance times are non-negative, so
/// above this bound `now + ttl_seconds` can never fit in `i64` for any
/// issuance time.
pub(crate) const MAX_REPRESENTABLE_TTL_SECONDS: u64 = i64::MAX as u64;

/// Time-independent bound checked at configuration load: a TTL above
/// `i64::MAX` can never produce a representable expiry. A TTL at or below
/// the bound is accepted; issuance still checks `now + ttl_seconds` with
/// checked arithmetic before storage and fails closed on overflow.
pub(crate) fn ttl_expiry_representable(ttl_seconds: u64) -> bool {
    ttl_seconds <= MAX_REPRESENTABLE_TTL_SECONDS
}

/// Whether a configured URL can serve as an exact HTTPS identifier: it has a
/// host and carries no credentials, query, or fragment.
fn is_secure_https_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

/// Whether a path segment is a dot segment after case-insensitive percent
/// decoding, including the escaped spellings a URL parser may normalize.
fn is_dot_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
        "." | ".."
    )
}

/// Canonical provider ids are used verbatim in callback paths, so empty,
/// whitespace-padded and dot-path spellings are not safe to configure.
pub fn is_stable_provider_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !is_dot_segment(id)
}

/// Inbound issuer identifiers are compared byte-for-byte with the value
/// supplied by the upstream, so a string that only becomes a URL after parser
/// repair would never match. Reject those spellings at config load.
fn is_exact_secure_https_issuer(value: &str) -> bool {
    let Some((scheme, authority_and_path)) = value.split_once("://") else {
        return false;
    };
    let authority_end = authority_and_path
        .find('/')
        .unwrap_or(authority_and_path.len());
    let authority = &authority_and_path[..authority_end];
    let path = &authority_and_path[authority_end..];
    let has_no_information_repair =
        authority.contains('@') || authority.ends_with(':') || path.split('/').any(is_dot_segment);
    scheme.eq_ignore_ascii_case("https")
        && !authority.is_empty()
        && value.is_ascii()
        && has_valid_percent_escapes(value)
        && !has_no_information_repair
        && !value.bytes().any(|byte| {
            byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(
                    byte,
                    b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
                )
        })
        && is_secure_https_url(value)
}

/// Top-level configuration for qid.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QidConfig {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub profile: DeploymentProfile,
    pub server: ServerConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub iga: IgaConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub crypto: CryptoConfig,
    #[serde(default)]
    pub realms: Vec<RealmConfig>,
    #[serde(default)]
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub ops: OpsConfig,
}

/// Identity governance configuration.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct IgaConfig {
    pub rebac: RebacConfig,
}

/// ReBAC expansion resource policy.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RebacConfig {
    /// Cumulative raw tuples read across distinct reachable Expand groups.
    pub expand_max_tuples: std::num::NonZeroUsize,
    /// Maximum complete compact JSON Expand response size, including its envelope.
    pub expand_max_response_bytes: std::num::NonZeroUsize,
}

impl Default for RebacConfig {
    fn default() -> Self {
        Self {
            expand_max_tuples: std::num::NonZeroUsize::new(10_000)
                .unwrap_or(std::num::NonZeroUsize::MIN),
            expand_max_response_bytes: std::num::NonZeroUsize::new(2_097_152)
                .unwrap_or(std::num::NonZeroUsize::MIN),
        }
    }
}

mod load;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentProfile {
    #[default]
    Oidc,
    EdgePep,
    Enterprise,
    Fapi,
    Ciam,
    Workload,
    HighAssurance,
    NetworkAaa,
    Vc,
}

impl DeploymentProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::EdgePep => "edge-pep",
            Self::Enterprise => "enterprise",
            Self::Fapi => "fapi",
            Self::Ciam => "ciam",
            Self::Workload => "workload",
            Self::HighAssurance => "high-assurance",
            Self::NetworkAaa => "network-aaa",
            Self::Vc => "vc",
        }
    }

    fn validate_config(self, config: &QidConfig) -> QidResult<()> {
        match self {
            Self::Oidc => validation::validate_oidc_profile(config),
            Self::EdgePep => validation::validate_edge_pep_profile(config),
            Self::Fapi => validation::validate_fapi_profile(config),
            Self::Workload => validation::validate_workload_profile(config),
            Self::HighAssurance => {
                validation::validate_fapi_profile(config)?;
                validation::validate_high_assurance_profile(config)
            }
            Self::NetworkAaa => validation::validate_network_aaa_profile(config),
            Self::Vc => validation::validate_vc_profile(config),
            Self::Enterprise => validation::validate_enterprise_profile(config),
            Self::Ciam => validation::validate_ciam_profile(config),
        }
    }
}

pub use runtime::*;

mod runtime;
mod validation;

#[cfg(test)]
use validation::{validate_vc_profile, validate_webhook_provider};

pub use security::*;

mod security;

mod outbound;
pub use outbound::*;

/// Minimum length of a configured pairwise-subject secret.
pub const PAIRWISE_SUBJECT_SECRET_MIN_BYTES: usize = 32;

/// Provider-held secret used to key pairwise subject identifiers. Its value
/// is redacted in `Debug`; configuration validation enforces its minimum
/// length.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PairwiseSubjectSecret(String);

impl PairwiseSubjectSecret {
    /// Wrap a configured secret value. Length is checked at realm validation.
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Secret bytes used as the pairwise-subject HMAC key material.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for PairwiseSubjectSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairwiseSubjectSecret(<redacted>)")
    }
}

mod realm;
pub use realm::*;

mod static_client;
pub use static_client::*;

pub use protocol::*;

mod protocol;

pub use auth::*;

mod attestation;
pub use attestation::*;
mod auth;

fn validate_scim_event_callback_allowed_host(host: &str, realm_id: &str) -> QidResult<()> {
    let normalized = host.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.contains('/')
        || normalized.contains(':')
        || normalized.contains('@')
        || normalized.contains('#')
        || normalized.contains('?')
    {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} SCIM event_callback_allowed_hosts entries must be host names"
            ),
        });
    }
    let host = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if host.is_empty() || host.contains('*') || host.eq_ignore_ascii_case("localhost") {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} SCIM event_callback_allowed_hosts contains an unsafe host"
            ),
        });
    }
    if host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || match ip {
                std::net::IpAddr::V4(v4) => {
                    v4.is_private() || v4.is_link_local() || v4.is_broadcast()
                }
                std::net::IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
            }
    }) {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} SCIM event_callback_allowed_hosts contains a non-routable host"
            ),
        });
    }
    Ok(())
}

/// Validate the log format: the daemon writes either JSON or plain text logs.
fn validate_observability_log_format(obs: &ObservabilityConfig) -> QidResult<()> {
    match obs.logs.format.as_str() {
        "json" | "text" => Ok(()),
        other => Err(QidError::Config {
            message: format!(
                "observability.logs.format {other} is not a supported log format; use json or text"
            ),
        }),
    }
}

/// Validate metrics listen address: must be loopback or explicitly allowlisted.
fn validate_metrics_listen(obs: &ObservabilityConfig) -> QidResult<()> {
    match obs.metrics.listen.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.ip().is_unspecified() => Err(QidError::Config {
            message: format!(
                "metrics.listen {} must be a loopback address or explicitly allowlisted; \
                 binding to all interfaces exposes metrics to the network",
                obs.metrics.listen
            ),
        }),
        Ok(_) => Ok(()),
        Err(e) => Err(QidError::Config {
            message: format!("metrics.listen is not a valid socket address: {e}"),
        }),
    }
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

#[cfg(test)]
mod tests;

mod password_screening;
pub use password_screening::*;
