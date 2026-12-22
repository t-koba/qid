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

impl QidConfig {
    /// Load configuration from a file path.
    ///
    /// Supported formats: TOML, YAML.
    pub fn from_file(path: &str) -> QidResult<Self> {
        Self::from_files([PathBuf::from(path)])
    }

    /// Load configuration from one or more file paths.
    ///
    /// Earlier files and includes provide defaults; later files override them.
    pub fn from_files<I, P>(paths: I) -> QidResult<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut ordered_paths = Vec::new();
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();
        for path in paths {
            collect_config_paths(
                path.as_ref(),
                &mut ordered_paths,
                &mut visiting,
                &mut visited,
            )?;
        }
        if ordered_paths.is_empty() {
            return Err(QidError::Config {
                message: "at least one config file must be provided".to_string(),
            });
        }

        let mut figment = Figment::new();
        for path in &ordered_paths {
            figment = merge_config_file(figment, path)?;
        }
        let figment = figment.merge(Env::prefixed("QID_").split("__"));

        let config: QidConfig = figment.extract().map_err(|e| QidError::Config {
            message: format!("failed to load config: {e}"),
        })?;

        config.validate()?;
        Ok(config)
    }

    /// Resolve VC references by exact keyring name, with dedicated realm ownership.
    pub fn validate_vc_issuer_keys(&self) -> QidResult<()> {
        for realm in &self.realms {
            let vc = &realm.protocols.vc;
            for (name, target) in [
                ("credential_audience", &vc.credential_audience),
                ("status_audience", &vc.status_audience),
            ] {
                if target
                    .as_ref()
                    .is_some_and(|value| value.is_empty() || value.chars().any(char::is_whitespace))
                {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} VC {name} must be nonempty and contain no whitespace",
                            realm.id
                        ),
                    });
                }
            }
            let Some(reference) = vc.issuer_key_ref.as_deref() else {
                continue;
            };
            if !is_secure_https_url(&realm.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} VC issuer must be an HTTPS URL without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            let mut matches = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| key.name == reference);
            let key = matches.next();
            if reference.trim().is_empty()
                || matches.next().is_some()
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:vc_issuer"]
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} issuer_key_ref must name exactly one dedicated other:vc_issuer keyring owned by that realm",
                        realm.id
                    ),
                });
            }
            if self
                .realms
                .iter()
                .filter(|other| other.issuer == realm.issuer)
                .count()
                != 1
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} VC issuer must uniquely identify its realm",
                        realm.id
                    ),
                });
            }
        }
        if self
            .realms
            .iter()
            .any(|realm| realm.protocols.vc.issuer_key_ref.is_some())
            && self
                .crypto
                .keyrings
                .iter()
                .find(|key| key.purposes.iter().any(|purpose| purpose == "oidc_token"))
                .is_none_or(|key| key.realm_id.is_some())
        {
            return Err(QidError::Config {
                message: "VC issuer keys require a deployment-level oidc_token keyring for deployment signing".to_string(),
            });
        }
        Ok(())
    }

    /// Resolve OID4VP verifier references to dedicated realm-owned keyrings.
    ///
    /// Disabled verifier blocks are ignored so existing configs keep loading
    /// unchanged. An enabled block requires its own field validation plus:
    /// the trusted issuer realm exists with an HTTPS issuer, the verifier
    /// key reference names exactly one dedicated `other:vc_verifier`
    /// keyring owned by that realm (never shared with `other:vc_issuer`
    /// and never shared across realms), every `other:vc_verifier` keyring
    /// is referenced by exactly one enabled verifier realm, the request
    /// audience differs from the VC credential/status audiences, and a
    /// deployment-level `oidc_token` keyring signs the bearer tokens.
    pub fn validate_vc_verifier_keys(&self) -> QidResult<()> {
        let mut references = HashSet::new();
        let mut any_enabled = false;
        for realm in &self.realms {
            let verifier = &realm.protocols.vc.verifier;
            if !verifier.enabled {
                continue;
            }
            any_enabled = true;
            verifier.validate(&realm.id)?;
            let issuer_realm_id = verifier.issuer_realm_id.as_deref().unwrap_or_default();
            let Some(issuer_realm) = self.realms.iter().find(|r| r.id == issuer_realm_id) else {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer_realm_id must name an existing realm",
                        realm.id
                    ),
                });
            };
            if !is_secure_https_url(&issuer_realm.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer realm must have an HTTPS issuer without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            if issuer_realm.protocols.vc.issuer_key_ref.is_none() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer realm must have a dedicated VC issuer keyring",
                        realm.id
                    ),
                });
            }
            if !is_secure_https_url(&self.server.public_base_url) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier requires an HTTPS server.public_base_url without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            let expected_vct = protocol::oid4vci_dc_sd_jwt_vct(&self.server.public_base_url);
            if verifier.vct.as_deref() != Some(expected_vct.as_str()) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier vct must match qid's configured dc+sd-jwt Type Metadata URL",
                        realm.id
                    ),
                });
            }
            let reference = verifier.verifier_key_ref.as_deref().unwrap_or_default();
            if reference.trim().is_empty() || !references.insert(reference) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier_key_ref must name exactly one dedicated realm-owned other:vc_verifier keyring; references cannot be shared",
                        realm.id
                    ),
                });
            }
            let mut matches = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| key.name == reference);
            let key = matches.next();
            if matches.next().is_some()
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:vc_verifier"]
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier_key_ref must name exactly one dedicated other:vc_verifier keyring owned by that realm",
                        realm.id
                    ),
                });
            }
            for (name, target) in [
                (
                    "credential_audience",
                    &realm.protocols.vc.credential_audience,
                ),
                ("status_audience", &realm.protocols.vc.status_audience),
            ] {
                if let (Some(configured), Some(requested)) =
                    (target.as_deref(), verifier.request_audience.as_deref())
                    && configured == requested
                {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} verifier request_audience must differ from VC {name}",
                            realm.id
                        ),
                    });
                }
            }
        }
        if self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:vc_verifier")
                && !references.contains(key.name.as_str())
        }) {
            return Err(QidError::Config {
                message: "every other:vc_verifier keyring must be referenced by exactly one enabled verifier realm".to_string(),
            });
        }
        if any_enabled
            && self
                .crypto
                .keyrings
                .iter()
                .find(|key| key.purposes.iter().any(|purpose| purpose == "oidc_token"))
                .is_none_or(|key| key.realm_id.is_some())
        {
            return Err(QidError::Config {
                message: "VC verifier keys require a deployment-level oidc_token keyring for deployment signing".to_string(),
            });
        }
        Ok(())
    }

    /// Bind workload CAs to dedicated local realm-owned ES256 keyrings.
    pub fn validate_workload_ca_keys(&self) -> QidResult<()> {
        let has_workload_ca = self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:workload_ca")
        });
        if !matches!(self.profile, DeploymentProfile::Workload) {
            if has_workload_ca {
                return Err(QidError::Config {
                    message: "other:workload_ca keyrings may only be configured with the workload profile".into(),
                });
            }
            return Ok(());
        }
        let mut references = HashSet::new();
        for realm in &self.realms {
            let reference = realm.protocols.workload.workload_ca_key_ref.as_deref();
            let mut keys = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| Some(key.name.as_str()) == reference);
            let key = keys.next();
            if reference.is_none_or(|name| name.trim().is_empty() || !references.insert(name))
                || keys.next().is_some()
                || self.crypto.default_alg != "ES256"
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:workload_ca"]
                        || key.signer.r#type != "local"
                        || key.signer.uri.is_some()
                        || key.signer.public_jwk.is_some()
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} workload_ca_key_ref must name exactly one dedicated realm-owned local ES256 other:workload_ca keyring; references cannot be shared",
                        realm.id
                    ),
                });
            }
        }
        if self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:workload_ca")
                && !references.contains(key.name.as_str())
        }) {
            return Err(QidError::Config {
                message: "every other:workload_ca keyring must be referenced by exactly one workload realm".into(),
            });
        }
        if !self.crypto.keyrings.iter().any(|key| {
            key.realm_id.is_none() && key.purposes.iter().any(|purpose| purpose == "oidc_token")
        }) {
            return Err(QidError::Config {
                message:
                    "workload CA keys require a deployment-level oidc_token keyring for JWT signing"
                        .into(),
            });
        }
        Ok(())
    }

    /// Validate the configuration.
    pub fn validate(&self) -> QidResult<()> {
        if self.realms.is_empty() {
            return Err(QidError::Config {
                message: "at least one realm must be configured".to_string(),
            });
        }

        self.validate_vc_issuer_keys()?;
        self.validate_vc_verifier_keys()?;
        self.validate_workload_ca_keys()?;
        let mut seen_ids = std::collections::HashSet::new();
        // Static IDs may repeat across realms, but CIMD IDs must be globally unambiguous.
        let mut reserved_ids: HashSet<_> = self
            .realms
            .iter()
            .flat_map(|realm| realm.clients.iter().map(|client| &client.client_id))
            .collect();
        let mut seen_registration_audiences = std::collections::HashSet::new();
        for realm in &self.realms {
            if !seen_ids.insert(&realm.id) {
                return Err(QidError::Config {
                    message: format!("duplicate realm id: {}", realm.id),
                });
            }
            realm.validate()?;
            for (index, policy) in realm.protocols.oauth.cimd_clients.iter().enumerate() {
                policy.validate(realm, index)?;
                if !reserved_ids.insert(&policy.client_id) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} protocols.oauth.cimd_clients[{index}]: duplicate CIMD or static client_id collision",
                            realm.id
                        ),
                    });
                }
            }
            if let Some(boundary) = realm.protocols.oauth.cimd_boundary.as_ref() {
                boundary.validate(realm)?;
            }
            if realm.authentication.mfa.sms_recovery.enabled
                && (!is_secure_https_url(&self.server.public_base_url)
                    || self.server.notification.is_none()
                    || self.realms.iter().any(|r| {
                        r.sessions.browser.cookie_name == SMS_RECOVERY_BINDING_COOKIE_NAME
                    }))
            {
                return Err(QidError::Config { message: "SMS recovery requires server.notification, a credential/query/fragment-free HTTPS public_base_url and a non-reserved session cookie".into() });
            }
            if realm.authentication.email_magic_link.enabled {
                if !is_secure_https_url(&self.server.public_base_url)
                    || self.server.notification.is_none()
                {
                    return Err(QidError::Config { message: "authentication.email_magic_link.enabled requires server.notification and an HTTPS server.public_base_url without credentials, query or fragment".into() });
                }
                if self.realms.iter().any(|candidate| {
                    candidate.sessions.browser.cookie_name == EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME
                }) {
                    return Err(QidError::Config {
                        message:
                            "browser session cookie name is reserved for email magic link binding"
                                .into(),
                    });
                }
            }
            for registration in &realm.pep_registrations.registrations {
                let Some(audience) = registration.audience.as_ref() else {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} must declare audience",
                            realm.id, registration.name
                        ),
                    });
                };
                if !seen_registration_audiences.insert(audience.clone()) {
                    return Err(QidError::Config {
                        message: format!("duplicate PEP registration audience: {audience}"),
                    });
                }
            }
        }
        self.server.validate()?;
        self.storage.validate()?;
        validate_multi_realm_issuer_routes(self)?;
        validate_person_server_issuer_uniqueness(self)?;
        self.admin.validate()?;
        self.crypto.validate()?;
        self.ops.validate()?;
        self.profile.validate_config(self)?;
        validation::validate_directory_providers(self)?;
        self.observability.tracing.validate()?;
        validate_metrics_listen(&self.observability)?;
        validate_observability_log_format(&self.observability)?;

        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ConfigIncludeManifest {
    #[serde(default)]
    include: Vec<String>,
}

fn collect_config_paths(
    path: &Path,
    ordered_paths: &mut Vec<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
    visited: &mut HashSet<PathBuf>,
) -> QidResult<()> {
    let canonical = std::fs::canonicalize(path).map_err(|error| QidError::Config {
        message: format!("failed to resolve config path {}: {error}", path.display()),
    })?;
    if visited.contains(&canonical) {
        return Ok(());
    }
    if !visiting.insert(canonical.clone()) {
        return Err(QidError::Config {
            message: format!("config include cycle detected at {}", canonical.display()),
        });
    }
    let manifest = load_include_manifest(&canonical)?;
    let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
    for include in manifest.include {
        let include_path = PathBuf::from(&include);
        let resolved = if include_path.is_absolute() {
            include_path
        } else {
            base_dir.join(include_path)
        };
        collect_config_paths(&resolved, ordered_paths, visiting, visited)?;
    }
    visiting.remove(&canonical);
    visited.insert(canonical.clone());
    ordered_paths.push(canonical);
    Ok(())
}

fn load_include_manifest(path: &Path) -> QidResult<ConfigIncludeManifest> {
    let figment = merge_config_file(Figment::new(), path)?;
    figment.extract().map_err(|error| QidError::Config {
        message: format!(
            "failed to read config includes from {}: {error}",
            path.display()
        ),
    })
}

fn merge_config_file(figment: Figment, path: &Path) -> QidResult<Figment> {
    let Some(path_str) = path.to_str() else {
        return Err(QidError::Config {
            message: format!("config path is not valid UTF-8: {}", path.display()),
        });
    };
    if path_str.ends_with(".yaml") || path_str.ends_with(".yml") {
        Ok(figment.merge(Yaml::file(path_str)))
    } else if path_str.ends_with(".toml") {
        Ok(figment.merge(Toml::file(path_str)))
    } else {
        Err(QidError::Config {
            message: format!(
                "unsupported config file format: {path_str} (expected .yaml, .yml, or .toml)"
            ),
        })
    }
}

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
