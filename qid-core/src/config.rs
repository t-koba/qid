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
use crate::oauth::is_supported_grant_type;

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
        validate_directory_providers(self)?;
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
            Self::Oidc => validate_oidc_profile(config),
            Self::EdgePep => validate_edge_pep_profile(config),
            Self::Fapi => validate_fapi_profile(config),
            Self::Workload => validate_workload_profile(config),
            Self::HighAssurance => {
                validate_fapi_profile(config)?;
                validate_high_assurance_profile(config)
            }
            Self::NetworkAaa => validate_network_aaa_profile(config),
            Self::Vc => validate_vc_profile(config),
            Self::Enterprise => validate_enterprise_profile(config),
            Self::Ciam => validate_ciam_profile(config),
        }
    }
}

/// A directory provider must state usable bind credentials.
fn validate_directory_providers(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        for provider in &realm.protocols.directory.providers {
            validate_webhook_provider(provider)?;
            if provider.provider_type == "webhook"
                && (provider.id.trim().is_empty()
                    || realm
                        .protocols
                        .directory
                        .providers
                        .iter()
                        .filter(|p| p.id == provider.id)
                        .count()
                        != 1
                    || (provider.enabled
                        && realm.protocols.directory.enabled
                        && realm
                            .tenant_id
                            .as_deref()
                            .is_none_or(|t| t.trim().is_empty())))
            {
                return Err(QidError::Config { message: "webhook requires a unique nonblank provider ID and an enabled binding requires a realm tenant".into() });
            }
        }
        if !realm.protocols.directory.enabled {
            continue;
        }
        let providers = &realm.protocols.directory.providers;
        for provider in providers.iter().filter(|p| p.enabled) {
            if !DIRECTORY_PROVIDER_TYPES.contains(&provider.provider_type.as_str()) {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} has unsupported type '{}'",
                        provider.id, realm.id, provider.provider_type
                    ),
                });
            }
            if provider.provider_type == "webhook" {
                continue;
            }
            if provider.provider_type == "csv" {
                validate_csv_directory_provider(provider, &realm.id)?;
                continue;
            }
            let connection = &provider.connection;
            let url = connection.url.as_str();
            if !url.starts_with("ldaps://") && !url.starts_with("ldap://") {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} must use an ldaps:// or ldap:// URL",
                        provider.id, realm.id
                    ),
                });
            }
            if connection
                .page_size
                .is_some_and(|size| size == 0 || size > protocol::MAX_DIRECTORY_PAGE_SIZE)
            {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} page_size must be between 1 and {}",
                        provider.id,
                        realm.id,
                        protocol::MAX_DIRECTORY_PAGE_SIZE
                    ),
                });
            }
            if connection.max_entries.is_some_and(|entries| entries == 0) {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} max_entries must be positive",
                        provider.id, realm.id
                    ),
                });
            }
            if connection
                .connect_timeout_seconds
                .is_some_and(|seconds| seconds == 0)
            {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} connection.connect_timeout_seconds must be positive",
                        provider.id, realm.id
                    ),
                });
            }
            let dn = connection.bind_dn.as_deref();
            let password = connection.bind_password.as_deref();
            bind_credentials(dn, password).map_err(|error| QidError::Config {
                message: format!("provider {} of realm {}: {error}", provider.id, realm.id),
            })?;
        }
    }
    Ok(())
}

fn validate_webhook_provider(provider: &DirectoryProviderConfig) -> QidResult<()> {
    let invalid = if provider.provider_type == "webhook" {
        let limits = provider.webhook.clone().unwrap_or_default();
        provider.connection != DirectoryConnectionConfig::default()
            || provider.sync != DirectorySyncConfig::default()
            || provider.attribute_mapping != DirectoryAttributeMapping::default()
            || limits.max_request_bytes == 0
            || limits.max_records == 0
    } else {
        provider.webhook.is_some()
    };
    if invalid {
        return Err(QidError::Config {
            message: format!(
                "provider {}: webhook accepts only positive webhook limits; connection, sync and mapping must remain defaults; webhook settings require type webhook",
                provider.id
            ),
        });
    }
    Ok(())
}

/// Validate a CSV HR directory provider: `connection.url` names the local CSV
/// file, and LDAP-only settings are rejected instead of silently ignored.
/// `max_entries` stays settable as the CSV record ceiling; omitted mapping and
/// sync filter defaults are accepted. CSV batches require `deactivate_missing`
/// to be unset or false because they are events, not directory snapshots.
fn validate_csv_directory_provider(
    provider: &DirectoryProviderConfig,
    realm_id: &str,
) -> QidResult<()> {
    let connection = &provider.connection;
    let path = connection.url.trim();
    if path.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} must name a local CSV file path in connection.url",
                provider.id
            ),
        });
    }
    if path.contains('\0') || path.contains("://") {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.url must be a local CSV file path, not a URL",
                provider.id
            ),
        });
    }
    if connection.bind_dn.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.bind_dn is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.bind_password.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.bind_password is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.base_dn.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.base_dn is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.page_size.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.page_size is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection
        .connect_timeout_seconds
        .is_some_and(|seconds| seconds != 10)
    {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.connect_timeout_seconds is LDAP-only; CSV accepts only the default (10) or unset",
                provider.id
            ),
        });
    }
    if connection.tls_insecure_skip_verify {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.tls_insecure_skip_verify is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.max_entries.is_some_and(|entries| entries == 0) {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} max_entries must be positive",
                provider.id
            ),
        });
    }
    if connection.max_file_bytes == 0 {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} max_file_bytes must be positive",
                provider.id
            ),
        });
    }
    if provider.sync.deactivate_missing == Some(true) {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} sync.deactivate_missing is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if provider
        .sync
        .user_search_filter
        .as_deref()
        .is_some_and(|filter| filter != "(objectClass=user)")
    {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} sync.user_search_filter is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if provider.attribute_mapping != DirectoryAttributeMapping::default() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} attribute_mapping is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    Ok(())
}

fn validate_oidc_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.protocols.oidc.enabled || !realm.protocols.oidc.authorization_code.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile oidc requires OIDC authorization code for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.oidc.authorization_code.pkce_required {
            return Err(QidError::Config {
                message: format!("profile oidc requires PKCE for realm {}", realm.id),
            });
        }
    }
    Ok(())
}

fn validate_edge_pep_profile(config: &QidConfig) -> QidResult<()> {
    if !config.server.http_message_signatures.enabled {
        return Err(QidError::Config {
            message: "profile edge-pep requires HTTP Message Signatures".to_string(),
        });
    }
    let registration_count = config
        .realms
        .iter()
        .flat_map(|realm| realm.pep_registrations.served())
        .count();
    if registration_count == 0 {
        return Err(QidError::Config {
            message: "profile edge-pep requires at least one PEP registration".to_string(),
        });
    }
    for realm in &config.realms {
        if realm.pep_registrations.enabled {
            if !realm.protocols.oauth.mtls.enabled {
                return Err(QidError::Config {
                    message: format!("profile edge-pep requires mTLS for realm {}", realm.id),
                });
            }
            for registration in realm.pep_registrations.served() {
                for &capability in EDGE_PEP_REQUIRED_CAPABILITY_EFFECTS {
                    if !registration
                        .capabilities
                        .iter()
                        .any(|configured| configured.effect == capability)
                    {
                        return Err(QidError::Config {
                            message: format!(
                                "profile edge-pep requires capability effect {capability} for realm {} PEP registration {}",
                                realm.id, registration.name
                            ),
                        });
                    }
                }
                if registration.decision.fail_policy != "deny" {
                    return Err(QidError::Config {
                        message: format!(
                            "profile edge-pep requires fail_policy=deny for realm {} PEP registration {}",
                            realm.id, registration.name
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_enterprise_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires passkeys for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.scim.enabled {
            return Err(QidError::Config {
                message: format!("profile enterprise requires SCIM for realm {}", realm.id),
            });
        }
        if realm
            .protocols
            .scim
            .cursor_secret
            .as_deref()
            .is_none_or(|secret| secret.len() < 32)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires a SCIM cursor_secret of at least 32 bytes for realm {}",
                    realm.id
                ),
            });
        }
        if realm.protocols.scim.event_callback_allowed_hosts.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires SCIM EventSubscription callback host allowlist for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.saml.enabled {
            return Err(QidError::Config {
                message: format!("profile enterprise requires SAML for realm {}", realm.id),
            });
        }
        if !realm.protocols.saml.sign_assertions || !realm.protocols.saml.sign_metadata {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires signed SAML assertions and XMLDSig metadata for realm {}",
                    realm.id
                ),
            });
        }
        if realm.protocols.saml.service_providers.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires at least one configured SAML service provider for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.directory.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires directory sync for realm {}",
                    realm.id
                ),
            });
        }
        let has_enterprise_directory = realm.protocols.directory.providers.iter().any(|provider| {
            provider.enabled
                && DIRECTORY_PROVIDER_TYPES.contains(&provider.provider_type.as_str())
                && provider.connection.url.starts_with("ldaps://")
                && provider.connection.bind_dn.is_some()
                && provider.connection.bind_password.is_some()
                && provider.connection.base_dn.is_some()
                && !provider.connection.tls_insecure_skip_verify
        });
        if !has_enterprise_directory {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires an enabled LDAPS directory provider with bind credentials and TLS verification for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_ciam_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.protocols.oidc.enabled
            || !realm.protocols.oidc.discovery
            || !realm.protocols.oidc.userinfo
            || !realm.protocols.oidc.authorization_code.enabled
            || !realm.protocols.oidc.authorization_code.pkce_required
        {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires OIDC discovery, userinfo, authorization code, and PKCE for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!("profile ciam requires passkeys for realm {}", realm.id),
            });
        }
        if !realm.protocols.fedcm.enabled {
            return Err(QidError::Config {
                message: format!("profile ciam requires FedCM for realm {}", realm.id),
            });
        }
        let ciam = &realm.protocols.ciam;
        for (enabled, feature) in [
            (ciam.consent, "consent"),
            (ciam.progressive_profile, "progressive_profile"),
            (ciam.identity_proofing, "identity_proofing"),
            (ciam.privacy_dashboard, "privacy_dashboard"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!("profile ciam requires {feature} for realm {}", realm.id),
                });
            }
        }
        if !realm.protocols.federation.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires inbound federation for realm {}",
                    realm.id
                ),
            });
        }
        let has_ciam_provider = realm.has_ciam_compatible_inbound_provider();
        if !has_ciam_provider {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires an enabled inbound OIDC or social provider with client credentials, domains, account linking, and JIT provisioning for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_fapi_profile(config: &QidConfig) -> QidResult<()> {
    if !config.server.http_message_signatures.enabled {
        return Err(QidError::Config {
            message: format!(
                "profile {} requires HTTP Message Signatures",
                config.profile.as_str()
            ),
        });
    }
    for realm in &config.realms {
        let oauth = &realm.protocols.oauth;
        for (enabled, feature) in [
            (oauth.par.enabled, "PAR"),
            (oauth.rar.enabled, "RAR"),
            (oauth.dpop.enabled, "DPoP"),
            (oauth.mtls.enabled, "mTLS"),
            (oauth.private_key_jwt.enabled, "private_key_jwt"),
            (oauth.jarm.enabled, "JARM"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!(
                        "profile {} requires {feature} for realm {}",
                        config.profile.as_str(),
                        realm.id
                    ),
                });
            }
        }
        if !oauth.require_pushed_authorization_requests {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires require_pushed_authorization_requests for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if !realm
            .protocols
            .oidc
            .authorization_code
            .require_signed_request_object
        {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires signed request objects for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if !oauth.introspection.jwt_response {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires JWT introspection response for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if oauth.resource_servers.is_empty()
            || oauth
                .resource_servers
                .iter()
                .any(|server| !server.require_sender_constraint && !server.high_risk)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires sender-constrained OAuth resource servers for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_vc_profile(config: &QidConfig) -> QidResult<()> {
    validate_fapi_profile(config)?;
    for realm in &config.realms {
        if realm
            .protocols
            .vc
            .issuer_key_ref
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!("profile vc requires issuer_key_ref for realm {}", realm.id),
            });
        }
    }
    Ok(())
}

fn validate_workload_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        let workload = &realm.protocols.workload;
        for (enabled, feature) in [
            (workload.spiffe_workload_api, "SPIFFE Workload API"),
            (workload.x509_svid, "X.509-SVID"),
            (workload.jwt_svid, "JWT-SVID"),
            (workload.short_lived_credentials, "short-lived credentials"),
            (workload.rats_eat, "RATS/EAT"),
            (workload.token_exchange, "OAuth token exchange"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!("profile workload requires {feature} for realm {}", realm.id),
                });
            }
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!("profile workload requires mTLS for realm {}", realm.id),
            });
        }
        if !realm.protocols.oauth.private_key_jwt.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile workload requires private_key_jwt for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_network_aaa_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        let network_aaa = &realm.protocols.network_aaa;
        for (enabled, feature) in [
            (
                network_aaa.radius || network_aaa.radius_tls,
                "at least one RADIUS authentication transport (radius or radius_tls)",
            ),
            (network_aaa.eap, "EAP"),
            (network_aaa.eap_tls, "EAP-TLS"),
            (network_aaa.capport, "CAPPORT"),
            (network_aaa.accounting, "RADIUS accounting"),
            (network_aaa.directory_authority, "directory authority"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!(
                        "profile network-aaa requires {feature} for realm {}",
                        realm.id
                    ),
                });
            }
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!("profile network-aaa requires mTLS for realm {}", realm.id),
            });
        }
        if network_aaa
            .shared_secret
            .as_deref()
            .is_none_or(|value| value.len() < 16)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile network-aaa requires shared_secret of at least 16 bytes for realm {}",
                    realm.id
                ),
            });
        }
        for (enabled, value, field) in [
            (
                network_aaa.radius,
                network_aaa.radius_authentication_bind.as_deref(),
                "radius_authentication_bind",
            ),
            (
                network_aaa.radius_tls,
                network_aaa.radius_tls_bind.as_deref(),
                "radius_tls_bind",
            ),
            (
                true,
                network_aaa.accounting_bind.as_deref(),
                "accounting_bind",
            ),
            (network_aaa.coa, network_aaa.coa_bind.as_deref(), "coa_bind"),
        ] {
            if enabled && value.is_none_or(|bind| bind.parse::<std::net::SocketAddr>().is_err()) {
                return Err(QidError::Config {
                    message: format!(
                        "profile network-aaa requires valid {field} for realm {}",
                        realm.id
                    ),
                });
            }
        }
        if network_aaa.radius_tls {
            for (value, field) in [
                (
                    network_aaa.radius_tls_certificate_path.as_deref(),
                    "radius_tls_certificate_path",
                ),
                (
                    network_aaa.radius_tls_private_key_path.as_deref(),
                    "radius_tls_private_key_path",
                ),
                (
                    network_aaa.radius_tls_client_ca_path.as_deref(),
                    "radius_tls_client_ca_path",
                ),
            ] {
                if value.is_none_or(|path| path.trim().is_empty()) {
                    return Err(QidError::Config {
                        message: format!(
                            "profile network-aaa requires {field} for realm {}",
                            realm.id
                        ),
                    });
                }
            }
        }
        let has_directory_authority = realm.protocols.directory.enabled
            && realm
                .protocols
                .directory
                .providers
                .iter()
                .any(|provider| provider.enabled);
        if !has_directory_authority {
            return Err(QidError::Config {
                message: format!(
                    "profile network-aaa requires an enabled directory authority for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_high_assurance_profile(config: &QidConfig) -> QidResult<()> {
    if config.crypto.keyrings.is_empty()
        || !config
            .crypto
            .keyrings
            .iter()
            .all(|keyring| matches!(keyring.signer.r#type.as_str(), "kms" | "hsm" | "pkcs11"))
    {
        return Err(QidError::Config {
            message: "profile high-assurance requires remote KMS/HSM/PKCS#11 keyrings".to_string(),
        });
    }
    if !config.admin.security.require_approval || !config.admin.security.require_step_up {
        return Err(QidError::Config {
            message: "profile high-assurance requires admin approval and step-up".to_string(),
        });
    }
    if !config.ops.backup.enabled {
        return Err(QidError::Config {
            message: "profile high-assurance requires a declared backup target".to_string(),
        });
    }
    for realm in &config.realms {
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires passkeys for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires mTLS for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.authentication.passwordless_only {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires passwordless_only for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub use runtime::*;

mod runtime;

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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    #[serde(default)]
    pub client_callback_destinations: ClientCallbackDestinationsConfig,
    pub id: String,
    pub issuer: String,
    /// Secret that keys pairwise subjects. Absent means this realm cannot
    /// issue pairwise subjects; public subjects are unaffected.
    #[serde(default)]
    pub pairwise_subject_secret: Option<PairwiseSubjectSecret>,
    /// Trusted mapping from the exact immutable client record ID (`Client.id`)
    /// to canonical sector host. Empty by default; each pairwise client
    /// record must be listed by its record ID, never by the caller-chosen
    /// public `client_id`.
    #[serde(default)]
    pub pairwise_sector_memberships: HashMap<String, String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub clients: Vec<StaticClientConfig>,
    #[serde(default)]
    pub protocols: ProtocolConfig,
    #[serde(default)]
    pub authentication: AuthenticationConfig,
    #[serde(default)]
    pub sessions: SessionConfig,
    #[serde(default)]
    pub pep_registrations: PepRegistrationsConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

/// Canonical set of inbound federation provider `kind` strings accepted at
/// configuration load. An unrecognized kind is a configuration error rather
/// than a silently dropped provider. Keep in sync with
/// `qid_federation::InboundProviderKind::from_kind_str`; a cross-crate test
/// guards that agreement.
pub fn is_known_inbound_provider_kind(kind: &str) -> bool {
    matches!(
        kind,
        "oidc"
            | "saml"
            | "entra_id"
            | "entra"
            | "azure_ad"
            | "google_workspace"
            | "google"
            | "okta"
            | "ldap_ad_bind"
            | "ldap"
            | "social"
            | "kerberos_spnego"
            | "kerberos"
    )
}

/// Inbound provider kinds that complete a front-channel authorization code
/// flow and therefore rely on the configured issuer for RFC 9207 binding.
/// Aliases accepted by configuration load are included because they map to the
/// same broker behavior as their canonical spellings.
pub fn is_front_channel_inbound_provider_kind(kind: &str) -> bool {
    [
        "oidc",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
        "social",
    ]
    .iter()
    .any(|candidate| kind.eq_ignore_ascii_case(candidate))
}

/// An issuer identifier is an HTTPS URL used as an exact value for RFC 9207
/// binding and RFC 8414 metadata. Reject syntax that cannot represent one such
/// identifier at config load, including credentials, query and fragment parts.
fn validate_inbound_provider_issuer_syntax(
    realm_id: &str,
    providers: &[InboundProviderConfig],
) -> QidResult<()> {
    for provider in providers.iter().filter(|provider| {
        provider.enabled && is_front_channel_inbound_provider_kind(&provider.kind)
    }) {
        if !is_exact_secure_https_issuer(&provider.issuer) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} inbound provider {} issuer must be an exact ASCII HTTPS URL with a host, well-formed percent escapes, and no dot-path segments, whitespace, control characters, credentials, query, or fragment",
                    provider.id
                ),
            });
        }
    }
    Ok(())
}

/// RFC 9207 §4 requires one issuer identifier to designate one authorization
/// server. Multiple client registrations at that server are valid; different
/// upstream endpoints configured for the same issuer are not.
fn validate_inbound_provider_issuer_uniqueness(
    realm_id: &str,
    providers: &[InboundProviderConfig],
) -> QidResult<()> {
    type UpstreamEndpoints<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let mut by_issuer: std::collections::HashMap<
        &str,
        (&InboundProviderConfig, UpstreamEndpoints<'_>),
    > = std::collections::HashMap::new();
    for provider in providers.iter().filter(|provider| {
        provider.enabled && is_front_channel_inbound_provider_kind(&provider.kind)
    }) {
        let endpoints: UpstreamEndpoints<'_> = (
            provider.token_url.as_deref(),
            provider.userinfo_url.as_deref(),
            provider.jwks_uri.as_deref(),
        );
        if let Some((first, first_endpoints)) = by_issuer.get(provider.issuer.as_str())
            && *first_endpoints != endpoints
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} inbound providers {} and {} share issuer {} but configure different upstream endpoints",
                    first.id, provider.id, provider.issuer
                ),
            });
        }
        by_issuer
            .entry(&provider.issuer)
            .or_insert((provider, endpoints));
    }
    Ok(())
}

impl RealmConfig {
    pub(crate) fn validate_iga_access_request(&self) -> QidResult<()> {
        if let Some(target) = &self.protocols.iga.access_request_audience
            && (target.is_empty()
                || target
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
                || !self.protocols.oauth.resource_servers.iter().any(|server| {
                    server.audience == *target
                        && server
                            .scopes
                            .iter()
                            .any(|scope| scope == IGA_ACCESS_REQUEST_SCOPE)
                }))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} IGA access_request_audience must be nonempty, contain no whitespace or controls, and name an OAuth resource server with scope {IGA_ACCESS_REQUEST_SCOPE}",
                    self.id
                ),
            });
        }
        Ok(())
    }

    /// Whether this realm has an inbound provider meeting the CIAM profile requirements.
    pub fn has_ciam_compatible_inbound_provider(&self) -> bool {
        self.protocols
            .federation
            .inbound_providers
            .iter()
            .any(|provider| {
                provider.enabled
                    && matches!(provider.kind.as_str(), "oidc" | "social")
                    && provider
                        .client_id
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                    && provider
                        .client_secret
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                    && !provider.domains.is_empty()
                    && provider.account_linking
                    && provider.jit_provisioning
                    && (provider.kind == "oidc" || provider.social_provider.is_some())
            })
    }

    fn validate(&self) -> QidResult<()> {
        self.client_callback_destinations.validate(&self.id)?;
        self.protocols.workload.validate(&self.id)?;
        self.protocols.aauth.validate(&self.id)?;
        self.protocols.ciam.attestation.validate(&self.id)?;
        let network_aaa = &self.protocols.network_aaa;
        if network_aaa.radius {
            network_aaa
                .radius_udp_duplicate_cache
                .validated_ttl()
                .map_err(|reason| QidError::Config {
                    message: format!(
                        "realm {} protocols.network_aaa.radius_udp_duplicate_cache.{reason}",
                        self.id
                    ),
                })?;
        }
        if !network_aaa.radius_tls && network_aaa.radius_tls_profile != RadiusTlsProfile::default()
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.network_aaa.radius_tls_profile requires radius_tls to be enabled",
                    self.id
                ),
            });
        }
        network_aaa.radius_tls_client_pins(&self.id)?;
        network_aaa.validate_radius_tls_connection_limits(&self.id)?;
        network_aaa.eap_tls_material(&self.id)?;
        network_aaa.validate_eap_tls_session_limits(&self.id)?;
        network_aaa.validate_tacacs_plus_max_priv_lvl(&self.id)?;
        network_aaa.validate_tacacs_plus_single_connect_idle_timeout(&self.id)?;
        network_aaa.validate_accounting_sink_queue_capacity(&self.id)?;
        network_aaa.validate_accounting_sink_record_timeout_seconds(&self.id)?;
        network_aaa.validate_coa_tls(&self.id)?;
        network_aaa.eap_tls_users_by_fingerprint(&self.id)?;
        if self.id.trim().is_empty() {
            return Err(QidError::Config {
                message: "realm id must not be empty".to_string(),
            });
        }
        if !is_url_safe_realm_id(&self.id) {
            return Err(QidError::Config {
                message: format!(
                    "realm {} id must be a non-dot-segment URL path segment of unreserved characters [A-Za-z0-9._~-]",
                    self.id
                ),
            });
        }
        if self.issuer.trim().is_empty() {
            return Err(QidError::Config {
                message: format!("realm {} issuer must not be empty", self.id),
            });
        }
        if let Err(e) = url::Url::parse(&self.issuer) {
            return Err(QidError::Config {
                message: format!("realm {} issuer is not a valid URL: {e}", self.id),
            });
        }
        if let Some(secret) = &self.pairwise_subject_secret
            && secret.as_bytes().len() < PAIRWISE_SUBJECT_SECRET_MIN_BYTES
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} pairwise_subject_secret must be at least {} bytes",
                    self.id, PAIRWISE_SUBJECT_SECRET_MIN_BYTES
                ),
            });
        }
        for (record_id, host) in &self.pairwise_sector_memberships {
            if record_id.is_empty()
                || record_id.trim() != record_id
                || record_id
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} pairwise_sector_memberships has an invalid client record ID",
                        self.id
                    ),
                });
            }
            if !url::Host::parse(host).is_ok_and(|parsed| parsed.to_string() == *host) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} pairwise_sector_memberships entry for {record_id:?} must be a canonical host",
                        self.id
                    ),
                });
            }
        }
        if self
            .policy
            .bundles
            .iter()
            .filter(|bundle| bundle.mode == "enforce")
            .count()
            > 1
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} configures multiple enforcing policy bundles",
                    self.id
                ),
            });
        }
        if self.protocols.oidc.implicit.enabled {
            return Err(QidError::Config {
                message: format!("realm {} enables forbidden implicit flow", self.id),
            });
        }
        if self.protocols.oidc.ropc.enabled {
            return Err(QidError::Config {
                message: format!("realm {} enables forbidden ROPC flow", self.id),
            });
        }
        if self.protocols.oidc.authorization_code.enabled
            && !self.protocols.oidc.authorization_code.pkce_required
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} must require PKCE for authorization code flow",
                    self.id
                ),
            });
        }
        self.validate_iga_access_request()?;
        self.protocols.oauth.validate(&self.id)?;
        let mut seen_resource_server_audiences = std::collections::HashSet::new();
        let mut seen_resource_indicators = std::collections::HashSet::new();
        for resource_server in &self.protocols.oauth.resource_servers {
            resource_server.validate(&self.id)?;
            if !seen_resource_server_audiences.insert(&resource_server.audience) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate OAuth resource server audience: {}",
                        self.id, resource_server.audience
                    ),
                });
            }
            for resource in &resource_server.resources {
                if !seen_resource_indicators.insert(resource) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} has duplicate OAuth resource indicator: {resource}",
                            self.id
                        ),
                    });
                }
            }
        }
        let mut seen_client_ids = std::collections::HashSet::new();
        for client in &self.clients {
            client.validate(&self.id)?;
            if !seen_client_ids.insert(&client.client_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate static client_id: {}",
                        self.id, client.client_id
                    ),
                });
            }
        }
        if self.protocols.directory.enabled {
            let mut seen_provider_ids = std::collections::HashSet::new();
            for p in &self.protocols.directory.providers {
                if p.id.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider id must not be empty",
                            self.id
                        ),
                    });
                }
                if !seen_provider_ids.insert(&p.id) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} has duplicate directory provider id: {}",
                            self.id, p.id
                        ),
                    });
                }
                if p.provider_type != "webhook" && p.connection.url.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider {} connection.url is required",
                            self.id, p.id
                        ),
                    });
                }
                if !DIRECTORY_PROVIDER_TYPES.contains(&p.provider_type.as_str()) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider {} has unsupported type: {}",
                            self.id, p.id, p.provider_type
                        ),
                    });
                }
            }
        }

        let mut seen_saml_sp_entity_ids = std::collections::HashSet::new();
        if self.protocols.saml.sign_metadata
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML metadata signing requires idp_signing_key_pem_path for XMLDSig",
                    self.id
                ),
            });
        }
        if self.protocols.saml.sign_assertions
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML assertion signing requires idp_signing_key_pem_path for XMLDSig",
                    self.id
                ),
            });
        }
        for sp in &self.protocols.saml.service_providers {
            if sp.entity_id.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP entity_id must not be empty", self.id),
                });
            }
            if !seen_saml_sp_entity_ids.insert(&sp.entity_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate SAML SP entity_id: {}",
                        self.id, sp.entity_id
                    ),
                });
            }
            if let Err(e) = url::Url::parse(&sp.entity_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP entity_id is not a valid URL: {e}",
                        self.id
                    ),
                });
            }
            if let Err(e) = url::Url::parse(&sp.acs_url) {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP ACS URL is not valid: {e}", self.id),
                });
            }
            if let Some(slo_url) = &sp.slo_url
                && let Err(e) = url::Url::parse(slo_url)
            {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP SLO URL is not valid: {e}", self.id),
                });
            }
            if sp.signing_certificates.is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} must include signing_certificates",
                        self.id, sp.entity_id
                    ),
                });
            }
            if sp.want_assertions_signed
                && self
                    .protocols
                    .saml
                    .idp_signing_key_pem_path
                    .as_deref()
                    .is_none_or(|path| path.trim().is_empty())
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} requires idp_signing_key_pem_path for XMLDSig",
                        self.id, sp.entity_id
                    ),
                });
            }
            if self.protocols.saml.encrypt_assertions.as_deref() == Some("required")
                && sp.encryption_certificates.is_empty()
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} must include encryption_certificates when encrypted assertions are required",
                        self.id, sp.entity_id
                    ),
                });
            }
        }
        if self
            .protocols
            .saml
            .decrypt_rate_limit_max_attempts
            .is_some_and(|max| max == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.saml.decrypt_rate_limit_max_attempts must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .saml
            .decrypt_rate_limit_window_seconds
            .is_some_and(|window| window == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.saml.decrypt_rate_limit_window_seconds must be positive",
                    self.id
                ),
            });
        }
        if self.protocols.saml.enabled
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML SSO/SLO SessionIndex binding requires idp_signing_key_pem_path",
                    self.id
                ),
            });
        }
        if self.protocols.federation.transaction_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.transaction_ttl_seconds must be positive",
                    self.id
                ),
            });
        }
        let fetch = &self.protocols.federation.jwks_fetch;
        // Fetch bounds are deployment policy: any positive value is enforced
        // exactly as configured (the client saturates the byte bound to
        // usize; cache writes are best-effort with checked deadlines).
        if fetch.timeout_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.timeout_seconds must be positive",
                    self.id
                ),
            });
        }
        if fetch.max_response_bytes == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.max_response_bytes must be positive",
                    self.id
                ),
            });
        }
        if fetch.refresh_cooldown_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.refresh_cooldown_seconds must be greater than zero",
                    self.id
                ),
            });
        }
        if self.protocols.federation.provider_response_max_bytes == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.provider_response_max_bytes must be positive",
                    self.id
                ),
            });
        }
        for provider in &self.protocols.federation.inbound_providers {
            if !is_stable_provider_id(&provider.id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} has an unstable id; canonical provider ids must be exact and callback-safe",
                        self.id, provider.id
                    ),
                });
            }
            if !is_known_inbound_provider_kind(&provider.kind) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} has unknown kind '{}'",
                        self.id, provider.id, provider.kind
                    ),
                });
            }
            if provider.enabled
                && provider.kind == "social"
                && provider
                    .social_provider
                    .as_deref()
                    .is_some_and(|alias| !is_stable_provider_id(alias))
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} social_provider alias must be exact and callback-safe",
                        self.id, provider.id
                    ),
                });
            }
            if provider.enabled
                && provider.kind.eq_ignore_ascii_case("saml")
                && provider.saml_signing_certificates.is_empty()
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound SAML provider {} must include saml_signing_certificates",
                        self.id, provider.id
                    ),
                });
            }
            if provider.enabled
                && (provider.kind.eq_ignore_ascii_case("kerberos_spnego")
                    || provider.kind.eq_ignore_ascii_case("kerberos"))
            {
                let Some(kerberos) = &provider.kerberos_spnego else {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires kerberos_spnego configuration",
                            self.id, provider.id
                        ),
                    });
                };
                if kerberos.realm.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty realm",
                            self.id, provider.id
                        ),
                    });
                }
                if kerberos.service_principal.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty service principal",
                            self.id, provider.id
                        ),
                    });
                }
                if kerberos.keytab_path.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty keytab_path",
                            self.id, provider.id
                        ),
                    });
                }
                for (field, limit) in [
                    ("keytab_max_bytes", kerberos.keytab_max_bytes),
                    (
                        "negotiate_token_max_bytes",
                        kerberos.negotiate_token_max_bytes,
                    ),
                ] {
                    if limit == 0 {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound Kerberos provider {} {field} must be positive",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
            if provider.kind.eq_ignore_ascii_case("saml") {
                for certificate in &provider.saml_signing_certificates {
                    if certificate.trim().is_empty() {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound SAML provider {} has an empty signing certificate",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
            if !provider.trusted_audiences.is_empty()
                && !matches!(
                    provider.kind.as_str(),
                    "oidc"
                        | "social"
                        | "entra_id"
                        | "entra"
                        | "azure_ad"
                        | "google_workspace"
                        | "google"
                        | "okta"
                )
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} supports trusted_audiences only for OIDC ID-token providers",
                        self.id, provider.id
                    ),
                });
            }
            {
                let mut seen = std::collections::HashSet::new();
                for audience in &provider.trusted_audiences {
                    if audience.trim().is_empty() {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound provider {} has an empty trusted_audiences entry",
                                self.id, provider.id
                            ),
                        });
                    }
                    if !seen.insert(audience) {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound provider {} has duplicate trusted_audiences entry {audience}",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
        }
        validate_inbound_provider_issuer_syntax(
            &self.id,
            &self.protocols.federation.inbound_providers,
        )?;
        validate_inbound_provider_issuer_uniqueness(
            &self.id,
            &self.protocols.federation.inbound_providers,
        )?;
        let scim = &self.protocols.scim;
        for (key, limit) in [
            ("max_bulk_operations", scim.max_bulk_operations),
            (
                "max_bulk_payload_size_bytes",
                scim.max_bulk_payload_size_bytes,
            ),
        ] {
            if limit == 0 {
                return Err(QidError::Config {
                    message: format!("realm {} SCIM {key} must be greater than zero", self.id),
                });
            }
        }
        scim.validate_custom_schemas(&self.id)?;
        if scim.enabled {
            let Some(cursor_secret) = scim.cursor_secret.as_deref() else {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SCIM cursor_secret is required when SCIM is enabled",
                        self.id
                    ),
                });
            };
            if cursor_secret.len() < 32 {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SCIM cursor_secret must be at least 32 bytes",
                        self.id
                    ),
                });
            }
            for host in &scim.event_callback_allowed_hosts {
                validate_scim_event_callback_allowed_host(host, &self.id)?;
            }
        }
        let mut seen_registration_names = std::collections::HashSet::new();
        for registration in &self.pep_registrations.registrations {
            if !seen_registration_names.insert(&registration.name) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate PEP registration: {}",
                        self.id, registration.name
                    ),
                });
            }
            if !matches!(registration.decision.fail_policy.as_str(), "deny" | "allow") {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} decision.fail_policy must be deny or allow",
                        self.id, registration.name
                    ),
                });
            }
            registration
                .assertion
                .validate(&self.id, &registration.name)?;
            registration.auth.validate(&self.id, &registration.name)?;
            if !matches!(registration.auth.active_method, PepAuthMethod::BearerJwt) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} auth.active_method is not implemented",
                        self.id, registration.name
                    ),
                });
            }
            let mut seen_capabilities = std::collections::HashSet::new();
            for capability in &registration.capabilities {
                if capability.effect.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} capability effect must not be empty",
                            self.id, registration.name
                        ),
                    });
                }
                if !seen_capabilities.insert(capability.effect.as_str()) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} has duplicate capability effect {}",
                            self.id, registration.name, capability.effect
                        ),
                    });
                }
            }
        }
        self.sessions.browser.validate(&self.id)?;
        self.sessions.refresh_tokens.validate(&self.id)?;
        self.authentication.password.validate(&self.id)?;
        self.authentication.mfa.totp.validate(&self.id)?;
        self.authentication.mfa.push.validate()?;
        self.authentication.mfa.sms_recovery.validate()?;
        self.authentication.email_magic_link.validate()?;
        self.authentication.email_verification.validate()?;
        self.authentication.password_reset.validate()?;
        if let Some(policy) = &self.authentication.passkeys.attestation {
            policy.validate(self.authentication.passkeys.enabled)?;
        }
        if self.authentication.passkeys.preferred && !self.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "realm {} passkeys.preferred requires passkeys to be enabled",
                    self.id
                ),
            });
        }
        if self.authentication.passwordless_only {
            if !self.authentication.passkeys.enabled {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} passwordless_only requires passkeys to be enabled",
                        self.id
                    ),
                });
            }
        } else if !self.authentication.passkeys.enabled && !self.authentication.password.enabled {
            return Err(QidError::Config {
                message: format!(
                    "realm {} must enable at least one authentication method (passkeys or password)",
                    self.id
                ),
            });
        }
        if self.protocols.vc.max_credential_lifetime_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.max_credential_lifetime_seconds must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .vc
            .nonce_rate_limit_max_attempts
            .is_some_and(|max| max == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.nonce_rate_limit_max_attempts must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .vc
            .nonce_rate_limit_window_seconds
            .is_some_and(|window| window == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.nonce_rate_limit_window_seconds must be positive",
                    self.id
                ),
            });
        }
        Ok(())
    }
}

fn is_url_safe_realm_id(realm_id: &str) -> bool {
    realm_id.bytes().all(
        |byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'~' | b'-'),
    ) && !is_dot_segment(realm_id)
}

fn validate_person_server_issuer_uniqueness(config: &QidConfig) -> QidResult<()> {
    use crate::config::protocol::person_server_host_key;
    // The Person Server has a dedicated host: it must never share the main
    // public host, or its discovery paths would be served there too.
    let public_host = url::Url::parse(&config.server.public_base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
    let mut seen: std::collections::HashMap<(String, u16), &str> = std::collections::HashMap::new();
    for realm in &config.realms {
        let Some(issuer) = realm.protocols.aauth.person_server_issuer.as_deref() else {
            continue;
        };
        let Some(key) = person_server_host_key(issuer) else {
            continue;
        };
        if public_host.as_deref() == Some(key.0.as_str()) {
            return Err(QidError::Config {
                message: format!(
                    "protocols.aauth.person_server_issuer in realm {} must use a dedicated host different from server.public_base_url host {}",
                    realm.id, key.0
                ),
            });
        }
        if let Some(first) = seen.get(&key) {
            return Err(QidError::Config {
                message: format!(
                    "duplicate protocols.aauth.person_server_issuer {issuer} in realms {first} and {}",
                    realm.id
                ),
            });
        }
        seen.insert(key, realm.id.as_str());
    }
    Ok(())
}

fn validate_multi_realm_issuer_routes(config: &QidConfig) -> QidResult<()> {
    if config.realms.len() < 2 {
        return Ok(());
    }
    let base = config.server.public_base_url.trim_end_matches('/');
    for realm in &config.realms {
        let expected = format!("{base}/realms/{}", realm.id);
        if realm.issuer.trim_end_matches('/') != expected {
            return Err(QidError::Config {
                message: format!(
                    "multi-realm issuer for realm {} must be {} to match realm-scoped discovery routes",
                    realm.id, expected
                ),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StaticClientConfig {
    pub client_id: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_public_client_type")]
    pub client_type: ClientType,
    #[serde(default = "default_token_endpoint_auth_method_for_static_client")]
    pub token_endpoint_auth_method: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub client_secret_hash: Option<String>,
    #[serde(default)]
    pub mtls_certificate_thumbprints: Vec<String>,
    #[serde(default = "crate::models::default_client_jwks")]
    pub jwks: serde_json::Value,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_static_client_grant_types")]
    pub grant_types: Vec<String>,
}

impl StaticClientConfig {
    fn validate(&self, realm_id: &str) -> QidResult<()> {
        if self.client_id.trim().is_empty() {
            return Err(QidError::Config {
                message: format!("realm {realm_id} static client_id must not be empty"),
            });
        }
        if self.grant_types.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} must declare grant_types",
                    self.client_id
                ),
            });
        }
        if self
            .grant_types
            .iter()
            .any(|grant| grant == "implicit" || grant == "password")
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} enables forbidden weak grant",
                    self.client_id
                ),
            });
        }
        validate_static_client_auth_method(realm_id, self)?;
        if self.client_type == ClientType::Public
            && self
                .grant_types
                .iter()
                .any(|grant| grant == "client_credentials")
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} public static client {} cannot use client_credentials",
                    self.client_id
                ),
            });
        }
        if let Some(grant) = self
            .grant_types
            .iter()
            .find(|grant| !is_supported_grant_type(grant))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} has unsupported grant_type: {grant}",
                    self.client_id
                ),
            });
        }
        if self
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code")
            && self.redirect_uris.is_empty()
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} requires redirect_uris for authorization_code",
                    self.client_id
                ),
            });
        }
        let mut seen_redirects = std::collections::HashSet::new();
        for redirect_uri in &self.redirect_uris {
            validate_static_redirect_uri(realm_id, &self.client_id, redirect_uri)?;
            if !seen_redirects.insert(redirect_uri) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} static client {} has duplicate redirect_uri: {}",
                        self.client_id, redirect_uri
                    ),
                });
            }
        }
        Ok(())
    }
}

fn default_public_client_type() -> ClientType {
    ClientType::Public
}

fn default_token_endpoint_auth_method_for_static_client() -> String {
    "none".to_string()
}

fn default_static_client_grant_types() -> Vec<String> {
    vec!["authorization_code".to_string()]
}

fn validate_static_client_auth_method(
    realm_id: &str,
    client: &StaticClientConfig,
) -> QidResult<()> {
    let method = client.token_endpoint_auth_method.as_str();
    if client.client_secret.is_some() && client.client_secret_hash.is_some() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {} must not declare both client_secret and client_secret_hash",
                client.client_id
            ),
        });
    }
    match client.client_type {
        ClientType::Public => {
            if method != "none" {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} public static client {} must use token_endpoint_auth_method=none",
                        client.client_id
                    ),
                });
            }
            if client.client_secret.is_some() || client.client_secret_hash.is_some() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} public static client {} must not declare a client secret",
                        client.client_id
                    ),
                });
            }
        }
        ClientType::Confidential => match method {
            "client_secret_basic" | "client_secret_post" => {
                if client.client_secret.is_none() && client.client_secret_hash.is_none() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {realm_id} confidential static client {} must declare client_secret or client_secret_hash",
                            client.client_id
                        ),
                    });
                }
            }
            "private_key_jwt" => validate_static_client_jwks(realm_id, client)?,
            "tls_client_auth" | "self_signed_tls_client_auth" => {
                if client.mtls_certificate_thumbprints.is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {realm_id} mTLS static client {} must declare mtls_certificate_thumbprints",
                            client.client_id
                        ),
                    });
                }
            }
            "none" => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} confidential static client {} must not use token_endpoint_auth_method=none",
                        client.client_id
                    ),
                });
            }
            other => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} static client {} has unsupported token_endpoint_auth_method: {other}",
                        client.client_id
                    ),
                });
            }
        },
    }
    Ok(())
}

fn validate_static_client_jwks(realm_id: &str, client: &StaticClientConfig) -> QidResult<()> {
    let keys = client
        .jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} must declare jwks.keys",
                client.client_id
            ),
        })?;
    if keys.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} must declare at least one JWK",
                client.client_id
            ),
        });
    }
    for (idx, key) in keys.iter().enumerate() {
        let object = key.as_object().ok_or_else(|| QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}] must be an object",
                client.client_id
            ),
        })?;
        match object.get("kty").and_then(|value| value.as_str()) {
            Some("RSA" | "EC" | "OKP") => {}
            Some(other) => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}].kty is unsupported: {other}",
                        client.client_id
                    ),
                });
            }
            None => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}] missing kty",
                        client.client_id
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_static_redirect_uri(
    realm_id: &str,
    client_id: &str,
    redirect_uri: &str,
) -> QidResult<()> {
    match crate::oauth::validate_redirect_uri(redirect_uri) {
        Ok(()) => Ok(()),
        Err(crate::oauth::RedirectUriError::Wildcard) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must not contain wildcards"
            ),
        }),
        Err(crate::oauth::RedirectUriError::InvalidUrl(detail)) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri is not valid: {detail}"
            ),
        }),
        Err(crate::oauth::RedirectUriError::Fragment) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must not contain a fragment"
            ),
        }),
        Err(crate::oauth::RedirectUriError::InsecureScheme) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must use https except loopback http"
            ),
        }),
    }
}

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
