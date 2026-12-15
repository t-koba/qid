use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default)]
    pub primary: PrimaryStorageConfig,
    #[serde(default)]
    pub file: FileStorageConfig,
    #[serde(default)]
    pub cache: StorageCacheConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryStorageConfig {
    #[serde(default = "default_storage_type")]
    pub r#type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub url_env: Option<String>,
}

impl Default for PrimaryStorageConfig {
    fn default() -> Self {
        Self {
            r#type: default_storage_type(),
            url: None,
            url_env: None,
        }
    }
}

impl PrimaryStorageConfig {
    /// Resolve the effective storage URL from the configured sources. An
    /// explicit `url` takes precedence over `url_env`; the caller's
    /// `default_url` applies only when neither is configured. An unusable
    /// selected source fails instead of falling back. Values are trimmed.
    pub fn resolve_url_or(&self, default_url: impl Into<String>) -> QidResult<String> {
        if let Some(url) = &self.url {
            let url = url.trim();
            if url.is_empty() {
                return Err(QidError::Config {
                    message: "storage.primary.url must not be blank".to_string(),
                });
            }
            return Ok(url.to_string());
        }
        match &self.url_env {
            Some(env) => read_url_env(env, "storage.primary"),
            None => Ok(default_url.into()),
        }
    }
}

fn default_storage_type() -> String {
    "sqlite".to_string()
}

fn read_url_env(env: &str, field: &str) -> QidResult<String> {
    if env.trim().is_empty() {
        return Err(QidError::Config {
            message: format!("{field}.url_env must not be blank"),
        });
    }
    let value = match std::env::var(env) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => {
            return Err(QidError::Config {
                message: format!("{field}.url_env {env} is not set"),
            });
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(QidError::Config {
                message: format!("{field}.url_env {env} is not valid Unicode"),
            });
        }
    };
    let value = value.trim();
    if value.is_empty() {
        return Err(QidError::Config {
            message: format!("{field}.url_env {env} is blank"),
        });
    }
    Ok(value.to_string())
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileStorageConfig {
    #[serde(default = "default_file_flush_mode")]
    pub flush_mode: String,
}

impl Default for FileStorageConfig {
    fn default() -> Self {
        Self {
            flush_mode: default_file_flush_mode(),
        }
    }
}

impl FileStorageConfig {
    pub fn flush_interval_ms(&self) -> QidResult<Option<u64>> {
        parse_file_flush_mode(&self.flush_mode)
    }

    fn validate(&self) -> QidResult<()> {
        self.flush_interval_ms()?;
        Ok(())
    }
}

fn default_file_flush_mode() -> String {
    "immediate".to_string()
}

fn parse_file_flush_mode(value: &str) -> QidResult<Option<u64>> {
    let value = value.trim();
    if value == "immediate" {
        return Ok(None);
    }
    let Some(inner) = value
        .strip_prefix("interval_ms(")
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return Err(QidError::Config {
            message: "storage.file.flush_mode must be immediate or interval_ms(N)".to_string(),
        });
    };
    let interval = inner.parse::<u64>().map_err(|_| QidError::Config {
        message: "storage.file.flush_mode interval_ms(N) must contain a positive integer"
            .to_string(),
    })?;
    if interval == 0 {
        return Err(QidError::Config {
            message: "storage.file.flush_mode interval must be greater than zero".to_string(),
        });
    }
    Ok(Some(interval))
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageCacheConfig {
    #[serde(default = "default_ops_cache_kind")]
    pub kind: String,
    #[serde(default)]
    pub url_env: Option<String>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default = "default_ops_cache_key_prefix")]
    pub key_prefix: String,
    #[serde(default = "default_ops_cache_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl Default for StorageCacheConfig {
    fn default() -> Self {
        Self {
            kind: default_ops_cache_kind(),
            url_env: None,
            endpoints: Vec::new(),
            key_prefix: default_ops_cache_key_prefix(),
            ttl_seconds: default_ops_cache_ttl_seconds(),
        }
    }
}

impl StorageCacheConfig {
    fn validate(&self) -> QidResult<()> {
        match self.kind.as_str() {
            "disabled" => Ok(()),
            "redis" | "valkey" => {
                if self.key_prefix.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "storage.cache.key_prefix must not be empty".to_string(),
                    });
                }
                if self.ttl_seconds == 0 {
                    return Err(QidError::Config {
                        message: "storage.cache.ttl_seconds must be greater than zero".to_string(),
                    });
                }
                if self.resolve_endpoints()?.is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "storage.cache.kind={} requires endpoints or url_env",
                            self.kind
                        ),
                    });
                }
                Ok(())
            }
            other => Err(QidError::Config {
                message: format!("unsupported storage.cache.kind: {other}"),
            }),
        }
    }

    /// Resolve the cache endpoints from explicit configuration or, when no
    /// endpoints are configured, from `url_env`. A configured but unusable
    /// environment source fails instead of yielding an empty endpoint list.
    pub fn resolve_endpoints(&self) -> QidResult<Vec<String>> {
        if !self.endpoints.is_empty() {
            let mut resolved = Vec::with_capacity(self.endpoints.len());
            for endpoint in &self.endpoints {
                let endpoint = endpoint.trim();
                if endpoint.is_empty() {
                    return Err(QidError::Config {
                        message: "storage.cache.endpoints must not contain blank entries"
                            .to_string(),
                    });
                }
                resolved.push(endpoint.to_string());
            }
            return Ok(resolved);
        }
        match &self.url_env {
            Some(env) => Ok(vec![read_url_env(env, "storage.cache")?]),
            None => Ok(Vec::new()),
        }
    }
}

impl StorageConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        self.file.validate()?;
        self.cache.validate()
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    #[serde(default = "default_crypto_alg")]
    pub default_alg: String,
    #[serde(default)]
    pub key_passphrase_file: Option<String>,
    #[serde(default)]
    pub keyrings: Vec<KeyringConfig>,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            default_alg: default_crypto_alg(),
            key_passphrase_file: None,
            keyrings: Vec::new(),
        }
    }
}

impl CryptoConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if !matches!(self.default_alg.as_str(), "ES256" | "RS256" | "EdDSA") {
            return Err(QidError::Config {
                message: "crypto.default_alg must be ES256, RS256, or EdDSA".to_string(),
            });
        }
        if self
            .key_passphrase_file
            .as_deref()
            .is_some_and(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: "crypto.key_passphrase_file must not be empty".to_string(),
            });
        }

        let mut seen_keyrings = std::collections::HashSet::new();
        for keyring in &self.keyrings {
            keyring.validate()?;
            if !seen_keyrings.insert(&keyring.name) {
                return Err(QidError::Config {
                    message: format!("duplicate crypto keyring: {}", keyring.name),
                });
            }
        }
        Ok(())
    }
}

fn default_crypto_alg() -> String {
    "ES256".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyringConfig {
    pub name: String,
    #[serde(default)]
    pub realm_id: Option<String>,
    #[serde(default)]
    pub purposes: Vec<String>,
    #[serde(default)]
    pub signer: SignerConfig,
    #[serde(default)]
    pub rotation: RotationConfig,
}

impl KeyringConfig {
    fn validate(&self) -> QidResult<()> {
        if self.name.trim().is_empty() {
            return Err(QidError::Config {
                message: "crypto keyring name must not be empty".to_string(),
            });
        }
        if self
            .realm_id
            .as_deref()
            .is_some_and(|realm_id| realm_id.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!("crypto keyring {} realm_id must not be empty", self.name),
            });
        }
        let mut seen_purposes = std::collections::HashSet::new();
        for purpose in &self.purposes {
            if !matches!(
                purpose.as_str(),
                "oidc_token" | "saml_assertion" | "pep_assertion" | "audit_log" | "browser_session"
            ) && purpose
                .strip_prefix("other:")
                .is_none_or(|value| value.trim().is_empty())
            {
                return Err(QidError::Config {
                    message: format!(
                        "crypto keyring {} has unsupported purpose: {purpose}",
                        self.name
                    ),
                });
            }
            if !seen_purposes.insert(purpose) {
                return Err(QidError::Config {
                    message: format!(
                        "crypto keyring {} has duplicate purpose: {purpose}",
                        self.name
                    ),
                });
            }
        }
        self.signer.validate(&self.name)?;
        self.rotation.validate(&self.name)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    #[serde(default = "default_signer_type")]
    pub r#type: String,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub public_jwk: Option<serde_json::Value>,
    /// Optional remote signing timeout in milliseconds; defaults to 30 seconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            r#type: default_signer_type(),
            uri: None,
            public_jwk: None,
            timeout_ms: None,
        }
    }
}

impl SignerConfig {
    /// Effective timeout for remote signer requests.
    pub fn effective_timeout_ms(&self) -> u64 {
        self.timeout_ms.unwrap_or(30_000)
    }

    fn validate(&self, keyring_name: &str) -> QidResult<()> {
        match self.r#type.as_str() {
            "local" => {
                if self.timeout_ms.is_some() {
                    return Err(QidError::Config {
                        message: format!(
                            "crypto keyring {keyring_name} local signer must not set timeout_ms"
                        ),
                    });
                }
                if self.uri.is_some() {
                    return Err(QidError::Config {
                        message: format!(
                            "crypto keyring {keyring_name} local signer must not set uri"
                        ),
                    });
                }
                if self.public_jwk.is_some() {
                    return Err(QidError::Config {
                        message: format!(
                            "crypto keyring {keyring_name} local signer must not set public_jwk"
                        ),
                    });
                }
                Ok(())
            }
            "kms" | "hsm" | "pkcs11" => {
                if self.timeout_ms == Some(0) {
                    return Err(QidError::Config {
                        message: format!(
                            "crypto keyring {keyring_name} remote signer timeout_ms must be greater than zero"
                        ),
                    });
                }
                let uri = self.uri.as_deref().unwrap_or_default();
                if uri.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "crypto keyring {keyring_name} signer {} requires uri",
                            self.r#type
                        ),
                    });
                }
                validate_signer_uri(keyring_name, self.r#type.as_str(), uri)?;
                validate_remote_signer_public_jwk(keyring_name, self.public_jwk.as_ref())
            }
            other => Err(QidError::Config {
                message: format!(
                    "crypto keyring {keyring_name} has unsupported signer type: {other}"
                ),
            }),
        }
    }
}

fn validate_remote_signer_public_jwk(
    keyring_name: &str,
    public_jwk: Option<&serde_json::Value>,
) -> QidResult<()> {
    let jwk = public_jwk.ok_or_else(|| QidError::Config {
        message: format!("crypto keyring {keyring_name} remote signer requires public_jwk"),
    })?;
    let object = jwk.as_object().ok_or_else(|| QidError::Config {
        message: format!("crypto keyring {keyring_name} public_jwk must be an object"),
    })?;
    if let Some(member) = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
        .into_iter()
        .find(|member| object.contains_key(*member))
    {
        return Err(QidError::Config {
            message: format!(
                "crypto keyring {keyring_name} public_jwk must not contain private member {member}"
            ),
        });
    }
    for required in ["kty", "kid", "alg"] {
        if object
            .get(required)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            return Err(QidError::Config {
                message: format!(
                    "crypto keyring {keyring_name} public_jwk.{required} must not be empty"
                ),
            });
        }
    }
    if object
        .get("use")
        .is_some_and(|value| value.as_str() != Some("sig"))
    {
        return Err(QidError::Config {
            message: format!(
                "crypto keyring {keyring_name} public_jwk.use must be sig when present"
            ),
        });
    }
    if object
        .get("kid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        != keyring_name
    {
        return Err(QidError::Config {
            message: format!(
                "crypto keyring {keyring_name} public_jwk.kid must match keyring name"
            ),
        });
    }
    match object
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
    {
        "RS256" => {
            require_jwk_member(keyring_name, object, "n")?;
            require_jwk_member(keyring_name, object, "e")?;
            validate_rsa_key_size(keyring_name, object)
        }
        "ES256" => {
            require_jwk_member(keyring_name, object, "crv")?;
            require_jwk_member(keyring_name, object, "x")?;
            require_jwk_member(keyring_name, object, "y")
        }
        "EdDSA" => {
            require_jwk_member(keyring_name, object, "crv")?;
            require_jwk_member(keyring_name, object, "x")
        }
        other => Err(QidError::Config {
            message: format!(
                "crypto keyring {keyring_name} public_jwk alg must be RS256, ES256, or EdDSA, got {other}"
            ),
        }),
    }
}

/// Reject RSA keys with modulus < 2048 bits (§17.2 weak RSA key rejection).
fn validate_rsa_key_size(
    keyring_name: &str,
    object: &serde_json::Map<String, serde_json::Value>,
) -> QidResult<()> {
    let n_str = object
        .get("n")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    use base64::Engine;
    let n_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(n_str)
        .map_err(|_| QidError::Config {
            message: format!("crypto keyring {keyring_name} public_jwk.n is not valid base64url"),
        })?;
    let bit_length = n_bytes.len() * 8;
    if bit_length < 2048 {
        return Err(QidError::Config {
            message: format!(
                "crypto keyring {keyring_name} RSA key is only {bit_length} bits; minimum is 2048"
            ),
        });
    }
    Ok(())
}

fn require_jwk_member(
    keyring_name: &str,
    object: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> QidResult<()> {
    if object
        .get(member)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        return Err(QidError::Config {
            message: format!("crypto keyring {keyring_name} public_jwk.{member} must not be empty"),
        });
    }
    Ok(())
}

fn validate_signer_uri(keyring_name: &str, signer_type: &str, uri: &str) -> QidResult<()> {
    let expected_scheme = match signer_type {
        "kms" => "kms://",
        "hsm" => "hsm://",
        "pkcs11" => "pkcs11://",
        _ => {
            return Err(QidError::Config {
                message: format!(
                    "crypto keyring {keyring_name} has unexpected signer type for URI validation"
                ),
            });
        }
    };
    let cloud_kms_scheme = signer_type == "kms"
        && ["aws-kms://", "gcp-kms://", "azure-kms://"]
            .iter()
            .any(|scheme| uri.starts_with(scheme));
    if uri.starts_with(expected_scheme) || cloud_kms_scheme {
        return Ok(());
    }
    Err(QidError::Config {
        message: format!(
            "crypto keyring {keyring_name} signer {signer_type} uri must use {expected_scheme}"
        ),
    })
}

fn default_signer_type() -> String {
    "local".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RotationConfig {
    #[serde(default = "default_overlap_days")]
    pub overlap_days: u64,
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u64,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            overlap_days: default_overlap_days(),
            max_age_days: default_max_age_days(),
        }
    }
}

impl RotationConfig {
    fn validate(&self, keyring_name: &str) -> QidResult<()> {
        if self.max_age_days == 0 {
            return Err(QidError::Config {
                message: format!(
                    "crypto keyring {keyring_name} rotation.max_age_days must be greater than zero"
                ),
            });
        }
        if self.overlap_days > self.max_age_days {
            return Err(QidError::Config {
                message: format!(
                    "crypto keyring {keyring_name} rotation.overlap_days must not exceed max_age_days"
                ),
            });
        }
        Ok(())
    }
}

fn default_overlap_days() -> u64 {
    14
}

fn default_max_age_days() -> u64 {
    90
}
