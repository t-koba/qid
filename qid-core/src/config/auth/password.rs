use super::*;

/// The only password hash algorithm the product creates. Verification
/// accepts the algorithms an imported credential may carry, but a
/// credential the product creates is always Argon2id.
pub const PASSWORD_HASH_ALGORITHM: &str = "argon2id";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PasswordConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The algorithm the product creates credentials with. The product
    /// creates Argon2id hashes only, so any other value names a capability
    /// the product does not have and is a configuration error.
    #[serde(default = "default_password_hash")]
    pub hash: String,
    /// How many failed password logins lock the account.
    #[serde(default = "default_max_failed_attempts")]
    pub max_failed_attempts: u32,
    /// How long the account stays locked.
    #[serde(default = "default_lockout_duration_seconds")]
    pub lockout_duration_seconds: u64,
    /// How many failed password logins the realm accepts within the
    /// lockout window. A realm that has spent this budget refuses further
    /// password logins until the window passes, so neither a password
    /// spray nor a mass lockout runs without bound.
    #[serde(default = "default_max_failed_attempts_per_realm")]
    pub max_failed_attempts_per_realm: u32,
    /// Per-realm Argon2id cost calibration. INTEROP §3 requires that these
    /// factors be tuned to the deployment's CPU/memory budget rather than
    /// hard-coded to the upstream library defaults. Verification always
    /// honours the parameters embedded in the stored hash, and a credential
    /// whose parameters differ from this cost is rehashed with it at the
    /// next successful login.
    #[serde(default)]
    pub argon2id: Argon2idCostConfig,
    /// Optional external secret keys; omitted means unpeppered creation.
    #[serde(default)]
    pub pepper: Option<PasswordPepperConfig>,
    /// Opt-in prospective-password screening; omission performs no screening.
    #[serde(default)]
    pub screening: Option<PasswordScreeningConfig>,
}

/// Key IDs are 1–8 UTF-8 bytes (the native Argon2 keyid limit).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PasswordPepperConfig {
    pub active: String,
    pub keys: std::collections::BTreeMap<String, PasswordSecretSource>,
}

/// Exactly one source, never inline secret bytes. File contents are read verbatim.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
pub enum PasswordSecretSource {
    Env { env: String },
    File { file: String },
}

impl PasswordPepperConfig {
    pub fn validate(&self) -> QidResult<()> {
        let valid = self.keys.contains_key(&self.active)
            && self.keys.iter().all(|(id, source)| {
                !id.is_empty()
                    && id.len() <= 8
                    && match source {
                        PasswordSecretSource::Env { env: name } => {
                            !name.is_empty() && !name.contains(['=', '\0'])
                        }
                        PasswordSecretSource::File { file: path } => {
                            !path.is_empty() && !path.contains('\0')
                        }
                    }
            });
        if !valid {
            return Err(QidError::Config {
                message: "invalid password pepper key IDs, active key or secret source".into(),
            });
        }
        Ok(())
    }
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            hash: default_password_hash(),
            max_failed_attempts: default_max_failed_attempts(),
            lockout_duration_seconds: default_lockout_duration_seconds(),
            max_failed_attempts_per_realm: default_max_failed_attempts_per_realm(),
            argon2id: Argon2idCostConfig::default(),
            pepper: None,
            screening: None,
        }
    }
}

impl PasswordConfig {
    /// The password policy a realm states. Every setting here has an
    /// effect: the hash algorithm names the one the product creates, and
    /// the lockout limits are the ones the realm's password logins
    /// enforce.
    pub fn validate(&self, realm_id: &str) -> QidResult<()> {
        if let Some(screening) = &self.screening {
            screening.validate()?;
        }
        if let Some(pepper) = &self.pepper {
            pepper.validate()?;
        }
        if self.hash != PASSWORD_HASH_ALGORITHM {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.hash must be \
                     {PASSWORD_HASH_ALGORITHM} (got {})",
                    self.hash
                ),
            });
        }
        if self.max_failed_attempts == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.max_failed_attempts must be at least 1"
                ),
            });
        }
        if self.lockout_duration_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.lockout_duration_seconds must be \
                     at least 1"
                ),
            });
        }
        if self.max_failed_attempts_per_realm == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.max_failed_attempts_per_realm \
                     must be at least 1"
                ),
            });
        }
        if self.argon2id.time_cost == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.argon2id.time_cost must be at \
                     least 1"
                ),
            });
        }
        if self.argon2id.parallelism == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.argon2id.parallelism must be at \
                     least 1"
                ),
            });
        }
        if u64::from(self.argon2id.memory_kib) < 8 * u64::from(self.argon2id.parallelism) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} authentication.password.argon2id.memory_kib must be at \
                     least 8 KiB per lane"
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Argon2idCostConfig {
    #[serde(default = "default_argon2id_memory_kib")]
    pub memory_kib: u32,
    #[serde(default = "default_argon2id_time_cost")]
    pub time_cost: u32,
    #[serde(default = "default_argon2id_parallelism")]
    pub parallelism: u32,
}

impl Default for Argon2idCostConfig {
    fn default() -> Self {
        Self {
            memory_kib: default_argon2id_memory_kib(),
            time_cost: default_argon2id_time_cost(),
            parallelism: default_argon2id_parallelism(),
        }
    }
}

fn default_argon2id_memory_kib() -> u32 {
    19_456
}

fn default_argon2id_time_cost() -> u32 {
    2
}

fn default_argon2id_parallelism() -> u32 {
    1
}

fn default_password_hash() -> String {
    PASSWORD_HASH_ALGORITHM.to_string()
}

fn default_max_failed_attempts() -> u32 {
    5
}

fn default_lockout_duration_seconds() -> u64 {
    300
}

fn default_max_failed_attempts_per_realm() -> u32 {
    100
}
