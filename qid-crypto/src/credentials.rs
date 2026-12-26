//! Resolved realm password credentials. Sources are snapshotted, never hot-reloaded.
use std::{collections::BTreeMap, sync::Arc};

use argon2::{
    Algorithm, Argon2, KeyId, ParamsBuilder, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use qid_core::{
    config::{PasswordConfig, PasswordSecretSource, QidConfig},
    error::{QidError, QidResult},
    models::PasswordCredential,
    state::{PasswordCredentials, SharedState},
};
use zeroize::Zeroizing;

use crate::password::{
    ARGON2ID_ALGORITHM, Argon2idParams, hash_password_with_params, verify_password_credential,
};

/// One resolved owner for creation, verification and progressive migration.
/// Deliberately has no Debug/Serialize implementation: secret bytes stay private.
pub struct CredentialContext {
    min_length: usize,
    screening: Option<crate::screening::PasswordScreening>,
    cost: Argon2idParams,
    active: Option<String>,
    keys: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

fn config_error() -> QidError {
    QidError::Config {
        message: "password pepper secret source unavailable, empty or invalid".into(),
    }
}

impl CredentialContext {
    pub fn resolve(config: &PasswordConfig) -> QidResult<Self> {
        Self::resolve_with(config, |source| match source {
            PasswordSecretSource::Env { env } => std::env::var(env)
                .map(|value| Zeroizing::new(value.into_bytes()))
                .map_err(|_| config_error()),
            PasswordSecretSource::File { file } => std::fs::read(file)
                .map(Zeroizing::new)
                .map_err(|_| config_error()),
        })
    }

    fn resolve_with(
        config: &PasswordConfig,
        mut read: impl FnMut(&PasswordSecretSource) -> QidResult<Zeroizing<Vec<u8>>>,
    ) -> QidResult<Self> {
        config.validate("credential context")?;
        argon2::Params::new(
            config.argon2id.memory_kib,
            config.argon2id.time_cost,
            config.argon2id.parallelism,
            Some(32),
        )
        .map_err(|_| config_error())?;
        let mut context = Self::unpeppered(Argon2idParams::from_cost(&config.argon2id));
        context.min_length = config.min_length;
        context.screening = config
            .screening
            .as_ref()
            .map(crate::screening::PasswordScreening::new)
            .transpose()?;
        if let Some(pepper) = &config.pepper {
            for (id, source) in &pepper.keys {
                let secret = read(source).map_err(|_| config_error())?;
                if secret.is_empty() {
                    return Err(config_error());
                }
                // Validate the native library's secret-length constraint before writes.
                Argon2::new_with_secret(
                    &secret,
                    Algorithm::Argon2id,
                    Version::V0x13,
                    argon2::Params::default(),
                )
                .map_err(|_| config_error())?;
                context.keys.insert(id.clone(), secret);
            }
            context.active = Some(pepper.active.clone());
        }
        Ok(context)
    }

    /// Low-level unconfigured operations; tagged credentials still fail closed.
    pub fn unpeppered(cost: Argon2idParams) -> Self {
        Self {
            min_length: PasswordConfig::default().min_length,
            screening: None,
            cost,
            active: None,
            keys: BTreeMap::new(),
        }
    }
}

#[async_trait::async_trait]
impl PasswordCredentials for CredentialContext {
    async fn prepare(&self, plaintext: &str) -> QidResult<String> {
        if plaintext.chars().count() < self.min_length {
            return Err(QidError::BadRequest {
                message: "password_too_short".into(),
            });
        }
        if let Some(screening) = &self.screening {
            screening.check(plaintext).await?;
        }
        self.hash(plaintext)
    }
    fn hash(&self, plaintext: &str) -> QidResult<String> {
        let result = (|| -> anyhow::Result<String> {
            let Some(id) = &self.active else {
                return hash_password_with_params(plaintext, &self.cost);
            };
            let secret = self
                .keys
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("missing active key"))?;
            let mut builder = ParamsBuilder::new();
            builder
                .m_cost(self.cost.memory_kib)
                .t_cost(self.cost.time_cost)
                .p_cost(self.cost.parallelism)
                .output_len(self.cost.output_len as usize)
                .keyid(
                    KeyId::try_from(id.as_bytes())
                        .map_err(|_| anyhow::anyhow!("invalid key ID"))?,
                );
            let argon = Argon2::new_with_secret(
                secret,
                Algorithm::Argon2id,
                Version::V0x13,
                builder
                    .build()
                    .map_err(|_| anyhow::anyhow!("invalid cost"))?,
            )
            .map_err(|_| anyhow::anyhow!("invalid secret"))?;
            let material = Zeroizing::new(plaintext.as_bytes().to_vec());
            Ok(argon
                .hash_password(&material, &SaltString::generate(&mut OsRng))
                .map_err(|_| anyhow::anyhow!("hashing failed"))?
                .to_string())
        })();
        result.map_err(|_| QidError::Internal {
            message: "password hashing failed".into(),
        })
    }

    fn verify(&self, plaintext: &str, credential: &PasswordCredential) -> (bool, bool) {
        // Parse the selector before dispatching algorithms; a tag can never fall back.
        let parsed = PasswordHash::new(&credential.hash).ok();
        let Some(selector) = parsed
            .as_ref()
            .and_then(|parsed| parsed.params.get("keyid"))
        else {
            let verification = verify_password_credential(plaintext, credential, Some(&self.cost));
            return (
                verification.valid,
                verification.valid && (verification.rehash_required || self.active.is_some()),
            );
        };
        let Some(parsed) = parsed.as_ref() else {
            return (false, false);
        };
        let mut buffer = [0; 8];
        let id = match selector
            .b64_decode(&mut buffer)
            .ok()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        {
            Some(id) if !id.is_empty() => id,
            _ => return (false, false),
        };
        let Some(secret) = self.keys.get(id) else {
            return (false, false);
        };
        if credential.algorithm != ARGON2ID_ALGORITHM
            || parsed.algorithm.as_str() != ARGON2ID_ALGORITHM
        {
            return (false, false);
        }
        let Ok(argon) = Argon2::new_with_secret(
            secret,
            Algorithm::Argon2id,
            Version::V0x13,
            argon2::Params::default(),
        ) else {
            return (false, false);
        };
        let material = Zeroizing::new(plaintext.as_bytes().to_vec());
        let valid = argon.verify_password(&material, parsed).is_ok();
        // No active key means no downgrade, even if a retained key somehow exists.
        let rehash = valid
            && self.active.as_ref().is_some_and(|active| {
                active != id
                    || crate::password::stored_argon2id_cost(&credential.hash)
                        != Some((
                            self.cost.memory_kib,
                            self.cost.time_cost,
                            self.cost.parallelism,
                        ))
            });
        (valid, rehash)
    }
}

/// Resolve every configured realm before serving. The state owns one context per realm.
pub fn resolve_password_contexts(
    config: &QidConfig,
) -> QidResult<BTreeMap<String, Arc<dyn PasswordCredentials>>> {
    config
        .realms
        .iter()
        .map(|realm| {
            Ok((
                realm.id.clone(),
                Arc::new(CredentialContext::resolve(&realm.authentication.password)?)
                    as Arc<dyn PasswordCredentials>,
            ))
        })
        .collect()
}

/// Never silently construct an unpeppered owner for a configured pepper.
pub fn realm_password_context<R>(
    state: &SharedState<R>,
    realm: &str,
) -> QidResult<Arc<dyn PasswordCredentials>> {
    if let Some(context) = state.password_credentials.get(realm) {
        return Ok(context.clone());
    }
    let config = &state.require_realm(realm)?.password;
    if config.pepper.is_some() || config.screening.is_some() {
        return Err(config_error());
    }
    Ok(Arc::new(CredentialContext::resolve(config)?))
}

#[cfg(test)]
#[path = "credentials/tests.rs"]
mod tests;
