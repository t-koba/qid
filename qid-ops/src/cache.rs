use crate::{bad_request, sha256_hex};
use qid_core::error::QidResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheBackendConfig {
    pub kind: CacheBackendKind,
    pub endpoints: Vec<String>,
    pub key_prefix: String,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackendKind {
    Disabled,
    Redis,
    Valkey,
}

impl CacheBackendConfig {
    pub fn validate(&self) -> QidResult<()> {
        if self.kind == CacheBackendKind::Disabled {
            return Ok(());
        }
        if self.endpoints.is_empty() {
            return Err(bad_request("Cache backend requires at least one endpoint"));
        }
        if self.key_prefix.trim().is_empty() {
            return Err(bad_request("Cache key prefix must not be empty"));
        }
        if self.ttl_seconds == 0 {
            return Err(bad_request("Cache TTL must be greater than zero"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheKey {
    pub namespace: String,
    pub digest: String,
}

impl CacheKey {
    pub fn new(namespace: impl Into<String>, material: impl AsRef<[u8]>) -> QidResult<Self> {
        let namespace = namespace.into();
        if namespace.trim().is_empty() {
            return Err(bad_request("Cache namespace must not be empty"));
        }
        Ok(Self {
            namespace,
            digest: sha256_hex(material),
        })
    }

    pub fn render(&self, config: &CacheBackendConfig) -> QidResult<String> {
        config.validate()?;
        Ok(format!(
            "{}:{}:{}",
            config.key_prefix.trim_matches(':'),
            self.namespace,
            self.digest
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheEntry {
    pub value: Vec<u8>,
    pub expires_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachePut {
    pub key: CacheKey,
    pub value: Vec<u8>,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheHealth {
    pub healthy: bool,
    pub backend: CacheBackendKind,
    pub endpoint_count: usize,
    pub latency_ms: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RedisLikeCommand {
    Get {
        key: String,
    },
    SetEx {
        key: String,
        ttl_seconds: u64,
        value: Vec<u8>,
    },
    SetNxEx {
        key: String,
        ttl_seconds: u64,
        value: Vec<u8>,
    },
    Del {
        key: String,
    },
    Ping,
}

pub trait RedisLikeTransport {
    fn execute(&mut self, command: RedisLikeCommand)
    -> Result<Option<Vec<u8>>, qid_core::QidError>;
    fn latency_ms(&self) -> Option<u64> {
        None
    }
}

pub struct RedisLikeCache<T> {
    config: CacheBackendConfig,
    transport: T,
}

impl<T: RedisLikeTransport> RedisLikeCache<T> {
    pub fn new(config: CacheBackendConfig, transport: T) -> QidResult<Self> {
        config.validate()?;
        if config.kind == CacheBackendKind::Disabled {
            return Err(bad_request(
                "Redis-like cache requires redis or valkey backend",
            ));
        }
        Ok(Self { config, transport })
    }

    pub fn put(&mut self, put: CachePut) -> QidResult<()> {
        if put.ttl_seconds == 0 {
            return Err(bad_request("Cache put TTL must be greater than zero"));
        }
        if put.value.is_empty() {
            return Err(bad_request("Cache value must not be empty"));
        }
        let key = put.key.render(&self.config)?;
        self.transport.execute(RedisLikeCommand::SetEx {
            key,
            ttl_seconds: put.ttl_seconds.min(self.config.ttl_seconds),
            value: put.value,
        })?;
        Ok(())
    }

    pub fn put_if_absent(&mut self, mut put: CachePut) -> QidResult<bool> {
        put.ttl_seconds = put.ttl_seconds.min(self.config.ttl_seconds);
        self.put_if_absent_with_exact_ttl(put)
    }

    /// Insert atomically with the caller's TTL, without applying the cache TTL cap.
    /// Use for replay records that must live until a protocol deadline.
    pub fn put_if_absent_with_exact_ttl(&mut self, put: CachePut) -> QidResult<bool> {
        if put.ttl_seconds == 0 {
            return Err(bad_request("Cache put TTL must be greater than zero"));
        }
        if put.value.is_empty() {
            return Err(bad_request("Cache value must not be empty"));
        }
        let key = put.key.render(&self.config)?;
        let response = self.transport.execute(RedisLikeCommand::SetNxEx {
            key,
            ttl_seconds: put.ttl_seconds,
            value: put.value,
        })?;
        Ok(response.as_deref() == Some(b"OK"))
    }

    pub fn get(&mut self, key: &CacheKey) -> QidResult<Option<Vec<u8>>> {
        let key = key.render(&self.config)?;
        self.transport.execute(RedisLikeCommand::Get { key })
    }

    pub fn delete(&mut self, key: &CacheKey) -> QidResult<()> {
        let key = key.render(&self.config)?;
        self.transport.execute(RedisLikeCommand::Del { key })?;
        Ok(())
    }

    pub fn health(&mut self) -> CacheHealth {
        match self.transport.execute(RedisLikeCommand::Ping) {
            Ok(_) => CacheHealth {
                healthy: true,
                backend: self.config.kind.clone(),
                endpoint_count: self.config.endpoints.len(),
                latency_ms: self.transport.latency_ms(),
                reason: None,
            },
            Err(reason) => CacheHealth {
                healthy: false,
                backend: self.config.kind.clone(),
                endpoint_count: self.config.endpoints.len(),
                latency_ms: self.transport.latency_ms(),
                reason: Some(reason.to_string()),
            },
        }
    }
}

#[cfg(test)]
#[path = "cache/tests.rs"]
mod tests;
