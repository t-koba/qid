use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct MemoryRedisLikeTransport {
    values: BTreeMap<String, Vec<u8>>,
    ttls: BTreeMap<String, u64>,
    fail_ping: bool,
    last_command: Option<RedisLikeCommand>,
}

impl RedisLikeTransport for MemoryRedisLikeTransport {
    fn execute(
        &mut self,
        command: RedisLikeCommand,
    ) -> Result<Option<Vec<u8>>, qid_core::QidError> {
        self.last_command = Some(command.clone());
        match command {
            RedisLikeCommand::Get { key } => Ok(self.values.get(&key).cloned()),
            RedisLikeCommand::SetEx {
                key,
                ttl_seconds,
                value,
            } => {
                self.values.insert(key.clone(), value);
                self.ttls.insert(key, ttl_seconds);
                Ok(None)
            }
            RedisLikeCommand::SetNxEx {
                key,
                ttl_seconds,
                value,
            } => {
                if self.values.contains_key(&key) {
                    Ok(None)
                } else {
                    self.values.insert(key.clone(), value);
                    self.ttls.insert(key, ttl_seconds);
                    Ok(Some(b"OK".to_vec()))
                }
            }
            RedisLikeCommand::Del { key } => {
                self.values.remove(&key);
                self.ttls.remove(&key);
                Ok(None)
            }
            RedisLikeCommand::Ping => {
                if self.fail_ping {
                    Err(qid_core::QidError::Storage {
                        message: "redis unavailable".to_string(),
                    })
                } else {
                    Ok(Some(b"PONG".to_vec()))
                }
            }
        }
    }

    fn latency_ms(&self) -> Option<u64> {
        Some(7)
    }
}

#[test]
fn cache_config_requires_endpoint_for_redis_or_valkey() {
    let config = CacheBackendConfig {
        kind: CacheBackendKind::Redis,
        endpoints: Vec::new(),
        key_prefix: "qid".to_string(),
        ttl_seconds: 60,
    };

    assert!(config.validate().is_err());

    let disabled = CacheBackendConfig {
        kind: CacheBackendKind::Disabled,
        endpoints: Vec::new(),
        key_prefix: String::new(),
        ttl_seconds: 0,
    };
    disabled.validate().unwrap();
}

#[test]
fn redis_like_cache_hashes_keys_clamps_ttl_and_deletes() {
    let config = CacheBackendConfig {
        kind: CacheBackendKind::Valkey,
        endpoints: vec!["valkey://127.0.0.1:6379".to_string()],
        key_prefix: "qid".to_string(),
        ttl_seconds: 30,
    };
    let key = CacheKey::new("session", b"user@example.com").unwrap();
    let rendered_key = key.render(&config).unwrap();
    assert!(!rendered_key.contains("user@example.com"));
    assert!(rendered_key.starts_with("qid:session:"));

    let mut cache = RedisLikeCache::new(config, MemoryRedisLikeTransport::default()).unwrap();
    cache
        .put(CachePut {
            key: key.clone(),
            value: b"cached-session".to_vec(),
            ttl_seconds: 60,
        })
        .unwrap();
    assert_eq!(cache.get(&key).unwrap(), Some(b"cached-session".to_vec()));
    assert_eq!(cache.transport.ttls.get(&rendered_key), Some(&30));

    cache.delete(&key).unwrap();
    assert_eq!(cache.get(&key).unwrap(), None);
}

#[test]
fn redis_like_cache_put_if_absent_is_atomic_replay_guard() {
    let config = CacheBackendConfig {
        kind: CacheBackendKind::Redis,
        endpoints: vec!["redis://127.0.0.1:6379".to_string()],
        key_prefix: "qid".to_string(),
        ttl_seconds: 120,
    };
    let key = CacheKey::new("dpop_jti", b"jti-1").unwrap();
    let mut cache = RedisLikeCache::new(config, MemoryRedisLikeTransport::default()).unwrap();

    let first = cache
        .put_if_absent(CachePut {
            key: key.clone(),
            value: b"seen".to_vec(),
            ttl_seconds: 120,
        })
        .unwrap();
    let second = cache
        .put_if_absent(CachePut {
            key,
            value: b"seen".to_vec(),
            ttl_seconds: 120,
        })
        .unwrap();

    assert!(first);
    assert!(!second);
}

#[test]
fn redis_like_cache_health_reports_backend_failure() {
    let config = CacheBackendConfig {
        kind: CacheBackendKind::Redis,
        endpoints: vec!["redis://127.0.0.1:6379".to_string()],
        key_prefix: "qid".to_string(),
        ttl_seconds: 30,
    };
    let transport = MemoryRedisLikeTransport {
        fail_ping: true,
        ..MemoryRedisLikeTransport::default()
    };
    let mut cache = RedisLikeCache::new(config, transport).unwrap();

    let health = cache.health();

    assert!(!health.healthy);
    assert_eq!(health.backend, CacheBackendKind::Redis);
    assert_eq!(health.latency_ms, Some(7));
    assert!(
        health
            .reason
            .unwrap_or_default()
            .contains("redis unavailable")
    );
}
