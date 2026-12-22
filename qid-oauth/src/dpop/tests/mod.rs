//! DPoP and private_key_jwt tests.

use axum::http::{HeaderMap, HeaderValue};
use base64::Engine;
use qid_core::cache::SharedCache;
use qid_core::dpop::DpopState;
use qid_core::error::QidError;
use qid_core::util::now_seconds;
use qid_crypto::{Jwk, LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
use qid_ops::{
    CacheBackendConfig, CacheBackendKind, RedisLikeCache, RedisLikeCommand, RedisLikeTransport,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
fn test_signer() -> LocalSigner {
    LocalSigner::from_secret("test", b"test-secret-for-unit-tests")
}

fn dpop_private_pem_and_jwk() -> (String, Jwk) {
    static KEY: OnceLock<(String, Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("dpop-test-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

/// Helper: base64url-encode a JSON value to produce a JWT segment.
fn b64_encode_json(val: &serde_json::Value) -> String {
    let json = serde_json::to_string(val).expect("serialization failed");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes())
}

/// Sign a JWT over the caller's exact header JSON text.
///
/// Unlike `build_jwt`, this preserves header members that `Jwk` does not model,
/// such as private key members in a proof's embedded JWK.
fn build_jwt_with_raw_header(header_json: &str, payload: &serde_json::Value) -> String {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    let (private_pem, _) = dpop_private_pem_and_jwk();
    let signing_input = format!(
        "{}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header_json.as_bytes()),
        b64_encode_json(payload)
    );
    let signature: Signature = SigningKey::from_pkcs8_pem(&private_pem)
        .expect("test DPoP key should parse")
        .sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// Build an unvalidated three-part JWT from header and payload JSON values.
fn build_jwt(header: &serde_json::Value, payload: &serde_json::Value) -> String {
    let (private_pem, _) = dpop_private_pem_and_jwk();
    let Some(jwk_value) = header.get("jwk").cloned() else {
        return format!(
            "{}.{}.dummy_signature",
            b64_encode_json(header),
            b64_encode_json(payload)
        );
    };
    let Ok(jwk) = serde_json::from_value::<Jwk>(jwk_value) else {
        return format!(
            "{}.{}.dummy_signature",
            b64_encode_json(header),
            b64_encode_json(payload)
        );
    };
    let typ = header
        .get("typ")
        .and_then(|value| value.as_str())
        .unwrap_or("JWT");
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, typ, payload)
        .expect("DPoP proof signing failed")
}

fn dpop_header() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": serde_json::to_value(jwk).expect("JWK serialization failed"),
    })
}

fn private_key_jwt_header() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({
        "typ": "JWT",
        "alg": "ES256",
        "jwk": serde_json::to_value(jwk).expect("JWK serialization failed"),
    })
}

fn private_key_jwt_jwks() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({
        "keys": [serde_json::to_value(jwk).expect("JWK serialization failed")]
    })
}

#[derive(Default)]
struct RecordingReplayExpiry(Mutex<Option<u64>>);

impl RecordingReplayExpiry {
    fn record(&self, ttl_seconds: u64) {
        *self.0.lock().unwrap() = Some(now_seconds() + ttl_seconds);
    }

    fn assert_covers(&self, iat: u64) {
        let expires_at = self
            .0
            .lock()
            .unwrap()
            .expect("replay expiry was not recorded");
        assert!(
            expires_at > iat + 120,
            "replay expiry {expires_at} must cover the last accepted second {}",
            iat + 120
        );
    }
}

impl SharedCache for RecordingReplayExpiry {
    fn get(&self, _: &str) -> Option<Vec<u8>> {
        unreachable!()
    }

    fn set(&self, _: &str, _: Vec<u8>, _: u64) -> qid_core::QidResult<()> {
        unreachable!()
    }

    fn set_if_absent(&self, _: &str, _: Vec<u8>, ttl_seconds: u64) -> qid_core::QidResult<bool> {
        self.record(ttl_seconds);
        Ok(true)
    }

    fn delete(&self, _: &str) {
        unreachable!()
    }

    fn take(&self, _: &str) -> Option<Vec<u8>> {
        unreachable!()
    }
}

struct MemoryRedisLikeTransport {
    values: BTreeMap<String, Vec<u8>>,
    replay_expiry: Arc<RecordingReplayExpiry>,
}

impl RedisLikeTransport for MemoryRedisLikeTransport {
    fn execute(
        &mut self,
        command: RedisLikeCommand,
    ) -> Result<Option<Vec<u8>>, qid_core::QidError> {
        match command {
            RedisLikeCommand::Get { key } => Ok(self.values.get(&key).cloned()),
            RedisLikeCommand::SetEx { key, value, .. } => {
                self.values.insert(key, value);
                Ok(None)
            }
            RedisLikeCommand::SetNxEx {
                key,
                value,
                ttl_seconds,
            } => {
                if let std::collections::btree_map::Entry::Vacant(entry) = self.values.entry(key) {
                    entry.insert(value);
                    self.replay_expiry.record(ttl_seconds);
                    Ok(Some(b"OK".to_vec()))
                } else {
                    Ok(None)
                }
            }
            RedisLikeCommand::Del { key } => {
                self.values.remove(&key);
                Ok(None)
            }
            RedisLikeCommand::Ping => Ok(Some(b"PONG".to_vec())),
        }
    }
}

fn dpop_cache(
    replay_expiry: Arc<RecordingReplayExpiry>,
) -> RedisLikeCache<MemoryRedisLikeTransport> {
    RedisLikeCache::new(
        CacheBackendConfig {
            kind: CacheBackendKind::Redis,
            endpoints: vec!["redis://127.0.0.1:6379".to_string()],
            key_prefix: "qid".to_string(),
            ttl_seconds: 120,
        },
        MemoryRedisLikeTransport {
            values: BTreeMap::new(),
            replay_expiry,
        },
    )
    .unwrap()
}

mod htu;
mod private_key_jwt;
mod proof;
mod replay;
