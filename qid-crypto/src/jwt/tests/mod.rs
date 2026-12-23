use super::*;

use crate::keyring::{
    RemoteSignerHealth, RemoteSignerProvider, RemoteSigningRequest, RemoteSigningResponse,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};

use p256::ecdsa::{Signature as Es256Signature, SigningKey as Es256SigningKey};

use p256::pkcs8::DecodePrivateKey;

use qid_core::jwt::Audience;

use std::sync::Mutex;

struct JwtRecordingRemoteSigner {
    signing_input: Mutex<Option<Vec<u8>>>,
    response_key_id: String,
    response_algorithm: String,
}

impl JwtRecordingRemoteSigner {
    fn new() -> Self {
        Self {
            signing_input: Mutex::new(None),
            response_key_id: "kms-key-1".to_string(),
            response_algorithm: "ES256".to_string(),
        }
    }
}

impl crate::keyring::RemoteSignerTransport for JwtRecordingRemoteSigner {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.provider, RemoteSignerProvider::Kms);
        assert_eq!(request.key_id, "kms-key-1");
        assert_eq!(request.algorithm, "ES256");
        *self.signing_input.lock().expect("mutex poisoned") = Some(request.signing_input);
        Ok(RemoteSigningResponse {
            key_id: self.response_key_id.clone(),
            algorithm: self.response_algorithm.clone(),
            signature: b"remote-signature".to_vec(),
        })
    }

    fn health(&self, _config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        Ok(RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 1,
        })
    }
}

struct Es256RemoteJwtTransport {
    signing_key: Es256SigningKey,
}

impl crate::keyring::RemoteSignerTransport for Es256RemoteJwtTransport {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.key_id, "kms-key-1");
        assert_eq!(request.algorithm, "ES256");
        assert!(
            std::str::from_utf8(&request.signing_input)
                .unwrap()
                .contains('.')
        );
        let signature: Es256Signature =
            p256::ecdsa::signature::Signer::sign(&self.signing_key, &request.signing_input);
        Ok(RemoteSigningResponse {
            key_id: request.key_id,
            algorithm: request.algorithm,
            signature: signature.to_bytes().to_vec(),
        })
    }

    fn health(&self, _config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        Ok(RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 1,
        })
    }
}

fn remote_config() -> RemoteSignerConfig {
    RemoteSignerConfig {
        provider: RemoteSignerProvider::Kms,
        key_id: "kms-key-1".to_string(),
        algorithm: "ES256".to_string(),
        endpoint: "https://kms.example/sign".to_string(),
        health_check_required: false,
        timeout_ms: 500,
    }
}

mod audience;
mod claims;
mod decode;
mod header;
mod jwk;
mod remote;
mod verify;
