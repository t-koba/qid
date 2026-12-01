//! AWS KMS ES256 remote signer. The URI selects a key, never an SDK endpoint.

use std::{
    future::Future,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use crate::{
    Jwk,
    keyring::{
        RemoteSignerConfig, RemoteSignerHealth, RemoteSignerProvider, RemoteSignerTransport,
        RemoteSigningRequest, RemoteSigningResponse, validate_remote_signer_config,
    },
};
use aws_sdk_kms::{
    Client,
    operation::{get_public_key::GetPublicKeyOutput, sign::SignOutput},
    primitives::Blob,
    types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec},
};
use p256::{
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    pkcs8::DecodePublicKey,
};
use qid_core::util::base64_url_encode;
use sha2::{Digest, Sha256};
use tokio::{
    runtime::{Builder, Handle, RuntimeFlavor},
    sync::oneshot,
};

const ES256: &str = "ES256";
const KMS_ES256: SigningAlgorithmSpec = SigningAlgorithmSpec::EcdsaSha256;

trait KmsApi: Send + Sync {
    fn get_public_key(&self, key_id: &str) -> Result<GetPublicKeyOutput, String>;
    fn sign_digest(&self, key_id: &str, digest: [u8; 32]) -> Result<SignOutput, String>;
}

/// Drive SDK futures on a dedicated thread. Multi-thread Tokio callers release
/// their scheduler worker while the synchronous signer waits; current-thread
/// callers wait without re-entering or nesting a runtime.
struct KmsRuntime {
    handle: Handle,
    timeout: Duration,
    // Closing this sender stops and drops the runtime on its own thread.
    _shutdown: oneshot::Sender<()>,
}

impl KmsRuntime {
    fn new(timeout: Duration) -> Result<Self, String> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (shutdown, stopped) = oneshot::channel();
        thread::Builder::new()
            .name("qid-aws-kms".to_owned())
            .spawn(move || {
                if let Ok(runtime) = Builder::new_current_thread().enable_all().build()
                    && ready_tx.send(runtime.handle().clone()).is_ok()
                {
                    let _ = runtime.block_on(stopped);
                }
            })
            .map_err(|_| "could not start AWS KMS runtime thread")?;
        Ok(Self {
            handle: ready_rx
                .recv()
                .map_err(|_| "could not start AWS KMS runtime")?,
            timeout,
            _shutdown: shutdown,
        })
    }

    fn run<T: Send + 'static>(
        &self,
        operation: impl Future<Output = Result<T, String>> + Send + 'static,
    ) -> Result<T, String> {
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let timeout = self.timeout;
        self.handle.spawn(async move {
            let result = tokio::time::timeout(timeout, operation)
                .await
                .map_err(|_| "AWS KMS operation timed out".to_owned())
                .and_then(|result| result);
            let _ = result_tx.send(result);
        });
        let result = if Handle::try_current()
            .is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
        {
            tokio::task::block_in_place(|| result_rx.recv())
        } else {
            result_rx.recv()
        };
        result.map_err(|_| "AWS KMS runtime stopped")?
    }
}

struct AwsSdkKmsApi {
    client: Client,
    runtime: KmsRuntime,
}

impl AwsSdkKmsApi {
    fn new(timeout: Duration) -> Result<Self, String> {
        let runtime = KmsRuntime::new(timeout)?;
        let client = runtime.run(async {
            let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
            if config.region().is_none() {
                return Err("AWS KMS region is not configured".to_owned());
            }
            Ok(Client::new(&config))
        })?;
        Ok(Self { client, runtime })
    }
}

impl KmsApi for AwsSdkKmsApi {
    fn get_public_key(&self, key_id: &str) -> Result<GetPublicKeyOutput, String> {
        let request = self.client.get_public_key().key_id(key_id);
        self.runtime.run(async move {
            request
                .send()
                .await
                .map_err(|_| "AWS KMS GetPublicKey failed".to_owned())
        })
    }

    fn sign_digest(&self, key_id: &str, digest: [u8; 32]) -> Result<SignOutput, String> {
        let request = self
            .client
            .sign()
            .key_id(key_id)
            .message(Blob::new(digest))
            .message_type(MessageType::Digest)
            .signing_algorithm(KMS_ES256);
        self.runtime.run(async move {
            request
                .send()
                .await
                .map_err(|_| "AWS KMS Sign failed".to_owned())
        })
    }
}

fn is_key_id(id: &str) -> bool {
    if let Some(hex) = id.strip_prefix("mrk-") {
        return hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn is_alias(id: &str) -> bool {
    id.len() <= 256
        && id.strip_prefix("alias/").is_some_and(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
        })
}

fn arn_resource(id: &str) -> Option<&str> {
    let mut parts = id.strip_prefix("arn:")?.splitn(5, ':');
    let label = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !label(parts.next()?) || parts.next()? != "kms" || !label(parts.next()?) {
        return None;
    }
    let account = parts.next()?;
    if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    parts.next()
}

fn parse_key_uri(uri: &str) -> Result<&str, String> {
    uri.strip_prefix("aws-kms://")
        .filter(|id| {
            is_key_id(id)
                || is_alias(id)
                || arn_resource(id).is_some_and(|resource| {
                    is_alias(resource) || resource.strip_prefix("key/").is_some_and(is_key_id)
                })
        })
        .ok_or_else(|| "expected an aws-kms:// key ID, alias, or KMS ARN".to_owned())
}

fn configured_key_id(config: &RemoteSignerConfig) -> Result<&str, String> {
    validate_remote_signer_config(config).map_err(|err| err.message())?;
    if config.provider != RemoteSignerProvider::Kms || config.algorithm != ES256 {
        return Err("AWS KMS signer requires the KMS provider and ES256".to_owned());
    }
    parse_key_uri(&config.endpoint)
}

fn load_key(api: &impl KmsApi, key_id: &str) -> Result<(String, VerifyingKey), String> {
    let response = api.get_public_key(key_id)?;
    if response.key_spec() != Some(&KeySpec::EccNistP256)
        || response.key_usage() != Some(&KeyUsageType::SignVerify)
        || !response.signing_algorithms().contains(&KMS_ES256)
    {
        return Err(
            "AWS KMS key must support ECC_NIST_P256, SIGN_VERIFY, and ECDSA_SHA_256".to_owned(),
        );
    }
    let arn = response
        .key_id()
        .ok_or("AWS KMS GetPublicKey omitted the key ARN")?;
    let resolved_id = arn_resource(arn)
        .and_then(|resource| resource.strip_prefix("key/"))
        .filter(|id| is_key_id(id))
        .ok_or("AWS KMS GetPublicKey returned an invalid key ARN")?;
    if (is_key_id(key_id) && key_id != resolved_id)
        || (arn_resource(key_id).is_some_and(|resource| resource.starts_with("key/"))
            && key_id != arn)
    {
        return Err("AWS KMS GetPublicKey returned a different key".to_owned());
    }
    let spki = response
        .public_key()
        .ok_or("AWS KMS GetPublicKey omitted the public key")?;
    let key = VerifyingKey::from_public_key_der(spki.as_ref())
        .map_err(|_| "AWS KMS public key is not a valid P-256 SPKI")?;
    Ok((arn.to_owned(), key))
}

fn public_jwk(kid: &str, key: &VerifyingKey) -> Jwk {
    let point = key.to_sec1_point(false);
    Jwk {
        kid: kid.to_owned(),
        alg: Some(ES256.to_owned()),
        kty: "EC".to_owned(),
        crv: Some("P-256".to_owned()),
        x: point.x().map(|x| base64_url_encode(x)),
        y: point.y().map(|y| base64_url_encode(y)),
        n: None,
        e: None,
        use_: Some("sig".to_owned()),
    }
}

struct AwsKmsTransport<A> {
    api: A,
    endpoint: String,
    kid: String,
    key_arn: String,
    key: VerifyingKey,
}

/// Resolve an AWS KMS key and verify that it matches the configured ES256 public JWK.
pub fn connect(
    config: &RemoteSignerConfig,
    jwk: &Jwk,
) -> Result<impl RemoteSignerTransport + Send + Sync + use<>, String> {
    AwsKmsTransport::with_api(config, jwk, AwsSdkKmsApi::new)
}

impl<A: KmsApi> AwsKmsTransport<A> {
    fn with_api(
        config: &RemoteSignerConfig,
        jwk: &Jwk,
        make_api: impl FnOnce(Duration) -> Result<A, String>,
    ) -> Result<Self, String> {
        let key_id = configured_key_id(config)?;
        let api = make_api(Duration::from_millis(config.timeout_ms))?;
        let (key_arn, key) = load_key(&api, key_id)?;
        let expected = public_jwk(&config.key_id, &key);
        if jwk.use_.as_deref().is_some_and(|key_use| key_use != "sig") {
            return Err("configured public JWK use must be sig".to_owned());
        }
        if (
            jwk.kid.as_str(),
            &jwk.alg,
            jwk.kty.as_str(),
            &jwk.crv,
            &jwk.x,
            &jwk.y,
        ) != (
            expected.kid.as_str(),
            &expected.alg,
            expected.kty.as_str(),
            &expected.crv,
            &expected.x,
            &expected.y,
        ) {
            return Err("configured public JWK does not match the AWS KMS key".to_owned());
        }
        Ok(Self {
            api,
            endpoint: config.endpoint.clone(),
            kid: expected.kid,
            key_arn,
            key,
        })
    }

    fn check_binding(
        &self,
        provider: &RemoteSignerProvider,
        kid: &str,
        alg: &str,
        endpoint: Option<&str>,
    ) -> Result<(), String> {
        if *provider != RemoteSignerProvider::Kms
            || kid != self.kid
            || alg != ES256
            || endpoint != Some(&self.endpoint)
        {
            return Err("AWS KMS signer request does not match the configured key".to_owned());
        }
        Ok(())
    }
}

impl<A: KmsApi> RemoteSignerTransport for AwsKmsTransport<A> {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        self.check_binding(
            &request.provider,
            &request.key_id,
            &request.algorithm,
            request.endpoint.as_deref(),
        )?;
        if request.signing_input.is_empty() {
            return Err("AWS KMS signing input must not be empty".to_owned());
        }
        let digest: [u8; 32] = Sha256::digest(&request.signing_input).into();
        // Use the immutable ARN resolved at startup rather than a mutable alias.
        let response = self.api.sign_digest(&self.key_arn, digest)?;
        if response.key_id() != Some(&self.key_arn)
            || response.signing_algorithm() != Some(&KMS_ES256)
        {
            return Err("AWS KMS Sign returned a different key or algorithm".to_owned());
        }
        let signature = response
            .signature()
            .ok_or("AWS KMS Sign omitted the signature")?;
        let signature = Signature::from_der(signature.as_ref())
            .map_err(|_| "AWS KMS returned an invalid ECDSA signature")?;
        self.key
            .verify_prehash(&digest, &signature)
            .map_err(|_| "AWS KMS signature does not verify with the configured key")?;
        Ok(RemoteSigningResponse {
            key_id: self.kid.clone(),
            algorithm: ES256.to_owned(),
            signature: signature.to_bytes().to_vec(),
        })
    }

    fn health(&self, config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        self.check_binding(
            &config.provider,
            &config.key_id,
            &config.algorithm,
            Some(&config.endpoint),
        )?;
        let start = Instant::now();
        let (arn, key) = load_key(&self.api, parse_key_uri(&config.endpoint)?)?;
        Ok(RemoteSignerHealth {
            reachable: true,
            key_available: arn == self.key_arn && key == self.key,
            latency_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{JwtClaims, RemoteJwtSigner, Signer};
    use p256::{
        ecdsa::{SigningKey, signature::hazmat::PrehashSigner},
        pkcs8::EncodePublicKey,
    };

    const KID: &str = "test-kid";
    const ALIAS: &str = "alias/qid/test";
    const KEY_ID: &str = "12345678-1234-1234-1234-123456789012";
    const ARN: &str = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012";

    struct FakeKms {
        key: SigningKey,
        public: GetPublicKeyOutput,
        sign_override: Option<SignOutput>,
    }

    impl FakeKms {
        fn new() -> Self {
            // Public test fixture: scalar 1, whose public point is the P-256 generator.
            let mut scalar = [0; 32];
            scalar[31] = 1;
            let key = SigningKey::from_slice(&scalar).unwrap();
            let spki = key.verifying_key().to_public_key_der().unwrap();
            let public = GetPublicKeyOutput::builder()
                .key_id(ARN)
                .key_spec(KeySpec::EccNistP256)
                .key_usage(KeyUsageType::SignVerify)
                .signing_algorithms(KMS_ES256)
                .public_key(Blob::new(spki.as_bytes()))
                .build();
            Self {
                key,
                public,
                sign_override: None,
            }
        }
    }

    impl KmsApi for FakeKms {
        fn get_public_key(&self, key_id: &str) -> Result<GetPublicKeyOutput, String> {
            assert_eq!(key_id, ALIAS);
            Ok(self.public.clone())
        }

        fn sign_digest(&self, key_id: &str, digest: [u8; 32]) -> Result<SignOutput, String> {
            assert_eq!(key_id, ARN);
            if let Some(output) = &self.sign_override {
                return Ok(output.clone());
            }
            let signature: Signature = self.key.sign_prehash(&digest).unwrap();
            Ok(sign_output(signature.to_der().as_bytes()))
        }
    }

    fn sign_output(der: &[u8]) -> SignOutput {
        SignOutput::builder()
            .key_id(ARN)
            .signing_algorithm(KMS_ES256)
            .signature(Blob::new(der))
            .build()
    }

    fn config() -> RemoteSignerConfig {
        RemoteSignerConfig {
            provider: RemoteSignerProvider::Kms,
            key_id: KID.to_owned(),
            algorithm: ES256.to_owned(),
            endpoint: format!("aws-kms://{ALIAS}"),
            health_check_required: true,
            timeout_ms: 1_000,
        }
    }

    fn jwk() -> Jwk {
        serde_json::from_value(serde_json::json!({
            "kid": KID,
            "alg": "ES256",
            "kty": "EC",
            "crv": "P-256",
            "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
            "use": "sig",
        }))
        .unwrap()
    }

    #[test]
    fn signs_and_verifies_an_es256_jwt() {
        let (config, jwk) = (config(), jwk());
        let transport = AwsKmsTransport::with_api(&config, &jwk, |_| Ok(FakeKms::new())).unwrap();
        assert!(transport.health(&config).unwrap().key_available);
        let signer = RemoteJwtSigner::new(transport, config, &jwk).unwrap();
        let claims: JwtClaims = serde_json::from_value(serde_json::json!({
            "sub": "fixture",
            "exp": usize::MAX,
        }))
        .unwrap();
        let token = signer.sign(&claims).unwrap();
        let decoded = signer.decode_signature_only(&token).unwrap();
        assert_eq!(decoded.claims.sub.as_deref(), Some("fixture"));
        assert_eq!(decoded.header.kid.as_deref(), Some(KID));
    }

    #[test]
    fn rejects_a_mismatch_in_any_bound_jwk_member() {
        for field in ["kid", "alg", "kty", "crv", "x", "y", "use"] {
            let mut configured = serde_json::to_value(jwk()).unwrap();
            configured[field] = serde_json::json!("different");
            let configured = serde_json::from_value(configured).unwrap();
            assert!(
                AwsKmsTransport::with_api(&config(), &configured, |_| Ok(FakeKms::new())).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn parses_only_literal_aws_kms_identifiers() {
        for id in [
            ALIAS,
            KEY_ID,
            ARN,
            "mrk-12345678123412341234123456789012",
            "arn:aws-cn:kms:cn-north-1:123456789012:alias/qid",
        ] {
            assert_eq!(parse_key_uri(&format!("aws-kms://{id}")).unwrap(), id);
        }
        for uri in [
            "kms://alias/key",
            "https://kms.example/alias/key",
            "aws-kms://",
            "aws-kms:///alias/key",
            "aws-kms://alias/",
            "aws-kms://alias/key?other",
            "aws-kms://alias/key#fragment",
            "aws-kms://alias/a%2fb",
            "aws-kms://alias/a@b",
            "aws-kms://alias/a\\b",
            "aws-kms://alias/../key",
            "aws-kms://alias/key\n",
            "aws-kms://arn:aws:s3:us-east-1:123456789012:alias/key",
            "aws-kms://arn:aws:kms:us-east-1:12:alias/key",
        ] {
            let mut config = config();
            config.endpoint = uri.to_owned();
            assert!(
                AwsKmsTransport::<FakeKms>::with_api(&config, &jwk(), |_| panic!(
                    "malformed URI reached KMS"
                ))
                .is_err(),
                "{uri:?}"
            );
        }
    }

    #[test]
    fn rejects_missing_or_incompatible_key_metadata_and_malformed_spki() {
        let mutations: [fn(&mut GetPublicKeyOutput); 6] = [
            |output| output.key_spec = Some(KeySpec::EccNistP384),
            |output| output.key_usage = Some(KeyUsageType::KeyAgreement),
            |output| output.signing_algorithms = Some(vec![SigningAlgorithmSpec::EcdsaSha384]),
            |output| output.public_key = Some(Blob::new([0x30, 0])),
            |output| output.key_id = None,
            |output| output.key_id = Some(ALIAS.to_owned()),
        ];
        for mutate in mutations {
            let mut api = FakeKms::new();
            mutate(&mut api.public);
            assert!(AwsKmsTransport::with_api(&config(), &jwk(), |_| Ok(api)).is_err());
        }
    }

    #[test]
    fn rejects_invalid_or_misbound_sign_responses() {
        let config = config();
        let input = b"e30.e30";
        let key = FakeKms::new().key;
        let valid: Signature = key.sign_prehash(&Sha256::digest(input)).unwrap();
        let unrelated: Signature = key.sign_prehash(&[0; 32]).unwrap();
        let mut wrong_key = sign_output(valid.to_der().as_bytes());
        wrong_key.key_id = Some(KEY_ID.to_owned());
        let mut wrong_algorithm = sign_output(valid.to_der().as_bytes());
        wrong_algorithm.signing_algorithm = Some(SigningAlgorithmSpec::EcdsaSha384);
        for output in [
            wrong_key,
            wrong_algorithm,
            sign_output(&[0x30, 0]),
            sign_output(unrelated.to_der().as_bytes()),
        ] {
            let mut api = FakeKms::new();
            api.sign_override = Some(output);
            let transport = AwsKmsTransport::with_api(&config, &jwk(), |_| Ok(api)).unwrap();
            assert!(crate::keyring::remote_sign(&transport, &config, input.to_vec()).is_err());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sdk_bridge_runs_and_drops_inside_a_tokio_runtime() {
        let caller = thread::current().id();
        let runtime = KmsRuntime::new(Duration::from_secs(5)).unwrap();
        let worker = runtime
            .run(async {
                tokio::time::sleep(Duration::from_millis(1)).await;
                Ok(thread::current().id())
            })
            .unwrap();
        assert_ne!(caller, worker);
        drop(runtime);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn sdk_bridge_yields_a_multithread_server_worker() {
        let runtime = KmsRuntime::new(Duration::from_secs(5)).unwrap();
        let (ready_tx, ready_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = ready_tx.send(());
        });
        runtime
            .run(async move {
                ready_rx
                    .await
                    .map_err(|_| "server task did not run".to_owned())?;
                Ok(())
            })
            .unwrap();
    }
}
