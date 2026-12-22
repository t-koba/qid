#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::super::*;

use qid_storage::SqlRepository;
use std::fs;
use tokio::sync::OnceCell;

pub(super) struct TestDirectory(pub(super) std::path::PathBuf);

impl TestDirectory {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid_aauth_{}", ulid::Ulid::new()));
        fs::create_dir(&path).expect("create isolated AAuth test directory");
        Self(path)
    }

    pub(super) async fn repository(&self) -> SqlRepository {
        // Cache only the closed, unseeded database. Each fixture mutates its own copy.
        static SCHEMA: OnceCell<Vec<u8>> = OnceCell::const_new();
        let schema = SCHEMA
            .get_or_init(|| async {
                let dir = TestDirectory::new();
                let path = dir.0.join("schema.db");
                let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                    .await
                    .expect("connect AAuth schema template");
                repo.migrate().await.expect("migrate AAuth schema template");
                repo.close().await;
                for suffix in ["-wal", "-shm", "-journal"] {
                    assert!(
                        !dir.0.join(format!("schema.db{suffix}")).exists(),
                        "AAuth schema template retained a SQLite sidecar"
                    );
                }
                fs::read(path).expect("read AAuth schema template")
            })
            .await;
        let path = self.0.join("aauth.db");
        fs::write(&path, schema).expect("copy AAuth schema template");
        SqlRepository::connect(&format!("sqlite:{}", path.display()))
            .await
            .expect("connect AAuth fixture")
    }

    pub(super) fn remove_now(mut self) {
        let path = std::mem::take(&mut self.0);
        Self::remove(&path).expect("remove AAuth fixture directory");
    }

    fn remove(path: &std::path::Path) -> std::io::Result<()> {
        // SQLite workers can briefly retain file handles on Windows.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match fs::remove_dir_all(path) {
                Err(_) if cfg!(windows) && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                result => return result,
            }
        }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        // Fixtures normally close their pools and remove explicitly. Cleanup
        // here is best effort for unwinding, shared handles and the template.
        if !self.0.as_os_str().is_empty()
            && let Err(error) = Self::remove(&self.0)
            && !std::thread::panicking()
        {
            eprintln!(
                "warning: could not remove AAuth test directory {}: {error}",
                self.0.display()
            );
        }
    }
}

pub(super) const ISSUER: &str = "https://ps.example.com";

pub(super) fn components() -> [&'static str; 4] {
    ["@method", "@authority", "@path", "signature-key"]
}

pub(super) fn ed_keys() -> (serde_json::Value, String) {
    let generated = qid_crypto::jwk::generate_eddsa("test-ed").unwrap();
    (
        serde_json::to_value(&generated.public_jwk).unwrap(),
        generated.private_pem,
    )
}

pub(super) fn ec_keys() -> (serde_json::Value, String) {
    let generated = qid_crypto::jwk::generate_es256("test-ec").unwrap();
    (
        serde_json::to_value(&generated.public_jwk).unwrap(),
        generated.private_pem,
    )
}

pub(super) fn ed_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(private_pem).expect("ed test key");
    use ed25519_dalek::Signer as _;
    let signature: ed25519_dalek::Signature = signing.sign(message);
    signature.to_bytes().to_vec()
}

pub(super) fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
    use p256::pkcs8::DecodePrivateKey as _;
    let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
    use p256::ecdsa::signature::Signer as _;
    let signature: p256::ecdsa::Signature = signing.sign(message);
    signature.to_bytes().to_vec()
}

pub(super) fn hwk(public_jwk: &serde_json::Value) -> String {
    use base64::Engine as _;
    format!(
        "hwk={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(public_jwk).unwrap())
    )
}

pub(super) fn input(label: &str, components: &[&str], created: u64, alg: Option<&str>) -> String {
    let mut out = format!(
        "{label}=({})",
        components
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(" ")
    );
    out.push_str(&format!(";created={created}"));
    if let Some(alg) = alg {
        out.push_str(&format!(";alg=\"{alg}\""));
    }
    out
}

pub(super) fn sig(label: &str, raw: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "{label}=:{}:",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

/// Hand-rolled signature base from the documented format (independent of
/// [`signature_base`): pins the wire encoding the signer must produce.
pub(super) fn hand_base(
    method: &str,
    authority: &str,
    path: &str,
    key: &str,
    digest: &str,
    params_text: &str,
    order: &[&str],
) -> Vec<u8> {
    let mut lines = Vec::new();
    for component in order {
        let value = match *component {
            "@method" => method.to_ascii_uppercase(),
            "@authority" => authority.to_ascii_lowercase(),
            "@path" => path.to_owned(),
            "content-digest" => digest.to_owned(),
            "signature-key" => key.to_owned(),
            _ => unreachable!("test covered set"),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {params_text}"));
    lines.join("\n").into_bytes()
}

pub(super) fn post_components() -> [&'static str; 5] {
    [
        "@method",
        "@authority",
        "@path",
        "content-digest",
        "signature-key",
    ]
}

pub(super) fn content_digest_value(body: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn signed_request(
    method: &str,
    authority: &str,
    path: &str,
    public_jwk: &serde_json::Value,
    sign: impl Fn(&[u8]) -> Vec<u8>,
    label: &str,
    components: &[&str],
    created: u64,
    alg: Option<&str>,
) -> AauthSignedRequest {
    let key = hwk(public_jwk);
    let signature_input = input(label, components, created, alg);
    let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
    let base = hand_base(method, authority, path, &key, "", &params_text, components);
    AauthSignedRequest {
        method: method.to_owned(),
        authority: authority.to_ascii_lowercase(),
        path: path.to_owned(),
        signature_key: key,
        signature_input,
        signature: sig(label, &sign(&base)),
        content_digest: None,
    }
}
