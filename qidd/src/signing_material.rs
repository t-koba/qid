use anyhow::{Context, bail};
use qid_core::config::{DeploymentProfile, QidConfig};
use qid_core::jwt::Signer;
use qid_core::state::WorkloadCaMaterial;
use qid_crypto::jwk::{generate_eddsa, generate_es256};
use qid_crypto::{
    KeyProtector, Keyring, PassphraseProtector, parse_encrypted_key, serialize_encrypted_key,
};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub(super) struct SigningMaterial {
    pub(super) vc_issuer_signers: BTreeMap<String, Arc<dyn Signer>>,
    pub(super) vc_verifier_signers: BTreeMap<String, Arc<dyn Signer>>,
    pub(super) signer: Arc<dyn Signer>,
    pub(super) pep_assertion_signers: BTreeMap<String, Arc<dyn Signer>>,
    pub(super) jwks: serde_json::Value,
    pub(super) workload_cas: BTreeMap<String, WorkloadCaMaterial>,
}

pub(super) fn initialize_signing_material(
    config: &QidConfig,
    state_dir: &Path,
) -> anyhow::Result<SigningMaterial> {
    config.validate_vc_issuer_keys()?;
    config.validate_vc_verifier_keys()?;
    config.validate_workload_ca_keys()?;
    let key_protector = key_protector_from_config(config, state_dir)
        .context("failed to initialize signing key protector")?;
    // Dedicated audit rings belong to the worker and never supply server signing
    // material. Mixed-purpose rings keep their pre-existing token use; the
    // worker rejects them for audit signing because audit requires a dedicated key.
    let server_keyrings = config
        .crypto
        .keyrings
        .iter()
        .filter(|keyring| !(keyring.purposes.len() == 1 && keyring.purposes[0] == "audit_log"));
    // Distinct configured references must not alias the same sanitized key file.
    let mut key_paths = std::collections::HashSet::new();
    for keyring in server_keyrings.clone() {
        let (private, public) =
            signing_key_paths(state_dir, &keyring.name, &config.crypto.default_alg);
        // Windows and common macOS filesystems are case-insensitive.
        let identity = (
            private.to_string_lossy().to_ascii_lowercase(),
            public.to_string_lossy().to_ascii_lowercase(),
        );
        if !key_paths.insert(identity) {
            anyhow::bail!("configured signing keyrings resolve to the same local key path");
        }
    }

    let workload_cas = super::workload_ca::initialize(config, state_dir, key_protector.as_ref())?;
    if server_keyrings.clone().next().is_none() {
        let keyring = load_or_generate_local_keyring(
            state_dir,
            "default",
            &config.crypto.default_alg,
            key_protector.as_ref(),
        )
        .context("failed to initialize local signing key")?;
        let signer: Arc<dyn Signer> =
            Arc::new(keyring.active_signer().context("no active signer")?.clone());
        let jwks = serde_json::to_value(keyring.jwks()).unwrap_or_else(|_| json!({ "keys": [] }));
        return Ok(SigningMaterial {
            signer,
            pep_assertion_signers: BTreeMap::new(),
            vc_issuer_signers: BTreeMap::new(),
            vc_verifier_signers: BTreeMap::new(),
            jwks,
            workload_cas,
        });
    }

    let ca_thumbprints = workload_cas
        .values()
        .map(|ca| {
            let jwk = qid_crypto::jwk::es256_jwk_from_pem("workload-ca", &ca.private_key_pem)?;
            Ok(qid_crypto::jwk::jwk_thumbprint(&jwk)?)
        })
        .collect::<anyhow::Result<HashSet<_>>>()?;
    let primary_index = server_keyrings
        .clone()
        .position(|keyring| {
            keyring
                .purposes
                .iter()
                .any(|purpose| purpose == "oidc_token")
                && (!matches!(config.profile, DeploymentProfile::Workload)
                    || keyring.realm_id.is_none())
        })
        .unwrap_or(0);
    let mut vc_issuer_signers = BTreeMap::new();
    let mut vc_verifier_signers: BTreeMap<String, Arc<dyn Signer>> = BTreeMap::new();
    let mut vc_verifier_jwks: BTreeMap<String, qid_crypto::jwk::Jwk> = BTreeMap::new();
    let mut primary_signer: Option<Arc<dyn Signer>> = None;
    let mut pep_assertion_signers: BTreeMap<String, Arc<dyn Signer>> = BTreeMap::new();
    let mut jwks = Vec::new();

    for (idx, configured) in server_keyrings.enumerate() {
        // CA keys must never become a JWT signer or enter the public JWKS.
        if configured
            .purposes
            .iter()
            .any(|purpose| purpose == "other:workload_ca")
        {
            continue;
        }
        let (signer, kr_jwks, active_jwk) =
            configured_keyring_signer(configured, config, state_dir, key_protector.as_ref())?;
        if idx == primary_index {
            primary_signer = Some(signer.clone());
        }
        if configured.purposes.len() == 1
            && is_pep_assertion_purpose(&configured.purposes[0])
            && let Some(realm_id) = configured.realm_id.as_deref()
        {
            pep_assertion_signers.insert(realm_id.to_string(), signer.clone());
        }
        for realm in &config.realms {
            if realm.protocols.vc.issuer_key_ref.as_deref() == Some(&configured.name) {
                vc_issuer_signers.insert(realm.id.clone(), signer.clone());
            }
            if realm.protocols.vc.verifier.enabled
                && realm.protocols.vc.verifier.verifier_key_ref.as_deref() == Some(&configured.name)
            {
                vc_verifier_signers.insert(realm.id.clone(), signer.clone());
                vc_verifier_jwks.insert(realm.id.clone(), active_jwk.clone());
            }
        }
        for jwk in &kr_jwks.keys {
            if ca_thumbprints.contains(&qid_crypto::jwk::jwk_thumbprint(jwk)?) {
                bail!(
                    "workload CA key material is reused by JWT keyring {}; provision a separate JWT signing key",
                    configured.name
                );
            }
        }
        append_keyring_jwks(&mut jwks, &kr_jwks)?;
    }

    validate_vc_verifier_signing_material(
        config,
        &vc_issuer_signers,
        &vc_verifier_signers,
        &vc_verifier_jwks,
    )?;
    Ok(SigningMaterial {
        signer: primary_signer.context("no primary signing key")?,
        vc_issuer_signers,
        vc_verifier_signers,
        pep_assertion_signers,
        jwks: json!({ "keys": jwks }),
        workload_cas,
    })
}

fn configured_keyring_signer(
    configured: &qid_core::config::KeyringConfig,
    config: &QidConfig,
    state_dir: &Path,
    key_protector: Option<&PassphraseProtector>,
) -> anyhow::Result<(
    Arc<dyn Signer>,
    qid_crypto::jwk::JwkSet,
    qid_crypto::jwk::Jwk,
)> {
    Ok(match configured.signer.r#type.as_str() {
        "local" => {
            let keyring = load_or_generate_local_keyring(
                state_dir,
                &configured.name,
                &config.crypto.default_alg,
                key_protector,
            )
            .context("failed to initialize local signing key")?;
            let signer: Arc<dyn Signer> =
                Arc::new(keyring.active_signer().context("no active signer")?.clone());
            let active_kid = keyring.active_kid().to_string();
            let jwks = keyring.jwks();
            let active_jwk = jwks
                .keys
                .iter()
                .find(|jwk| jwk.kid == active_kid)
                .cloned()
                .context("local signing keyring has no active JWK")?;
            (signer, jwks, active_jwk)
        }
        "kms" => {
            #[cfg(feature = "aws-kms-signer")]
            {
                let (signer, jwks) = initialize_aws_kms_signer(configured)?;
                let active_jwk = jwks
                    .keys
                    .first()
                    .cloned()
                    .context("AWS KMS keyring has no configured public JWK")?;
                (signer, jwks, active_jwk)
            }
            #[cfg(not(feature = "aws-kms-signer"))]
            {
                anyhow::bail!(
                    "AWS KMS signer for keyring {} requires qidd built with the aws-kms-signer feature",
                    configured.name
                );
            }
        }
        other => anyhow::bail!(
            "remote signer type {other} for keyring {} is not supported by qidd",
            configured.name
        ),
    })
}
/// Bind the configured leaf certificate to the active request-signer key.
///
/// Supports the `ES256` (P-256), `EdDSA` (Ed25519) and `RS256` capability set
/// by comparing the leaf SubjectPublicKeyInfo to the active JWK (`local`:
/// the active `kid` JWK, AWS KMS: the configured public JWK). P-256 points
/// are normalized from either valid SEC1 compressed or uncompressed encoding
/// and validated to be on the curve before comparing affine coordinates.
/// No CA trust or chain validation is performed; parsing failures and
/// mismatches fail closed with generic errors that expose no key material.
pub(super) fn verifier_leaf_key_matches_jwk(leaf_der: &[u8], jwk: &qid_crypto::jwk::Jwk) -> bool {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let Ok((rem, cert)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    if !rem.is_empty() {
        return false;
    }
    let spki = cert.public_key();
    let Ok(parsed) = spki.parsed() else {
        return false;
    };
    match (jwk.kty.as_str(), jwk.crv.as_deref(), jwk.alg.as_deref()) {
        ("EC", Some("P-256"), Some("ES256")) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok());
            if spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
                || curve_oid.is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
            {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
            else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let x509_parser::public_key::PublicKey::EC(point) = parsed else {
                return false;
            };
            let data = point.data();
            // Accept only SEC1 compressed (`0x02`/`0x03`, 33 bytes) or
            // uncompressed (`0x04`, 65 bytes) P-256 points; hybrid and other
            // encodings are malformed for this binding.
            let is_compressed = data.len() == 33 && (data[0] == 0x02 || data[0] == 0x03);
            let is_uncompressed = data.len() == 65 && data[0] == 0x04;
            if !is_compressed && !is_uncompressed {
                return false;
            }
            // Validates SEC1 encoding and that the point is on the P-256
            // curve; malformed and off-curve points fail closed here.
            let Ok(verifying_key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(data) else {
                return false;
            };
            let normalized = verifying_key.to_sec1_point(false);
            let (Some(px), Some(py)) = (normalized.x(), normalized.y()) else {
                return false;
            };
            px.as_slice() == x.as_slice() && py.as_slice() == y.as_slice()
        }
        ("OKP", Some("Ed25519"), Some("EdDSA")) => {
            if spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
                || spki.algorithm.parameters.is_some()
            {
                return false;
            }
            let Some(x_b64) = jwk.x.as_deref() else {
                return false;
            };
            let Ok(x) = URL_SAFE_NO_PAD.decode(x_b64) else {
                return false;
            };
            if x.len() != 32 {
                return false;
            }
            let x509_parser::public_key::PublicKey::Unknown(raw) = parsed else {
                return false;
            };
            raw.len() == 32 && raw == &x[..]
        }
        ("RSA", None, Some("RS256")) => {
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                return false;
            };
            if n.is_empty() || e.is_empty() {
                return false;
            }
            let x509_parser::public_key::PublicKey::RSA(rsa) = parsed else {
                return false;
            };
            fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
                let mut trimmed = bytes;
                while trimmed.len() > 1 && trimmed[0] == 0 {
                    trimmed = &trimmed[1..];
                }
                trimmed
            }
            trim_leading_zeros(rsa.modulus) == trim_leading_zeros(&n)
                && trim_leading_zeros(rsa.exponent) == trim_leading_zeros(&e)
        }
        _ => false,
    }
}

fn decode_verifier_leaf_der(x5c: &[String]) -> anyhow::Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let leaf_b64 = x5c
        .first()
        .context("OID4VP verifier x5c chain is malformed")?;
    let der = STANDARD
        .decode(leaf_b64)
        .map_err(|_| anyhow::anyhow!("OID4VP verifier certificate is malformed"))?;
    if der.is_empty() {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    let (rem, _) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| anyhow::anyhow!("OID4VP verifier certificate is malformed"))?;
    if !rem.is_empty() {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    // Enforce canonical base64 without exposing certificate bytes.
    if STANDARD.encode(&der) != *leaf_b64 {
        anyhow::bail!("OID4VP verifier certificate is malformed");
    }
    Ok(der)
}

/// Refuse request configurations that cannot interoperate with the loaded
/// issuer/verifier signing material. The request signer must be asymmetric,
/// the verifier's advertised SD-JWT algorithms must include the trusted
/// qid issuer's actual signing algorithm, and the configured leaf
/// certificate public key must match the active request-signer key.
pub(super) fn validate_vc_verifier_signing_material(
    config: &QidConfig,
    issuer_signers: &BTreeMap<String, Arc<dyn Signer>>,
    verifier_signers: &BTreeMap<String, Arc<dyn Signer>>,
    verifier_jwks: &BTreeMap<String, qid_crypto::jwk::Jwk>,
) -> anyhow::Result<()> {
    for realm in config
        .realms
        .iter()
        .filter(|realm| realm.protocols.vc.verifier.enabled)
    {
        let verifier = &realm.protocols.vc.verifier;
        let request_signer = verifier_signers
            .get(&realm.id)
            .context("OID4VP verifier signer is not loaded for its realm")?;
        if !qid_vc::is_supported_vc_issuer_signing_alg(request_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP verifier keyring for realm {} must use a supported asymmetric JWT algorithm",
                realm.id
            );
        }
        let issuer_realm_id = verifier
            .issuer_realm_id
            .as_deref()
            .context("OID4VP trusted issuer realm is not configured")?;
        let issuer_signer = issuer_signers
            .get(issuer_realm_id)
            .context("OID4VP trusted issuer signer is not loaded")?;
        if !qid_vc::is_supported_vc_issuer_signing_alg(issuer_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP trusted issuer realm {} must use a supported asymmetric JWT algorithm",
                issuer_realm_id
            );
        }
        let sd_jwt_algorithms = verifier
            .client_metadata
            .as_ref()
            .and_then(|metadata| {
                metadata.pointer("/vp_formats_supported/dc+sd-jwt/sd-jwt_alg_values")
            })
            .and_then(serde_json::Value::as_array)
            .context("OID4VP SD-JWT algorithm metadata is malformed")?;
        if !sd_jwt_algorithms
            .iter()
            .any(|algorithm| algorithm.as_str() == Some(issuer_signer.algorithm()))
        {
            anyhow::bail!(
                "OID4VP client metadata for realm {} must accept its trusted issuer signing algorithm",
                realm.id
            );
        }
        let verifier_jwk = verifier_jwks
            .get(&realm.id)
            .context("OID4VP verifier signer key is not loaded for its realm")?;
        if verifier_jwk.alg.as_deref() != Some(request_signer.algorithm()) {
            anyhow::bail!(
                "OID4VP verifier key metadata for realm {} does not match its request signer",
                realm.id
            );
        }
        let leaf_der = decode_verifier_leaf_der(&verifier.x5c)?;
        if !verifier_leaf_key_matches_jwk(&leaf_der, verifier_jwk) {
            anyhow::bail!(
                "OID4VP verifier certificate for realm {} does not match its request signer",
                realm.id
            );
        }
    }
    Ok(())
}

#[cfg(feature = "aws-kms-signer")]
fn initialize_aws_kms_signer(
    configured: &qid_core::config::KeyringConfig,
) -> anyhow::Result<(Arc<dyn Signer>, qid_crypto::jwk::JwkSet)> {
    let uri = configured
        .signer
        .uri
        .as_deref()
        .context("AWS KMS keyring requires a signer URI")?;
    let jwk_value = configured
        .signer
        .public_jwk
        .as_ref()
        .context("AWS KMS keyring requires a public JWK")?;
    let jwk: qid_crypto::jwk::Jwk =
        serde_json::from_value(jwk_value.clone()).context("AWS KMS public JWK is invalid")?;
    let remote_config = qid_crypto::keyring::RemoteSignerConfig {
        provider: qid_crypto::keyring::RemoteSignerProvider::Kms,
        key_id: jwk.kid.clone(),
        algorithm: jwk
            .alg
            .as_deref()
            .context("AWS KMS public JWK requires alg")?
            .to_owned(),
        endpoint: uri.to_owned(),
        health_check_required: false,
        timeout_ms: configured.signer.effective_timeout_ms(),
    };
    let transport = qid_crypto::aws_kms::connect(&remote_config, &jwk)
        .map_err(anyhow::Error::msg)
        .context("failed to initialize AWS KMS signer")?;
    let signer = qid_crypto::RemoteJwtSigner::new(transport, remote_config, &jwk)
        .context("failed to bind AWS KMS signer to its public JWK")?;
    Ok((Arc::new(signer), qid_crypto::jwk::JwkSet::new(vec![jwk])))
}

fn is_pep_assertion_purpose(purpose: &str) -> bool {
    matches!(purpose, "pep_assertion")
}

fn append_keyring_jwks(
    jwks: &mut Vec<serde_json::Value>,
    keyring_jwks: &qid_crypto::jwk::JwkSet,
) -> anyhow::Result<()> {
    let value = serde_json::to_value(keyring_jwks)?;
    let keys = value
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .context("keyring JWKS must contain keys array")?;
    jwks.extend(keys.iter().cloned());
    Ok(())
}

pub(super) fn load_or_generate_local_keyring(
    state_dir: &Path,
    name: &str,
    algorithm: &str,
    key_protector: Option<&PassphraseProtector>,
) -> anyhow::Result<Keyring> {
    std::fs::create_dir_all(state_dir)?;
    let (private_path, public_path) = signing_key_paths(state_dir, name, algorithm);
    let encrypted_path = encrypted_key_path(&private_path);

    let mut keyring = Keyring::new(name);
    if encrypted_path.exists() {
        let protector = key_protector.with_context(|| {
            format!(
                "encrypted signing key {} requires QID_KEY_PASSPHRASE or crypto.key_passphrase_file",
                encrypted_path.display()
            )
        })?;
        let encrypted = parse_encrypted_key(&std::fs::read_to_string(&encrypted_path)?)
            .context("failed to parse encrypted signing key")?;
        if encrypted.alg != algorithm {
            anyhow::bail!(
                "encrypted signing key {} algorithm {} does not match configured algorithm {}",
                encrypted_path.display(),
                encrypted.alg,
                algorithm
            );
        }
        let private_pem = protector
            .unseal(&encrypted)
            .context("failed to decrypt signing key")?;
        load_local_key(&mut keyring, name, algorithm, &private_pem)?;
    } else if private_path.exists() {
        let private_pem = Zeroizing::new(std::fs::read_to_string(&private_path)?);
        if let Some(protector) = key_protector {
            let encrypted = protector
                .seal(&private_pem, name, algorithm)
                .context("failed to encrypt existing signing key")?;
            std::fs::write(&encrypted_path, serialize_encrypted_key(&encrypted)?)
                .context("failed to write encrypted signing key")?;
            let backup_path = backup_key_path(&private_path);
            std::fs::rename(&private_path, &backup_path)
                .context("failed to move plaintext signing key to backup")?;
            tracing::warn!(
                plaintext_key = %private_path.display(),
                encrypted_key = %encrypted_path.display(),
                backup_key = %backup_path.display(),
                "migrated plaintext signing key to encrypted storage"
            );
        }
        load_local_key(&mut keyring, name, algorithm, &private_pem)?;
    } else {
        let mut generated = match algorithm {
            "ES256" => generate_es256(name)?,
            "EdDSA" => generate_eddsa(name)?,
            other => anyhow::bail!("local signer algorithm {other} is not supported"),
        };
        if let Some(protector) = key_protector {
            let encrypted = protector
                .seal(&generated.private_pem, name, algorithm)
                .context("failed to encrypt generated signing key")?;
            std::fs::write(&encrypted_path, serialize_encrypted_key(&encrypted)?)
                .context("failed to write encrypted signing key")?;
        } else {
            std::fs::write(&private_path, &generated.private_pem)?;
        }
        std::fs::write(&public_path, &generated.public_pem)?;
        load_local_key(&mut keyring, name, algorithm, &generated.private_pem)?;
        generated.private_pem.zeroize();
    }
    load_successor_keyring_key(state_dir, name, algorithm, key_protector, &mut keyring)?;
    Ok(keyring)
}

fn load_successor_keyring_key(
    state_dir: &Path,
    name: &str,
    algorithm: &str,
    key_protector: Option<&PassphraseProtector>,
    keyring: &mut Keyring,
) -> anyhow::Result<()> {
    let safe_name = safe_keyring_file_component(name);
    let safe_algorithm = safe_keyring_file_component(algorithm);
    let prefix = format!("signing-key-{safe_name}-{safe_algorithm}-");
    let suffix = ".pem.enc";
    let successor_paths = std::fs::read_dir(state_dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(suffix))
        })
        .collect::<Vec<_>>();
    if successor_paths.is_empty() {
        return Ok(());
    }
    if successor_paths.len() > 1 {
        anyhow::bail!(
            "multiple successor signing keys found for keyring {name}; keep exactly one successor file"
        );
    }
    let successor_path = &successor_paths[0];
    let protector = key_protector.with_context(|| {
        format!(
            "successor signing key {} requires QID_KEY_PASSPHRASE or crypto.key_passphrase_file",
            successor_path.display()
        )
    })?;
    let encrypted = parse_encrypted_key(&std::fs::read_to_string(successor_path)?)
        .context("failed to parse encrypted successor signing key")?;
    if encrypted.alg != algorithm {
        anyhow::bail!(
            "successor signing key {} algorithm {} does not match configured algorithm {}",
            successor_path.display(),
            encrypted.alg,
            algorithm
        );
    }
    if encrypted.kid == keyring.active_kid() {
        return Ok(());
    }
    let private_pem = protector
        .unseal(&encrypted)
        .context("failed to decrypt successor signing key")?;
    load_local_successor_key(keyring, &encrypted.kid, algorithm, &private_pem)?;
    tracing::info!(
        keyring = name,
        kid = %encrypted.kid,
        "loaded successor signing key"
    );
    Ok(())
}

pub(super) fn key_protector_from_config(
    config: &QidConfig,
    state_dir: &Path,
) -> anyhow::Result<Option<PassphraseProtector>> {
    if let Ok(passphrase) = std::env::var("QID_KEY_PASSPHRASE")
        && !passphrase.is_empty()
    {
        return Ok(Some(PassphraseProtector::new(passphrase.into_bytes())?));
    }
    let Some(path) = config.crypto.key_passphrase_file.as_deref() else {
        return Ok(None);
    };
    let path = resolve_config_relative_path(state_dir, path);
    let passphrase = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read key passphrase file {}", path.display()))?;
    let passphrase = passphrase
        .trim_end_matches(['\r', '\n'])
        .as_bytes()
        .to_vec();
    Ok(Some(PassphraseProtector::new(passphrase)?))
}

fn resolve_config_relative_path(state_dir: &Path, path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        return path;
    }
    state_dir
        .parent()
        .map(|parent| parent.join(&path))
        .unwrap_or(path)
}

fn load_local_key(
    keyring: &mut Keyring,
    kid: &str,
    algorithm: &str,
    private_pem: &str,
) -> anyhow::Result<()> {
    match algorithm {
        "ES256" => {
            keyring.load_es256(kid, private_pem)?;
            Ok(())
        }
        "EdDSA" => {
            keyring.load_eddsa(kid, private_pem)?;
            Ok(())
        }
        other => anyhow::bail!("local signer algorithm {other} is not supported"),
    }
}

fn load_local_successor_key(
    keyring: &mut Keyring,
    kid: &str,
    algorithm: &str,
    private_pem: &str,
) -> anyhow::Result<()> {
    match algorithm {
        "ES256" => {
            keyring.load_next_es256(kid, private_pem)?;
            Ok(())
        }
        "EdDSA" => {
            keyring.load_next_eddsa(kid, private_pem)?;
            Ok(())
        }
        other => anyhow::bail!("local signer algorithm {other} is not supported"),
    }
}

pub(super) fn signing_key_paths(
    state_dir: &Path,
    name: &str,
    algorithm: &str,
) -> (PathBuf, PathBuf) {
    if name == "default" && algorithm == "ES256" {
        return (
            state_dir.join("signing-key.pem"),
            state_dir.join("signing-key.pub.pem"),
        );
    }
    let safe_name = safe_keyring_file_component(name);
    let safe_algorithm = safe_keyring_file_component(algorithm);
    (
        state_dir.join(format!("signing-key-{safe_name}-{safe_algorithm}.pem")),
        state_dir.join(format!("signing-key-{safe_name}-{safe_algorithm}.pub.pem")),
    )
}

pub(super) fn encrypted_key_path(private_path: &Path) -> PathBuf {
    let mut path = private_path.as_os_str().to_os_string();
    path.push(".enc");
    PathBuf::from(path)
}

pub(super) fn backup_key_path(private_path: &Path) -> PathBuf {
    let mut path = private_path.as_os_str().to_os_string();
    path.push(".bak");
    PathBuf::from(path)
}

pub(super) fn safe_keyring_file_component(value: &str) -> String {
    let safe = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    if safe.is_empty() {
        "default".to_string()
    } else {
        safe
    }
}
