//! Detached ES256 JWS for the exact bytes of an audit evidence manifest.

use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use qid_core::{
    config::KeyringConfig,
    error::{QidError, QidResult},
};
use qid_crypto::{
    Jwk,
    keyring::{RemoteSignerConfig, RemoteSignerProvider, RemoteSignerTransport, remote_sign},
};
use serde::{Deserialize, Serialize};

const ES256: &str = "ES256";
const PURPOSE: &str = "audit_log";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    kid: String,
}

struct AuditSigningKey {
    remote: RemoteSignerConfig,
    jwk: Jwk,
}

impl AuditSigningKey {
    fn from_keyring(ring: &KeyringConfig) -> anyhow::Result<Self> {
        ensure!(
            ring.purposes == [PURPOSE],
            "audit_log requires a dedicated keyring"
        );
        let signer = &ring.signer;
        let uri = signer.uri.as_deref().unwrap_or_default();
        ensure!(
            signer.r#type == "kms"
                && uri
                    .strip_prefix("aws-kms://")
                    .is_some_and(|id| !id.is_empty()),
            "audit_log requires an AWS KMS signer with an aws-kms:// URI"
        );
        let jwk_value = signer
            .public_jwk
            .clone()
            .context("audit_log requires a public JWK")?;
        let jwk_bytes = serde_json::to_vec(&jwk_value).context("invalid audit_log public JWK")?;
        let jwk = parse_pinned_audit_jwk(&jwk_bytes).context("invalid audit_log public JWK")?;
        ensure!(
            jwk.kid == ring.name,
            "audit_log JWK kid must match the keyring name"
        );
        es256_verifying_key(&jwk)?;
        let remote = RemoteSignerConfig {
            provider: RemoteSignerProvider::Kms,
            key_id: jwk.kid.clone(),
            algorithm: ES256.to_owned(),
            endpoint: uri.to_owned(),
            health_check_required: false,
            timeout_ms: signer.effective_timeout_ms(),
        };
        qid_crypto::keyring::validate_remote_signer_config(&remote)?;
        Ok(Self { remote, jwk })
    }
}

fn select_audit_signing_key(
    keyrings: &[KeyringConfig],
    realm_id: Option<&str>,
) -> anyhow::Result<Option<AuditSigningKey>> {
    let audit_rings: Vec<&KeyringConfig> = keyrings
        .iter()
        .filter(|ring| ring.purposes.iter().any(|p| p == PURPOSE))
        .collect();
    if audit_rings.is_empty() {
        return Ok(None);
    }
    // Detect scope ambiguity before validating any key, so unselected rings
    // never affect the selected key.
    let mut exact: Vec<&KeyringConfig> = Vec::new();
    let mut global: Vec<&KeyringConfig> = Vec::new();
    for ring in audit_rings {
        match ring.realm_id.as_deref() {
            None => global.push(ring),
            Some(id) if Some(id) == realm_id => exact.push(ring),
            Some(_) => {}
        }
    }
    // A realm archive selects its exact realm key first. Unused global and
    // other-realm keys are ignored, even when invalid or ambiguous.
    if !exact.is_empty() {
        ensure!(exact.len() == 1, "ambiguous realm audit_log keyrings");
        let ring = exact[0];
        let key = AuditSigningKey::from_keyring(ring)
            .with_context(|| format!("invalid audit_log keyring {}", ring.name))?;
        return Ok(Some(key));
    }
    // Fallback for realm archives and selection for all-realm archives: one
    // unique global key is required. Audit rings without an applicable key
    // fail closed; only zero audit_log rings preserves unsigned behavior.
    ensure!(
        !global.is_empty(),
        "no applicable audit_log keyring; a global keyring is required without an exact realm match"
    );
    ensure!(global.len() == 1, "ambiguous global audit_log keyrings");
    let ring = global[0];
    let key = AuditSigningKey::from_keyring(ring)
        .with_context(|| format!("invalid audit_log keyring {}", ring.name))?;
    Ok(Some(key))
}

/// Parse an independently pinned audit public JWK strictly.
///
/// `Jwk` ignores unknown members, so private (`d`, `p`, ...) and cross-family
/// (`n`/`e` on EC keys, `x`/`y`/`crv` on RSA keys) members would otherwise be
/// silently dropped before verification. Reject them here before verification.
pub fn parse_pinned_audit_jwk(raw: &[u8]) -> anyhow::Result<Jwk> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).context("invalid pinned JWK JSON")?;
    let object = value
        .as_object()
        .context("pinned audit JWK must be a JSON object")?;
    // `Jwk` serializes absent public-family members as null; only non-null
    // entries count as present for those. Private members are never part of
    // `Jwk`, so reject them even when their value is null.
    let present = |member: &str| object.get(member).is_some_and(|value| !value.is_null());
    for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        ensure!(
            !object.contains_key(member),
            "pinned audit JWK must not contain private member `{member}`"
        );
    }
    match object.get("kty").and_then(|value| value.as_str()) {
        Some("EC") => {
            for member in ["n", "e"] {
                ensure!(
                    !present(member),
                    "pinned audit JWK must not contain incompatible member `{member}`"
                );
            }
        }
        Some("RSA") => {
            for member in ["x", "y", "crv"] {
                ensure!(
                    !present(member),
                    "pinned audit JWK must not contain incompatible member `{member}`"
                );
            }
        }
        Some("oct") => {
            for member in ["x", "y", "crv", "n", "e"] {
                ensure!(
                    !present(member),
                    "pinned audit JWK must not contain incompatible member `{member}`"
                );
            }
        }
        _ => {
            // Unknown or missing kty: reject any cross-family RSA/EC extras so a
            // mixed-family pin cannot silently shed members before verification.
            if present("n") || present("e") {
                ensure!(
                    !present("x") && !present("y"),
                    "pinned audit JWK must not contain incompatible members"
                );
            }
        }
    }
    let jwk: Jwk = serde_json::from_value(value).context("invalid pinned JWK JSON")?;
    // Validate the ES256 public shape now so malformed pins fail before
    // signature checks.
    es256_verifying_key(&jwk).context("invalid pinned audit JWK")?;
    Ok(jwk)
}

/// A selected audit key bound to its remote transport and pinned verification key.
pub struct AuditManifestSigner {
    key: AuditSigningKey,
    transport: Box<dyn RemoteSignerTransport + Send + Sync>,
}

/// Return no signer only when no audit_log keyring is configured.
pub fn connect_audit_manifest_signer(
    keyrings: &[KeyringConfig],
    realm_id: Option<&str>,
) -> anyhow::Result<Option<AuditManifestSigner>> {
    let Some(key) = select_audit_signing_key(keyrings, realm_id)? else {
        return Ok(None);
    };
    #[cfg(feature = "aws-kms-signer")]
    {
        let transport = qid_crypto::aws_kms::connect(&key.remote, &key.jwk)
            .map_err(anyhow::Error::msg)
            .context("failed to bind the audit_log signer to its AWS KMS public key")?;
        Ok(Some(AuditManifestSigner {
            key,
            transport: Box::new(transport),
        }))
    }
    #[cfg(not(feature = "aws-kms-signer"))]
    anyhow::bail!(
        "audit_log keyring {} requires qid-worker built with the aws-kms-signer feature",
        key.jwk.kid
    );
}

impl AuditManifestSigner {
    pub(crate) fn sign(&self, manifest: &[u8]) -> QidResult<String> {
        let header = ProtectedHeader {
            alg: ES256.to_owned(),
            kid: self.key.jwk.kid.clone(),
        };
        let header_bytes = serde_json::to_vec(&header).map_err(|error| QidError::Internal {
            message: error.to_string(),
        })?;
        let protected = URL_SAFE_NO_PAD.encode(header_bytes);
        // The KMS transport verifies and converts its response to JOSE signature bytes.
        let response = remote_sign(
            self.transport.as_ref(),
            &self.key.remote,
            signing_input(&protected, manifest).into_bytes(),
        )?;
        Ok(format!(
            "{protected}..{}",
            URL_SAFE_NO_PAD.encode(response.signature)
        ))
    }
}

/// Verify a detached compact JWS against the exact manifest bytes and an independently pinned public JWK.
pub fn verify_audit_manifest_signature(
    manifest: &[u8],
    jws: &str,
    pinned_jwk: &Jwk,
) -> anyhow::Result<()> {
    let (protected, signature) = jws
        .split_once("..")
        .context("expected a detached compact JWS")?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(protected)
        .context("invalid JWS protected header encoding")?;
    let header: ProtectedHeader =
        serde_json::from_slice(&header_bytes).context("invalid audit JWS protected header")?;
    ensure!(header.alg == ES256, "audit JWS algorithm must be ES256");
    ensure!(
        header.kid == pinned_jwk.kid,
        "audit JWS kid does not match the pinned JWK"
    );
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .context("invalid JWS signature encoding")?;
    verify_signature(
        &es256_verifying_key(pinned_jwk)?,
        &signing_input(protected, manifest),
        &signature,
    )
}

fn signing_input(protected: &str, manifest: &[u8]) -> String {
    format!("{protected}.{}", URL_SAFE_NO_PAD.encode(manifest))
}

fn es256_verifying_key(jwk: &Jwk) -> anyhow::Result<VerifyingKey> {
    ensure!(
        jwk.kty == "EC"
            && jwk.alg.as_deref() == Some(ES256)
            && jwk.crv.as_deref() == Some("P-256")
            && jwk.n.is_none()
            && jwk.e.is_none(),
        "audit signing requires an ES256 P-256 public JWK"
    );
    ensure!(!jwk.kid.trim().is_empty(), "audit JWK requires a kid");
    ensure!(
        jwk.use_.as_deref().is_none_or(|key_use| key_use == "sig"),
        "audit JWK use must be sig"
    );
    let mut point = [4; 65]; // Uncompressed SEC 1 point with two 32-byte coordinates.
    let (x, y) = point[1..].split_at_mut(32);
    for (coordinate, slot) in [(jwk.x.as_deref(), x), (jwk.y.as_deref(), y)] {
        let bytes = URL_SAFE_NO_PAD
            .decode(coordinate.context("missing audit JWK coordinate")?)
            .context("invalid audit JWK coordinate encoding")?;
        ensure!(
            bytes.len() == slot.len(),
            "invalid audit JWK coordinate length"
        );
        slot.copy_from_slice(&bytes);
    }
    VerifyingKey::from_sec1_bytes(&point).context("invalid audit JWK P-256 public point")
}

fn verify_signature(key: &VerifyingKey, input: &str, signature: &[u8]) -> anyhow::Result<()> {
    let signature = Signature::from_slice(signature).context("invalid ES256 signature encoding")?;
    key.verify(input.as_bytes(), &signature)
        .context("audit JWS signature verification failed")
}

#[cfg(test)]
#[path = "tests/audit_signing.rs"]
mod tests;
