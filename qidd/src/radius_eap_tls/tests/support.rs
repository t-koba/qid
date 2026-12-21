//! Helpers shared by the RADIUS peer tests.

use std::fs;
use std::path::Path;

use super::*;

pub(super) fn write_identity(
    dir: &Path,
    name: &str,
    Identity(cert, key): &Identity,
) -> anyhow::Result<()> {
    fs::write(dir.join(format!("{name}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{name}-key.pem")), key.serialize_pem())?;
    Ok(())
}

/// Inner EAP-TLS PKI, realm session limit and both supplicant configurations
/// (mapped and unmapped) for a peer test. `phase1` is the optional supplicant
/// TLS-version override.
pub(super) fn configure_peer_realm(
    dir: &Path,
    realm: &mut RealmConfig,
    phase1: Option<&str>,
) -> anyhow::Result<()> {
    // Inner EAP-TLS PKI. Both supplicants claim `alice`; only the inner leaves differ.
    let inner = issue_pki("localhost")?;
    configure_realm(dir, realm, &inner, true)?;
    realm
        .protocols
        .network_aaa
        .eap_tls_session_limits
        .max_sessions = 4;
    let [Identity(ca, ca_key), _, mapped] = &inner;
    let unmapped = issue_leaf(
        ca,
        ca_key,
        "unmapped-user",
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    let phase1 = phase1
        .map(|value| format!("    phase1=\"{value}\"\n"))
        .unwrap_or_default();
    for (name, cert) in [("mapped", mapped), ("unmapped", &unmapped)] {
        write_identity(dir, name, cert)?;
        fs::write(
            dir.join(format!("{name}.conf")),
            format!(
                r#"network={{
    key_mgmt=IEEE8021X
    eap=TLS
    identity="alice"
    ca_cert="ca.pem"
    domain_match="localhost"
    client_cert="{name}.pem"
    private_key="{name}-key.pem"
{phase1}}}
"#
            ),
        )?;
    }
    Ok(())
}
