//! Helpers shared by the RADIUS peer tests.

use std::fs;
use std::path::Path;

use tokio::{process::Command, time::timeout};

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

/// Hostap 2.12's eapol_test summary, also checked by the OCSP test.
pub(super) const MATCHING_KEYS: &str = "MPPE keys OK: 1 mismatch: 0";

/// One eapol_test run against a peer, parsed for the outcome checks.
pub(super) struct PeerRun {
    pub(super) log: String,
    pub(super) status: std::process::ExitStatus,
    pub(super) codes: Vec<u8>,
}

impl PeerRun {
    pub(super) fn seen(&self, code: RadiusCode) -> bool {
        self.codes.contains(&code.as_byte())
    }

    pub(super) fn challenges(&self) -> usize {
        self.codes
            .iter()
            .filter(|&&code| code == RadiusCode::AccessChallenge.as_byte())
            .count()
    }

    pub(super) fn success(&self) -> bool {
        self.status.success() && self.terminal() == Some("SUCCESS")
    }

    pub(super) fn failure(&self) -> bool {
        self.status.code().is_some() && !self.status.success() && self.terminal() == Some("FAILURE")
    }

    pub(super) fn matching_keys(&self) -> bool {
        self.log.lines().any(|line| {
            line.split_ascii_whitespace()
                .eq(MATCHING_KEYS.split_ascii_whitespace())
        })
    }

    fn terminal(&self) -> Option<&str> {
        self.log
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| matches!(*line, "SUCCESS" | "FAILURE"))
    }
}

/// Run eapol_test against `addr` and parse what the peer tests judge.
pub(super) async fn run_eapol_test(
    dir: &Path,
    eapol: &Path,
    addr: SocketAddr,
    user_leaf: &str,
    udp_secret: &str,
    peer_timeout: Duration,
) -> anyhow::Result<PeerRun> {
    let output = timeout(
        peer_timeout,
        Command::new(eapol)
            .current_dir(dir)
            .args([
                "-c",
                &format!("{user_leaf}.conf"),
                "-a",
                "127.0.0.1",
                "-p",
                &addr.port().to_string(),
            ])
            .args(["-s", udp_secret, "-t", "8"])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("eapol_test exceeded its deadline")??;
    let log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let codes: Vec<u8> = log
        .lines()
        .filter_map(|line| {
            let (_, message) = line.split_once("RADIUS message: code=")?;
            message.split_whitespace().next()?.parse().ok()
        })
        .collect();
    Ok(PeerRun {
        log,
        status: output.status,
        codes,
    })
}
