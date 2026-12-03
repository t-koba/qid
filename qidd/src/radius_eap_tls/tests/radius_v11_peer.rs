// Independent RADIUS/1.1 peer: FreeRADIUS 3.2.11 as an outbound TLS proxy and
// hostap 2.12 eapol_test as the 802.1X supplicant.
//
// Scope is deliberately narrow, matching the RadSec peer test: this exercises
// only the pinned FreeRADIUS 3.2.11 release built with `--with-radiusv11`,
// proxied UDP from eapol_test, and qid's production RADIUS/TLS listener in the
// `radius_v11` profile (TLS 1.3, ALPN `radius/1.1`, no shared secret). The outer
// TLS client leaf is explicitly pinned and independent of the inner EAP-TLS
// user leaves. It does not establish generic RADIUS/1.1, NAS, or Wi-Fi
// interoperability, nor does it cover accounting, CoA, or revocation.
// FreeRADIUS 3.2.11 may create its first proxy request with a legacy 8-bit ID
// before ALPN negotiation exposes the RADIUS/1.1 Token. The resulting
// Access-Challenge is rejected as either a Proxy-State mismatch or an unmatched
// request. The test isolates this cold-start limitation before later exchanges.
use std::{
    env, fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
};

use tokio::{
    net::TcpListener,
    process::Command,
    time::{sleep, timeout},
};

use super::*;

const UDP_SECRET: &str = "radius-v11-peer-udp-test";
const TLS_HOME_SECRET: &str = "radius-v11-peer-tls-test";
const MATCHING_KEYS: &str = "MPPE keys OK: 1 mismatch: 0";
const PEER_TIMEOUT: Duration = Duration::from_secs(15);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
#[ignore = "ci/radius-v11-peer/test.sh builds FreeRADIUS 3.2.11 and hostap eapol_test 2.12"]
async fn independent_radius_v11_peer() -> anyhow::Result<()> {
    let radiusd = env::var_os("QID_FREERADIUS").context("run ci/radius-v11-peer/test.sh")?;
    let eapol = env::var_os("QID_EAPOL_TEST").context("run ci/radius-v11-peer/test.sh")?;
    let raddb = env::var_os("QID_FREERADIUS_RADDB").context("run ci/radius-v11-peer/test.sh")?;
    let dictionaries =
        env::var_os("QID_FREERADIUS_DICTIONARIES").context("run ci/radius-v11-peer/test.sh")?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let realm = &mut config.realms[0];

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
    for (name, cert) in [("mapped", mapped), ("unmapped", &unmapped)] {
        write_identity(dir, name, cert)?;
        // Inner EAP-TLS negotiates TLS 1.3 by default; no phase1 override.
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
}}
"#,
            ),
        )?;
    }

    // Outer RADIUS/TLS PKI, independent of the inner EAP-TLS PKI.
    let outer = issue_pki("127.0.0.1")?;
    let [_, _, pinned] = &outer;
    write_identity(dir, "pinned", pinned)?;
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let backend = probe.local_addr()?;
    configure_radsec_only(dir, realm, backend, &outer, None)?;
    realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
    let repo = provision_repo(db_dir.path(), realm).await?;

    let qid_log = dir.join("qidd.log");
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(fs::File::create(&qid_log)?)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    drop(probe);
    let listeners = crate::start_network_aaa_listeners(&config, repo)
        .await
        .context("production RADIUS/1.1 listener startup")?;
    let peer = Peer {
        dir,
        radiusd: Path::new(&radiusd),
        raddb: Path::new(&raddb),
        dictionaries: Path::new(&dictionaries),
        eapol: Path::new(&eapol),
    };
    // Mapped user: Access-Accept with matching MSK/MPPE keys through the proxy.
    peer.with_proxy(ProxyVariant::Success, backend, async |addr| {
        peer.exchange(
            "pinned outer / mapped inner",
            addr,
            "mapped",
            Some(RadiusCode::AccessAccept),
        )
        .await?;
        peer.exchange(
            "pinned outer / unmapped inner",
            addr,
            "unmapped",
            Some(RadiusCode::AccessReject),
        )
        .await
    })
    .await?;
    // The pinned outer leaf must not trigger a pin denial on the success path.
    let log = fs::read_to_string(&qid_log)?;
    ensure!(
        !log.contains("RADIUS/TLS client leaf is not pinned"),
        "pinned outer leaf was unexpectedly rejected:\n{log}"
    );
    // Without RADIUS/1.1 ALPN the v11 listener closes before RADIUS. The proxy
    // may return Access-Reject or no response; neither path may become Accept.
    let no_alpn_log_start = fs::metadata(&qid_log)?.len();
    peer.with_proxy(ProxyVariant::NoAlpn, backend, async |addr| {
        peer.exchange("no-ALPN outer / mapped inner", addr, "mapped", None)
            .await
    })
    .await?;
    let log = read_log_since(&qid_log, no_alpn_log_start)?;
    ensure!(
        log.contains("requires negotiated ALPN radius/1.1"),
        "missing ALPN was not refused before packet processing:\n{log}"
    );
    // TLS 1.2 on the outer hop cannot satisfy the v11 listener (TLS 1.3 only);
    // again, the proxy may reject or time out but must not accept.
    let tls12_log_start = fs::metadata(&qid_log)?.len();
    peer.with_proxy(ProxyVariant::Tls12, backend, async |addr| {
        peer.exchange("TLS-1.2 outer / mapped inner", addr, "mapped", None)
            .await
    })
    .await?;
    let log = read_log_since(&qid_log, tls12_log_start)?;
    // rustls 0.23.46 uses these errors for a TLS 1.2-only ClientHello against a
    // TLS 1.3-only server, with or without the supported_versions extension.
    let version_refusal = [
        "peer is incompatible: SupportedVersionsExtensionRequired",
        "peer is incompatible: Tls12NotOfferedOrEnabled",
    ]
    .iter()
    .any(|reason| log.contains(reason));
    ensure!(
        log.contains("RADIUS/TLS handshake failed") && version_refusal,
        "TLS 1.2 did not produce an isolated rustls version-refusal error:\n{log}"
    );
    println!(
        "radius/1.1 peer: pinned FreeRADIUS 3.2.11 cold-start mismatch isolated; established connection mapped Accept with matching keys, unmapped Reject, bounded no-ALPN and TLS 1.2 failures"
    );
    for listener in listeners {
        let _ = listener.send(());
    }
    Ok(())
}

fn read_log_since(path: &Path, offset: u64) -> anyhow::Result<String> {
    let bytes = fs::read(path)?;
    let offset = usize::try_from(offset)?;
    ensure!(offset <= bytes.len(), "qidd log shrank during a peer case");
    Ok(String::from_utf8(bytes[offset..].to_vec())?)
}

fn assert_cold_start_proxy_state_mismatch(log: &str) -> anyhow::Result<()> {
    let sent = log
        .find("Sent Access-Request Id ")
        .context("FreeRADIUS did not send its cold-start Access-Request")?;
    let alpn = log
        .find("(TLS) ALPN server sent application protocol \"radius/1.1\"")
        .context("FreeRADIUS did not negotiate RADIUS/1.1")?;
    ensure!(
        sent < alpn,
        "expected the first request before RADIUS/1.1 ALPN negotiation"
    );
    let rejection = log[alpn..]
        .lines()
        .find(|line| {
            line.contains("Response does not match Proxy-State filter")
                || line.contains("No outstanding request was found for Access-Challenge packet")
        })
        .context("FreeRADIUS did not expose the cold-start Token mismatch")?;

    let sent_line = log[sent..]
        .lines()
        .next()
        .context("missing sent request line")?;
    let request_id = sent_line
        .split("Sent Access-Request Id ")
        .nth(1)
        .and_then(|tail| tail.split_ascii_whitespace().next())
        .context("missing FreeRADIUS proxy request ID")?
        .parse::<u32>()?;
    let proxy_state = log[sent..alpn]
        .lines()
        .find_map(|line| line.split("Proxy-State = 0x").nth(1))
        .and_then(|hex| hex.split_ascii_whitespace().next())
        .context("missing cold-start Proxy-State")?;
    let proxy_id = u8::from_str_radix(
        proxy_state
            .get(..2)
            .context("short cold-start Proxy-State")?,
        16,
    )?;
    ensure!(
        request_id <= u8::MAX as u32 && request_id as u8 == proxy_id,
        "cold-start Proxy-State ({proxy_id:#04x}) should carry legacy request ID ({request_id})"
    );
    if rejection.contains("Response does not match Proxy-State filter") {
        ensure!(
            rejection.contains("packet code 11"),
            "cold-start mismatch did not reject an Access-Challenge"
        );
    } else {
        ensure!(
            rejection.contains("No outstanding request was found for Access-Challenge packet"),
            "cold-start unmatched response was not an Access-Challenge"
        );
    }
    let token = rejection
        .split(" - ID ")
        .nth(1)
        .context("missing RADIUS/1.1 response Token")?
        .parse::<u32>()?;
    ensure!(
        token > u8::MAX as u32 && token != request_id,
        "cold-start request ID ({request_id}) should differ from negotiated response Token ({token:#010x})"
    );
    Ok(())
}

fn write_identity(dir: &Path, name: &str, Identity(cert, key): &Identity) -> anyhow::Result<()> {
    fs::write(dir.join(format!("{name}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{name}-key.pem")), key.serialize_pem())?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyVariant {
    Success,
    NoAlpn,
    Tls12,
}

impl ProxyVariant {
    fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::NoAlpn => "no-alpn",
            Self::Tls12 => "tls12",
        }
    }
}

struct Peer<'a> {
    dir: &'a Path,
    radiusd: &'a Path,
    raddb: &'a Path,
    dictionaries: &'a Path,
    eapol: &'a Path,
}

impl Peer<'_> {
    async fn with_proxy(
        &self,
        variant: ProxyVariant,
        backend: SocketAddr,
        exchange: impl AsyncFnOnce(SocketAddr) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = probe.local_addr()?;
        let tag = variant.name();
        let raddb = self.prepare_raddb(tag, variant, backend)?;
        // The successful home_server must require RADIUS/1.1 framing and TLS 1.3;
        // failure variants intentionally relax one of those requirements.
        let proxy_conf = fs::read_to_string(raddb.join("proxy.conf"))?;
        if variant == ProxyVariant::Success {
            ensure!(
                proxy_conf.contains("radiusv1_1 = require"),
                "success home_server must require RADIUS/1.1 framing, got:\n{proxy_conf}"
            );
            ensure!(
                proxy_conf.contains("\"1.3\"") || proxy_conf.contains("1.3"),
                "success home_server must require TLS 1.3, got:\n{proxy_conf}"
            );
            ensure!(
                proxy_conf.contains("proto = tcp"),
                "success home_server must use FreeRADIUS's TCP-plus-TLS transport, got:\n{proxy_conf}"
            );
        }
        println!(
            "{tag}: prepared {} (proxy UDP {addr}, qid backend {backend})",
            raddb.display()
        );
        let log_path = self.dir.join(format!("radiusd-{tag}.log"));
        let log_file = fs::File::create(&log_path)?;
        drop(probe);
        let raddb_str = raddb.to_str().context("test path")?.to_owned();
        let dictionaries_str = self
            .dictionaries
            .to_str()
            .context("dictionary path")?
            .to_owned();
        let mut cmd = Command::new(self.radiusd);
        cmd.current_dir(self.dir)
            .args([
                "-X",
                "-d",
                &raddb_str,
                "-D",
                &dictionaries_str,
                "-i",
                "127.0.0.1",
                "-p",
                &addr.port().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(log_file.try_clone()?)
            .stderr(log_file)
            .kill_on_drop(true);
        let mut child = cmd.spawn().context("start radiusd")?;
        let result = async {
            timeout(STARTUP_TIMEOUT, async {
                loop {
                    ensure!(child.try_wait()?.is_none(), "radiusd exited during startup");
                    if let Ok(log) = fs::read_to_string(&log_path)
                        && log.contains("Ready to process requests")
                    {
                        return Ok(());
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .context("radiusd did not bind its UDP proxy port")??;
            if variant == ProxyVariant::Success {
                // FreeRADIUS 3.2.11 starts its first proxy request before TLS/ALPN
                // completes, so its Proxy-State carries the legacy 8-bit request
                // ID while the Access-Challenge uses the negotiated Token. Assert
                // the observed cold-start rejection, then exercise the established
                // TLS 1.3 / ALPN connection below.
                self.exchange(
                    "FreeRADIUS 3.2.11 initial RADIUS/1.1 proxy request",
                    addr,
                    "mapped",
                    None,
                )
                .await?;
                assert_cold_start_proxy_state_mismatch(&fs::read_to_string(&log_path)?)
                    .context("pinned FreeRADIUS cold-start Token mismatch")?;
            }
            exchange(addr).await?;
            ensure!(
                child.try_wait()?.is_none(),
                "radiusd exited during the exchange"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let cleanup = timeout(CLEANUP_TIMEOUT, child.kill()).await;
        let radius_log = fs::read_to_string(&log_path).unwrap_or_default();
        result
            .and_then(|()| {
                cleanup
                    .context("radiusd cleanup timed out")?
                    .context("stop radiusd")
            })
            .with_context(|| {
                format!(
                    "{tag} outer: radiusd log (proxy UDP {addr}, backend {backend}):\n{proxy_conf}\n--- radiusd output ---\n{radius_log}"
                )
            })
    }

    fn prepare_raddb(
        &self,
        tag: &str,
        variant: ProxyVariant,
        backend: SocketAddr,
    ) -> anyhow::Result<PathBuf> {
        let dest = self.dir.join(format!("raddb-{tag}"));
        if dest.exists() {
            fs::remove_dir_all(&dest)?;
        }
        copy_dir_all(self.raddb, &dest)
            .with_context(|| format!("copy installed raddb from {}", self.raddb.display()))?;
        // Trust anchor and pinned proxy leaf live in the test dir; the qid
        // listener material (radsec-ca.pem) is the outer CA written by
        // configure_radsec_only.
        let ca_file = self.dir.join("radsec-ca.pem");
        ensure!(ca_file.is_file(), "outer CA {} missing", ca_file.display());
        // Overwrite the UDP client entry so eapol_test can authenticate to the proxy.
        fs::write(
            dest.join("clients.conf"),
            format!(
                "client qid-v11-test {{\n\tipaddr = 127.0.0.1\n\tsecret = {UDP_SECRET}\n\tproto = udp\n}}\n"
            ),
        )?;
        // Home servers use proto=tcp with a TLS subsection in FreeRADIUS.
        // RADIUS/1.1 is configured within that subsection. The success and
        // TLS-1.2 cases require the profile; the no-ALPN case omits it.
        let (tls_min, tls_max, framing) = match variant {
            ProxyVariant::Success => ("\"1.3\"", "\"1.3\"", "    radiusv1_1 = require\n"),
            ProxyVariant::NoAlpn => ("\"1.3\"", "\"1.3\"", ""),
            ProxyVariant::Tls12 => ("\"1.2\"", "\"1.2\"", "    radiusv1_1 = require\n"),
        };
        let home_name = match variant {
            ProxyVariant::Success => "qid-v11-success",
            ProxyVariant::NoAlpn => "qid-v11-noalpn",
            ProxyVariant::Tls12 => "qid-v11-tls12",
        };
        let proxy_conf = format!(
            r#"home_server {home_name} {{
  type = auth
  ipaddr = 127.0.0.1
  port = {port}
  proto = tcp
  secret = {TLS_HOME_SECRET}
  timeout = 5
  response_window = 10
  tls {{
{framing}    buffer_size = 4096
    private_key_file = {dir}/pinned-key.pem
    certificate_file = {dir}/pinned.pem
    ca_file = {ca}
    tls_min_version = {tls_min}
    tls_max_version = {tls_max}
  }}
}}
home_server_pool qid-v11-pool {{
  type = fail-over
  home_server = {home_name}
}}
realm DEFAULT {{
  auth_pool = qid-v11-pool
}}
realm NULL {{
  auth_pool = qid-v11-pool
}}
"#,
            port = backend.port(),
            dir = self.dir.display(),
            ca = ca_file.display(),
        );
        fs::write(dest.join("proxy.conf"), &proxy_conf)?;
        Ok(dest)
    }

    async fn exchange(
        &self,
        case: &str,
        addr: SocketAddr,
        user_leaf: &str,
        expected: Option<RadiusCode>,
    ) -> anyhow::Result<()> {
        let output = timeout(
            PEER_TIMEOUT,
            Command::new(self.eapol)
                .current_dir(self.dir)
                .args([
                    "-c",
                    &format!("{user_leaf}.conf"),
                    "-a",
                    "127.0.0.1",
                    "-p",
                    &addr.port().to_string(),
                ])
                .args(["-s", UDP_SECRET, "-t", "8"])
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
        let terminal = log
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| matches!(*line, "SUCCESS" | "FAILURE"));
        let codes: Vec<u8> = log
            .lines()
            .filter_map(|line| {
                let (_, message) = line.split_once("RADIUS message: code=")?;
                message.split_whitespace().next()?.parse().ok()
            })
            .collect();
        let seen = |code: RadiusCode| codes.contains(&code.as_byte());
        let challenges = codes
            .iter()
            .filter(|&&code| code == RadiusCode::AccessChallenge.as_byte())
            .count();
        let success = output.status.success() && terminal == Some("SUCCESS");
        let matching_keys = log.lines().any(|line| {
            line.split_ascii_whitespace()
                .eq(MATCHING_KEYS.split_ascii_whitespace())
        });
        let failure = output.status.code().is_some()
            && !output.status.success()
            && terminal == Some("FAILURE");
        let matched = match expected {
            Some(RadiusCode::AccessAccept) => {
                success
                    && matching_keys
                    && challenges >= 2
                    && seen(RadiusCode::AccessAccept)
                    && !seen(RadiusCode::AccessReject)
            }
            Some(RadiusCode::AccessReject) => {
                failure
                    && challenges >= 2
                    && seen(RadiusCode::AccessReject)
                    && !seen(RadiusCode::AccessAccept)
            }
            None => {
                failure
                    && !seen(RadiusCode::AccessAccept)
                    && codes.iter().all(|&code| {
                        code == RadiusCode::AccessRequest.as_byte()
                            || code == RadiusCode::AccessReject.as_byte()
                    })
            }
            Some(_) => anyhow::bail!("only terminal Access responses are expected"),
        };
        ensure!(
            matched && seen(RadiusCode::AccessRequest),
            "{case}: unexpected eapol_test outcome ({}):\n{log}",
            output.status
        );
        println!(
            "{case}: {challenges} Access-Challenge replies, expected terminal response {expected:?}"
        );
        Ok(())
    }
}

fn copy_dir_all(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dest_path)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, dest_path)?;
        } else {
            fs::copy(entry.path(), dest_path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod cold_start_tests {
    use super::assert_cold_start_proxy_state_mismatch;

    const PREFIX: &str = "Sent Access-Request Id 132\n  Proxy-State = 0x8494eff5fd\n(TLS) ALPN server sent application protocol \"radius/1.1\"\n";

    #[test]
    fn accepts_proxy_state_filter_rejection() {
        let log = format!(
            "{PREFIX}Response does not match Proxy-State filter, packet code 11 - ID 124345732\n"
        );
        assert!(assert_cold_start_proxy_state_mismatch(&log).is_ok());
    }

    #[test]
    fn accepts_unmatched_access_challenge_with_same_low_token_byte() {
        let log = format!(
            "{PREFIX}No outstanding request was found for Access-Challenge packet from home_server qid-v11-success - ID 124345732\n"
        );
        assert!(assert_cold_start_proxy_state_mismatch(&log).is_ok());
    }

    #[test]
    fn rejects_token_equal_to_legacy_request_id() {
        let log = format!(
            "{PREFIX}No outstanding request was found for Access-Challenge packet from home_server qid-v11-success - ID 132\n"
        );
        assert!(assert_cold_start_proxy_state_mismatch(&log).is_err());
    }
}
