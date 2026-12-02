use std::{env, fs, net::Ipv4Addr, process::Stdio};

use tokio::{
    process::Command,
    time::{sleep, timeout},
};

use super::*;

const UDP_SECRET: &str = "radsec-peer-udp-test";
const RADSEC_SECRET: &str = "radsec-peer-tls-test";
const PIN_DENIAL: &str = "RADIUS/TLS client leaf is not pinned";

#[tokio::test]
#[ignore = "ci/radsec-peer/test.sh builds radsecproxy 1.9.3 and hostap eapol_test 2.12"]
async fn independent_radsec_peer() -> anyhow::Result<()> {
    let proxy = env::var_os("QID_RADSECPROXY").context("run ci/radsec-peer/test.sh")?;
    let eapol = env::var_os("QID_EAPOL_TEST").context("run ci/radsec-peer/test.sh")?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let realm = &mut config.realms[0];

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
        // Both supplicants claim the mapped identity; only their inner leaves differ.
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
    phase1="tls_disable_tlsv1_3=1"
}}
"#
            ),
        )?;
    }

    // The outer CA, listener leaf, and both proxy leaves are independent of the inner PKI.
    let [Identity(ca, ca_key), server, pinned] = issue_pki("127.0.0.1")?;
    let unpinned = issue_leaf(
        &ca,
        &ca_key,
        "unpinned-proxy",
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_identity(dir, "radsec-server", &server)?;
    write_identity(dir, "pinned", &pinned)?;
    write_identity(dir, "unpinned", &unpinned)?;
    fs::write(dir.join("radsec-ca.pem"), ca.pem())?;
    let material_path = |name: &str| -> anyhow::Result<Option<String>> {
        Ok(Some(dir.join(name).to_str().context("test path")?.into()))
    };
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let backend = probe.local_addr()?;
    let aaa = &mut realm.protocols.network_aaa;
    aaa.radius = true;
    aaa.eap = true;
    aaa.radius_tls = true;
    // The coordinator needs a UDP socket but the external peers aren't routed to it.
    aaa.radius_authentication_bind = Some("127.0.0.1:0".into());
    aaa.radius_tls_bind = Some(backend.to_string());
    aaa.shared_secret = Some(RADSEC_SECRET.into());
    aaa.radius_tls_certificate_path = material_path("radsec-server.pem")?;
    aaa.radius_tls_private_key_path = material_path("radsec-server-key.pem")?;
    aaa.radius_tls_client_ca_path = material_path("radsec-ca.pem")?;
    aaa.radius_tls_client_fingerprints = vec![sha256_hex(pinned.0.der())];
    let repo = provision_repo(db_dir.path(), realm).await?;

    // The current-thread runtime keeps the scoped subscriber active in the
    // listener tasks. Silence alone can't distinguish pin denial from a bad peer config.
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
        .context("production RadSec listener startup")?;
    let peer = Peer {
        dir,
        proxy: Path::new(&proxy),
        eapol: Path::new(&eapol),
        backend,
    };
    peer.run("pinned", "mapped", Some(RadiusCode::AccessAccept))
        .await?;
    peer.run("pinned", "unmapped", Some(RadiusCode::AccessReject))
        .await?;
    assert!(!fs::read_to_string(&qid_log)?.contains(PIN_DENIAL));
    peer.run("unpinned", "mapped", None).await?;
    let log = fs::read_to_string(qid_log)?;
    ensure!(
        log.contains(PIN_DENIAL),
        "expected post-handshake leaf-pin refusal, got:\n{log}"
    );
    println!("unpinned outer leaf: qidd refused the leaf after mutual TLS, before RADIUS");
    for listener in listeners {
        let _ = listener.send(());
    }
    Ok(())
}

fn write_identity(dir: &Path, name: &str, Identity(cert, key): &Identity) -> anyhow::Result<()> {
    fs::write(dir.join(format!("{name}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{name}-key.pem")), key.serialize_pem())?;
    Ok(())
}

struct Peer<'a> {
    dir: &'a Path,
    proxy: &'a Path,
    eapol: &'a Path,
    backend: SocketAddr,
}

impl Peer<'_> {
    async fn run(
        &self,
        proxy_leaf: &str,
        user_leaf: &str,
        expected: Option<RadiusCode>,
    ) -> anyhow::Result<()> {
        let case = format!("{proxy_leaf} outer / {user_leaf} inner");
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = probe.local_addr()?;
        fs::write(
            self.dir.join("proxy.conf"),
            format!(
                "\
ListenUDP {addr}
client 127.0.0.1 {{
    type UDP
    secret {UDP_SECRET}
}}
tls outer {{
    CACertificateFile radsec-ca.pem
    CertificateFile {proxy_leaf}.pem
    CertificateKeyFile {proxy_leaf}-key.pem
}}
server qidd {{
    type TLS
    host 127.0.0.1
    port {port}
    tls outer
    secret {RADSEC_SECRET}
}}
realm * {{
    server qidd
}}
",
                port = self.backend.port()
            ),
        )?;
        let log_path = self.dir.join("proxy.log");
        let log = fs::File::create(&log_path)?;
        drop(probe);
        let mut child = Command::new(self.proxy)
            .current_dir(self.dir)
            .args(["-f", "-d", "4", "-c", "proxy.conf"])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .context("start radsecproxy")?;
        let result = async {
            timeout(Duration::from_secs(5), async {
                // Observe the Linux IPv4 UDP table without racing the proxy's bind.
                let endpoint = format!(
                    "{:08X}:{:04X}",
                    u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
                    addr.port()
                );
                loop {
                    ensure!(
                        child.try_wait()?.is_none(),
                        "radsecproxy exited during startup"
                    );
                    if fs::read_to_string("/proc/net/udp")?
                        .lines()
                        .any(|line| line.split_whitespace().nth(1) == Some(endpoint.as_str()))
                    {
                        return Ok(());
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .context("radsecproxy did not bind its UDP port")??;
            self.exchange(&case, addr, user_leaf, expected).await?;
            ensure!(
                child.try_wait()?.is_none(),
                "radsecproxy exited during the exchange"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        result.with_context(|| {
            format!(
                "{case}: radsecproxy log:\n{}",
                fs::read_to_string(log_path).unwrap_or_default()
            )
        })
    }

    async fn exchange(
        &self,
        case: &str,
        addr: SocketAddr,
        user_leaf: &str,
        expected: Option<RadiusCode>,
    ) -> anyhow::Result<()> {
        let output = timeout(
            Duration::from_secs(12),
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
        let seen = |code: RadiusCode| codes.contains(&(code.as_byte()));
        let challenges = codes
            .iter()
            .filter(|&&code| code == RadiusCode::AccessChallenge.as_byte())
            .count();
        let success = output.status.success() && terminal == Some("SUCCESS");
        let failure = output.status.code().is_some()
            && !output.status.success()
            && terminal == Some("FAILURE");
        let matched = match expected {
            Some(RadiusCode::AccessAccept) => {
                success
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
                    && codes
                        .iter()
                        .all(|&code| code == RadiusCode::AccessRequest.as_byte())
            }
            Some(_) => unreachable!("only terminal Access responses are expected"),
        };
        ensure!(
            matched && seen(RadiusCode::AccessRequest),
            "{case}: unexpected eapol_test outcome ({}):\n{log}",
            output.status
        );
        println!(
            "{case}: {challenges} Access-Challenge replies, terminal RADIUS response {expected:?}"
        );
        Ok(())
    }
}
