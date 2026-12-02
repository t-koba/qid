use std::{env, fs, net::Ipv4Addr, process::Stdio};

use rustls::{
    ServerConfig, client::Resumption, pki_types::ServerName, server::WebPkiClientVerifier,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    process::Command,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

use super::*;

const UDP_SECRET: &str = "radsec-peer-udp-test";
const RADSEC_SECRET: &str = "radsec-peer-tls-test";
// Hostap 2.12's eapol_test summary, also checked by the independent OCSP test.
const MATCHING_KEYS: &str = "MPPE keys OK: 1 mismatch: 0";
const PEER_TIMEOUT: Duration = Duration::from_secs(12);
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
    let outer = issue_pki("127.0.0.1")?;
    let [Identity(ca, ca_key), _, pinned] = &outer;
    let unpinned = issue_leaf(
        ca,
        ca_key,
        "unpinned-proxy",
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_identity(dir, "pinned", pinned)?;
    write_identity(dir, "unpinned", &unpinned)?;
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let backend = probe.local_addr()?;
    configure_radsec_only(dir, realm, backend, &outer, Some(RADSEC_SECRET))?;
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
    peer.run_reconnect(&outer).await?;
    peer.with_proxy("pinned", backend, async |addr| {
        peer.exchange(
            "pinned outer / unmapped inner",
            addr,
            "unmapped",
            Some(RadiusCode::AccessReject),
        )
        .await
    })
    .await?;
    assert!(!fs::read_to_string(&qid_log)?.contains(PIN_DENIAL));
    peer.with_proxy("unpinned", backend, async |addr| {
        peer.exchange("unpinned outer / mapped inner", addr, "mapped", None)
            .await
    })
    .await?;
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
    async fn run_reconnect(&self, outer: &[Identity; 3]) -> anyhow::Result<()> {
        const CASE: &str = "pinned outer / mapped inner with RadSec reconnect";
        let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        self.with_proxy("pinned", relay.local_addr()?, async |addr| {
            // Keep the proxy-facing stream open until hostap has consumed the replay.
            let ((), _peer) = timeout(PEER_TIMEOUT, async {
                tokio::try_join!(
                    self.exchange(CASE, addr, "mapped", Some(RadiusCode::AccessAccept)),
                    relay_reconnect(relay, self.backend, outer),
                )
            })
            .await
            .context("RadSec relay and hostap exchange exceeded their deadline")??;
            println!("{CASE}: byte-identical Access-Accept after reconnect; eapol_test SUCCESS ({MATCHING_KEYS})");
            Ok(())
        })
        .await
    }

    async fn with_proxy(
        &self,
        proxy_leaf: &str,
        backend: SocketAddr,
        exchange: impl AsyncFnOnce(SocketAddr) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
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
                port = backend.port()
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
            exchange(addr).await?;
            ensure!(
                child.try_wait()?.is_none(),
                "radsecproxy exited during the exchange"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let cleanup = timeout(Duration::from_secs(2), child.kill()).await;
        result
            .and_then(|()| {
                cleanup
                    .context("radsecproxy cleanup timed out")?
                    .context("stop radsecproxy")
            })
            .with_context(|| {
                format!(
                    "{proxy_leaf} outer: radsecproxy log:\n{}",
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
        let seen = |code: RadiusCode| codes.contains(&(code.as_byte()));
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

// Capture on the RadSec side: the proxy can rewrite identifiers, authenticators,
// and MPPE attributes at the UDP boundary, so comparing UDP packets is not enough.
// Only the relay's qidd-facing TLS connection changes. Neither RADIUS packet is
// re-encoded, and hostap receives the replay via the original radsecproxy session.
async fn relay_reconnect(
    listener: TcpListener,
    backend: SocketAddr,
    [
        Identity(ca, _),
        Identity(server, server_key),
        Identity(pinned, pinned_key),
    ]: &[Identity; 3],
) -> anyhow::Result<TlsStream<TcpStream>> {
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
            .build()?;
    let acceptor = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )?,
    ));
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![pinned.der().clone()],
            PrivatePkcs8KeyDer::from(pinned_key.serialize_der()).into(),
        )?;
    client.resumption = Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(client));
    let connect = async || {
        Ok::<_, anyhow::Error>(
            connector
                .connect(
                    ServerName::from(backend.ip()),
                    TcpStream::connect(backend).await?,
                )
                .await?,
        )
    };

    let mut peer = acceptor.accept(listener.accept().await?.0).await?;
    ensure!(
        peer.get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            == Some(pinned.der()),
        "radsecproxy did not present the leaf used for reconnect"
    );
    let mut qidd = connect().await.context("initial qidd TLS connection")?;
    let (terminal, accept) = loop {
        let request = read_frame(&mut peer)
            .await
            .context("read radsecproxy request")?;
        let packet = parse_radius_packet(&request)?;
        ensure!(
            packet.code == RadiusCode::AccessRequest,
            "expected Access-Request"
        );
        write_frame(&mut qidd, &request).await?;
        let reply = read_frame(&mut qidd).await.context("read qidd reply")?;
        let response = parse_radius_packet(&reply)?;
        ensure!(
            response.identifier == packet.identifier,
            "mismatched RADIUS reply identifier"
        );
        match response.code {
            RadiusCode::AccessAccept => break (request, reply),
            RadiusCode::AccessChallenge => write_frame(&mut peer, &reply).await?,
            code => anyhow::bail!("unexpected RADIUS reply: {code:?}"),
        }
    };

    // Withhold the first Access-Accept and recover it on a new mutual TLS connection.
    qidd.shutdown().await?;
    drop(qidd);
    let mut retry = connect()
        .await
        .context("reconnect to qidd with the same leaf")?;
    write_frame(&mut retry, &terminal).await?;
    let replay = read_frame(&mut retry).await.context("read qidd replay")?;
    ensure!(
        replay == accept,
        "qidd changed the terminal Access-Accept bytes after reconnect (including MPPE salts)"
    );
    write_frame(&mut peer, &replay).await?;
    Ok(peer)
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<Vec<u8>> {
    let mut header = [0; 20];
    stream.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    ensure!(
        (header.len()..=RADIUS_MAX_PACKET_LEN).contains(&len),
        "invalid RadSec frame length"
    );
    let mut frame = vec![0; len];
    frame[..header.len()].copy_from_slice(&header);
    stream.read_exact(&mut frame[header.len()..]).await?;
    Ok(frame)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> anyhow::Result<()> {
    stream.write_all(wire).await?;
    Ok(stream.flush().await?)
}
