use std::{env, fs};

use rustls::{ServerConfig, server::WebPkiClientVerifier};
use tokio::{process::Command, time::timeout};

use super::*;

const PEER_TIMEOUT: Duration = Duration::from_secs(12);
const MATCHING_KEYS: &str = "MPPE keys OK: 1 mismatch: 0";

#[tokio::test]
#[ignore = "ci/eap-tls-ocsp/test.sh builds the pinned OpenSSL eapol_test and fixture generator"]
async fn independent_ocsp_peer() -> anyhow::Result<()> {
    let binary = env::var_os("QID_EAPOL_TEST").context("run ci/eap-tls-ocsp/test.sh")?;
    let generator = env::var_os("QID_MAKE_OCSP_STAPLES").context("run ci/eap-tls-ocsp/test.sh")?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let mut config = crate::tests::minimal_config();
    let pki = issue_pki("localhost")?;
    configure_realm(dir, &mut config.realms[0], &pki, true)?;
    let [
        Identity(_, ca_key),
        Identity(server, _),
        Identity(client, client_key),
    ] = &pki;
    fs::write(dir.join("ca-key.pem"), ca_key.serialize_pem())?;
    fs::write(dir.join("server-leaf.pem"), server.pem())?;
    fs::write(dir.join("client.pem"), client.pem())?;
    fs::write(dir.join("client-key.pem"), client_key.serialize_pem())?;
    let output = Command::new(generator)
        .current_dir(dir)
        .args([
            "ca.pem",
            "ca-key.pem",
            "server-leaf.pem",
            "fresh.der",
            "expired.der",
        ])
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "OCSP fixture generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::write(
        dir.join("peer.conf"),
        r#"network={
    key_mgmt=IEEE8021X
    eap=TLS
    identity="alice"
    ca_cert="ca.pem"
    domain_match="localhost"
    client_cert="client.pem"
    private_key="client-key.pem"
    phase1="tls_disable_tlsv1_3=1"
    ocsp=2
}
"#,
    )?;
    let bind_probe = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let bind = bind_probe.local_addr()?;
    drop(bind_probe);
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let aaa = &mut config.realms[0].protocols.network_aaa;
    aaa.radius = true;
    aaa.eap = true;
    aaa.radius_authentication_bind = Some(bind.to_string());
    aaa.shared_secret = Some(std::str::from_utf8(SECRET)?.to_owned());
    aaa.eap_tls_server_ocsp_mode = EapTlsServerOcspMode::Required;
    aaa.eap_tls_server_ocsp_response_path =
        Some(dir.join("fresh.der").to_str().context("test path")?.into());
    let db_dir = test_db_dir()?;
    let repo = provision_repo(db_dir.path(), &config.realms[0]).await?;
    let peer = Peer {
        binary: Path::new(&binary),
        dir,
        authorizer: crate::build_radius_authorizer(repo.clone(), &config.realms[0].id, true)
            .await?,
        repo: repo.clone(),
    };
    let listeners = crate::start_network_aaa_listeners(&config, repo)
        .await
        .context("production RADIUS listener startup")?;
    peer.run_at("valid qidd staple", bind, true).await?;
    peer.run_with_lost_accept(bind).await?;
    for listener in listeners {
        let _ = listener.send(());
    }

    let realm = &config.realms[0];
    // Keep the peer configuration and fixture server fixed across this matrix.
    peer.run(
        "valid staple (fixture control)",
        unchecked_server(realm, &pki, fs::read(dir.join("fresh.der"))?)?,
        true,
    )
    .await?;
    for (case, staple) in [
        ("missing staple", Vec::new()),
        ("malformed DER", vec![0x30, 0x01]),
        ("expired staple", fs::read(dir.join("expired.der"))?),
    ] {
        peer.run(case, unchecked_server(realm, &pki, staple)?, false)
            .await?;
    }
    Ok(())
}

// Use the same relay socket for both copies of the request so qidd sees the
// same UDP source. Compare complete datagrams without logging their contents.
async fn relay_lost_accept(socket: UdpSocket, server: SocketAddr) -> anyhow::Result<()> {
    // An extra byte ensures a truncated datagram cannot compare equal.
    let mut request = [0; RADIUS_MAX_PACKET_LEN + 1];
    let mut reply = [0; RADIUS_MAX_PACKET_LEN + 1];
    let (peer, request_len, reply_len) = loop {
        let (request_len, peer) = socket.recv_from(&mut request).await?;
        let wire = &request[..request_len];
        ensure!(
            peer != server && request_len <= RADIUS_MAX_PACKET_LEN,
            "relay expected a bounded datagram from the peer"
        );
        let packet = parse_radius_packet(wire)?;
        ensure!(
            packet.code == RadiusCode::AccessRequest,
            "relay expected an Access-Request"
        );
        socket.send_to(wire, server).await?;

        let (reply_len, source) = socket.recv_from(&mut reply).await?;
        ensure!(
            source == server && reply_len <= RADIUS_MAX_PACKET_LEN,
            "relay expected a bounded reply from qidd"
        );
        let wire = &reply[..reply_len];
        let response = parse_radius_packet(wire)?;
        ensure!(
            response.identifier == packet.identifier,
            "relay received a reply for a different request"
        );
        if response.code == RadiusCode::AccessAccept {
            break (peer, request_len, reply_len);
        }
        socket.send_to(wire, peer).await?;
    };

    let mut retry = [0; RADIUS_MAX_PACKET_LEN + 1];
    let (len, source) = socket.recv_from(&mut retry).await?;
    ensure!(
        source == peer && retry[..len] == request[..request_len],
        "peer did not retransmit the exact Access-Request"
    );
    socket.send_to(&retry[..len], server).await?;

    let (len, source) = socket.recv_from(&mut retry).await?;
    ensure!(
        source == server && retry[..len] == reply[..reply_len],
        "qidd did not replay the exact Access-Accept"
    );
    socket.send_to(&retry[..len], peer).await?;
    Ok(())
}

// Fixture-only server: drive the qidd listener over UDP, but inject exact
// staple bytes into Rustls without passing them through qid's OCSP loader.
fn unchecked_server(
    realm: &RealmConfig,
    [Identity(ca, _), Identity(server, key), _]: &[Identity; 3],
    staple: Vec<u8>,
) -> anyhow::Result<RadiusEapTls> {
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS12])?
        .with_client_cert_verifier(verifier)
        .with_single_cert_with_ocsp(
            vec![server.der().clone(), ca.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            staple,
        )?;
    let limits = realm.protocols.network_aaa.eap_tls_session_limits;
    Ok(RadiusEapTls {
        coordinator: RadiusEapTlsCoordinator::new(
            Arc::new(tls),
            RadiusEapTlsLimits {
                max_sessions: limits.max_sessions,
                session_ttl: Duration::from_secs(limits.session_ttl_seconds),
                max_tls_input_len: limits.max_tls_input_bytes,
                max_tls_output_len: limits.max_tls_output_bytes,
                max_eap_frame_size: MAX_RADIUS_EAP_TLS_FRAME_SIZE,
            },
        )?,
        policy: RadiusEapTlsPolicy::new(realm)?,
        random: provider.secure_random,
        udp_cache_config: realm.protocols.network_aaa.radius_udp_duplicate_cache,
    })
}

struct Peer<'a> {
    binary: &'a Path,
    dir: &'a Path,
    repo: Arc<AnyRepository>,
    authorizer: RadiusAccessAuthorizer,
}

impl Peer<'_> {
    async fn run(&self, case: &str, runtime: RadiusEapTls, accept: bool) -> anyhow::Result<()> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = socket.local_addr()?;
        let (stop, shutdown) = oneshot::channel();
        let listener = tokio::spawn(runtime.serve(
            Some(socket),
            SECRET.to_vec(),
            self.authorizer.clone(),
            self.repo.clone(),
            None,
            shutdown,
        ));
        let result = self.run_at(case, addr, accept).await;
        let _ = stop.send(());
        listener.await?;
        result.map(|_| ())
    }

    async fn run_with_lost_accept(&self, server: SocketAddr) -> anyhow::Result<()> {
        const CASE: &str = "valid qidd staple with dropped Access-Accept";
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = socket.local_addr()?;
        // Neither side is detached: an error or timeout drops the relay and
        // cancels the peer process if it is still running.
        let (matching_keys, ()) = timeout(PEER_TIMEOUT, async {
            tokio::try_join!(
                self.run_at(CASE, addr, true),
                relay_lost_accept(socket, server)
            )
        })
        .await
        .with_context(|| format!("{CASE}: recovery timed out"))??;
        ensure!(
            matching_keys,
            "{CASE}: eapol_test did not report {MATCHING_KEYS}"
        );
        println!(
            "UDP recovery: dropped one Access-Accept; received one exact Access-Request retransmission; \
             forwarded the byte-identical Access-Accept replay; eapol_test SUCCESS ({MATCHING_KEYS})"
        );
        Ok(())
    }

    async fn run_at(&self, case: &str, addr: SocketAddr, accept: bool) -> anyhow::Result<bool> {
        let output = timeout(
            PEER_TIMEOUT,
            Command::new(self.binary)
                .current_dir(self.dir)
                .args(["-c", "peer.conf", "-a", &addr.ip().to_string()])
                .args(["-p", &addr.port().to_string()])
                .args(["-s", std::str::from_utf8(SECRET)?, "-t", "8"])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let output = output
            .with_context(|| format!("{case}: eapol_test timed out"))?
            .with_context(|| format!("{case}: failed to run eapol_test"))?;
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
        let matching_keys = log.lines().any(|line| {
            line.split_ascii_whitespace()
                .eq(MATCHING_KEYS.split_ascii_whitespace())
        });
        let local_status_alert = log.lines().any(|line| {
            let line = line.to_ascii_lowercase();
            (line.contains("alert: write") || line.contains("alert write"))
                && line.contains("fatal")
                && line.contains("bad certificate status response")
        });
        let expected = if accept {
            output.status.success() && terminal == Some("SUCCESS")
        } else {
            output.status.code().is_some()
                && !output.status.success()
                && terminal == Some("FAILURE")
                && local_status_alert
        };
        ensure!(
            expected,
            "{case}: unexpected eapol_test outcome ({}, terminal={terminal:?}, local OCSP TLS alert={local_status_alert}, matching keys={matching_keys})",
            output.status
        );
        println!(
            "{case}: eapol_test {}",
            if accept {
                "accepted"
            } else {
                "rejected with a local OCSP TLS alert"
            }
        );
        Ok(matching_keys)
    }
}
