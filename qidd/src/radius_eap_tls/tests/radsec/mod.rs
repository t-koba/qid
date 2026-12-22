use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use qid_network::server::RadiusAccessDecision;

use super::*;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn accepting_accounting_sink() -> std::sync::Arc<dyn qid_network::server::AccountingLineSink> {
    std::sync::Arc::new(qid_network::StdoutAccountingLineSink::spawned(
        std::io::sink(),
    ))
}

struct FailingAccountingSink;

impl qid_network::server::AccountingLineSink for FailingAccountingSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

fn failing_accounting_sink() -> std::sync::Arc<dyn qid_network::server::AccountingLineSink> {
    std::sync::Arc::new(FailingAccountingSink)
}

fn transport_config(
    addr: SocketAddr,
    [Identity(ca, _), Identity(server, key), _]: &[Identity; 3],
    realm: &mut RealmConfig,
    clients: &[&Identity],
) -> anyhow::Result<RadiusTlsServerConfig> {
    let aaa = &mut realm.protocols.network_aaa;
    aaa.radius_tls = true;
    aaa.radius_tls_client_fingerprints = clients
        .iter()
        .map(|Identity(cert, _)| sha256_hex(cert.der()).to_ascii_uppercase())
        .collect();
    let limits = aaa.radius_tls_connection_limits;
    Ok(RadiusTlsServerConfig {
        bind_address: addr.to_string(),
        profile: aaa.radius_tls_profile,
        certificate_der: server.der().to_vec(),
        private_key_der: key.serialize_der(),
        client_ca_certificate_der: ca.der().to_vec(),
        client_fingerprints: aaa.radius_tls_client_pins(&realm.id)?,
        max_connections: limits.max_connections,
        handshake_timeout: Duration::from_secs(limits.handshake_timeout_seconds),
        idle_timeout: Duration::from_secs(limits.idle_timeout_seconds),
        frame_timeout: Duration::from_secs(limits.frame_timeout_seconds),
        write_timeout: Duration::from_secs(limits.write_timeout_seconds),
    })
}

async fn connect(
    addr: SocketAddr,
    ca: &Certificate,
    identity: &Identity,
) -> anyhow::Result<TlsStream<TcpStream>> {
    // TLS 1.2 makes client receipt of the server's Finished follow client authentication.
    connect_with_tls(addr, ca, identity, &TLS12, None).await
}

async fn connect_with_tls(
    addr: SocketAddr,
    ca: &Certificate,
    Identity(cert, key): &Identity,
    version: &'static SupportedProtocolVersion,
    alpn: Option<&[u8]>,
) -> anyhow::Result<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    let connector = TlsConnector::from(Arc::new(config));
    Ok(timeout(IO_TIMEOUT, async {
        connector
            .connect(
                "localhost".try_into().expect("valid DNS name"),
                TcpStream::connect(addr).await?,
            )
            .await
    })
    .await??)
}

async fn exchange_tls(
    stream: &mut TlsStream<TcpStream>,
    request: &[u8],
) -> anyhow::Result<Vec<u8>> {
    timeout(IO_TIMEOUT, async {
        stream.write_all(request).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        ensure!((20..=RADIUS_MAX_PACKET_LEN).contains(&length));
        let mut response = vec![0; length];
        response[..4].copy_from_slice(&header);
        stream.read_exact(&mut response[4..]).await?;
        Ok(response)
    })
    .await?
}

fn reject_access() -> RadiusAccessAuthorizer {
    Arc::new(|_, _, _| {
        Box::pin(async {
            RadiusAccessDecision::Reject {
                reply_message: "test policy".into(),
            }
        })
    })
}
async fn assert_v11_protocol_error(
    stream: &mut TlsStream<TcpStream>,
    request: &[u8],
    expected: u32,
) -> anyhow::Result<()> {
    let response = exchange_tls(stream, request).await?;
    let error = verify_v11(request, &response)?;
    assert_eq!(response[0], 52);
    assert_eq!(error.code, RadiusCode::ProtocolError);
    let [cause] = error.attributes.as_slice() else {
        anyhow::bail!("expected only Error-Cause in the Protocol-Error response");
    };
    assert_eq!(cause.kind, 101);
    assert_eq!(cause.value, expected.to_be_bytes());
    Ok(())
}
// A second valid request on the same connection proves the preceding packet
// was processed without replying, with no sleep or negative-response timeout.
async fn assert_silent(stream: &mut TlsStream<TcpStream>, wire: &[u8]) -> anyhow::Result<()> {
    timeout(IO_TIMEOUT, stream.write_all(wire)).await??;
    let sentinel = request(200, None, &[]);
    let response = exchange_tls(stream, &sentinel).await?;
    assert_eq!(verify(&sentinel, &response)?.code, RadiusCode::AccessReject);
    Ok(())
}
fn accounting_request(id: u8) -> Vec<u8> {
    use qid_network::radius_attrs::{ACCT_SESSION_ID, ACCT_STATUS_TYPE};
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccountingRequest,
        identifier: id,
        authenticator: [0; 16],
        attributes: vec![
            RadiusAttribute {
                kind: ACCT_STATUS_TYPE,
                value: &1u32.to_be_bytes(),
            },
            RadiusAttribute {
                kind: ACCT_SESSION_ID,
                value: b"test-session",
            },
        ],
    });
    let mut hash = Md5::new();
    hash.update(&wire[..4]);
    hash.update([0u8; 16]);
    hash.update(&wire[20..]);
    hash.update(SECRET);
    let authenticator: [u8; 16] = hash.finalize().into();
    wire[4..20].copy_from_slice(&authenticator);
    wire
}

fn verify_accounting_response<'a>(
    request: &[u8],
    response: &'a [u8],
) -> anyhow::Result<RadiusPacket<'a>> {
    let packet = parse_radius_packet(response)?;
    ensure!(packet.code == RadiusCode::AccountingResponse);
    ensure!(packet.identifier == request[1]);
    ensure!(packet.attributes.is_empty());
    let mut signed = response.to_vec();
    signed[4..20].copy_from_slice(&request[4..20]);
    let mut hash = Md5::new();
    hash.update(&signed);
    hash.update(SECRET);
    ensure!(packet.authenticator == <[u8; 16]>::from(hash.finalize()));
    Ok(packet)
}
fn accounting_v11_request(token: [u8; 4]) -> anyhow::Result<Vec<u8>> {
    use qid_network::radius_attrs::ACCT_SESSION_ID;
    Ok(encode_radius_v11_packet(&RadiusV11Packet {
        code: RadiusCode::AccountingRequest,
        token,
        attributes: vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy",
            },
            RadiusAttribute {
                kind: ACCT_SESSION_ID,
                value: b"test-session",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second-proxy",
            },
        ],
    })?)
}
fn coa_tls_request(code: RadiusCode, id: u8) -> Vec<u8> {
    let mut wire = encode_radius_packet(&RadiusPacket {
        code,
        identifier: id,
        authenticator: [0; 16],
        attributes: vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
        ],
    });
    let mut hash = Md5::new();
    hash.update(&wire[..4]);
    hash.update([0u8; 16]);
    hash.update(&wire[20..]);
    hash.update(SECRET);
    let authenticator: [u8; 16] = hash.finalize().into();
    wire[4..20].copy_from_slice(&authenticator);
    wire
}

fn verify_coa_nak_response<'a>(
    code: RadiusCode,
    request: &[u8],
    response: &'a [u8],
) -> anyhow::Result<RadiusPacket<'a>> {
    let packet = parse_radius_packet(response)?;
    ensure!(packet.code == code);
    ensure!(packet.identifier == request[1]);
    ensure!(
        packet
            .attributes
            .iter()
            .all(|attr| attr.kind != attrs::USER_NAME)
    );
    let mut signed = response.to_vec();
    signed[4..20].copy_from_slice(&request[4..20]);
    let mut hash = Md5::new();
    hash.update(&signed);
    hash.update(SECRET);
    ensure!(packet.authenticator == <[u8; 16]>::from(hash.finalize()));
    Ok(packet)
}
mod access;
mod accounting;
mod coa;
mod connections;
