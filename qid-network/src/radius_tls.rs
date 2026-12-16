//! RADIUS over TLS (RFC 6614 and RFC 9765).

use qid_core::config::RadiusTlsProfile;

#[cfg(feature = "radius-tls")]
use qid_core::{
    error::{QidError, QidResult},
    util::{hex_encode_lower, sha256},
};
#[cfg(feature = "radius-tls")]
use rustls_pki_types::pem::{self as pki_pem, PemObject};
#[cfg(feature = "radius-tls")]
use std::{future::Future, sync::Arc, time::Duration};
#[cfg(feature = "radius-tls")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(feature = "radius-tls")]
use tokio::net::{TcpListener, TcpStream};
#[cfg(feature = "radius-tls")]
use tokio::time::timeout;
#[cfg(feature = "radius-tls")]
use tokio_rustls::{TlsAcceptor, TlsConnector};
#[cfg(feature = "radius-tls")]
use zeroize::Zeroizing;

#[cfg(feature = "radius-tls")]
use crate::{RADIUS_HEADER_LEN, RADIUS_MAX_PACKET_LEN, server::RadiusAccessRequestContext};

pub struct RadiusTlsConfig {
    pub server_address: String,
    pub server_port: u16,
    pub certificate_der: Vec<u8>,
    pub private_key_der: Vec<u8>,
    pub ca_certificate_der: Option<Vec<u8>>,
}

pub struct RadiusTlsTransport;

impl RadiusTlsTransport {
    pub fn new() -> Self {
        Self
    }
}

impl Default for RadiusTlsTransport {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RadiusTlsServerConfig {
    pub bind_address: String,
    pub profile: RadiusTlsProfile,
    pub certificate_der: Vec<u8>,
    pub private_key_der: Vec<u8>,
    pub client_ca_certificate_der: Vec<u8>,
    /// Permitted client leaves, as lowercase hex SHA-256 digests of DER.
    pub client_fingerprints: std::collections::HashSet<String>,
    /// Maximum simultaneous TLS handshakes and established streams.
    pub max_connections: usize,
    /// Deadline for each TLS handshake.
    pub handshake_timeout: std::time::Duration,
    /// Deadline for the first byte of each request.
    pub idle_timeout: std::time::Duration,
    /// Deadline for the rest of each request, starting after the first byte.
    pub frame_timeout: std::time::Duration,
    /// Deadline for writing and flushing each response.
    pub write_timeout: std::time::Duration,
}

#[cfg(feature = "radius-tls")]
const RADIUS_V11_ALPN: &[u8] = b"radius/1.1";

#[cfg(feature = "radius-tls")]
#[derive(Clone, Copy)]
struct StreamTimeouts {
    handshake: Duration,
    idle: Duration,
    frame: Duration,
    write: Duration,
}

#[cfg(feature = "radius-tls")]
pub async fn send_radius_over_tls(config: &RadiusTlsConfig, packet: &[u8]) -> QidResult<Vec<u8>> {
    validate_radius_packet_length(packet)?;
    let server_name = rustls_pki_types::ServerName::try_from(config.server_address.clone())
        .map_err(|error| QidError::BadRequest {
            message: format!("RADIUS/TLS server name is invalid: {error}"),
        })?;
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = config.ca_certificate_der.as_ref() {
        roots
            .add(rustls_pki_types::CertificateDer::from(ca.clone()))
            .map_err(|error| QidError::BadRequest {
                message: format!("RADIUS/TLS CA certificate is invalid: {error}"),
            })?;
    } else {
        return Err(QidError::BadRequest {
            message: "RADIUS/TLS requires a pinned CA certificate".to_string(),
        });
    }
    let client_cert = rustls_pki_types::CertificateDer::from(config.certificate_der.clone());
    let client_key = rustls_pki_types::PrivateKeyDer::try_from(config.private_key_der.clone())
        .map_err(|error| QidError::BadRequest {
            message: format!("RADIUS/TLS client private key is invalid: {error}"),
        })?;
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| QidError::Config {
        message: format!("RADIUS/TLS protocol version configuration is invalid: {error}"),
    })?
    .with_root_certificates(roots)
    .with_client_auth_cert(vec![client_cert], client_key)
    .map_err(|error| QidError::BadRequest {
        message: format!("RADIUS/TLS client certificate is invalid: {error}"),
    })?;
    let address = format!("{}:{}", config.server_address, config.server_port);
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS TCP connection failed: {error}"),
        })?;
    let connector = TlsConnector::from(Arc::new(tls_config));
    let mut stream =
        connector
            .connect(server_name, tcp)
            .await
            .map_err(|error| QidError::Unauthorized {
                message: format!("RADIUS/TLS handshake failed: {error}"),
            })?;
    stream
        .write_all(packet)
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS request write failed: {error}"),
        })?;
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS response header read failed: {error}"),
        })?;
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if !(RADIUS_HEADER_LEN..=RADIUS_MAX_PACKET_LEN).contains(&length) {
        return Err(QidError::BadRequest {
            message: "RADIUS/TLS response length is outside the supported range".to_string(),
        });
    }
    let mut response = vec![0u8; length];
    response[..4].copy_from_slice(&header);
    stream
        .read_exact(&mut response[4..])
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS response body read failed: {error}"),
        })?;
    Ok(response)
}

#[cfg(feature = "radius-tls")]
pub async fn run_radius_over_tls_server<F, Fut>(
    config: RadiusTlsServerConfig,
    handle_request: F,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()>
where
    F: Fn(RadiusAccessRequestContext, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = QidResult<Option<Vec<u8>>>> + Send,
{
    let listener = TcpListener::bind(&config.bind_address)
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS bind failed: {error}"),
        })?;
    run_radius_over_tls_server_with_listener(config, listener, handle_request, shutdown).await
}

/// Frame requests from authenticated, pinned clients. The caller supplies the
/// packet handler for the configured profile; `Ok(None)` sends no reply.
#[cfg(feature = "radius-tls")]
pub async fn run_radius_over_tls_server_with_listener<F, Fut>(
    config: RadiusTlsServerConfig,
    listener: TcpListener,
    handle_request: F,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()>
where
    F: Fn(RadiusAccessRequestContext, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = QidResult<Option<Vec<u8>>>> + Send,
{
    let acceptor = TlsAcceptor::from(Arc::new(build_radius_tls_server_config(&config)?));
    let profile = config.profile;
    let pins = Arc::new(config.client_fingerprints);
    let max_connections = config.max_connections;
    let timeouts = StreamTimeouts {
        handshake: config.handshake_timeout,
        idle: config.idle_timeout,
        frame: config.frame_timeout,
        write: config.write_timeout,
    };
    let handle_request = Arc::new(handle_request);
    let (running, _) = tokio::sync::watch::channel(());
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(error = %error, "RADIUS/TLS accept failed");
                        continue;
                    }
                };
                if connections.len() >= max_connections {
                    tracing::warn!(peer = %peer, max_connections, "RADIUS/TLS connection limit reached");
                    drop(tcp);
                    continue;
                }
                let acceptor = acceptor.clone();
                let pins = pins.clone();
                let handle_request = handle_request.clone();
                let stop = running.subscribe();
                connections.spawn(async move {
                    if let Err(error) = handle_radius_tls_connection(
                        acceptor,
                        tcp,
                        profile,
                        &pins,
                        stop,
                        timeouts,
                        &*handle_request,
                    )
                    .await
                    {
                        tracing::warn!(peer = %peer, error = %error, "RADIUS/TLS connection failed");
                    }
                });
            }
        }
    }
    drop(listener);
    drop(running);
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg(feature = "radius-tls")]
pub fn validate_radius_tls_server_config(config: &RadiusTlsServerConfig) -> QidResult<()> {
    let _ = build_radius_tls_server_config(config)?;
    Ok(())
}

#[cfg(feature = "radius-tls")]
async fn handle_radius_tls_connection<F, Fut>(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    profile: RadiusTlsProfile,
    pins: &std::collections::HashSet<String>,
    mut stop: tokio::sync::watch::Receiver<()>,
    timeouts: StreamTimeouts,
    handle_request: &F,
) -> QidResult<()>
where
    F: Fn(RadiusAccessRequestContext, Vec<u8>) -> Fut,
    Fut: Future<Output = QidResult<Option<Vec<u8>>>>,
{
    let stream = tokio::select! {
        biased;
        _ = stop.changed() => return Ok(()),
        result = timeout(timeouts.handshake, acceptor.accept(tcp)) => result,
    }
    .map_err(|_| QidError::Unauthorized {
        message: "RADIUS/TLS handshake timed out".to_string(),
    })?
    .map_err(|error| QidError::Unauthorized {
        message: format!("RADIUS/TLS handshake failed: {error}"),
    })?;
    let (_, session) = stream.get_ref();
    if profile == RadiusTlsProfile::RadiusV11 && session.alpn_protocol() != Some(RADIUS_V11_ALPN) {
        return Err(QidError::Unauthorized {
            message: "RADIUS/1.1 requires negotiated ALPN radius/1.1".to_string(),
        });
    }
    let peer_fingerprint = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(sha256)
        .filter(|fingerprint| pins.contains(&hex_encode_lower(fingerprint)))
        .ok_or_else(|| QidError::Unauthorized {
            message: "RADIUS/TLS client leaf is not pinned".to_string(),
        })?;
    let context = RadiusAccessRequestContext::Tls { peer_fingerprint };
    serve_radius_tls_stream(stream, context, timeouts, stop, handle_request).await
}

#[cfg(feature = "radius-tls")]
async fn serve_radius_tls_stream<F, Fut>(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    context: RadiusAccessRequestContext,
    timeouts: StreamTimeouts,
    mut stop: tokio::sync::watch::Receiver<()>,
    handle_request: &F,
) -> QidResult<()>
where
    F: Fn(RadiusAccessRequestContext, Vec<u8>) -> Fut,
    Fut: Future<Output = QidResult<Option<Vec<u8>>>>,
{
    loop {
        // Only reads are cancellable. Finish an admitted request and flush its
        // response before checking shutdown again, even for pipelined frames.
        let packet = tokio::select! {
            biased;
            _ = stop.changed() => return Ok(()),
            result = read_radius_frame(&mut stream, timeouts) => result?,
        };
        let Some(packet) = packet else {
            return Ok(());
        };
        let Some(response) = handle_request(context, packet).await? else {
            continue;
        };
        // RADIUS/1.1 may carry raw MPPE keys. Wipe the buffer even if writing is interrupted.
        let response = Zeroizing::new(response);
        validate_radius_packet_length(&response)?;
        let Ok(result) = timeout(timeouts.write, async {
            stream.write_all(&response).await?;
            // TLS can buffer a successful write while the socket is blocked.
            stream.flush().await
        })
        .await
        else {
            return Ok(());
        };
        result.map_err(|error| QidError::Internal {
            message: format!("RADIUS/TLS response write failed: {error}"),
        })?;
    }
}

#[cfg(feature = "radius-tls")]
async fn read_radius_frame(
    stream: &mut (impl AsyncRead + Unpin),
    timeouts: StreamTimeouts,
) -> QidResult<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match timeout(timeouts.idle, stream.read(&mut header[..1])).await {
        Err(_) | Ok(Ok(0)) => return Ok(None),
        Ok(Ok(_)) => {}
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(error)) => {
            return Err(QidError::Internal {
                message: format!("RADIUS/TLS request header read failed: {error}"),
            });
        }
    }
    let Ok(packet) = timeout(timeouts.frame, async {
        stream
            .read_exact(&mut header[1..])
            .await
            .map_err(|error| QidError::Internal {
                message: format!("RADIUS/TLS request header read failed: {error}"),
            })?;
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if !(RADIUS_HEADER_LEN..=RADIUS_MAX_PACKET_LEN).contains(&length) {
            return Err(QidError::BadRequest {
                message: "RADIUS/TLS packet length is invalid".to_string(),
            });
        }
        let mut packet = vec![0u8; length];
        packet[..4].copy_from_slice(&header);
        stream
            .read_exact(&mut packet[4..])
            .await
            .map_err(|error| QidError::Internal {
                message: format!("RADIUS/TLS request body read failed: {error}"),
            })?;
        Ok(packet)
    })
    .await
    else {
        return Ok(None);
    };
    packet.map(Some)
}

#[cfg(feature = "radius-tls")]
fn build_radius_tls_server_config(
    config: &RadiusTlsServerConfig,
) -> QidResult<rustls::ServerConfig> {
    if config.certificate_der.is_empty() || config.private_key_der.is_empty() {
        return Err(QidError::Config {
            message: "RADIUS/TLS certificate and private key are required".to_string(),
        });
    }
    if config.client_fingerprints.is_empty() || config.client_ca_certificate_der.is_empty() {
        return Err(QidError::Config {
            message: "RADIUS/TLS requires a client CA and pinned client leaves".to_string(),
        });
    }
    if config.max_connections == 0 {
        return Err(QidError::Config {
            message: "RADIUS/TLS connection cap must be nonzero".to_string(),
        });
    }
    let now = std::time::Instant::now();
    if [
        config.handshake_timeout,
        config.idle_timeout,
        config.frame_timeout,
        config.write_timeout,
    ]
    .into_iter()
    .any(|timeout| timeout.is_zero() || now.checked_add(timeout).is_none())
    {
        return Err(QidError::Config {
            message: "RADIUS/TLS timeouts must fit a positive monotonic deadline".to_string(),
        });
    }
    let cert_chain = parse_certificate_chain(&config.certificate_der)?;
    let private_key = parse_private_key(&config.private_key_der)?;
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ));
    let builder = match config.profile {
        RadiusTlsProfile::Rfc6614 => builder.with_safe_default_protocol_versions(),
        RadiusTlsProfile::RadiusV11 => builder.with_protocol_versions(&[&rustls::version::TLS13]),
    }
    .map_err(|error| QidError::Config {
        message: format!("RADIUS/TLS protocol version configuration is invalid: {error}"),
    })?;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in parse_certificate_chain(&config.client_ca_certificate_der)? {
        roots
            .add(certificate)
            .map_err(|error| QidError::BadRequest {
                message: format!("RADIUS/TLS client CA certificate is invalid: {error}"),
            })?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|error| QidError::BadRequest {
        message: format!("RADIUS/TLS client verifier is invalid: {error}"),
    })?;
    let mut server_config = builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, private_key)
        .map_err(|error| QidError::BadRequest {
            message: format!("RADIUS/TLS certificate chain is invalid: {error}"),
        })?;
    if config.profile == RadiusTlsProfile::RadiusV11 {
        server_config.alpn_protocols = vec![RADIUS_V11_ALPN.to_vec()];
    }
    // Require fresh certificate authentication for each TLS connection.
    server_config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server_config.send_tls13_tickets = 0;
    Ok(server_config)
}

#[cfg(feature = "radius-tls")]
fn parse_certificate_chain(
    certificate_der: &[u8],
) -> QidResult<Vec<rustls_pki_types::CertificateDer<'static>>> {
    if certificate_der.starts_with(b"-----BEGIN ") {
        let certs = rustls_pki_types::CertificateDer::pem_slice_iter(certificate_der)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| QidError::BadRequest {
                message: format!("RADIUS/TLS certificate PEM is invalid: {error}"),
            })?;
        if certs.is_empty() {
            return Err(QidError::BadRequest {
                message: "RADIUS/TLS certificate PEM does not contain a certificate".to_string(),
            });
        }
        Ok(certs)
    } else {
        Ok(vec![rustls_pki_types::CertificateDer::from(
            certificate_der.to_vec(),
        )])
    }
}

#[cfg(feature = "radius-tls")]
fn parse_private_key(
    private_key_der: &[u8],
) -> QidResult<rustls_pki_types::PrivateKeyDer<'static>> {
    if private_key_der.starts_with(b"-----BEGIN ") {
        match rustls_pki_types::PrivateKeyDer::from_pem_slice(private_key_der) {
            Ok(key) => Ok(key),
            Err(pki_pem::Error::NoItemsFound) => Err(QidError::BadRequest {
                message: "RADIUS/TLS private key PEM does not contain a private key".to_string(),
            }),
            Err(error) => Err(QidError::BadRequest {
                message: format!("RADIUS/TLS private key PEM is invalid: {error}"),
            }),
        }
    } else {
        rustls_pki_types::PrivateKeyDer::try_from(private_key_der.to_vec()).map_err(|error| {
            QidError::BadRequest {
                message: format!("RADIUS/TLS private key is invalid: {error}"),
            }
        })
    }
}

#[cfg(feature = "radius-tls")]
fn validate_radius_packet_length(packet: &[u8]) -> QidResult<()> {
    if !(RADIUS_HEADER_LEN..=RADIUS_MAX_PACKET_LEN).contains(&packet.len()) {
        return Err(QidError::BadRequest {
            message: "RADIUS packet length is outside the supported range".to_string(),
        });
    }
    let declared = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if declared != packet.len() {
        return Err(QidError::BadRequest {
            message: "RADIUS packet length does not match the encoded length".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "radius-tls")]
    #[tokio::test(start_paused = true)]
    async fn radius_tls_shutdown_closes_idle_and_flushes_only_started_requests() {
        let deadline = Duration::from_secs(10);
        let timeouts = StreamTimeouts {
            handshake: deadline,
            idle: deadline,
            frame: deadline,
            write: deadline,
        };
        let context = RadiusAccessRequestContext::Tls {
            peer_fingerprint: [0; 32],
        };
        let mut frame = vec![0; RADIUS_HEADER_LEN];
        frame[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
        let (running, stop) = tokio::sync::watch::channel(());
        let (_idle_client, idle) = tokio::io::duplex(RADIUS_HEADER_LEN);
        let (mut client, active) = tokio::io::duplex(2 * RADIUS_HEADER_LEN);
        client.write_all(&frame.repeat(2)).await.unwrap();
        let entered = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let handle = |_, packet| async {
            entered.notify_one();
            release.notified().await;
            Ok(Some(packet))
        };
        let idle = serve_radius_tls_stream(idle, context, timeouts, stop.clone(), &handle);
        let active = serve_radius_tls_stream(active, context, timeouts, stop, &handle);
        tokio::pin!(idle, active);
        tokio::select! {
            biased;
            _ = &mut idle => panic!("idle stream exited early"),
            _ = &mut active => panic!("active stream exited early"),
            _ = entered.notified() => {}
        }
        drop(running);
        timeout(Duration::from_secs(1), async {
            tokio::select! {
                biased;
                _ = &mut active => panic!("request cancelled"),
                result = idle => result.unwrap(),
            }
            release.notify_one();
            active.await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, frame);
        })
        .await
        .unwrap();
    }

    #[cfg(feature = "radius-tls")]
    #[tokio::test(start_paused = true)]
    async fn radius_tls_blocked_response_write_closes_stream() {
        let (mut client, server) = tokio::io::duplex(RADIUS_HEADER_LEN);
        let mut request = vec![0; RADIUS_HEADER_LEN];
        request[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
        client.write_all(&request).await.unwrap();

        let mut response = vec![0; RADIUS_HEADER_LEN + 1];
        response[2..4].copy_from_slice(&((RADIUS_HEADER_LEN + 1) as u16).to_be_bytes());
        let context = RadiusAccessRequestContext::Tls {
            peer_fingerprint: [0; 32],
        };
        let deadline = Duration::from_secs(1);
        let timeouts = StreamTimeouts {
            handshake: deadline,
            idle: 10 * deadline,
            frame: 10 * deadline,
            write: deadline,
        };
        let (_running, stop) = tokio::sync::watch::channel(());
        timeout(
            2 * deadline,
            serve_radius_tls_stream(server, context, timeouts, stop, &|_, _| async {
                Ok(Some(response.clone()))
            }),
        )
        .await
        .expect("a blocked write must not outlive its deadline")
        .expect("a write timeout must close the stream without an I/O error");

        let mut partial = Vec::new();
        client.read_to_end(&mut partial).await.unwrap();
        assert_eq!(partial, response[..RADIUS_HEADER_LEN]);
    }

    #[cfg(feature = "radius-tls")]
    async fn start_response_peer(
        response: Vec<u8>,
        keep_open: bool,
    ) -> (RadiusTlsConfig, tokio::task::JoinHandle<()>) {
        use std::net::Ipv4Addr;
        use tokio::net::TcpListener;

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
            .expect("generate test certificate");
        let cert_der = cert.cert.der().as_ref().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("configure test TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls_pki_types::CertificateDer::from(cert_der.clone())],
            rustls_pki_types::PrivatePkcs8KeyDer::from(key_der.clone()).into(),
        )
        .expect("configure test TLS certificate");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test TLS peer");
        let address = listener.local_addr().expect("test TLS peer address");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept test TLS client");
            let mut stream = TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp)
                .await
                .expect("complete test TLS handshake");
            let mut header = [0; 4];
            stream
                .read_exact(&mut header)
                .await
                .expect("read request header");
            let request_len = u16::from_be_bytes([header[2], header[3]]) as usize;
            let mut body = vec![0; request_len - header.len()];
            stream
                .read_exact(&mut body)
                .await
                .expect("read request body");
            stream.write_all(&response).await.expect("write response");
            if keep_open {
                std::future::pending::<()>().await;
            }
        });
        (
            RadiusTlsConfig {
                server_address: Ipv4Addr::LOCALHOST.to_string(),
                server_port: address.port(),
                certificate_der: cert_der,
                private_key_der: key_der,
                ca_certificate_der: Some(cert.cert.der().as_ref().to_vec()),
            },
            server,
        )
    }

    #[test]
    fn radius_tls_config_construct() {
        let config = RadiusTlsConfig {
            server_address: "127.0.0.1".to_string(),
            server_port: 2083,
            certificate_der: vec![0x00],
            private_key_der: vec![0x00],
            ca_certificate_der: None,
        };
        assert_eq!(config.server_port, 2083);
    }

    #[cfg(feature = "radius-tls")]
    #[tokio::test]
    async fn radius_tls_client_rejects_oversized_response_header_and_accepts_maximum_frame() {
        use crate::{
            RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RadiusAttribute, RadiusCode, RadiusPacket,
            encode_radius_packet, parse_radius_packet,
        };

        let request = encode_radius_packet(&RadiusPacket {
            code: RadiusCode::AccessRequest,
            identifier: 7,
            authenticator: [0x45; 16],
            attributes: Vec::new(),
        });
        let oversized = vec![RadiusCode::AccessReject.as_byte(), request[1], 0x10, 0x01];
        let (config, server) = start_response_peer(oversized, true).await;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            send_radius_over_tls(&config, &request),
        )
        .await;
        server.abort();
        assert!(matches!(
            result,
            Ok(Err(QidError::BadRequest { message }))
                if message.contains("response length is outside the supported range")
        ));
        let _ = server.await;

        const FULL_ATTRS: usize = 15;
        const TAIL_VALUE: usize = RADIUS_MAX_PACKET_LEN
            - RADIUS_HEADER_LEN
            - FULL_ATTRS * (RADIUS_MAX_ATTRIBUTE_VALUE_LEN + 2)
            - 2;
        let full_value = [0; RADIUS_MAX_ATTRIBUTE_VALUE_LEN];
        let tail_value = [0; TAIL_VALUE];
        let mut attributes = (0..FULL_ATTRS)
            .map(|_| RadiusAttribute {
                kind: 200,
                value: &full_value,
            })
            .collect::<Vec<_>>();
        attributes.push(RadiusAttribute {
            kind: 200,
            value: &tail_value,
        });
        let boundary = encode_radius_packet(&RadiusPacket {
            code: RadiusCode::AccessReject,
            identifier: request[1],
            authenticator: [0xa5; 16],
            attributes,
        });
        assert_eq!(boundary.len(), RADIUS_MAX_PACKET_LEN);
        assert!(parse_radius_packet(&boundary).is_ok());
        let (config, server) = start_response_peer(boundary.clone(), false).await;
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            send_radius_over_tls(&config, &request),
        )
        .await
        .expect("maximum-length response read must complete")
        .expect("maximum-length response framing must be accepted");
        assert_eq!(response, boundary);
        server.await.expect("test TLS peer task");
    }

    #[cfg(feature = "radius-tls")]
    #[test]
    fn radius_tls_packets_are_bounded_and_length_consistent() {
        let mut packet = vec![0; RADIUS_HEADER_LEN];
        packet[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
        assert!(validate_radius_packet_length(&packet).is_ok());

        packet.push(0);
        assert!(validate_radius_packet_length(&packet).is_err());

        let mut oversized = vec![0; RADIUS_MAX_PACKET_LEN + 1];
        oversized[2..4].copy_from_slice(&((RADIUS_MAX_PACKET_LEN + 1) as u16).to_be_bytes());
        assert!(validate_radius_packet_length(&oversized).is_err());
    }
}
