use anyhow::{Context, bail};
use axum::Router;
use axum_server::accept::Accept;
use p256::{SecretKey, ecdsa::SigningKey, pkcs8::DecodePrivateKey};
use qid_core::config::TlsConfig;
use qid_tls::tls12::{
    ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, OcspResponse, RecordProtector,
    ServerHandshake, ServerHandshakeConfig, ServerHandshakeState, Tls12Error,
};
use rand::{RngCore, rngs::OsRng};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
};
use tracing::info;

// RFC 5246 §6.2.1 and §6.2.3.3: a fragment is at most 2^14 bytes and a
// protected record body at most 2^14 + 2048 bytes. These are protocol limits,
// not deployment policy.
const HEADER_LEN: usize = 5;
const MAX_FRAGMENT: usize = 1 << 14;
const MAX_CIPHERTEXT: usize = MAX_FRAGMENT + 2048;
// Bound one poll_write's pending protected records; callers can write again.
const MAX_PENDING_OUTBOUND: usize = MAX_FRAGMENT * 8;
// A protected record adds a header, an explicit AES-GCM nonce and an AEAD tag
// to its plaintext fragment. Used to check the pending bound before protecting,
// since protection burns the write sequence number.
const RECORD_OVERHEAD: usize = HEADER_LEN + 8 + 16;
const READ_CHUNK: usize = 8192;

/// The daemon calls the guard before reading configuration. Configuration
/// validation, including unsupported client-certificate policy, happens in
/// `serve_https` where the `TlsConfig` is available.
pub(super) fn startup_guard() -> anyhow::Result<()> {
    Ok(())
}

pub(super) async fn serve_https(
    config: &TlsConfig,
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let config = Arc::new(load_server_config(config).context("failed to load TLS configuration")?);
    let acceptor = QidAcceptor::new(config);
    let std_listener = listener.into_std().context("failed to convert listener")?;
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        info!(target: "qidd", "initiating graceful shutdown (TLS)");
        shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
    });
    info!(target: "qidd", tls = true, backend = "qid-tls12", "listening with TLS");
    axum_server::from_tcp(std_listener)
        .acceptor(acceptor)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .map_err(|e| qid_core::error::QidError::Internal {
            message: format!("server error: {e}"),
        })?;
    Ok(())
}

struct ServerConfig {
    certificates: Vec<Vec<u8>>,
    ocsp_responses: Vec<Option<Vec<u8>>>,
    signing_key: SigningKey,
}

fn load_server_config(config: &TlsConfig) -> anyhow::Result<ServerConfig> {
    if config.client_ca.is_some() {
        bail!(
            "tls-qid TLS 1.2 backend does not request or authenticate client certificates: client_ca is unsupported"
        );
    }
    if !config.client_crls.is_empty() {
        bail!(
            "tls-qid TLS 1.2 backend does not request or authenticate client certificates: client_crls is unsupported"
        );
    }
    let certificates = read_certificates(&config.cert)?;
    let signing_key = read_signing_key(&config.key)?;
    let ocsp_responses = read_ocsp_responses(&config.ocsp_responses, certificates.len())?;
    Ok(ServerConfig {
        certificates,
        ocsp_responses,
        signing_key,
    })
}

fn read_certificates(path: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read server certificate {path}"))?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse server certificate PEM {path}"))?;
    if certificates.is_empty() {
        bail!("server certificate PEM contains no certificates: {path}");
    }
    Ok(certificates
        .into_iter()
        .map(|der| der.as_ref().to_vec())
        .collect())
}

fn read_signing_key(path: &str) -> anyhow::Result<SigningKey> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read server key {path}"))?;
    let secret = SecretKey::from_pkcs8_pem(&pem)
        .with_context(|| format!("server key {path} is not a PKCS8 EC private key"))?;
    Ok(SigningKey::from(secret))
}

fn read_ocsp_responses(
    entries: &[Option<String>],
    chain_len: usize,
) -> anyhow::Result<Vec<Option<Vec<u8>>>> {
    if entries.len() > chain_len {
        bail!(
            "OCSP response list has {} entries but certificate chain has {chain_len} certificates",
            entries.len()
        );
    }
    entries
        .iter()
        .map(|entry| match entry {
            None => Ok(None),
            Some(path) => {
                let der = std::fs::read(path)
                    .with_context(|| format!("failed to read OCSP response {path}"))?;
                if der.is_empty() {
                    bail!("OCSP response must not be empty: {path}");
                }
                Ok(Some(der))
            }
        })
        .collect()
}

/// Draw an ECDHE scalar from the OS RNG. A 32-byte draw that is not a valid
/// scalar (an astronomically rare event for P-256) is simply drawn again.
fn fresh_ecdhe_secret() -> SecretKey {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    loop {
        OsRng.fill_bytes(&mut *bytes);
        if let Ok(secret) = SecretKey::from_slice(&*bytes) {
            return secret;
        }
    }
}

#[derive(Clone)]
struct QidAcceptor {
    config: Arc<ServerConfig>,
}

impl QidAcceptor {
    fn new(config: Arc<ServerConfig>) -> Self {
        Self { config }
    }
}

impl<I, S> Accept<I, S> for QidAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = QidTlsStream<I>;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, mut stream: I, service: S) -> Self::Future {
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            let (protector, pending) = server_handshake(&mut stream, &config).await?;
            Ok((QidTlsStream::new(stream, protector, pending), service))
        })
    }
}

/// Perform one qid-tls TLS 1.2 handshake, feeding the byte-in/byte-out driver
/// exactly one record at a time. This keeps any application records coalesced
/// after the client Finished out of the driver, which intentionally discards
/// bytes left over once it completes.
async fn server_handshake<S>(
    io: &mut S,
    config: &ServerConfig,
) -> io::Result<(RecordProtector, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ecdhe_secret = fresh_ecdhe_secret();
    let mut server_random = [0u8; 32];
    OsRng.fill_bytes(&mut server_random);
    let certificates: Vec<&[u8]> = config.certificates.iter().map(Vec::as_slice).collect();
    let ocsp_responses: Vec<OcspResponse<'_>> = config
        .ocsp_responses
        .iter()
        .map(|entry| match entry {
            Some(der) => OcspResponse::Der(der),
            None => OcspResponse::Missing,
        })
        .collect();
    let mut handshake = ServerHandshake::new(ServerHandshakeConfig {
        certificates: &certificates,
        ocsp_responses: &ocsp_responses,
        signing_key: &config.signing_key,
        ecdhe_secret: &ecdhe_secret,
        server_random,
    });

    let mut buffer = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    while *handshake.state() != ServerHandshakeState::Complete {
        while let Some(len) = record_len(&buffer)? {
            let record = buffer[..len].to_vec();
            buffer.drain(..len);
            let output = handshake.push(&record).map_err(protocol_failure)?;
            if !output.is_empty() {
                io.write_all(&output).await?;
            }
        }
        if *handshake.state() == ServerHandshakeState::Complete {
            break;
        }
        let count = io.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS 1.2 handshake closed before completion",
            ));
        }
        buffer.extend_from_slice(&chunk[..count]);
    }
    io.flush().await?;
    let protector = handshake
        .into_record_protector()
        .map_err(protocol_failure)?;
    Ok((protector, buffer))
}

/// A protected TLS 1.2 application-data stream over an accepted socket.
struct QidTlsStream<S> {
    io: S,
    protector: RecordProtector,
    read_buffer: Vec<u8>,
    plaintext: Vec<u8>,
    plaintext_at: usize,
    outbound: Vec<u8>,
    outbound_at: usize,
    eof: bool,
    close_notify_sent: bool,
}

impl<S> QidTlsStream<S> {
    fn new(io: S, protector: RecordProtector, pending: Vec<u8>) -> Self {
        Self {
            io,
            protector,
            read_buffer: pending,
            plaintext: Vec::new(),
            plaintext_at: 0,
            outbound: Vec::new(),
            outbound_at: 0,
            eof: false,
            close_notify_sent: false,
        }
    }
}

/// Length of one complete TLS record, or `None` when more bytes are needed.
/// Only header validity and the protocol length bound are checked here: the
/// protector authenticates protected records, and the handshake driver
/// validates plaintext handshake records.
fn record_len(buffer: &[u8]) -> io::Result<Option<usize>> {
    if buffer.len() < HEADER_LEN {
        return Ok(None);
    }
    if !matches!(
        buffer[0],
        CHANGE_CIPHER_SPEC | ALERT | HANDSHAKE | APPLICATION_DATA
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS record content type",
        ));
    }
    let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
    if length == 0 || length > MAX_CIPHERTEXT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS record length",
        ));
    }
    Ok((buffer.len() >= HEADER_LEN + length).then_some(HEADER_LEN + length))
}

fn protocol_failure(error: Tls12Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("TLS 1.2 protocol failure: {error}"),
    )
}

impl<S> QidTlsStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn flush_pending(&mut self, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.outbound_at < self.outbound.len() {
            match Pin::new(&mut self.io).poll_write(context, &self.outbound[self.outbound_at..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS transport accepted no record bytes",
                    )));
                }
                Poll::Ready(Ok(count)) => self.outbound_at += count,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        self.outbound.clear();
        self.outbound_at = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for QidTlsStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if this.plaintext_at < this.plaintext.len() {
                let count = output
                    .remaining()
                    .min(this.plaintext.len() - this.plaintext_at);
                let end = this.plaintext_at + count;
                output.put_slice(&this.plaintext[this.plaintext_at..end]);
                this.plaintext_at = end;
                if this.plaintext_at == this.plaintext.len() {
                    this.plaintext.clear();
                    this.plaintext_at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let len = match record_len(&this.read_buffer) {
                Ok(Some(len)) => len,
                Ok(None) => {
                    let mut incoming = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut this.io).poll_read(context, &mut incoming) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) if incoming.filled().is_empty() => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(())) => {
                            this.read_buffer.extend_from_slice(incoming.filled());
                            continue;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    }
                }
                Err(error) => return Poll::Ready(Err(error)),
            };
            let record = this.read_buffer[..len].to_vec();
            this.read_buffer.drain(..len);
            let (content_type, plaintext) = match this.protector.open(&record) {
                Ok(result) => result,
                Err(error) => return Poll::Ready(Err(protocol_failure(error))),
            };
            match content_type {
                APPLICATION_DATA => {
                    if !plaintext.is_empty() {
                        this.plaintext = plaintext;
                        this.plaintext_at = 0;
                    }
                }
                ALERT if plaintext.first() == Some(&1) && plaintext.get(1) == Some(&0) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                ALERT => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "TLS alert received after handshake",
                    )));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected TLS record type after handshake",
                    )));
                }
            }
        }
    }
}

impl<S> AsyncWrite for QidTlsStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.close_notify_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection is closing",
            )));
        }
        match this.flush_pending(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let mut written = 0;
        for fragment in data.chunks(MAX_FRAGMENT) {
            if this.outbound.len() + fragment.len() + RECORD_OVERHEAD > MAX_PENDING_OUTBOUND {
                break;
            }
            let record = match this.protector.protect(APPLICATION_DATA, fragment) {
                Ok(record) => record,
                Err(error) => return Poll::Ready(Err(protocol_failure(error))),
            };
            this.outbound.extend_from_slice(&record);
            written += fragment.len();
        }
        if written == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS application record exceeds the pending write bound",
            )));
        }
        // The accepted bytes already belong to `outbound`. Returning Pending
        // here would make callers retry the same slice and protect it again
        // with fresh sequence numbers; the waker is registered by the inner
        // poll_write, and a later poll_write/poll_flush drains `outbound`.
        match this.flush_pending(context) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(context),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.close_notify_sent {
            let alert = match this.protector.protect(ALERT, &[1, 0]) {
                Ok(alert) => alert,
                Err(error) => return Poll::Ready(Err(protocol_failure(error))),
            };
            this.outbound.extend_from_slice(&alert);
            this.close_notify_sent = true;
        }
        match this.flush_pending(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(context),
            other => other,
        }
    }
}

#[cfg(test)]
#[path = "qid_backend/tests.rs"]
mod tests;
