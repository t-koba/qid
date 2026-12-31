use super::NativeTlsPeer;
use anyhow::{Context, bail};
use axum::{Router, http::Request};
use axum_server::{accept::Accept, tls_rustls::RustlsAcceptor};
use qid_core::{config::TlsConfig, util::base64_url_encode};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
    pem::{self, PemObject},
};
use sha2::{Digest, Sha256};
use std::{future::Future, io, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_rustls::server::TlsStream;
use tower::Service;
use tracing::info;

pub(super) async fn serve_https(
    config: &TlsConfig,
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let tls_config = load_rustls_config(config).context("failed to load TLS configuration")?;
    let acceptor = NativeMtlsAcceptor::new(RustlsAcceptor::new(tls_config));
    let std_listener = listener.into_std().context("failed to convert listener")?;
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        info!(target: "qidd", "initiating graceful shutdown (TLS)");
        shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
    });
    info!(target: "qidd", tls = true, "listening with TLS");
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

#[derive(Clone, Debug)]
pub struct NativeMtlsAcceptor<A = axum_server::accept::DefaultAcceptor> {
    inner: RustlsAcceptor<A>,
}

impl NativeMtlsAcceptor {
    pub fn new(inner: RustlsAcceptor) -> Self {
        Self { inner }
    }
}

impl<I, S, A> Accept<I, S> for NativeMtlsAcceptor<A>
where
    A: Accept<I, S> + Clone + Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send,
    A::Service: Send,
    A::Future: Send,
    I: Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<A::Stream>;
    type Service = NativeTlsPeerService<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (tls_stream, service) = inner.accept(stream, service).await?;
            let peer = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .map(|certificate| NativeTlsPeer {
                    leaf_x5t_s256: base64_url_encode(&Sha256::digest(certificate.as_ref())),
                });
            Ok((
                tls_stream,
                NativeTlsPeerService {
                    inner: service,
                    peer,
                },
            ))
        })
    }
}

#[derive(Clone, Debug)]
pub struct NativeTlsPeerService<S> {
    inner: S,
    peer: Option<NativeTlsPeer>,
}

impl<S, B> Service<Request<B>> for NativeTlsPeerService<S>
where
    S: Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        if let Some(peer) = &self.peer {
            request.extensions_mut().insert(peer.clone());
        }
        self.inner.call(request)
    }
}

pub fn load_rustls_config(
    config: &TlsConfig,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    let certificates = read_certificates(&config.cert, "server certificate")?;
    let private_key = read_private_key(&config.key)?;

    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("failed to select safe TLS protocol versions")?;
    let builder = if let Some(client_ca) = &config.client_ca {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in read_certificates(client_ca, "client CA certificate")? {
            roots
                .add(certificate)
                .context("client CA certificate is not a valid trust anchor")?;
        }
        if roots.is_empty() {
            bail!("client CA bundle contains no trust anchors");
        }
        let mut verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        );
        if !config.client_crls.is_empty() {
            let mut crls = Vec::new();
            for path in &config.client_crls {
                crls.extend(read_crls(path)?);
            }
            qid_network::tls_crl::validate_client_crl_set(&crls)
                .context("ambiguous client CRL set")?;
            verifier = verifier.with_crls(crls).enforce_revocation_expiration();
        }
        builder.with_client_cert_verifier(
            verifier
                .allow_unauthenticated()
                .build()
                .context("failed to build client certificate path verifier")?,
        )
    } else {
        builder.with_no_client_auth()
    };

    let mut server_config = if !config.ocsp_responses.is_empty() {
        if config.ocsp_responses.len() > certificates.len() {
            bail!(
                "OCSP response list has {} entries but certificate chain has {} certificates",
                config.ocsp_responses.len(),
                certificates.len()
            );
        }
        if config.ocsp_responses.iter().skip(1).any(Option::is_some) {
            bail!(
                "Multiple OCSP responses or a non-leaf OCSP response require RFC 6961 \
                 multi-stapling, which is not available with upstream rustls"
            );
        }
        let path = config.ocsp_responses[0]
            .as_deref()
            .context("OCSP response list must contain a leaf response")?;
        let leaf_response =
            std::fs::read(path).with_context(|| format!("failed to read OCSP response {path}"))?;
        if leaf_response.is_empty() {
            bail!("OCSP response must not be empty: {path}");
        }
        builder.with_single_cert_with_ocsp(certificates, private_key, leaf_response)
    } else {
        builder.with_single_cert(certificates, private_key)
    }
    .context("server certificate chain or private key is invalid")?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        Arc::new(server_config),
    ))
}

fn read_certificates(path: &str, label: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let bytes = std::fs::read(path).with_context(|| format!("failed to read {label} {path}"))?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse {label} PEM {path}"))?;
    if certificates.is_empty() {
        bail!("{label} PEM contains no certificates: {path}");
    }
    Ok(certificates)
}

fn read_private_key(path: &str) -> anyhow::Result<PrivateKeyDer<'static>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read server private key {path}"))?;
    match PrivateKeyDer::from_pem_slice(&bytes) {
        Ok(key) => Ok(key),
        Err(pem::Error::NoItemsFound) => bail!("server private key PEM contains no key: {path}"),
        Err(error) => {
            Err(error).with_context(|| format!("failed to parse server private key PEM {path}"))
        }
    }
}

fn read_crls(path: &str) -> anyhow::Result<Vec<CertificateRevocationListDer<'static>>> {
    let bytes = std::fs::read(path).with_context(|| format!("failed to read client CRL {path}"))?;
    if bytes.starts_with(b"-----BEGIN ") {
        let crls = CertificateRevocationListDer::pem_slice_iter(&bytes)
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse client CRL PEM {path}"))?;
        if crls.is_empty() {
            bail!("client CRL PEM contains no CRLs: {path}");
        }
        Ok(crls)
    } else if bytes.is_empty() {
        bail!("client CRL must not be empty: {path}");
    } else {
        Ok(vec![CertificateRevocationListDer::from(bytes)])
    }
}

#[cfg(test)]
#[path = "rustls_backend/tests.rs"]
mod tests;
