use std::{
    fmt::Display,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use qid_core::{
    config::{EapTlsClientRevocationMode, NetworkAaaProtocolConfig},
    error::{QidError, QidResult},
};
use rustls::{
    RootCertStore, ServerConfig,
    server::{ClientHello, ParsedCertificate, ResolvesServerCert, WebPkiClientVerifier},
    sign::CertifiedKey,
    version::{TLS12, TLS13},
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, pem::PemObject,
};

use super::harden_eap_tls_config;

mod ocsp;

/// Build the realm's EAP-TLS configuration; do not consult RadSec or HTTPS trust.
/// Returns `None` when EAP-TLS is disabled. This does not start a listener.
pub fn load_eap_tls_server_config(
    config: &NetworkAaaProtocolConfig,
    realm: &str,
) -> QidResult<Option<ServerConfig>> {
    let Some(paths) = config.eap_tls_material(realm)? else {
        return Ok(None);
    };
    let build = || -> QidResult<ServerConfig> {
        let certificates = read_pem::<CertificateDer<'static>>(paths.certificate)?;
        for cert in &certificates {
            ParsedCertificate::try_from(cert).map_err(|e| invalid(paths.certificate, e))?;
        }
        let mut keys = read_pem::<PrivateKeyDer<'static>>(paths.private_key)?;
        if keys.len() != 1 {
            return Err(invalid(
                paths.private_key,
                "expected exactly one private key",
            ));
        }
        let key = keys.remove(0);
        let mut roots = RootCertStore::empty();
        for cert in read_pem::<CertificateDer<'static>>(paths.client_ca)? {
            roots.add(cert).map_err(|e| invalid(paths.client_ca, e))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = match paths.client_revocation_mode {
            EapTlsClientRevocationMode::RequireCrl => {
                let mut crls = Vec::new();
                for path in paths.client_crls {
                    let bytes = fs::read(path).map_err(|e| invalid(path, e))?;
                    if bytes.trim_ascii_start().starts_with(b"-----BEGIN ") {
                        crls.extend(nonempty_pem(
                            CertificateRevocationListDer::pem_slice_iter(&bytes),
                            path,
                        )?);
                    } else {
                        // The verifier parses the DER (and rejects empty or unsupported CRLs).
                        crls.push(CertificateRevocationListDer::from(bytes));
                    }
                }
                crate::tls_crl::validate_client_crl_set(&crls)
                    .map_err(|error| invalid("client CRL set", error))?;
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .with_crls(crls)
                    .enforce_revocation_expiration()
                    .build()
            }
            EapTlsClientRevocationMode::Disabled => {
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
            }
        }
        .map_err(|e| invalid("client CA/revocation policy", e))?;
        let staple = paths
            .server_ocsp_response
            .map(|path| {
                ocsp::read(
                    path,
                    &certificates,
                    config.eap_tls_server_ocsp_freshness,
                    &provider.signature_verification_algorithms,
                )
            })
            .transpose()?;
        // Rustls 0.23.46 attaches one configured response to the leaf only.
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|e| invalid("protocol versions", e))?
            .with_client_cert_verifier(verifier);
        let mut server = match staple {
            Some(staple) => {
                let mut certified_key = CertifiedKey::from_der(certificates, key, &provider)
                    .map_err(|e| invalid("server certificate/private key", e))?;
                tracing::info!(
                    ocsp_next_update_unix_seconds = staple.next_update.as_secs(),
                    "Loaded validated EAP-TLS server OCSP staple"
                );
                certified_key.ocsp = Some(staple.response);
                builder.with_cert_resolver(Arc::new(ExpiringOcspResolver {
                    certified_key: Arc::new(certified_key),
                    next_update: staple.next_update,
                    expires_at: staple.expires_at,
                    expired: AtomicBool::new(false),
                    clock_error_logged: AtomicBool::new(false),
                }))
            }
            None => builder
                .with_single_cert(certificates, key)
                .map_err(|e| invalid("server certificate/private key", e))?,
        };
        harden_eap_tls_config(&mut server);
        Ok(server)
    };
    build().map(Some).map_err(|error| QidError::Config {
        message: format!("realm {realm} EAP-TLS: {error}"),
    })
}

fn read_pem<T: PemObject>(path: &str) -> QidResult<Vec<T>> {
    nonempty_pem(T::pem_file_iter(path).map_err(|e| invalid(path, e))?, path)
}

fn nonempty_pem<T>(
    items: impl Iterator<Item = Result<T, rustls_pki_types::pem::Error>>,
    path: &str,
) -> QidResult<Vec<T>> {
    let items = items
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(path, e))?;
    if items.is_empty() {
        return Err(invalid(path, "no matching PEM entries"));
    }
    Ok(items)
}

#[derive(Debug)]
struct ExpiringOcspResolver {
    certified_key: Arc<CertifiedKey>,
    next_update: Duration,
    expires_at: std::time::Instant,
    expired: AtomicBool,
    clock_error_logged: AtomicBool,
}

impl ExpiringOcspResolver {
    fn resolve_at(
        &self,
        now: Option<Duration>,
        monotonic_now: std::time::Instant,
    ) -> Option<Arc<CertifiedKey>> {
        if self.expired.load(Ordering::Acquire) {
            return None;
        }
        match now {
            Some(now) if now < self.next_update && monotonic_now < self.expires_at => {
                Some(self.certified_key.clone())
            }
            Some(_) => {
                if !self.expired.swap(true, Ordering::AcqRel) {
                    tracing::error!(
                        ocsp_next_update_unix_seconds = self.next_update.as_secs(),
                        "EAP-TLS server OCSP staple expired; refusing new handshakes"
                    );
                }
                None
            }
            None => {
                if !self.clock_error_logged.swap(true, Ordering::Relaxed) {
                    tracing::error!(
                        ocsp_next_update_unix_seconds = self.next_update.as_secs(),
                        "System time is unavailable; refusing new EAP-TLS handshakes"
                    );
                }
                None
            }
        }
    }
}

impl ResolvesServerCert for ExpiringOcspResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
        self.resolve_at(now, std::time::Instant::now())
    }
}

fn invalid(material: &str, reason: impl Display) -> QidError {
    QidError::Config {
        message: format!("{material}: {reason}"),
    }
}

#[cfg(test)]
mod tests;
