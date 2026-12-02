use std::{fmt::Display, fs, sync::Arc};

use der::{Decode, oid::AssociatedOid};
use qid_core::{
    config::{EapTlsClientRevocationMode, NetworkAaaProtocolConfig},
    error::{QidError, QidResult},
};
use rustls::{
    RootCertStore, ServerConfig,
    server::{ParsedCertificate, WebPkiClientVerifier},
    version::{TLS12, TLS13},
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, pem::PemObject,
};
use x509_ocsp::{BasicOcspResponse, OcspResponse, OcspResponseStatus};

use super::harden_eap_tls_config;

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
        // Rustls 0.23.46 attaches one configured response to the leaf only.
        let builder = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|e| invalid("protocol versions", e))?
            .with_client_cert_verifier(verifier);
        let server_result = match paths.server_ocsp_response {
            Some(path) => builder.with_single_cert_with_ocsp(certificates, key, read_ocsp(path)?),
            None => builder.with_single_cert(certificates, key),
        };
        let mut server = server_result.map_err(|e| invalid("server certificate/private key", e))?;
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

fn read_ocsp(path: &str) -> QidResult<Vec<u8>> {
    let bytes = fs::read(path).map_err(|e| invalid(path, e))?;
    let response = OcspResponse::from_der(&bytes).map_err(|e| invalid(path, e))?;
    let response_bytes = response
        .response_bytes
        .filter(|payload| {
            response.response_status == OcspResponseStatus::Successful
                && payload.response_type == BasicOcspResponse::OID
        })
        .ok_or_else(|| invalid(path, "expected a successful basic OCSP response"))?;
    // Validate syntax; rustls staples these bytes without checking authorization,
    // signature, freshness, or correspondence to the configured leaf.
    let basic = BasicOcspResponse::from_der(response_bytes.response.as_bytes())
        .map_err(|e| invalid(path, e))?;
    if basic.tbs_response_data.responses.is_empty() || basic.signature.is_empty() {
        return Err(invalid(
            path,
            "OCSP response lacks certificate status or signature",
        ));
    }
    Ok(bytes)
}

fn invalid(material: &str, reason: impl Display) -> QidError {
    QidError::Config {
        message: format!("{material}: {reason}"),
    }
}

#[cfg(test)]
mod tests;
