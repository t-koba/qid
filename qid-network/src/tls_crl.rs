//! Fail-closed CRL-set validation shared by TLS client-authentication loaders.

use std::collections::HashSet;

use rustls_pki_types::CertificateRevocationListDer;
use thiserror::Error;
use x509_parser::parse_x509_crl;

/// A CRL set cannot be safely consumed by rustls-webpki in its configured order.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClientCrlSetError {
    #[error("client CRL is not a complete DER CRL")]
    InvalidDer,
    #[error(
        "multiple client CRLs have the same issuer; configure one current CRL per issuer and replace it atomically"
    )]
    DuplicateIssuer,
}

/// Reject duplicate CRL issuers before rustls-webpki's first-applicable selection.
///
/// rustls-webpki 0.103 selects the first CRL whose issuer and distribution-point scope match a
/// certificate. Since a certificate may match more than one distribution point for the same
/// issuer, this conservative check rejects every repeated issuer name rather than letting file
/// order choose the revocation list. Distinct issuer CRLs remain supported. This only extracts
/// issuer names; rustls-webpki remains responsible for signature, scope, status, and expiry checks.
pub fn validate_client_crl_set(
    crls: &[CertificateRevocationListDer<'_>],
) -> Result<(), ClientCrlSetError> {
    let mut issuers = HashSet::with_capacity(crls.len());
    for crl in crls {
        let (remaining, parsed) =
            parse_x509_crl(crl.as_ref()).map_err(|_| ClientCrlSetError::InvalidDer)?;
        if !remaining.is_empty() {
            return Err(ClientCrlSetError::InvalidDer);
        }
        if !issuers.insert(parsed.issuer().as_raw().to_vec()) {
            return Err(ClientCrlSetError::DuplicateIssuer);
        }
    }
    Ok(())
}
