//! Background workers for qid asynchronous operations.
#![forbid(unsafe_code)]

pub mod audit;
mod audit_signing;
pub mod delivery;
pub mod key_rotation;
pub mod notification;
pub mod outbound;
pub mod smtp;
pub mod sync;
#[cfg(test)]
mod sync_audit_test;
#[cfg(test)]
mod test_support;

pub use audit::*;
pub use audit_signing::{
    AuditManifestSigner, connect_audit_manifest_signer, parse_pinned_audit_jwk,
    verify_audit_manifest_signature,
};
pub use delivery::*;
pub use key_rotation::*;
pub use notification::*;
#[cfg(feature = "smtp-transport")]
pub use smtp::SmtpTransport;
pub use smtp::{SmtpEndpoint, SmtpTlsMode, is_smtp_provider, parse_smtp_endpoint};
pub use sync::*;

pub(crate) use qid_core::util::sha256_hex as hex_sha256;

#[cfg(test)]
mod tests;
