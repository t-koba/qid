//! Production Kerberos/SPNEGO acceptor core.
//!
//! This module validates an inbound Negotiate token against service keys from
//! the strict keytab parser and an explicitly supplied replay cache. It makes
//! no HTTP, mapping or configuration decisions: callers get an identity only
//! after cryptographic establishment and an explicit service/realm check.
//! Live-KDC interoperability remains the authority for ticket crypto and is
//! proven by the isolated MIT fixture, not by locally fabricated tickets.
//!
//! # Key lifetime and replay residual
//!
//! The strict parser holds file bytes and extracted keys in zeroizing buffers,
//! but krb5 1.0.0's `ServiceKey::new` and `Keytab::from_keys` copy those keys
//! into ordinary `Vec<u8>` storage with no wiping `Drop`. [`KerberosKeytab`]
//! keeps that storage private and exposes neither `Debug` nor `Clone`, which
//! prevents accidental disclosure through diagnostics or copies but cannot
//! wipe the bytes when the owner is dropped. Wiping them is not achievable
//! through the public krb5 1.0.0 API; it would require a maintained fork,
//! which the accepted scope and key-safety assessment decline. This is a
//! documented residual, not a claim of full key zeroization. Replay protection
//! is likewise only as durable as the caller-supplied `SharedCache`: a
//! process-local backend loses replay state on restart, while a shared durable
//! backend retains it for its configured TTL.

use crate::{
    KerberosReplayStore,
    kerberos_keytab::{KeytabError, load_keytab},
};
use krb5::{
    Keytab,
    acceptor::{AcceptOptions, EncType, ServiceKey},
    rcache::ReplayStore,
    spnego::SpnegoAcceptor,
};
use qid_core::cache::SharedCache;
use std::{fmt, io, ops::Deref, path::Path, sync::Arc};

/// The validated client and service names of an established Kerberos context.
///
/// Contains no key material: the acceptor's context, including its session and
/// base keys, is dropped before this value is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerberosIdentity {
    /// The ticket's client, `name@REALM`.
    pub client_principal: String,
    /// The ticket client's realm.
    pub client_realm: String,
    /// The ticket's service, `name@REALM`.
    pub service_principal: String,
}

/// Category-only acceptor failures. No variant carries key bytes or a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KerberosAcceptError {
    /// The keytab could not be opened or read.
    KeytabUnavailable,
    /// The keytab failed strict parsing.
    KeytabMalformed,
    /// A parsed key uses an encryption type the acceptor cannot use.
    UnsupportedKeyType,
    /// The token was empty or not a Negotiate token.
    TokenDecode,
    /// The token failed negotiation or Kerberos verification: replay,
    /// tampering, expiry and wrong-service tickets all land here.
    NegotiationFailed,
    /// An established context named a different service or realm.
    AuthorizationMismatch,
}

impl fmt::Display for KerberosAcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::KeytabUnavailable => "Kerberos acceptor keytab is unavailable",
            Self::KeytabMalformed => "Kerberos acceptor keytab is malformed",
            Self::UnsupportedKeyType => "Kerberos acceptor keytab has an unsupported key type",
            Self::TokenDecode => "Negotiate token could not be decoded",
            Self::NegotiationFailed => "Negotiate token failed Kerberos verification",
            Self::AuthorizationMismatch => {
                "established Kerberos context does not match the expected service or realm"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for KerberosAcceptError {}

/// The replay store is deliberately the caller's, never the environment's.
#[derive(Debug)]
struct QidReplay(KerberosReplayStore);

impl ReplayStore for QidReplay {
    fn insert(&self, tag: &[u8], now: i64, expires: i64) -> io::Result<bool> {
        self.0.insert(tag, now, expires)
    }
}

/// A strict-parsed service keytab owned by the acceptor.
///
/// The inner krb5 keytab has ordinary non-zeroizing key storage. This wrapper
/// implements neither `Debug` nor `Clone`; see the module docs for the exact
/// residual that this ownership boundary does not remove.
pub struct KerberosKeytab(Keytab);

impl Deref for KerberosKeytab {
    type Target = Keytab;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl KerberosKeytab {
    /// Load service keys through the strict parser, with path-free errors.
    pub fn load(path: &Path, max_bytes: u64) -> Result<Self, KerberosAcceptError> {
        let parsed = load_keytab(path, max_bytes).map_err(|error| match error {
            KeytabError::Unavailable => KerberosAcceptError::KeytabUnavailable,
            _ => KerberosAcceptError::KeytabMalformed,
        })?;
        let keys = parsed
            .keys()
            .iter()
            .map(|key| {
                let enctype = EncType::from_i32(key.enctype.rfc_number())
                    .ok_or(KerberosAcceptError::UnsupportedKeyType)?;
                Ok(ServiceKey::new(
                    key.principal.clone(),
                    key.realm.clone(),
                    key.kvno,
                    enctype,
                    key.key().to_vec(),
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(Keytab::from_keys(keys)))
    }
}

/// An established identity and the opaque final SPNEGO reply, when present.
///
/// The reply is the AP-REP the initiator needs to verify mutual completion.
/// Neither field carries key material, and its `Debug` reports only the reply
/// length so a token cannot be disclosed through diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct AcceptedNegotiate {
    /// The validated client and service names.
    pub identity: KerberosIdentity,
    /// The final Negotiate token, if the exchange produced one.
    pub reply: Option<Vec<u8>>,
}

impl fmt::Debug for AcceptedNegotiate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedNegotiate")
            .field("identity", &self.identity)
            .field("reply_len", &self.reply.as_ref().map(Vec::len))
            .finish()
    }
}

fn authorize_context(
    service_principal: &str,
    client_realm: &str,
    expected_service_principal: &str,
    expected_realm: &str,
) -> Result<(), KerberosAcceptError> {
    if service_principal == expected_service_principal && client_realm == expected_realm {
        Ok(())
    } else {
        Err(KerberosAcceptError::AuthorizationMismatch)
    }
}

/// Wire the acceptor's replay protection to the caller's cache.
///
/// Clock skew stays at the krb5 default; shortening it is per-request policy.
/// The environment's replay store is never selected.
pub fn build_accept_options(replay_cache: Arc<dyn SharedCache>) -> AcceptOptions {
    let mut options = AcceptOptions::default();
    options.channel_bindings = None;
    options.replay_cache = Some(Arc::new(QidReplay(KerberosReplayStore::new(replay_cache))));
    options
}

/// The one production validation sequence, reusable with explicit options.
///
/// One step is deliberate: multi-leg SPNEGO is unsupported and fails closed.
pub fn accept_with_options(
    keytab: &KerberosKeytab,
    expected_service_principal: &str,
    expected_realm: &str,
    options: AcceptOptions,
    token: &[u8],
) -> Result<AcceptedNegotiate, KerberosAcceptError> {
    if token.is_empty() {
        return Err(KerberosAcceptError::TokenDecode);
    }
    let mut acceptor = SpnegoAcceptor::with_options(keytab, options);
    let reply = acceptor
        .step(token)
        .map_err(|_| KerberosAcceptError::NegotiationFailed)?;
    // A multi-leg token is not an identity: fail closed until negotiation is
    // complete and a context actually exists.
    if !acceptor.is_established() || acceptor.context().is_none() {
        return Err(KerberosAcceptError::NegotiationFailed);
    }
    let context = acceptor
        .into_context()
        .ok_or(KerberosAcceptError::NegotiationFailed)?;
    authorize_context(
        &context.service_principal,
        &context.client_realm,
        expected_service_principal,
        expected_realm,
    )?;
    Ok(AcceptedNegotiate {
        identity: KerberosIdentity {
            client_principal: context.client_principal,
            client_realm: context.client_realm,
            service_principal: context.service_principal,
        },
        reply,
    })
}

/// Cryptographically validate one Negotiate token and return identity and reply.
///
/// `replay_cache` must be atomic and shared by every acceptor for the service;
/// its durability is whatever the backend provides. This core stays
/// independent of HTTP: callers decide how to deliver the mutual-auth reply.
pub fn accept_negotiate_token(
    keytab_path: &Path,
    keytab_max_bytes: u64,
    expected_service_principal: &str,
    expected_realm: &str,
    replay_cache: Arc<dyn SharedCache>,
    token: &[u8],
) -> Result<AcceptedNegotiate, KerberosAcceptError> {
    let keytab = KerberosKeytab::load(keytab_path, keytab_max_bytes)?;
    let options = build_accept_options(replay_cache);
    accept_with_options(
        &keytab,
        expected_service_principal,
        expected_realm,
        options,
        token,
    )
}

#[cfg(test)]
#[path = "kerberos_acceptor/tests.rs"]
mod tests;
