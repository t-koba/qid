//! Async network-AAA server runtime.
//!
//! Provides Tokio-based UDP and TCP listeners for RADIUS and TACACS+
//! respectively. The runtime reuses the wire-format helpers in
//! `qid_network` for parsing and constructing protocol messages; it
//! is intentionally a thin shim so adapters can plug in custom
//! authentication backends without depending on the protocol crates.
//!
//! ## RADIUS server components
//!
//! * **Authentication** — `run_radius_server` listens for Access-Request
//!   packets and responds with Access-Accept/Reject.
//! * **Accounting** — `run_radius_accounting_server` listens for
//!   Accounting-Request (code 4) packets and responds with
//!   Accounting-Response (code 5) after validation and a successful accounting flush.
//!   RADIUS and TACACS+ share a bounded async stdout queue and one writer.
//!   Overload, write failure or per-record timeout prevents success; there is
//!   no persistence beyond the stdout line.
//! * **CoA** — `run_radius_coa_server` listens for CoA-Request / Disconnect-
//!   Request (RFC 5176), validates authenticators, and returns NAKs with
//!   Error-Cause 406 because qid has no session-action handler.

use qid_core::{
    config::RadiusUdpDuplicateCacheConfig,
    error::{QidError, QidResult},
};
use std::{io::Write, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::{
    EapCode, EapFrame, RADIUS_HEADER_LEN, RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RADIUS_MAX_PACKET_LEN,
    RadiusAttribute, RadiusCode, RadiusPacket, encode_radius_packet, parse_eap_frame,
    parse_radius_packet_with_wire, radius_authenticator, radius_message_authenticator,
    radius_udp::{DATAGRAM_BUFFER_LEN, DuplicateRequestKey, RadiusUdpDuplicateCache},
    radius_v11::{RadiusV11Packet, encode_radius_v11_packet},
};
use qid_core::util::constant_time_eq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadiusAccessDecision {
    Accept {
        reply_message: String,
        session_timeout_seconds: Option<u32>,
    },
    Reject {
        reply_message: String,
    },
    /// Attributes in wire order as (type, value) pairs, with EAP fragments consecutive.
    Challenge {
        attributes: Vec<(u8, Vec<u8>)>,
    },
}

/// Transport context for a RADIUS Access-Request, separate from any user identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RadiusAccessRequestContext {
    /// Observed UDP source address and port, not an authenticated NAS identity.
    Udp(SocketAddr),
    /// SHA-256 of the authenticated and permitted RadSec client's DER leaf.
    Tls { peer_fingerprint: [u8; 32] },
}

/// A parsed request exposed to policy only after its transport's authentication gate.
#[derive(Clone, Copy)]
pub enum RadiusAccessRequest<'a> {
    Legacy(&'a RadiusPacket<'a>),
    V11(&'a RadiusV11Packet<'a>),
}

impl<'a> RadiusAccessRequest<'a> {
    pub fn attributes(self) -> &'a [RadiusAttribute<'a>] {
        match self {
            Self::Legacy(packet) => &packet.attributes,
            Self::V11(packet) => &packet.attributes,
        }
    }
}

type RadiusAccessFuture<'a> = Pin<Box<dyn Future<Output = RadiusAccessDecision> + Send + 'a>>;
type RadiusAccessCallback<'a> = dyn for<'r> Fn(
        RadiusAccessRequestContext,
        &'r str,
        RadiusAccessRequest<'r>,
    ) -> RadiusAccessFuture<'r>
    + Send
    + Sync
    + 'a;

/// Authorizes an Access-Request using its transport context, user name, and parsed request.
/// For EAP requests, `user_name` may be empty or unauthenticated peer identity;
/// authorization must rely on the authenticated method result instead.
pub type RadiusAccessAuthorizer = Arc<RadiusAccessCallback<'static>>;

mod access;
mod accounting;
mod coa;
mod eap;
mod encoding;
mod runtime;

pub use crate::attrs;
pub use access::*;
pub use accounting::*;
pub use coa::*;
pub use eap::*;
pub use encoding::*;
pub use runtime::*;

#[cfg(test)]
#[path = "server/tests/mod.rs"]
mod tests;
