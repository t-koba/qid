#![cfg(feature = "radius-tls")]

#[path = "eap_tls_session/radius/mod.rs"]
mod radius;

use std::error::Error;

use std::io::{Read, Write};

use std::sync::Arc;

use qid_core::error::QidError;

use qid_network::eap_tls::{
    EapTlsConversation, EapTlsFatal, EapTlsHandshakeStep, EapTlsPacket, EapTlsProgress,
    EapTlsReassembler, EapTlsReassembly, EapTlsServerSession, fragment_message,
};

use qid_network::{EapCode, EapFrame, EapMethod};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};

use rustls::client::TicketRequest;

use rustls::crypto::aws_lc_rs::{Ticketer, default_provider};

use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};

use rustls::server::WebPkiClientVerifier;

use rustls::version::{TLS12, TLS13};

use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};

use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const LIMIT: usize = 16 * 1024;

fn configs(
    version: &'static SupportedProtocolVersion,
    send_client_cert: bool,
    allow_anonymous: bool,
) -> TestResult<(ClientConfig, ServerConfig, Option<Certificate>)> {
    let provider = Arc::new(default_provider());
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = ca_params.self_signed(&ca_key)?;
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let leaf = |name: &str, usage| -> TestResult<_> {
        let mut params = CertificateParams::new(vec![name.into()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &ca, &ca_key)?;
        Ok((cert, PrivatePkcs8KeyDer::from(key.serialize_der()).into()))
    };
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), Arc::clone(&provider));
    let verifier = if allow_anonymous {
        verifier.allow_unauthenticated()
    } else {
        verifier
    };
    let (cert, key) = leaf("localhost", ExtendedKeyUsagePurpose::ServerAuth)?;
    let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])?
        .with_client_cert_verifier(verifier.build()?)
        .with_single_cert(vec![cert.der().clone()], key)?;
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots);
    let (client, client_cert) = if send_client_cert {
        let (cert, key) = leaf("client", ExtendedKeyUsagePurpose::ClientAuth)?;
        let client = client.with_client_auth_cert(vec![cert.der().clone()], key)?;
        (client, Some(cert))
    } else {
        (client.with_no_client_auth(), None)
    };
    Ok((client, server, client_cert))
}

fn connect(config: &Arc<ClientConfig>) -> TestResult<ClientConnection> {
    Ok(ClientConnection::new(
        Arc::clone(config),
        ServerName::try_from("localhost")?,
    )?)
}

fn receive(client: &mut ClientConnection, mut output: &[u8]) -> TestResult {
    while !output.is_empty() {
        assert_ne!(client.read_tls(&mut output)?, 0);
        client.process_new_packets()?;
    }
    Ok(())
}

fn client_flight(client: &mut ClientConnection) -> TestResult<Vec<u8>> {
    let mut tls = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut tls)?;
    }
    Ok(tls)
}

#[path = "eap_tls_session/framed.rs"]
mod framed;
#[path = "eap_tls_session/handshake.rs"]
mod handshake;
