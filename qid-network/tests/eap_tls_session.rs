#![cfg(feature = "radius-tls")]

use std::error::Error;
use std::io::{Read, Write};
use std::sync::Arc;

use qid_core::error::QidError;
use qid_network::eap_tls::{EapTlsFatal, EapTlsHandshakeStep, EapTlsServerSession};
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

fn drive(
    client: &mut ClientConnection,
    mut step: impl FnMut(&[u8]) -> TestResult<EapTlsHandshakeStep>,
) -> TestResult {
    for _ in 0..8 {
        let mut input = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut input)?;
        }
        assert!(!input.is_empty(), "handshake made no progress");
        let result = step(&input)?;
        receive(client, &result.tls_output)?;
        if result.handshake_complete && !client.is_handshaking() && !client.wants_write() {
            return Ok(());
        }
    }
    Err("handshake did not finish".into())
}

#[test]
fn full_handshakes_expose_client_cert_msk_and_tls13_protected_success() -> TestResult {
    for version in [&TLS12, &TLS13] {
        let (client, server, client_cert) = configs(version, true, false)?;
        let client_cert = client_cert.ok_or("expected a configured client certificate")?;
        let mut client = connect(&Arc::new(client))?;
        let mut server = EapTlsServerSession::new(&server, 71, LIMIT)?;
        assert!(server.peer_certificate_chain().is_err());
        assert!(server.protocol_version().is_err());
        let idle = server.process(&[])?;
        assert!(!idle.handshake_complete && idle.tls_output.is_empty());
        drive(&mut client, |input| {
            let mut tls_output = Vec::new();
            let mut handshake_complete = false;
            // Split both record headers and payloads, independently of TLS framing.
            for chunk in input.chunks(71) {
                assert!(!handshake_complete);
                assert!(server.export_msk().is_err());
                assert!(server.peer_certificate_chain().is_err());
                assert!(server.emit_protected_success_indication().is_err());
                let result = server.process(chunk)?;
                tls_output.extend(result.tls_output);
                handshake_complete = result.handshake_complete;
            }
            Ok(EapTlsHandshakeStep {
                tls_output,
                handshake_complete,
            })
        })?;
        assert_eq!(client.protocol_version(), Some(version.version));
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(server.protocol_version()?, version.version);
        let chain = server.peer_certificate_chain()?;
        assert!(
            chain.first() == Some(client_cert.der()),
            "authenticated leaf must match the configured client certificate"
        );
        let msk = server.export_msk()?;
        let (label, context, wrong_context): (&[u8], Option<&[u8]>, Option<&[u8]>) =
            if version.version == TLS12.version {
                (b"client EAP encryption", None, Some(&[]))
            } else {
                (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13]), None)
            };
        let mut material = Zeroizing::new([0; 128]);
        client.export_keying_material(&mut material[..], label, context)?;
        assert!(msk[..] == material[..64], "MSKs differ");
        client.export_keying_material(&mut material[..], label, wrong_context)?;
        assert!(msk[..] != material[..64], "exporter context must matter");
        if version.version == TLS13.version {
            // The TLS 1.3 exporter is length-bound, unlike the TLS 1.2 PRF.
            client.export_keying_material(&mut material[..64], label, context)?;
            assert!(msk[..] != material[..64], "exporter length must matter");

            let records = server.emit_protected_success_indication()?;
            assert!(!records.is_empty() && records.len() <= LIMIT);
            assert!(server.emit_protected_success_indication().is_err());
            receive(&mut client, &records)?;
            let mut indication = [0xff; 2];
            assert_eq!(client.reader().read(&mut indication)?, 1);
            assert_eq!(indication[0], 0x00);
        } else {
            assert!(server.emit_protected_success_indication().is_err());
        }
        client.writer().write_all(b"not handshake data")?;
        let mut output = Vec::new();
        client.write_tls(&mut output)?;
        assert!(output.len() <= 71);
        let error = server
            .process(&output)
            .err()
            .ok_or("application data succeeded")?;
        assert!(matches!(
            error.error,
            QidError::BadRequest { message } if message.contains("application data")
        ));
        assert!(server.export_msk().is_err());
        assert!(server.peer_certificate_chain().is_err());
        assert!(server.protocol_version().is_err());
        assert!(server.is_failed());
        assert!(server.emit_protected_success_indication().is_err());
    }
    Ok(())
}

#[test]
fn rejects_client_without_certificate_even_if_config_allows_it() -> TestResult {
    for version in [&TLS12, &TLS13] {
        let (client, server, _) = configs(version, false, true)?;
        let mut client = connect(&Arc::new(client))?;
        let mut server = EapTlsServerSession::new(&server, LIMIT, LIMIT)?;
        let result = drive(&mut client, |input| Ok(server.process(input)?));
        let error = result.err().ok_or("anonymous handshake succeeded")?;
        let fatal = error
            .downcast_ref::<EapTlsFatal>()
            .ok_or("missing EAP-TLS failure detail")?;
        assert!(
            matches!(fatal.error, QidError::Unauthorized { .. }),
            "{error}"
        );
        assert!(server.export_msk().is_err());
        assert!(server.peer_certificate_chain().is_err());
        assert!(server.protocol_version().is_err());
        assert!(server.emit_protected_success_indication().is_err());
        assert!(server.process(&[]).is_err());
    }
    Ok(())
}

fn raw_handshake(client: &mut ClientConnection, server: &Arc<ServerConfig>) -> TestResult {
    let mut server = ServerConnection::new(Arc::clone(server))?;
    drive(client, |mut input| {
        while !input.is_empty() {
            assert_ne!(server.read_tls(&mut input)?, 0);
            server.process_new_packets()?;
        }
        let mut tls_output = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut tls_output)?;
        }
        Ok(EapTlsHandshakeStep {
            tls_output,
            handshake_complete: !server.is_handshaking(),
        })
    })
}

#[test]
fn disables_stateful_and_stateless_resumption_tickets_and_early_data() -> TestResult {
    for version in [&TLS12, &TLS13] {
        for stateless in [false, true] {
            let (mut client, mut server, _) = configs(version, true, false)?;
            let early_data = version.version == TLS13.version && !stateless;
            client.enable_early_data = early_data;
            client.send_ticket_request = Some(TicketRequest {
                new_session_count: 2,
                resumption_count: 2,
            });
            server.max_early_data_size = if early_data { 1024 } else { 0 };
            server.max_tls13_tickets = 2;
            if stateless {
                server.ticketer = Ticketer::new()?;
            }
            let (client, server) = (Arc::new(client), Arc::new(server));
            let mut wrapper = EapTlsServerSession::new(&server, LIMIT, LIMIT)?;
            // Establish that the supplied config does resume and accepts early data
            // where applicable; use its refreshed session on the wrapper next.
            raw_handshake(&mut connect(&client)?, &server)?;
            let mut control = connect(&client)?;
            if early_data {
                control
                    .early_data()
                    .ok_or("expected early data")?
                    .write_all(b"early")?;
            }
            raw_handshake(&mut control, &server)?;
            assert_eq!(control.handshake_kind(), Some(HandshakeKind::Resumed));
            assert_eq!(control.is_early_data_accepted(), early_data);

            let mut attempt = connect(&client)?;
            if early_data {
                attempt
                    .early_data()
                    .ok_or("expected early data")?
                    .write_all(b"early")?;
            }
            drive(&mut attempt, |input| Ok(wrapper.process(input)?))?;
            assert_eq!(attempt.handshake_kind(), Some(HandshakeKind::Full));
            assert!(!attempt.is_early_data_accepted());
            assert_eq!(attempt.tls13_tickets_received(), 0);
            wrapper.export_msk()?;
        }
    }
    Ok(())
}

#[test]
fn bounds_and_malformed_input_fail_closed() -> TestResult {
    let (client, server, _) = configs(&TLS13, true, false)?;
    let mut hello = Vec::new();
    connect(&Arc::new(client))?.write_tls(&mut hello)?;
    for (max_input, max_output, data, expected) in [
        (
            hello.len() - 1,
            LIMIT,
            hello.as_slice(),
            "EAP-TLS input exceeds size limit",
        ),
        (
            hello.len(),
            1,
            hello.as_slice(),
            "EAP-TLS output exceeds size limit",
        ),
        (
            LIMIT,
            LIMIT,
            &[0, 3, 3, 0, 1, 0],
            "EAP-TLS handshake failed",
        ),
    ] {
        let mut server = EapTlsServerSession::new(&server, max_input, max_output)?;
        let error = server
            .process(data)
            .err()
            .ok_or("invalid input succeeded")?;
        assert!(matches!(
            error.error,
            QidError::BadRequest { message } if message.starts_with(expected)
        ));
        assert!(server.process(&hello).is_err());
        assert!(server.export_msk().is_err());
    }
    Ok(())
}
