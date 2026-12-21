use super::*;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, RevokedCertParams, SerialNumber, date_time_ymd,
};
use rustls::{
    DigitallySignedStruct, Error, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{io::Cursor, sync::Mutex};

// Wire round-trip stand-in, not a decoded or signed OCSP response: rustls staples opaque bytes.
const LEAF_OCSP_RESPONSE: &[u8] = b"qid-test: leaf OCSP staple\x00\xff";

#[test]
fn configured_client_ca_accepts_trusted_and_rejects_untrusted_client() {
    let (ca, ca_key) = certificate_authority("trusted CA");
    let (server, server_key) = signed_certificate(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca,
        &ca_key,
    );
    let (trusted_client, trusted_client_key) = signed_certificate(
        "trusted-client.example",
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca,
        &ca_key,
    );
    let (other_ca, other_ca_key) = certificate_authority("other CA");
    let (untrusted_client, untrusted_client_key) = signed_certificate(
        "untrusted-client.example",
        ExtendedKeyUsagePurpose::ClientAuth,
        &other_ca,
        &other_ca_key,
    );

    let directory = tempfile::tempdir().expect("temporary directory");
    let server_cert_path = directory.path().join("server.pem");
    let server_key_path = directory.path().join("server-key.pem");
    let client_ca_path = directory.path().join("client-ca.pem");
    std::fs::write(&server_cert_path, server.pem()).expect("write server certificate");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    std::fs::write(&client_ca_path, ca.pem()).expect("write client CA");
    let config = TlsConfig {
        cert: server_cert_path.to_string_lossy().into_owned(),
        key: server_key_path.to_string_lossy().into_owned(),
        client_ca: Some(client_ca_path.to_string_lossy().into_owned()),
        client_crls: Vec::new(),
        ocsp_responses: Vec::new(),
    };
    let server_config = load_rustls_config(&config)
        .expect("load TLS configuration")
        .get_inner();

    let trusted_config = client_config(&ca, &trusted_client, &trusted_client_key);
    assert!(drive_handshake(server_config.clone(), trusted_config).is_ok());

    let untrusted_config = client_config(&ca, &untrusted_client, &untrusted_client_key);
    assert!(drive_handshake(server_config, untrusted_config).is_err());
}

#[test]
fn client_certificate_path_requires_the_presented_intermediate() {
    let (root, root_key) = certificate_authority("path root CA");
    let (intermediate, intermediate_key) =
        intermediate_certificate_authority("path intermediate CA", &root, &root_key);
    let (server, server_key) = signed_certificate(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &root,
        &root_key,
    );
    let (client, client_key) = signed_certificate(
        "path-client.example",
        ExtendedKeyUsagePurpose::ClientAuth,
        &intermediate,
        &intermediate_key,
    );

    let directory = tempfile::tempdir().expect("temporary directory");
    let server_cert_path = directory.path().join("server.pem");
    let server_key_path = directory.path().join("server-key.pem");
    let client_ca_path = directory.path().join("client-root-ca.pem");
    std::fs::write(&server_cert_path, server.pem()).expect("write server certificate");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    std::fs::write(&client_ca_path, root.pem()).expect("write client root CA");
    let config = TlsConfig {
        cert: server_cert_path.to_string_lossy().into_owned(),
        key: server_key_path.to_string_lossy().into_owned(),
        client_ca: Some(client_ca_path.to_string_lossy().into_owned()),
        client_crls: Vec::new(),
        ocsp_responses: Vec::new(),
    };
    let server_config = load_rustls_config(&config)
        .expect("load TLS configuration")
        .get_inner();

    let complete_chain = client_config_with_chain(
        &root,
        vec![client.der().clone(), intermediate.der().clone()],
        &client_key,
    );
    assert!(drive_handshake(server_config.clone(), complete_chain).is_ok());

    let missing_intermediate =
        client_config_with_chain(&root, vec![client.der().clone()], &client_key);
    assert!(drive_handshake(server_config, missing_intermediate).is_err());
}

#[test]
fn expired_client_crl_is_rejected_fresh_client_crl_is_accepted() {
    let (ca, ca_key) = certificate_authority("CRL expiry test CA");
    let (server, server_key) = signed_certificate(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca,
        &ca_key,
    );
    let (client, client_key) = signed_certificate(
        "crl-client.example",
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca,
        &ca_key,
    );

    let directory = tempfile::tempdir().expect("temporary directory");
    let server_cert_path = directory.path().join("server.pem");
    let server_key_path = directory.path().join("server-key.pem");
    let client_ca_path = directory.path().join("client-ca.pem");
    let expired_crl_path = directory.path().join("expired.crl.der");
    let fresh_crl_path = directory.path().join("fresh.crl.der");
    std::fs::write(&server_cert_path, server.pem()).expect("write server certificate");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    std::fs::write(&client_ca_path, ca.pem()).expect("write client CA");
    std::fs::write(&expired_crl_path, client_crl(&ca, &ca_key, 2020)).expect("write expired CRL");
    std::fs::write(&fresh_crl_path, client_crl(&ca, &ca_key, 2040)).expect("write fresh CRL");

    let mut config = TlsConfig {
        cert: server_cert_path.to_string_lossy().into_owned(),
        key: server_key_path.to_string_lossy().into_owned(),
        client_ca: Some(client_ca_path.to_string_lossy().into_owned()),
        client_crls: vec![expired_crl_path.to_string_lossy().into_owned()],
        ocsp_responses: Vec::new(),
    };
    let expired_server = load_rustls_config(&config)
        .expect("load TLS configuration with expired CRL")
        .get_inner();
    let client_config = client_config(&ca, &client, &client_key);
    assert!(drive_handshake(expired_server, client_config.clone()).is_err());

    config.client_crls = vec![fresh_crl_path.to_string_lossy().into_owned()];
    let fresh_server = load_rustls_config(&config)
        .expect("load TLS configuration with fresh CRL")
        .get_inner();
    assert!(drive_handshake(fresh_server, client_config).is_ok());
}

#[test]
fn overlapping_client_crls_are_rejected_in_either_order_and_distinct_issuers_work() {
    let (ca, ca_key) = certificate_authority("CRL rotation CA");
    let (other_ca, other_ca_key) = certificate_authority("second CRL issuer");
    let (server, server_key) = signed_certificate(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca,
        &ca_key,
    );
    let directory = tempfile::tempdir().expect("create CRL fixture directory");
    let server_cert_path = directory.path().join("server.pem");
    let server_key_path = directory.path().join("server-key.pem");
    let client_ca_path = directory.path().join("client-ca.pem");
    let first_crl_path = directory.path().join("first.crl.der");
    let second_crl_path = directory.path().join("second.crl.der");
    let other_crl_path = directory.path().join("other.crl.der");
    std::fs::write(&server_cert_path, server.pem()).expect("write server certificate");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    std::fs::write(&client_ca_path, format!("{}{}", ca.pem(), other_ca.pem()))
        .expect("write client CA bundle");
    std::fs::write(
        &first_crl_path,
        client_crl_with_revocation(&ca, &ca_key, 2040, 1, None),
    )
    .expect("write older signed CRL");
    std::fs::write(
        &second_crl_path,
        client_crl_with_revocation(&ca, &ca_key, 2040, 2, Some(23)),
    )
    .expect("write newer signed CRL");
    std::fs::write(
        &other_crl_path,
        client_crl_with_revocation(&other_ca, &other_ca_key, 2040, 1, None),
    )
    .expect("write distinct-issuer signed CRL");

    let mut config = TlsConfig {
        cert: server_cert_path.to_string_lossy().into_owned(),
        key: server_key_path.to_string_lossy().into_owned(),
        client_ca: Some(client_ca_path.to_string_lossy().into_owned()),
        client_crls: vec![
            first_crl_path.to_string_lossy().into_owned(),
            second_crl_path.to_string_lossy().into_owned(),
        ],
        ocsp_responses: Vec::new(),
    };
    let first_error = load_rustls_config(&config).expect_err("same-issuer CRLs must fail closed");
    let first_error = format!("{first_error:#}");
    config.client_crls.reverse();
    let reversed_error =
        load_rustls_config(&config).expect_err("reversed same-issuer CRLs must fail closed");
    let reversed_error = format!("{reversed_error:#}");
    assert_eq!(first_error, reversed_error);
    assert!(first_error.contains("same issuer"), "{first_error}");

    config.client_crls = vec![
        first_crl_path.to_string_lossy().into_owned(),
        other_crl_path.to_string_lossy().into_owned(),
    ];
    load_rustls_config(&config).expect("distinct issuer CRLs remain supported");
}

#[test]
fn ocsp_response_list_cannot_exceed_server_certificate_chain() {
    let (_directory, mut config, _) = ocsp_config(false);
    config.ocsp_responses.push(None);
    let error = load_rustls_config(&config).expect_err("oversized response list must fail");
    assert!(
        error
            .to_string()
            .contains("2 entries but certificate chain has 1 certificates")
    );
}

#[test]
fn ocsp_stapling_rejects_multiple_or_non_leaf_responses() {
    let (_directory, mut config, _) = ocsp_config(true);
    let leaf = config.ocsp_responses[0].clone();
    config.ocsp_responses.push(None);
    load_rustls_config(&config).expect("leaf-only stapling with a trailing null is supported");

    for responses in [vec![leaf.clone(), leaf.clone()], vec![None, leaf]] {
        config.ocsp_responses = responses;
        let error = load_rustls_config(&config).expect_err("non-leaf entry must fail");
        assert!(
            error
                .to_string()
                .contains("require RFC 6961 multi-stapling")
        );
    }
}

#[test]
fn configured_leaf_ocsp_response_is_stapled_byte_for_byte() {
    let (_directory, config, ca) = ocsp_config(false);
    let server_config = load_rustls_config(&config)
        .expect("load TLS configuration with leaf staple")
        .get_inner();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca.der().clone())
        .expect("add server CA trust anchor");
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .expect("build WebPKI verifier");
    let response = Arc::new(Mutex::new(Vec::new()));
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("select safe TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingServerVerifier {
            webpki,
            response: response.clone(),
        }))
        .with_no_client_auth();

    drive_handshake(server_config, Arc::new(client_config)).expect("complete TLS handshake");
    assert_eq!(
        response.lock().expect("read recorded staple").as_slice(),
        LEAF_OCSP_RESPONSE
    );
}

#[derive(Debug)]
struct RecordingServerVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    response: Arc<Mutex<Vec<u8>>>,
}

// Upstream rustls 0.23 always sends status_request; there is no verifier hook to opt in.
impl ServerCertVerifier for RecordingServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        *self.response.lock().expect("record received staple") = ocsp_response.to_vec();
        self.webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

fn ocsp_config(include_ca: bool) -> (tempfile::TempDir, TlsConfig, Certificate) {
    let (ca, ca_key) = certificate_authority("OCSP test CA");
    let (server, server_key) = signed_certificate(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca,
        &ca_key,
    );
    let mut chain = server.pem();
    if include_ca {
        chain.push_str(&ca.pem());
    }

    let directory = tempfile::tempdir().expect("temporary directory");
    let server_cert_path = directory.path().join("server.pem");
    let server_key_path = directory.path().join("server-key.pem");
    let ocsp_path = directory.path().join("leaf.ocsp.der");
    std::fs::write(&server_cert_path, chain).expect("write server certificate chain");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    std::fs::write(&ocsp_path, LEAF_OCSP_RESPONSE).expect("write leaf OCSP response");

    let config = TlsConfig {
        cert: server_cert_path.to_string_lossy().into_owned(),
        key: server_key_path.to_string_lossy().into_owned(),
        client_ca: None,
        client_crls: Vec::new(),
        ocsp_responses: vec![Some(ocsp_path.to_string_lossy().into_owned())],
    };
    (directory, config, ca)
}

fn certificate_authority(name: &str) -> (Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut params = CertificateParams::default();
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, name);
    params.distinguished_name = distinguished_name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).expect("generate CA certificate");
    (certificate, key)
}

// Existing expiry coverage uses a CRL without the client's serial.
fn client_crl(issuer: &Certificate, issuer_key: &KeyPair, next_update_year: i32) -> Vec<u8> {
    client_crl_with_revocation(issuer, issuer_key, next_update_year, 1, None)
}

fn client_crl_with_revocation(
    issuer: &Certificate,
    issuer_key: &KeyPair,
    next_update_year: i32,
    crl_number: u64,
    revoked_serial: Option<u64>,
) -> Vec<u8> {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2019, 1, 1),
        next_update: date_time_ymd(next_update_year, 1, 1),
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs: revoked_serial
            .into_iter()
            .map(|serial_number| RevokedCertParams {
                serial_number: SerialNumber::from(serial_number),
                revocation_time: date_time_ymd(2019, 1, 1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer, issuer_key)
    .expect("sign client CRL")
    .der()
    .as_ref()
    .to_vec()
}

fn intermediate_certificate_authority(
    name: &str,
    issuer: &Certificate,
    issuer_key: &KeyPair,
) -> (Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate intermediate CA key");
    let mut params = CertificateParams::default();
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, name);
    params.distinguished_name = distinguished_name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params
        .signed_by(&key, issuer, issuer_key)
        .expect("generate intermediate CA certificate");
    (certificate, key)
}

fn signed_certificate(
    name: &str,
    usage: ExtendedKeyUsagePurpose,
    issuer: &Certificate,
    issuer_key: &KeyPair,
) -> (Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
    let mut params =
        CertificateParams::new(vec![name.to_string()]).expect("build leaf certificate parameters");
    params.extended_key_usages = vec![usage];
    let certificate = params
        .signed_by(&key, issuer, issuer_key)
        .expect("generate signed leaf certificate");
    (certificate, key)
}

fn client_config(
    server_ca: &Certificate,
    client: &Certificate,
    client_key: &KeyPair,
) -> Arc<rustls::ClientConfig> {
    client_config_with_chain(server_ca, vec![client.der().clone()], client_key)
}

fn client_config_with_chain(
    server_ca: &Certificate,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: &KeyPair,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(server_ca.der().clone())
        .expect("add server CA trust anchor");
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("select safe TLS protocol versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            client_chain,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        )
        .expect("build client TLS configuration"),
    )
}

fn drive_handshake(
    server_config: Arc<rustls::ServerConfig>,
    client_config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<()> {
    let mut server = rustls::ServerConnection::new(server_config)?;
    let server_name = ServerName::try_from("localhost")?.to_owned();
    let mut client = rustls::ClientConnection::new(client_config, server_name)?;

    for _ in 0..20 {
        transfer_client_to_server(&mut client, &mut server)?;
        transfer_server_to_client(&mut server, &mut client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    bail!("TLS handshake did not complete")
}

fn transfer_client_to_server(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) -> anyhow::Result<()> {
    let mut wire = Vec::new();
    client.write_tls(&mut wire)?;
    if !wire.is_empty() {
        server.read_tls(&mut Cursor::new(wire))?;
        server.process_new_packets()?;
    }
    Ok(())
}

fn transfer_server_to_client(
    server: &mut rustls::ServerConnection,
    client: &mut rustls::ClientConnection,
) -> anyhow::Result<()> {
    let mut wire = Vec::new();
    server.write_tls(&mut wire)?;
    if !wire.is_empty() {
        client.read_tls(&mut Cursor::new(wire))?;
        client.process_new_packets()?;
    }
    Ok(())
}
