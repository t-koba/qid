use super::*;
use der::{
    DateTime, Encode,
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose::{self, ClientAuth, ServerAuth},
    IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, date_time_ymd,
};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, HandshakeKind,
    ServerConnection, SignatureScheme, SupportedProtocolVersion,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::aws_lc_rs::default_provider,
    pki_types::{PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use spki::AlgorithmIdentifierOwned;
use std::sync::Mutex;
use x509_ocsp::{
    CertId, CertStatus, OcspGeneralizedTime, ResponderId, ResponseData, SingleResponse,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Identity(Certificate, KeyPair);

impl Identity {
    fn issue(
        name: &str,
        serial: u64,
        usage: Option<ExtendedKeyUsagePurpose>,
        issuer: Option<&Self>,
    ) -> TestResult<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.into()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.serial_number = Some(serial.into());
        if let Some(usage) = usage {
            params.extended_key_usages.push(usage);
        } else {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        }
        let cert = match issuer {
            Some(Self(cert, signer)) => params.signed_by(&key, cert, signer)?,
            None => params.self_signed(&key)?,
        };
        Ok(Self(cert, key))
    }

    fn crl(
        &self,
        revoked: Option<u64>,
        next_update: i32,
    ) -> TestResult<rcgen::CertificateRevocationList> {
        self.crl_with_number(1, revoked, next_update)
    }

    fn crl_with_number(
        &self,
        crl_number: u64,
        revoked: Option<u64>,
        next_update: i32,
    ) -> TestResult<rcgen::CertificateRevocationList> {
        Ok(CertificateRevocationListParams {
            this_update: date_time_ymd(2000, 1, 1),
            next_update: date_time_ymd(next_update, 1, 1),
            crl_number: crl_number.into(),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .into_iter()
                .map(|serial| RevokedCertParams {
                    serial_number: serial.into(),
                    revocation_time: date_time_ymd(2000, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.0, &self.1)?)
    }

    fn client(
        &self,
        builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
        issuer: Option<&Self>,
    ) -> TestResult<Arc<ClientConfig>> {
        let chain = std::iter::once(self)
            .chain(issuer)
            .map(|id| id.0.der().clone())
            .collect();
        Ok(Arc::new(builder.with_client_auth_cert(
            chain,
            PrivatePkcs8KeyDer::from(self.1.serialize_der()).into(),
        )?))
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    config: NetworkAaaProtocolConfig,
    root: Identity,
    intermediate: Identity,
    leaf: Identity,
    server_ca: Identity,
    staple: Vec<u8>,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        // The peer trusts a server CA that is deliberately not an EAP client CA.
        let root = Identity::issue("client-root", 1, None, None)?;
        let intermediate = Identity::issue("client-intermediate", 2, None, Some(&root))?;
        let leaf = Identity::issue("client-leaf", 3, Some(ClientAuth), Some(&intermediate))?;
        let server_ca = Identity::issue("server-ca", 4, None, None)?;
        let server = Identity::issue("localhost", 5, Some(ServerAuth), Some(&server_ca))?;
        let staple = test_staple().map_err(|e| invalid("test staple", e))?;
        let write = |name, bytes: &[u8]| -> TestResult<String> {
            let path = directory.path().join(name);
            fs::write(&path, bytes)?;
            Ok(path.to_string_lossy().into_owned())
        };
        let config = NetworkAaaProtocolConfig {
            eap_tls: true,
            eap_tls_certificate_path: Some(write("server.pem", server.0.pem().as_bytes())?),
            eap_tls_private_key_path: Some(write("key.pem", server.1.serialize_pem().as_bytes())?),
            eap_tls_client_ca_path: Some(write("client-ca.pem", root.0.pem().as_bytes())?),
            eap_tls_client_crl_paths: vec![
                write(
                    "leaf-issuer.crl",
                    intermediate.crl(None, 2099)?.der().as_ref(),
                )?,
                write("root.crl.pem", root.crl(None, 2099)?.pem()?.as_bytes())?,
            ],
            eap_tls_server_ocsp_response_path: Some(write("server.ocsp", &staple)?),
            radius_tls_client_ca_path: Some(write("radsec-ca.pem", server_ca.0.pem().as_bytes())?),
            ..Default::default()
        };
        Ok(Self {
            _directory: directory,
            config,
            root,
            intermediate,
            leaf,
            server_ca,
            staple,
        })
    }

    fn server(&self) -> TestResult<Arc<ServerConfig>> {
        Ok(Arc::new(
            load_eap_tls_server_config(&self.config, "corp")?.ok_or("EAP-TLS not loaded")?,
        ))
    }

    fn peer(
        &self,
        version: &'static SupportedProtocolVersion,
    ) -> TestResult<(
        rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>,
        RootCertStore,
    )> {
        let mut roots = RootCertStore::empty();
        roots.add(self.server_ca.0.der().clone())?;
        Ok((
            ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[version])?,
            roots,
        ))
    }

    fn set_leaf_crl(&self, revoked: Option<u64>, next_update: i32) -> TestResult {
        fs::write(
            &self.config.eap_tls_client_crl_paths[0],
            self.intermediate.crl(revoked, next_update)?.der(),
        )?;
        Ok(())
    }
}

fn handshake(
    server: &Arc<ServerConfig>,
    client: &Arc<ClientConfig>,
) -> TestResult<Result<HandshakeKind, Error>> {
    let mut server = ServerConnection::new(server.clone())?;
    let mut client = ClientConnection::new(client.clone(), ServerName::try_from("localhost")?)?;
    let mut wire = Vec::new();
    for _ in 0..8 {
        if client.wants_write() {
            client.write_tls(&mut wire)?;
            assert_eq!(server.read_tls(&mut wire.as_slice())?, wire.len());
            wire.clear();
            if let Err(error) = server.process_new_packets() {
                return Ok(Err(error));
            }
        }
        if server.wants_write() {
            server.write_tls(&mut wire)?;
            assert_eq!(client.read_tls(&mut wire.as_slice())?, wire.len());
            wire.clear();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(Ok(server
                .handshake_kind()
                .ok_or("missing handshake kind")?));
        }
    }
    Err("handshake did not finish".into())
}

#[test]
fn eap_tls_requires_trusted_clients_and_current_crls_for_leaf_and_intermediate() -> TestResult {
    use CertificateError::{Revoked, UnknownIssuer, UnknownRevocationStatus};
    let mut f = Fixture::new()?;
    let (builder, roots) = f.peer(&TLS12)?;
    let builder = builder.with_root_certificates(roots);
    let trusted = f.leaf.client(builder.clone(), Some(&f.intermediate))?;
    let server = f.server()?;
    for _ in 0..2 {
        assert_eq!(handshake(&server, &trusted)?, Ok(HandshakeKind::Full));
    }
    assert_eq!(
        handshake(&server, &Arc::new(builder.clone().with_no_client_auth()))?,
        Err(Error::NoCertificatesPresented)
    );

    let foreign = Identity::issue("foreign-client", 6, Some(ClientAuth), Some(&f.server_ca))?;
    let untrusted = foreign.client(builder, Some(&f.server_ca))?;
    assert_eq!(
        handshake(&server, &untrusted)?,
        Err(Error::InvalidCertificate(UnknownIssuer))
    );

    f.set_leaf_crl(Some(3), 2099)?;
    assert_eq!(
        handshake(&f.server()?, &trusted)?,
        Err(Error::InvalidCertificate(Revoked))
    );
    f.set_leaf_crl(None, 2001)?;
    assert!(matches!(
        handshake(&f.server()?, &trusted)?,
        Err(Error::InvalidCertificate(
            CertificateError::ExpiredRevocationList
                | CertificateError::ExpiredRevocationListContext { .. },
        ))
    ));

    f.set_leaf_crl(None, 2099)?;
    let root_crl = f
        .config
        .eap_tls_client_crl_paths
        .pop()
        .ok_or("missing root CRL path")?;
    assert_eq!(
        handshake(&f.server()?, &trusted)?,
        Err(Error::InvalidCertificate(UnknownRevocationStatus))
    );
    fs::write(&root_crl, f.root.crl(Some(2), 2099)?.pem()?)?;
    f.config.eap_tls_client_crl_paths.push(root_crl);
    assert_eq!(
        handshake(&f.server()?, &trusted)?,
        Err(Error::InvalidCertificate(Revoked))
    );
    Ok(())
}

#[test]
fn overlapping_client_crls_are_rejected_in_either_order() -> TestResult {
    let mut fixture = Fixture::new()?;
    // The initial bundle has distinct issuer CRLs for the leaf and intermediate path.
    fixture.server()?;

    let older = fixture.intermediate.crl_with_number(1, None, 2099)?;
    let newer = fixture.intermediate.crl_with_number(2, Some(3), 2099)?;
    fs::write(
        &fixture.config.eap_tls_client_crl_paths[0],
        older.der().as_ref(),
    )?;
    fs::write(
        &fixture.config.eap_tls_client_crl_paths[1],
        newer.der().as_ref(),
    )?;

    let first_error = load_eap_tls_server_config(&fixture.config, "corp")
        .err()
        .ok_or("same-issuer CRLs were accepted")?
        .to_string();
    fixture.config.eap_tls_client_crl_paths.reverse();
    let reversed_error = load_eap_tls_server_config(&fixture.config, "corp")
        .err()
        .ok_or("reversed same-issuer CRLs were accepted")?
        .to_string();
    assert_eq!(first_error, reversed_error);
    assert!(first_error.contains("same issuer"), "{first_error}");
    Ok(())
}

#[test]
fn eap_tls13_peer_observes_the_exact_server_leaf_staple() -> TestResult {
    let f = Fixture::new()?;
    let (builder, roots) = f.peer(&TLS13)?;
    let recording = Arc::new(RecordStaple(
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()))
            .build()?,
        Mutex::new(Vec::new()),
    ));
    let client = f.leaf.client(
        builder
            .dangerous()
            .with_custom_certificate_verifier(recording.clone()),
        Some(&f.intermediate),
    )?;
    let server = f.server()?;
    for _ in 0..2 {
        assert_eq!(handshake(&server, &client)?, Ok(HandshakeKind::Full));
    }
    assert_eq!(*recording.1.lock().expect("recorded status"), f.staple);
    Ok(())
}

#[test]
fn eap_tls_can_disable_client_revocation_explicitly() -> TestResult {
    let mut f = Fixture::new()?;
    f.config.eap_tls_client_revocation_mode =
        qid_core::config::EapTlsClientRevocationMode::Disabled;
    f.config.eap_tls_client_crl_paths.clear();
    let (builder, roots) = f.peer(&TLS12)?;
    let trusted = f
        .leaf
        .client(builder.with_root_certificates(roots), Some(&f.intermediate))?;
    assert_eq!(handshake(&f.server()?, &trusted)?, Ok(HandshakeKind::Full));
    Ok(())
}

#[test]
fn eap_tls_optional_ocsp_mode_allows_no_staple() -> TestResult {
    let mut f = Fixture::new()?;
    f.config.eap_tls_server_ocsp_mode = qid_core::config::EapTlsServerOcspMode::Optional;
    f.config.eap_tls_server_ocsp_response_path = None;
    let (builder, roots) = f.peer(&TLS13)?;
    let recording = Arc::new(RecordStaple(
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()))
            .build()?,
        Mutex::new(Vec::new()),
    ));
    let client = f.leaf.client(
        builder
            .dangerous()
            .with_custom_certificate_verifier(recording.clone()),
        Some(&f.intermediate),
    )?;
    assert_eq!(handshake(&f.server()?, &client)?, Ok(HandshakeKind::Full));
    assert!(recording.1.lock().expect("recorded status").is_empty());
    Ok(())
}

#[test]
fn eap_tls_optional_ocsp_mode_still_validates_a_configured_response() -> TestResult {
    let mut f = Fixture::new()?;
    f.config.eap_tls_server_ocsp_mode = qid_core::config::EapTlsServerOcspMode::Optional;
    let path = f
        .config
        .eap_tls_server_ocsp_response_path
        .as_deref()
        .ok_or("missing configured OCSP path")?;
    fs::write(path, b"not an OCSP response")?;
    assert!(f.server().is_err());
    Ok(())
}

#[test]
fn eap_tls_rejects_malformed_material() -> TestResult {
    let f = Fixture::new()?;
    let paths = f.config.eap_tls_material("corp")?.ok_or("no paths")?;
    for path in [
        paths.certificate,
        paths.private_key,
        paths.client_ca,
        &paths.client_crls[0],
        paths
            .server_ocsp_response
            .ok_or("missing required OCSP response")?,
    ] {
        let bytes = fs::read(path)?;
        fs::write(path, b"not a certificate, key, CRL, or OCSP response")?;
        assert!(f.server().is_err(), "accepted malformed {path}");
        fs::write(path, bytes)?;
    }
    Ok(())
}

// Rustls requests status in ClientHello. Observe the response from the TLS 1.3
// Certificate without bypassing normal server certificate/signature validation.
#[derive(Debug)]
struct RecordStaple(Arc<WebPkiServerVerifier>, Mutex<Vec<u8>>);

impl ServerCertVerifier for RecordStaple {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        *self.1.lock().expect("record status") = ocsp.to_vec();
        self.0
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

fn test_staple() -> Result<Vec<u8>, der::Error> {
    // Valid OCSP DER with dummy hashes and signature; only transport is tested.
    let when = OcspGeneralizedTime(GeneralizedTime::from_date_time(DateTime::new(
        2020, 1, 1, 0, 0, 0,
    )?));
    let hash = OctetString::new([0u8; 20])?;
    OcspResponse::successful(BasicOcspResponse {
        tbs_response_data: ResponseData {
            version: Default::default(),
            produced_at: when,
            responder_id: ResponderId::ByKey(hash.clone()),
            responses: vec![SingleResponse {
                cert_id: CertId {
                    hash_algorithm: AlgorithmIdentifierOwned {
                        oid: ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
                        parameters: None,
                    },
                    issuer_name_hash: hash.clone(),
                    issuer_key_hash: hash,
                    serial_number: 5u32.into(),
                },
                cert_status: CertStatus::good(),
                this_update: when,
                next_update: None,
                single_extensions: None,
            }],
            response_extensions: None,
        },
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        },
        signature: BitString::from_bytes(&[1])?,
        certs: None,
    })?
    .to_der()
}
