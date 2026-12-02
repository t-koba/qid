use super::*;
use aws_lc_rs::{
    digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256},
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
};
use der::{
    Decode, Encode,
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
};
use qid_core::config::EapTlsServerOcspFreshness;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CustomExtension, DnType,
    ExtendedKeyUsagePurpose::{self, ClientAuth, OcspSigning, ServerAuth},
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
use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse, ResponderId,
    ResponseData, RevokedInfo, SingleResponse,
};

const SERVER_SERIAL: u32 = 0x85;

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

    fn issue_ca(name: &str, serial: u64, key_usages: Vec<KeyUsagePurpose>) -> TestResult<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.into()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.serial_number = Some(serial.into());
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = key_usages;
        let cert = params.self_signed(&key)?;
        Ok(Self(cert, key))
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
    server_leaf: Identity,
    staple: Vec<u8>,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        // The peer trusts a server CA that is deliberately not an EAP client CA.
        let root = Identity::issue("client-root", 1, None, None)?;
        let intermediate = Identity::issue("client-intermediate", 2, None, Some(&root))?;
        let leaf = Identity::issue("client-leaf", 3, Some(ClientAuth), Some(&intermediate))?;
        let server_ca = Identity::issue_ca(
            "server-ca",
            4,
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
            ],
        )?;
        let server = Identity::issue(
            "localhost",
            SERVER_SERIAL.into(),
            Some(ServerAuth),
            Some(&server_ca),
        )?;
        let staple = OcspResponse::successful(sign_ocsp(
            test_ocsp_data(&server_ca, false)?,
            &server_ca.1,
            None,
        )?)?
        .to_der()?;
        let write = |name, bytes: &[u8]| -> TestResult<String> {
            let path = directory.path().join(name);
            fs::write(&path, bytes)?;
            Ok(path.to_string_lossy().into_owned())
        };
        let config = NetworkAaaProtocolConfig {
            eap_tls: true,
            eap_tls_certificate_path: Some(write(
                "server.pem",
                format!("{}{}", server.0.pem(), server_ca.0.pem()).as_bytes(),
            )?),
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
            server_leaf: server,
            staple,
        })
    }

    fn server(&self) -> TestResult<Arc<ServerConfig>> {
        Ok(Arc::new(
            load_eap_tls_server_config(&self.config, "corp")?.ok_or("EAP-TLS not loaded")?,
        ))
    }

    fn ocsp_path(&self) -> TestResult<&str> {
        self.config
            .eap_tls_server_ocsp_response_path
            .as_deref()
            .ok_or("missing configured OCSP path".into())
    }

    fn set_ocsp(&self, response: BasicOcspResponse) -> TestResult {
        fs::write(
            self.ocsp_path()?,
            OcspResponse::successful(response)?.to_der()?,
        )?;
        Ok(())
    }

    fn rejects(&self, reason: &str) {
        let error = self.server().expect_err("material unexpectedly accepted");
        assert!(
            error.to_string().contains(reason),
            "expected {reason:?}, got {error}"
        );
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

    fn server_with_staple(
        &self,
        response: Vec<u8>,
        expires_in: Duration,
    ) -> TestResult<Arc<ServerConfig>> {
        let paths = self
            .config
            .eap_tls_material("corp")?
            .ok_or("EAP-TLS not enabled")?;
        let certificates = super::read_pem::<CertificateDer<'static>>(paths.certificate)?;
        let mut keys = super::read_pem::<PrivateKeyDer<'static>>(paths.private_key)?;
        let key = keys.pop().ok_or("missing server private key")?;
        let provider = Arc::new(default_provider());
        let mut certified_key = CertifiedKey::from_der(certificates, key, &provider)?;
        certified_key.ocsp = Some(response);

        let mut server = self.server()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        Arc::make_mut(&mut server).cert_resolver = Arc::new(super::ExpiringOcspResolver {
            certified_key: Arc::new(certified_key),
            next_update: now + expires_in,
            expires_at: std::time::Instant::now() + expires_in,
            expired: Default::default(),
            clock_error_logged: Default::default(),
        });
        Ok(server)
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
    let provider = Arc::new(default_provider());
    let recording = Arc::new(RecordStaple {
        verifier: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()?,
        response: Mutex::new(Vec::new()),
        provider: Some(provider),
    });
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
    assert_eq!(
        *recording.response.lock().expect("recorded status"),
        f.staple
    );
    Ok(())
}

#[test]
fn validating_tls_client_rejects_a_tampered_ocsp_staple() -> TestResult {
    let f = Fixture::new()?;
    let (builder, roots) = f.peer(&TLS13)?;
    let provider = Arc::new(default_provider());
    let recording = Arc::new(RecordStaple {
        verifier: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()?,
        response: Mutex::new(Vec::new()),
        provider: Some(provider),
    });
    let client = f.leaf.client(
        builder
            .dangerous()
            .with_custom_certificate_verifier(recording.clone()),
        Some(&f.intermediate),
    )?;
    let mut response = sign_ocsp(test_ocsp_data(&f.server_ca, false)?, &f.server_ca.1, None)?;
    let mut signature = response
        .signature
        .as_bytes()
        .ok_or("missing OCSP signature")?
        .to_vec();
    signature[0] ^= 1;
    response.signature = BitString::from_bytes(&signature)?;
    let server = f.server_with_staple(
        OcspResponse::successful(response)?.to_der()?,
        Duration::from_secs(60),
    )?;
    let error = handshake(&server, &client).expect_err("client accepted a bad OCSP signature");
    assert!(error.to_string().contains("OCSP signature is invalid"));
    Ok(())
}

#[test]
fn ocsp_resolver_fails_closed_on_clock_rollback_or_unavailable_time() -> TestResult {
    let f = Fixture::new()?;
    let paths = f
        .config
        .eap_tls_material("corp")?
        .ok_or("EAP-TLS not enabled")?;
    let certificates = super::read_pem::<CertificateDer<'static>>(paths.certificate)?;
    let mut keys = super::read_pem::<PrivateKeyDer<'static>>(paths.private_key)?;
    let key = keys.pop().ok_or("missing server private key")?;
    let provider = Arc::new(default_provider());
    let certified_key = CertifiedKey::from_der(certificates, key, &provider)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let monotonic_now = Instant::now();
    let certified_key = Arc::new(certified_key);
    let resolver = super::ExpiringOcspResolver {
        certified_key: certified_key.clone(),
        next_update: now + Duration::from_secs(60),
        expires_at: monotonic_now + Duration::from_secs(60),
        expired: Default::default(),
        clock_error_logged: Default::default(),
    };
    // An observed wall-clock expiry remains terminal after the clock moves back.
    assert!(
        resolver
            .resolve_at(
                Some(now + Duration::from_secs(61)),
                monotonic_now + Duration::from_secs(1)
            )
            .is_none()
    );
    assert!(
        resolver
            .resolve_at(
                Some(now + Duration::from_secs(59)),
                monotonic_now + Duration::from_secs(2)
            )
            .is_none()
    );
    assert!(
        resolver
            .resolve_at(
                Some(now + Duration::from_secs(59)),
                monotonic_now + Duration::from_secs(3)
            )
            .is_none()
    );

    let monotonic_expired = super::ExpiringOcspResolver {
        certified_key: certified_key.clone(),
        next_update: now + Duration::from_secs(60),
        expires_at: monotonic_now + Duration::from_secs(1),
        expired: Default::default(),
        clock_error_logged: Default::default(),
    };
    // Keep the monotonic deadline independently covered while wall time is still valid.
    assert!(
        monotonic_expired
            .resolve_at(
                Some(now + Duration::from_secs(10)),
                monotonic_now + Duration::from_secs(2)
            )
            .is_none()
    );

    let clock_unavailable = super::ExpiringOcspResolver {
        certified_key,
        next_update: now + Duration::from_secs(60),
        expires_at: monotonic_now + Duration::from_secs(60),
        expired: Default::default(),
        clock_error_logged: Default::default(),
    };
    assert!(clock_unavailable.resolve_at(None, monotonic_now).is_none());
    assert!(
        clock_unavailable
            .resolve_at(
                Some(now + Duration::from_secs(10)),
                monotonic_now + Duration::from_secs(1)
            )
            .is_some()
    );
    Ok(())
}

#[test]
fn expired_ocsp_staple_disables_new_tls_handshakes() -> TestResult {
    let f = Fixture::new()?;
    let (builder, roots) = f.peer(&TLS13)?;
    let client = f
        .leaf
        .client(builder.with_root_certificates(roots), Some(&f.intermediate))?;
    let server = f.server_with_staple(f.staple.clone(), Duration::ZERO)?;
    assert!(handshake(&server, &client)?.is_err());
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
    let provider = Arc::new(default_provider());
    let recording = Arc::new(RecordStaple {
        verifier: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?,
        response: Mutex::new(Vec::new()),
        provider: None,
    });
    let client = f.leaf.client(
        builder
            .dangerous()
            .with_custom_certificate_verifier(recording.clone()),
        Some(&f.intermediate),
    )?;
    assert_eq!(handshake(&f.server()?, &client)?, Ok(HandshakeKind::Full));
    assert!(
        recording
            .response
            .lock()
            .expect("recorded status")
            .is_empty()
    );
    Ok(())
}

#[test]
fn eap_tls_optional_ocsp_mode_still_validates_a_configured_response() -> TestResult {
    let mut f = Fixture::new()?;
    f.config.eap_tls_server_ocsp_mode = qid_core::config::EapTlsServerOcspMode::Optional;
    let path = f.ocsp_path()?;
    fs::write(path, b"not an OCSP response")?;
    f.rejects("invalid OCSP DER");
    fs::remove_file(path)?;
    f.rejects(path);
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

// This custom test client checks the OCSP status in addition to normal server
// certificate validation. It exercises qid's verifier, not an external peer.
#[derive(Debug)]
struct RecordStaple {
    verifier: Arc<WebPkiServerVerifier>,
    response: Mutex<Vec<u8>>,
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
}

impl ServerCertVerifier for RecordStaple {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self
            .verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        *self.response.lock().expect("record status") = ocsp.to_vec();
        if let Some(provider) = &self.provider {
            let chain = std::iter::once(leaf.clone())
                .chain(intermediates.iter().cloned())
                .collect::<Vec<_>>();
            super::ocsp::validate(
                ocsp,
                &chain,
                EapTlsServerOcspFreshness::default(),
                Duration::from_secs(now.as_secs()),
                &provider.signature_verification_algorithms,
            )
            .map_err(|reason| Error::General(reason.to_owned()))?;
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

fn test_ocsp_data(issuer: &Identity, sha256: bool) -> TestResult<ResponseData> {
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer.0.der())?;
    let key = &issuer.public_key().subject_public_key.data;
    let (oid, algorithm) = if sha256 {
        ("2.16.840.1.101.3.4.2.1", &SHA256)
    } else {
        ("1.3.14.3.2.26", &SHA1_FOR_LEGACY_USE_ONLY)
    };
    let when = GeneralizedTime::from_system_time(SystemTime::now())?;
    let next = time(when.to_unix_duration() + Duration::from_secs(3600))?;
    Ok(ResponseData {
        version: Default::default(),
        produced_at: OcspGeneralizedTime(when),
        responder_id: ResponderId::ByKey(OctetString::new(
            digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, key).as_ref(),
        )?),
        responses: vec![SingleResponse {
            cert_id: CertId {
                hash_algorithm: AlgorithmIdentifierOwned {
                    oid: ObjectIdentifier::new_unwrap(oid),
                    parameters: sha256.then_some(der::asn1::Null.into()),
                },
                issuer_name_hash: OctetString::new(
                    digest::digest(algorithm, issuer.subject().as_raw()).as_ref(),
                )?,
                issuer_key_hash: OctetString::new(digest::digest(algorithm, key).as_ref())?,
                serial_number: SERVER_SERIAL.into(),
            },
            cert_status: CertStatus::good(),
            this_update: OcspGeneralizedTime(when),
            next_update: Some(next),
            single_extensions: None,
        }],
        response_extensions: None,
    })
}

fn time(duration: Duration) -> der::Result<OcspGeneralizedTime> {
    Ok(OcspGeneralizedTime(GeneralizedTime::from_unix_duration(
        duration,
    )?))
}

fn sign_ocsp(
    data: ResponseData,
    signer: &KeyPair,
    embedded: Option<&Certificate>,
) -> TestResult<BasicOcspResponse> {
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &signer.serialize_der())?;
    let signature = key.sign(&SystemRandom::new(), &data.to_der()?)?;
    Ok(BasicOcspResponse {
        tbs_response_data: data,
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        },
        signature: BitString::from_bytes(signature.as_ref())?,
        certs: embedded
            .map(|cert| Decode::from_der(cert.der()).map(|cert| vec![cert]))
            .transpose()?,
    })
}

#[test]
fn ocsp_requires_the_actual_server_leaf_and_issuer() -> TestResult {
    let f = Fixture::new()?;
    let pem = f
        .config
        .eap_tls_certificate_path
        .as_deref()
        .ok_or("no server chain")?;
    let wrong_issuer = Identity::issue("server-ca", 4, None, None)?;
    let mut wrong_name = f.server_ca.0.params().clone();
    wrong_name
        .distinguished_name
        .push(DnType::CommonName, "other-ca");
    let wrong_name = wrong_name.self_signed(&f.server_ca.1)?;
    for suffix in [String::new(), wrong_issuer.0.pem(), wrong_name.pem()] {
        fs::write(pem, format!("{}{suffix}", f.server_leaf.0.pem()))?;
        f.rejects("missing a usable issuer");
    }
    // Keep the same key and issuer but change the configured leaf serial.
    let mut other_leaf = f.server_leaf.0.params().clone();
    other_leaf.serial_number = Some(u64::from(SERVER_SERIAL + 1).into());
    let other_leaf = other_leaf.signed_by(&f.server_leaf.1, &f.server_ca.0, &f.server_ca.1)?;
    fs::write(pem, format!("{}{}", other_leaf.pem(), f.server_ca.0.pem()))?;
    f.rejects("CertID does not match");
    Ok(())
}

#[test]
fn ocsp_requires_one_matching_good_cert_id() -> TestResult {
    let f = Fixture::new()?;
    let data = test_ocsp_data(&f.server_ca, true)?;
    let good = data.responses[0].clone();
    let mut other = good.clone();
    other.cert_id.serial_number = 2u32.into();
    other.cert_id.hash_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
    let mut valid = data.clone();
    valid.responses.insert(0, other);
    f.set_ocsp(sign_ocsp(valid, &f.server_ca.1, None)?)?;
    f.server()?;

    let mut wrong_name = good.clone();
    wrong_name.cert_id.issuer_name_hash = OctetString::new([0u8; 32])?;
    let mut wrong_key = good.clone();
    wrong_key.cert_id.issuer_key_hash = OctetString::new([0u8; 32])?;
    let mut unknown_hash = good.clone();
    unknown_hash.cert_id.hash_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
    let mut unknown = good.clone();
    unknown.cert_status = CertStatus::unknown();
    let mut revoked = good.clone();
    revoked.cert_status = CertStatus::revoked(RevokedInfo {
        revocation_time: data.produced_at,
        revocation_reason: None,
    });
    let sha1_match = test_ocsp_data(&f.server_ca, false)?.responses.remove(0);
    for (responses, reason) in [
        (vec![], "contains no certificate statuses"),
        (vec![wrong_name], "CertID does not match"),
        (vec![wrong_key], "CertID does not match"),
        (
            vec![good.clone(), unknown_hash],
            "unsupported OCSP CertID hash algorithm",
        ),
        (
            vec![good, sha1_match],
            "multiple statuses for the server leaf",
        ),
        (vec![revoked], "not Good"),
        (vec![unknown], "not Good"),
    ] {
        let mut data = data.clone();
        data.responses = responses;
        f.set_ocsp(sign_ocsp(data, &f.server_ca.1, None)?)?;
        f.rejects(reason);
    }
    fs::write(f.ocsp_path()?, OcspResponse::try_later().to_der()?)?;
    f.rejects("expected a successful Basic OCSP response");
    Ok(())
}

#[test]
fn ocsp_checks_times_and_configured_freshness_bounds() -> TestResult {
    let mut f = Fixture::new()?;
    let data = test_ocsp_data(&f.server_ca, false)?;
    let now = data.produced_at.0.to_unix_duration();
    let hour = Duration::from_secs(3600);
    for (produced, this, next, reason) in [
        (now, now, None, "requires nextUpdate"),
        (now - hour * 2, now - hour * 2, Some(now - hour), "expired"),
        (
            now + hour,
            now,
            Some(now + hour * 2),
            "out of order or in the future",
        ),
        (
            now,
            now + hour,
            Some(now + hour * 2),
            "out of order or in the future",
        ),
        (now, now, Some(now), "out of order or in the future"),
        (
            now,
            now - hour * 24 * 8,
            Some(now + hour),
            "exceeds configured maximum",
        ),
    ] {
        let mut data = data.clone();
        data.produced_at = time(produced)?;
        data.responses[0].this_update = time(this)?;
        data.responses[0].next_update = next.map(time).transpose()?;
        f.set_ocsp(sign_ocsp(data, &f.server_ca.1, None)?)?;
        f.rejects(reason);
    }
    f.set_ocsp(sign_ocsp(data, &f.server_ca.1, None)?)?;
    let config: NetworkAaaProtocolConfig = serde_json::from_str(
        r#"{"eap_tls_server_ocsp_freshness": {"max_validity_seconds": 1800}}"#,
    )?;
    f.config.eap_tls_server_ocsp_freshness = config.eap_tls_server_ocsp_freshness;
    f.rejects("exceeds configured maximum");
    Ok(())
}

#[test]
fn ocsp_authenticates_the_signed_response_data_and_algorithm() -> TestResult {
    let f = Fixture::new()?;
    let data = test_ocsp_data(&f.server_ca, false)?;
    let mut response = sign_ocsp(data, &f.server_ca.1, None)?;
    let next =
        response.tbs_response_data.produced_at.0.to_unix_duration() + Duration::from_secs(1800);
    response.tbs_response_data.responses[0].next_update = Some(time(next)?);
    f.set_ocsp(response)?;
    f.rejects("OCSP signature is invalid");

    let data = test_ocsp_data(&f.server_ca, false)?;
    let mut response = sign_ocsp(data, &f.server_ca.1, None)?;
    // ECDSA-with-SHA256 requires omitted parameters, not NULL.
    response.signature_algorithm.parameters = Some(der::asn1::Null.into());
    f.set_ocsp(response)?;
    f.rejects("OCSP signature is invalid");
    Ok(())
}

#[test]
fn ocsp_authorizes_only_the_issuer_or_a_direct_eligible_responder() -> TestResult {
    let f = Fixture::new()?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["responder".into()])?;
    params
        .distinguished_name
        .push(DnType::CommonName, "responder");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![OcspSigning];
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5],
            vec![0x05, 0x00],
        ));
    let cert = params
        .clone()
        .signed_by(&key, &f.server_ca.0, &f.server_ca.1)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.der())?;
    let mut data = test_ocsp_data(&f.server_ca, false)?;
    let issuer_id = data.responder_id.clone();
    data.responder_id = ResponderId::ByName(Decode::from_der(parsed.subject().as_raw())?);
    f.set_ocsp(sign_ocsp(data.clone(), &key, Some(&cert))?)?;
    f.server()?;

    f.set_ocsp(sign_ocsp(data.clone(), &key, None)?)?;
    f.rejects("not from an authorized responder");
    let mut bad_id = data.clone();
    bad_id.responder_id = issuer_id;
    f.set_ocsp(sign_ocsp(bad_id, &key, Some(&cert))?)?;
    f.rejects("not from an authorized responder");

    let mut wrong_eku = params.clone();
    wrong_eku.extended_key_usages = vec![ServerAuth];
    let mut wrong_ku = params.clone();
    wrong_ku.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
    let mut missing_no_check = params.clone();
    missing_no_check.custom_extensions.clear();
    let mut critical_no_check = params.clone();
    critical_no_check.custom_extensions[0].set_criticality(true);
    let mut unsupported_critical = params.clone();
    unsupported_critical
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 3, 4],
            vec![0x05, 0x00],
        ));
    unsupported_critical
        .custom_extensions
        .last_mut()
        .ok_or("missing test extension")?
        .set_criticality(true);
    let mut expired = params.clone();
    expired.not_after = date_time_ymd(2020, 1, 1);
    for cert in [
        wrong_eku.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        wrong_ku.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        missing_no_check.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        critical_no_check.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        unsupported_critical.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        expired.signed_by(&key, &f.server_ca.0, &f.server_ca.1)?,
        // Names still match, but the responder certificate has the wrong issuing signature.
        params.clone().signed_by(&key, &f.server_ca.0, &f.root.1)?,
        params.signed_by(&key, &f.intermediate.0, &f.intermediate.1)?,
    ] {
        f.set_ocsp(sign_ocsp(data.clone(), &key, Some(&cert))?)?;
        f.rejects("not from an authorized responder");
    }

    // An issuing CA with KeyCertSign but no DigitalSignature cannot sign OCSP.
    let no_ocsp_signing = Identity::issue_ca(
        "no-ocsp-signing-ca",
        44,
        vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
    )?;
    let leaf = Identity::issue(
        "localhost",
        SERVER_SERIAL.into(),
        Some(ServerAuth),
        Some(&no_ocsp_signing),
    )?;
    let certificate_path = f
        .config
        .eap_tls_certificate_path
        .as_deref()
        .ok_or("missing server certificate path")?;
    fs::write(
        certificate_path,
        format!("{}{}", leaf.0.pem(), no_ocsp_signing.0.pem()),
    )?;
    f.set_ocsp(sign_ocsp(
        test_ocsp_data(&no_ocsp_signing, false)?,
        &no_ocsp_signing.1,
        None,
    )?)?;
    f.rejects("not from an authorized responder");
    Ok(())
}
