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

mod client_auth;
mod ocsp_response;
mod ocsp_staple;
