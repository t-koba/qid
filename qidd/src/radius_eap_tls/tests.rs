use std::{io::Read, net::SocketAddr, path::Path};

use anyhow::{Context, ensure};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use qid_core::{
    config::{EapTlsClientRevocationMode, EapTlsServerOcspMode, EapTlsUserMappingConfig},
    models::User,
    tenant::{RealmId, TenantId},
    util::sha256_hex,
};
use qid_network::{
    EapMethod, RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RADIUS_MAX_PACKET_LEN, RadiusAttribute,
    RadiusPacket,
    eap_tls::EapTlsPacket,
    encode_radius_packet, parse_eap_frame,
    radius_v11::{RadiusV11Packet, encode_radius_v11_packet},
};
use qid_storage::{RealmRepository, UserRepository};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, SupportedProtocolVersion,
    crypto::aws_lc_rs::default_provider,
    pki_types::PrivatePkcs8KeyDer,
    version::{TLS12, TLS13},
};

use super::*;

#[cfg(target_os = "linux")]
mod ocsp_peer;
#[cfg(target_os = "linux")]
mod pyrad2_peer;
#[cfg(target_os = "linux")]
mod radius_v11_peer;
mod radsec;
#[cfg(target_os = "linux")]
mod radsec_peer;

const SECRET: &[u8] = b"local test RADIUS secret";
const USER: &[u8] = b"alice";
const IDENTITY: &[u8] = b"\x02\x1e\x00\x0a\x01alice";
const PROXY_STATE_VALUE: &[u8] = b"upstream proxy state";

fn request(id: u8, state: Option<&[u8]>, eap: &[u8]) -> Vec<u8> {
    request_for(USER, id, state, eap)
}

fn request_attributes<'a>(
    user: &'a [u8],
    state: Option<&'a [u8]>,
    eap: &'a [u8],
) -> Vec<RadiusAttribute<'a>> {
    let mut attributes = vec![RadiusAttribute {
        kind: attrs::USER_NAME,
        value: user,
    }];
    if let Some(state) = state {
        attributes.push(RadiusAttribute {
            kind: attrs::STATE,
            value: state,
        });
    }
    attributes.extend(
        eap.chunks(RADIUS_MAX_ATTRIBUTE_VALUE_LEN)
            .map(|value| RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value,
            }),
    );
    attributes
}

fn request_for(user: &[u8], id: u8, state: Option<&[u8]>, eap: &[u8]) -> Vec<u8> {
    let mut attributes = request_attributes(user, state, eap);
    attributes.push(RadiusAttribute {
        kind: attrs::MESSAGE_AUTHENTICATOR,
        value: &[0; 16],
    });
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: id,
        authenticator: [id; 16],
        attributes,
    });
    let offset = wire.len() - 16;
    let signed = mac(&wire);
    wire[offset..].copy_from_slice(&signed);
    wire
}

fn request_v11(
    user: &[u8],
    id: u8,
    state: Option<&[u8]>,
    eap: &[u8],
    bogus_mac: bool,
) -> QidResult<Vec<u8>> {
    let mut attributes = request_attributes(user, state, eap);
    attributes.push(RadiusAttribute {
        kind: attrs::PROXY_STATE,
        value: PROXY_STATE_VALUE,
    });
    if bogus_mac {
        attributes.push(RadiusAttribute {
            kind: attrs::MESSAGE_AUTHENTICATOR,
            value: &[0x7c; 16],
        });
    }
    let mut wire = encode_radius_v11_packet(&RadiusV11Packet {
        code: RadiusCode::AccessRequest,
        token: [0xff, id, 0, 0x80],
        attributes,
    })?;
    wire[1] = 0xff;
    wire[8..20].fill(0x9a);
    Ok(wire)
}

fn verify_v11<'a>(request: &[u8], response: &'a [u8]) -> anyhow::Result<RadiusV11Packet<'a>> {
    let packet = parse_radius_v11_packet(response)?;
    assert_eq!(packet.token, request[4..8]);
    assert_eq!(response[1], 0);
    assert_eq!(response[8..20], [0; 12]);
    assert!(
        packet
            .attributes
            .iter()
            .all(|a| a.kind != attrs::MESSAGE_AUTHENTICATOR)
    );
    if matches!(
        packet.code,
        RadiusCode::AccessAccept | RadiusCode::AccessReject | RadiusCode::AccessChallenge
    ) {
        let proxy_state = |attributes: &[RadiusAttribute<'_>]| {
            attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
                .map(|attribute| attribute.value.to_vec())
                .collect::<Vec<_>>()
        };
        let request = parse_radius_v11_packet(request)?;
        assert_eq!(
            proxy_state(&packet.attributes),
            proxy_state(&request.attributes)
        );
    }
    Ok(packet)
}

fn mac(wire: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<Md5>::new_from_slice(SECRET).expect("test HMAC key");
    mac.update(wire);
    mac.finalize().into_bytes().into()
}

fn verify<'a>(request: &[u8], response: &'a [u8]) -> anyhow::Result<RadiusPacket<'a>> {
    let packet = parse_radius_packet(response)?;
    assert_eq!(packet.identifier, request[1]);
    let mut signed = response.to_vec();
    signed[4..20].copy_from_slice(&request[4..20]);
    let mut hash = Md5::new_with_prefix(&signed);
    hash.update(SECRET);
    assert_eq!(packet.authenticator, <[u8; 16]>::from(hash.finalize()));
    assert_eq!(packet.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
    signed[22..38].fill(0);
    assert_eq!(packet.attributes[0].value, mac(&signed));
    Ok(packet)
}

fn verify_keys(keys: &[&[u8]], request: &[u8], msk: &[u8]) {
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0][6..8], keys[1][6..8]);
    for ((&attr, key), expected_type) in keys.iter().zip(msk.chunks_exact(32)).zip([17, 16]) {
        assert_eq!(attr[..6], [0, 0, 1, 55, expected_type, 52]);
        let salt = &attr[6..8];
        assert_ne!(salt[0] & 0x80, 0);
        let mut mask = Md5::new_with_prefix(SECRET);
        mask.update(&request[4..20]);
        mask.update(salt);
        let mut plaintext = Vec::new();
        for block in attr[8..].chunks_exact(16) {
            plaintext.extend(block.iter().zip(mask.finalize()).map(|(b, m)| b ^ m));
            mask = Md5::new_with_prefix(SECRET);
            mask.update(block);
        }
        assert_eq!(plaintext.len(), 48);
        assert_eq!(plaintext[0], 32);
        assert_eq!(&plaintext[1..33], key);
        assert_eq!(plaintext[33..], [0; 15]);
    }
}

struct Identity(Certificate, KeyPair);

fn issue_pki(server_name: &str) -> anyhow::Result<[Identity; 3]> {
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = ca.self_signed(&ca_key)?;
    let server = issue_leaf(
        &ca,
        &ca_key,
        server_name,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    let client = issue_leaf(&ca, &ca_key, "client", ExtendedKeyUsagePurpose::ClientAuth)?;
    Ok([Identity(ca, ca_key), server, client])
}

fn issue_leaf(
    ca: &Certificate,
    ca_key: &KeyPair,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> anyhow::Result<Identity> {
    let mut params = CertificateParams::new(vec![name.into()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate()?;
    Ok(Identity(params.signed_by(&key, ca, ca_key)?, key))
}

fn configure_realm(
    dir: &Path,
    realm: &mut RealmConfig,
    [
        Identity(ca, _),
        Identity(server, server_key),
        Identity(client, _),
    ]: &[Identity; 3],
    mapped: bool,
) -> anyhow::Result<()> {
    let aaa = &mut realm.protocols.network_aaa;
    aaa.eap_tls = true;
    aaa.eap_tls_certificate_path = write_pem(dir, "server-chain.pem", server.pem() + &ca.pem())?;
    aaa.eap_tls_private_key_path = write_pem(dir, "server-key.pem", server_key.serialize_pem())?;
    aaa.eap_tls_client_ca_path = write_pem(dir, "ca.pem", ca.pem())?;
    aaa.eap_tls_client_revocation_mode = EapTlsClientRevocationMode::Disabled;
    aaa.eap_tls_server_ocsp_mode = EapTlsServerOcspMode::Optional;
    aaa.eap_tls_session_limits.max_sessions = 1;
    if mapped {
        aaa.eap_tls_user_mappings.push(EapTlsUserMappingConfig {
            sha256_fingerprint: sha256_hex(client.der()),
            user_id: "alice".into(),
        });
    }
    Ok(())
}

fn write_pem(dir: &Path, file: &str, pem: String) -> anyhow::Result<Option<String>> {
    let path = dir.join(file);
    std::fs::write(&path, pem)?;
    Ok(Some(path.to_str().context("test path")?.into()))
}

fn configure_radsec_only(
    dir: &Path,
    realm: &mut RealmConfig,
    addr: SocketAddr,
    [Identity(ca, _), Identity(server, key), Identity(peer, _)]: &[Identity; 3],
    secret: Option<&str>,
) -> anyhow::Result<()> {
    let aaa = &mut realm.protocols.network_aaa;
    aaa.radius = false;
    aaa.radius_authentication_bind = None;
    aaa.eap = true;
    aaa.radius_tls = true;
    aaa.radius_tls_bind = Some(addr.to_string());
    aaa.shared_secret = secret.map(str::to_owned);
    aaa.radius_tls_certificate_path = write_pem(dir, "radsec-server.pem", server.pem())?;
    aaa.radius_tls_private_key_path = write_pem(dir, "radsec-server-key.pem", key.serialize_pem())?;
    aaa.radius_tls_client_ca_path = write_pem(dir, "radsec-ca.pem", ca.pem())?;
    aaa.radius_tls_client_fingerprints = vec![sha256_hex(peer.der())];
    Ok(())
}

fn configure(
    dir: &Path,
    realm: &mut RealmConfig,
    version: &'static SupportedProtocolVersion,
    mapped: bool,
) -> anyhow::Result<ClientConnection> {
    let pki = issue_pki("localhost")?;
    configure_realm(dir, realm, &pki, mapped)?;
    let [Identity(ca, _), _, Identity(client, client_key)] = pki;
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![client.der().clone()],
            PrivatePkcs8KeyDer::from(client_key.serialize_der()).into(),
        )?;
    Ok(ClientConnection::new(
        Arc::new(config),
        "localhost".try_into()?,
    )?)
}

async fn provision(repo: &AnyRepository) -> anyhow::Result<()> {
    repo.create_user(&User {
        id: "alice".into(),
        realm_id: "corp".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await?;
    Ok(())
}

fn test_db_dir() -> anyhow::Result<tempfile::TempDir> {
    // Keep SQLx's SQLite URL relative on Windows, even on a clean package checkout.
    std::fs::create_dir_all("target")?;
    Ok(tempfile::Builder::new()
        .prefix("qid-eap-")
        .tempdir_in("target")?)
}

fn sqlite_test_url(path: &Path) -> anyhow::Result<String> {
    let path = path.strip_prefix(std::env::current_dir()?)?;
    let path = path.to_str().context("test path")?.replace('\\', "/");
    Ok(format!("sqlite://{path}"))
}

async fn provision_repo(dir: &Path, realm: &RealmConfig) -> anyhow::Result<Arc<AnyRepository>> {
    let repo =
        Arc::new(AnyRepository::connect(&sqlite_test_url(&dir.join("users.sqlite"))?).await?);
    repo.create_realm(
        &TenantId::from("default"),
        &RealmId::from("corp"),
        &realm.issuer,
        None,
    )
    .await?;
    provision(&repo).await?;
    Ok(repo)
}

async fn exchange(socket: &UdpSocket, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
    socket.send(wire).await?;
    let mut response = vec![0; RADIUS_MAX_PACKET_LEN];
    let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut response)).await??;
    response.truncate(n);
    Ok(response)
}

async fn drive_tls(
    version: &'static SupportedProtocolVersion,
    mapped: bool,
    storage_error: bool,
) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let tls = configure(dir.path(), realm, version, mapped)?;
    let db_dir = test_db_dir()?;
    let repo = provision_repo(db_dir.path(), realm).await?;
    let authorizer = crate::build_radius_authorizer(repo.clone(), &realm.id, true);
    if storage_error {
        let AnyRepository::Sql(sql) = &*repo else {
            anyhow::bail!("expected SQLite repository")
        };
        sql.clone().close().await;
        assert!(
            repo.get_user_by_id_in_realm(&RealmId::from("corp"), "alice")
                .await
                .is_err()
        );
    }
    let runtime = RadiusEapTls::new(realm)?.context("runtime not configured")?;
    let server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    socket.connect(server.local_addr()?).await?;
    let (stop, shutdown) = oneshot::channel();
    let listener = tokio::spawn(runtime.serve(
        Some((server, SECRET.to_vec())),
        authorizer,
        repo,
        None,
        shutdown,
    ));
    let non_eap = request(1, None, &[]);
    let bytes = exchange(&socket, &non_eap).await?;
    let reply = verify(&non_eap, &bytes)?;
    assert_eq!(reply.code, RadiusCode::AccessReject);
    assert!(
        !reply
            .attributes
            .iter()
            .any(|a| a.kind == attrs::EAP_MESSAGE)
    );

    // A forged initial request cannot reserve the only TLS slot.
    let mut forged = request(2, None, IDENTITY);
    *forged.last_mut().context("signed request")? ^= 1;
    socket.send(&forged).await?;
    let result = drive_eap_tls(
        tls,
        version,
        mapped && !storage_error,
        RadiusTlsProfile::Rfc6614,
        async |wire| {
            let response = exchange(&socket, wire).await?;
            if parse_radius_packet(&response)?.code == RadiusCode::AccessAccept {
                ensure!(
                    exchange(&socket, wire).await? == response,
                    "UDP terminal Access-Accept replay changed"
                );
            }
            Ok(response)
        },
    )
    .await;
    stop.send(()).ok();
    listener.await?;
    result.map(|_| ())
}

fn decode_access_reply<'a>(
    profile: RadiusTlsProfile,
    request: &[u8],
    response: &'a [u8],
) -> anyhow::Result<(RadiusCode, Vec<RadiusAttribute<'a>>)> {
    Ok(match profile {
        RadiusTlsProfile::Rfc6614 => {
            let packet = verify(request, response)?;
            (packet.code, packet.attributes)
        }
        RadiusTlsProfile::RadiusV11 => {
            let packet = verify_v11(request, response)?;
            (packet.code, packet.attributes)
        }
    })
}

async fn drive_eap_tls(
    mut tls: ClientConnection,
    version: &'static SupportedProtocolVersion,
    accepted: bool,
    profile: RadiusTlsProfile,
    mut exchange: impl AsyncFnMut(&[u8]) -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<Vec<u8>> {
    let mut last_eap_id = IDENTITY[1];
    let make_request = |id, state: Option<&[u8]>, eap: &[u8]| match profile {
        RadiusTlsProfile::Rfc6614 => Ok(request(id, state, eap)),
        RadiusTlsProfile::RadiusV11 => request_v11(USER, id, state, eap, id % 2 == 0),
    };
    let mut latest = make_request(3, None, IDENTITY)?;
    for radius_id in 4..16 {
        let bytes = exchange(&latest).await?;
        let (code, attributes) = decode_access_reply(profile, &latest, &bytes)?;
        let values = |kind| {
            attributes
                .iter()
                .filter(move |attr| attr.kind == kind)
                .map(|attr| attr.value)
        };
        let eap = parse_eap_frame(
            &values(attrs::EAP_MESSAGE)
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
        )?;
        let keys: Vec<_> = values(attrs::VENDOR_SPECIFIC).collect();
        if code != RadiusCode::AccessChallenge {
            assert_eq!(eap.identifier, last_eap_id);
            assert_eq!(eap.length, 4);
            assert_eq!(values(attrs::STATE).count(), 0);
            if accepted {
                assert_eq!(code, RadiusCode::AccessAccept);
                assert_eq!(eap.code, EapCode::Success);
                let mut msk = [0; 128];
                if version.version == TLS13.version {
                    let mut marker = [1];
                    tls.reader().read_exact(&mut marker)?;
                    assert_eq!(marker, [0]);
                    tls.export_keying_material(
                        &mut msk,
                        b"EXPORTER_EAP_TLS_Key_Material",
                        Some(&[13]),
                    )?;
                } else {
                    tls.export_keying_material(&mut msk, b"client EAP encryption", None)?;
                }
                match profile {
                    RadiusTlsProfile::Rfc6614 => verify_keys(&keys, &latest, &msk[..64]),
                    RadiusTlsProfile::RadiusV11 => {
                        assert_eq!(keys.len(), 2);
                        for ((&attr, key), kind) in
                            keys.iter().zip(msk[..64].chunks_exact(32)).zip([17, 16])
                        {
                            assert_eq!(attr.len(), 38);
                            assert_eq!(attr[..6], [0, 0, 1, 55, kind, 34]);
                            assert_eq!(&attr[6..], key);
                        }
                    }
                }
            } else {
                assert_eq!(code, RadiusCode::AccessReject);
                assert_eq!(eap.code, EapCode::Failure);
                assert!(keys.is_empty());
                // Denial releases admission immediately, not only after expiry.
                let next = make_request(radius_id, None, IDENTITY)?;
                assert_eq!(
                    decode_access_reply(profile, &next, &exchange(&next).await?)?.0,
                    RadiusCode::AccessChallenge
                );
            }
            return Ok(latest);
        }
        assert!(keys.is_empty());
        assert_eq!(eap.code, EapCode::Request);
        let state = values(attrs::STATE)
            .next()
            .context("missing challenge State")?;
        match EapTlsPacket::parse(&eap, MAX_RADIUS_EAP_TLS_FRAME_SIZE)? {
            EapTlsPacket::Start => {}
            EapTlsPacket::Data {
                mut data,
                more_fragments: false,
                ..
            } => {
                while !data.is_empty() {
                    ensure!(tls.read_tls(&mut data)? > 0, "TLS reader stalled");
                    tls.process_new_packets()?;
                }
            }
            _ => anyhow::bail!("unexpected fragmentation in small TLS fixture"),
        }
        let mut data = Vec::new();
        while tls.wants_write() {
            ensure!(tls.write_tls(&mut data)? > 0, "TLS writer stalled");
        }
        let response = if data.is_empty() {
            EapTlsPacket::Ack
        } else {
            EapTlsPacket::Data {
                total_len: None,
                more_fragments: false,
                data: &data,
            }
        }
        .encode(
            EapCode::Response,
            eap.identifier,
            MAX_RADIUS_EAP_TLS_FRAME_SIZE,
        )?;
        let mut eap_wire = vec![response.code.as_byte(), response.identifier];
        eap_wire.extend(response.length.to_be_bytes());
        eap_wire.push(EapMethod::Tls.as_byte());
        eap_wire.extend(response.method_data);
        last_eap_id = eap.identifier;
        latest = make_request(radius_id, Some(state), &eap_wire)?;
    }
    anyhow::bail!("TLS exchange did not terminate")
}

#[tokio::test]
async fn mapped_leaf_accepts_with_signed_terminal_and_mppe_keys() -> anyhow::Result<()> {
    for version in [&TLS12, &TLS13] {
        drive_tls(version, true, false).await?;
    }
    Ok(())
}

#[tokio::test]
async fn unmapped_leaf_and_repository_error_reject_without_keys() -> anyhow::Result<()> {
    drive_tls(&TLS13, false, false).await?;
    drive_tls(&TLS13, true, true).await
}

#[tokio::test]
async fn disabled_eap_preserves_directory_assertion_and_rejects_eap() -> anyhow::Result<()> {
    let config = crate::tests::minimal_config();
    assert!(RadiusEapTls::new(&config.realms[0])?.is_none());
    let dir = tempfile::tempdir()?;
    let repo = Arc::new(
        AnyRepository::connect(
            dir.path()
                .join("users.json")
                .to_str()
                .context("test path")?,
        )
        .await?,
    );
    provision(&repo).await?;
    let authorizer = crate::build_radius_authorizer(repo, "corp", false);
    let context = RadiusAccessRequestContext::Udp(SocketAddr::from(([127, 0, 0, 1], 1812)));
    for (eap, code) in [
        (&[][..], RadiusCode::AccessAccept),
        (IDENTITY, RadiusCode::AccessReject),
    ] {
        let wire = request(1, None, eap);
        let response = handle_radius_access_request_bytes_with_authorizer(
            &wire,
            SECRET,
            context,
            authorizer.as_ref(),
        )
        .await?;
        let reply = verify(&wire, &response)?;
        assert_eq!(reply.code, code);
        if eap.is_empty() {
            assert!(
                reply
                    .attributes
                    .iter()
                    .any(|a| a.kind == attrs::SESSION_TIMEOUT && a.value == 3600u32.to_be_bytes())
            );
        } else {
            assert!(
                reply
                    .attributes
                    .iter()
                    .any(|a| a.kind == attrs::EAP_MESSAGE && a.value == [4, IDENTITY[1], 0, 4])
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn non_eap_requests_do_not_serialize_the_listener() -> anyhow::Result<()> {
    use std::{
        collections::HashSet,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use qid_network::server::RadiusAccessDecision;

    let dir = tempfile::tempdir()?;
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    // EAP-TLS must be enabled so `serve` owns the coordinator, even though this
    // test only exercises the ordinary (non-EAP) path.
    let _ = configure(dir.path(), realm, &TLS13, false)?;
    let db_dir = test_db_dir()?;
    let repo = Arc::new(
        AnyRepository::connect(&sqlite_test_url(&db_dir.path().join("concurrency.sqlite"))?)
            .await?,
    );
    repo.create_realm(
        &TenantId::from("default"),
        &RealmId::from("corp"),
        &realm.issuer,
        None,
    )
    .await?;
    let runtime = RadiusEapTls::new(realm)?.context("runtime not configured")?;

    // A UDP client may retransmit one RADIUS identifier; only the first copy
    // blocks so retries cannot fake overlap or consume every runtime worker.
    let entered = Arc::new(Mutex::new(HashSet::new()));
    let release = Arc::new(AtomicBool::new(false));
    let entered_auth = Arc::clone(&entered);
    let release_auth = Arc::clone(&release);
    let blocking: RadiusAccessAuthorizer = Arc::new(move |_, _, request| {
        let qid_network::server::RadiusAccessRequest::Legacy(request) = request else {
            panic!("expected legacy UDP request");
        };
        let first_for_identifier = entered_auth
            .lock()
            .expect("concurrency test request set")
            .insert(request.identifier);
        if first_for_identifier {
            let start = std::time::Instant::now();
            while !release_auth.load(Ordering::SeqCst) {
                if start.elapsed() > Duration::from_secs(15) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Box::pin(std::future::ready(RadiusAccessDecision::Reject {
            reply_message: "blocked".to_string(),
        }))
    });

    let server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let server_addr = server.local_addr()?;
    let (stop, shutdown) = oneshot::channel();
    let listener = tokio::spawn(runtime.serve(
        Some((server, SECRET.to_vec())),
        blocking,
        repo,
        None,
        shutdown,
    ));

    let wire_a = request(10, None, &[]);
    let wire_b = request(11, None, &[]);
    let release_clients = Arc::clone(&release);
    let exchange_once = |wire: Vec<u8>| {
        let release = Arc::clone(&release_clients);
        async move {
            let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            socket.connect(server_addr).await?;
            let mut response = vec![0; RADIUS_MAX_PACKET_LEN];

            // Keep retransmitting while the test deliberately holds the first
            // authorizer calls. Start the reply deadline only once they are
            // released; otherwise a slow runner can spend that deadline in
            // the synchronization phase and create a false missing-reply
            // failure after concurrency has already been established.
            loop {
                socket.send(&wire).await?;
                if release.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }

            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "request {} received no response before the deadline",
                        wire[1]
                    );
                }
                socket.send(&wire).await?;
                let retry =
                    (tokio::time::Instant::now() + Duration::from_millis(250)).min(deadline);
                match tokio::time::timeout_at(retry, socket.recv(&mut response)).await {
                    Ok(Ok(n)) => {
                        response.truncate(n);
                        return anyhow::Ok((wire, response));
                    }
                    Ok(Err(error)) => return Err(error.into()),
                    Err(_) => continue,
                }
            }
        }
    };
    let handle_a = tokio::spawn(exchange_once(wire_a));
    let handle_b = tokio::spawn(exchange_once(wire_b));

    // Both distinct request identifiers must enter concurrently. Retries of
    // one request cannot satisfy this; a serialized loop blocks before the
    // second identifier reaches the authorizer.
    let overlap = tokio::time::timeout(Duration::from_secs(10), async {
        while entered.lock().expect("concurrency test request set").len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // Release the blocking authorizer even when the overlap assertion times out.
    release.store(true, Ordering::SeqCst);
    overlap.context("non-EAP requests were serialized behind the listener loop")?;

    for handle in [handle_a, handle_b] {
        let (wire, response) = handle.await??;
        let reply = verify(&wire, &response)?;
        assert_eq!(reply.code, RadiusCode::AccessReject);
        assert!(
            !reply
                .attributes
                .iter()
                .any(|a| a.kind == attrs::EAP_MESSAGE)
        );
    }

    stop.send(()).ok();
    listener.await?;
    Ok(())
}
