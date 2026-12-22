use super::*;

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
