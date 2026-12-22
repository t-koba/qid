use super::*;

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
