use super::*;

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
