use super::*;

const SAML_TEST_CERTIFICATE_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUBklt5yFAf9IfAMSY3gfu71ytLNkwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjA2MjMxNjAwMThaFw0yNzA2MjMxNjAw
MThaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC+s1dflRD/3v+RyxIvc38/kZqJOiihSPSgAn5bxza4TLK7WSwzFS4S4kaG
wdYecsP9LB6NrOl2Hfx5y1nBOQQLHbQGMt9gzToVHcofQLn+2qqlOqtilGaNfYm6
FURG71zn1WLgDT1cUuwHUjSLKjsIPuS12+mKwseyqK17g/VSWHs9aDTHZyzxAQjd
v+4pD4r65We9L7N7ZWCogjBFmFrkExsn7csH1tMWgq5SQtuJzH4ksq8+iW+1uRoL
5lg1gE9ICpogIAOtQhTMCvhmlJ0go5+eB2aX999ejTLkbllGG7L4Q3/wZ3j9bq7/
jH4ElAfwASJn97wjePmVisPLzq+NAgMBAAGjUzBRMB0GA1UdDgQWBBRSr8sT8LIG
mRyacAk/70h0hB1PCzAfBgNVHSMEGDAWgBRSr8sT8LIGmRyacAk/70h0hB1PCzAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBfqg5gAEXnXeEkQuNf
CqEMxeueHdLbRFAx36DgKVLju79dQthuzf1ivjBcxxIoXrA+Nfi1/cTxOH9nvEnk
1vxhuPxsvSriC9pyTeMaV5pqmUG0hvaGpyRw2UHn1b3dIhG2wCtbVIDMtzDOOB4w
VlgZPT+tfVzEVy9p2FTTJV62cwpo8+az/narUloBdH7sqK3Vdb0OLNFC4hvUaa03
YC/puz1Ykv6XmDxAOVTkZ+xLJncQq7+l942aYoDdnb0+U2RbFxnSdF3ldu7f+TpN
xXH34azFfDbpP5BnN1dZUOrFzmBUg/qlEXwe3eWCHGgA13q5p8PNw+SxETUnV9T6
Cw5L
-----END CERTIFICATE-----"#;

#[test]
fn saml_certificate_diagnostics_accept_pem_and_bare_base64() {
    let pem = SAML_TEST_CERTIFICATE_PEM;
    let bare_base64: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let now =
        x509_parser::time::ASN1Time::from_timestamp(1_800_000_000).expect("fixed test timestamp");

    for (purpose, certificate) in [
        (SamlCertificatePurpose::Signing, pem.to_string()),
        (SamlCertificatePurpose::Signing, bare_base64.clone()),
        (SamlCertificatePurpose::Encryption, bare_base64.clone()),
    ] {
        let check = check_saml_certificates_at("saml.test", &[certificate], purpose, now)
            .pop()
            .expect("one configured certificate yields one diagnostic");
        assert_eq!(check.status, CheckStatus::Ok, "{check:?}");
        assert!(check.message.contains("valid certificate"), "{check:?}");
    }

    let encryption_pem = check_saml_certificates_at(
        "saml.test",
        &[pem.to_string()],
        SamlCertificatePurpose::Encryption,
        now,
    )
    .pop()
    .expect("diagnostic");
    assert_eq!(encryption_pem.status, CheckStatus::Error);
    assert!(encryption_pem.message.contains("invalid base64"));
}

#[test]
fn saml_certificate_diagnostics_reject_malformed_and_preserve_validity_checks() {
    let pem = SAML_TEST_CERTIFICATE_PEM;
    let malformed_der = STANDARD.encode(b"not an X.509 certificate");
    let future =
        x509_parser::time::ASN1Time::from_timestamp(1_700_000_000).expect("fixed test timestamp");
    let valid =
        x509_parser::time::ASN1Time::from_timestamp(1_800_000_000).expect("fixed test timestamp");
    let expired_at =
        x509_parser::time::ASN1Time::from_timestamp(1_900_000_000).expect("fixed test timestamp");

    let malformed_base64 = check_saml_certificates_at(
        "saml.test",
        &["not base64!".to_string()],
        SamlCertificatePurpose::Signing,
        valid,
    )
    .pop()
    .expect("diagnostic");
    assert_eq!(malformed_base64.status, CheckStatus::Error);
    assert!(malformed_base64.message.contains("invalid base64"));

    let malformed_certificate = check_saml_certificates_at(
        "saml.test",
        &[malformed_der],
        SamlCertificatePurpose::Signing,
        valid,
    )
    .pop()
    .expect("diagnostic");
    assert_eq!(malformed_certificate.status, CheckStatus::Error);
    assert!(malformed_certificate.message.contains("invalid X.509"));

    let not_yet_valid = check_saml_certificates_at(
        "saml.test",
        &[pem.to_string()],
        SamlCertificatePurpose::Signing,
        future,
    )
    .pop()
    .expect("diagnostic");
    assert_eq!(not_yet_valid.status, CheckStatus::Warning);
    assert!(not_yet_valid.message.contains("not yet valid"));

    let expired = check_saml_certificates_at(
        "saml.test",
        &[pem.to_string()],
        SamlCertificatePurpose::Signing,
        expired_at,
    )
    .pop()
    .expect("diagnostic");
    assert_eq!(expired.status, CheckStatus::Error);
    assert!(expired.message.contains("certificate expired"));
}
