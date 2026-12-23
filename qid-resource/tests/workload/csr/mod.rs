use super::*;

pub(super) fn custom_lifetimes() -> WorkloadProtocolConfig {
    WorkloadProtocolConfig {
        jwt_svid_default_ttl_seconds: 7200,
        jwt_svid_min_ttl_seconds: 90,
        jwt_svid_max_ttl_seconds: 172_800,
        x509_default_ttl_seconds: 120,
        x509_min_ttl_seconds: 10,
        x509_max_ttl_seconds: 7200,
        ..Default::default()
    }
}

pub(super) fn assert_certificate_lifetime(pem: &str, expected: u64) {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
    assert_eq!(
        leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp(),
        expected as i64
    );
}

mod issuance;
mod lifetimes;
mod route_contract;
