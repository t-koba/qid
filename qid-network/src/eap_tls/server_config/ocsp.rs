use std::{
    fs,
    time::{Duration, Instant, SystemTime},
};

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use der::{
    Decode, Encode, Reader, SliceReader, Tag, Tagged,
    asn1::{AnyRef, BitStringRef, ObjectIdentifier},
    oid::AssociatedOid,
};
use qid_core::{config::EapTlsServerOcspFreshness, error::QidResult};
use rustls::{crypto::WebPkiSupportedAlgorithms, pki_types::CertificateDer};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId,
    ResponseData, SingleResponse,
};
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension, parse_x509_certificate,
    time::ASN1Time, x509::SubjectPublicKeyInfo,
};

use super::invalid;

const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OCSP_NOCHECK_OID: &str = "1.3.6.1.5.5.7.48.1.5";

type Check<T> = Result<T, &'static str>;

pub(super) struct ValidatedStaple {
    pub response: Vec<u8>,
    pub next_update: Duration,
    pub expires_at: Instant,
}

pub(super) fn read(
    path: &str,
    chain: &[CertificateDer<'_>],
    policy: EapTlsServerOcspFreshness,
    algorithms: &WebPkiSupportedAlgorithms,
) -> QidResult<ValidatedStaple> {
    let bytes = fs::read(path).map_err(|e| invalid(path, e))?;
    let load_started = Instant::now();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|e| invalid(path, e))?;
    let next_update =
        validate(&bytes, chain, policy, now, algorithms).map_err(|reason| invalid(path, reason))?;
    let remaining = next_update
        .checked_sub(now)
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| invalid(path, "OCSP response expired while loading"))?;
    let expires_at = load_started
        .checked_add(remaining)
        .ok_or_else(|| invalid(path, "OCSP expiry is not representable"))?;
    Ok(ValidatedStaple {
        response: bytes,
        next_update,
        expires_at,
    })
}

pub(super) fn validate(
    bytes: &[u8],
    chain: &[CertificateDer<'_>],
    policy: EapTlsServerOcspFreshness,
    now: Duration,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<Duration, &'static str> {
    let response = OcspResponse::from_der(bytes).map_err(|_| "invalid OCSP DER")?;
    let payload = response
        .response_bytes
        .filter(|payload| {
            response.response_status == OcspResponseStatus::Successful
                && payload.response_type == BasicOcspResponse::OID
        })
        .ok_or("expected a successful Basic OCSP response")?;
    let bytes = payload.response.as_bytes();
    let basic =
        BasicOcspResponse::from_der(bytes).map_err(|_| "invalid Basic OCSP response DER")?;
    let data = &basic.tbs_response_data;
    if data.responses.is_empty() {
        return Err("OCSP response contains no certificate statuses");
    }
    let (leaf_der, rest) = chain.split_first().ok_or("missing server leaf")?;
    let leaf = certificate(leaf_der)?;
    let now_cert = cert_time(now)?;
    let produced_at = cert_time(data.produced_at.0.to_unix_duration())?;
    let issuer = rest
        .iter()
        .filter_map(|der| certificate(der).ok())
        .find(|cert| {
            cert.is_ca()
                && cert.validity().is_valid_at(now_cert)
                && cert.validity().is_valid_at(produced_at)
                && cert
                    .key_usage()
                    .is_ok_and(|usage| usage.is_none_or(|ku| ku.value.key_cert_sign()))
                && issued_by(&leaf, leaf_der, cert, algorithms)
        })
        .ok_or("server chain is missing a usable issuer of the server leaf")?;

    let mut matching = None;
    for single in &data.responses {
        if matches_leaf(&single.cert_id, &leaf, &issuer)? && matching.replace(single).is_some() {
            return Err("OCSP response contains multiple statuses for the server leaf");
        }
    }
    let single = matching.ok_or("OCSP CertID does not match the server leaf and issuer")?;
    if !matches!(single.cert_status, CertStatus::Good(_)) {
        return Err("OCSP status for the server leaf is not Good");
    }
    if [
        data.response_extensions.as_deref(),
        single.single_extensions.as_deref(),
    ]
    .into_iter()
    .flatten()
    .flatten()
    .any(|ext| ext.critical)
    {
        return Err("OCSP response has an unsupported critical extension");
    }
    let next_update = check_freshness(data, single, policy, now)?;

    let signed_by = |cert: &X509Certificate<'_>| {
        responder_matches(&data.responder_id, cert)
            && verify_signed(bytes, cert.public_key(), algorithms)
    };
    if signed_by(&issuer) && allows_ocsp_signing(&issuer) {
        return Ok(next_update);
    }
    for cert in basic.certs.iter().flatten() {
        let der = cert
            .to_der()
            .map_err(|_| "invalid embedded OCSP responder certificate DER")?;
        let cert = certificate(&der)?;
        if signed_by(&cert)
            && critical_extensions_supported(&cert)
            && cert.validity().is_valid_at(produced_at)
            && cert.validity().is_valid_at(now_cert)
            && cert
                .extended_key_usage()
                .is_ok_and(|eku| eku.is_some_and(|eku| eku.value.ocsp_signing))
            && has_ocsp_no_check(&cert)
            && allows_ocsp_signing(&cert)
            && issued_by(&cert, &der, &issuer, algorithms)
        {
            return Ok(next_update);
        }
    }
    Err("OCSP signature is invalid, unsupported, or not from an authorized responder")
}

fn critical_extensions_supported(cert: &X509Certificate<'_>) -> bool {
    cert.extensions().iter().all(|extension| {
        !extension.critical
            || !matches!(
                extension.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. }
                    | ParsedExtension::ParseError { .. }
                    | ParsedExtension::Unparsed
            )
    })
}

fn has_ocsp_no_check(cert: &X509Certificate<'_>) -> bool {
    let mut extensions = cert
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == OCSP_NOCHECK_OID);
    let Some(extension) = extensions.next() else {
        return false;
    };
    extensions.next().is_none() && !extension.critical && extension.value == [0x05, 0x00]
}

fn allows_ocsp_signing(cert: &X509Certificate<'_>) -> bool {
    cert.key_usage()
        .is_ok_and(|usage| usage.is_none_or(|ku| ku.value.digital_signature()))
}

fn certificate(der: &[u8]) -> Check<X509Certificate<'_>> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        _ => Err("invalid X.509 certificate DER"),
    }
}

fn cert_time(time: Duration) -> Check<ASN1Time> {
    time.as_secs()
        .try_into()
        .ok()
        .and_then(|secs| ASN1Time::from_timestamp(secs).ok())
        .ok_or("unrepresentable certificate validation time")
}

fn issued_by(
    cert: &X509Certificate<'_>,
    der: &[u8],
    issuer: &X509Certificate<'_>,
    algorithms: &WebPkiSupportedAlgorithms,
) -> bool {
    cert.issuer().as_raw() == issuer.subject().as_raw()
        && cert.signature == cert.signature_algorithm
        && verify_signed(der, issuer.public_key(), algorithms)
}

// Both Certificate and BasicOCSPResponse start with the signed DER object,
// then its AlgorithmIdentifier and signature. Verify the original TBS bytes.
fn verify_signed(
    der: &[u8],
    key: &SubjectPublicKeyInfo<'_>,
    algorithms: &WebPkiSupportedAlgorithms,
) -> bool {
    fn sequence_content(value: AnyRef<'_>) -> der::Result<&[u8]> {
        value.tag().assert_eq(Tag::Sequence)?;
        Ok(value.value())
    }
    fn fields(der: &[u8]) -> der::Result<(&[u8], &[u8], BitStringRef<'_>)> {
        let mut fields = SliceReader::new(sequence_content(AnyRef::from_der(der)?)?)?;
        let tbs = fields.tlv_bytes()?;
        let algorithm = sequence_content(AnyRef::decode(&mut fields)?)?;
        Ok((tbs, algorithm, BitStringRef::decode(&mut fields)?))
    }
    let key = AnyRef::from_der(key.raw).and_then(|spki| {
        spki.sequence(|fields| {
            let algorithm = sequence_content(AnyRef::decode(fields)?)?;
            Ok((algorithm, BitStringRef::decode(fields)?))
        })
    });
    let (Ok((tbs, algorithm, signature)), Ok((key_algorithm, public_key))) = (fields(der), key)
    else {
        return false;
    };
    let (Some(signature), Some(public_key)) = (signature.as_bytes(), public_key.as_bytes()) else {
        return false;
    };
    algorithms.all.iter().any(|alg| {
        alg.signature_alg_id().as_ref() == algorithm
            && alg.public_key_alg_id().as_ref() == key_algorithm
            && alg.verify_signature(public_key, tbs, signature).is_ok()
    })
}

fn matches_leaf(
    id: &CertId,
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Check<bool> {
    if id.serial_number.as_bytes() != leaf.raw_serial() {
        return Ok(false);
    }
    let algorithm = match id.hash_algorithm.oid {
        SHA1_OID => &SHA1_FOR_LEGACY_USE_ONLY,
        SHA256_OID => &SHA256,
        _ => return Err("unsupported OCSP CertID hash algorithm"),
    };
    if id
        .hash_algorithm
        .parameters
        .as_ref()
        .is_some_and(|p| !p.is_null())
    {
        return Err("invalid OCSP CertID hash parameters");
    }
    // RFC 6960 hashes the leaf's DER issuer Name and the issuer's public-key bits.
    Ok(
        id.issuer_name_hash.as_bytes()
            == digest::digest(algorithm, leaf.issuer().as_raw()).as_ref()
            && id.issuer_key_hash.as_bytes()
                == digest::digest(algorithm, &issuer.public_key().subject_public_key.data).as_ref(),
    )
}

fn responder_matches(id: &ResponderId, cert: &X509Certificate<'_>) -> bool {
    match id {
        ResponderId::ByName(name) => name
            .to_der()
            .is_ok_and(|der| der == cert.subject().as_raw()),
        ResponderId::ByKey(hash) => {
            hash.as_bytes()
                == digest::digest(
                    &SHA1_FOR_LEGACY_USE_ONLY,
                    &cert.public_key().subject_public_key.data,
                )
                .as_ref()
        }
    }
}

fn check_freshness(
    data: &ResponseData,
    response: &SingleResponse,
    policy: EapTlsServerOcspFreshness,
    now: Duration,
) -> Check<Duration> {
    let produced = data.produced_at.0.to_unix_duration();
    let this = response.this_update.0.to_unix_duration();
    let next = response
        .next_update
        .ok_or("OCSP response requires nextUpdate")?
        .0
        .to_unix_duration();
    if this > produced
        || produced >= next
        || produced > now.saturating_add(Duration::from_secs(policy.clock_skew_seconds.into()))
    {
        return Err(
            "OCSP thisUpdate, producedAt, and nextUpdate are out of order or in the future",
        );
    }
    if next <= now {
        return Err("OCSP response is expired");
    }
    if next - this > Duration::from_secs(policy.max_validity_seconds.into()) {
        return Err("OCSP validity interval exceeds configured maximum");
    }
    Ok(next)
}
