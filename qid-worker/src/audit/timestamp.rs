use super::types::*;
use crate::hex_sha256;
use qid_core::error::{QidError, QidResult};
use sha2::{Digest, Sha256};
use sigstore_tsa::verify::{parse_timestamp_token, verify_timestamp_response};
use sigstore_tsa::{AlgorithmIdentifier, Asn1MessageImprint, TimeStampReq, VerifyOpts};

const MAX_TIMESTAMP_RESPONSE_BYTES: usize = 1024 * 1024;

pub(super) async fn request_and_verify_timestamp(
    body: &[u8],
    config: &AuditTimestampConfig,
    token_key: String,
) -> QidResult<(Vec<u8>, AuditTimestampEvidence)> {
    let url = reqwest::Url::parse(&config.url).map_err(|error| QidError::Config {
        message: format!("RFC 3161 TSA URL is invalid: {error}"),
    })?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(QidError::Config {
            message: "RFC 3161 TSA URL must be an absolute https:// URL".to_string(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(QidError::Config {
            message: "RFC 3161 TSA URL must not contain user information".to_string(),
        });
    }
    if config.timeout_seconds == 0 {
        return Err(QidError::Config {
            message: "RFC 3161 TSA timeout_seconds must be greater than zero".to_string(),
        });
    }
    if config.trusted_roots_der.is_empty() || config.trusted_roots_der.iter().any(Vec::is_empty) {
        return Err(QidError::Config {
            message: "RFC 3161 TSA trusted roots must not be empty".to_string(),
        });
    }

    let digest = Sha256::digest(body);
    let request = TimeStampReq::new(Asn1MessageImprint::new(
        AlgorithmIdentifier::sha256(),
        digest.to_vec(),
    ));
    let request_der = request.to_der().map_err(|error| QidError::Crypto {
        message: format!("failed to encode RFC 3161 request: {error}"),
    })?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(config.timeout_seconds))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| QidError::Internal {
            message: format!("failed to build RFC 3161 TSA client: {error}"),
        })?;
    let mut response = client
        .post(url)
        .header("Content-Type", "application/timestamp-query")
        .header("Accept", "application/timestamp-reply")
        .body(request_der)
        .send()
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RFC 3161 TSA request failed: {error}"),
        })?;
    if !response.status().is_success() {
        return Err(QidError::Internal {
            message: format!("RFC 3161 TSA returned HTTP status {}", response.status()),
        });
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/timestamp-reply"))
    {
        return Err(QidError::Crypto {
            message: format!(
                "RFC 3161 TSA returned invalid content type: {}",
                content_type.unwrap_or("missing")
            ),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_TIMESTAMP_RESPONSE_BYTES as u64)
    {
        return Err(QidError::Crypto {
            message: "RFC 3161 TSA response exceeds the size limit".to_string(),
        });
    }
    let mut token = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| QidError::Internal {
        message: format!("failed to read RFC 3161 TSA response: {error}"),
    })? {
        if token.len().saturating_add(chunk.len()) > MAX_TIMESTAMP_RESPONSE_BYTES {
            return Err(QidError::Crypto {
                message: "RFC 3161 TSA response exceeds the size limit".to_string(),
            });
        }
        token.extend_from_slice(&chunk);
    }

    let (tst_info, _) = parse_timestamp_token(&token).map_err(|error| QidError::Crypto {
        message: format!("failed to parse RFC 3161 TSA response: {error}"),
    })?;
    if tst_info.nonce != request.nonce {
        return Err(QidError::Crypto {
            message: "RFC 3161 TSA response nonce does not match the request".to_string(),
        });
    }
    let roots = config
        .trusted_roots_der
        .iter()
        .cloned()
        .map(rustls_pki_types::CertificateDer::from)
        .collect();
    let verified = verify_timestamp_response(&token, body, VerifyOpts::new().with_roots(roots))
        .map_err(|error| QidError::Crypto {
            message: format!("RFC 3161 TSA response verification failed: {error}"),
        })?;
    let generated_at = u64::try_from(verified.time.as_second()).map_err(|_| QidError::Crypto {
        message: "RFC 3161 TSA generation time is before the Unix epoch".to_string(),
    })?;
    let evidence = AuditTimestampEvidence {
        tsa_url: config.url.clone(),
        generated_at,
        token_sha256: hex_sha256(&token),
        token_key,
    };
    Ok((token, evidence))
}

#[cfg(test)]
#[path = "timestamp_tests.rs"]
mod timestamp_tests;
