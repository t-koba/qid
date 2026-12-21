//! HMAC-Based One-Time Password (RFC 4226) + OCRA (RFC 6287).

use hmac::{Hmac, Mac};
use qid_core::error::{QidError, QidResult};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub fn hotp_generate(secret: &[u8], counter: u64, digits: u32) -> QidResult<String> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| QidError::Crypto {
        message: "HOTP key init failed".to_string(),
    })?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = (result[19] & 0x0f) as usize;
    let code = ((result[offset] & 0x7f) as u32) << 24
        | (result[offset + 1] as u32) << 16
        | (result[offset + 2] as u32) << 8
        | (result[offset + 3] as u32);
    let mod_val = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        code % mod_val,
        width = digits as usize
    ))
}

pub fn hotp_verify(secret: &[u8], counter: u64, code: &str, digits: u32) -> QidResult<bool> {
    let expected = hotp_generate(secret, counter, digits)?;
    Ok(expected == code)
}

#[cfg(test)]
#[path = "hotp/tests.rs"]
mod tests;
