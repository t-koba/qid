use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qid_core::error::{QidError, QidResult};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha1 = Hmac<Sha1>;

const TOTP_DEFAULT_DIGITS: u32 = 6;

pub struct TotpVerifier {
    pub digits: u32,
    pub period: u64,
}

impl Default for TotpVerifier {
    fn default() -> Self {
        Self {
            digits: TOTP_DEFAULT_DIGITS,
            period: 30,
        }
    }
}

impl TotpVerifier {
    pub fn new(digits: u32, period: u64) -> Self {
        Self { digits, period }
    }

    pub fn generate_secret() -> String {
        let mut buf = [0u8; 20];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut buf);
        BASE32_NOPAD.encode(&buf)
    }

    pub fn generate_code(&self, secret: &str, timestamp: u64) -> QidResult<String> {
        let counter = timestamp / self.period;
        let code = compute_totp(secret, counter, self.digits)?;
        Ok(format!("{:0width$}", code, width = self.digits as usize))
    }

    pub fn current_code(&self, secret: &str) -> QidResult<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| QidError::Internal {
                message: format!("system time before unix epoch: {e}"),
            })?
            .as_secs();
        self.generate_code(secret, now)
    }

    pub fn verify(&self, secret: &str, code: &str) -> QidResult<bool> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| QidError::Internal {
                message: format!("system time before unix epoch: {e}"),
            })?
            .as_secs();
        // Check current and adjacent windows (±1 period)
        let timestamps = [
            now,
            now.saturating_sub(self.period),
            now.saturating_add(self.period),
        ];
        for ts in timestamps {
            let expected = self.generate_code(secret, ts)?;
            if qid_core::util::constant_time_eq(code.as_bytes(), expected.as_bytes()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn compute_totp(secret: &str, counter: u64, digits: u32) -> QidResult<u64> {
    let key = BASE32_NOPAD
        .decode(secret.as_bytes())
        .map_err(|e| QidError::Crypto {
            message: format!("invalid base32 TOTP secret: {e}"),
        })?;
    let mut mac = HmacSha1::new_from_slice(&key).map_err(|e| QidError::Crypto {
        message: format!("failed to initialize TOTP HMAC: {e}"),
    })?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = (result[19] & 0x0f) as usize;
    let code = ((result[offset] & 0x7f) as u64) << 24
        | (result[offset + 1] as u64) << 16
        | (result[offset + 2] as u64) << 8
        | result[offset + 3] as u64;
    Ok(code % 10u64.pow(digits))
}

#[cfg(test)]
#[path = "totp/tests.rs"]
mod tests;
