use base64::Engine;
use qid_core::error::{QidError, QidResult};
use std::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct SyslogConfig {
    pub server: String,
    pub port: u16,
    pub protocol: SyslogProtocol,
    pub facility: String,
    pub app_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogProtocol {
    Udp,
    Tcp,
}

pub struct SyslogTransport;

pub fn syslog_send(config: &SyslogConfig, message: &str) -> QidResult<()> {
    let addr = format!("{}:{}", config.server, config.port);
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| QidError::Internal {
        message: format!("syslog UDP socket bind failed: {e}"),
    })?;
    let formatted = format_syslog_message(config, message);
    socket
        .send_to(formatted.as_bytes(), &addr)
        .map_err(|e| QidError::Internal {
            message: format!("syslog UDP send failed: {e}"),
        })?;
    Ok(())
}

fn format_syslog_message(config: &SyslogConfig, message: &str) -> String {
    let pri = match config.facility.as_str() {
        "auth" => 4,
        "authpriv" => 10,
        "daemon" => 3,
        "local0" | "local1" | "local2" | "local3" | "local4" | "local5" | "local6" | "local7" => 16,
        _ => 1,
    };
    format!("<{pri}>1 {message}")
}

impl SyslogTransport {
    pub fn send(config: &SyslogConfig, message: &str) -> QidResult<()> {
        syslog_send(config, message)
    }
}

pub fn init_syslog_logging(config: SyslogConfig) -> QidResult<()> {
    tracing::info!(
        "syslog transport configured: {}:{} via {:?} (facility={}, app={})",
        config.server,
        config.port,
        config.protocol,
        config.facility,
        config.app_name,
    );
    Ok(())
}

pub fn signed_syslog_message(message: &str, private_key_pem: &[u8]) -> QidResult<String> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::sha2::Sha256 as RsaSha256;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let pem = std::str::from_utf8(private_key_pem).map_err(|_| QidError::BadRequest {
        message: "PEM is not valid UTF-8".to_string(),
    })?;
    let key = rsa::PrivateKey::from_pkcs8_pem(pem).map_err(|e| QidError::Crypto {
        message: format!("RSA key parse failed: {e}"),
    })?;
    let sig_signing_key = rsa::pkcs1v15::SigningKey::<RsaSha256>::new(key);
    let mut rng = getrandom::SysRng;
    let signature = sig_signing_key
        .try_sign_with_rng(&mut rng, message.as_bytes())
        .map_err(|e| QidError::Crypto {
            message: format!("RSA signing failed: {e}"),
        })?;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    Ok(format!("{message} ::SIGNED::{sig_b64}"))
}

#[cfg(test)]
#[path = "syslog/tests.rs"]
mod tests;
