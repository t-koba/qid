//! Minimal RFC 9421 signing helpers shared by the AAuth end-to-end tests.
//!
//! Included by path from each test binary, like the other support modules.

pub fn hwk(public_jwk: &serde_json::Value) -> String {
    use base64::Engine as _;
    format!(
        "hwk={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(public_jwk).unwrap())
    )
}

pub fn signature_input(label: &str, components: &[&str], created: u64, alg: &str) -> String {
    format!(
        "{label}=({});created={created};alg=\"{alg}\"",
        components
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

pub fn signature_value(label: &str, raw: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "{label}=:{}:",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

pub fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
    let signature: p256::ecdsa::Signature = signing.sign(message);
    signature.to_bytes().to_vec()
}
