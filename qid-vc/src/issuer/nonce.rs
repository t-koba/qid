/// Bounded lifetime of an OID4VCI standard credential proof nonce (`c_nonce`).
/// Applies to both `jwt_vc_json` and `dc+sd-jwt`.
///
/// The Nonce Endpoint returns this value as `c_nonce_expires_in` and the
/// shared cache enforces the same TTL. Consumption additionally checks the
/// stored issue time so expiry does not depend on cache eviction timing.
pub const OID4VCI_NONCE_TTL_SECONDS: u64 = 300;

/// Upper bound for a presented `c_nonce` value.
///
/// Issued nonces are short base64url strings; the bound keeps attacker-sized
/// cache keys out of the shared cache. Longer values fail closed as unusable.
pub const OID4VCI_NONCE_MAX_LENGTH: usize = 256;

/// Cache key for a single-use OID4VCI proof nonce.
///
/// Length-prefixing keeps the encoding unambiguous when realm ids or nonce
/// values contain separator characters. The realm id scopes the nonce to its
/// issuer/realm so a nonce issued for one realm never validates in another.
pub fn oid4vci_nonce_key(realm_id: &str, nonce: &str) -> String {
    format!(
        "oid4vci:c_nonce:{}:{}:{}:{}",
        realm_id.len(),
        realm_id,
        nonce.len(),
        nonce
    )
}

/// Request path of the Nonce Endpoint for an issuer identifier.
///
/// The path appends the issuer's own path (if any) to `/vc/v1/nonce`, mirroring
/// how issuer metadata appends it to `/.well-known/openid-credential-issuer`.
/// The root issuer (`https://id.example.com`) maps to `/vc/v1/nonce`.
pub(crate) fn nonce_request_path_for_issuer(issuer: &str) -> Option<String> {
    let suffix = issuer_path_suffix(issuer)?;
    Some(format!("/vc/v1/nonce{suffix}"))
}

/// Absolute Nonce Endpoint URL advertised in issuer metadata.
pub(crate) fn nonce_endpoint_for_issuer(base_url: &str, issuer: &str) -> Option<String> {
    let suffix = issuer_path_suffix(issuer)?;
    Some(format!(
        "{}/vc/v1/nonce{suffix}",
        base_url.trim_end_matches('/')
    ))
}

fn issuer_path_suffix(issuer: &str) -> Option<String> {
    if issuer.contains('?') || issuer.contains('#') {
        return None;
    }
    let (_, authority_and_path) = issuer.split_once("://")?;
    let path = authority_and_path
        .find('/')
        .map(|path_start| &authority_and_path[path_start..])
        .unwrap_or("");
    Some(path.to_string())
}
