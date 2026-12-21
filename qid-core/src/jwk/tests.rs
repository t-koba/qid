use super::thumbprint;
use serde_json::json;

const RFC7638_RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

/// RFC 7638 section 3.1: the required members hash to the published
/// value regardless of member order or extra members.
#[test]
fn rfc7638_rsa_example_vector() {
    let full = json!({
        "kty": "RSA",
        "n": RFC7638_RSA_N,
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    });
    assert_eq!(
        thumbprint(&full).as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
    let reordered = json!({
        "e": "AQAB",
        "kid": "ignored",
        "n": RFC7638_RSA_N,
        "kty": "RSA",
    });
    assert_eq!(thumbprint(&reordered), thumbprint(&full));
}

/// `oct` hashes exactly `k` and `kty`, nothing else.
#[test]
fn oct_hashes_only_k_and_kty() {
    let jwk = json!({"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "kid": "extra"});
    assert_eq!(
        thumbprint(&jwk).as_deref(),
        Some("k1JnWRfC-5zzmL72vXIuBgTLfVROXBakS4OmGcrMCoc")
    );
}

#[test]
fn rejects_non_object_unknown_kty_and_incomplete_members() {
    for jwk in [
        json!("not-an-object"),
        json!({"kty": "AKP", "x": "abc"}),
        json!({"kty": " "}),
        json!({"kty": "OKP", "crv": "Ed25519"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": ""}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": 7}),
        json!({"kty": "EC", "crv": "P-256", "x": "a"}),
        json!({"n": "x"}),
    ] {
        assert_eq!(thumbprint(&jwk), None, "{jwk}");
    }
}
