use super::jwk_thumbprint;
use serde_json::json;

/// RFC 7638 section 3.1 example: the required members hash to the
/// published value no matter the order or extra members.
#[test]
fn rfc7638_rsa_example_vector() {
    let minimal = json!({
        "e": "AQAB",
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    });
    assert_eq!(
        jwk_thumbprint(&minimal).as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
    // The full RFC key carries `alg`/`kid` and unordered members without
    // changing the thumbprint.
    let full = json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    });
    assert_eq!(jwk_thumbprint(&full), jwk_thumbprint(&minimal));
}

#[test]
fn thumbprint_covers_ec_and_okp_required_members() {
    let ec = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo9_TMdyneIMg",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFy",
    });
    let first = jwk_thumbprint(&ec).expect("EC thumbprint");
    assert_eq!(first, "w3OCmSa067BTaQ51DzVLPh9Fn91UcB3pbdrp4KI--f0");
    // Member order and extra members do not affect the output.
    let reordered = json!({
        "kid": "extra",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFy",
        "kty": "EC",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo9_TMdyneIMg",
        "crv": "P-256",
    });
    assert_eq!(jwk_thumbprint(&reordered).as_deref(), Some(first.as_str()));

    let okp =
        json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
    let okp_print = jwk_thumbprint(&okp).expect("OKP thumbprint");
    assert_eq!(okp_print, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    assert_ne!(okp_print, first);
}

#[test]
fn thumbprint_rejects_unenrollable_or_incomplete_jwks() {
    // Unknown key type, missing/empty/non-string members, private
    // material (including symmetric `k`), and non-objects all yield None.
    for jwk in [
        json!({"kty": "AKP", "x": "abc"}),
        json!({"kty": "OKP", "crv": "Ed25519"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": ""}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": 7}),
        json!({"kty": "EC", "crv": "P-256", "x": "a"}),
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
        json!({"kty": "oct", "k": "secret"}),
        json!({"kty": " "}),
        json!({"n": "x"}),
        json!("not-an-object"),
    ] {
        assert_eq!(jwk_thumbprint(&jwk), None, "{jwk}");
    }
}
