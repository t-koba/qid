use super::*;
use serde_json::json;

const ID: &str = "https://RP.example:443/client?path=/../";
const CALLBACK: &str = "https://RP.example:443/%63b";

fn document(id: &str) -> Value {
    json!({"client_id":id,"redirect_uris":[CALLBACK]})
}

#[test]
fn exact_binding_and_defaults() -> Result<(), MetadataError> {
    let body = document(ID).to_string();
    let client = validate_public_code_client(ID, ID, body.as_bytes())?;
    assert_eq!(client.client_id, ID);
    assert_eq!(client.redirect_uris, BTreeSet::from([CALLBACK.to_owned()]));
    let other = "https://rp.example/client?path=/../";
    assert_eq!(
        validate_public_code_client(ID, other, body.as_bytes()).err(),
        Some(Invalid)
    );
    assert_eq!(
        validate_public_code_client(other, other, body.as_bytes()).err(),
        Some(MetadataError::ClientIdMismatch)
    );
    Ok(())
}

#[test]
fn rejects_invalid_identifiers_even_when_equal() {
    for id in [
        "http://rp.example/id",
        "https://rp.example",
        "https://rp.example/?id",
        "https:///rp.example/id",
        "https://@rp.example/id",
        "https://user@rp.example/id",
        "https://rp.example/id#",
        "https://rp.example/./id",
        "https://rp.example/a/.%2E/id",
        "https://rp.example/%2e/id",
        "https://rp.example/%zz",
        "https://rp.example/id[0]",
        "https://rp.example/i d",
        "https://rp.example:99999/id",
    ] {
        assert!(validate_public_code_client(id, id, document(id).to_string().as_bytes()).is_err());
    }
}

#[test]
fn selects_only_public_code() {
    let mut doc = document(ID);
    doc["grant_types"] = json!(["refresh_token", "authorization_code"]);
    doc["response_types"] = json!(["code", "token"]);
    doc["token_endpoint_auth_methods_supported"] = json!(["none", "private_key_jwt"]);
    let accepts =
        |doc: &Value| validate_public_code_client(ID, ID, doc.to_string().as_bytes()).is_ok();
    assert!(accepts(&doc));
    doc["jwks_uri"] = json!("https://client.example.com");
    assert!(accepts(&doc));
    doc["jwks_uri"] = json!("https://client.example.com/jwks.json");
    assert!(accepts(&doc));
    doc["token_endpoint_auth_method"] = json!("none");
    assert!(accepts(&doc));
    for (field, value) in [
        ("grant_types", json!(["refresh_token"])),
        ("response_types", json!(["code token"])),
        ("response_types", json!(["code", null])),
        ("redirect_uris", json!([])),
        (
            "redirect_uris",
            json!([CALLBACK, "https://rp.example/cb?code=x"]),
        ),
        ("token_endpoint_auth_method", json!("tls_client_auth")),
        (
            "token_endpoint_auth_methods_supported",
            json!(["none", "client_secret_basic"]),
        ),
        ("client_secret", json!(null)),
        (
            "token_endpoint_auth_methods_supported",
            json!(["private_key_jwt"]),
        ),
        ("jwks_uri", json!("http://client.example.com/keys")),
        ("jwks_uri", json!("https://user@client.example.com/keys")),
        ("jwks_uri", json!("https://client.example.com/%zz")),
        ("jwk", json!({})),
        ("jwks", json!({})),
    ] {
        let mut bad = doc.clone();
        bad[field] = value;
        assert_eq!(
            validate_public_code_client(ID, ID, bad.to_string().as_bytes()).err(),
            Some(Invalid),
            "{field}"
        );
    }
    for field in doc.as_object().into_iter().flat_map(|o| o.keys()) {
        let mut bad = doc.clone();
        bad[field] = Value::Null;
        assert_eq!(
            validate_public_code_client(ID, ID, bad.to_string().as_bytes()).err(),
            Some(Invalid),
            "{field}"
        );
    }
}

#[test]
fn rejects_nested_duplicates_without_exposing_input() {
    let body =
        format!(r#"{{"client_id":"{ID}","redirect_uris":["{CALLBACK}"],"extra":{{"x":1,"x":2}}}}"#);
    let Err(error) = validate_public_code_client(ID, ID, body.as_bytes()) else {
        panic!()
    };
    assert_eq!(error.to_string(), "invalid public client metadata");
}
