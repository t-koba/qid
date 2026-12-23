use super::*;

#[tokio::test]
async fn issuance_without_subject_secret_is_unsupported_and_hidden() {
    let fixture = fixture_without_secret().await;
    let now = qid_core::util::now_seconds();
    let grant = approve_fixture_grant(&fixture, now, "no-secret").await;
    assert!(grant.is_active_at(qid_core::util::now_seconds()));
    // Discovery omits the endpoint when no subject secret is configured.
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_METADATA_PATH,
        host.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["issuer"], ISSUER);
    assert_eq!(
        json["jwks_uri"],
        format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
    );
    assert!(
        json.get("person_token_endpoint").is_none(),
        "endpoint must stay hidden without a subject secret, got {json}"
    );
    // The active grant then fails closed instead of issuing.
    let (status, _, json) = post_with_grant(&fixture, now + 5, "issue").await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{json}");
    assert_eq!(json["error"], "unsupported");
    assert!(json.get("person_token").is_none());
    fixture.close().await;
}

#[tokio::test]
async fn end_to_end_token_verifies_externally_against_advertised_jwks() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};

    // ES256 issuing fixture: the resource side sees only the advertised
    // JWKS, never the signer itself.
    let fixture = es256_issuing_fixture().await;
    let now = qid_core::util::now_seconds();
    // Open and approve a consent interaction, then issue through the
    // active grant.
    approve_fixture_grant(&fixture, now, "open").await;
    let mut host = HeaderMap::new();
    host.insert("host", HeaderValue::from_static("ps.example.com"));
    let (status, _, metadata) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_METADATA_PATH,
        host.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{metadata}");
    assert_eq!(
        metadata["person_token_endpoint"],
        format!("{ISSUER}{PERSON_TOKEN_PATH}")
    );
    let (status, headers, json) = post_with_grant(&fixture, now + 4, "again").await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    let token = json["person_token"].as_str().expect("person_token");
    let expires_in = json["expires_in"].as_u64().expect("expires_in");

    // External resource-side verification uses only the advertised JWKS
    // fetched through the router on the Person Server host.
    let (status, _, advertised_jwks) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_JWKS_PATH,
        host,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{advertised_jwks}");
    let keys = advertised_jwks["keys"].as_array().expect("jwks keys");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT");
    let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
    assert_eq!(header["typ"].as_str(), Some("aa-person+jwt"));
    assert_eq!(header["alg"].as_str(), Some("ES256"));
    let kid = header["kid"].as_str().expect("kid");
    let signing_key = keys
        .iter()
        .find(|key| key["kid"].as_str() == Some(kid))
        .expect("advertised signing key");
    let decoding = DecodingKey::from_ec_components(
        signing_key["x"].as_str().expect("x"),
        signing_key["y"].as_str().expect("y"),
    )
    .expect("advertised EC key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[RESOURCE]);
    validation.set_issuer(&[ISSUER]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let verified = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
        .expect("external signature verification");
    let claims = verified.claims.as_object().expect("claims object");
    assert_eq!(claims["iss"].as_str(), Some(ISSUER));
    assert_eq!(claims["aud"].as_str(), Some(RESOURCE));
    assert_eq!(claims["dwk"].as_str(), Some("aauth-person.json"));
    let expected_sub =
        qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
            .expect("directed sub");
    assert_eq!(claims["sub"].as_str(), Some(expected_sub.as_str()));
    let enrolled_thumbprint =
        qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("enrolled thumbprint");
    assert_eq!(
        qid_core::aauth::jwk_thumbprint(&claims["cnf"]["jwk"]),
        Some(enrolled_thumbprint)
    );
    let iat = claims["iat"].as_u64().expect("iat");
    let exp = claims["exp"].as_u64().expect("exp");
    assert!(exp > now, "token must not already be expired");
    assert!(exp <= iat + 3600, "token lives at most one hour");
    assert_eq!(expires_in, exp - iat);

    // Negatives: a tampered signature fails, and the token does not
    // validate for a different resource audience.
    let mut tampered = token.to_owned();
    let last = tampered.pop().expect("signature");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(&tampered, &decoding, &validation).is_err(),
        "tampered signature must not verify"
    );
    let mut wrong_audience = Validation::new(Algorithm::ES256);
    wrong_audience.set_audience(&["https://other.example.com"]);
    wrong_audience.set_issuer(&[ISSUER]);
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &wrong_audience).is_err(),
        "wrong audience must not validate"
    );
    fixture.close().await;
}
