use super::*;

fn inflate_token_status_lst(lst: &str) -> Vec<u8> {
    use std::io::Read;
    let compressed = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        lst.as_bytes(),
    )
    .unwrap();
    let mut decoder = flate2::read::ZlibDecoder::new(&compressed[..]);
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).unwrap();
    bytes
}

fn token_status_bit_is_set(bitstring: &[u8], index: usize) -> bool {
    bitstring[index / 8] & (1 << (index % 8)) != 0
}

fn decode_jwt_header(token: &str) -> serde_json::Value {
    let header_part = token.split('.').next().unwrap();
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        header_part.as_bytes(),
    )
    .unwrap();
    serde_json::from_slice(&decoded).unwrap()
}

async fn issue_private_credential(
    app: &Router,
    access_token: &str,
    holder_label: &str,
    nonce: &str,
) -> serde_json::Value {
    let holder_key = generate_es256(holder_label).unwrap();
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub", "email", "name"],
                "selectively_disclosed_claims": ["email"],
                "lifetime_seconds": 900,
                "holder_jwk": holder_key.public_jwk,
                "proof": { "jwt": proof },
                "nonce": nonce
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn issued_private_credential_embeds_token_status_list_pointer() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;

    let first = issue_private_credential(
        &app,
        &access_token,
        "status-list-first",
        "status-list-nonce-1",
    )
    .await;
    let first_jwt = first["credential"].as_str().unwrap();
    let first_vc = state.vc_issuer_signers["test"]
        .decode_signature_only(first_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    assert_eq!(
        first_vc["status"]["status_list"]["idx"], 0,
        "first credential of the issuer takes index 0"
    );
    assert_eq!(
        first_vc["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    // Legacy per-credential status fields stay intact.
    assert_eq!(
        first_vc["status"]["status_list_uri"],
        format!(
            "https://id.example.com/vc/v1/status/{}",
            first_vc["status"]["credential_id"].as_str().unwrap()
        )
    );

    let second = issue_private_credential(
        &app,
        &access_token,
        "status-list-second",
        "status-list-nonce-2",
    )
    .await;
    let second_jwt = second["credential"].as_str().unwrap();
    let second_vc = state.vc_issuer_signers["test"]
        .decode_signature_only(second_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    assert_eq!(second_vc["status"]["status_list"]["idx"], 1);
    assert_eq!(
        second_vc["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    db.close().await;
}

#[tokio::test]
async fn token_status_list_endpoint_serves_signed_list_and_reflects_revocation() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let issued = issue_private_credential(
        &app,
        &access_token,
        "status-list-endpoint",
        "status-list-nonce-3",
    )
    .await;
    let credential_jwt = issued["credential"].as_str().unwrap();
    let vc = state.vc_issuer_signers["test"]
        .decode_signature_only(credential_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    let credential_id = vc["status"]["credential_id"].as_str().unwrap().to_string();
    let idx = vc["status"]["status_list"]["idx"].as_u64().unwrap() as usize;

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/test")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    assert_eq!(
        list_response.headers()["content-type"],
        "application/statuslist+jwt"
    );
    let list_bytes = list_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let list_jwt = String::from_utf8(list_bytes.to_vec()).unwrap();

    let header = decode_jwt_header(&list_jwt);
    assert_eq!(header["typ"], "statuslist+jwt");
    // Signature verifies with the realm's VC issuer key.
    let list_claims = state.vc_issuer_signers["test"]
        .decode_signature_only(&list_jwt)
        .unwrap()
        .claims;
    assert_eq!(list_claims.iss.as_deref(), Some("https://id.example.com"));
    // Draft section 5.1: `sub` equals the list URI carried in credentials.
    assert_eq!(
        list_claims.sub.as_deref(),
        Some(vc["status"]["status_list"]["uri"].as_str().unwrap())
    );
    assert_eq!(list_claims.extra["status_list"]["bits"], 1);
    assert_eq!(
        list_claims.exp.unwrap() - list_claims.iat.unwrap(),
        300,
        "status list lifetime is iat + 300"
    );
    let before =
        inflate_token_status_lst(list_claims.extra["status_list"]["lst"].as_str().unwrap());
    assert!(
        !token_status_bit_is_set(&before, idx),
        "credential bit is clear before revocation"
    );

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{credential_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "account_closed" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/test")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_bytes = list_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let list_claims = state.vc_issuer_signers["test"]
        .decode_signature_only(String::from_utf8(list_bytes.to_vec()).unwrap().as_str())
        .unwrap()
        .claims;
    let after = inflate_token_status_lst(list_claims.extra["status_list"]["lst"].as_str().unwrap());
    assert!(
        token_status_bit_is_set(&after, idx),
        "credential bit is set after revocation"
    );
    db.close().await;
}

#[tokio::test]
async fn token_status_list_endpoint_returns_404_for_unknown_realm() {
    let (app, _state, _user, db) = setup().await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/no-such-realm")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
