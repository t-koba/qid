use super::*;

#[tokio::test]
async fn authorize_rejects_invalid_authorization_details_from_par() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:invalid-rar";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-invalid-rar",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "authorization_details": [
                {
                    "actions": ["initiate"],
                    "locations": ["https://payments.example.com"]
                }
            ]
        }),
    )
    .await;

    let response = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
