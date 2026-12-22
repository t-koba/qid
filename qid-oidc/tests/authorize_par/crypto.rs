use super::*;

pub(super) fn correct_password_hash() -> String {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        hash_password_with_params("correct-password", &Argon2idParams::new(8, 1, 1))
            .expect("test password hashing failed")
    })
    .clone()
}

pub(super) fn dpop_test_key() -> (String, qid_crypto::Jwk) {
    static KEY: OnceLock<(String, qid_crypto::Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("userinfo-dpop-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

pub(super) fn dpop_proof(
    jti: &str,
    htm: &str,
    htu: &str,
    ath: Option<&str>,
    key: Option<(String, qid_crypto::Jwk)>,
) -> String {
    let (private_pem, jwk) = key.unwrap_or_else(dpop_test_key);
    let mut payload =
        serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": util::now_seconds()});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::json!(ath);
    }
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

pub(super) fn dpop_proof_with_nonce(
    jti: &str,
    htm: &str,
    htu: &str,
    ath: Option<&str>,
    nonce: Option<&str>,
    key: Option<(String, qid_crypto::Jwk)>,
) -> String {
    let (private_pem, jwk) = key.unwrap_or_else(dpop_test_key);
    let mut payload =
        serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": util::now_seconds()});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::json!(ath);
    }
    if let Some(nonce) = nonce {
        payload["nonce"] = serde_json::json!(nonce);
    }
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

pub(super) fn dpop_bound_jkt() -> String {
    let (_, jwk) = dpop_test_key();
    qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()
}

pub(super) fn token_dpop_proof(jti: &str, key: Option<(String, qid_crypto::Jwk)>) -> String {
    let htu = "https://id.example.com/oauth2/token";
    dpop_proof(jti, "POST", htu, None, key)
}

pub(super) async fn redeem_with_dpop(
    app: Router,
    token_path: &str,
    code: &str,
    verifier: &str,
    proof: Option<String>,
) -> axum::response::Response {
    let body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={verifier}",
        urlencoding::encode(code),
        urlencoding::encode("https://app.example.com/callback")
    );
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some(proof) = proof {
        builder = builder.header("DPoP", proof);
    }
    app.oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

pub(super) fn direct_authorize_query(
    state: &Arc<SharedState<SqlRepository>>,
    dpop_jkt: &str,
) -> String {
    format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256&dpop_jkt={}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        urlencoding::encode(dpop_jkt),
    )
}

pub(super) async fn login_and_extract_code(app: Router, authorize_url: String) -> String {
    let challenge = get_uri(app.clone(), authorize_url.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::OK);
    let post_response = post_form(app, authorize_url, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    extract_query_param(&location, "code").expect("redirect should include code")
}

pub(super) async fn setup_with_dpop() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    setup_with_config(config).await
}
