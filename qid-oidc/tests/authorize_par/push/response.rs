use super::super::*;
use super::support::*;
use qid_core::models::*;
use serde_json::json;

#[tokio::test]
async fn resolved_jar_preserves_response_modes_and_original_dpop_key() {
    for mode in ["form_post", "jwt"] {
        let (app, state, delivery) = fixture(true).await;
        let key = enroll(&state).await;
        let mut extra = HashMap::new();
        for (name, value) in [
            ("client_id", json!("par-client")),
            ("response_type", json!("code")),
            ("redirect_uri", json!("https://app.example.com/callback")),
            ("scope", json!("openid profile")),
            ("state", json!("jar-push-state")),
            ("nonce", json!("jar-push-nonce")),
            ("resource", json!("https://api.example.com")),
            (
                "authorization_details",
                json!([{"type": "account_information", "actions": ["read"]}]),
            ),
            ("response_mode", json!(mode)),
            ("code_challenge", json!(util::sha256_base64url("verifier"))),
            ("code_challenge_method", json!("S256")),
        ] {
            extra.insert(name.into(), value);
        }
        let jar = signed_request_object(&state, "push-jar", "push-jar-key", extra).await;
        let original_key = dpop_test_key();
        let proof = dpop_proof(
            "push-original",
            "POST",
            "https://id.example.com/oauth2/authorize",
            None,
            Some(original_key.clone()),
        );
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "{}?request={}",
                        state.paths.authorize,
                        urlencoding::encode(&jar)
                    ))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("DPoP", proof)
                    .body(Body::from(LOGIN_FORM))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let sent = delivery.0.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            decide(app.clone(), &state, &key, &sent, PushDecision::Approve)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        // Completion cannot inject new protocol fields or a replacement DPoP key.
        let mut substitute = completion(&sent);
        substitute["redirect_uri"] = json!("https://other.example.com/");
        refused(&finish(app.clone(), &state, Some(&cookie), substitute).await);
        let other_key = generate_es256("replacement").unwrap();
        let other_proof = dpop_proof(
            "push-replacement",
            "POST",
            "https://id.example.com/oauth2/authorize/push/complete",
            None,
            Some((other_key.private_pem, other_key.public_jwk)),
        );
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{}/push/complete", state.paths.authorize))
                    .header("content-type", "application/json")
                    .header("cookie", cookie)
                    .header("DPoP", other_proof)
                    .body(Body::from(completion(&sent).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = if mode == "form_post" {
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains("https://app.example.com/callback"));
            assert!(html.contains("jar-push-state"));
            let prefix = "name=\"code\" value=\"";
            html.split_once(prefix)
                .unwrap()
                .1
                .split('"')
                .next()
                .unwrap()
                .to_owned()
        } else {
            let location = redirect_location(&response);
            assert!(!location.contains("?code="));
            let jwt = extract_query_param(&location, "response").unwrap();
            let claims = state.signer.decode_signature_only(&jwt).unwrap().claims;
            assert_eq!(claims.aud, Some(Audience::single("par-client")));
            assert_eq!(claims.extra["state"], "jar-push-state");
            let jwk = serde_json::to_value(&original_key.1).unwrap();
            let canonical =
                json!({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]})
                    .to_string();
            assert_eq!(claims.extra["apv"], util::sha256_base64url(&canonical));
            claims.extra["code"].as_str().unwrap().to_owned()
        };
        let stored = state
            .repo
            .get_authorization_code(&util::sha256_base64url(&code))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.nonce.as_deref(), Some("jar-push-nonce"));
        assert_eq!(stored.resource, vec!["https://api.example.com"]);
        assert_eq!(
            stored.authorization_details,
            Some(json!([{"type": "account_information", "actions": ["read"]}]))
        );
        assert_eq!(stored.amr, vec!["pwd", "push"]);
    }
}
