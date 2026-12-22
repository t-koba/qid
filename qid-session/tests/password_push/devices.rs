use super::*;

#[tokio::test]
async fn device_list_is_owner_scoped_and_redacted() {
    let f = fixture(true, true, false).await;
    enroll(&f).await;
    let cookie = account_cookie(&f, "user-1").await;
    let response = get(&f, &format!("{BASE}/push/registrations"), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let json = body(response).await;
    assert_eq!(json.as_object().unwrap().len(), 1);
    let devices = json["authenticators"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["registration_id"], "device");
    assert_eq!(devices[0]["device_name"], "Test Phone");
    assert_eq!(devices[0]["device_platform"], "android");
    assert_eq!(devices[0]["status"], "active");
    assert!(devices[0].get("created_at").unwrap().is_number());
    assert_eq!(devices[0].as_object().unwrap().len(), 5);
    for secret in [
        "destination",
        "public_jwk",
        "nonce",
        "verifier",
        "account-owned-destination",
    ] {
        assert!(
            !json.to_string().contains(secret),
            "secret in list response"
        );
    }
    f.state
        .repo
        .revoke_push_authenticator(&"corp".into(), "user-1", "device", util::now_seconds())
        .await
        .unwrap();
    let json = body(get(&f, &format!("{BASE}/push/registrations"), Some(&cookie)).await).await;
    assert_eq!(json["authenticators"][0]["status"], "revoked");
    assert_eq!(json["authenticators"][0]["device_name"], "Test Phone");
    let peer = account_cookie(&f, "user-2").await;
    let json = body(get(&f, &format!("{BASE}/push/registrations"), Some(&peer)).await).await;
    assert!(json["authenticators"].as_array().unwrap().is_empty());
    assert_eq!(
        get(&f, &format!("{BASE}/push/registrations"), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn device_list_stays_available_without_push_delivery() {
    let f = fixture(false, false, false).await;
    enroll(&f).await;
    let cookie = account_cookie(&f, "user-1").await;
    let response = get(&f, &format!("{BASE}/push/registrations"), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body(response).await;
    assert_eq!(json["authenticators"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn enrollment_start_rejects_invalid_device_metadata() {
    let f = fixture(true, true, false).await;
    let response = login(&f).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(";")
        .next()
        .unwrap()
        .to_string();
    let sessions = f
        .state
        .repo
        .list_sessions("corp", Some("user-1"))
        .await
        .unwrap();
    assert_eq!(sessions.len(), 1);
    let key = device_key();
    let point = key.public_key().as_ref();
    let jwk = json!({
        "kty": "EC", "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..]),
    });
    for (name, platform) in [
        ("", "android"),
        ("   ", "android"),
        ("bad-name", ""),
        (" Test Phone", "android"),
        ("bad\u{7}name", "android"),
        (
            "ok",
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ),
    ] {
        let response = post(
            &f,
            &format!("{BASE}/push/registrations/start"),
            Some(&cookie),
            json!({"destination": "account-owned-destination", "device_name": name, "device_platform": platform, "public_jwk": jwk}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let after = f
        .state
        .repo
        .list_sessions("corp", Some("user-1"))
        .await
        .unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, sessions[0].id);
}
