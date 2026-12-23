use super::*;

#[tokio::test]
async fn proof_binds_device_key_owner_realm_registration_and_destination() {
    for field in ["key", "user", "realm", "id", "destination", "purpose"] {
        let f = fixture(true, true, false).await;
        let cookie = password_cookie(&f).await;
        let key = device_key();
        let (c, nonce) = begin(&f, &cookie, &key).await;
        let mut wrong = c.clone();
        match field {
            "user" => wrong.authenticator.user_id = "wrong-user".into(),
            "realm" => wrong.authenticator.realm_id = "wrong-realm".into(),
            "id" => wrong.authenticator.id = "wrong-registration".into(),
            "destination" => wrong.authenticator.destination = "wrong-destination".into(),
            _ => {}
        }
        let signing_key = if field == "key" { device_key() } else { key };
        let mut req = finish_body(&wrong, &nonce, &signing_key);
        req["registration_id"] = json!(c.authenticator.id);
        if field == "purpose" {
            let login = PushLoginChallenge {
                id: c.authenticator.id.clone(),
                realm_id: "corp".into(),
                user_id: "user-1".into(),
                authenticator_id: c.authenticator.id.clone(),
                purpose: PushPurpose::PasswordLogin,
                nonce_verifier: c.nonce_verifier.clone(),
                browser_binding_verifier: util::sha256_hex(b"browser"),
                resend_admitted_at: Vec::new(),
                created_at: c.authenticator.created_at,
                expires_at: c.expires_at,
                max_attempts: 2,
                attempt_count: 0,
                decision: None,
                decided_at: None,
                consumed_at: None,
            };
            req["proof"] = json!(URL_SAFE_NO_PAD.encode(sign(
                &signing_key,
                qid_mfa::push::login_payload(&login, &nonce, PushDecision::Approve).unwrap()
            )));
        }
        rejected(post(&f, FINISH, Some(&cookie), req).await, Some(&nonce)).await;
        assert_eq!(attempts(&f, &c).await, 1);
        assert!(
            f.state
                .repo
                .list_push_authenticators(&"corp".into(), "user-1")
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn bad_and_oversized_proofs_spend_atomic_attempt_budget_then_valid_proof_fails() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    let mut bad = finish_body(&c, &nonce, &key);
    bad["proof"] = json!("!invalid!");
    let mut oversized = bad.clone();
    oversized["proof"] = json!("A".repeat(6000));
    let (one, two) = tokio::join!(
        post(&f, FINISH, Some(&cookie), bad),
        post(&f, FINISH, Some(&cookie), oversized)
    );
    rejected(one, Some(&nonce)).await;
    rejected(two, Some(&nonce)).await;
    assert_eq!(attempts(&f, &c).await, 2);
    rejected(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key)).await,
        Some(&nonce),
    )
    .await;
    assert_eq!(attempts(&f, &c).await, 2);
}

#[tokio::test]
async fn invalid_inputs_and_caller_assurance_are_rejected_without_secrets_or_delivery() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    for dest in [
        "".into(),
        "  ".into(),
        "x\ny".into(),
        "x".repeat(1025),
        "x".repeat(17000),
    ] {
        let mut req = start_body(&key);
        req["destination"] = json!(dest);
        rejected(post(&f, START, Some(&cookie), req).await, None).await;
    }
    for (field, value) in [("d", DEST), ("crv", "P-384"), ("x", DEST)] {
        let mut req = start_body(&key);
        req["public_jwk"][field] = json!(value);
        rejected(post(&f, START, Some(&cookie), req).await, None).await;
    }
    for (field, value) in [
        ("amr", json!(["totp"])),
        ("user_id", json!("other")),
        ("realm_id", json!("other")),
    ] {
        let mut req = start_body(&key);
        req[field] = value;
        rejected(post(&f, START, Some(&cookie), req).await, None).await;
    }
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn duplicate_json_members_never_enroll_activate_or_revoke_a_device() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let start = start_body(&key);
    for raw in [
        with_duplicate_member(&start, "destination", json!("other-device")),
        with_duplicate_member(&start, "device_name", json!("Other Phone")),
    ] {
        rejected(post_raw(&f, START, Some(&cookie), &raw).await, None).await;
    }
    assert!(f.delivery.requests.lock().unwrap().is_empty());

    let (c, nonce) = begin(&f, &cookie, &key).await;
    let finish = finish_body(&c, &nonce, &key);
    for raw in [
        with_duplicate_member(&finish, "nonce", json!("other-nonce")),
        with_duplicate_member(&finish, "proof", finish["proof"].clone()),
        with_duplicate_member(&finish, "registration_id", json!("other-registration")),
    ] {
        rejected(
            post_raw(&f, FINISH, Some(&cookie), &raw).await,
            Some(&nonce),
        )
        .await;
    }
    assert_eq!(attempts(&f, &c).await, 0);
    assert!(
        f.state
            .repo
            .get_push_authenticator(&"corp".into(), "user-1", &c.authenticator.id)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(
        post(&f, FINISH, Some(&cookie), finish).await.status(),
        StatusCode::NO_CONTENT
    );
    let recent = session(&f, "user-1", "corp", &["pwd", "push"], 0).await;
    let revoke = json!({"authenticator_id": c.authenticator.id});
    for raw in [
        with_duplicate_member(&revoke, "authenticator_id", json!("other-authenticator")),
        with_duplicate_member(
            &revoke,
            "authenticator_id",
            revoke["authenticator_id"].clone(),
        ),
    ] {
        rejected(post_raw(&f, REVOKE, Some(&recent), &raw).await, None).await;
    }
    assert!(
        f.state
            .repo
            .get_push_authenticator(&"corp".into(), "user-1", &c.authenticator.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
}
