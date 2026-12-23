use super::*;
use base64::engine::general_purpose::STANDARD;
use qid_core::config::AttestationModelStatus;

#[tokio::test]
async fn trusted_packed_route_enrolls_only_after_trust_and_ceremony_verification()
-> anyhow::Result<()> {
    let pki = Pki::new("valid")?;
    let policy = pki.policy()?;
    policy.validate(true)?;
    let app = app_with_policy(Some(policy)).await?;
    let challenge = start_with_attestation(&app, "direct").await?;
    let response = pki.response(&challenge, "valid")?;
    let evidence = URL_SAFE_NO_PAD.decode(
        response["response"]["response"]["attestationObject"]
            .as_str()
            .context("evidence")?,
    )?;
    eprintln!(
        "synthetic fixture: root={} leaf={} intermediate={} evidence={} client={}",
        pki.root.len(),
        pki.chain[0].len(),
        pki.chain[1].len(),
        evidence.len(),
        URL_SAFE_NO_PAD
            .decode(
                response["response"]["response"]["clientDataJSON"]
                    .as_str()
                    .context("client")?
            )?
            .len()
    );
    let (status, body) = finish(&app, response.clone()).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let stored = app.repo.get_webauthn_credentials("alice").await?;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].aaguid, [0x11; 16]);
    let (status, body) = finish(&app, response).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("no registration in progress"), "{body}");

    // Exercise both public authentication handlers with the enrolled key, not
    // the attestation key. All requests are anonymous (no enrollment cookie).
    for (route, counter) in [("auth", 1u32), ("discoverable", 2u32)] {
        for case in ["challenge", "signature", "valid"] {
            let start_path = format!("/api/v1/corp/auth/webauthn/{route}/start");
            let finish_path = format!("/api/v1/corp/auth/webauthn/{route}/finish");
            let (status, body) = post(
                app.router.clone(),
                &start_path,
                if route == "discoverable" {
                    json!({})
                } else {
                    json!({"email": "alice@example.com"})
                },
                None,
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{route}: {body}");
            let challenge: serde_json::Value = serde_json::from_str(&body)?;
            let request = |assertion| {
                if route == "discoverable" {
                    json!({"ceremony_id": challenge["ceremony_id"], "response": assertion})
                } else {
                    json!({"email": "alice@example.com", "response": assertion})
                }
            };
            let before = app.repo.list_sessions("corp", None).await?;
            let response = request(pki.assertion(&challenge, counter, case)?);
            let (status, headers, body) =
                post_with_headers(app.router.clone(), &finish_path, response.clone(), None).await?;
            if case == "valid" {
                assert_eq!(status, StatusCode::OK, "{route}: {body}");
                let parsed: serde_json::Value = serde_json::from_str(&body)?;
                assert_eq!(parsed["user"]["id"], "alice");
                assert_eq!(parsed["user"]["email"], "alice@example.com");
                let id = parsed["session"].as_str().context("session id")?;
                let cookie = headers
                    .get("set-cookie")
                    .context("session cookie")?
                    .to_str()?;
                assert_eq!(
                    cookie.split(';').next(),
                    Some(format!("__Host-qid={id}").as_str())
                );
                assert_ne!(format!("__Host-qid={id}"), app.cookie);
                let session = app
                    .repo
                    .get_session(id)
                    .await?
                    .context("persisted session")?;
                assert_eq!(session.realm_id, "corp");
                assert_eq!(session.user_id, "alice");
                assert_eq!(session.acr.as_deref(), Some("phr"));
                assert_eq!(session.amr, ["webauthn"]); // No hwk or swk claim.
                admin_assurance::assert_admin_assurance(&session, true, false);
                assert_eq!(
                    app.repo.list_sessions("corp", None).await?.len(),
                    before.len() + 1
                );
            } else {
                assert_failed_authentication(&app, status, &headers, &body, before.len()).await?;
            }
            let expected_counter = if case == "valid" {
                counter
            } else {
                counter - 1
            };
            assert_eq!(
                app.repo.get_webauthn_credentials("alice").await?[0].counter,
                u64::from(expected_counter)
            );

            // Successes cannot be replayed; even a valid assertion cannot rescue
            // the ceremony consumed by an invalid challenge or signature.
            let sessions = app.repo.list_sessions("corp", None).await?.len();
            let retry = if case == "valid" {
                response
            } else {
                request(pki.assertion(&challenge, counter, "valid")?)
            };
            let (status, headers, body) =
                post_with_headers(app.router.clone(), &finish_path, retry, None).await?;
            assert_failed_authentication(&app, status, &headers, &body, sessions).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
            assert!(
                body.contains("no authentication in progress")
                    || body.contains("no discoverable authentication in progress"),
                "{route}: {body}"
            );
            assert_eq!(
                app.repo.get_webauthn_credentials("alice").await?[0].counter,
                u64::from(expected_counter)
            );
        }
    }
    Ok(())
}

async fn assert_failed_authentication(
    app: &TestApp,
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    session_count: usize,
) -> anyhow::Result<()> {
    assert!(!status.is_success(), "{body}");
    assert!(!headers.contains_key("set-cookie"), "{body}");
    let parsed: serde_json::Value = serde_json::from_str(body)?;
    assert!(parsed.get("session").is_none(), "{body}");
    assert_eq!(
        app.repo.list_sessions("corp", None).await?.len(),
        session_count
    );
    Ok(())
}

#[tokio::test]
async fn required_trust_failures_never_store_and_consume_the_ceremony() -> anyhow::Result<()> {
    let valid = Pki::new("valid")?;
    for case in [
        "expired-metadata",
        "future-metadata",
        "unknown-model",
        "blocked-model",
        "wrong-root",
        "none",
        "self",
        "unsupported",
        "algorithm",
        "signature",
        "broken-chain",
        "expired",
        "future-cert",
        "non-ca",
        "ca-leaf",
        "path-length",
        "critical",
        "aaguid",
        "missing-aaguid",
        "critical-aaguid",
        "subject",
        "missing-bc",
        "leaf-ku",
        "intermediate-ku",
        "expired-intermediate",
        "eku",
        "malformed-eku",
        "empty-eku",
        "evidence-limit",
        "client-limit",
        "certificate-limit",
        "count-limit",
        "challenge",
        "origin",
        "client-type",
    ] {
        let pki = Pki::new(case)?;
        let mut policy = pki.policy()?;
        match case {
            "expired-metadata" => policy.metadata.expires_at = 2,
            "future-metadata" => {
                policy.metadata.not_before = 4102444799;
            }
            "unknown-model" => {
                let model = policy.metadata.models.remove(MODEL).context("model")?;
                policy
                    .metadata
                    .models
                    .insert("22222222-2222-2222-2222-222222222222".into(), model);
            }
            "blocked-model" => {
                policy
                    .metadata
                    .models
                    .get_mut(MODEL)
                    .context("model")?
                    .status = AttestationModelStatus::Blocked
            }
            "wrong-root" => {
                policy
                    .metadata
                    .models
                    .get_mut(MODEL)
                    .context("model")?
                    .roots = vec![STANDARD.encode(&valid.root)]
            }
            "evidence-limit" => policy.limits.evidence_bytes = 100,
            "client-limit" => policy.limits.client_data_bytes = 1,
            "certificate-limit" => policy.limits.certificate_bytes = pki.chain[0].len() - 1,
            "count-limit" => policy.limits.certificates = 1,
            _ => {}
        }
        policy.validate(true)?;
        let app = app_with_policy(Some(policy)).await?;
        let challenge = start_with_attestation(&app, "direct").await?;
        let mut signing_challenge = challenge.clone();
        if case == "challenge" {
            signing_challenge["challenge"]["challenge"] = URL_SAFE_NO_PAD.encode([0; 32]).into();
        }
        let response = pki.response(&signing_challenge, case)?;
        let (status, body) = finish(&app, response).await?;
        assert_ne!(status, StatusCode::CREATED, "{case}: {body}");
        if matches!(case, "origin" | "client-type") {
            let response: serde_json::Value = serde_json::from_str(&body)?;
            assert_eq!(response["error"], "crypto_error", "{case}: {body}");
            assert!(
                !body.contains("webauthn finish registration:"),
                "{case}: backend diagnostics must remain private: {body}"
            );
        }
        assert!(
            app.repo.get_webauthn_credentials("alice").await?.is_empty(),
            "{case}"
        );
        // A cryptographically valid retry must not rescue the consumed ceremony.
        let (status, body) = finish(&app, pki.response(&challenge, "valid")?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
        assert!(
            body.contains("no registration in progress"),
            "{case}: {body}"
        );
        assert!(
            app.repo.get_webauthn_credentials("alice").await?.is_empty(),
            "{case} retry"
        );
    }
    Ok(())
}
