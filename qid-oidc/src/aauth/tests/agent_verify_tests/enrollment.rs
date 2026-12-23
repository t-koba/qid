use super::super::signing_support::*;
use super::*;

#[tokio::test]

async fn unusable_enrollments_rejected_without_disclosure() {
    let fixture = fixture().await;
    // Revoked, already expired and not-yet-valid enrollments all deny as
    // invalid_key without disclosing which state failed.
    for (agent, created, expires, revoked) in [
        ("aauth:revoked@example.com", NOW - 100, NOW + 3600, true),
        ("aauth:old@example.com", NOW - 200, NOW - 10, false),
        ("aauth:future@example.com", NOW + 100, NOW + 3600, false),
    ] {
        let (public_jwk, private) = ed_keys();
        enroll(&fixture, agent, public_jwk.clone(), created, expires).await;
        if revoked {
            fixture
                .repo
                .revoke_aauth_agent_enrollment(
                    &fixture.realm,
                    ISSUER,
                    agent,
                    NOW - 10,
                    &audit("revoke", "revoke"),
                )
                .await
                .expect("revoke");
        }
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey),
            "{agent}"
        );
    }
    fixture.close().await;
}

#[tokio::test]

async fn stale_created_rejected_at_window_edges() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 7200,
    )
    .await;
    for (created, fresh) in [
        (NOW - 61, false),
        (NOW - 60, true),
        (NOW, true),
        (NOW + 60, true),
        (NOW + 61, false),
    ] {
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            created,
            Some("EdDSA"),
        );
        let result = verify(&fixture, &request, NOW).await;
        if fresh {
            result.expect("fresh");
        } else {
            assert_eq!(
                result,
                Err(AauthVerifyError::InvalidSignature),
                "created={created}"
            );
        }
    }
    fixture.close().await;
}
