use super::super::signing_support::*;
use super::*;

#[tokio::test]

async fn replayed_pair_rejected() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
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
    verify(&fixture, &request, NOW).await.expect("first");
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidSignature)
    );
    // A distinct request signed in the same second (different path,
    // hence a different signature) is not a replay.
    let other_path = signed_request(
        "GET",
        "ps.example.com",
        "/other-resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify(&fixture, &other_path, NOW)
        .await
        .expect("distinct same-second request");
    // A new timestamp is a new pair and verifies.
    let again = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW + 1,
        Some("EdDSA"),
    );
    verify(&fixture, &again, NOW + 1).await.expect("fresh pair");
    fixture.close().await;
}

#[tokio::test]

async fn replay_state_is_shared_across_repository_handles() {
    // A second handle over the same SQLite file stands in for another
    // daemon instance on one authority: the replay record written by the
    // first verify must reject the same signature on the second handle.
    let fixture = fixture().await;
    let second = SqlRepository::connect(&format!(
        "sqlite:{}",
        fixture.dir.0.join("aauth.db").display()
    ))
    .await
    .expect("connect second handle");
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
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
    verify(&fixture, &request, NOW)
        .await
        .expect("first instance accepts");
    assert_eq!(
        verify_agent_request(&second, &fixture.realm, ISSUER, &request, NOW).await,
        Err(AauthVerifyError::InvalidSignature),
        "replay via the second instance rejects"
    );
    // The second handle is functional: a distinct request verifies
    // through it.
    let other = signed_request(
        "GET",
        "ps.example.com",
        "/other-resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify_agent_request(&second, &fixture.realm, ISSUER, &other, NOW)
        .await
        .expect("second instance verifies fresh request");
    second.close().await;
    fixture.close().await;
}
