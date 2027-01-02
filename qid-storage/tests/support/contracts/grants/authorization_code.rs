use super::*;
use qid_core::error::QidError;
use qid_core::models::AuthorizationCode;
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;

/// The code store names an inconsistent identity the same way in every
/// backend: a code backed by a registration must name one, and a CIMD code
/// cannot reuse a registered public client id.
pub async fn assert_authorization_code_identity_is_named<R>(repo: &R)
where
    R: RealmRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-code-identity");
    repo.create_realm(
        &TenantId::from("tenant-code-identity"),
        &realm,
        "https://code-identity.example.com",
        None,
    )
    .await
    .expect("create code identity realm failed");
    let client = sample_cross_realm_client(
        "client-code-identity",
        realm.as_str(),
        "https://code-identity.example.com/client.json",
    );
    repo.create_client(&client)
        .await
        .expect("create code identity client failed");
    let mut code = AuthorizationCode {
        client_registration_id: None,
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "code-identity-unregistered".into(),
        client_id: client.client_id.clone(),
        user_id: "user-code-identity".into(),
        realm_id: client.realm_id.clone(),
        redirect_uri: "https://app.example.com/callback".into(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".into()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: 9_999_999_999,
        used: false,
        redemption: None,
        created_at: 100,
        session_id: None,
        dpop_jkt: None,
    };
    let error = repo
        .create_authorization_code(&code)
        .await
        .expect_err("a code without its registration must be refused");
    assert!(
        matches!(error, QidError::Conflict { ref message } if message == "incorrect code identity"),
        "code without registration returned {error:?}"
    );
    code.code_hash = "code-identity-cimd".into();
    let error = repo
        .create_cimd_authorization_code(&code)
        .await
        .expect_err("a CIMD code for a registered client id must be refused");
    assert!(
        matches!(
            error,
            QidError::Conflict { ref message } if message == "CIMD client already registered"
        ),
        "CIMD code for a registered client returned {error:?}"
    );
}
