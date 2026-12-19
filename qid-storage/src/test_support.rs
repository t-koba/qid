use crate::OidcLogoutDeliveryRecord;
use qid_core::models::{Session, TokenFamily, User};

pub(crate) fn session(id: &str, realm_id: &str) -> Session {
    Session {
        id: id.into(),
        realm_id: realm_id.into(),
        user_id: "user-1".into(),
        auth_time: 10,
        acr: None,
        amr: Vec::new(),
        idle_expires_at: 1_000,
        absolute_expires_at: 1_000,
        revoked: false,
        created_at: 10,
        cnf: None,
    }
}

pub(crate) fn token_family(id: &str, session_id: &str) -> TokenFamily {
    qid_core::models::TokenFamily {
        id: id.into(),
        user_id: "user-1".into(),
        client_id: "client-registration-1".into(),
        client_registration_id: Some("registration-1".into()),
        realm_id: "realm-1".into(),
        current_refresh_hash: format!("refresh-{id}"),
        scopes: vec!["openid".into()],
        auth_time: Some(10),
        acr: None,
        amr: vec!["pwd".into()],
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at: 100,
        refresh_expires_at: Some(200),
        session_id: Some(session_id.into()),
        pairwise_subject: Some("pairwise-user-1".into()),
        revoked: false,
        userinfo_verified_claims: None,
    }
}

pub(crate) fn delivery(
    id: &str,
    session_id: &str,
    registration_id: &str,
    expires_at: u64,
) -> OidcLogoutDeliveryRecord {
    OidcLogoutDeliveryRecord {
        id: id.into(),
        realm_id: "realm-1".into(),
        session_id: session_id.into(),
        client_registration_id: registration_id.into(),
        client_id: format!("client-{registration_id}"),
        callback_uri: format!("https://{registration_id}.example/logout"),
        issuer: "https://issuer.example".into(),
        jti: format!("jti-{id}"),
        issued_at: 100,
        expires_at,
        available_at: 100,
        attempts: 0,
        lease_until: None,
        lease_token: None,
    }
}

pub(crate) fn account(id: &str, realm: &str) -> User {
    User {
        id: id.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}
