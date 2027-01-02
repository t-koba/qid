#![cfg(test)]

#[cfg(windows)]
#[path = "../support/windows_sqlite_cleanup_diagnostic.rs"]
mod windows_sqlite_cleanup_diagnostic;

use qid_core::{models::*, tenant::RealmId};
use qid_storage::{FileRepository, SqlRepository, prelude::*};
use serde_json::json;

async fn seed(repo: &impl Repository) {
    repo.create_realm(
        &"tenant".into(),
        &"realm".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&qid_core::test_helpers::sample_cross_realm_client(
        "client", "realm", "client",
    ))
    .await
    .unwrap();
    for id in ["target", "survivor"] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: "realm".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.store_password_credential(&PasswordCredential {
            user_id: id.into(),
            hash: "test-hash".into(),
            algorithm: "argon2id".into(),
        })
        .await
        .unwrap();
        repo.create_session(&Session {
            id: id.into(),
            realm_id: "realm".into(),
            user_id: id.into(),
            auth_time: 100,
            acr: None,
            amr: vec!["pwd".into()],
            idle_expires_at: 1000,
            absolute_expires_at: 1000,
            revoked: false,
            created_at: 100,
            cnf: None,
        })
        .await
        .unwrap();
        repo.store_webauthn_credential(&WebAuthnCredential {
            id: id.into(),
            user_id: id.into(),
            credential_id: id.as_bytes().to_vec(),
            public_key: vec![2],
            counter: 1,
            aaguid: vec![0; 16],
            device_name: None,
            created_at: 100,
        })
        .await
        .unwrap();
        repo.store_totp_credential(&TotpCredential {
            id: id.into(),
            user_id: id.into(),
            secret: "test-secret".into(),
            algorithm: "SHA1".into(),
            digits: 6,
            period: 30,
            enabled: true,
            last_used_step: None,
            created_at: 100,
        })
        .await
        .unwrap();
        repo.register_device(&Device {
            id: id.into(),
            user_id: id.into(),
            realm_id: "realm".into(),
            device_name: None,
            device_type: "unknown".into(),
            posture: vec![],
            registered_at: 100,
            last_seen_at: 100,
        })
        .await
        .unwrap();
        repo.append_audit_event(&AuditEvent {
            id: id.into(),
            realm_id: Some("realm".into()),
            actor: id.into(),
            action: "login".into(),
            target_type: "user".into(),
            target_id: id.into(),
            reason: "test".into(),
            metadata_json: json!({}),
            created_at: 100,
            previous_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();
    }
    // Direct ownership and session ownership are independent cleanup paths.
    for (id, owner, session) in [
        ("direct", "target", None),
        ("session-linked", "target", Some("target")),
        ("survivor", "survivor", Some("survivor")),
    ] {
        repo.create_authorization_code(&AuthorizationCode {
            client_registration_id: Some("client".into()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: id.into(),
            client_id: "client".into(),
            user_id: owner.into(),
            realm_id: "realm".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            state: Some("state".into()),
            nonce: Some("nonce".into()),
            auth_time: Some(100),
            acr: None,
            amr: vec!["pwd".into()],
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["openid".into()],
            resource: vec![],
            authorization_details: None,
            expires_at: 1000,
            used: false,
            redemption: None,
            created_at: 100,
            session_id: session.map(Into::into),
            dpop_jkt: None,
        })
        .await
        .unwrap();
        repo.create_token_family(
            &TokenFamily {
                client_registration_id: Some("client".into()),
                userinfo_verified_claims: None,
                id: id.into(),
                user_id: owner.into(),
                client_id: "client".into(),
                realm_id: "realm".into(),
                current_refresh_hash: format!("refresh-{id}"),
                scopes: vec!["openid".into()],
                auth_time: Some(100),
                acr: None,
                amr: vec![],
                audience: vec![],
                resource: vec![],
                authorization_details: None,
                sender_constraint: None,
                issued_at: 100,
                refresh_expires_at: 1000,
                session_id: session.map(Into::into),
                pairwise_subject: None,
                revoked: false,
            },
            None,
        )
        .await
        .unwrap();
    }
    for (id, owner, family) in [
        ("direct", "target", None),
        ("direct-other-family", "target", Some("survivor")),
        ("family-linked", "survivor", Some("direct")),
        (
            "session-family-linked",
            "service-account",
            Some("session-linked"),
        ),
        ("survivor", "survivor", Some("survivor")),
        ("non-user", "service-account", None),
        ("unowned", "", None),
    ] {
        repo.create_access_token(&AccessToken {
            jti: id.into(),
            family_id: family.map(Into::into),
            user_id: owner.into(),
            client_id: "client".into(),
            client_registration_id: Some("client".into()),
            realm_id: "realm".into(),
            scopes: vec![],
            audience: vec![],
            resource: vec![],
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: vec![],
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: 1000,
            revoked: false,
            issued_at: 100,
        })
        .await
        .unwrap();
    }
    for owner in [Some("target"), Some("survivor"), None] {
        let id = owner.unwrap_or("pending");
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            client_registration_id: Some("client".into()),
            resource: Vec::new(),
            audience: Vec::new(),
            device_code_hash: id.into(),
            user_code: id.into(),
            client_id: "client".into(),
            realm_id: "realm".into(),
            scopes: vec!["openid".into()],
            user_id: owner.map(Into::into),
            expires_at: 1000,
            approved_at: owner.map(|_| 100),
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: 100,
        })
        .await
        .unwrap();
        repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("client".into()),
            resource: Vec::new(),
            audience: Vec::new(),
            auth_req_id_hash: id.into(),
            client_id: "client".into(),
            realm_id: "realm".into(),
            // A hint naming the deleted user is not ownership of an unapproved grant.
            login_hint: "target".into(),
            binding_message: None,
            scopes: vec!["openid".into()],
            user_id: owner.map(Into::into),
            expires_at: 1000,
            approved_at: owner.map(|_| 100),
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            client_notification_token: None,
            created_at: 100,
        })
        .await
        .unwrap();
    }
}

mod deletion;
mod migration;
mod rollback;
mod scoped;

async fn assert_deleted(repo: &impl Repository) {
    for (id, exists) in [("target", false), ("survivor", true)] {
        assert_eq!(repo.get_user_by_id(id).await.unwrap().is_some(), exists);
        assert_eq!(
            repo.get_password_credential(id).await.unwrap().is_some(),
            exists
        );
        assert_eq!(repo.get_session(id).await.unwrap().is_some(), exists);
        assert_eq!(
            repo.get_webauthn_credentials(id).await.unwrap().len(),
            usize::from(exists)
        );
        assert_eq!(
            repo.get_totp_credential(id).await.unwrap().is_some(),
            exists
        );
        assert_eq!(repo.get_device(id).await.unwrap().is_some(), exists);
    }
    for (id, exists) in [
        ("direct", false),
        ("session-linked", false),
        ("survivor", true),
    ] {
        assert_eq!(
            repo.get_authorization_code(id).await.unwrap().is_some(),
            exists,
            "code {id}"
        );
        assert_eq!(
            repo.get_token_family(id).await.unwrap().is_some(),
            exists,
            "family {id}"
        );
    }
    for (id, exists) in [
        ("direct", false),
        ("direct-other-family", false),
        ("family-linked", false),
        ("session-family-linked", false),
        ("survivor", true),
        ("non-user", true),
        ("unowned", true),
    ] {
        assert_eq!(
            repo.get_access_token(id).await.unwrap().is_some(),
            exists,
            "token {id}"
        );
    }
    for (id, exists) in [("target", false), ("survivor", true), ("pending", true)] {
        assert_eq!(
            repo.get_device_authorization_grant(id)
                .await
                .unwrap()
                .is_some(),
            exists
        );
        assert_eq!(
            repo.get_device_authorization_grant_by_user_code(id)
                .await
                .unwrap()
                .is_some(),
            exists
        );
        assert_eq!(
            repo.get_backchannel_authentication_grant(id)
                .await
                .unwrap()
                .is_some(),
            exists
        );
    }
    let audit = repo
        .list_audit_events(Some(&RealmId::from("realm")), 10)
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);
    assert!(
        audit
            .iter()
            .any(|event| event.actor == "target" && event.target_id == "target")
    );
    assert!(
        repo.verify_audit_chain(Some(&"realm".into()))
            .await
            .unwrap()
            .valid
    );
}
