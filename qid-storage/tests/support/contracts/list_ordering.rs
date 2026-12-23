//! Cross-backend ordering of the list methods whose order the traits promise:
//! the records are inserted out of order, and each list must come back in the
//! one documented order on every backend.

use qid_core::models::{Device, FedCmIdentity, PolicyBundle, User, WebAuthnCredential};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{SsfStreamRecord, prelude::*};

pub async fn assert_backend_list_ordering<R>(repo: &R)
where
    R: RealmRepository
        + UserRepository
        + DeviceRepository
        + FedCmRepository
        + PolicyRepository
        + CredentialRepository
        + SsfRepository,
{
    let tenant = TenantId("tenant-list-ordering".to_string());
    // Create realm B before realm A so insertion order disagrees with ID order.
    let realm_b = RealmId("realm-list-ordering-b".to_string());
    repo.create_realm(
        &tenant,
        &realm_b,
        "https://list-ordering-b.example.com",
        None,
    )
    .await
    .expect("create list-ordering realm B");
    let realm_a = RealmId("realm-list-ordering-a".to_string());
    repo.create_realm(
        &tenant,
        &realm_a,
        "https://list-ordering-a.example.com",
        None,
    )
    .await
    .expect("create list-ordering realm A");
    assert_eq!(
        repo.list_realms().await.expect("list realms"),
        vec![
            (
                realm_a.0.clone(),
                "https://list-ordering-a.example.com".to_string()
            ),
            (
                realm_b.0.clone(),
                "https://list-ordering-b.example.com".to_string()
            ),
        ],
        "realms must be listed by realm ID ascending"
    );

    let user = User {
        id: "user-list-ordering".to_string(),
        realm_id: realm_a.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create list-ordering user");

    for (suffix, registered_at) in [("c", 30_u64), ("b", 10), ("a", 10)] {
        repo.register_device(&Device {
            id: format!("device-list-ordering-{suffix}"),
            user_id: user.id.clone(),
            realm_id: realm_a.0.clone(),
            device_name: None,
            device_type: "browser".to_string(),
            posture: vec![],
            registered_at,
            last_seen_at: registered_at,
        })
        .await
        .expect("register list-ordering device");
    }
    let device_ids: Vec<String> = repo
        .get_user_devices(&user.id)
        .await
        .expect("list user devices")
        .into_iter()
        .map(|device| device.id)
        .collect();
    assert_eq!(
        device_ids,
        [
            "device-list-ordering-a",
            "device-list-ordering-b",
            "device-list-ordering-c"
        ],
        "devices must be listed by (registered_at, id) ascending"
    );

    for suffix in ["c", "a", "b"] {
        repo.store_fedcm_identity(&FedCmIdentity {
            id: format!("fedcm-list-ordering-{suffix}"),
            realm_id: realm_a.0.clone(),
            account_id: "account-list-ordering".to_string(),
            email: format!("{suffix}@example.com"),
            name: None,
            given_name: None,
            picture_url: None,
            approved_clients: vec![],
        })
        .await
        .expect("store list-ordering FedCM identity");
    }
    let fedcm_ids: Vec<String> = repo
        .get_fedcm_identities(&realm_a, "account-list-ordering")
        .await
        .expect("list FedCM identities")
        .into_iter()
        .map(|identity| identity.id)
        .collect();
    assert_eq!(
        fedcm_ids,
        [
            "fedcm-list-ordering-a",
            "fedcm-list-ordering-b",
            "fedcm-list-ordering-c"
        ],
        "FedCM identities must be listed by ID ascending"
    );

    for (suffix, version) in [("a", 1_u64), ("c", 3), ("b", 2), ("d", 3)] {
        repo.create_policy_bundle(&PolicyBundle {
            id: format!("policy-list-ordering-{suffix}"),
            realm_id: realm_a.0.clone(),
            name: format!("list-ordering-{suffix}"),
            source_hash: format!("hash-{suffix}"),
            compiled_json: serde_json::json!({"rules": []}),
            version,
            active: false,
        })
        .await
        .expect("create list-ordering policy bundle");
    }
    let bundle_ids: Vec<String> = repo
        .list_policy_bundles(&realm_a)
        .await
        .expect("list policy bundles")
        .into_iter()
        .map(|bundle| bundle.id)
        .collect();
    assert_eq!(
        bundle_ids,
        [
            "policy-list-ordering-c",
            "policy-list-ordering-d",
            "policy-list-ordering-b",
            "policy-list-ordering-a",
        ],
        "policy bundles must be listed by version descending, then ID ascending"
    );

    for (suffix, created_at, credential_id) in [("c", 30_u64, 3_u8), ("b", 10, 2), ("a", 10, 1)] {
        repo.store_webauthn_credential(&WebAuthnCredential {
            id: format!("credential-list-ordering-{suffix}"),
            user_id: user.id.clone(),
            credential_id: vec![credential_id],
            public_key: vec![9],
            counter: 0,
            aaguid: vec![0; 16],
            device_name: None,
            created_at,
        })
        .await
        .expect("store list-ordering WebAuthn credential");
    }
    let credential_ids: Vec<String> = repo
        .get_webauthn_credentials(&user.id)
        .await
        .expect("list WebAuthn credentials")
        .into_iter()
        .map(|credential| credential.id)
        .collect();
    assert_eq!(
        credential_ids,
        [
            "credential-list-ordering-a",
            "credential-list-ordering-b",
            "credential-list-ordering-c",
        ],
        "WebAuthn credentials must be listed by (created_at, id) ascending"
    );

    for suffix in ["c", "a", "b"] {
        repo.upsert_ssf_stream(&SsfStreamRecord {
            realm_id: realm_a.0.clone(),
            stream_id: format!("stream-list-ordering-{suffix}"),
            delivery_json: serde_json::json!({"url": "https://example.com/ssf"}),
            events_requested: vec!["session-revoked".to_string()],
            outbound_transmission: false,
            transmitter_issuer: "https://transmitter.example.com".to_string(),
            transmitter_jwks_json: serde_json::json!({"keys": []}),
            transmitter_alg: "ES256".to_string(),
            audience: "list-ordering".to_string(),
            status: "active".to_string(),
            created_at: 1,
            updated_at: 1,
        })
        .await
        .expect("upsert list-ordering SSF stream");
    }
    let stream_ids: Vec<String> = repo
        .list_ssf_streams(&realm_a.0)
        .await
        .expect("list SSF streams")
        .into_iter()
        .map(|stream| stream.stream_id)
        .collect();
    assert_eq!(
        stream_ids,
        [
            "stream-list-ordering-a",
            "stream-list-ordering-b",
            "stream-list-ordering-c",
        ],
        "SSF streams must be listed by stream ID ascending"
    );
}
