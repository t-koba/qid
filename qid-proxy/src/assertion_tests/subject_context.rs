use super::super::*;
use super::*;
/// Scoped store path for a file-repository fixture: dropping the returned

#[tokio::test]
async fn assertion_subject_context_scopes_iga_to_tenant_and_scim_to_realm() {
    let now = 1_800_000_000;
    let (_temp_dir, path) = test_store().expect("test store");
    let repo = qid_storage::FileRepository::new(path.to_str().expect("valid temp path"))
        .await
        .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let tenant_id = qid_core::tenant::TenantId("company".to_string());
    let realm_id = RealmId("employees".to_string());
    repo.create_realm(&tenant_id, &realm_id, "https://employees.example.com", None)
        .await
        .expect("realm tenant binding stored");
    let user = User {
        id: "usr_01J".to_string(),
        realm_id: "employees".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    for (id, realm_id, display_name) in [
        ("realm-group", "employees", "finance"),
        ("tenant-group", "company", "wrong-realm"),
    ] {
        repo.create_scim_group(&ScimGroup {
            external_id: None,
            id: id.to_string(),
            realm_id: realm_id.to_string(),
            display_name: display_name.to_string(),
            members_json: serde_json::json!([{"value": "usr_01J"}]),
        })
        .await
        .expect("SCIM group stored");
    }
    for grant in [
        grant_for_tenant(
            "own-role",
            "company",
            "role:admin",
            Some(now + 600),
            false,
            now,
        ),
        grant_for_tenant("own-read", "company", "app:erp:read", None, false, now),
        grant_for_tenant(
            "realm-collision",
            "employees",
            "role:wrong-tenant",
            None,
            false,
            now,
        ),
        grant_for_tenant(
            "own-expired",
            "company",
            "app:expired",
            Some(now),
            false,
            now,
        ),
        grant_for_tenant("own-revoked", "company", "app:revoked", None, true, now),
    ] {
        repo.store_iga_access_grant(&grant)
            .await
            .expect("IGA grant stored");
    }

    let context = assertion_subject_context(&repo, "employees", &user, now)
        .await
        .expect("assertion context");

    assert_eq!(context.grant_expiry, Some(now + 600));
    assert_eq!(context.groups, vec!["finance"]);
    assert_eq!(context.entitlements, vec!["app:erp:read", "role:admin"]);
    assert_eq!(context.roles, vec!["admin"]);
}

#[test]
fn assertion_subject_context_helpers_extract_groups_entitlements_and_roles() {
    let now = 1_800_000_000;
    let user = User {
        id: "usr_01J".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let groups = vec![
        ScimGroup {
            external_id: None,
            id: "group-1".to_string(),
            realm_id: "corp".to_string(),
            display_name: "finance".to_string(),
            members_json: serde_json::json!([
                {"value": "usr_01J", "display": "Alice"}
            ]),
        },
        ScimGroup {
            external_id: None,
            id: "group-2".to_string(),
            realm_id: "corp".to_string(),
            display_name: "email-match".to_string(),
            members_json: serde_json::json!([
                {"display": "alice@example.com"}
            ]),
        },
        ScimGroup {
            external_id: None,
            id: "group-3".to_string(),
            realm_id: "corp".to_string(),
            display_name: "other".to_string(),
            members_json: serde_json::json!([
                {"value": "usr_other"}
            ]),
        },
    ];

    assert_eq!(
        scim_group_names_for_user(groups, &user),
        vec!["email-match".to_string(), "finance".to_string()]
    );

    let mut privileged = grant("grant-2", "role:admin", Some(now + 600), false, now);
    privileged.granted_at_epoch_seconds = now;
    assert_eq!(
        active_entitlements(vec![privileged.clone()], now - 1),
        (vec![], None)
    );
    let (entitlements, _) = active_entitlements(
        vec![
            grant("grant-1", "app:erp:read", None, false, now),
            privileged,
            grant("grant-3", "app:expired", Some(now), false, now),
            grant("grant-4", "app:revoked", None, true, now),
            grant("grant-5", "app:erp:read", None, false, now),
        ],
        now,
    );
    assert_eq!(
        entitlements,
        vec!["app:erp:read".to_string(), "role:admin".to_string()]
    );
    assert_eq!(
        role_claims_from_entitlements(&entitlements),
        vec!["admin".to_string()]
    );
}

fn grant(
    id: &str,
    entitlement: &str,
    expires_at_epoch_seconds: Option<u64>,
    revoked: bool,
    now: u64,
) -> IgaAccessGrantRecord {
    grant_for_tenant(
        id,
        "corp",
        entitlement,
        expires_at_epoch_seconds,
        revoked,
        now,
    )
}

fn grant_for_tenant(
    id: &str,
    tenant_id: &str,
    entitlement: &str,
    expires_at_epoch_seconds: Option<u64>,
    revoked: bool,
    now: u64,
) -> IgaAccessGrantRecord {
    IgaAccessGrantRecord {
        id: id.to_string(),
        tenant_id: tenant_id.to_string(),
        request_id: format!("req-{id}"),
        subject: "usr_01J".to_string(),
        entitlement: entitlement.to_string(),
        granted_at_epoch_seconds: now - 60,
        expires_at_epoch_seconds,
        approval_ids: vec!["approval-1".to_string()],
        revoked,
    }
}
