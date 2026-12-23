use super::*;

#[tokio::test]
async fn ldap_disabled_snapshot_stamps_preserves_clears_and_restamps() {
    let state = setup().await;
    let dn = "uid=carol,ou=people,dc=example,dc=com";
    let options = |synced_at| LdapSyncOptions {
        deactivate_missing: false,
        synced_at,
        plan: false,
    };
    let carol = |enabled| LdapDirectoryEntry {
        enabled,
        ..ldap_entry(dn, "carol@example.com")
    };
    sync_ldap_entries(&state, "corp", "provider-a", &[carol(true)], options(1_000))
        .await
        .unwrap();
    let user = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.external_id.as_deref() == Some(dn))
        .unwrap();
    assert!(user.active);
    assert_eq!(user.deprovisioned_at, None);
    assert!(user.enterprise_json.get("deprovisioned_at").is_none());

    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_050),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(!user.active);
    assert_eq!(user.deprovisioned_at, Some(1_050));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_050);
    assert_eq!(
        user_employment_state(&user),
        Some(EmploymentState::Inactive)
    );
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[DeprovisionEvent {
            external_id: dn.to_string(),
            occurred_at: 1_000,
            provider_id: None,
        }],
        100,
        2_000,
    )
    .await
    .unwrap();
    assert_eq!(findings[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(findings[0].deprovisioned_at, Some(1_050));

    // Repeated disabled snapshots preserve the first timestamp.
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_080),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert_eq!(user.deprovisioned_at, Some(1_050));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_050);

    // Reactivation clears the authoritative timestamp and stale marker.
    sync_ldap_entries(&state, "corp", "provider-a", &[carol(true)], options(1_100))
        .await
        .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(user.active);
    assert_eq!(user.deprovisioned_at, None);
    assert!(user.enterprise_json.get("deprovisioned_at").is_none());

    // A later disable gets a fresh timestamp.
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_200),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(!user.active);
    assert_eq!(user.deprovisioned_at, Some(1_200));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_200);

    // A user first seen disabled gets the same transition timestamp.
    let first_seen_dn = "uid=first-disabled,ou=people,dc=example,dc=com";
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[LdapDirectoryEntry {
            enabled: false,
            ..ldap_entry(first_seen_dn, "first-disabled@example.com")
        }],
        options(1_250),
    )
    .await
    .unwrap();
    let first_seen = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.external_id.as_deref() == Some(first_seen_dn))
        .unwrap();
    assert!(!first_seen.active);
    assert_eq!(first_seen.deprovisioned_at, Some(1_250));
    assert_eq!(first_seen.enterprise_json["deprovisioned_at"], 1_250);
    assert_eq!(
        user_employment_state(&first_seen),
        Some(EmploymentState::Inactive)
    );
}
