use super::super::*;
use super::*;
use qid_core::models::ScimGroup;

#[test]
fn outbound_orphan_cleanup_plans_dry_run_deactivate_and_delete() {
    let local = vec![local_user()];
    let remote = vec![
        serde_json::json!({
            "id": "remote-keep",
            "externalId": "ext-1",
            "userName": "alice@example.com",
            "active": true
        }),
        serde_json::json!({
            "id": "remote-orphan",
            "externalId": "ext-orphan",
            "userName": "orphan@example.com",
            "active": true
        }),
        serde_json::json!({
            "id": "remote-unmanaged",
            "userName": "unmanaged@example.com",
            "active": true
        }),
    ];
    let config = OutboundScimClientConfig {
        base_url: "https://app.example.com/scim/v2".to_string(),
        bearer_token: Some("secret".to_string()),
    };

    let dry_run = plan_outbound_orphan_cleanup(
        &local,
        &remote,
        &config,
        &default_outbound_orphan_cleanup_policy(),
    )
    .unwrap();
    assert_eq!(dry_run.len(), 1);
    assert!(dry_run[0].dry_run);
    assert_eq!(dry_run[0].external_id, "ext-orphan");
    assert_eq!(dry_run[0].remote_id, "remote-orphan");
    assert_eq!(dry_run[0].path, "/Users/remote-orphan");
    assert!(dry_run[0].request.is_none());

    let deactivate = plan_outbound_orphan_cleanup(
        &local,
        &remote,
        &config,
        &OutboundOrphanCleanupPolicy {
            dry_run: false,
            action: OutboundOrphanAction::Deactivate,
        },
    )
    .unwrap();
    let request = deactivate[0].request.as_ref().unwrap();
    assert_eq!(request.method, "PATCH");
    assert_eq!(
        request.url,
        "https://app.example.com/scim/v2/Users/remote-orphan"
    );
    assert_eq!(request.headers["Authorization"], "Bearer secret");
    assert_eq!(
        request.body.as_ref().unwrap()["Operations"][0],
        serde_json::json!({ "op": "replace", "path": "active", "value": false })
    );

    let delete = plan_outbound_orphan_cleanup(
        &local,
        &remote,
        &config,
        &OutboundOrphanCleanupPolicy {
            dry_run: false,
            action: OutboundOrphanAction::Delete,
        },
    )
    .unwrap();
    let request = delete[0].request.as_ref().unwrap();
    assert_eq!(request.method, "DELETE");
    assert_eq!(
        request.url,
        "https://app.example.com/scim/v2/Users/remote-orphan"
    );
    assert!(request.body.is_none());
}

#[test]
fn outbound_orphan_cleanup_rejects_remote_resource_without_id() {
    let local = vec![local_user()];
    let remote = vec![serde_json::json!({
        "externalId": "ext-orphan",
        "userName": "orphan@example.com"
    })];
    let config = OutboundScimClientConfig {
        base_url: "https://app.example.com/scim/v2".to_string(),
        bearer_token: None,
    };
    let result = plan_outbound_orphan_cleanup(
        &local,
        &remote,
        &config,
        &default_outbound_orphan_cleanup_policy(),
    );
    assert!(matches!(
        result,
        Err(qid_core::error::QidError::BadRequest { .. })
    ));
}

#[test]
fn outbound_group_entitlement_reconciliation_plans_create_replace_and_noop() {
    let group = ScimGroup {
        external_id: None,
        id: "group-1".to_string(),
        realm_id: "corp".to_string(),
        display_name: "app:erp:admin".to_string(),
        members_json: serde_json::json!([
            { "value": "user-1", "display": "alice@example.com" },
            { "value": "user-2", "display": "bob@example.com" }
        ]),
    };
    let config = OutboundScimClientConfig {
        base_url: "https://app.example.com/scim/v2".to_string(),
        bearer_token: None,
    };

    let create =
        plan_outbound_group_entitlement_reconciliation(&group, None, &config, false).unwrap();
    assert_eq!(create.operation, OutboundOperation::Create);
    assert_eq!(create.path, "/Groups");
    let create_request = create.request.as_ref().unwrap();
    assert_eq!(create_request.method, "POST");
    assert_eq!(create_request.url, "https://app.example.com/scim/v2/Groups");
    assert_eq!(
        create_request.body.as_ref().unwrap()["displayName"],
        "app:erp:admin"
    );

    let desired = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "externalId": "group-1",
        "displayName": "app:erp:admin",
        "members": [
            { "value": "user-1", "display": "alice@example.com" },
            { "value": "user-2", "display": "bob@example.com" }
        ],
    });
    let noop =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&desired), &config, false)
            .unwrap();
    assert_eq!(noop.operation, OutboundOperation::Noop);
    assert!(noop.drift.is_empty());
    assert!(noop.request.is_none());

    let mut remote = desired;
    remote["id"] = serde_json::Value::String("remote-group".to_string());
    remote["members"] = serde_json::json!([{ "value": "user-1" }]);
    let replace =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, false)
            .unwrap();
    assert_eq!(replace.operation, OutboundOperation::Replace);
    assert_eq!(replace.path, "/Groups/remote-group");
    assert_eq!(
        replace
            .drift
            .iter()
            .map(|item| item.path.as_str())
            .collect::<Vec<_>>(),
        vec!["members"]
    );
    let replace_request = replace.request.as_ref().unwrap();
    assert_eq!(replace_request.method, "PUT");
    assert_eq!(
        replace_request.url,
        "https://app.example.com/scim/v2/Groups/remote-group"
    );

    let dry_run =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, true)
            .unwrap();
    assert_eq!(dry_run.operation, OutboundOperation::Replace);
    assert!(dry_run.request.is_none());
}

#[test]
fn outbound_group_omitted_members_are_empty_for_reconciliation() {
    let mut group = ScimGroup {
        external_id: None,
        id: "group-1".into(),
        realm_id: "corp".into(),
        display_name: "app:erp:admin".into(),
        members_json: serde_json::json!([]),
    };
    let remote = serde_json::json!({
        "id": "remote-group",
        "externalId": group.id,
        "displayName": group.display_name,
    });
    let config = remote_config();
    let noop =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, false)
            .unwrap();
    assert_eq!(noop.operation, OutboundOperation::Noop);
    assert!(noop.drift.is_empty());
    assert!(noop.request.is_none());

    group.members_json = serde_json::json!([{ "value": "user-1" }]);
    let replace =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, false)
            .unwrap();
    assert_eq!(replace.operation, OutboundOperation::Replace);
    assert_eq!(replace.path, "/Groups/remote-group");
    assert_eq!(replace.drift.len(), 1);
    assert_eq!(replace.drift[0].path, "members");
    assert_eq!(replace.drift[0].desired, group.members_json);
    assert_eq!(replace.drift[0].remote, None);
    let request = replace.request.unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(
        request.url,
        "https://scim.example/scim/v2/Groups/remote-group"
    );
    assert_eq!(request.body.unwrap()["members"], group.members_json);
}

#[test]
fn outbound_group_null_members_are_empty_for_reconciliation() {
    let mut group = ScimGroup {
        external_id: None,
        id: "group-1".into(),
        realm_id: "corp".into(),
        display_name: "app:erp:admin".into(),
        members_json: serde_json::json!([]),
    };
    let remote = serde_json::json!({
        "id": "remote-group",
        "externalId": group.id,
        "displayName": group.display_name,
        "members": null,
    });
    let config = remote_config();
    let noop =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, false)
            .unwrap();
    assert_eq!(noop.operation, OutboundOperation::Noop);
    assert!(noop.drift.is_empty());

    group.members_json = serde_json::json!([{ "value": "user-1" }]);
    let replace =
        plan_outbound_group_entitlement_reconciliation(&group, Some(&remote), &config, false)
            .unwrap();
    assert_eq!(replace.operation, OutboundOperation::Replace);
    assert_eq!(replace.drift.len(), 1);
    assert_eq!(replace.drift[0].path, "members");
}

#[test]
fn outbound_group_reconciliation_rejects_malformed_members() {
    let mut group = ScimGroup {
        external_id: None,
        id: "group-1".into(),
        realm_id: "corp".into(),
        display_name: "app:erp:admin".into(),
        members_json: serde_json::json!([]),
    };
    let mut remote = serde_json::json!({
        "id": "remote-group",
        "externalId": group.id,
        "displayName": group.display_name,
    });
    for members in [
        serde_json::json!(false),
        serde_json::json!(1),
        serde_json::json!("user-1"),
        serde_json::json!({"value": "user-1"}),
        serde_json::json!([null]),
        serde_json::json!([{}]),
        serde_json::json!([{"value": ""}]),
        serde_json::json!([{"value": 1}]),
        serde_json::json!([{"value": "user-1"}, {"value": "user-1"}]),
    ] {
        group.members_json = serde_json::json!([]);
        remote["members"] = members.clone();
        assert!(
            matches!(
                plan_outbound_group_entitlement_reconciliation(
                    &group,
                    Some(&remote),
                    &remote_config(),
                    false
                ),
                Err(qid_core::error::QidError::BadRequest { .. })
            ),
            "accepted malformed remote members: {members}"
        );
        group.members_json = members.clone();
        assert!(
            matches!(
                plan_outbound_group_entitlement_reconciliation(
                    &group,
                    None,
                    &remote_config(),
                    false
                ),
                Err(qid_core::error::QidError::BadRequest { .. })
            ),
            "accepted malformed desired members: {members}"
        );
    }
}
