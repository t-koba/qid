use super::super::*;
use super::*;
use qid_core::models::{ScimGroup, ScimUser};

fn list_page(total: usize, start: usize, resources: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": total, "startIndex": start, "itemsPerPage": resources.len(), "Resources": resources})
}

#[tokio::test]
async fn outbound_lookup_requires_complete_unambiguous_identity_and_safe_paths() {
    let external = "directory\\\" or active eq true";
    let remote = serde_json::json!({"id": "remote/id?x", "externalId": external});
    let transport = ScriptedTransport::new(vec![list_page(1, 1, vec![remote.clone()])]);
    assert_eq!(
        lookup_outbound_resource(&remote_config(), &transport, "Users", external)
            .await
            .unwrap(),
        Some(remote)
    );
    {
        let sent = transport.sent.lock().unwrap();
        let url = url::Url::parse(&sent[0].url).unwrap();
        let query: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query["filter"],
            format!("externalId eq {}", serde_json::to_string(external).unwrap())
        );
        assert_eq!(query["startIndex"], "1");
        assert_eq!(query["count"], "2");
    }
    for body in [
        serde_json::json!({}),
        list_page(1, 1, vec![]),
        list_page(
            2,
            1,
            vec![serde_json::json!({"id":"a", "externalId": external})],
        ),
        list_page(
            1,
            2,
            vec![serde_json::json!({"id":"a", "externalId": external})],
        ),
        list_page(1, 1, vec![serde_json::json!({"externalId": external})]),
        list_page(
            1,
            1,
            vec![serde_json::json!({"id":"a", "externalId": "wrong"})],
        ),
    ] {
        assert!(
            lookup_outbound_resource(
                &remote_config(),
                &ScriptedTransport::new(vec![body]),
                "Users",
                external
            )
            .await
            .is_err()
        );
    }
    assert!(
        lookup_outbound_resource(
            &remote_config(),
            &ScriptedTransport::new(vec![list_page(0, 1, vec![])]),
            "Users",
            external
        )
        .await
        .unwrap()
        .is_none()
    );
    let mut user = local_user();
    user.external_id = None;
    user.deprovisioned_at = Some(12);
    let desired = render_outbound_user(&user, &default_outbound_user_mapping()).unwrap();
    assert_eq!(desired["externalId"], user.id);
    assert_eq!(desired["active"], false);
    let mut remote = desired.clone();
    remote["id"] = serde_json::json!("remote/id?x");
    remote["active"] = serde_json::json!(true);
    let plan = plan_outbound_user_provisioning(
        &user,
        Some(&remote),
        &default_outbound_user_mapping(),
        false,
    )
    .unwrap();
    assert_eq!(plan.path, "/Users/remote%2Fid%3Fx");
    assert_eq!(
        build_outbound_scim_request(&plan, &remote_config())
            .unwrap()
            .unwrap()
            .method,
        "PUT"
    );
    remote.as_object_mut().unwrap().remove("id");
    assert!(
        plan_outbound_user_provisioning(
            &user,
            Some(&remote),
            &default_outbound_user_mapping(),
            false
        )
        .is_err()
    );
}

#[tokio::test]
async fn outbound_inventory_is_bounded_and_group_membership_is_order_independent() {
    let a = serde_json::json!({"id":"a", "externalId":"ea"});
    let b = serde_json::json!({"id":"b", "externalId":"eb"});
    let limits = OutboundInventoryLimits {
        page_size: 1,
        max_resources: 2,
    };
    let transport = ScriptedTransport::new(vec![
        list_page(2, 1, vec![a.clone()]),
        list_page(2, 2, vec![b.clone()]),
    ]);
    assert_eq!(
        list_outbound_resources(&remote_config(), &transport, "Users", &limits)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(
        transport.sent.lock().unwrap()[1]
            .url
            .ends_with("startIndex=2&count=1")
    );
    for pages in [
        vec![list_page(3, 1, vec![a.clone()])],
        vec![
            list_page(2, 1, vec![a.clone()]),
            list_page(2, 2, vec![a.clone()]),
        ],
        vec![list_page(2, 1, vec![a.clone()]), list_page(1, 2, vec![])],
        vec![list_page(2, 1, vec![])],
        vec![list_page(2, 1, vec![a.clone(), b.clone()])],
        vec![
            list_page(2, 1, vec![a.clone()]),
            list_page(2, 2, vec![serde_json::json!({"id":"b","externalId":"ea"})]),
        ],
    ] {
        assert!(
            list_outbound_resources(
                &remote_config(),
                &ScriptedTransport::new(pages),
                "Users",
                &limits
            )
            .await
            .is_err()
        );
    }
    let group = ScimGroup {
        external_id: None,
        id: "g".into(),
        realm_id: "corp".into(),
        display_name: "renamed".into(),
        members_json: serde_json::json!([{"value":"a"},{"value":"b"}]),
    };
    let remote = serde_json::json!({"id":"remote-g", "externalId":"g", "displayName":"renamed", "members":[{"value":"b", "display":"Bob"},{"value":"a"}]});
    assert_eq!(
        plan_outbound_group_entitlement_reconciliation(
            &group,
            Some(&remote),
            &remote_config(),
            false
        )
        .unwrap()
        .operation,
        OutboundOperation::Noop
    );
    let user = ScimUser {
        external_id: None,
        ..local_user()
    };
    assert!(
        plan_outbound_orphan_cleanup(
            std::slice::from_ref(&user),
            &[serde_json::json!({"id":"r","externalId":user.id})],
            &remote_config(),
            &default_outbound_orphan_cleanup_policy()
        )
        .unwrap()
        .is_empty()
    );
}
