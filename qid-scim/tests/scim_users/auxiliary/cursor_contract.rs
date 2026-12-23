use super::*;

pub(super) async fn assert_auxiliary_cursor_contract<R: Repository>(repo: std::sync::Arc<R>) {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};
    use serde_json::json;
    for (id, realm) in [
        ("dev-001", "corp"),
        ("dev-002", "corp"),
        ("dev-003", "corp"),
        ("dev-other", "other"),
    ] {
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            active: true,
            external_id: (id != "dev-002").then(|| "Ref".into()),
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: Some("Lab".into()),
            model: Some("A".into()),
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
    }
    for (id, realm) in [
        ("sub-001", "corp"),
        ("sub-002", "corp"),
        ("sub-003", "corp"),
        ("sub-other", "other"),
    ] {
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    let unsupported = realm_request(
        &app,
        Method::GET,
        "EventSubscriptions?filter=externalId+eq+%22Ref%22",
        "corp",
        json!({}),
    )
    .await;
    assert_scim_bad_request(unsupported, None).await;
    let devices = "/scim/v2/Devices?realm=corp&count=1&attributes=displayName";
    let filtered = format!("{devices}&filter=externalId+eq+%22Ref%22");
    let first = get_json(&app, &format!("{filtered}&cursor="), None).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "dev-001");
    assert!(first["Resources"][0].get("externalId").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    let next = get_json(&app, &format!("{filtered}&cursor={cursor}"), None).await;
    assert_eq!(next["Resources"][0]["id"], "dev-003");
    assert!(next.get("nextCursor").is_none());
    for changed in [
        filtered.replace("Ref", "ref"),
        filtered.replace("displayName", "meta"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{changed}&cursor={cursor}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(response).await["scimType"], "invalidCursor");
    }
    let qualified =
        format!("{devices}&filter={CORE_DEVICE_SCHEMA}:EXTERNALID+EQ+%22Ref%22&startIndex=2");
    assert_eq!(
        get_json(&app, &qualified, None).await["Resources"],
        next["Resources"]
    );
    assert_eq!(
        get_json(&app, &filtered.replace("Ref", "ref"), None).await["totalResults"],
        0
    );
    for (resource, first_id, second_id, third_id) in [
        ("Devices", "dev-001", "dev-002", "dev-003"),
        ("EventSubscriptions", "sub-001", "sub-002", "sub-003"),
    ] {
        // Index mode keeps its exact shape with no nextCursor.
        let index = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=1"),
            None,
        )
        .await;
        assert_eq!(index["totalResults"], 3, "{resource}");
        assert_eq!(index["startIndex"], 1, "{resource}");
        assert_eq!(index["itemsPerPage"], 1, "{resource}");
        assert_eq!(index["Resources"][0]["id"], first_id, "{resource}");
        assert!(index.get("nextCursor").is_none(), "{resource}");

        let (schema, field) = if resource == "Devices" {
            (CORE_DEVICE_SCHEMA, "displayName")
        } else {
            (EVENT_SUBSCRIPTION_SCHEMA, "eventTypes")
        };
        let qualified = format!("{schema}:{field}");
        let base = format!("/scim/v2/{resource}?realm=other&count=1");
        for name in [
            "id".to_owned(),
            format!("{}:ID", schema.to_ascii_uppercase()),
        ] {
            let uri = format!("{base}&filter={name}+EQ+%22{second_id}%22");
            let page = get_json(&app, &uri, Some("corp")).await;
            assert_eq!(page["totalResults"], 1);
            assert_eq!(page["Resources"][0]["id"], second_id);
            assert_eq!(get_json(&app, &uri, None).await["totalResults"], 0);
        }
        let selected = get_json(
            &app,
            &format!(
                "{base}&cursor=&ATTRIBUTES={},META",
                qualified.to_ascii_uppercase()
            ),
            Some("corp"),
        )
        .await;
        let full = &index["Resources"][0];
        assert_eq!(
            selected["Resources"],
            json!([{
                "id": first_id, "schemas": [schema], "meta": full["meta"], (field): full[field]
            }])
        );
        let resume = format!("{base}&cursor={}", selected["nextCursor"].as_str().unwrap());
        let continued = get_json(
            &app,
            &format!("{resume}&attributes=meta,{qualified}"),
            Some("corp"),
        )
        .await;
        assert_eq!(continued["Resources"][0]["id"], second_id);
        assert!(continued["Resources"][0].get(field).is_some());
        for changed in [
            "attributes=meta".to_owned(),
            format!("excludedAttributes=meta,{qualified}"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{resume}&{changed}"))
                        .extension(qid_scim::ScimRequestContext {
                            realm_id: "corp".into(),
                        })
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response_json(response).await["scimType"], "invalidCursor");
        }
        let excluded = get_json(
            &app,
            &format!("{base}&cursor=&excludedAttributes={schema},id,schemas"),
            Some("corp"),
        )
        .await;
        let row = &excluded["Resources"][0];
        assert_eq!(row["id"], first_id);
        assert!(row.get(field).is_none() && row.get("meta").is_none());
        let cursor = excluded["nextCursor"].as_str().unwrap();
        let next = get_json(
            &app,
            &format!("{base}&cursor={cursor}&excludedAttributes=schemas,id,{schema}"),
            Some("corp"),
        )
        .await;
        assert_eq!(next["Resources"][0]["id"], second_id);
        assert!(next["Resources"][0].get(field).is_none());
        if resource == "Devices" {
            assert_eq!(row[DEVICE_EXTENSION_SCHEMA], full[DEVICE_EXTENSION_SCHEMA]);
            let extension = DEVICE_EXTENSION_SCHEMA.to_ascii_uppercase();
            let partial = get_json(
                &app,
                &format!("{base}&attributes={extension}:MODEL"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                partial["Resources"],
                json!([{
                    "id": first_id, "schemas": [schema, DEVICE_EXTENSION_SCHEMA], DEVICE_EXTENSION_SCHEMA: {"model":"A"}
                }])
            );
            let pruned = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}:manufacturer"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                pruned["Resources"][0][DEVICE_EXTENSION_SCHEMA],
                json!({"model":"A"})
            );
            let removed = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}"),
                Some("corp"),
            )
            .await;
            let row = &removed["Resources"][0];
            assert_eq!(row["schemas"], json!([schema]));
            assert!(row.get(DEVICE_EXTENSION_SCHEMA).is_none());
            assert_eq!(row[field], full[field]);
        }

        // An empty cursor starts cursor pagination at the first page.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor=&count=1"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 3, "{resource}");
        assert_eq!(first["startIndex"], 1, "{resource}");
        assert_eq!(first["itemsPerPage"], 1, "{resource}");
        assert_eq!(first["Resources"][0]["id"], first_id, "{resource}");
        assert_eq!(first["Resources"], index["Resources"], "{resource}");
        let cursor = first["nextCursor"].as_str().expect("cursor").to_string();

        // A nonempty cursor follows the token and reports the next page.
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 2, "{resource}");
        assert_eq!(second["Resources"][0]["id"], second_id, "{resource}");
        let cursor2 = second["nextCursor"].as_str().expect("cursor").to_string();
        let third = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor2}&count=1"),
            None,
        )
        .await;
        assert_eq!(third["startIndex"], 3, "{resource}");
        assert_eq!(third["Resources"][0]["id"], third_id, "{resource}");
        assert!(third.get("nextCursor").is_none(), "{resource}");

        // Tenant isolation: the other realm sees only its own resource.
        let other = get_json(&app, &format!("/scim/v2/{resource}?realm=other"), None).await;
        assert_eq!(other["totalResults"], 1, "{resource}");
        assert!(other.get("nextCursor").is_none(), "{resource}");

        // The cursor takes precedence over startIndex under the resolved realm.
        let via_auth = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=other&cursor={cursor}&startIndex=1&count=1"),
            Some("corp"),
        )
        .await;
        assert_eq!(via_auth, second, "{resource}");

        // Repeating with a different effective count is rejected.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=2"),
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{resource} {uri}"
            );
        }

        // Invalid cursors report invalidCursor.
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=invalid&count=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "{resource}");
        assert_eq!(
            response_json(bad).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Cross-realm and cross-collection reuse is rejected.
        let other_resource = if resource == "Devices" {
            "EventSubscriptions"
        } else {
            "Devices"
        };
        for uri in [
            format!("/scim/v2/{resource}?realm=other&cursor={cursor}&count=1"),
            format!("/scim/v2/{other_resource}?realm=corp&cursor={cursor}&count=1"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCursor",
                "{resource} {uri}"
            );
        }
        // The authenticated realm binds the token as well.
        let cross_realm_auth = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&cursor={cursor}&count=1"),
            "other",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(
            cross_realm_auth.status(),
            StatusCode::BAD_REQUEST,
            "{resource}"
        );
        assert_eq!(
            response_json(cross_realm_auth).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Unrelated query keys are still rejected.
        let unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=&count=1&bogus=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::BAD_REQUEST, "{resource}");
    }
}
