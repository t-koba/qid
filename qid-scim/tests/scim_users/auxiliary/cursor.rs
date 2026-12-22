use super::*;

#[tokio::test]
async fn scim_auxiliary_over_cap_index_is_capped_with_followable_cursor() {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("aux-{index:03}");
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.clone(),
            realm_id: "corp".into(),
            active: true,
            external_id: None,
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: None,
            model: None,
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id,
            realm_id: "corp".into(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }

    for resource in ["Devices", "EventSubscriptions"] {
        // An ordinary small index page keeps its shape with no cursor.
        let small = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=100"),
            None,
        )
        .await;
        assert_eq!(small["totalResults"], 201, "{resource}");
        assert_eq!(small["itemsPerPage"], 100, "{resource}");
        assert!(small.get("nextCursor").is_none(), "{resource}");

        // An over-cap index request is capped but offers a cursor that is
        // followed with the original count.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=201"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 201, "{resource}");
        assert_eq!(first["itemsPerPage"], 200, "{resource}");
        assert_eq!(
            first["Resources"].as_array().unwrap().len(),
            200,
            "{resource}"
        );
        assert_eq!(first["Resources"][0]["id"], "aux-000", "{resource}");
        assert_eq!(first["Resources"][199]["id"], "aux-199", "{resource}");
        let cursor = first["nextCursor"]
            .as_str()
            .expect("over-cap auxiliary index page must offer a cursor");
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 201, "{resource}");
        assert_eq!(second["itemsPerPage"], 1, "{resource}");
        assert_eq!(second["Resources"][0]["id"], "aux-200", "{resource}");
        assert!(second.get("nextCursor").is_none(), "{resource}");

        // An explicitly empty cursor with an over-cap count stays invalid,
        // as does a continuation with a mismatched or omitted count above
        // the cap.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=200"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1000"),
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
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_file() {
    let (app_holder, repo, path) = setup_with_store().await;
    drop(app_holder);
    assert_auxiliary_cursor_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_auxiliary_cursor_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}
