use super::*;

async fn stored_resource<R: Repository>(repo: &R, resource: &str) -> serde_json::Value {
    if resource == "Devices" {
        serde_json::to_value(repo.get_scim_device("shared-id").await.unwrap().unwrap()).unwrap()
    } else {
        serde_json::to_value(
            repo.get_scim_event_subscription("shared-id")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }
}

pub(super) async fn assert_auxiliary_create_only_contract<R: Repository>(repo: Arc<R>) {
    use serde_json::{Value, json};

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    for (resource, error_resource, mut initial, mut changed) in [
        (
            "Devices",
            "Device",
            json!({"active":true,"displayName":"Original device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"1"}}),
            json!({"active":true,"displayName":"Changed device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"2"}}),
        ),
        (
            "EventSubscriptions",
            "EventSubscription",
            json!({"callback":"https://events.example.com/original","eventTypes":["user.created"]}),
            json!({"callback":"https://events.example.com/changed","eventTypes":["user.deleted"],"enabled":false}),
        ),
    ] {
        initial["id"] = "shared-id".into();
        initial["realm"] = "other".into();
        let response = realm_request(&app, Method::POST, resource, "corp", initial).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let etag = response.headers()[ETAG].to_str().unwrap().to_owned();
        let created = response_json(response).await;
        assert_eq!(created["id"], "shared-id");
        assert_eq!(created["meta"]["version"], etag);
        let incumbent = stored_resource(repo.as_ref(), resource).await;
        assert_eq!(incumbent["realm_id"], "corp");

        changed["id"] = "shared-id".into();
        for (realm, body_realm) in [("corp", "other"), ("other", "corp")] {
            changed["realm"] = body_realm.into();
            let response =
                realm_request(&app, Method::POST, resource, realm, changed.clone()).await;
            assert_scim_uniqueness_conflict(
                response,
                &format!("SCIM {error_resource} identifier already exists"),
            )
            .await;
            assert_eq!(stored_resource(repo.as_ref(), resource).await, incumbent);
        }

        let path = format!("{resource}/shared-id");
        for method in [Method::GET, Method::DELETE] {
            let response = realm_request(&app, method.clone(), &path, "other", Value::Null).await;
            assert_scim_not_found_response(response, "shared-id").await;
            let missing_path = format!("{resource}/missing-id");
            let response = realm_request(&app, method, &missing_path, "corp", Value::Null).await;
            assert_scim_not_found_response(response, "missing-id").await;
        }
        let response = realm_request(&app, Method::GET, &path, "corp", Value::Null).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, created);
    }
}
