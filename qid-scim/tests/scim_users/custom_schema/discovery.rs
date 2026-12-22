use super::*;

#[tokio::test]
async fn scim_discovery_custom_lookup_decodes_one_segment_in_the_authenticated_realm() {
    let (app, _, dir) =
        setup_custom_users(custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label")).await;
    // The path escape %2F represents a slash, but %252F represents the literal %2F in the URN.
    let detail = "Schemas/urn%3Aexample%3AProfile%2FRegion%252FUnit";
    let uri = format!("/scim/v2/{detail}");
    let schemas = get_json(&app, "/scim/v2/Schemas", Some("corp")).await;
    let advertised = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == CUSTOM_DISCOVERY_URN)
        .unwrap();
    assert_eq!(
        advertised["schemas"],
        serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
    );
    assert_eq!(&get_json(&app, &uri, Some("corp")).await, advertised);
    assert_eq!(
        &get_json(
            &app,
            "/scim/v2/Schemas/URN:EXAMPLE:Profile%2FRegion%252fUnit",
            Some("corp")
        )
        .await,
        advertised
    );
    for id in [
        "urn:example:profile%2FRegion%252FUnit",
        "urn:example:Profile%2FRegion%2FUnit",
    ] {
        assert_scim_discovery_not_found(&app, &format!("Schemas/{id}"), "corp").await;
    }
    assert_scim_discovery_not_found(&app, &format!("{detail}?realm=corp"), "other").await;

    for realm in ["corp", "other"] {
        let types = get_json(&app, "/scim/v2/ResourceTypes", Some(realm)).await;
        let advertised_user = types["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "User")
            .unwrap();
        let user = get_json(&app, "/scim/v2/ResourceTypes/User?realm=corp", Some(realm)).await;
        assert_eq!(
            user["schemas"],
            serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:ResourceType"])
        );
        assert_eq!(user["name"], "User");
        assert_eq!(&user, advertised_user);
        let custom_extension =
            serde_json::json!({"schema": CUSTOM_DISCOVERY_URN, "required": false});
        assert_eq!(
            user["schemaExtensions"]
                .as_array()
                .unwrap()
                .contains(&custom_extension),
            realm == "corp"
        );
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_decimal_attributes_distinguish_objects_from_numbers() {
    use serde_json::{Value, json};

    let mut schema = custom_schema(CUSTOM_URN, "Custom", "score");
    schema.attributes[0].r#type = "decimal".into();
    let (app, _, dir) = setup_custom_users(schema).await;
    let marker = json!({"$serde_json::private::Number": "1.0"});
    let exact_decimal = |digit| {
        format!("9007199254740992.00000000000000000{digit}")
            .parse::<serde_json::Number>()
            .unwrap()
    };
    let user = |score| json!({"userName": "decimals", (CUSTOM_URN): {"score": score}});
    let patch = |score| {
        json!({"Operations": [{
            "op": "replace", "path": format!("{CUSTOM_URN}:score"), "value": score
        }]})
    };
    let mut uri = "/scim/v2/Users".to_owned();
    for (index, method) in [Method::POST, Method::PUT, Method::PATCH]
        .into_iter()
        .enumerate()
    {
        let number = exact_decimal(index + 1);
        let payload = |score| {
            if method == Method::PATCH {
                patch(score)
            } else {
                user(score)
            }
        };
        let (_, rejected) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(marker.clone()),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(
            rejected
                .to_string()
                .contains("invalid SCIM custom attribute value"),
            "{rejected}"
        );
        let expected = if method == Method::POST {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let (_, accepted) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(Value::Number(number.clone())),
            None,
            expected,
        )
        .await;
        assert_eq!(accepted[CUSTOM_URN]["score"].as_number(), Some(&number));
        if method == Method::POST {
            uri.push('/');
            uri.push_str(accepted["id"].as_str().unwrap());
        }
    }

    let number = exact_decimal(4);
    let path = uri.strip_prefix("/scim/v2").unwrap();
    let bulk = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "bad", "data": user(marker.clone())},
            {"method": "PUT", "path": path, "data": user(marker.clone())},
            {"method": "PATCH", "path": path, "data": patch(marker)},
            {"method": "PATCH", "path": path, "data": patch(Value::Number(number.clone()))}
        ]}),
    )
    .await;
    let results = bulk["Operations"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    for result in &results[..3] {
        assert_eq!(result["status"], "400", "{result}");
        assert!(
            result["response"]["detail"]
                .as_str()
                .unwrap()
                .contains("invalid SCIM custom attribute value"),
            "{result}"
        );
    }
    assert_eq!(results[3]["status"], "200", "{bulk}");
    let stored = version_test_get(&app, &uri).await;
    assert_eq!(stored[CUSTOM_URN]["score"].as_number(), Some(&number));
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}
