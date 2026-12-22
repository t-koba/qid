use super::super::support::*;

#[tokio::test]
async fn scim_bulk_rejects_invalid_bodies_and_envelopes_before_any_write() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let create = json!({"method": "POST", "path": "/Users", "bulkId": "first",
        "data": {"userName": "must-not-be-created"}});
    let envelope = |operations| json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations": operations});
    let reject = async |body: String, detail: &str| {
        let response = send_bulk_request(&app, body.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{body}: {error}"
        );
    };
    // A JSON sequence must not be mapped positionally onto failOnErrors and
    // Operations, and invalid JSON must not drive a write.
    for (body, detail) in [
        (
            r#"[[1,[{"method":"POST","path":"/Users","bulkId":"u","data":{"realm":"corp","userName":"bulk@example.com"}}]]]"#,
            "BulkRequest body must be a JSON object",
        ),
        (
            "{",
            "BulkRequest body must be valid JSON with unique object members",
        ),
    ] {
        reject(body.to_string(), detail).await;
    }
    let change_field = |mut object: Value, field: &str, value: Option<Value>| {
        if let Some(value) = value {
            object[field] = value;
        } else {
            object.as_object_mut().unwrap().remove(field);
        }
        object
    };
    for schemas in [
        None,
        Some(json!(BULK_REQUEST_SCHEMA)),
        Some(json!([])),
        Some(json!([null])),
        Some(json!([BULK_REQUEST_SCHEMA, BULK_REQUEST_SCHEMA])),
        Some(json!([
            BULK_REQUEST_SCHEMA.replace("BulkRequest", "bulkRequest")
        ])),
    ] {
        reject(
            change_field(envelope(json!([create])), "schemas", schemas).to_string(),
            "schemas must contain only",
        )
        .await;
    }
    for (field, value, detail) in [
        ("Operations", None, "Operations must be an array"),
        (
            "Operations",
            Some(Value::Null),
            "Operations must be an array",
        ),
        ("Operations", Some(json!({})), "Operations must be an array"),
        ("failOnErrors", Some(Value::Null), "failOnErrors must be"),
        ("failOnErrors", Some(json!("1")), "failOnErrors must be"),
        ("failOnErrors", Some(json!(-1)), "failOnErrors must be"),
        ("failOnErrors", Some(json!(1.5)), "failOnErrors must be"),
        (
            "unexpected",
            Some(json!(true)),
            "unknown field \"unexpected\"",
        ),
    ] {
        reject(
            change_field(envelope(json!([create])), field, value).to_string(),
            detail,
        )
        .await;
    }

    let realm = "corp".into();
    assert!(repo.list_scim_users(&realm).await.unwrap().is_empty());
    assert!(repo.list_scim_groups(&realm).await.unwrap().is_empty());
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reports_malformed_operations_and_counts_them_toward_the_error_limit() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let post = json!({"method":"pOsT", "path":"/Groups", "bulkId":"bad",
        "data":{"displayName":"must-not-be-created"}});
    let mut invalid = vec![(
        json!(["POST", "/Groups", "bad", {}]),
        "operation must be a JSON object",
    )];
    for (field, value, detail) in [
        (
            "unexpected",
            Some(json!(true)),
            "unknown field \"unexpected\"",
        ),
        ("method", None, "method must be a non-empty string"),
        ("method", Some(json!(false)), "method must be a string"),
        (
            "method",
            Some(json!("")),
            "method must be a non-empty string",
        ),
        ("path", None, "path must be a non-empty string"),
        ("path", Some(json!(1)), "path must be a string"),
        ("path", Some(json!("")), "path must be a non-empty string"),
        ("bulkId", None, "bulkId must be a nonblank string for POST"),
        (
            "bulkId",
            Some(json!(" \t")),
            "bulkId must be a nonblank string for POST",
        ),
        ("bulkId", Some(Value::Null), "bulkId must be a string"),
        ("bulkId", Some(json!(1)), "bulkId must be a string"),
        ("version", Some(Value::Null), "version must be a string"),
        ("version", Some(json!(false)), "version must be a string"),
        ("data", None, "data must be a JSON object"),
        ("data", Some(Value::Null), "data must be a JSON object"),
        ("data", Some(json!([])), "data must be a JSON object"),
    ] {
        let mut operation = post.clone();
        if let Some(value) = value {
            operation[field] = value;
        } else {
            operation.as_object_mut().unwrap().remove(field);
        }
        invalid.push((operation, detail));
    }
    for method in ["put", "PATCH"] {
        invalid.push((
            json!({"method":method, "path":"/Users/missing"}),
            "data must be a JSON object",
        ));
    }
    let operations: Vec<_> = invalid.iter().map(|(op, _)| op).collect();
    let result = version_test_bulk(&app, json!({"Operations": operations})).await;
    let results = result["Operations"].as_array().unwrap();
    assert_eq!(results.len(), invalid.len());
    for (index, (result, (operation, detail))) in results.iter().zip(invalid).enumerate() {
        assert_eq!(result["status"], "400", "{operation}: {result}");
        assert_eq!(
            result["response"],
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": "400",
                "detail": format!("Operations[{index}]: {detail}")
            })
        );
        if let Some(method) = operation.get("method").and_then(Value::as_str)
            && !method.is_empty()
        {
            assert_eq!(result["method"], method.to_ascii_uppercase());
        }
    }

    // Malformed operations count toward failOnErrors; without a limit later
    // operations still run.
    let user = |alias, name| {
        json!({"method":"POST", "path":"/Users", "bulkId":alias,
        "data":{"realm":"corp", "userName":name}})
    };
    for (limited, before, after) in [
        (false, "before-unlimited", "after-unlimited"),
        (true, "before-limited", "after-limited"),
    ] {
        let mut request =
            json!({"Operations": [user("before", before), null, user("after", after)]});
        if limited {
            request["failOnErrors"] = json!(1);
        }
        let result = version_test_bulk(&app, request).await;
        let results = result["Operations"].as_array().unwrap();
        let expected: &[_] = if limited {
            &["201", "400"]
        } else {
            &["201", "400", "201"]
        };
        let actual: Vec<_> = results
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect();
        assert_eq!(actual, expected, "{result}");
        assert_eq!(results[0]["bulkId"], "before");
        assert_eq!(results[1]["response"]["status"], "400");
        if !limited {
            assert_eq!(results[2]["bulkId"], "after");
        }
    }
    let mut stored: Vec<_> = repo
        .list_scim_users(&"corp".into())
        .await
        .unwrap()
        .into_iter()
        .map(|user| user.user_name)
        .collect();
    stored.sort_unstable();
    assert_eq!(
        stored,
        ["after-unlimited", "before-limited", "before-unlimited"]
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reports_duplicate_post_ids_without_publishing_an_alias() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = |alias, name| {
        json!({"method":"POST", "path":"/Users", "bulkId":alias,
        "data":{"realm":"corp", "userName":name}})
    };
    let result = version_test_bulk(&app, json!({"Operations": [
        user("duplicate", "first"),
        {"method":"pOsT", "path":"/Groups", "bulkId":"duplicate", "data":{"displayName":"second"}},
        user("ambiguous", "third"),
        {"method":"POST", "path":false, "bulkId":"ambiguous"},
        {"method":"DELETE", "path":"/Users/bulkId:duplicate"},
        user("independent", "independent")
    ]})).await;
    let results = result["Operations"].as_array().unwrap();
    assert_eq!(results.len(), 6);
    for (result, (alias, detail)) in results.iter().zip([
        ("duplicate", "duplicate bulkId"),
        ("duplicate", "duplicate bulkId"),
        ("ambiguous", "duplicate bulkId"),
        ("ambiguous", "Operations[3]: path must be a string"),
    ]) {
        assert_eq!(result["status"], "400", "{result}");
        assert_eq!(result["bulkId"], alias);
        assert_eq!(result["response"]["detail"], detail);
    }
    assert_eq!(results[4]["status"], "400", "{result}");
    assert_eq!(results[5]["status"], "201", "{result}");
    let realm = "corp".into();
    assert!(repo.list_scim_groups(&realm).await.unwrap().is_empty());
    let users = repo.list_scim_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].user_name, "independent");
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
