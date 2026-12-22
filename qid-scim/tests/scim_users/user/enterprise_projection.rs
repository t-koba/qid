use super::*;

#[tokio::test]
async fn scim_enterprise_scoped_projection_selects_attributes() {
    let (app, repo, path) = setup_with_store().await;
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"scoped-projection@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"E1","costCenter":"C1","organization":"Org","division":"Div","department":"Eng","manager":{"value":"manager-1","$ref":"/scim/v2/Users/manager-1"}}}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_owned();
    let uri = format!("/scim/v2/Users/{id}");

    // Seed a readOnly displayName and an authoritative deprovision timestamp.
    let mut stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1_050);
    stored.enterprise_json["manager"]["displayName"] = json!("Boss");
    stored.enterprise_json["deprovisioned_at"] = json!(9_999);
    repo.update_scim_user(&stored).await.unwrap();

    let (full_etag, full) = ok_etag(&app, &uri).await;
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"],
        json!(1_050)
    );
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["manager"]["displayName"],
        json!("Boss")
    );

    // Scoped inclusion keeps only the selected enterprise attribute.
    let qualified = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, selected) = ok_etag(&app, &format!("{uri}?attributes={qualified}")).await;
    assert_eq!(etag, full_etag);
    assert_eq!(selected["id"], full["id"]);
    assert_eq!(
        selected[ENTERPRISE_USER_SCHEMA],
        json!({"employeeNumber": "E1"})
    );
    assert_eq!(
        selected["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA])
    );
    assert!(selected.get("userName").is_none());
    assert!(
        selected[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );

    // Manager subattributes are case-insensitive across the schema prefix.
    let mixed = format!(
        "{}:MaNaGeR.VaLuE",
        ENTERPRISE_USER_SCHEMA.to_ascii_uppercase()
    );
    let (etag, manager_value) = ok_etag(&app, &format!("{uri}?attributes={mixed}")).await;
    assert_eq!(etag, full_etag);
    assert_eq!(
        manager_value[ENTERPRISE_USER_SCHEMA],
        json!({"manager": {"value": "manager-1"}})
    );

    // Whole-manager selection keeps every advertised subattribute.
    let whole_manager = format!("{ENTERPRISE_USER_SCHEMA}:manager");
    let manager_all = ok(
        &app,
        Method::GET,
        &format!("{uri}?attributes={whole_manager}"),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        manager_all[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({
            "value": "manager-1",
            "$ref": "/scim/v2/Users/manager-1",
            "displayName": "Boss",
        })
    );

    // Whole-extension selection still returns every enterprise value.
    let whole = ok(
        &app,
        Method::GET,
        &format!("{uri}?attributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(whole[ENTERPRISE_USER_SCHEMA], full[ENTERPRISE_USER_SCHEMA]);

    // Scoped exclusion removes only the named attribute or subattribute.
    let excluded_attr = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, excluded) =
        ok_etag(&app, &format!("{uri}?excludedAttributes={excluded_attr}")).await;
    assert_eq!(etag, full_etag);
    assert!(
        excluded[ENTERPRISE_USER_SCHEMA]
            .get("employeeNumber")
            .is_none()
    );
    assert_eq!(excluded[ENTERPRISE_USER_SCHEMA]["department"], json!("Eng"));
    assert_eq!(
        excluded[ENTERPRISE_USER_SCHEMA]["manager"]["value"],
        json!("manager-1")
    );

    let excluded_ref = format!("{ENTERPRISE_USER_SCHEMA}:manager.$ref");
    let excluded_sub = ok(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_ref}"),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        excluded_sub[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({"value": "manager-1", "displayName": "Boss"})
    );

    let without_enterprise = ok(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
    )
    .await;
    assert!(without_enterprise.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert_eq!(without_enterprise["schemas"], json!([CORE_USER_SCHEMA]));

    // The collection path projects the same scoped enterprise value.
    let listed = get_json(
        &app,
        &format!("/scim/v2/Users?attributes={qualified}"),
        Some("corp"),
    )
    .await;
    assert_eq!(listed["totalResults"], 1);
    assert_eq!(
        listed["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );
    let listed_excluded = get_json(
        &app,
        &format!("/scim/v2/Users?excludedAttributes={excluded_ref}"),
        Some("corp"),
    )
    .await;
    assert_eq!(
        listed_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // The SearchRequest path shares the same scoped projection.
    let searched = ok(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "attributes": [qualified],
        }),
        None,
    )
    .await;
    assert_eq!(
        searched["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );
    let searched_excluded = ok(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "excludedAttributes": [excluded_ref],
        }),
        None,
    )
    .await;
    assert_eq!(
        searched_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // Unsupported enterprise paths stay 400 on every projection path.
    // A non-ASCII byte at the parser's prefix boundary must not panic.
    let unicode_prefix = format!(
        "{}%C3%A9:employeeNumber",
        "a".repeat(ENTERPRISE_USER_SCHEMA.len() - 1)
    );
    for bad_path in [
        unicode_prefix,
        format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"),
        format!("{ENTERPRISE_USER_SCHEMA}:unknown"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:department.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.value.extra"),
    ] {
        bad(
            &app,
            Method::GET,
            &format!("{uri}?attributes={bad_path}"),
            Value::Null,
        )
        .await;
        bad(
            &app,
            Method::GET,
            &format!("/scim/v2/Users?excludedAttributes={bad_path}"),
            Value::Null,
        )
        .await;
        bad(
            &app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "filter": r#"userName eq "scoped-projection@example.com""#,
                "attributes": [bad_path],
            }),
        )
        .await;
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
