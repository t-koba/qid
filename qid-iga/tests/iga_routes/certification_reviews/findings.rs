use super::*;

#[tokio::test]
async fn finding_routes_reject_foreign_admin_tenant_scope() {
    let (_store_dir, app, _repo, session_id) = setup_with_repo().await;
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/findings?tenant_id=other")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn finding_routes_detect_resolve_and_export_sod_conflicts_from_grants() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let now = qid_core::util::now_seconds();
    for (id, entitlement) in [
        ("finding-grant-admin", "app:erp:admin"),
        ("finding-grant-audit", "app:erp:audit"),
    ] {
        repo.store_iga_access_grant(&IgaAccessGrantRecord {
            id: id.to_string(),
            tenant_id: "test".to_string(),
            request_id: format!("{id}-request"),
            subject: "user-conflicted".to_string(),
            entitlement: entitlement.to_string(),
            granted_at_epoch_seconds: now,
            expires_at_epoch_seconds: Some(now + 3600),
            approval_ids: vec![format!("{id}-approval")],
            revoked: false,
        })
        .await
        .expect("store finding source grant failed");
    }
    let payload = serde_json::json!({});
    let detect_body = post_json(app.clone(), "/iga/v1/findings/detect", payload, &session_id).await;
    assert_eq!(detect_body["findings"].as_array().unwrap().len(), 2);
    let finding_id = detect_body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["finding_type"] == "sod_conflict")
        .and_then(|finding| finding["id"].as_str())
        .unwrap()
        .to_string();

    let stored = repo
        .list_iga_findings("test", None)
        .await
        .expect("list stored IGA findings failed");
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .any(|finding| finding.subject == "user-conflicted")
    );

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/findings?finding_type=sod_conflict")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["findings"].as_array().unwrap().len(), 2);
    assert_eq!(list_body["findings"][0]["subject"], "user-conflicted");

    let resolve_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/findings/{finding_id}/resolve"))
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_response.status(), StatusCode::OK);
    let resolved = repo
        .list_iga_findings("test", Some("sod_conflict"))
        .await
        .expect("list resolved IGA findings failed");
    assert!(resolved.iter().any(|finding| finding.resolved));

    let evidence_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/evidence")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evidence_response.status(), StatusCode::OK);
    let evidence = json(evidence_response).await;
    assert_eq!(evidence["findings"].as_array().unwrap().len(), 2);
}
