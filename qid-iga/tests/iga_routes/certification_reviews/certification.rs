use super::*;

#[tokio::test]
async fn certification_routes_record_attestations_and_export_iga_evidence() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let entitlement = serde_json::json!({
        "id": "app:custom:admin",
        "display_name": "Custom administrator",
        "owner": "security-admin",
        "risk_level": "critical",
        "conflicting_entitlements": [],
        "max_duration_seconds": 900,
        "active": true
    });
    let entitlement_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/entitlements")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(entitlement.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(entitlement_response.status(), StatusCode::OK);

    let manager_certification = serde_json::json!({
        "certification_type": "manager",
        "campaign_id": "review-1",
        "subject": "user-1",
        "entitlement": "app:custom:admin",
        "certifier": "manager-1",
        "decision": "certify",
        "reason": "User still needs access",
        "evidence_json": {"manager_chain": ["manager-1"]}
    });
    let manager_body = post_json(
        app.clone(),
        "/iga/v1/certifications",
        manager_certification,
        &session_id,
    )
    .await;
    assert_eq!(
        manager_body["certification"]["certification_type"],
        "manager"
    );
    assert_eq!(manager_body["certification"]["decision"], "certify");

    let wrong_owner_body = post_raw(
        app.clone(),
        "/iga/v1/certifications",
        r#"{
                        "certification_type":"application_owner",
                        "subject":"user-1",
                        "entitlement":"app:custom:admin",
                        "certifier":"not-owner",
                        "decision":"certify"
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(
        wrong_owner_body["certification"]["certifier"],
        "security-admin"
    );

    let owned_entitlement = serde_json::json!({
        "id": "app:owned:admin",
        "display_name": "Owned administrator",
        "owner": "security-admin",
        "risk_level": "critical",
        "conflicting_entitlements": [],
        "max_duration_seconds": 900,
        "active": true
    });
    let owned_entitlement_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/entitlements")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(owned_entitlement.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owned_entitlement_response.status(), StatusCode::OK);

    let app_owner_certification = serde_json::json!({
        "certification_type": "application_owner",
        "subject": "user-1",
        "entitlement": "app:owned:admin",
        "decision": "certify",
        "evidence_json": {"application": "custom"}
    });
    let app_owner_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/certifications")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(app_owner_certification.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_owner_response.status(), StatusCode::OK);

    let privileged_attestation = serde_json::json!({
        "certification_type": "privileged_role",
        "subject": "user-1",
        "entitlement": "app:custom:admin",
        "certifier": "security-admin",
        "decision": "exception",
        "reason": "Break-glass coverage",
        "evidence_json": {"privileged": true}
    });
    let privileged_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/certifications")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(privileged_attestation.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(privileged_response.status(), StatusCode::OK);

    let manager_list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/certifications?certification_type=manager")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manager_list_response.status(), StatusCode::OK);
    let manager_list = json(manager_list_response).await;
    assert_eq!(manager_list["certifications"].as_array().unwrap().len(), 1);

    let stored = repo
        .list_iga_certifications("test", None)
        .await
        .expect("list stored IGA certifications failed");
    assert_eq!(stored.len(), 4);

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
    assert_eq!(evidence["schema_version"], "qid.iga.evidence.v1");
    assert_eq!(evidence["tenant_id"], "test");
    assert_eq!(evidence["certifications"].as_array().unwrap().len(), 4);
    assert!(evidence["generated_at_epoch_seconds"].as_u64().is_some());
}
