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

#[tokio::test]
async fn access_review_route_builds_persists_lists_and_closes_campaign() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let now = qid_core::util::now_seconds();
    for (id, subject, entitlement) in [
        ("review-campaign-grant-1", "user-1", "app:erp:admin"),
        ("review-campaign-grant-2", "user-1", "app:erp:audit"),
        ("review-campaign-grant-3", "user-2", "app:erp:read"),
    ] {
        repo.store_iga_access_grant(&IgaAccessGrantRecord {
            id: id.to_string(),
            tenant_id: "test".to_string(),
            request_id: format!("{id}-request"),
            subject: subject.to_string(),
            entitlement: entitlement.to_string(),
            granted_at_epoch_seconds: now,
            expires_at_epoch_seconds: Some(now + 3600),
            approval_ids: vec![format!("{id}-approval")],
            revoked: false,
        })
        .await
        .expect("store review campaign source grant failed");
    }
    repo.store_iga_finding(&IgaFindingRecord {
        id: "review-orphan-user-1".to_string(),
        tenant_id: "test".to_string(),
        finding_type: "orphaned_service_account".to_string(),
        subject: "user-1".to_string(),
        severity: "high".to_string(),
        evidence_json: serde_json::json!({"source":"test"}),
        detected_at_epoch_seconds: now,
        resolved: false,
    })
    .await
    .expect("store review campaign source finding failed");
    // Spoofed evidence must not leak into the campaign: assignments and
    // dormant/orphan subjects are repository-derived, unknown fields ignored.
    let payload = serde_json::json!({
        "reviewer": "auditor-1",
        "assignments": {
            "ghost-user": ["app:erp:admin"]
        },
        "dormant_subjects": ["ghost-user"],
        "orphan_subjects": ["ghost-user"],
        "due_in_seconds": 86400
    });

    let body = post_json(app.clone(), "/iga/v1/access-reviews", payload, &session_id).await;
    let campaign_id = body["id"].as_str().unwrap();
    assert_eq!(body["tenant_id"], "test");
    assert_eq!(body["reviewer"], "security-admin");
    assert_eq!(body["status"], "open");
    assert_eq!(body["subjects"].as_array().unwrap().len(), 2);
    assert_eq!(body["subjects"][0]["subject"], "user-1");
    assert_eq!(body["subjects"][0]["recommendation"], "revoke");
    assert!(
        body["subjects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|subject| subject["subject"] != "ghost-user"),
        "spoofed assignments must not create campaign subjects"
    );

    let stored = repo
        .get_iga_access_review_campaign("test", campaign_id)
        .await
        .expect("get stored IGA access review campaign failed")
        .expect("stored IGA access review campaign missing");
    assert_eq!(stored.tenant_id, "test");
    assert_eq!(stored.reviewer, "security-admin");
    assert_eq!(stored.status, "open");
    assert_eq!(stored.subjects_json.as_array().unwrap().len(), 2);

    let grant_now = qid_core::util::now_seconds();
    repo.store_iga_access_grant(&IgaAccessGrantRecord {
        id: "review-grant-1".to_string(),
        tenant_id: "test".to_string(),
        request_id: "review-request-1".to_string(),
        subject: "user-1".to_string(),
        entitlement: "app:erp:admin".to_string(),
        granted_at_epoch_seconds: grant_now,
        expires_at_epoch_seconds: Some(grant_now + 3600),
        approval_ids: vec!["review-approval-1".to_string()],
        revoked: false,
    })
    .await
    .expect("store review remediation grant failed");

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/access-reviews")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["tenant_id"], "test");
    assert_eq!(list_body["campaigns"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["campaigns"][0]["id"], campaign_id);

    let decision_payload = serde_json::json!({
        "subject": "user-1",
        "decision": "revoke",
        "reason": "Orphaned owner"
    });
    let decision_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/access-reviews/{campaign_id}/decisions"))
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(decision_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decision_response.status(), StatusCode::OK);
    let decision_body = json(decision_response).await;
    let decision_id = decision_body["decision"]["id"].as_str().unwrap();
    assert_eq!(decision_body["tenant_id"], "test");
    assert_eq!(decision_body["decision"]["campaign_id"], campaign_id);
    assert_eq!(decision_body["decision"]["subject"], "user-1");
    assert_eq!(decision_body["decision"]["decision"], "revoke");
    let revoked_ids = decision_body["revoked_grants"].as_array().unwrap();
    assert!(revoked_ids.iter().any(|id| id == "review-campaign-grant-1"));
    assert!(revoked_ids.iter().any(|id| id == "review-campaign-grant-2"));
    assert!(revoked_ids.iter().any(|id| id == "review-grant-1"));

    let stored_decisions = repo
        .list_iga_access_review_decisions("test", campaign_id)
        .await
        .expect("list stored IGA access review decisions failed");
    assert_eq!(stored_decisions.len(), 1);
    assert_eq!(stored_decisions[0].id, decision_id);
    let revoked_grants = repo
        .list_iga_access_grants("test", Some("user-1"))
        .await
        .expect("list review remediation grants failed");
    assert_eq!(revoked_grants.len(), 3);
    assert!(
        revoked_grants
            .iter()
            .filter(|grant| grant.revoked)
            .all(|grant| matches!(
                grant.entitlement.as_str(),
                "app:erp:admin" | "app:erp:audit"
            ))
    );

    let decisions_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/iga/v1/access-reviews/{campaign_id}/decisions"))
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decisions_response.status(), StatusCode::OK);
    let decisions_body = json(decisions_response).await;
    assert_eq!(decisions_body["campaign_id"], campaign_id);
    assert_eq!(decisions_body["decisions"].as_array().unwrap().len(), 1);
    assert_eq!(decisions_body["decisions"][0]["id"], decision_id);

    let close_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/access-reviews/{campaign_id}/close"))
                .header("content-type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(
                    serde_json::json!({"tenant_id": "test"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(close_response.status(), StatusCode::OK);
    let close_body = json(close_response).await;
    assert_eq!(close_body["status"], "closed");

    let closed = repo
        .get_iga_access_review_campaign("test", campaign_id)
        .await
        .expect("get closed IGA access review campaign failed")
        .expect("closed IGA access review campaign missing");
    assert_eq!(closed.status, "closed");

    let late_decision_response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/access-reviews/{campaign_id}/decisions"))
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(
                    r#"{
                        "subject":"user-2",
                        "reviewer":"auditor-1",
                        "decision":"certify"
                    }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(late_decision_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn access_review_route_rejects_unrepresentable_due_time() {
    let (_store_dir, app, _repo, session_id) = setup_with_repo().await;
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-reviews")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(
                    r#"{"reviewer":"auditor-1","due_in_seconds":18446744073709551615}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn access_review_revoke_decision_retry_converges_without_new_effects() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let now = qid_core::util::now_seconds();
    repo.store_iga_access_grant(&IgaAccessGrantRecord {
        id: "retry-grant-1".to_string(),
        tenant_id: "test".to_string(),
        request_id: "retry-request-1".to_string(),
        subject: "user-9".to_string(),
        entitlement: "app:erp:read".to_string(),
        granted_at_epoch_seconds: now,
        expires_at_epoch_seconds: Some(now + 3600),
        approval_ids: vec![],
        revoked: false,
    })
    .await
    .expect("store retry grant failed");

    let campaign_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-reviews")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(r#"{"reviewer":"auditor-1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(campaign_response.status(), StatusCode::OK);
    let campaign_body = json(campaign_response).await;
    let campaign_id = campaign_body["id"].as_str().unwrap().to_string();

    let decide = |app: Router| {
        let campaign_id = campaign_id.clone();
        let session_id = session_id.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/iga/v1/access-reviews/{campaign_id}/decisions"))
                    .header("Content-Type", "application/json")
                    .header(ADMIN_SESSION_ID_HEADER, &session_id)
                    .body(Body::from(
                        r#"{"subject":"user-9","decision":"revoke","reason":"retry probe"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let first = decide(app.clone()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = json(first).await;
    assert_eq!(first_body["decision"]["decision"], "revoke");
    assert_eq!(
        first_body["revoked_grants"].as_array().unwrap().len(),
        1,
        "first revoke applies the effect before recording"
    );

    // Retrying the same revoke must be a harmless no-op on grants while still
    // recording the (duplicate) decision: effects-first keeps retries safe.
    let second = decide(app.clone()).await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = json(second).await;
    assert!(
        second_body["revoked_grants"].as_array().unwrap().is_empty(),
        "retry must find no active grants left to revoke"
    );

    let grants = repo
        .list_iga_access_grants("test", Some("user-9"))
        .await
        .expect("list retry grants failed");
    assert_eq!(grants.len(), 1);
    assert!(grants[0].revoked);
}

#[tokio::test]
async fn access_review_close_returns_not_found_for_missing_or_other_tenant() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let now = qid_core::util::now_seconds();
    let campaign = IgaAccessReviewCampaignRecord {
        id: "close-ok-1".to_string(),
        tenant_id: "test".to_string(),
        reviewer: "security-admin".to_string(),
        subjects_json: serde_json::json!([]),
        status: "open".to_string(),
        created_at_epoch_seconds: now,
        due_at_epoch_seconds: None,
    };
    repo.store_iga_access_review_campaign(&campaign)
        .await
        .expect("store close test campaign failed");
    let other_tenant_campaign = IgaAccessReviewCampaignRecord {
        id: "close-other-1".to_string(),
        tenant_id: "other".to_string(),
        reviewer: "security-admin".to_string(),
        subjects_json: serde_json::json!([]),
        status: "open".to_string(),
        created_at_epoch_seconds: now,
        due_at_epoch_seconds: None,
    };
    repo.store_iga_access_review_campaign(&other_tenant_campaign)
        .await
        .expect("store other tenant close test campaign failed");

    for id in ["close-ok-1", "close-ok-1"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/iga/v1/access-reviews/{id}/close"))
                    .header("Content-Type", "application/json")
                    .header(ADMIN_SESSION_ID_HEADER, &session_id)
                    .body(Body::from(
                        serde_json::json!({"tenant_id": "test"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        assert_eq!(body["id"], id);
        assert_eq!(body["status"], "closed");
    }
    let closed = repo
        .get_iga_access_review_campaign("test", "close-ok-1")
        .await
        .expect("get closed campaign failed")
        .expect("closed campaign missing");
    assert_eq!(closed.status, "closed");

    for id in ["review-missing", "close-other-1"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/iga/v1/access-reviews/{id}/close"))
                    .header("Content-Type", "application/json")
                    .header(ADMIN_SESSION_ID_HEADER, &session_id)
                    .body(Body::from(
                        serde_json::json!({"tenant_id": "test"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "close of {id} must be 404"
        );
        let body = json(response).await;
        assert_eq!(body["error"], "IGA access review campaign not found");
    }
    let other = repo
        .get_iga_access_review_campaign("other", "close-other-1")
        .await
        .expect("get other tenant campaign failed")
        .expect("other tenant campaign missing");
    assert_eq!(other.status, "open");
}
