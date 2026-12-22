use super::*;

#[tokio::test]
async fn deprovision_sla_audit_reports_met_pending_violated_and_missing() {
    let state = setup().await;
    let mut met_user = scim_user("user-met");
    met_user.external_id = Some("hr-met".to_string());
    met_user.active = false;
    mark_deprovisioned(&mut met_user, 1_050).unwrap();
    state.repo.create_scim_user(&met_user).await.unwrap();
    for (id, external_id) in [
        ("user-pending", "hr-pending"),
        ("user-violated", "hr-violated"),
    ] {
        state
            .repo
            .create_scim_user(&ScimUser {
                external_id: Some(external_id.to_string()),
                ..scim_user(id)
            })
            .await
            .unwrap();
    }

    let event = |external_id: &str, occurred_at| DeprovisionEvent {
        external_id: external_id.to_string(),
        occurred_at,
        provider_id: None,
    };
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[
            event("hr-met", 1_000),
            event("hr-pending", 2_000),
            event("hr-violated", 1_000),
            event("hr-missing", 1_000),
        ],
        100,
        2_050,
    )
    .await
    .unwrap();

    assert_eq!(findings[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(findings[0].deprovisioned_at, Some(1_050));
    assert_eq!(findings[1].status, DeprovisionSlaStatus::Pending);
    assert_eq!(findings[2].status, DeprovisionSlaStatus::Violated);
    assert_eq!(findings[3].status, DeprovisionSlaStatus::MissingUser);
}

#[tokio::test]
async fn audit_deprovision_sla_ignores_forged_enterprise_marker() {
    let state = setup().await;
    state
        .repo
        .create_scim_user(&ScimUser {
            id: "user-forged".to_string(),
            realm_id: "corp".to_string(),
            external_id: Some("hr-forged".to_string()),
            user_name: "forged@example.com".to_string(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({ "deprovisioned_at": 1_050 }),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: false,
        })
        .await
        .unwrap();
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[DeprovisionEvent {
            external_id: "hr-forged".to_string(),
            occurred_at: 1_000,
            provider_id: None,
        }],
        100,
        2_000,
    )
    .await
    .unwrap();
    assert_eq!(findings[0].status, DeprovisionSlaStatus::Violated);
    assert_eq!(findings[0].deprovisioned_at, None);
}

#[tokio::test]
async fn audit_deprovision_sla_disambiguates_shared_dn_by_provider_id() {
    let state = setup().await;
    let dn = "uid=shared,ou=people,dc=example,dc=com";
    let mut user_a = ScimUser {
        external_id: Some(dn.to_string()),
        user_name: "shared-a@example.com".to_string(),
        directory_provider_id: Some("provider-a".to_string()),
        active: false,
        ..scim_user("user-shared-a")
    };
    mark_deprovisioned(&mut user_a, 1_050).unwrap();
    state.repo.create_scim_user(&user_a).await.unwrap();
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some(dn.to_string()),
            user_name: "shared-b@example.com".to_string(),
            directory_provider_id: Some("provider-b".to_string()),
            ..scim_user("user-shared-b")
        })
        .await
        .unwrap();
    let event = |provider: Option<&str>| DeprovisionEvent {
        external_id: dn.to_string(),
        occurred_at: 1_000,
        provider_id: provider.map(str::to_string),
    };

    // Legacy provider-less events fail closed instead of selecting the first match.
    let err = audit_deprovision_sla(&state, "corp", &[event(None)], 100, 2_000)
        .await
        .expect_err("ambiguous legacy event must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    assert!(
        err.to_string().contains("provider_id"),
        "conflict must tell caller to provide provider_id: {err}"
    );

    // Explicit provider scope reports each owner's actual SLA.
    let finding_a = audit_deprovision_sla(&state, "corp", &[event(Some("provider-a"))], 100, 2_000)
        .await
        .unwrap();
    assert_eq!(finding_a.len(), 1);
    assert_eq!(finding_a[0].user_id.as_deref(), Some("user-shared-a"));
    assert_eq!(finding_a[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(finding_a[0].deprovisioned_at, Some(1_050));

    let finding_b = audit_deprovision_sla(&state, "corp", &[event(Some("provider-b"))], 100, 2_000)
        .await
        .unwrap();
    assert_eq!(finding_b.len(), 1);
    assert_eq!(finding_b[0].user_id.as_deref(), Some("user-shared-b"));
    assert_eq!(finding_b[0].status, DeprovisionSlaStatus::Violated);
    assert_eq!(finding_b[0].deprovisioned_at, None);

    // Blank provider scope is rejected, never treated as legacy.
    let blank_err = audit_deprovision_sla(&state, "corp", &[event(Some("  "))], 100, 2_000)
        .await
        .expect_err("blank provider_id must be rejected");
    assert!(
        matches!(blank_err, qid_core::error::QidError::BadRequest { .. }),
        "expected bad request, got {blank_err:?}"
    );

    // Old JSON without provider_id remains parseable as a legacy event.
    let legacy_json: DeprovisionEvent =
        serde_json::from_value(serde_json::json!({ "external_id": dn, "occurred_at": 1_000 }))
            .unwrap();
    assert_eq!(legacy_json.provider_id, None);

    // Duplicate rows within one provider fail closed even when scoped.
    let mut duplicate = user_a.clone();
    duplicate.id = "user-shared-a2".to_string();
    duplicate.user_name = "shared-a2@example.com".to_string();
    state.repo.create_scim_user(&duplicate).await.unwrap();
    let err = audit_deprovision_sla(&state, "corp", &[event(Some("provider-a"))], 100, 2_000)
        .await
        .expect_err("duplicate rows within one provider must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
}
