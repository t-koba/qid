use super::super::*;

#[tokio::test]
async fn cross_tenant_id_collision_returns_conflict_without_mutation() {
    enum Case {
        CustomDomain(CustomDomain),
        DelegatedAdmin(qid_core::models::DelegatedTenantAdmin),
    }

    for (path, body, case) in [
        (
            "/admin/api/v1/tenants/tenant-other/custom-domains",
            r#"{
                "id":"domain-shared",
                "tenant_id":"tenant-other",
                "realm_id":"realm-other",
                "hostname":"login.other.example.com",
                "certificate_ref":"kms://certificates/other-login",
                "verified":true,
                "verification_status":"active",
                "dns_challenge_name":"_qid.login.other.example.com",
                "dns_challenge_value":"other-proof",
                "certificate_expires_at":1900000000,
                "certificate_renew_after":1880000000,
                "last_verified_at":1800000000
            }"#,
            Case::CustomDomain(CustomDomain {
                id: "domain-shared".to_string(),
                tenant_id: "tenant-saas".to_string(),
                realm_id: "realm-saas".to_string(),
                hostname: "login.customer.example.com".to_string(),
                certificate_ref: "kms://certificates/customer-login".to_string(),
                verified: true,
                verification_status: "active".to_string(),
                dns_challenge_name: Some("_qid.login.customer.example.com".to_string()),
                dns_challenge_value: Some("qid-domain-proof".to_string()),
                certificate_expires_at: Some(1_900_000_000),
                certificate_renew_after: Some(1_880_000_000),
                last_verified_at: Some(1_800_000_000),
            }),
        ),
        (
            "/admin/api/v1/tenants/tenant-other/delegated-admins",
            r#"{
                "id":"delegated-shared",
                "tenant_id":"tenant-other",
                "subject":"attacker@example.com",
                "roles":["app.admin"],
                "allowed_realm_ids":["realm-other"],
                "granted_by":"other-admin@example.com",
                "granted_at":1800000001,
                "expires_at":1860000000,
                "revoked":false
            }"#,
            Case::DelegatedAdmin(qid_core::models::DelegatedTenantAdmin {
                id: "delegated-shared".to_string(),
                tenant_id: "tenant-saas".to_string(),
                subject: "incumbent@example.com".to_string(),
                roles: vec!["app.admin".to_string()],
                allowed_realm_ids: vec!["realm-saas".to_string()],
                granted_by: "owner@example.com".to_string(),
                granted_at: 1_800_000_000,
                expires_at: Some(1_860_000_000),
                revoked: false,
            }),
        ),
    ] {
        let (app, state, db) = setup().await;
        seed_saas_realm_client(&state).await;
        state
            .repo
            .create_realm(
                &TenantId::from("tenant-other"),
                &RealmId::from("realm-other"),
                "https://other.customer.example.com",
                Some("Other tenant realm"),
            )
            .await
            .unwrap();
        match &case {
            Case::CustomDomain(incumbent) => {
                state.repo.store_custom_domain(incumbent).await.unwrap()
            }
            Case::DelegatedAdmin(incumbent) => state
                .repo
                .store_delegated_tenant_admin(incumbent)
                .await
                .unwrap(),
        }

        seed_other_tenant_admin(&state).await;

        let mut request = json_request(Method::POST, path, body);
        request.headers_mut().insert(
            "x-qid-admin-actor",
            "other-admin@example.com".parse().unwrap(),
        );
        request.headers_mut().insert(
            "x-qid-admin-session-id",
            "other-admin-session".parse().unwrap(),
        );
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT, "{path}");

        match case {
            Case::CustomDomain(incumbent) => {
                let saas = state.repo.list_custom_domains("tenant-saas").await.unwrap();
                assert_eq!(saas, vec![incumbent]);
                let other = state
                    .repo
                    .list_custom_domains("tenant-other")
                    .await
                    .unwrap();
                assert!(other.is_empty());
            }
            Case::DelegatedAdmin(incumbent) => {
                let saas = state
                    .repo
                    .list_delegated_tenant_admins("tenant-saas")
                    .await
                    .unwrap();
                assert_eq!(saas, vec![incumbent]);
                let other = state
                    .repo
                    .list_delegated_tenant_admins("tenant-other")
                    .await
                    .unwrap();
                assert!(other.is_empty());
            }
        }
        db.close().await;
    }
}
