use super::*;

#[tokio::test]
async fn userinfo_checks_realm_resource_and_audience_before_claims() {
    let userinfo_url = "https://id.example.com/oidc/userinfo";
    let foreign_url = "https://api.example.com/data";
    let server = |audience: &str, resource: &str| OAuthResourceServerConfig {
        audience: audience.into(),
        resources: vec![resource.into()],
        scopes: Vec::new(),
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    };
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        server("api://userinfo", userinfo_url),
        server("api://foreign", foreign_url),
    ];
    // Another realm's mapping must not make the token realm's mapping ambiguous.
    let mut other_realm = config.realms[0].clone();
    other_realm.id = "other".into();
    other_realm.issuer = "https://other.example.com".into();
    config.realms.push(other_realm);
    let (app, state) = setup_with_config(config).await;
    for (audiences, resources, allowed) in [
        (vec!["par-client"], vec![], true),
        (vec!["api://userinfo"], vec![], true),
        (vec!["api://userinfo", "par-client"], vec![], true),
        (vec!["api://foreign"], vec![], false),
        (vec!["api://foreign", "par-client"], vec![], false),
        (vec!["unknown"], vec![], false),
        (vec!["unknown", "par-client"], vec![], false),
        (vec!["api://userinfo", "api://foreign"], vec![], false),
        (
            vec!["api://foreign", "par-client"],
            vec![foreign_url],
            false,
        ),
        (
            vec!["api://userinfo", "par-client"],
            vec![foreign_url],
            false,
        ),
        (vec!["par-client"], vec![userinfo_url], false),
        (vec!["api://userinfo"], vec![userinfo_url], true),
        (
            vec!["api://userinfo"],
            vec!["https://id.example.com/oidc/userinfo/"],
            false,
        ),
    ] {
        let audience: Vec<String> = audiences.iter().map(|s| (*s).into()).collect();
        let resource: Vec<String> = resources.iter().map(|s| (*s).into()).collect();
        let token = issue_userinfo_token(
            &state,
            qid_oauth::endpoints::TokenIssueClaims {
                audience: Some(&audience),
                resource: Some(&resource),
                ..Default::default()
            },
        )
        .await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            },
            "aud={audiences:?}, resource={resources:?}"
        );
        let body = json_body(response).await;
        if allowed {
            assert_eq!(
                body,
                serde_json::json!({
                    "sub": "par-user", "email": "par@example.com", "name": "PAR User",
                })
            );
        } else {
            assert_eq!(body["error"], "invalid_token");
            assert_eq!(
                body["error_description"],
                "access token is not valid for UserInfo"
            );
            for claim in ["sub", "email", "name"] {
                assert!(body.get(claim).is_none());
            }
        }
    }
}
