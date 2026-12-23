use super::*;

#[tokio::test]
async fn userinfo_requires_unique_mapping_for_explicit_resource() {
    let userinfo_url = "https://id.example.com/oidc/userinfo";
    for mapping_count in [0, 1, 2] {
        let mut config = test_helpers::test_config();
        // Matching the URL as the audience is also a valid mapping; two matches are not.
        config.realms[0].protocols.oauth.resource_servers = (0..mapping_count)
            .map(|_| OAuthResourceServerConfig {
                audience: userinfo_url.into(),
                resources: Vec::new(),
                scopes: Vec::new(),
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            })
            .collect();
        let (app, state) = setup_with_config(config).await;
        for explicit in [false, true] {
            let audience = vec![userinfo_url.to_string()];
            let resource = vec![userinfo_url.to_string()];
            let token = issue_userinfo_token(
                &state,
                qid_oauth::endpoints::TokenIssueClaims {
                    audience: explicit.then_some(audience.as_slice()),
                    resource: explicit.then_some(resource.as_slice()),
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
            let allowed = !explicit || mapping_count == 1;
            assert_eq!(
                response.status(),
                if allowed {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            let body = json_body(response).await;
            if allowed {
                assert_eq!(body["sub"], "par-user");
            } else {
                assert_eq!(body["error"], "invalid_token");
                assert!(body.get("sub").is_none());
            }
        }
    }
}
