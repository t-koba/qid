use super::cache::{cache_ttl_state, state_with_bundle};
use super::*;

#[tokio::test]
pub(super) async fn authzen_configuration_serves_pdp_metadata_without_auth() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    // No Authorization header: §9 metadata is public discovery-style, like
    // OIDC discovery. The base URL is served verbatim, while endpoint
    // concatenation trims its trailing slash.
    for base in ["https://proxy.example.com", "https://example.com/"] {
        let mut config = authzen_route_config();
        config.server.public_base_url = base.to_string();
        let fixture = cache_ttl_state(config, "allow").await;
        let state = fixture.state();
        let app = boxcar_app(&state);
        let req = Request::builder()
            .method("GET")
            .uri("/.well-known/authzen-configuration")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{base}");
        let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let obj = json.as_object().expect("metadata must be a JSON object");
        assert_eq!(
            obj.keys()
                .map(String::as_str)
                .collect::<std::collections::HashSet<_>>(),
            [
                "policy_decision_point",
                "access_evaluation_endpoint",
                "access_evaluations_endpoint",
                "search_subject_endpoint",
                "search_resource_endpoint",
                "search_action_endpoint"
            ]
            .into_iter()
            .collect::<std::collections::HashSet<_>>(),
            "{json}"
        );
        // §9.2.3: the identifier is identical to the configured base, slash kept.
        assert_eq!(
            json["policy_decision_point"],
            serde_json::json!(base),
            "{base}"
        );
        let trimmed = base.trim_end_matches('/');
        for (key, path) in [
            (
                "access_evaluation_endpoint",
                &state.config.server.paths.authzen_evaluation,
            ),
            (
                "access_evaluations_endpoint",
                &state.config.server.paths.authzen_evaluations,
            ),
            (
                "search_subject_endpoint",
                &state.config.server.paths.authzen_search_subject,
            ),
            (
                "search_resource_endpoint",
                &state.config.server.paths.authzen_search_resource,
            ),
            (
                "search_action_endpoint",
                &state.config.server.paths.authzen_search_action,
            ),
        ] {
            assert_eq!(
                json[key],
                serde_json::json!(format!("{trimmed}{path}")),
                "{key} {base}"
            );
        }
    }
}

#[tokio::test]
pub(super) async fn authzen_configuration_discovery_follows_the_configured_paths() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let cases = [
        (
            "/.well-known/custom-authzen",
            "https://proxy.example.com",
            vec![
                "/.well-known/custom-authzen",
                "/.well-known/custom-authzen/",
            ],
            vec!["/.well-known/custom-authzen/tenant"],
        ),
        (
            "/.well-known/custom-authzen/",
            "https://proxy.example.com",
            vec![
                "/.well-known/custom-authzen",
                "/.well-known/custom-authzen/",
            ],
            vec!["/.well-known/custom-authzen/tenant"],
        ),
        (
            "/.well-known/authzen-configuration",
            "https://example.com/tenant",
            vec![
                "/.well-known/authzen-configuration/tenant",
                "/.well-known/authzen-configuration/tenant/",
            ],
            vec![
                "/.well-known/authzen-configuration",
                "/.well-known/authzen-configuration/other",
            ],
        ),
    ];
    for (well_known, base, served, not_found) in cases {
        let mut config = authzen_route_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        config.server.public_base_url = base.to_string();
        let fixture = state_with_bundle(
            config,
            serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
        )
        .await;
        let state = fixture.state();
        let app = boxcar_app(&state);
        for uri in served {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                json["policy_decision_point"],
                serde_json::json!(base),
                "{uri}"
            );
        }
        for uri in not_found {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

#[test]
fn authzen_configuration_trimmed_collision_rejected_by_config_validation() {
    // seq839: a trimmed collision (jwks=/custom with wk=/custom/ and the
    // reversed pairing) must fail config load before the assembled router is
    // built, so pep_decision_routes never sees duplicate exact GET routes.
    for (jwks, well_known) in [("/custom", "/custom/"), ("/custom/", "/custom")] {
        let mut config = authzen_route_config();
        config.server.paths.jwks = jwks.to_string();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config.validate().expect_err("trimmed collision must fail");
        assert!(err.message().contains("collision"), "{err}");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{err}"
        );
        assert!(err.message().contains("jwks"), "{err}");
    }
}
