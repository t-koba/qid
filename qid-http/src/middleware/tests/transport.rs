use super::*;

async fn hsts_get(config: HstsConfig, uri: &str) -> axum::http::Response<axum::body::Body> {
    use tower::ServiceExt;
    let app = axum::Router::new()
        .route("/health", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(config, hsts_layer));
    let req = axum::http::Request::builder()
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    app.oneshot(req).await.unwrap()
}

fn hsts_value(res: &axum::http::Response<axum::body::Body>) -> &str {
    res.headers()
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

#[tokio::test]
async fn hsts_policy_matrix() {
    use axum::http::StatusCode;
    struct Case {
        name: &'static str,
        config: HstsConfig,
        present: bool,
        contains: &'static [&'static str],
        absent: &'static [&'static str],
    }
    let def = HstsConfig::default();
    let cases = [
        Case {
            name: "defaults",
            config: def.clone(),
            present: true,
            contains: &["max-age=31536000", "includeSubDomains"],
            absent: &["preload"],
        },
        Case {
            name: "disabled",
            config: HstsConfig {
                enabled: false,
                ..def.clone()
            },
            present: false,
            contains: &[],
            absent: &[],
        },
        Case {
            name: "custom",
            config: HstsConfig {
                max_age_seconds: 86400,
                include_subdomains: false,
                ..def.clone()
            },
            present: true,
            contains: &["max-age=86400"],
            absent: &["includeSubDomains"],
        },
        Case {
            name: "preload",
            config: HstsConfig {
                preload: true,
                ..def
            },
            present: true,
            contains: &["preload"],
            absent: &[],
        },
    ];
    for case in cases {
        let res = hsts_get(case.config, "/health").await;
        assert_eq!(res.status(), StatusCode::OK, "{}", case.name);
        let hsts = hsts_value(&res).to_string();
        assert_eq!(!hsts.is_empty(), case.present, "{} emits", case.name);
        for want in case.contains {
            assert!(
                hsts.contains(want),
                "{} carries {want}, got: {hsts}",
                case.name
            );
        }
        for missing in case.absent {
            assert!(
                !hsts.contains(missing),
                "{} omits {missing}, got: {hsts}",
                case.name
            );
        }
    }
}

#[tokio::test]
async fn hsts_zero_max_age_emits_removal_header() {
    // RFC 6797 section 6.1.1: `max-age=0` removes the stored policy.
    let config = HstsConfig {
        enabled: true,
        max_age_seconds: 0,
        include_subdomains: false,
        preload: false,
    };
    let res = hsts_get(config, "/health").await;
    assert_eq!(hsts_value(&res), "max-age=0");
}

#[test]
fn effective_hsts_config_follows_public_scheme() {
    use qid_core::config::effective_hsts_config;
    assert!(effective_hsts_config(&HstsConfig::default(), "https://id.example.com").enabled);
    assert!(!effective_hsts_config(&HstsConfig::default(), "http://id.example.com").enabled);
}

#[tokio::test]
async fn zero_rtt_rejection_is_case_insensitive() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(zero_rtt_rejection_layer));

    async fn status_for(app: Router, name: Option<&str>) -> StatusCode {
        let mut builder = Request::builder().uri("/health");
        if let Some(name) = name {
            builder = builder.header(name, "1");
        }
        let req = builder.body(Body::empty()).unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    assert_eq!(status_for(app.clone(), None).await, StatusCode::OK);
    assert_eq!(
        status_for(app.clone(), Some("early-data")).await,
        StatusCode::TOO_EARLY
    );
    assert_eq!(
        status_for(app.clone(), Some("Early-Data")).await,
        StatusCode::TOO_EARLY
    );
    assert_eq!(
        status_for(app.clone(), Some("EARLY-DATA")).await,
        StatusCode::TOO_EARLY
    );
}
