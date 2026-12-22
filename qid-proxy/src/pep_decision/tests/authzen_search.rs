use super::super::authzen_search::{SEARCH_EVALUATION_COUNT, SEARCH_FETCH_COUNT, SearchPagination};
use super::authzen::{boxcar_app, post_authzen_body_at};
use super::cache::{cache_ttl_state, state_with_bundle};
use super::*;

/// A realm user for §8 subject-search fixtures.
fn search_user(id: &str, email: Option<&str>) -> qid_core::models::User {
    qid_core::models::User {
        id: id.to_string(),
        realm_id: "test".to_string(),
        email: email.map(str::to_string),
        email_verified: email.is_some(),
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

/// A realm service account for §8 subject-search fixtures.
fn search_service_account(id: &str, client_id: &str) -> qid_core::models::ServiceAccount {
    qid_core::models::ServiceAccount {
        id: id.to_string(),
        client_id: client_id.to_string(),
        realm_id: "test".to_string(),
        description: None,
        created_at: 0,
    }
}

/// POST one §8 search body with a fresh adapter credential and return the
/// status plus the parsed JSON body.
async fn post_search_body_at(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    uri: &str,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, uri, body).await
}

fn search_results(json: &serde_json::Value) -> &Vec<serde_json::Value> {
    json.get("results")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("expected results array: {json}"))
}

fn search_page(json: &serde_json::Value) -> Option<&serde_json::Value> {
    json.get("page")
}

/// Subject search: the realm's users (IDs and emails) are the candidate
/// universe; the policy below permits a subset for the fixed action and
/// resource, and results carry the requested type with sorted ids.
#[tokio::test]
async fn authzen_search_subject_returns_permitted_subjects_sorted() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-read-reports",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["alice", "alice@example.com", "carol"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for (id, email) in [
        ("alice", Some("alice@example.com")),
        ("bob", Some("bob@example.com")),
        ("carol", None),
    ] {
        state
            .repo
            .create_user(&search_user(id, email))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "user", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["alice", "alice@example.com", "carol"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

#[tokio::test]
async fn authzen_search_subject_paginates_over_complete_universe() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let mut body = serde_json::json!({
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "context": {}, "page": {"limit": 2, "extension": true}
    });
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 2);
    assert_eq!(first["results"][0]["id"], "alice");
    assert_eq!(first["results"][1]["id"], "bob");
    assert_eq!(first["page"]["count"], 2);
    assert!(first["page"].get("total").is_none(), "{first}");
    let token = first["page"]["next_token"].as_str().expect("token");
    assert!(!token.is_empty());
    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    assert_eq!(search_results(&second).len(), 1);
    assert_eq!(second["results"][0]["id"], "carol");
    assert_eq!(
        second["page"],
        serde_json::json!({"count":1,"next_token":""})
    );

    // Corrupting the fingerprint prefix invalidates the token even though the
    // cursor suffix is untouched.
    let mut tampered = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    tampered[0] ^= 0xff;
    for (path, value) in [
        ("/resource/id", "other".into()),
        ("/subject/type", "other".into()),
        ("/action/name", "other".into()),
        ("/page/limit", 1.into()),
        (
            "/page/token",
            qid_core::util::base64_url_encode(&tampered).into(),
        ),
        ("/context", serde_json::json!({"region":"other"})),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(path).expect("field") = value;
        let (status, error) = post_search_body_at(app.clone(), &state, uri, &changed).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{path}: {error}"
        );
        assert!(error.to_string().contains("page.token"), "{error}");
    }

    // A cursor naming a candidate that is not a permit resumes positionally
    // instead of failing: suffixing the cursor (as a directory change could)
    // still returns the following permits.
    let mut shifted = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    shifted.extend_from_slice(b"-removed");
    let mut resumed = body.clone();
    *resumed.pointer_mut("/page/token").expect("field") =
        qid_core::util::base64_url_encode(&shifted).into();
    let (status, resumed_json) = post_search_body_at(app, &state, uri, &resumed).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{resumed_json}");
    let ids: Vec<&str> = search_results(&resumed_json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{resumed_json}");
}

/// Scan budget: with `scan_max` 2 over a five-user universe where only the
/// 3rd and 5th candidates permit, each page evaluates at most two candidates.
/// The first page carries no `page` request, so the default limit applies;
/// the budget cuts the scan after two denies with candidates remaining, and
/// the §8.2 MAY page is present with an empty result set. Following the
/// tokens walks the suffix without re-evaluating the prefix: 2+2+1
/// evaluations cover the whole universe.
#[tokio::test]
async fn authzen_search_scan_budget_returns_partial_pages_and_resumes() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-late",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["u3", "u5"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["u1", "u2", "u3", "u4", "u5"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });

    SEARCH_FETCH_COUNT.set(0);
    SEARCH_EVALUATION_COUNT.set(0);
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 0, "{first}");
    let page = search_page(&first).expect("budget cut must carry a continuation");
    assert_eq!(page["count"], 0, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{first}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 3);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        2,
        "the scan budget bounds the first page"
    );

    // The second page resumes after the second candidate: two more
    // evaluations find the permit at position 3 with candidates remaining.
    let mut next = body.clone();
    next["page"] = serde_json::json!({"token": token});
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &next).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u3"], "{second}");
    let page = search_page(&second).expect("more candidates remain");
    assert_eq!(page["count"], 1, "{second}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{second}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 6);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        4,
        "the prefix is not re-evaluated"
    );

    // The tail page evaluates the last candidate and terminates: five
    // evaluations walked five candidates exactly once.
    let mut last = body.clone();
    last["page"] = serde_json::json!({"token": token});
    let (status, third) = post_search_body_at(app, &state, uri, &last).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u5"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
    assert_eq!(SEARCH_FETCH_COUNT.get(), 7);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        5,
        "pages advance monotonically without rescanning"
    );
}

#[tokio::test]
async fn authzen_search_dense_permits_exit_early_without_rescanning() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let ids: Vec<_> = (0..33).map(|i| format!("u{i:02}")).collect();
    for group in ids.chunks_exact(3).rev() {
        state
            .repo
            .create_user(&search_user(&group[0], Some(&group[2])))
            .await
            .expect("create user");
        // Interleaved service-account identifiers must not appear in a
        // `user` search; only user IDs and emails are `user` members.
        state
            .repo
            .create_service_account(&search_service_account(&group[1], &group[2]))
            .await
            .expect("create service account");
    }
    let expected: Vec<&String> = ids
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 1)
        .map(|(_, id)| id)
        .collect();
    let app = boxcar_app(&state);
    let mut body = serde_json::json!({
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}, "page": {"limit": 1}
    });
    for (i, id) in expected.iter().enumerate() {
        SEARCH_FETCH_COUNT.set(0);
        SEARCH_EVALUATION_COUNT.set(0);
        let (status, page) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{page}");
        assert_eq!(
            page["results"],
            serde_json::json!([{"type":"user", "id":id}])
        );
        assert_eq!(SEARCH_FETCH_COUNT.get(), (expected.len() - i).min(3));
        assert_eq!(SEARCH_EVALUATION_COUNT.get(), 1);
        let next = page["page"]["next_token"].as_str().expect("token");
        assert_eq!(next.is_empty(), i + 1 == expected.len());
        body["page"]["token"] = next.into();
    }
}

#[test]
fn authzen_search_tokens_bind_requested_and_effective_limits_and_budget() {
    let auth = AdapterAuthentication {
        realm_id: "test".into(),
        tenant_id: None,
        capabilities: Default::default(),
    };
    let first = SearchPagination::new(None, 2, 3, &auth, "subject").expect("initial page");
    let token = first
        .finish(1, Some("u".into()), false)
        .expect("close page")
        .expect("continued page")
        .next_token;
    for (limit, max, scan) in [(Some(2), 2, 3), (None, 1, 3), (None, 2, 4)] {
        let page = AuthZenSearchPageRequest {
            token: Some(token.clone()),
            limit,
        };
        assert!(SearchPagination::new(Some(&page), max, scan, &auth, "subject").is_err());
    }
}

/// A token cursor naming a since-deleted candidate still resumes: deleting
/// the last evaluated user after page 1 returns the following permits with
/// 200 rather than failing the token (searches are non-atomic per §8.2).
#[tokio::test]
async fn authzen_search_deleted_cursor_resumes_positionally() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let mut body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 1}
    });

    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["alice"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    state
        .repo
        .delete_user("alice", Some("test"))
        .await
        .expect("user deleted");

    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["bob"], "{second}");
    let token = search_page(&second)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    body["page"]["token"] = token.into();
    let (status, third) = post_search_body_at(app, &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
}

/// A denied-first universe still finds a later permit: streaming evaluation
/// in sorted order skips leading denies, so they never hide a later allow
/// even when the server max is 1.
#[tokio::test]
async fn authzen_search_subject_denied_first_still_finds_later_permit() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-carol",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "equals",
                    "value": "carol"
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{json}");
    assert!(search_page(&json).is_none(), "single permit fits: {json}");
}

#[tokio::test]
async fn authzen_search_subject_selects_inventory_by_type() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", Some("alice@example.com")))
        .await
        .expect("user created");
    state
        .repo
        .create_service_account(&search_service_account("sa-1", "client-1"))
        .await
        .expect("service account created");
    let app = boxcar_app(&state);

    for (kind, expected) in [
        ("service_account", vec!["client-1", "sa-1"]),
        ("user", vec!["alice", "alice@example.com"]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<_> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind);
                entry["id"].as_str().expect("id")
            })
            .collect();
        assert_eq!(ids, expected);
        assert!(search_page(&json).is_none());
    }

    // Types with no qid subject inventory return empty: permission to
    // evaluate a synthesized tuple does not establish membership in them.
    for kind in ["person", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}

/// Resource search: the identifiers declared under the requested type in
/// `protocols.oauth.authzen_resource_types` are the candidate universe; the
/// policy permits a subset for the fixed subject and action.
#[tokio::test]
async fn authzen_search_resource_returns_permitted_resources_sorted() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    for kind in ["document", "invoice", "resource_server"] {
        config.realms[0]
            .protocols
            .oauth
            .authzen_resource_types
            .insert(
                kind.to_string(),
                vec![
                    "api://archive".to_string(),
                    "https://docs.example/files".to_string(),
                ],
            );
    }
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for kind in ["document", "invoice", "resource_server"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(
            ids,
            vec!["api://archive", "https://docs.example/files"],
            "{json}"
        );
        assert!(
            search_page(&json).is_none(),
            "complete set omits page: {json}"
        );
    }
}

/// Resource search enumerates only the requested type: each declared type maps
/// to its own identifiers, and a type with no mapping returns empty with 200.
#[tokio::test]
async fn authzen_search_resource_enumerates_only_requested_type() {
    let mut config = authzen_route_config();
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "document".to_string(),
            vec!["archive.example".to_string(), "reports.example".to_string()],
        );
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert("invoice".to_string(), vec!["billing.example".to_string()]);
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "document"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "document", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["archive.example", "reports.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "invoice"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "invoice", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["billing.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    for kind in ["contract", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}

/// The canonical `resource_server` type keeps the pre-mapping OAuth
/// inventory when the realm declares no mapping entry for it, so existing
/// deployments retain that search without migrating configuration.
#[tokio::test]
async fn authzen_search_resource_server_type_uses_oauth_inventory_by_default() {
    use qid_core::config::OAuthResourceServerConfig;
    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://archive".to_string(),
        resources: vec!["https://docs.example/files".to_string()],
        scopes: vec![],
        introspection_client_ids: vec![],
        token_exchange_requester_client_ids: vec![],
        require_sender_constraint: false,
        high_risk: false,
    }];
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for (kind, expected) in [
        (
            "resource_server",
            vec!["api://archive", "https://docs.example/files"],
        ),
        ("document", vec![]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(ids, expected, "{kind}: {json}");
    }
}

/// Action search: the distinct action names in the active bundle (rule
/// actions plus nested `MatchAction` expression actions) are the candidate
/// universe; only names that permit for the fixed subject/resource return.
#[tokio::test]
async fn authzen_search_action_returns_permitted_action_names() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {
                    "name": "allow-delete",
                    "type": "allow",
                    "action": "document.delete",
                    "conditions": [{
                        "field": "subject_id",
                        "op": "equals",
                        "value": "carol"
                    }]
                },
                {
                    "name": "allow-approve",
                    "type": "allow",
                    "action": "*",
                    "expression": {"or": [{"in_group": "editors"}, {"action": "document.approve"}]}
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let names: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve", "document.read"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

/// Resource search paginates with §8.2.2 cursors: with max 1 and two permits,
/// the first page returns one result plus `page.next_token`, and following the
/// cursor returns the second permit with a terminal token.
#[tokio::test]
async fn authzen_search_resource_paginates_with_cursor() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "resource_server".to_string(),
            vec![
                "api://archive".to_string(),
                "https://docs.example/files".to_string(),
            ],
        );
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["api://archive"], "{first}");
    let page = search_page(&first).expect("more remain so page is required");
    assert_eq!(page["count"], 1, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["https://docs.example/files"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}

/// Malformed or zero-limit `page` inputs fail closed with the mirrored
/// transport error; an oversized `page.limit` is capped at the server max.
#[tokio::test]
async fn authzen_search_validates_page_and_caps_limit() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", None))
        .await
        .expect("user created");
    let app = boxcar_app(&state);

    for page in serde_json::json!([
        {"token":"!!!"}, {"token":""}, {"token":1}, {"token":null},
        {"limit":0}, {"limit":-1}, {"limit":1.0}, {"limit":"1"}, {"limit":null}
    ])
    .as_array()
    .expect("pages")
    {
        let body = serde_json::json!({
            "subject": {"type": "user"}, "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}, "page": page
        });
        let (status, error) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{page}: {error}"
        );
        assert!(error.get("error").is_some(), "{error}");
    }

    // An explicit oversized `page.limit` is capped at the server max, not an
    // error: with max 1 the first page still carries a continuation.
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 100}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert_eq!(search_results(&json).len(), 1, "{json}");
    assert!(
        search_page(&json).is_some(),
        "capped page continues: {json}"
    );
}

/// Action search paginates like the other dimensions.
#[tokio::test]
async fn authzen_search_action_paginates_with_cursor() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {"name": "allow-approve", "type": "allow", "action": "document.approve"}
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let names: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|v| v.as_str())
        .expect("cursor")
        .to_string();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let names: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.read"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}

/// A deny-all realm searches to empty results, never an error.
#[tokio::test]
async fn authzen_search_empty_universe_or_no_permits_returns_empty_results() {
    let fixture = cache_ttl_state(authzen_route_config(), "deny").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // No users exist, and the bundle names no actions: every dimension is empty.
    for (uri, body) in [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "resource_server"}
            }),
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
    ] {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{uri}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{uri}: {json}");
        assert!(search_page(&json).is_none(), "{uri}: {json}");
    }
}

/// Search validation mirrors evaluation transport errors: a searched entity
/// carrying an id is rejected, a blank type is rejected, a present action is
/// rejected from action search, and missing entities report the same
/// missing-entity shape error evaluation uses.
#[tokio::test]
async fn authzen_search_validation_errors() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);

    let cases = [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "subject.id",
            "must not be present",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "  "},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.type",
            "subject.type",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing action",
            "missing action",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({"subject": {"id": "alice"}}),
            "missing subject.type",
            "expected shape",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "resource.id",
            "must not be present",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "  "}
            }),
            "blank resource.type",
            "resource.type",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "present action",
            "must not be present",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "  "},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.id",
            "subject.id",
        ),
    ];

    for (uri, body, case, fragment) in cases {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{case}: {json}"
        );
        let body_bytes = json.to_string();
        assert!(
            body_bytes.contains(fragment),
            "{case}: expected {fragment:?} in {json}"
        );
    }
}

/// Search endpoints authenticate the adapter exactly like evaluation: no
/// credential is 401, and the fixed entities are validated even when the
/// candidate universe is empty.
#[tokio::test]
async fn authzen_search_requires_authentication() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    })
    .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/search/subject")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

/// Custom search paths are honored by the router.
#[tokio::test]
async fn authzen_search_custom_paths_are_routed() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_subject = "/custom/search/subjects".to_string();
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let (status, json) = post_search_body_at(
        app,
        &state,
        "/custom/search/subjects",
        &serde_json::json!({
            "subject": {"type": "user"},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert!(json.get("results").is_some(), "{json}");
}
