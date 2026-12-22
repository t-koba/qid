use super::super::*;

#[tokio::test]
async fn cimd_code_round_trip_checks_current_metadata_and_exact_resource() {
    use qid_oauth::client_metadata::{MetadataError, with_document};
    const ID: &str = "https://app.example.com/client.json";
    const URI: &str = "https://app.example.com/callback";
    const RESOURCE: &str = "https://api.example.com/profile";
    const DOC: &[u8] = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/callback"]}"#;
    const CHANGED: &[u8] = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/new"]}"#;
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience":"api://profile", "resources":[RESOURCE], "scopes":["read"]
        }))
        .unwrap(),
    );
    oauth.cimd_clients.push(
        serde_json::from_value(serde_json::json!({
            "client_id":ID,"resource":RESOURCE,"allowed_scopes":["read"],
            "address":"8.8.8.8","timeout_seconds":1,"max_bytes":1024
        }))
        .unwrap(),
    );
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    create_browser_session(&state, "sid-cimd").await;
    let client = urlencoding::encode(ID);
    let redirect = urlencoding::encode(URI);
    let resource = urlencoding::encode(RESOURCE);
    let query = format!(
        "{}?client_id={client}&response_type=code&redirect_uri={redirect}&scope=read&resource={resource}&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        util::sha256_base64url(PKCE_VERIFIER)
    );
    let response = with_document(
        state.clone(),
        ID,
        Ok(DOC),
        get_uri(app.clone(), query, Some("__Host-qid=sid-cimd")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(location.starts_with(&format!("{URI}?")));
    let code = extract_query_param(&location, "code").unwrap();
    let redeem = async |doc, target: &str| {
        let body = format!(
            "grant_type=authorization_code&client_id={client}&code={}&redirect_uri={redirect}&code_verifier={PKCE_VERIFIER}&resource={}",
            urlencoding::encode(&code),
            urlencoding::encode(target)
        );
        with_document(
            state.clone(),
            ID,
            doc,
            post_form(app.clone(), &state.paths.token, &body),
        )
        .await
    };
    assert_eq!(
        redeem(Err(MetadataError::Transient), RESOURCE)
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        redeem(Ok(b"{}"), RESOURCE).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        redeem(Ok(CHANGED), RESOURCE).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        redeem(Ok(DOC), &format!("{RESOURCE}/")).await.status(),
        StatusCode::BAD_REQUEST
    );
    let response = redeem(Ok(DOC), RESOURCE).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["scope"], "read");
    assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
    let access =
        qid_oauth::endpoints::decode_access_token(&state, body["access_token"].as_str().unwrap())
            .await
            .unwrap();
    assert_eq!(access.client_id, ID);
    assert_eq!(access.user_id, "par-user");
    assert_eq!(access.aud, ["api://profile"]);
    assert_eq!(access.resource, [RESOURCE]);
    let replay = redeem(Ok(DOC), RESOURCE).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");
}

#[tokio::test]
async fn cimd_boundary_only_round_trip_for_two_admitted_clients() {
    use qid_oauth::client_metadata::with_document;
    const RESOURCE: &str = "https://api.example.com/profile";
    const ID_A: &str = "https://a.example.com/client.json";
    const URI_A: &str = "https://a.example.com/callback";
    const DOC_A: &[u8] = br#"{"client_id":"https://a.example.com/client.json","redirect_uris":["https://a.example.com/callback"]}"#;
    const ID_B: &str = "https://b.example.com/client.json";
    const URI_B: &str = "https://b.example.com/callback";
    const DOC_B: &[u8] = br#"{"client_id":"https://b.example.com/client.json","redirect_uris":["https://b.example.com/callback"]}"#;
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience": "api://profile", "resources": [RESOURCE], "scopes": ["read"]
        }))
        .unwrap(),
    );
    oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 1, "max_bytes": 4096,
            "resource": RESOURCE, "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    assert!(
        oauth.cimd_clients.is_empty(),
        "boundary-only trust must not configure exact CIMD entries"
    );
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    create_browser_session(&state, "sid-cimd-boundary").await;
    for (id, uri, doc) in [(ID_A, URI_A, DOC_A), (ID_B, URI_B, DOC_B)] {
        let client = urlencoding::encode(id);
        let redirect = urlencoding::encode(uri);
        let resource = urlencoding::encode(RESOURCE);
        let query = format!(
            "{}?client_id={client}&response_type=code&redirect_uri={redirect}&scope=read&resource={resource}&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            util::sha256_base64url(PKCE_VERIFIER)
        );
        let response = with_document(
            state.clone(),
            id,
            Ok(doc),
            get_uri(app.clone(), query, Some("__Host-qid=sid-cimd-boundary")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = redirect_location(&response);
        assert!(location.starts_with(&format!("{uri}?")), "{id}: {location}");
        let code = extract_query_param(&location, "code").unwrap();
        let redeem = async |target: &str| {
            let body = format!(
                "grant_type=authorization_code&client_id={client}&code={}&redirect_uri={redirect}&code_verifier={PKCE_VERIFIER}&resource={}",
                urlencoding::encode(&code),
                urlencoding::encode(target)
            );
            with_document(
                state.clone(),
                id,
                Ok(doc),
                post_form(app.clone(), &state.paths.token, &body),
            )
            .await
        };
        assert_eq!(
            redeem(&format!("{RESOURCE}/")).await.status(),
            StatusCode::BAD_REQUEST,
            "{id} must require the exact boundary resource"
        );
        let response = redeem(RESOURCE).await;
        assert_eq!(response.status(), StatusCode::OK, "{id}");
        let body = json_body(response).await;
        assert_eq!(body["scope"], "read");
        assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
        let access = qid_oauth::endpoints::decode_access_token(
            &state,
            body["access_token"].as_str().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(access.client_id, id);
        assert_eq!(access.user_id, "par-user");
        assert_eq!(access.aud, ["api://profile"]);
        assert_eq!(access.resource, [RESOURCE]);
        let replay = redeem(RESOURCE).await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(replay).await["error"], "invalid_grant");
    }
}
