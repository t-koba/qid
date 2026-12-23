use super::super::management::*;
use super::super::registration::*;
use super::*;

fn dcr_binding_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
    let mut config = qid_core::test_helpers::test_config();
    let dcr = &mut config.realms[0].protocols.oauth.dynamic_client_registration;
    dcr.enabled = true;
    dcr.allow_open_registration = true;
    Arc::new(
        SharedState::new(
            config,
            repo,
            Arc::new(qid_crypto::LocalSigner::from_secret(
                "test",
                b"test-secret-for-tests",
            )),
            serde_json::json!({ "keys": [] }),
        )
        .unwrap(),
    )
}

/// A registration is authenticated before the public client id can be
/// replaced. Every management operation must then address that record,
/// even though the public id already names a different registration.
async fn assert_dcr_management_uses_authenticated_record<R: Repository>(
    state: &Arc<SharedState<R>>,
    repo: &R,
) {
    const PUBLIC_ID: &str = "dcr-race-client";
    const ISSUER: &str = "https://id.example.com";
    let realm = RealmId::from("test");
    let client_a = dcr_binding_client("client-a", PUBLIC_ID, "registration-a");
    repo.create_client(&client_a).await.unwrap();

    let rat = sign_dcr_registration_access_token(
        state,
        ISSUER,
        PUBLIC_ID,
        &client_a.id,
        &dcr_registration_client_uri(state, PUBLIC_ID),
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {rat}")).unwrap(),
    );
    let (authenticated, _, _) = authenticate_dcr_management_client(state, &headers, PUBLIC_ID)
        .await
        .unwrap();
    assert_eq!(authenticated.id, client_a.id);

    // Simulate the delete/re-register race after authentication: B now owns
    // the public id, while the authenticated registration is still A.
    repo.delete_client(&realm, &client_a.id).await.unwrap();
    let client_b = dcr_binding_client("client-b", PUBLIC_ID, "registration-b");
    repo.create_client(&client_b).await.unwrap();

    let get = build_management_get_response(state, ISSUER, authenticated.clone()).unwrap();
    assert_eq!(get.client_name.as_deref(), Some("registration-a"));
    let claims = state
        .signer
        .decode_signature_only(get.registration_access_token.as_deref().unwrap())
        .unwrap();
    assert_eq!(
        claims
            .claims
            .extra
            .get(DCR_CLIENT_RECORD_ID_CLAIM)
            .and_then(|id| id.as_str()),
        Some(client_a.id.as_str())
    );

    let update_req: DynamicClientRegistrationRequest = serde_json::from_value(serde_json::json!({
        "client_id": PUBLIC_ID,
        "redirect_uris": ["https://app.example.com/updated"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
        "client_name": "updated-by-a",
    }))
    .unwrap();
    let metadata = validate_dynamic_client_metadata(&update_req).unwrap();
    let race_error = apply_management_update(
        state,
        ISSUER,
        PUBLIC_ID.to_string(),
        authenticated.clone(),
        update_req,
        metadata,
    )
    .await
    .expect_err("an update of a deleted registration must not report success");
    assert!(
        matches!(race_error, QidError::Unauthorized { .. }),
        "{race_error}"
    );

    // A delete after authentication must also fail when the public id is
    // free; FileRepository could otherwise reinsert the deleted record.
    const FREE_PUBLIC_ID: &str = "dcr-race-free-client";
    let client_c = dcr_binding_client("client-c", FREE_PUBLIC_ID, "registration-c");
    repo.create_client(&client_c).await.unwrap();
    let rat_c = sign_dcr_registration_access_token(
        state,
        ISSUER,
        FREE_PUBLIC_ID,
        &client_c.id,
        &dcr_registration_client_uri(state, FREE_PUBLIC_ID),
    )
    .unwrap();
    let mut headers_c = HeaderMap::new();
    headers_c.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {rat_c}")).unwrap(),
    );
    let (authenticated_c, _, _) =
        authenticate_dcr_management_client(state, &headers_c, FREE_PUBLIC_ID)
            .await
            .unwrap();
    repo.delete_client(&realm, &client_c.id).await.unwrap();
    let free_update_req: DynamicClientRegistrationRequest =
        serde_json::from_value(serde_json::json!({
            "client_id": FREE_PUBLIC_ID,
            "redirect_uris": ["https://app.example.com/updated"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        }))
        .unwrap();
    let free_metadata = validate_dynamic_client_metadata(&free_update_req).unwrap();
    let free_error = apply_management_update(
        state,
        ISSUER,
        FREE_PUBLIC_ID.to_string(),
        authenticated_c,
        free_update_req,
        free_metadata,
    )
    .await
    .expect_err("an update of a deleted registration must not restore it");
    assert!(
        matches!(free_error, QidError::Unauthorized { .. }),
        "{free_error}"
    );

    delete_management_client(state, &realm, &authenticated)
        .await
        .unwrap();
    let clients = repo.list_clients(&realm).await.unwrap();
    assert!(clients.iter().all(|client| client.id != client_a.id));
    assert!(clients.iter().all(|client| client.id != client_c.id));
    let b_after = clients
        .iter()
        .find(|client| client.id == client_b.id)
        .expect("registration B must survive management of registration A");
    assert_eq!(b_after.client_name.as_deref(), Some("registration-b"));
    assert_eq!(b_after.redirect_uris, client_b.redirect_uris);
}

/// A management request authenticated by a RAT for a client that has since
/// been deleted must fail as unauthorized for GET, PUT and DELETE alike.
async fn assert_dcr_missing_client_management_is_unauthorized<R: Repository>(
    state: &Arc<SharedState<R>>,
    repo: &R,
) {
    const PUBLIC_ID: &str = "dcr-missing-client";
    const ISSUER: &str = "https://id.example.com";
    let realm = RealmId::from("test");
    let client = dcr_binding_client("deleted-client", PUBLIC_ID, "deleted");
    repo.create_client(&client).await.unwrap();

    let rat = sign_dcr_registration_access_token(
        state,
        ISSUER,
        PUBLIC_ID,
        &client.id,
        &dcr_registration_client_uri(state, PUBLIC_ID),
    )
    .unwrap();
    repo.delete_client(&realm, &client.id).await.unwrap();

    let app = crate::routes(&state.paths, state.config.server.max_dcr_request_bytes)
        .with_state(state.clone());
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", PUBLIC_ID);
    let update_body = serde_json::json!({
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string();
    for (method, body) in [
        (Method::GET, ""),
        (Method::PUT, update_body.as_str()),
        (Method::DELETE, ""),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(&path)
                    .header(AUTHORIZATION, format!("Bearer {rat}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method}");
    }
}

#[tokio::test]
async fn dcr_missing_client_management_is_unauthorized_with_file_repository() {
    let path =
        std::env::temp_dir().join(format!("qid_dcr_missing_client_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        repo.as_ref(),
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_binding_state(repo.clone());
    assert_dcr_missing_client_management_is_unauthorized(&state, &repo).await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn dcr_missing_client_management_is_unauthorized_with_sql_repository() {
    let path =
        std::env::temp_dir().join(format!("qid_dcr_missing_client_{}.db", ulid::Ulid::new()));
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        &repo,
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_binding_state(Arc::new(repo.clone()));
    assert_dcr_missing_client_management_is_unauthorized(&state, &repo).await;
    repo.close().await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn dcr_management_uses_authenticated_record_with_file_repository() {
    let path =
        std::env::temp_dir().join(format!("qid_dcr_record_binding_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        repo.as_ref(),
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_binding_state(repo.clone());
    assert_dcr_management_uses_authenticated_record(&state, &repo).await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn dcr_management_uses_authenticated_record_with_sql_repository() {
    let path =
        std::env::temp_dir().join(format!("qid_dcr_record_binding_{}.db", ulid::Ulid::new()));
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        &repo,
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_binding_state(Arc::new(repo.clone()));
    assert_dcr_management_uses_authenticated_record(&state, &repo).await;
    repo.close().await;
    let _ = std::fs::remove_file(&path);
}

fn dcr_disabled_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
    Arc::new(
        SharedState::new(
            qid_core::test_helpers::test_config(),
            repo,
            Arc::new(qid_crypto::LocalSigner::from_secret(
                "test",
                b"test-secret-for-tests",
            )),
            serde_json::json!({ "keys": [] }),
        )
        .unwrap(),
    )
}

async fn assert_dcr_disabled_management_hides_existence<R: Repository>(
    state: &Arc<SharedState<R>>,
) {
    const PUBLIC_ID: &str = "dcr-disabled-client";
    const MISSING_ID: &str = "dcr-disabled-missing";
    const ISSUER: &str = "https://id.example.com";
    let client = dcr_binding_client("disabled-client-record", PUBLIC_ID, "disabled");
    state.repo.create_client(&client).await.unwrap();
    let rat = sign_dcr_registration_access_token(
        state,
        ISSUER,
        PUBLIC_ID,
        &client.id,
        &dcr_registration_client_uri(state, PUBLIC_ID),
    )
    .unwrap();
    let app = crate::routes(&state.paths, state.config.server.max_dcr_request_bytes)
        .with_state(state.clone());
    let put_body = serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string();
    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(put_body.clone())),
        (Method::DELETE, None),
    ] {
        let (existing_no_auth, existing_no_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            PUBLIC_ID,
            None,
            body.clone(),
        )
        .await;
        let (missing_no_auth, missing_no_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            MISSING_ID,
            None,
            body.clone(),
        )
        .await;
        assert_eq!(existing_no_auth, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(missing_no_auth, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(existing_no_body, missing_no_body, "{method}");

        let (existing_bad, existing_bad_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            PUBLIC_ID,
            Some("Bearer invalid-token".to_string()),
            body.clone(),
        )
        .await;
        let (missing_bad, missing_bad_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            MISSING_ID,
            Some("Bearer invalid-token".to_string()),
            body.clone(),
        )
        .await;
        assert_eq!(existing_bad, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(missing_bad, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(existing_bad_body, missing_bad_body, "{method}");
        assert_eq!(existing_bad_body, existing_no_body, "{method}");

        let (mismatched_status, mismatched_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            MISSING_ID,
            Some(format!("Bearer {rat}")),
            body.clone(),
        )
        .await;
        assert_eq!(mismatched_status, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(mismatched_body, missing_no_body, "{method}");

        let (valid_status, valid_body) = dcr_management_status_and_body(
            &app,
            state,
            method.clone(),
            PUBLIC_ID,
            Some(format!("Bearer {rat}")),
            body.clone(),
        )
        .await;
        assert_eq!(valid_status, StatusCode::BAD_REQUEST, "{method}");
        assert!(
            valid_body
                .to_string()
                .contains("dynamic client registration is disabled"),
            "{method}: {valid_body}"
        );
    }
}

#[tokio::test]
async fn dcr_disabled_management_hides_existence_with_file_repository() {
    let path = std::env::temp_dir().join(format!("qid_dcr_disabled_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        repo.as_ref(),
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_disabled_state(repo.clone());
    assert_dcr_disabled_management_hides_existence(&state).await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn dcr_disabled_management_hides_existence_with_sql_repository() {
    let path = std::env::temp_dir().join(format!("qid_dcr_disabled_{}.db", ulid::Ulid::new()));
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        &repo,
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let state = dcr_disabled_state(Arc::new(repo.clone()));
    assert_dcr_disabled_management_hides_existence(&state).await;
    repo.close().await;
    let _ = std::fs::remove_file(&path);
}
