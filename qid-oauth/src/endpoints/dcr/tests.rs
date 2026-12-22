use super::management::*;
use super::registration::*;
use super::*;
use axum::{
    Router,
    body::Body,
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode, header::AUTHORIZATION,
        header::CONTENT_TYPE,
    },
};
use qid_storage::{FileRepository, SqlRepository};
use tower::ServiceExt;

#[test]
fn dcr_bearer_extractor_rejects_ambiguous_authorization_fields() {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
    assert_eq!(extract_bearer_token(&headers).unwrap(), Some("token"));

    headers.append(AUTHORIZATION, HeaderValue::from_static("Basic other"));
    assert!(extract_bearer_token(&headers).is_err());
}

#[test]
fn dcr_rejects_rsa_jwk_by_actual_modulus_bits() {
    let weak_modulus = URL_SAFE_NO_PAD.encode([0x7fu8; 192]);
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "n": weak_modulus,
            "e": "AQAB"
        }]
    });
    let err = validate_client_jwks(&jwks).unwrap_err();
    assert!(err.to_string().contains("1535"));
}

fn dcr_request_with_subject_type(subject_type: Option<&str>) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "subject_type": subject_type,
    }))
    .unwrap()
}

fn dcr_request_with_redirect_uri(redirect_uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": [redirect_uri],
    }))
    .unwrap()
}

#[test]
fn dcr_rejects_client_introspection_algorithm_overrides() {
    let req = serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "introspection_signed_response_alg": "RS256",
    }))
    .unwrap();
    let error = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(error.message().contains("realm introspection policy"));
}

#[test]
fn dcr_rejects_redirect_uri_with_fragment() {
    let req = dcr_request_with_redirect_uri("https://client.example.com/cb#frag");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must not contain a fragment"));
}

#[test]
fn dcr_rejects_redirect_uri_with_wildcard() {
    let req = dcr_request_with_redirect_uri("https://*.example.com/cb");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must not contain wildcards"));
}

#[test]
fn dcr_rejects_spoofed_loopback_redirect_uri() {
    let req = dcr_request_with_redirect_uri("http://127.evil.example/cb");
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("must use https"));
}

#[test]
fn dcr_accepts_https_and_localhost_http_redirect_uris() {
    for redirect_uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
        let req = dcr_request_with_redirect_uri(redirect_uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_post_logout_redirect_uri(uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "post_logout_redirect_uris": [uri],
    }))
    .unwrap()
}

#[test]
fn dcr_rejects_unsafe_post_logout_redirect_uri() {
    for (uri, reason) in [
        (
            "https://client.example.com/cb#frag",
            "must not contain a fragment",
        ),
        ("https://*.example.com/cb", "must not contain wildcards"),
        ("http://127.evil.example/cb", "must use https"),
        ("not a url", "is not a valid URL"),
    ] {
        let req = dcr_request_with_post_logout_redirect_uri(uri);
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("post_logout_redirect_uri"),
            "{uri}: {err}"
        );
        assert!(err.to_string().contains(reason), "{uri}: {err}");
    }
}

#[test]
fn dcr_accepts_https_and_localhost_http_post_logout_redirect_uris() {
    for uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
        let req = dcr_request_with_post_logout_redirect_uri(uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_frontchannel_logout_uri(uri: &str) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": ["https://client.example.com/cb"],
        "frontchannel_logout_uri": uri,
    }))
    .unwrap()
}

#[test]
fn dcr_validates_frontchannel_logout_uri() {
    for (uri, reason) in [
        (
            "https://client.example.com/logout#frag",
            "must not contain a fragment",
        ),
        ("https://*.example.com/logout", "must not contain wildcards"),
        ("http://127.evil.example/logout", "must use https"),
        ("javascript:alert(1)", "must use https"),
        ("data:text/html,logout", "must use https"),
        ("not a url", "is not a valid URL"),
    ] {
        let req = dcr_request_with_frontchannel_logout_uri(uri);
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("frontchannel_logout_uri"),
            "{uri}: {err}"
        );
        assert!(err.to_string().contains(reason), "{uri}: {err}");
    }
    for uri in [
        "https://client.example.com/logout?tenant=1",
        "http://localhost:3000/logout",
    ] {
        let req = dcr_request_with_frontchannel_logout_uri(uri);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

#[test]
fn dcr_rejects_ephemeral_subject_type() {
    let req = dcr_request_with_subject_type(Some("ephemeral"));
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("unsupported subject_type"));
}

#[test]
fn dcr_rejects_unknown_subject_type() {
    let req = dcr_request_with_subject_type(Some("other"));
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("unsupported subject_type"));
}

#[test]
fn dcr_accepts_public_pairwise_and_default_subject_type() {
    for subject_type in [None, Some("public"), Some("pairwise")] {
        let req = dcr_request_with_subject_type(subject_type);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

fn dcr_request_with_sector_metadata(
    subject_type: Option<&str>,
    sector_identifier_uri: Option<&str>,
    redirect_uris: &[&str],
) -> DynamicClientRegistrationRequest {
    serde_json::from_value(serde_json::json!({
        "redirect_uris": redirect_uris,
        "subject_type": subject_type,
        "sector_identifier_uri": sector_identifier_uri,
    }))
    .unwrap()
}

#[test]
fn dcr_accepts_https_sector_identifier_uri() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        Some("https://sector.example.net/sector.json"),
        &["https://client.example.com/cb"],
    );
    validate_dynamic_client_metadata(&req).unwrap();
}

#[test]
fn dcr_rejects_malformed_and_non_https_sector_identifier_uri() {
    for uri in [
        "::not-a-url::",
        "http://sector.example.net/sector.json",
        "https://",
    ] {
        let req = dcr_request_with_sector_metadata(
            Some("public"),
            Some(uri),
            &["https://client.example.com/cb"],
        );
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(
            err.to_string().contains("sector_identifier_uri"),
            "{uri}: {err}"
        );
        assert!(!err.to_string().contains(uri), "{uri}: {err}");
    }
}

#[test]
fn dcr_requires_sector_uri_for_multi_host_pairwise() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        None,
        &["https://one.example.com/cb", "https://two.example.org/cb"],
    );
    let err = validate_dynamic_client_metadata(&req).unwrap_err();
    assert!(err.to_string().contains("sector_identifier_uri"), "{err}");
    assert!(err.to_string().contains("required"), "{err}");
}

#[test]
fn dcr_accepts_multi_host_pairwise_with_valid_sector_uri() {
    let req = dcr_request_with_sector_metadata(
        Some("pairwise"),
        Some("https://sector.example.net/sector.json"),
        &["https://one.example.com/cb", "https://two.example.org/cb"],
    );
    validate_dynamic_client_metadata(&req).unwrap();
}

#[test]
fn dcr_allows_multi_host_public_and_single_host_pairwise_without_sector_uri() {
    for (subject_type, redirect_uris) in [
        (
            None,
            &["https://one.example.com/cb", "https://two.example.org/cb"][..],
        ),
        (
            Some("public"),
            &["https://one.example.com/cb", "https://two.example.org/cb"][..],
        ),
        (
            Some("pairwise"),
            &[
                "https://client.example.com/cb",
                "https://client.example.com/other",
            ][..],
        ),
    ] {
        let req = dcr_request_with_sector_metadata(subject_type, None, redirect_uris);
        validate_dynamic_client_metadata(&req).unwrap();
    }
}

#[test]
fn dcr_accepts_rsa_jwk_with_2048_bit_modulus() {
    let mut modulus = vec![0u8; 256];
    modulus[0] = 0x80;
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(modulus),
            "e": "AQAB"
        }]
    });
    validate_client_jwks(&jwks).unwrap();
}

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

#[tokio::test]
async fn dcr_registration_access_token_honors_configured_ttl() {
    let path = std::env::temp_dir().join(format!("qid_dcr_rat_ttl_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let mut config = qid_core::test_helpers::test_config();
    config.server.dcr_registration_access_token_ttl_seconds = 7200;
    let state = Arc::new(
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
    );
    let rat = sign_dcr_registration_access_token(
        &state,
        "https://id.example.com",
        "ttl-client",
        "record-1",
        "https://id.example.com/oauth2/register/ttl-client",
    )
    .unwrap();
    let data = state.signer.decode_signature_only(&rat).unwrap();
    let exp = data.claims.exp.expect("RAT carries exp");
    let iat = data.claims.iat.expect("RAT carries iat");
    assert_eq!(exp - iat, 7200);
    let _ = std::fs::remove_file(&path);
}

fn dcr_binding_client(id: &str, public_id: &str, name: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "realm_id": "test",
        "client_id": public_id,
        "client_type": "public",
        "token_endpoint_auth_method": "none",
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "client_name": name,
    }))
    .unwrap()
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

async fn dcr_management_status_and_body<R: Repository>(
    app: &Router,
    state: &Arc<SharedState<R>>,
    method: Method,
    client_id: &str,
    auth: Option<String>,
    body: Option<String>,
) -> (StatusCode, serde_json::Value) {
    use http_body_util::BodyExt as _;
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", client_id);
    let mut builder = Request::builder().method(method).uri(&path);
    if let Some(auth) = auth {
        builder = builder.header(AUTHORIZATION, auth);
    }
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let request = builder.body(Body::from(body.unwrap_or_default())).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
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
