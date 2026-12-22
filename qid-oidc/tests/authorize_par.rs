#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use qid_core::{
    config::{
        IntrospectionSigningAlgorithm, OAuthResourceServerConfig, PairwiseSubjectSecret,
        PepRegistrationConfig, QidConfig,
    },
    jwt::{Audience, JwtClaims},
    models::{
        AccessToken, Admin, AdminElevation, AuthorizationCode, Client, ClientType, ParRequest,
        PasswordCredential, Session, TokenFamily, TokenFormat, User,
    },
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{
    Argon2idParams, LocalSigner, hash_password_with_params, jwk::generate_es256,
    jwt::sign_es256_jwt_with_jwk_header,
};
use qid_storage::{SqlRepository, prelude::*};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use tower::ServiceExt;

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

static SCHEMA_TEMPLATE: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid_test_oidc_{}", ulid::Ulid::new()));
        // Exclusive creation fails closed even if a name is already occupied.
        std::fs::create_dir(&path).expect("create isolated OIDC test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        clean_oidc_test_databases(&self.0).expect("remove isolated OIDC test database files");
        remove_with_lock_retry(&self.0, |path: &Path| std::fs::remove_dir_all(path))
            .expect("remove isolated OIDC test directory");
    }
}

struct TestDatabases {
    directory: TestDirectory,
    repositories: Vec<SqlRepository>,
}

impl Drop for TestDatabases {
    fn drop(&mut self) {
        if !self.repositories.is_empty() {
            // The test's Tokio runtime has already exited. Explicitly close every
            // pool (including SQLite workers) before removing its files on Windows.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("create OIDC database cleanup runtime");
            runtime.block_on(async {
                for repo in self.repositories.drain(..) {
                    repo.close().await;
                }
            });
        }
        // TestDirectory then removes this thread's databases and any sidecars.
    }
}

thread_local! {
    // libtest owns each test thread; its directory outlives the test future and
    // runtime, including on unwinding. No process scans or deletes another's
    // files. As with other RAII fixtures, abort/kill can leave this directory.
    static DATABASES: RefCell<TestDatabases> = RefCell::new(TestDatabases {
        directory: TestDirectory::new(),
        repositories: Vec::new(),
    });
}

fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

// Windows can briefly hold a sharing lock (ERROR_SHARING_VIOLATION) after a
// SQLite pool closes, for both database files and their containing directory.
// Retry only that lock on Windows, within a bounded time, and return the last
// error if it persists; every other error keeps failing immediately.
fn remove_with_lock_retry(
    path: &Path,
    remove: fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match remove(path) {
            Err(error)
                if cfg!(windows)
                    && (error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

type CleanupError = (PathBuf, std::io::Error);

fn remove_sqlite_database_files(path: &Path) -> Result<(), CleanupError> {
    for suffix in ["-wal", "-shm", "-journal", ""] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        match remove_with_lock_retry(&candidate, |path: &Path| std::fs::remove_file(path)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err((candidate, error)),
        }
    }
    Ok(())
}

fn clean_oidc_test_databases(dir: &Path) -> Result<(), CleanupError> {
    let entries = std::fs::read_dir(dir).map_err(|error| (dir.to_path_buf(), error))?;
    for entry in entries {
        let entry = entry.map_err(|error| (dir.to_path_buf(), error))?;
        let database = sqlite_main_path(&entry.path());
        let name = database
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with("test_") && name.ends_with(".db") {
            remove_sqlite_database_files(&database)?;
        }
    }
    Ok(())
}

/// Share only bytes: the initializing test thread may exit before other tests.
/// Fresh migration coverage remains in qid-storage.
async fn schema_template() -> &'static [u8] {
    SCHEMA_TEMPLATE
        .get_or_init(|| async {
            let path = DATABASES
                .with(|databases| databases.borrow().directory.0.join("schema_template.db"));
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .unwrap();
            repo.migrate().await.unwrap();
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar = PathBuf::from(sidecar);
                assert!(
                    !sidecar.exists(),
                    "schema template has a sidecar after closing the pool: {}",
                    sidecar.display()
                );
            }
            let bytes = std::fs::read(&path).expect("read closed OIDC schema template");
            remove_sqlite_database_files(&path).expect("remove closed OIDC schema template");
            bytes
        })
        .await
}

fn db_url() -> String {
    DATABASES.with(|databases| {
        let path = databases
            .borrow()
            .directory
            .0
            .join(format!("test_{}.db", ulid::Ulid::new()));
        format!("sqlite:{}", path.display())
    })
}

#[test]
fn sqlite_database_cleanup_removes_stale_sidecars_without_matching_template() {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD_ROOT: &str = "QID_TEST_OIDC_CHILD_ROOT";
    const CHILD_ID: &str = "QID_TEST_OIDC_CHILD_ID";
    let timeout = Duration::from_millis(
        std::env::var("QID_TEST_OIDC_PROCESS_TIMEOUT_MS")
            .unwrap_or_else(|_| "30000".into())
            .parse()
            .expect("OIDC process timeout must be milliseconds"),
    );
    let deadline = Instant::now() + timeout;
    let wait_until = |description: &str, ready: &mut dyn FnMut() -> bool| loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        if ready() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = PathBuf::from(root);
        let id = std::env::var(CHILD_ID).unwrap();
        // Exercise the real fixture allocator, not a parallel test-only allocator.
        let url = db_url();
        let path = PathBuf::from(url.strip_prefix("sqlite:").unwrap());
        let report = root.join(format!("{id}.path"));
        std::fs::write(&report, serde_json::to_vec(&path).unwrap()).unwrap();
        std::fs::write(root.join(format!("{id}.allocated")), b"").unwrap();
        // Neither child may create its database before both paths are reported.
        wait_until("both fixture allocations", &mut || {
            root.join("create").exists()
        });
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("exclusively create child fixture database");
        file.write_all(id.as_bytes()).unwrap();
        file.sync_all().unwrap();
        drop(file);
        std::fs::write(root.join(format!("{id}.written")), b"").unwrap();
        // Keep both fixture directories alive until the parent checks their files.
        wait_until("both exclusive writes", &mut || {
            root.join("release").exists()
        });
        // libtest thread exit drops DATABASES and removes this owned directory.
        return;
    }

    struct Children {
        processes: Vec<Child>,
        root: PathBuf,
    }

    impl Drop for Children {
        fn drop(&mut self) {
            // Also runs on spawn, assertion and timeout failures. Unblock any
            // rendezvous, then stop and reap every child before root cleanup.
            let _ = std::fs::write(self.root.join("create"), b"");
            let _ = std::fs::write(self.root.join("release"), b"");
            for child in &mut self.processes {
                let _ = child.kill();
            }
            for child in &mut self.processes {
                let _ = child.wait();
            }
        }
    }

    let directory = TestDirectory::new();
    let dir = &directory.0;
    let test_database = dir.join("test_123.db");
    let template = dir.join("schema_template.db");
    for (path, suffixes) in [
        (&test_database, &["", "-wal", "-shm", "-journal"][..]),
        (&template, &["", "-wal", "-shm", "-journal"][..]),
    ] {
        for suffix in suffixes {
            let mut candidate = path.as_os_str().to_os_string();
            candidate.push(suffix);
            std::fs::write(PathBuf::from(candidate), b"stale database artifact").unwrap();
        }
    }

    clean_oidc_test_databases(dir).unwrap();

    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut test_file = test_database.as_os_str().to_os_string();
        test_file.push(suffix);
        assert!(!PathBuf::from(test_file).exists());
        let mut template_file = template.as_os_str().to_os_string();
        template_file.push(suffix);
        assert!(PathBuf::from(template_file).exists());
    }
    remove_sqlite_database_files(&template).unwrap();

    // Keep the original OS error while naming the exact file that could not be removed.
    let not_a_file = dir.join("test_not_a_file.db");
    std::fs::create_dir(&not_a_file).unwrap();
    let (failed_path, error) = remove_sqlite_database_files(&not_a_file).unwrap_err();
    assert_eq!(failed_path, not_a_file);
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
    std::fs::remove_dir(&failed_path).unwrap();

    let root = TestDirectory::new();
    let mut children = Children {
        processes: Vec::new(),
        root: root.0.clone(),
    };
    for id in ["first", "second"] {
        children.processes.push(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_database_cleanup_removes_stale_sidecars_without_matching_template",
                    "--test-threads=1",
                ])
                .env(CHILD_ROOT, &root.0)
                .env(CHILD_ID, id)
                // Unix and Windows must resolve the same fresh temporary root.
                .env("TMPDIR", &root.0)
                .env("TMP", &root.0)
                .env("TEMP", &root.0)
                // Keep nested libtest output out of Cargo's parent capture;
                // child success is checked from its exit status and fixture files.
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("launch OIDC fixture isolation child"),
        );
    }
    wait_until("child path reports", &mut || {
        ["first", "second"]
            .iter()
            .all(|id| root.0.join(format!("{id}.allocated")).exists())
    });
    let paths: Vec<PathBuf> = ["first", "second"]
        .iter()
        .map(|id| {
            serde_json::from_slice(&std::fs::read(root.0.join(format!("{id}.path"))).unwrap())
                .unwrap()
        })
        .collect();
    assert_ne!(
        paths[0], paths[1],
        "processes must not share a database path"
    );
    let directories: Vec<_> = paths.iter().map(|path| path.parent().unwrap()).collect();
    assert_ne!(
        directories[0], directories[1],
        "fixture directories are owned"
    );
    for directory in &directories {
        assert!(directory.starts_with(&root.0) && *directory != root.0);
        assert!(directory.is_dir());
    }
    std::fs::write(root.0.join("create"), b"").unwrap();
    wait_until("child writes", &mut || {
        ["first", "second"]
            .iter()
            .all(|id| root.0.join(format!("{id}.written")).exists())
    });
    for (path, id) in paths.iter().zip(["first", "second"]) {
        assert_eq!(std::fs::read(path).unwrap(), id.as_bytes());
    }
    std::fs::write(root.0.join("release"), b"").unwrap();
    wait_until("successful child exits", &mut || {
        children.processes.iter_mut().all(|child| {
            child.try_wait().unwrap().is_some_and(|status| {
                assert!(status.success(), "fixture child failed: {status}");
                true
            })
        })
    });
    for directory in directories {
        assert!(
            !directory.exists(),
            "child fixture directory was not removed"
        );
    }
}

// Each isolated fixture uses the same test password, so hash it once per process.
fn correct_password_hash() -> String {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        hash_password_with_params("correct-password", &Argon2idParams::new(8, 1, 1))
            .expect("test password hashing failed")
    })
    .clone()
}

fn dpop_test_key() -> (String, qid_crypto::Jwk) {
    static KEY: OnceLock<(String, qid_crypto::Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("userinfo-dpop-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

fn dpop_proof(
    jti: &str,
    htm: &str,
    htu: &str,
    ath: Option<&str>,
    key: Option<(String, qid_crypto::Jwk)>,
) -> String {
    let (private_pem, jwk) = key.unwrap_or_else(dpop_test_key);
    let mut payload =
        serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": util::now_seconds()});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::json!(ath);
    }
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

fn dpop_proof_with_nonce(
    jti: &str,
    htm: &str,
    htu: &str,
    ath: Option<&str>,
    nonce: Option<&str>,
    key: Option<(String, qid_crypto::Jwk)>,
) -> String {
    let (private_pem, jwk) = key.unwrap_or_else(dpop_test_key);
    let mut payload =
        serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": util::now_seconds()});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::json!(ath);
    }
    if let Some(nonce) = nonce {
        payload["nonce"] = serde_json::json!(nonce);
    }
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>) {
    setup_with_logout_origins(Vec::new()).await
}

async fn setup_with_logout_origins(
    origins: Vec<String>,
) -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = origins;
    // The test signer is HS256-based; permit HS256 for the test realm so
    // signed request objects and JARM responses can round-trip.
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .request_object_signing_alg_values
        .push("HS256".to_string());
    setup_with_config(config).await
}

async fn setup_with_config(mut config: QidConfig) -> (Router, Arc<SharedState<SqlRepository>>) {
    // These OIDC tests do not measure password work-factor calibration.
    // Use the minimum accepted cost; password-policy tests cover the higher costs.
    for realm in &mut config.realms {
        let argon2id = &mut realm.authentication.password.argon2id;
        argon2id.memory_kib = 8;
        argon2id.time_cost = 1;
        argon2id.parallelism = 1;
    }
    let url = db_url();
    let path = std::path::Path::new(url.strip_prefix("sqlite:").unwrap());
    // Migrations are run once here and covered on fresh databases by qid-storage;
    // copying keeps every OIDC case isolated without repeating the migration set.
    let schema = schema_template().await;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
        .write_all(schema)
        .unwrap();
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    DATABASES.with(|databases| databases.borrow_mut().repositories.push((*repo).clone()));
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_client(&test_client()).await.unwrap();
    repo.create_user(&User {
        id: "par-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("par@example.com".to_string()),
        email_verified: true,
        display_name: Some("PAR User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "par-user".to_string(),
        hash: correct_password_hash(),
        algorithm: "argon2id".to_string(),
    })
    .await
    .unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    let app = qid_oidc::routes(&state.paths)
        .merge(qid_oauth::routes(
            &state.paths,
            state.config.server.max_dcr_request_bytes,
        ))
        .with_state(state.clone());
    (app, state)
}

/// Default public `par-client` record for the default test realm.
///
/// Sites override only the fields that differ via struct-update syntax,
/// so the shared tail (metadata, logout URIs, PAR flag) stays in one place.
fn test_client() -> Client {
    Client {
        id: "par-client-id".to_string(),
        realm_id: "test".to_string(),
        client_id: "par-client".to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: vec!["https://app.example.com/callback".to_string()],
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

/// Read the redirect `location` header.
fn redirect_location(response: &axum::response::Response) -> String {
    response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// Assert a login challenge with no issued code.
async fn assert_login_challenge(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("location").is_none());
    assert_eq!(json_body(response).await["challenge"], "login_required");
}

/// Assert a code-issuing redirect.
fn assert_code_issued(response: &axum::response::Response) {
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(redirect_location(response).contains("code=ac_"));
}

/// Parse a response body as JSON.
async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// GET a URI, optionally with a browser session cookie.
async fn get_uri(
    app: Router,
    uri: impl Into<String>,
    cookie: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(Method::GET).uri(uri.into());
    if let Some(cookie) = cookie {
        builder = builder.header("Cookie", cookie);
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn get_json(app: Router, uri: impl Into<String>, cookie: Option<&str>) -> serde_json::Value {
    let response = get_uri(app, uri, cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

/// Shared password-login form body.
const LOGIN_FORM: &str = "email=par%40example.com&password=correct-password";

/// POST an `application/x-www-form-urlencoded` body.
async fn post_form(app: Router, uri: impl Into<String>, body: &str) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(uri.into())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn post_logout(
    app: Router,
    uri: String,
    cookie: &str,
    body: &str,
) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Cookie", cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Sign an authorization request object for `par-client`.
async fn signed_request_object(
    state: &Arc<SharedState<SqlRepository>>,
    jti: &str,
    key: &str,
    extra: HashMap<String, serde_json::Value>,
) -> String {
    let generated = generate_es256(key).unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.jwks = serde_json::json!({
        "keys": [serde_json::to_value(&generated.public_jwk).unwrap()]
    });
    state.repo.update_client(&client).await.unwrap();
    let mut payload = serde_json::json!({
        "iss": "par-client",
        "sub": "par-client",
        "aud": "https://id.example.com",
        "exp": util::now_seconds() + 60,
        "nbf": util::now_seconds(),
        "iat": util::now_seconds(),
        "jti": jti,
    });
    for (name, value) in extra {
        payload[name] = value;
    }
    sign_es256_jwt_with_jwk_header(
        generated.private_pem.as_bytes(),
        &generated.public_jwk,
        "oauth-authz-req+jwt",
        &payload,
    )
    .unwrap()
}

/// Redeem an authorization code with PKCE and return the token JSON.
async fn redeem_code(
    app: Router,
    token_path: String,
    code: &str,
    verifier: &str,
) -> serde_json::Value {
    let body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={verifier}",
        urlencoding::encode(code),
        urlencoding::encode("https://app.example.com/callback")
    );
    let response = post_form(app, token_path, &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

/// Authorize URL carrying only a PAR `request_uri`.
fn par_authorize_url(state: &Arc<SharedState<SqlRepository>>, request_uri: &str) -> String {
    format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(request_uri)
    )
}

/// GET an authorize URL carrying only a PAR `request_uri`.
async fn get_par_request(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
    cookie: Option<&str>,
) -> axum::response::Response {
    get_uri(app, par_authorize_url(state, request_uri), cookie).await
}

/// Store a pushed authorization request for `request_uri`.
async fn store_par_request(
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
    params_json: serde_json::Value,
) {
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("par-client-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "par-client".to_string(),
            realm_id: "test".to_string(),
            params_json,
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();
}

async fn create_browser_session(state: &Arc<SharedState<SqlRepository>>, session_id: &str) -> u64 {
    let auth_time = util::now_seconds() - 60;
    state
        .repo
        .create_session(&Session {
            id: session_id.to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            auth_time,
            acr: Some("urn:qid:acr:phishing-resistant".to_string()),
            amr: vec!["pwd".to_string(), "hwk".to_string()],
            idle_expires_at: util::now_seconds() + 300,
            absolute_expires_at: util::now_seconds() + 3600,
            revoked: false,
            created_at: auth_time,
            cnf: None,
        })
        .await
        .unwrap();
    auth_time
}

/// Register one exact, query-bearing redirect URI on the shared test client.
async fn register_query_bearing_redirect_uri(
    state: &Arc<SharedState<SqlRepository>>,
    redirect_uri: &str,
) {
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.redirect_uris = vec![redirect_uri.to_string()];
    state.repo.update_client(&client).await.unwrap();
}

/// Build a deployment with a second realm that requires pushed
/// authorization requests, and a client of that realm.
async fn setup_with_a_par_realm() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut strict = config.realms[0].clone();
    strict.id = "strict".to_string();
    strict.issuer = "https://id.example.com/realms/strict".to_string();
    strict.protocols.oauth.par.enabled = true;
    strict.protocols.oauth.require_pushed_authorization_requests = true;
    config.realms.push(strict);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-strict".into(),
            &"strict".into(),
            "https://id.example.com/realms/strict",
            Some("Strict Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "strict-client-id".to_string(),
            realm_id: "strict".to_string(),
            client_id: "strict-client".to_string(),
            redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            post_logout_redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            ..test_client()
        })
        .await
        .unwrap();
    (app, state)
}

/// Authorize query for the client of the realm that requires a pushed
/// authorization request.
fn strict_authorize_query(state: &Arc<SharedState<SqlRepository>>) -> String {
    format!(
        "{}?client_id=strict-client&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://strict.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
    )
}

/// Build a deployment with a second realm that registers the same client
/// id, so the client id names a client of two realms.
async fn setup_with_a_duplicate_client_id() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-other".into(),
            &"other".into(),
            "https://id.example.com/realms/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "other-client-id".to_string(),
            realm_id: "other".to_string(),
            redirect_uris: vec!["https://other.example.com/callback".to_string()],
            post_logout_redirect_uris: Vec::new(),
            ..test_client()
        })
        .await
        .unwrap();
    (app, state)
}

fn extract_query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| urlencoding::decode(value).ok().map(|v| v.into_owned()))?
    })
}

/// A JARM redirect carries only `response`; `iss` belongs to the signed JWT.
fn assert_jarm_issuer_only_in_jwt(location: &str, claims: &JwtClaims, issuer: &str) {
    assert_eq!(location.matches('?').count(), 1, "{location}");
    let url = reqwest::Url::parse(location).unwrap();
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    assert_eq!(query.len(), 1, "{location}");
    assert_eq!(query[0].0.as_str(), "response", "{location}");
    assert!(extract_query_param(location, "iss").is_none(), "{location}");
    assert_eq!(claims.iss.as_deref(), Some(issuer));
}

// Exercise the production issuer: persist the access-token record and sign a real user token.
async fn issue_userinfo_token(
    state: &SharedState<SqlRepository>,
    claims: qid_oauth::endpoints::TokenIssueClaims<'_>,
) -> String {
    let user = state
        .repo
        .get_user_by_id("par-user")
        .await
        .unwrap()
        .unwrap();
    let (token, _) = qid_oauth::endpoints::issue_access_token(
        state,
        &state.config.realms[0].issuer,
        &user,
        "par-client",
        "test",
        &["openid".into(), "email".into(), "profile".into()],
        claims,
        None,
        Some("par-client-id"),
    )
    .await
    .unwrap();
    token
}

async fn issue_pairwise_userinfo_tokens(
    state: &SharedState<SqlRepository>,
    client: &Client,
) -> (String, String, String) {
    let code = format!("userinfo-code-{}", client.client_id);
    let verifier = PKCE_VERIFIER;
    let redirect_uri = client.redirect_uris[0].clone();
    let created_at = util::now_seconds();
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some(client.id.clone()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(&code),
            client_id: client.client_id.clone(),
            user_id: "par-user".to_string(),
            realm_id: "test".to_string(),
            redirect_uri: redirect_uri.clone(),
            state: None,
            nonce: None,
            auth_time: Some(created_at),
            acr: None,
            amr: vec!["pwd".to_string()],
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".to_string()),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: created_at + 3600,
            used: false,
            created_at,
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    let tokens = qid_oauth::endpoints::authorization_code_grant(
        state,
        &qid_oauth::endpoints::TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code),
            redirect_uri: Some(redirect_uri),
            code_verifier: Some(verifier.to_string()),
            ..Default::default()
        },
        client,
        None,
    )
    .await
    .unwrap();
    (
        tokens.access_token,
        tokens.id_token.expect("authorization code issues ID token"),
        tokens
            .refresh_token
            .expect("authorization code issues refresh token"),
    )
}

/// Base authorize query with PKCE; `extra` appends raw query parameters.
fn authorize_query(state: &Arc<SharedState<SqlRepository>>, extra: impl Into<String>) -> String {
    format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256{}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        extra.into(),
    )
}

/// Authorize query carrying one essential acr fragment in `claims`.
fn essential_acr_query(state: &Arc<SharedState<SqlRepository>>, fragment: &str) -> String {
    let raw = format!("{{\"id_token\":{{\"acr\":{{\"essential\":true,{fragment}}}}}}}");
    authorize_query(state, format!("&claims={}", urlencoding::encode(&raw)))
}

/// Build the default deployment with a flagged client that requires a
/// pushed request for itself and an unmarked client beside it.
async fn setup_with_a_per_client_par_flag() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    let (app, state) = setup_with_config(config).await;
    for (id, client_id, callback, flagged) in [
        (
            "par-flagged-id",
            "par-flagged-client",
            "https://flagged.example.com/callback",
            true,
        ),
        (
            "par-plain-id",
            "par-plain-client",
            "https://plain.example.com/callback",
            false,
        ),
    ] {
        state
            .repo
            .create_client(&Client {
                id: id.to_string(),
                client_id: client_id.to_string(),
                redirect_uris: vec![callback.to_string()],
                post_logout_redirect_uris: vec![callback.to_string()],
                require_pushed_authorization_requests: flagged,
                ..test_client()
            })
            .await
            .unwrap();
    }
    (app, state)
}

/// Authorize query for a named client of the default test realm.
fn named_authorize_query(
    state: &Arc<SharedState<SqlRepository>>,
    client_id: &str,
    callback: &str,
) -> String {
    format!(
        "{}?client_id={}&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        client_id,
        urlencoding::encode(callback),
        util::sha256_base64url(PKCE_VERIFIER),
    )
}

#[path = "authorize_par/authorize/mod.rs"]
mod authorize;
#[path = "authorize_par/discovery/mod.rs"]
mod discovery;
#[path = "authorize_par/logout/mod.rs"]
mod logout;
#[path = "authorize_par/par.rs"]
mod par;
#[path = "authorize_par/push.rs"]
mod push;
#[path = "authorize_par/userinfo_dpop.rs"]
mod userinfo_dpop;
#[path = "authorize_par/verified_claims.rs"]
mod verified_claims;

async fn seed_ssf_source(repo: &SqlRepository, realm: &str, subject: &str, id: &str) {
    let now = qid_core::util::now_seconds();
    repo.create_user(&User {
        id: subject.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: id.into(),
        realm_id: realm.into(),
        user_id: subject.into(),
        auth_time: now,
        acr: Some("phr".into()),
        amr: vec!["webauthn".into()],
        idle_expires_at: now + 600,
        absolute_expires_at: now + 600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
}

// ── RFC 9449 section 10/10.1 DPoP authorization-code binding ────────────
// Only the behavior below is claimed: direct authorize and PAR accept
// `dpop_jkt`, PAR additionally validates a `DPoP` proof header, equality is
// required when both appear, the chosen thumbprint is stored with the
// one-time code, and redemption requires a matching token-endpoint proof.

fn dpop_bound_jkt() -> String {
    let (_, jwk) = dpop_test_key();
    qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()
}

fn token_dpop_proof(jti: &str, key: Option<(String, qid_crypto::Jwk)>) -> String {
    let htu = "https://id.example.com/oauth2/token";
    dpop_proof(jti, "POST", htu, None, key)
}

async fn redeem_with_dpop(
    app: Router,
    token_path: &str,
    code: &str,
    verifier: &str,
    proof: Option<String>,
) -> axum::response::Response {
    let body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={verifier}",
        urlencoding::encode(code),
        urlencoding::encode("https://app.example.com/callback")
    );
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some(proof) = proof {
        builder = builder.header("DPoP", proof);
    }
    app.oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

fn direct_authorize_query(state: &Arc<SharedState<SqlRepository>>, dpop_jkt: &str) -> String {
    format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256&dpop_jkt={}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        urlencoding::encode(dpop_jkt),
    )
}

async fn login_and_extract_code(app: Router, authorize_url: String) -> String {
    let challenge = get_uri(app.clone(), authorize_url.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::OK);
    let post_response = post_form(app, authorize_url, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    extract_query_param(&location, "code").expect("redirect should include code")
}

async fn setup_with_dpop() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    setup_with_config(config).await
}

/// Opt-in verified_claims release: ID Token and UserInfo project the stored
/// selectors against current policy, attestation, and exact consent grants.
fn verified_release_config() -> QidConfig {
    let mut config = test_helpers::test_config();
    let ciam = &mut config.realms[0].protocols.ciam;
    ciam.identity_proofing = true;
    ciam.consent = true;
    ciam.attestation.trusted_admin_ids = vec!["admin-1".to_string()];
    ciam.attestation.allowed_frameworks = vec!["local".to_string()];
    ciam.attestation.allowed_claims = vec!["given_name".to_string()];
    ciam.attestation.release_client_ids = vec!["par-client".to_string()];
    config
}

fn verified_claims_doc() -> String {
    serde_json::json!({
        "id_token": {"verified_claims": {"verification": {"trust_framework": {"value": "local"}, "time": {"max_age": 3600}}, "claims": {"given_name": {"value": "Example"}}}},
        "userinfo": {"verified_claims": {"verification": {"trust_framework": {"value": "local"}, "time": {"max_age": 3600}}, "claims": {"given_name": {"value": "Example"}}}}
    })
    .to_string()
}

fn proofing_only_doc() -> String {
    serde_json::json!({
        "id_token": {"verified_claims": {"verification": {}, "claims": {}}},
        "userinfo": {"verified_claims": {"verification": {}, "claims": {}}}
    })
    .to_string()
}

async fn seed_verified_release(state: &Arc<SharedState<SqlRepository>>, grant_id: &str) {
    let now = util::now_seconds();
    state
        .repo
        .store_ciam_consent_grant(&qid_core::models::CiamConsentGrant {
            client_registration_id: Some("par-client-id".into()),
            id: grant_id.to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            client_id: "par-client".to_string(),
            granted_claims: vec![
                "verified_claims".to_string(),
                "verified_claims.time".to_string(),
                "verified_claims.given_name".to_string(),
            ],
            terms_version: None,
            granted_at_epoch_seconds: now,
            revoked: false,
        })
        .await
        .unwrap();
    let snapshot = qid_core::identity_assurance::Attestation {
        realm_id: "test".to_string(),
        user_id: "par-user".to_string(),
        trust_framework: "local".to_string(),
        verified_at_epoch_seconds: now.saturating_sub(10),
        expires_at_epoch_seconds: now + 3600,
        claims: [("given_name".to_string(), "Example".to_string())].into(),
    };
    let audit = qid_core::models::AuditEvent {
        id: format!("audit-{grant_id}"),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.put".to_string(),
        target_type: "user".to_string(),
        target_id: "par-user".to_string(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    state
        .repo
        .put_ciam_attestation(&snapshot, now, &audit)
        .await
        .unwrap();
}

async fn redeem_with_claims(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    doc: &str,
) -> serde_json::Value {
    let url = authorize_query(state, format!("&claims={}", urlencoding::encode(doc)));
    let code = login_and_extract_code(app.clone(), url).await;
    redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await
}

fn decode_verified(extra: &serde_json::Value) -> Option<&serde_json::Value> {
    extra.get("verified_claims")
}

async fn userinfo_with(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    access: &str,
) -> serde_json::Value {
    let response = app
        .oneshot(
            Request::builder()
                .uri(state.paths.userinfo.clone())
                .header("Authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

/// POST an owned `application/x-www-form-urlencoded` body and return the response.
async fn post_token_form(app: Router, uri: String, body: String) -> axum::response::Response {
    post_form(app, uri, &body).await
}
