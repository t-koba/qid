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
        PasswordCredential, Session, TokenFormat, User,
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
    repo.create_client(&Client {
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
    })
    .await
    .unwrap();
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

/// GET an authorize URL carrying only a PAR `request_uri`.
async fn get_par_request(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
    cookie: Option<&str>,
) -> axum::response::Response {
    get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        cookie,
    )
    .await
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

#[tokio::test]
async fn discovery_metadata_advertises_refresh_token_expiration_types() {
    // draft-ietf-oauth-refresh-token-expiration-03 (work in progress): both
    // expiration types are always returned with every refresh token, so the
    // authorization-server metadata unconditionally advertises both.
    let (app, state) = setup().await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert_eq!(
        metadata["refresh_token_expiration_types_supported"],
        serde_json::json!(["authorization", "token_timeout"])
    );
}

#[tokio::test]
async fn discovery_metadata_advertises_implemented_bearer_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.federation.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert!(
        metadata
            .get("client_id_metadata_document_supported")
            .is_none()
    );
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:token-exchange"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:saml2-bearer"
    )));
    let subject_token_types = metadata["subject_token_types_supported"]
        .as_array()
        .unwrap();
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:jwt"))
    );
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:saml2"))
    );
}

#[tokio::test]
async fn discovery_metadata_advertises_issued_acr_values() {
    let (app, state) = setup().await;
    let expected = serde_json::json!([
        "phr",
        "urn:qid:acr:password",
        "urn:qid:acr:totp",
        "urn:qid:acr:email_magic_link",
        "urn:qid:acr:ciba"
    ]);
    let root = get_json(
        app.clone(),
        state.paths.well_known_openid_configuration.clone(),
        None,
    )
    .await;
    assert_eq!(root["acr_values_supported"], expected);
    let realm = get_json(app, "/realms/test/.well-known/openid-configuration", None).await;
    assert_eq!(realm["acr_values_supported"], expected);
}

#[tokio::test]
async fn discovery_metadata_hides_disabled_oauth_endpoints() {
    let (app, state) = setup().await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert!(
        metadata
            .get("pushed_authorization_request_endpoint")
            .is_none()
    );
    assert!(metadata.get("device_authorization_endpoint").is_none());
    assert!(
        metadata
            .get("backchannel_authentication_endpoint")
            .is_none()
    );
    assert!(metadata.get("registration_endpoint").is_none());
    assert!(metadata.get("registration_management_endpoint").is_none());
    assert!(metadata.get("introspection_endpoint").is_some());
    assert!(metadata.get("revocation_endpoint").is_some());

    let openid = get_json(app, &state.paths.well_known_openid_configuration, None).await;
    assert!(openid.get("device_authorization_endpoint").is_none());
    assert!(openid.get("registration_endpoint").is_none());
    assert_eq!(openid["backchannel_logout_supported"], true);
    assert_eq!(openid["frontchannel_logout_supported"], true);
}

#[tokio::test]
async fn discovery_advertises_only_the_enabled_introspection_signing_algorithm() {
    let (_, template) = setup().await;
    let key = generate_es256("introspection-discovery-test").unwrap();
    let signer = Arc::new(LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap());
    let jwks = serde_json::json!({"keys": [key.public_jwk]});
    for (enabled, signed_response_alg, expected) in [
        (false, IntrospectionSigningAlgorithm::Es256, None),
        (true, IntrospectionSigningAlgorithm::Rs256, None),
        (
            true,
            IntrospectionSigningAlgorithm::Es256,
            Some(serde_json::json!(["ES256"])),
        ),
    ] {
        let mut config = template.config.clone();
        let introspection = &mut config.realms[0].protocols.oauth.introspection;
        introspection.jwt_response = enabled;
        introspection.signed_response_alg = signed_response_alg;
        let state = Arc::new(
            SharedState::new(config, template.repo.clone(), signer.clone(), jwks.clone()).unwrap(),
        );
        let app = qid_oidc::routes(&state.paths).with_state(state.clone());
        let metadata = get_json(
            app,
            &state.paths.well_known_oauth_authorization_server,
            None,
        )
        .await;
        assert_eq!(
            metadata.get("introspection_signing_alg_values_supported"),
            expected.as_ref()
        );
        assert!(
            metadata
                .get("introspection_encryption_alg_values_supported")
                .is_none()
        );
        assert!(
            metadata
                .get("introspection_encryption_enc_values_supported")
                .is_none()
        );
    }
}

#[tokio::test]
async fn discovery_metadata_advertises_enabled_oauth_endpoints() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert_eq!(
        metadata["pushed_authorization_request_endpoint"],
        "https://id.example.com/oauth2/par"
    );
    assert_eq!(
        metadata["device_authorization_endpoint"],
        "https://id.example.com/oauth2/device_authorization"
    );
    assert_eq!(
        metadata["backchannel_authentication_endpoint"],
        "https://id.example.com/oauth2/backchannel-authentication"
    );
    assert_eq!(
        metadata["registration_endpoint"],
        "https://id.example.com/oauth2/register"
    );
    assert_eq!(
        metadata["registration_management_endpoint"],
        "https://id.example.com/oauth2/register/:client_id"
    );
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:device_code"
    )));
    assert!(grant_types.contains(&serde_json::json!("urn:openid:params:grant-type:ciba")));
}

#[tokio::test]
async fn discovery_metadata_omits_saml_bearer_when_federation_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.federation.enabled = false;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(!grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:saml2-bearer"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:token-exchange"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    )));
    let subject_token_types = metadata["subject_token_types_supported"]
        .as_array()
        .unwrap();
    assert!(
        !subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:saml2"))
    );
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:jwt"))
    );
}

#[tokio::test]
async fn discovery_metadata_reflects_disabled_oidc_logout_channels() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.logout.backchannel = false;
    config.realms[0].protocols.oidc.logout.frontchannel = false;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_openid_configuration.clone(),
        None,
    )
    .await;
    assert_eq!(metadata["backchannel_logout_supported"], false);
    assert_eq!(metadata["frontchannel_logout_supported"], false);

    let logout_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.frontchannel_logout)
        .body(Body::empty())
        .unwrap();
    let logout_response = app.oneshot(logout_request).await.unwrap();
    assert_eq!(logout_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn frontchannel_logout_page_escapes_reflected_sid() {
    let (app, state) = setup().await;
    let uri = format!(
        "{}?iss={}&sid={}",
        state.paths.frontchannel_logout,
        urlencoding::encode("https://id.example.com"),
        urlencoding::encode(r#""}></script><script>alert(1)</script>"#),
    );
    let response = get_uri(app, uri, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        !html.contains("</script><script>"),
        "raw sid reflected: {html}"
    );
    assert!(html.contains("&quot;"));
}

#[tokio::test]
async fn oidc_disabled_hides_openid_metadata_and_rejects_oidc_handlers() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.enabled = false;
    let (app, state) = setup_with_config(config).await;

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.well_known_openid_configuration)
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::BAD_REQUEST);

    let authorize_request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ))
        .body(Body::empty())
        .unwrap();
    let authorize_response = app.clone().oneshot(authorize_request).await.unwrap();
    assert_eq!(authorize_response.status(), StatusCode::BAD_REQUEST);

    let userinfo_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .body(Body::empty())
        .unwrap();
    let userinfo_response = app.clone().oneshot(userinfo_request).await.unwrap();
    assert_eq!(userinfo_response.status(), StatusCode::BAD_REQUEST);

    let logout_response = post_form(app, &state.paths.logout, "").await;
    assert_eq!(logout_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_authorization_code_disabled_hides_authorize_metadata_and_rejects_authorize() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.authorization_code.enabled = false;
    let (app, state) = setup_with_config(config).await;

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.well_known_openid_configuration)
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata = json_body(metadata_response).await;
    assert!(metadata.get("authorization_endpoint").is_none());
    assert!(
        !metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("authorization_code"))
    );
    assert_eq!(metadata["response_types_supported"], serde_json::json!([]));

    let authorize_request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ))
        .body(Body::empty())
        .unwrap();
    let authorize_response = app.oneshot(authorize_request).await.unwrap();
    assert_eq!(authorize_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorize_get_rejects_duplicate_browser_session_cookies() {
    let (app, state) = setup().await;
    // Both values name real sessions: selecting either one would reuse a session.
    create_browser_session(&state, "sid-first").await;
    create_browser_session(&state, "sid-second").await;
    let cookie_name = &state.realm("test").unwrap().browser_session.cookie_name;
    let cookie = format!("{cookie_name}=sid-first; {cookie_name}=sid-second");
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=duplicate-cookie&nonce=session-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some(&cookie),
    )
    .await;
    assert_login_challenge(response).await;
}

#[tokio::test]
async fn authorize_get_uses_browser_session_cookie_to_issue_code() {
    let (app, state) = setup().await;
    let auth_time = create_browser_session(&state, "sid-authorize").await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid%20profile&state=session-state&nonce=session-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-authorize"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(location.starts_with("https://app.example.com/callback?code=ac_"));
    assert!(location.contains("state=session-state"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");
    let code_hash = util::sha256_base64url(&code);
    let stored_code = state
        .repo
        .get_authorization_code(&code_hash)
        .await
        .unwrap()
        .expect("authorization code should be stored");
    assert_eq!(stored_code.user_id, "par-user");
    assert_eq!(stored_code.realm_id, "test");
    assert_eq!(stored_code.client_id, "par-client");
    assert_eq!(stored_code.auth_time, Some(auth_time));
    assert_eq!(
        stored_code.acr.as_deref(),
        Some("urn:qid:acr:phishing-resistant")
    );
    assert_eq!(stored_code.amr, vec!["pwd".to_string(), "hwk".to_string()]);
    assert_eq!(stored_code.nonce.as_deref(), Some("session-nonce"));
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

#[tokio::test]
async fn authorize_success_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-query-success").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-state&nonce=query-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-query-success"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "tenant").as_deref(),
        Some("acme")
    );
    let code = extract_query_param(&location, "code").expect("code is a query parameter");
    assert!(code.starts_with("ac_"), "{code}");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-state")
    );
}

#[tokio::test]
async fn authorize_error_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;

    // No browser session is available and `prompt=none` forbids showing a
    // login page, so the validated redirect receives an ordinary error.
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-error-state&nonce=query-nonce&prompt=none&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "error").as_deref(),
        Some("login_required")
    );
    assert!(
        extract_query_param(&location, "error_description")
            .unwrap()
            .starts_with("current authentication is required")
    );
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-error-state")
    );
}

#[tokio::test]
async fn authorize_rejects_reserved_query_name_in_registered_redirect() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?state=attacker";
    // Storage/import can predate shared validation; the authorize path must
    // re-check the exact registered URI before appending its own parameters.
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-reserved-query").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=legit&nonce=reserved-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-reserved-query"),
    )
    .await;
    assert_ne!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(response.headers().get("location").is_none());
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("not allowed")),
        "{body}"
    );
}

#[tokio::test]
async fn magic_link_session_resumes_oidc_authorization() {
    use qid_core::notification::{
        NotificationRequest, NotificationResponse, NotificationTransport,
    };

    struct Delivery(tokio::sync::mpsc::Sender<String>);
    #[async_trait::async_trait]
    impl NotificationTransport for Delivery {
        async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
            self.0
                .send(request.body)
                .await
                .map_err(|_| "capture closed")?;
            Ok(NotificationResponse {
                status: 200,
                sent: true,
                provider_message_id: None,
            })
        }
    }
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    drop(app);
    let (sent, mut received) = tokio::sync::mpsc::channel(1);
    let state = Arc::new(
        Arc::try_unwrap(state)
            .ok()
            .unwrap()
            .with_notification_transport(Arc::new(Delivery(sent))),
    );
    let app = qid_oidc::routes(&state.paths)
        .merge(qid_session::auth_routes(&state.paths))
        .with_state(state.clone());
    let authorize = authorize_query(&state, "");
    assert_login_challenge(get_uri(app.clone(), &authorize, None).await).await;

    let send = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(
                    state
                        .paths
                        .auth_email_magic_link_send
                        .replace(":realm", "test"),
                )
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"email":"par@example.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::ACCEPTED);
    let binding = send.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let delivery = tokio::time::timeout(std::time::Duration::from_secs(5), received.recv())
        .await
        .unwrap()
        .unwrap();
    let (_, fragment) = delivery.rsplit_once('#').unwrap();
    let (id, token) = fragment.trim().split_once('.').unwrap();
    let verified = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(
                    state
                        .paths
                        .auth_email_magic_link_verify
                        .replace(":realm", "test"),
                )
                .header("Content-Type", "application/json")
                .header("Cookie", binding)
                .body(Body::from(
                    serde_json::json!({"challenge_id":id,"token":token}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::OK);
    let session_cookie = verified.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let response = get_uri(app.clone(), &authorize, Some(session_cookie)).await;
    assert_code_issued(&response);
    let code = extract_query_param(&redirect_location(&response), "code").unwrap();
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.user_id, "par-user");
    assert_eq!(stored.realm_id, "test");
    assert_eq!(stored.client_id, "par-client");
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:email_magic_link"));
    assert_eq!(stored.amr, vec!["email".to_string()]);
    assert_eq!(stored.nonce.as_deref(), Some("n"));
    assert!(redirect_location(&response).contains("state=s"));
    // A magic-link session is not silently upgraded to satisfy a stronger ACR.
    assert_login_challenge(
        get_uri(
            app,
            essential_acr_query(&state, "\"value\":\"urn:qid:acr:phishing-resistant\""),
            Some(session_cookie),
        )
        .await,
    )
    .await;
}

#[tokio::test]
async fn authorize_get_prompt_login_ignores_browser_session_cookie() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-prompt-login").await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=prompt-state&prompt=login&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-prompt-login"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let challenge = json_body(response).await;
    assert_eq!(challenge["challenge"], "login_required");
    assert_eq!(challenge["client_id"], "par-client");
    assert_eq!(challenge["state"], "prompt-state");
}

#[tokio::test]
async fn logout_get_redirects_with_hint_audience_and_encoded_state() {
    let (app, state) = setup().await;
    let sid = "logout-get";
    create_browser_session(&state, sid).await;
    let realm = state.realm("test").unwrap();
    let cookie = format!("{}={sid}", realm.browser_session.cookie_name);
    let now = util::now_seconds() as usize;
    let hint = state
        .signer
        .sign(&JwtClaims {
            iss: Some(realm.issuer.clone()),
            sub: Some("par-user".into()),
            aud: Some(Audience::single("par-client")),
            exp: Some(now + 300),
            iat: Some(now),
            nbf: None,
            jti: None,
            extra: HashMap::from([("sid".into(), serde_json::json!(sid))]),
        })
        .unwrap();
    let response = get_uri(app, format!("{}?id_token_hint={hint}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a%26b%2Bc", state.paths.logout), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback?state=a%26b%2Bc"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_get_without_hint_requires_signed_confirmation() {
    let captured: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture_state = captured.clone();
    let capture_app = Router::new().route(
        "/bc/:client",
        axum::routing::post(
            |axum::extract::Path(client): axum::extract::Path<String>, body: String| async move {
                capture_state.lock().unwrap().push((client, body));
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (app, state) = setup_with_logout_origins(vec![format!("http://127.0.0.1:{port}")]).await;
    tokio::spawn(async move {
        axum::serve(listener, capture_app).await.unwrap();
    });
    let mut notify_client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    notify_client.id = "notify-get-id".to_string();
    notify_client.client_id = "notify-get".to_string();
    notify_client.backchannel_logout_uri = Some(format!("http://127.0.0.1:{port}/bc/notify-get"));
    state.repo.create_client(&notify_client).await.unwrap();

    let path = state.paths.logout.clone();
    let cookie_name = state
        .realm("test")
        .unwrap()
        .browser_session
        .cookie_name
        .clone();

    // Duplicate query parameters are still rejected at extraction, before the
    // hint guard runs, and leave the session untouched.
    let sid = "logout-get-dup";
    create_browser_session(&state, sid).await;
    let cookie = format!("{cookie_name}={sid}");
    assert_eq!(
        get_uri(
            app.clone(),
            format!("{path}?client_id=par-client&client_id=par-client"),
            Some(&cookie),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    let post_empty = post_form(app.clone(), &path, "").await;
    assert_eq!(post_empty.status(), StatusCode::BAD_REQUEST);
    let empty = get_uri(app.clone(), path.clone(), Some(&cookie)).await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(empty).await, json_body(post_empty).await);
    assert_eq!(
        get_uri(
            app.clone(),
            format!("{path}?client_id=unknown"),
            Some(&cookie)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    let mut token = String::new();
    let mut last_page = String::new();
    for params in [
        "",
        "&post_logout_redirect_uri=bogus",
        "&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a%26b",
    ] {
        let response = get_uri(
            app.clone(),
            format!("{path}?client_id=par-client{params}"),
            Some(&cookie),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let page = std::str::from_utf8(&body).unwrap();
        assert!(page.contains(&format!(r#"<form method="POST" action="{path}">"#)));
        token = page
            .split_once(r#"name="confirm_token" value=""#)
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
            .to_owned();
        last_page = page.to_owned();
        assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
        assert!(captured.lock().unwrap().is_empty());
    }
    let typ = "qid-logout-confirmation+jwt";
    let data = state.signer.decode_signature_only(&token).unwrap();
    assert_eq!(data.header.typ.as_deref(), Some(typ));
    let mut claims = data.claims;
    assert_eq!(claims.exp.unwrap(), claims.iat.unwrap() + 300);
    let expected_hash = util::sha256_base64url(sid.as_bytes());
    assert_eq!(claims.extra["session_id_hash"], expected_hash);
    assert!(!claims.extra.contains_key("session_id"));
    // The raw session credential must appear neither in the rendered page
    // nor in the decoded token payload; only its hash is bound.
    assert!(
        !last_page.contains(sid),
        "confirmation page must not leak the raw session id"
    );
    assert!(
        !last_page.contains(&cookie),
        "confirmation page must not leak the cookie value"
    );
    let payload = serde_json::to_string(&claims.extra).unwrap();
    assert!(
        !payload.contains(sid),
        "confirmation token must not carry the raw session id"
    );
    let other = "logout-get-other";
    create_browser_session(&state, other).await;
    let response = post_logout(
        app.clone(),
        path.clone(),
        &format!("{cookie_name}={other}"),
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        !state
            .repo
            .get_session(other)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(captured.lock().unwrap().is_empty());

    let mut changed = claims.clone();
    changed.extra.insert(
        "session_id_hash".into(),
        util::sha256_base64url(other.as_bytes()).into(),
    );
    let wrong_session = state.signer.sign_with_typ(&changed, typ).unwrap();
    let mut forged = token.clone();
    let start = forged.rfind('.').unwrap() + 1;
    forged.replace_range(
        start..start + 1,
        if token[start..].starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    let wrong_type = state.signer.sign(&claims).unwrap();
    let mut foreign = claims.clone();
    foreign.iss = Some("https://other.example".into());
    let wrong_issuer = state.signer.sign_with_typ(&foreign, typ).unwrap();
    claims.exp = Some(util::now_seconds() as usize - 1);
    let expired = state.signer.sign_with_typ(&claims, typ).unwrap();
    for invalid in [
        forged,
        expired,
        wrong_type,
        wrong_issuer,
        wrong_session,
        "malformed".into(),
    ] {
        let response = post_logout(
            app.clone(),
            path.clone(),
            &cookie,
            &format!("confirm_token={invalid}&client_id=par-client"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
        assert!(captured.lock().unwrap().is_empty());
    }
    let response = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        &format!(
            "confirm_token={token}&client_id=unknown&post_logout_redirect_uri=bogus&state=changed"
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback?state=a%26b"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
    assert_eq!(captured.lock().unwrap().len(), 1);

    let replay = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(captured.lock().unwrap().len(), 1);

    // POST behaviour is unchanged: with client_id it still terminates the
    // browser session before checking the redirect URI.
    let sid = "logout-post-still-revokes";
    create_browser_session(&state, sid).await;
    let cookie = format!("{cookie_name}={sid}");
    let response = post_logout(
        app,
        path,
        &cookie,
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback%2F",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_redirect_requires_registered_client_uri() {
    let (app, state) = setup().await;
    let body =
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback";
    let response = post_form(app, &state.paths.logout, body).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "https://app.example.com/callback"
    );
}

#[tokio::test]
async fn logout_attempts_backchannel_before_redirect_response() {
    let captured: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture_state = captured.clone();
    let capture_app = Router::new().route(
        "/bc/:client",
        axum::routing::post(
            |axum::extract::Path(client): axum::extract::Path<String>, body: String| async move {
                capture_state.lock().unwrap().push((client, body));
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (app, state) = setup_with_logout_origins(vec![format!("http://127.0.0.1:{port}")]).await;
    tokio::spawn(async move {
        axum::serve(listener, capture_app).await.unwrap();
    });
    for client_id in ["notify-client", "notify-other"] {
        let mut client = state
            .repo
            .get_client_by_client_id(&"test".into(), "par-client")
            .await
            .unwrap()
            .unwrap();
        client.id = format!("{client_id}-id");
        client.client_id = client_id.to_string();
        client.backchannel_logout_uri = Some(format!("http://127.0.0.1:{port}/bc/{client_id}"));
        state.repo.create_client(&client).await.unwrap();
    }
    create_browser_session(&state, "sid-logout-notify").await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-notify",
        "client_id=notify-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    // No frontchannel registrations: immediate redirect, but only after both
    // backchannel notifications were attempted.
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(response.headers().contains_key("set-cookie"));
    let paths: Vec<String> = captured
        .lock()
        .unwrap()
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    assert_eq!(paths.len(), 2);
    assert!(paths.contains(&"notify-client".to_string()));
    assert!(paths.contains(&"notify-other".to_string()));
    assert!(
        captured
            .lock()
            .unwrap()
            .iter()
            .all(|(_, body)| body.contains("logout_token=")),
        "backchannel posts must carry logout tokens"
    );
}

#[tokio::test]
async fn logout_backchannel_does_not_follow_redirect() {
    let target_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_origin = format!("http://{}", target.local_addr().unwrap());
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = captured.clone();
    let redirect_app = Router::new().route(
        "/logout",
        axum::routing::post(move |body: String| async move {
            capture.lock().unwrap().push(body);
            (StatusCode::TEMPORARY_REDIRECT, [("location", target_uri)])
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let logout_uri = format!("http://{}/logout", listener.local_addr().unwrap());
    let (app, state) = setup_with_logout_origins(vec![
        format!("http://{}", listener.local_addr().unwrap()),
        target_origin,
    ])
    .await;
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.backchannel_logout_uri = Some(logout_uri);
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-logout-redirect").await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-redirect",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    // Logout still completes when backchannel delivery fails (including 3xx).
    // This is the browser redirect, not a successful backchannel delivery.
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let bodies = captured.lock().unwrap();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("logout_token="));
    assert_eq!(target_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    redirect_task.abort();
    target_task.abort();
}

#[tokio::test]
async fn logout_sends_caep_only_to_active_session_revoked_streams() {
    const EVENT: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    // Isolate this process-wide subscriber from other logout tests.
    let mut config = test_helpers::test_config();
    config.realms[0].id = "caep".into();
    config.realms[0].issuer = "https://id.example.com/realms/caep".into();
    let (app, state) = setup_with_config(config).await;
    let issuer = &state.config.realms[0].issuer;
    state
        .repo
        .create_realm(&"tenant-1".into(), &"caep".into(), issuer, None)
        .await
        .unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.realm_id = "caep".into();
    client.id = "caep-client-id".into();
    client.client_id = "caep-client".into();
    state.repo.create_client(&client).await.unwrap();
    seed_ssf_source(&state.repo, "caep", "caep-user", "caep-session").await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let receiver = Router::new()
        .route(
            "/events",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: String| async move {
                    tx.send((headers, body)).unwrap();
                    StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/fail",
            axum::routing::post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    // SQL lists by stream ID: exercise exclusions and a failed POST before success.
    let now = util::now_seconds();
    for (id, status, event, path) in [
        ("failed", "active", EVENT, "fail"),
        ("inactive", "paused", EVENT, "events"),
        ("inbound", "active", EVENT, "events?inbound"),
        (
            "other",
            "active",
            "https://schemas.openid.net/secevent/caep/event-type/credential-change",
            "events",
        ),
        ("wanted", "active", EVENT, "events"),
    ] {
        state.repo.upsert_ssf_stream(&qid_storage::SsfStreamRecord {
            realm_id: "caep".into(), stream_id: id.into(), status: status.into(),
            outbound_transmission: id != "inbound",
            events_requested: vec![event.into()],
            delivery_json: serde_json::json!({"delivery_method":"http_post", "url":format!("{origin}/{path}")}),
            transmitter_issuer: "https://peer.example.com".into(), transmitter_alg: "ES256".into(),
            transmitter_jwks_json: serde_json::json!({"keys":[]}), audience: "receiver".into(),
            created_at: now, updated_at: now,
        }).await.unwrap();
    }
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    let (observed, mut timestamps) = tokio::sync::mpsc::unbounded_channel();
    GLOBAL_EVENT_BUS.subscribe(move |event| {
        if event.kind == EventKind::SessionRevoked && event.payload["session_id"] == "caep-session"
        {
            let _ = observed.send(event.timestamp);
        }
    });
    qid_oidc::shared_signals::install_caep_session_revoked_publisher(state.clone());
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=caep-session",
        "client_id=caep-client",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !state
            .repo
            .revoke_session("caep-session", Some("caep"))
            .await
            .unwrap()
    );
    let (headers, body) = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    server.abort();
    assert_eq!(headers["content-type"], "application/secevent+jwt");
    let token = state.signer.decode_with_aud(&body, "receiver").unwrap();
    assert_eq!(token.header.typ.as_deref(), Some("secevent+jwt"));
    let claims = token.claims;
    assert_eq!(claims.iss.as_ref(), Some(issuer));
    assert_eq!(claims.sub.as_deref(), Some("caep-user"));
    assert_eq!(claims.extra["stream_id"], "wanted");
    let revoked = &claims.extra["events"][EVENT];
    assert_eq!(
        claims.extra["sub_id"],
        serde_json::json!({"format":"iss_sub","iss":issuer,"sub":"caep-user"})
    );
    assert_eq!(revoked["id"], "caep-session");
    assert_eq!(revoked["event_timestamp"], timestamps.try_recv().unwrap());
    assert_eq!(revoked["reason"], "session_revoked");
    assert!(revoked.get("initiated_at").is_none());
    assert!(revoked.get("subject").is_none());
}

#[tokio::test]
async fn scim_set_delivery_does_not_follow_redirect() {
    use qid_core::event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::Notify;

    let target_requests = Arc::new(AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_received = Arc::new(Notify::new());
    let target_signal = target_received.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
        target_signal.notify_one();
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let receiver_requests = Arc::new(AtomicUsize::new(0));
    let receiver_capture = receiver_requests.clone();
    let receiver_received = Arc::new(Notify::new());
    let receiver_signal = receiver_received.clone();
    let redirect_app = Router::new().route(
        "/events",
        axum::routing::post(move |body: String| async move {
            assert!(!body.is_empty(), "receiver must get the signed SET body");
            receiver_capture.fetch_add(1, Ordering::SeqCst);
            receiver_signal.notify_one();
            (StatusCode::TEMPORARY_REDIRECT, [("location", target_uri)])
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let callback_url = format!("http://{}/events", listener.local_addr().unwrap());
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });
    let (_app, state) = setup().await;
    // Insert directly so this local HTTP receiver bypasses callback URL validation.
    state
        .repo
        .upsert_scim_event_subscription(&qid_storage::ScimEventSubscriptionRecord {
            id: "redirect-subscription".to_string(),
            realm_id: "test".to_string(),
            callback_url,
            event_types: vec!["urn:ietf:params:scim:event:create".to_string()],
            enabled: true,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();
    qid_oidc::shared_signals::install_scim_set_publisher(state);
    GLOBAL_EVENT_BUS.publish(Event {
        kind: EventKind::ScimProvisioned,
        realm_id: Some("test".to_string()),
        tenant_id: None,
        payload: serde_json::json!({ "operation": "created", "id": "redirect-user" }),
        timestamp: util::now_seconds(),
    });

    tokio::time::timeout(Duration::from_secs(5), receiver_received.notified())
        .await
        .expect("SCIM SET publisher must POST to the redirect receiver");
    // Delivery runs in a bus-spawned task. Observe the target with a bounded
    // notification wait, not a sleep that could race the initial POST.
    let _ = tokio::time::timeout(Duration::from_secs(1), target_received.notified()).await;
    redirect_task.abort();
    target_task.abort();
    assert_eq!(receiver_requests.load(Ordering::SeqCst), 1);
    assert_eq!(target_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn logout_redirect_with_frontchannel_renders_completion_page() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-front-id".to_string();
    client.client_id = "notify-front".to_string();
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".to_string());
    state.repo.create_client(&client).await.unwrap();
    create_browser_session(&state, "sid-logout-front").await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-front",
        "client_id=notify-front&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    // Frontchannel work exists: a completion page carries the notification,
    // not an immediate redirect.
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains("https://rp.example.com/frontchannel"));
    assert!(html.contains("sid-logout-front"));
    assert!(html.contains("https://app.example.com/callback"));
}

#[tokio::test]
async fn logout_completion_iframes_escape_malicious_cookie_sid() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-xss-id".to_string();
    client.client_id = "notify-xss".to_string();
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".to_string());
    state.repo.create_client(&client).await.unwrap();
    // No session is created: the cookie value is unvalidated input straight
    // into the iframe `src` construction.
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        r#"__Host-qid="></script><script>alert(1)</script>"#,
        "client_id=notify-xss&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        !html.contains("</script><script>"),
        "raw cookie reflected: {html}"
    );
    assert!(
        html.contains("%3C%2Fscript%3E"),
        "sid not URL-encoded: {html}"
    );
}

#[tokio::test]
async fn logout_rejects_unregistered_redirect_uri() {
    let (app, state) = setup().await;
    let body =
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fevil.example.com%2Fcallback";
    let response = post_form(app, &state.paths.logout, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn discovery_metadata_advertises_mtls_auth_only_when_enabled() {
    let (_, state_disabled) = setup().await;
    let disabled_request = Request::builder()
        .method(Method::GET)
        .uri(&state_disabled.paths.well_known_oauth_authorization_server)
        .body(Body::empty())
        .unwrap();
    let disabled_response = qid_oidc::routes(&state_disabled.paths)
        .with_state(state_disabled.clone())
        .oneshot(disabled_request)
        .await
        .unwrap();
    let disabled_metadata = json_body(disabled_response).await;
    assert!(
        !disabled_metadata["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("tls_client_auth"))
    );

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    let methods = metadata["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap();
    assert!(methods.contains(&serde_json::json!("tls_client_auth")));
    assert!(methods.contains(&serde_json::json!("self_signed_tls_client_auth")));
}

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

#[tokio::test]
async fn discovery_metadata_advertises_configured_protected_resources() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: true,
            high_risk: true,
        },
        OAuthResourceServerConfig {
            audience: "api://profile".to_string(),
            resources: vec!["https://api.example.com/profile".to_string()],
            scopes: vec!["profile".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;

    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    let protected_resources = metadata["protected_resources"].as_array().unwrap();
    assert!(protected_resources.contains(&serde_json::json!("api://payments")));
    assert!(protected_resources.contains(&serde_json::json!("https://api.example.com/payments")));

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/payments")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/payments");
    assert_eq!(metadata["audience"], "api://payments");
    assert_eq!(
        metadata["scopes_supported"],
        serde_json::json!(["payments"])
    );
    assert_eq!(metadata["sender_constrained_access_tokens"], true);
    assert_eq!(
        metadata["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA", "RS256"])
    );
    assert_eq!(metadata["mtls_endpoint_aliases_supported"], true);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?audience={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("api://profile")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/profile");
    assert_eq!(metadata["sender_constrained_access_tokens"], false);

    let missing_response =
        get_uri(app, &state.paths.well_known_oauth_protected_resource, None).await;
    assert_eq!(missing_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn path_issuer_single_realm_requires_scoped_discovery_metadata() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (app, _state) = setup_with_config(config).await;

    let global_oidc_response =
        get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_oidc_response.status(), StatusCode::BAD_REQUEST);

    let global_oauth_response =
        get_uri(app.clone(), "/.well-known/oauth-authorization-server", None).await;
    assert_eq!(global_oauth_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");

    let metadata = get_json(
        app,
        "/.well-known/oauth-authorization-server/realms/test",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
}

#[tokio::test]
async fn realm_scoped_discovery_metadata_supports_multi_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    realm_b.protocols.oidc.session_management = true;
    realm_b.sessions.browser.cookie_name = "__Host-qid-realm-b".to_string();
    config.realms.push(realm_b);
    let (app, _state) = setup_with_config(config).await;

    let global_response = get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/realm-b/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/realm-b");
    assert_eq!(
        metadata["check_session_iframe"],
        "https://id.example.com/realms/realm-b/session/check"
    );

    let oauth_metadata = get_json(
        app.clone(),
        "/.well-known/oauth-authorization-server/realms/realm-b",
        None,
    )
    .await;
    assert_eq!(
        oauth_metadata["issuer"],
        "https://id.example.com/realms/realm-b"
    );

    let iframe_response = get_uri(app, "/realms/realm-b/session/check", None).await;
    assert_eq!(iframe_response.status(), StatusCode::OK);
    let iframe = iframe_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let iframe = String::from_utf8(iframe.to_vec()).unwrap();
    assert!(iframe.contains(r#"readCookie("__Host-qid-realm-b")"#));
}

#[tokio::test]
async fn ssf_requires_scoped_metadata_and_signed_set_events() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (_base_app, state) = setup_with_config(config).await;
    let app = qid_oidc::shared_signals::ssf_routes::<SqlRepository>().with_state(state.clone());

    let global_response = get_uri(app.clone(), "/.well-known/ssf-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/ssf-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
    assert_eq!(
        metadata["delivery_methods_supported"][0]["url"],
        "https://id.example.com/realms/test/ssf/events"
    );

    let unsigned_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "iss": "https://id.example.com/realms/test",
                        "jti": "unsigned-set",
                        "iat": util::now_seconds(),
                        "events": {
                            "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned_response.status(), StatusCode::BAD_REQUEST);

    let transmitter_key = generate_es256("ssf-transmitter").unwrap();
    let stream_id = format!("stream-{}", ulid::Ulid::new());
    let stream_request = serde_json::json!({
        "stream_id": stream_id,
        "delivery": {
            "delivery_method": "http_post",
            "url": "http://receiver.example.com/ssf"
        },
        "events_requested": [
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        ],
        "transmitter_issuer": "https://transmitter.example.com",
        "transmitter_jwks": {
            "keys": [transmitter_key.public_jwk.clone()]
        },
        "transmitter_alg": "ES256",
        "audience": "qid-ssf"
    });
    let unauthenticated_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthenticated_create.status(), StatusCode::UNAUTHORIZED);

    let admin_now = util::now_seconds();
    seed_ssf_source(&state.repo, "test", "admin@example.com", "ssf-source").await;
    state
        .repo
        .upsert_admin(&Admin {
            id: "ssf-admin".to_string(),
            tenant_id: "tenant-1".to_string(),
            subject: "admin@example.com".to_string(),
            roles: vec!["security.admin".to_string()],
            created_at: admin_now,
        })
        .await
        .unwrap();
    state
        .repo
        .store_admin_elevation(&AdminElevation {
            id: "ssf-elevation".to_string(),
            tenant_id: "tenant-1".to_string(),
            admin_id: "ssf-admin".to_string(),
            source_session_id: Some("ssf-source".into()),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            elevation_expires_at: admin_now + 300,
            created_at: admin_now,
        })
        .await
        .unwrap();
    let mut admin_extra = HashMap::new();
    admin_extra.insert("scope".to_string(), serde_json::json!("ssf.manage"));
    admin_extra.insert("realm_id".to_string(), serde_json::json!("test"));
    let admin_token_jti = format!("ssf-admin-{}", ulid::Ulid::new());
    let admin_token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com/realms/test".to_string()),
            sub: Some("ssf-admin".to_string()),
            aud: Some(Audience::single("qid-ssf-admin")),
            exp: Some((admin_now + 300) as usize),
            nbf: None,
            iat: Some(admin_now as usize),
            jti: Some(admin_token_jti.clone()),
            extra: admin_extra,
        })
        .unwrap();
    state
        .repo
        .create_access_token(&AccessToken {
            jti: admin_token_jti,
            family_id: None,
            user_id: "ssf-admin".to_string(),
            client_id: "ssf-admin-client".to_string(),
            client_registration_id: None,
            realm_id: "test".to_string(),
            pairwise_subject: None,
            scopes: vec!["ssf.manage".to_string()],
            audience: vec!["qid-ssf-admin".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: Some(admin_now),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            nonce: None,
            sender_constraint: None,
            token_format: TokenFormat::Jwt,
            expires_at: admin_now + 300,
            revoked: false,
            issued_at: admin_now,
        })
        .await
        .unwrap();
    let baseline = state
        .repo
        .get_admin_elevation("ssf-elevation")
        .await
        .unwrap()
        .unwrap();
    let source = state.repo.get_session("ssf-source").await.unwrap().unwrap();
    for case in [
        "unbound", "empty", "missing", "foreign", "revoked", "idle", "absolute",
    ] {
        let mut elevation = baseline.clone();
        elevation.id = format!("elevation-{case}");
        let mut invalid = source.clone();
        invalid.id = format!("source-{case}");
        match case {
            "unbound" => elevation.source_session_id = None,
            "empty" => elevation.source_session_id = Some(String::new()),
            "missing" => elevation.source_session_id = Some("not-stored".into()),
            _ => {
                match case {
                    "foreign" => invalid.user_id = "ssf-other-user".into(),
                    "revoked" => invalid.revoked = true,
                    "idle" => invalid.idle_expires_at = 0,
                    "absolute" => invalid.absolute_expires_at = 0,
                    _ => unreachable!(),
                }
                if case == "foreign" {
                    seed_ssf_source(&state.repo, "test", "ssf-other-user", "ssf-other-source")
                        .await;
                }
                state.repo.create_session(&invalid).await.unwrap();
                elevation.source_session_id = Some(invalid.id);
            }
        }
        state.repo.store_admin_elevation(&elevation).await.unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", &elevation.id)
                    .body(Body::from(stream_request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert!(
            state
                .repo
                .get_ssf_stream("test", &stream_id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut outbound = stream_request.clone();
    outbound["outbound_transmission"] = true.into();
    for (payload, expected) in [
        (&outbound, StatusCode::BAD_REQUEST),
        (&stream_request, StatusCode::CREATED),
    ] {
        let authenticated_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", "ssf-elevation")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated_create.status(), expected);
        if expected == StatusCode::CREATED {
            assert_eq!(
                json_body(authenticated_create).await["outbound_transmission"],
                false
            );
        }
    }

    state
        .repo
        .revoke_session("ssf-source", Some("test"))
        .await
        .unwrap();
    let revoked_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("x-qid-admin-session-id", "ssf-elevation")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_response.status(), StatusCode::UNAUTHORIZED);

    let now = util::now_seconds();
    let token = qid_oidc::shared_signals::encode_security_event_token(
        transmitter_key.private_pem.as_bytes(),
        &transmitter_key.public_jwk,
        &qid_oidc::shared_signals::SecurityEventToken {
            iss: "https://transmitter.example.com".to_string(),
            jti: "signed-set-1".to_string(),
            iat: now,
            aud: Some("qid-ssf".to_string()),
            exp: Some(now + 300),
            stream_id: Some(stream_request["stream_id"].as_str().unwrap().to_string()),
            events: serde_json::from_value(serde_json::json!({
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                    "subject": {
                        "format": "iss_sub",
                        "iss": "https://transmitter.example.com",
                        "sub": "alice"
                    }
                }
            }))
            .unwrap(),
        },
    )
    .unwrap();

    // Duplicate members in the SET header and payload are rejected at the
    // intake boundary. A permissive last-wins payload decoder would select the
    // unregistered stream ID, so compare its lookup error with the intake error
    // and the explicit unregistered-stream control. The signed token remains
    // valid and is accepted below.
    let parts: Vec<&str> = token.split('.').collect();
    let payload =
        serde_json::to_string(&qid_core::jwt::decode_jwt_json_part(parts[1]).unwrap()).unwrap();
    let needle = format!("\"stream_id\":\"{}\"", stream_id);
    let duplicate_payload = payload.replacen(
        &needle,
        &format!("{needle},\"stream_id\":\"attacker-stream\""),
        1,
    );
    assert_ne!(payload, duplicate_payload, "stream_id must be present once");
    let signing_key = SigningKey::from_pkcs8_pem(transmitter_key.private_pem.as_str()).unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut duplicate_tokens = Vec::new();
    for (header, body) in [
        (parts[0].to_string(), encode(duplicate_payload.as_bytes())),
        (
            encode(br#"{"alg":"ES256","typ":"secevent+jwt","alg":"none"}"#),
            parts[1].to_string(),
        ),
    ] {
        let input = format!("{header}.{body}");
        let signature: Signature = signing_key.sign(input.as_bytes());
        duplicate_tokens.push(format!("{input}.{}", encode(&signature.to_bytes())));
    }

    // A signed, structurally valid token with one unknown stream ID must reach
    // stream lookup. This control distinguishes the lookup response from the
    // boundary rejection returned for a duplicate stream_id below.
    let mut unregistered_payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    unregistered_payload["stream_id"] =
        serde_json::Value::String("unregistered-stream".to_string());
    let unregistered_body = encode(&serde_json::to_vec(&unregistered_payload).unwrap());
    let unregistered_input = format!("{}.{}", parts[0], unregistered_body);
    let unregistered_signature: Signature = signing_key.sign(unregistered_input.as_bytes());
    let unregistered_token = format!(
        "{unregistered_input}.{}",
        encode(&unregistered_signature.to_bytes())
    );
    let unregistered_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(unregistered_token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unregistered_response.status(), StatusCode::UNAUTHORIZED);
    let unregistered_body = unregistered_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let unregistered_error: serde_json::Value = serde_json::from_slice(&unregistered_body).unwrap();
    assert_eq!(
        unregistered_error["error"],
        "unauthorized: SET stream is not registered for realm"
    );

    for (index, duplicate_token) in duplicate_tokens.into_iter().enumerate() {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/events")
                    .header("content-type", "application/secevent+jwt")
                    .body(Body::from(duplicate_token))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        if index == 0 {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"], "unauthorized: SET stream_id is required");
            assert_ne!(error["error"], unregistered_error["error"]);
        }
    }

    // Ambiguous Content-Type is rejected before the SET is decoded: the very
    // same token is still accepted below, and only the next use is a replay.
    let duplicate_content_type = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_content_type.status(), StatusCode::BAD_REQUEST);
    let bytes = duplicate_content_type
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        body.contains("SSF events require Content-Type application/secevent+jwt"),
        "unexpected response body: {body}"
    );

    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let replay = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_consumes_par_request_uri_once_after_successful_login() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:test-par";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-from-par",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "authorization_details": [
                {
                    "type": "payment_initiation",
                    "actions": ["initiate"],
                    "locations": ["https://payments.example.com"]
                }
            ]
        }),
    )
    .await;

    let challenge = get_json(
        app.clone(),
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(challenge["client_id"], "par-client");
    assert_eq!(challenge["state"], "state-from-par");

    let post_response = post_form(
        app.clone(),
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    assert!(location.starts_with("https://app.example.com/callback?code=ac_"));
    assert!(location.contains("state=state-from-par"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    let token_json =
        redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let access_token = token_json["access_token"].as_str().unwrap();
    let claims = state
        .signer
        .decode_signature_only(access_token)
        .unwrap()
        .claims;
    assert_eq!(
        claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["initiate"],
                "locations": ["https://payments.example.com"]
            }
        ])
    );

    let replay_response = get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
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
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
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

#[tokio::test]
async fn the_pushed_authorization_request_requirement_is_scoped_to_the_client_realm() {
    let (app, state) = setup_with_a_par_realm().await;

    // The client's own realm does not require a pushed request, so the
    // client is served: the requirement of another realm does not reach
    // it.
    let response = get_uri(app.clone(), authorize_query(&state, ""), None).await;
    assert_login_challenge(response).await;

    // The client's own realm requires one, so the client is refused
    // without it.
    let response = get_uri(app.clone(), strict_authorize_query(&state), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("pushed authorization request is required")),
        "{body}"
    );
}

#[tokio::test]
async fn a_pushed_authorization_request_satisfies_the_realm_requirement() {
    let (app, state) = setup_with_a_par_realm().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:strict-par";
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("strict-client-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "strict-client".to_string(),
            realm_id: "strict".to_string(),
            params_json: serde_json::json!({
                "client_id": "strict-client",
                "response_type": "code",
                "redirect_uri": "https://strict.example.com/callback",
                "scope": "openid",
                "state": "state-strict",
                "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
                "code_challenge_method": "S256"
            }),
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();

    let challenge = get_json(
        app.clone(),
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(challenge["client_id"], "strict-client");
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
            client_id: "par-client".to_string(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://other.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        })
        .await
        .unwrap();
    (app, state)
}

#[tokio::test]
async fn an_authorization_request_without_a_client_is_refused_for_the_missing_parameter() {
    let (app, state) = setup().await;

    // A request that names no client names no realm, so it is refused for
    // the missing parameter rather than for an unknown client.
    let response = get_uri(
        app,
        format!(
            "{}?response_type=code&redirect_uri={}",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback")
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("client_id required")),
        "{body}"
    );
}

#[tokio::test]
async fn a_client_id_registered_in_two_realms_is_refused() {
    let (app, state) = setup_with_a_duplicate_client_id().await;

    // The client id names a client of two realms, so the request names no
    // single client and is refused.
    let response = get_uri(app, authorize_query(&state, ""), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_rejects_invalid_authorization_details_from_par() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:invalid-rar";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-invalid-rar",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "authorization_details": [
                {
                    "actions": ["initiate"],
                    "locations": ["https://payments.example.com"]
                }
            ]
        }),
    )
    .await;

    let response = get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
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

#[tokio::test]
async fn authorize_accepts_signed_request_object() {
    let (app, state) = setup().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid profile"));
    extra.insert("state".to_string(), serde_json::json!("state-from-jar"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    extra.insert(
        "authorization_details".to_string(),
        serde_json::json!([{
            "type": "account_information",
            "actions": ["read"],
            "locations": ["https://api.example.com/accounts"]
        }]),
    );
    let request_object = signed_request_object(&state, "jar-test", "jar-test-key", extra).await;

    let get_response = get_uri(
        app.clone(),
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        None,
    )
    .await;
    assert_eq!(get_response.status(), StatusCode::OK);

    let post_response = post_form(
        app.clone(),
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    assert!(location.contains("state=state-from-jar"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    let token_json = redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let access_token = token_json["access_token"].as_str().unwrap();
    let claims = state
        .signer
        .decode_signature_only(access_token)
        .unwrap()
        .claims;
    assert_eq!(
        claims.extra["authorization_details"],
        serde_json::json!([{
            "type": "account_information",
            "actions": ["read"],
            "locations": ["https://api.example.com/accounts"]
        }])
    );
}

#[tokio::test]
async fn authorize_can_return_signed_jarm_response() {
    let (app, state) = setup().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid profile"));
    extra.insert("state".to_string(), serde_json::json!("state-from-jarm"));
    extra.insert("response_mode".to_string(), serde_json::json!("jwt"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    let request_object =
        signed_request_object(&state, "jarm-request-test", "jarm-request-test-key", extra).await;

    let post_response = post_form(
        app.clone(),
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    let response = extract_query_param(&location, "response").expect("JARM response is required");
    let response_claims = state
        .signer
        .decode_signature_only(&response)
        .unwrap()
        .claims;
    assert_jarm_issuer_only_in_jwt(
        &location,
        &response_claims,
        &state.realm("test").unwrap().issuer,
    );
    assert_eq!(response_claims.aud, Some(Audience::single("par-client")));
    assert_eq!(response_claims.extra["state"], "state-from-jarm");
    let code = response_claims.extra["code"].as_str().unwrap();
    assert!(code.starts_with("ac_"));

    redeem_code(app, state.paths.token.clone(), code, PKCE_VERIFIER).await;
}

#[tokio::test]
async fn authorize_jarm_error_keeps_issuer_in_signed_response() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    // Valid credentials, but this realm refuses password authentication.
    let response = post_form(
        app,
        authorize_query(&state, "&response_mode=jwt"),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    let response_jwt =
        extract_query_param(&location, "response").expect("JARM response is required");
    let claims = state
        .signer
        .decode_signature_only(&response_jwt)
        .unwrap()
        .claims;
    assert_jarm_issuer_only_in_jwt(&location, &claims, &state.realm("test").unwrap().issuer);
    assert_eq!(claims.extra["error"], "access_denied");
    assert_eq!(
        claims.extra["error_description"],
        "password authentication is disabled for this realm"
    );
}

#[tokio::test]
async fn protected_resource_path_inserted_and_401_pointer() {
    let mut config = test_helpers::test_config();
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://mcp".to_string(),
            resources: vec!["https://id.example.com/mcp".to_string()],
            scopes: vec!["mcp".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://userinfo".to_string(),
            resources: vec![userinfo_url.clone()],
            scopes: vec!["openid".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    assert_eq!(state.paths.userinfo, "/oidc/userinfo");

    // Exact RFC 9728 §3.1 derivation resolves.
    let response = get_uri(
        app.clone(),
        format!("{}/mcp", state.paths.well_known_oauth_protected_resource),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = json_body(response).await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");
    assert_eq!(metadata["audience"], "api://mcp");

    // Query identifiers on the path-inserted URL are ignored: exact wins.
    let metadata = get_json(
        app.clone(),
        format!(
            "{}/mcp?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode(&userinfo_url)
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");

    // Bare trailing-segment fallback is gone: `/userinfo` does not select
    // `/oidc/userinfo`, and the full inserted path does.
    let trailing_response = get_uri(
        app.clone(),
        format!(
            "{}/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(trailing_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}/oidc/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], userinfo_url);

    // Bare base without an identifier is ambiguous with two servers.
    let bare_response = get_uri(
        app.clone(),
        &state.paths.well_known_oauth_protected_resource,
        None,
    )
    .await;
    assert_eq!(bare_response.status(), StatusCode::BAD_REQUEST);

    let unknown_response = get_uri(
        app.clone(),
        format!(
            "{}/unknown-resource",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // The 401 pointer identifies the userinfo resource and resolves.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let metadata = get_json(app, &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
}

#[tokio::test]
async fn rs_to_as_discovery_authorize_chain_binds_audience_and_iss() {
    // End-to-end RS-to-AS fixture (RFC 9728 section 5 pointer, section 3
    // metadata, RFC 8707 resource authorize, RFC 9207 iss): unauthenticated
    // UserInfo 401 pointer, protected-resource metadata at that pointer,
    // authorize with resource carrying iss, and a resource-bound token aud.
    // In-process app/router calls only, no network or DNS.
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: vec!["openid".to_string()],
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    let (app, state) = setup_with_config(config).await;

    // Discovery issuer anchors the iss checks below.
    let discovery = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(
        discovery["authorization_response_iss_parameter_supported"],
        true
    );
    let issuer = discovery["issuer"].as_str().unwrap().to_string();
    assert_eq!(issuer, state.realm("test").unwrap().issuer);

    // 1. Unauthenticated UserInfo: 401 plus the section 5 pointer, no claims.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let body = json_body(userinfo_response).await;
    assert_eq!(body["error"], "invalid_token");
    for claim in ["sub", "email", "name"] {
        assert!(
            body.get(claim).is_none(),
            "401 must carry no user claims: {body}"
        );
    }

    // 2. Metadata at the exact pointer identifier; mismatch fails closed.
    let metadata = get_json(app.clone(), &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
    assert_eq!(metadata["audience"], "api://userinfo");
    assert!(
        metadata["authorization_servers"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(issuer))
    );
    let jwks_uri = metadata["jwks_uri"].as_str().unwrap();
    assert!(!jwks_uri.is_empty(), "{metadata}");
    assert_eq!(
        metadata["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
    assert_eq!(metadata["scopes_supported"], serde_json::json!(["openid"]));
    let mismatch = get_uri(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/unknown")
        ),
        None,
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    // 3. Authorize with resource=<identifier>: success carries iss == issuer.
    create_browser_session(&state, "sid-rs-to-as").await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=rs-state&nonce=rs-nonce&resource={}&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url),
        util::sha256_base64url(PKCE_VERIFIER)
    );
    let response = get_uri(app.clone(), query, Some("__Host-qid=sid-rs-to-as")).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with("https://app.example.com/callback?"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(issuer.as_str()),
        "{location}"
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("rs-state"),
        "{location}"
    );

    // 4. Redeem: the access token aud is bound to the requested resource.
    let token_body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}&resource={}",
        urlencoding::encode(&code),
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url)
    );
    let token_response = post_form(app.clone(), &state.paths.token, &token_body).await;
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["scope"], "openid");
    let access = qid_oauth::endpoints::decode_access_token(
        &state,
        token_json["access_token"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(access.client_id, "par-client");
    assert_eq!(access.user_id, "par-user");
    assert_eq!(access.aud, ["api://userinfo"]);
    assert_eq!(access.resource, [userinfo_url]);
}

#[tokio::test]
async fn userinfo_401_omits_pointer_when_userinfo_unconfigured() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://one".to_string(),
            resources: vec!["https://api.example.com/one".to_string()],
            scopes: vec!["one".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://two".to_string(),
            resources: vec!["https://api.example.com/two".to_string()],
            scopes: vec!["two".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    let response = get_uri(app, &state.paths.userinfo, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        !challenge.contains("resource_metadata"),
        "unexpected challenge: {challenge}"
    );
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

#[tokio::test]
async fn userinfo_pairwise_subject_matches_id_token_and_separates_sectors() {
    let first_record_id = "par-client-id";
    let second_record_id = "pairwise-other-record";
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert(first_record_id.to_string(), "app.example.com".to_string());
    config.realms[0].pairwise_sector_memberships.insert(
        second_record_id.to_string(),
        "other.example.net".to_string(),
    );
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut first = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    first.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&first).await.unwrap();

    let mut second = first.clone();
    second.id = second_record_id.to_string();
    second.client_id = "other-pairwise-client".to_string();
    second.redirect_uris = vec!["https://other.example.net/callback".to_string()];
    second.post_logout_redirect_uris = second.redirect_uris.clone();
    state.repo.create_client(&second).await.unwrap();

    let mut subjects = Vec::new();
    for client in [&first, &second] {
        let (access_token, id_token, _) = issue_pairwise_userinfo_tokens(&state, client).await;
        let id_claims = state
            .signer
            .decode_signature_only(&id_token)
            .unwrap()
            .claims;
        let id_sub = id_claims.sub.expect("ID token subject");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let userinfo = json_body(response).await;
        assert_eq!(userinfo["sub"], id_sub);
        assert_eq!(userinfo["email"], "par@example.com");
        assert_eq!(userinfo["name"], "PAR User");
        subjects.push(id_sub);
    }
    assert_ne!(subjects[0], subjects[1]);
}

#[tokio::test]
async fn userinfo_pairwise_subject_stays_bound_to_issued_token_after_sector_change() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();

    let (access_token, id_token, refresh_token) =
        issue_pairwise_userinfo_tokens(&state, &client).await;
    let id_sub = state
        .signer
        .decode_signature_only(&id_token)
        .unwrap()
        .claims
        .sub
        .expect("ID token subject");

    // An operator-approved sector change is bound to the same immutable
    // client record. The already-issued access token remains live.
    client.sector_identifier_uri = Some("https://login.example.net/sectors.json".to_string());
    state.repo.update_client(&client).await.unwrap();
    let mut updated_config = state.config.clone();
    updated_config.realms[0]
        .pairwise_sector_memberships
        .insert(client.id.clone(), "login.example.net".to_string());
    drop(app);
    let updated_state = Arc::new(
        SharedState::new(
            updated_config,
            Arc::clone(&state.repo),
            Arc::clone(&state.signer),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let refresh_pair = qid_oauth::endpoints::refresh_token_grant(
        &updated_state,
        &qid_oauth::endpoints::TokenRequest {
            grant_type: "refresh_token".to_string(),
            refresh_token: Some(refresh_token),
            ..Default::default()
        },
        &client,
        None,
    )
    .await
    .unwrap();
    let app = qid_oidc::routes(&updated_state.paths)
        .merge(qid_oauth::routes(
            &updated_state.paths,
            updated_state.config.server.max_dcr_request_bytes,
        ))
        .with_state(updated_state.clone());

    for token in [&access_token, &refresh_pair.access_token] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&updated_state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let userinfo = json_body(response).await;
        assert_eq!(userinfo["sub"], id_sub);
    }
}

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_for_missing_or_stale_enrollment() {
    for membership in [None, Some("other.example.com")] {
        let mut config = test_helpers::test_config();
        config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
            "pairwise-subject-secret-for-userinfo-tests",
        ));
        if let Some(host) = membership {
            config.realms[0]
                .pairwise_sector_memberships
                .insert("par-client-id".to_string(), host.to_string());
        }
        let (app, state) = setup_with_config(config).await;
        let realm_id = "test".into();
        let mut client = state
            .repo
            .get_client_by_client_id(&realm_id, "par-client")
            .await
            .unwrap()
            .unwrap();
        client.subject_type = Some("pairwise".to_string());
        state.repo.update_client(&client).await.unwrap();
        let token = issue_userinfo_token(&state, Default::default()).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri(&state.paths.userinfo)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_token");
        for claim in ["sub", "email", "name"] {
            assert!(body.get(claim).is_none());
        }
    }
}

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_for_unbound_access_token() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();
    let token = issue_userinfo_token(&state, Default::default()).await;

    let response = app
        .oneshot(
            Request::builder()
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_token");
    assert!(body.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_public_token_fails_closed_after_switch_to_pairwise() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let token = issue_userinfo_token(&state, Default::default()).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();

    let response = app
        .oneshot(
            Request::builder()
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_token");
    assert!(body.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_pairwise_subject_fails_closed_after_switch_to_public() {
    let mut config = test_helpers::test_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "pairwise-subject-secret-for-userinfo-tests",
    ));
    config.realms[0]
        .pairwise_sector_memberships
        .insert("par-client-id".to_string(), "app.example.com".to_string());
    let (app, state) = setup_with_config(config).await;
    let realm_id = "test".into();
    let mut client = state
        .repo
        .get_client_by_client_id(&realm_id, "par-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    state.repo.update_client(&client).await.unwrap();
    let (access_token, _, _) = issue_pairwise_userinfo_tokens(&state, &client).await;

    // An old pairwise token is never reinterpreted as a public token.
    client.subject_type = None;
    state.repo.update_client(&client).await.unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_token");
    assert!(body.get("sub").is_none());
}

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

#[tokio::test]
async fn userinfo_rejects_duplicate_authorization_headers() {
    let (app, state) = setup().await;
    let token = issue_userinfo_token(&state, Default::default()).await;

    let single = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert_eq!(json_body(single_response).await["sub"], "par-user");

    let duplicate = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .header("Authorization", format!("Bearer {token}"))
        .header("Authorization", "Bearer second-token")
        .body(Body::empty())
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);
    let json = json_body(duplicate_response).await;
    assert_eq!(json["error"], "invalid_token");
    assert!(json.get("sub").is_none());
}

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

#[tokio::test]
async fn userinfo_enforces_dpop_scheme_for_bound_tokens() {
    // RFC 9449 section 7.1: an issued DPoP-bound token must work with the
    // DPoP authorization scheme, with proof, key, and ath enforced.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;

    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |scheme: &str, token: &str, proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("{scheme} {token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };
    let valid_proof = || dpop_proof("userinfo-use", "GET", &userinfo_htu, Some(&ath), None);

    // DPoP scheme with a correct proof succeeds.
    let response = get_userinfo("DPoP", &bound_token, Some(valid_proof()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");

    // Missing proof, wrong key, and wrong ath all fail without disclosing.
    let response = get_userinfo("DPoP", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let other_key = generate_es256("userinfo-other-key").unwrap();
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-key",
            "GET",
            &userinfo_htu,
            Some(&ath),
            Some((other_key.private_pem, other_key.public_jwk)),
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-ath",
            "GET",
            &userinfo_htu,
            Some("nope"),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The DPoP scheme requires a sender-constrained token.
    let plain_token = issue_userinfo_token(&state, Default::default()).await;
    let plain_ath = util::sha256_base64url(&plain_token);
    let response = get_userinfo(
        "DPoP",
        &plain_token,
        Some(dpop_proof(
            "userinfo-plain",
            "GET",
            &userinfo_htu,
            Some(&plain_ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // RFC 9449 section 7.1: a bound token cannot be presented with the
    // Bearer scheme, with or without an otherwise valid DPoP proof.
    // A fresh jti is essential: reusing the successful proof's jti would make
    // the replay guard reject this request before the scheme decision.
    let response = get_userinfo(
        "Bearer",
        &bound_token,
        Some(dpop_proof(
            "userinfo-bound-bearer",
            "GET",
            &userinfo_htu,
            Some(&ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );
    let response = get_userinfo("Bearer", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );

    // Ordinary Bearer presentation of the unbound token still works.
    let bearer_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {plain_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer_response.status(), StatusCode::OK);
    assert_eq!(json_body(bearer_response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_challenge_and_retry() {
    // RFC 9449 section 9: a nonce-required realm challenges a DPoP UserInfo
    // proof without a nonce, and the retry carrying the challenged nonce
    // succeeds with the same key.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("DPoP {bound_token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };

    // Proof without a nonce is challenged, never answered with claims.
    let proof_no_nonce = dpop_proof_with_nonce(
        "userinfo-nonce-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = get_userinfo(Some(proof_no_nonce)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .expect("DPoP nonce challenge must carry WWW-Authenticate")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(challenge.contains("DPoP"), "challenge: {challenge}");
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let nonce = response
        .headers()
        .get("DPoP-Nonce")
        .expect("DPoP nonce challenge must carry a fresh nonce")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(nonce.starts_with("dpop_nonce_"), "nonce: {nonce}");
    let body = json_body(response).await;
    assert!(
        body.get("sub").is_none(),
        "challenged response must not carry claims"
    );
    assert_eq!(body["error"], "invalid_token");

    // Bearer presentation of the same bound token keeps its existing
    // rejection and never mints a nonce challenge.
    let bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {bound_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::UNAUTHORIZED);
    assert!(bearer.headers().get("DPoP-Nonce").is_none());

    // Retry with the challenged nonce and a fresh jti succeeds.
    let retry_proof = dpop_proof_with_nonce(
        "userinfo-nonce-retry",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let response = get_userinfo(Some(retry_proof)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_replay_and_unknown_are_rejected() {
    // A consumed nonce cannot be reused, and an unknown nonce is challenged
    // again; neither replay returns claims.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: String| {
        app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let first = dpop_proof_with_nonce(
        "userinfo-nonce-replay-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let challenged = get_userinfo(first).await.unwrap();
    assert_eq!(challenged.status(), StatusCode::UNAUTHORIZED);
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-replay-use",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let ok = get_userinfo(proof.clone()).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Replaying the exact proof (same jti and consumed nonce) fails.
    let replay = get_userinfo(proof).await.unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let challenge = replay
        .headers()
        .get("www-authenticate")
        .expect("replay must carry a fresh nonce challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let fresh = replay
        .headers()
        .get("DPoP-Nonce")
        .expect("replay must carry a fresh nonce");
    assert_ne!(fresh.to_str().unwrap(), nonce);
    assert!(json_body(replay).await.get("sub").is_none());

    // A proof carrying an unknown nonce is challenged with a fresh nonce.
    let unknown = dpop_proof_with_nonce(
        "userinfo-nonce-unknown",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some("dpop_nonce_bogus"),
        None,
    );
    let response = get_userinfo(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    assert!(response.headers().get("DPoP-Nonce").is_some());
    assert!(json_body(response).await.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_dpop_nonce_not_required_when_disabled() {
    // Without `oauth.dpop.nonce` the UserInfo DPoP behavior is unchanged: a
    // proof without a nonce still succeeds and no nonce challenge is emitted.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    assert!(!config.realms[0].protocols.oauth.dpop.nonce);
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-disabled",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("DPoP-Nonce").is_none());
    assert_eq!(json_body(response).await["sub"], "par-user");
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

#[tokio::test]
async fn authorize_session_reuse_enforces_essential_acr() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-acr").await;

    // Unmet essential values fall back to login: no redirect, no code.
    let unmet = essential_acr_query(&state, "\"values\":[\"urn:qid:acr:password\"]");
    let challenged = get_uri(app.clone(), unmet, Some("__Host-qid=sid-acr")).await;
    assert_login_challenge(challenged).await;

    // Voluntary `acr_values` alone never block reuse.
    let voluntary = authorize_query(&state, "&acr_values=urn:qid:acr:password");
    let reused = get_uri(app, voluntary, Some("__Host-qid=sid-acr")).await;
    assert_code_issued(&reused);
}

#[tokio::test]
async fn authorize_post_enforces_essential_acr_value() {
    let (app, state) = setup().await;

    // An unmet singular essential value fails the login flow without a code.
    let unmet = essential_acr_query(&state, "\"value\":\"urn:qid:acr:phishing-resistant\"");
    let denied = post_form(app.clone(), unmet, LOGIN_FORM).await;
    assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&denied);
    assert!(location.contains("error=unmet_authentication_requirements"));
    assert!(!location.contains("code=ac_"));

    // The password session satisfies its own essential value.
    let matched = essential_acr_query(&state, "\"value\":\"urn:qid:acr:password\"");
    let issued = post_form(app, matched, LOGIN_FORM).await;
    assert_code_issued(&issued);
}

#[tokio::test]
async fn login_challenge_orders_only_enabled_authentication_methods() {
    for (passkeys, preferred, password, passwordless, expected) in [
        (false, false, true, false, vec!["password"]),
        (false, false, false, false, vec![]),
        (true, false, true, false, vec!["password", "webauthn"]),
        (true, true, true, false, vec!["webauthn", "password"]),
        (true, false, false, false, vec!["webauthn"]),
        (true, true, true, true, vec!["webauthn"]),
    ] {
        let mut config = test_helpers::test_config();
        let auth = &mut config.realms[0].authentication;
        auth.passkeys.enabled = passkeys;
        auth.passkeys.preferred = preferred;
        auth.password.enabled = password;
        auth.passwordless_only = passwordless;
        let (app, state) = setup_with_config(config).await;
        let body = get_json(app, authorize_query(&state, ""), None).await;
        assert_eq!(body["authentication_methods"], serde_json::json!(expected));
        assert_eq!(body["challenge"], "login_required");
        assert_eq!(body["client_id"], "par-client");
        assert_eq!(body["redirect_uri"], "https://app.example.com/callback");
        assert_eq!(body["state"], "s");
    }
}

#[tokio::test]
async fn login_challenge_offers_enabled_email_magic_link_as_primary_authentication() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["password", "email_magic_link"])
    );
}

#[tokio::test]
async fn login_challenge_uses_the_validated_clients_realm_not_the_first_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.preferred = true;
    // The first realm offers only password; par-client belongs to the second.
    config.realms.insert(0, other);
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(body["client_id"], "par-client");
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["webauthn", "password"])
    );
}

#[tokio::test]
async fn passkey_preference_preserves_session_reuse_and_password_login() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.preferred = true;
    let (app, state) = setup_with_config(config).await;
    create_browser_session(&state, "sid-preferred").await;
    let reused = get_uri(
        app.clone(),
        authorize_query(&state, ""),
        Some("__Host-qid=sid-preferred"),
    )
    .await;
    assert_code_issued(&reused);
    let password_login = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    assert_code_issued(&password_login);
}

#[tokio::test]
async fn authorize_non_jarm_errors_include_discovery_issuer() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration",
        None,
    )
    .await;
    let issuer = metadata["issuer"].as_str().unwrap();
    assert_ne!(issuer, state.plan.public_base_url);

    for mode in [None, Some("query"), Some("form_post")] {
        for state_param in [None, Some("state +/=?%")] {
            let mut query = authorize_query(&state, "").replace("&state=s", "");
            if let Some(value) = state_param {
                query.push_str(&format!("&state={}", urlencoding::encode(value)));
            }
            if let Some(mode) = mode {
                query.push_str(&format!("&response_mode={mode}"));
            }
            // Valid credentials, but this realm refuses password authentication.
            let response = post_form(app.clone(), query, LOGIN_FORM).await;
            let mut params: Vec<(String, String)> =
                if mode == Some("form_post") {
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(
                        response.headers()["content-type"],
                        "text/html; charset=utf-8"
                    );
                    assert!(!response.headers().contains_key("location"));
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    let html = String::from_utf8(body.to_vec()).unwrap();
                    assert!(html.contains(
                        r#"<form method="POST" action="https://app.example.com/callback">"#
                    ));
                    html.split(r#"<input type="hidden" name=""#)
                        .skip(1)
                        .map(|field| {
                            let (name, rest) = field.split_once(r#"" value=""#).unwrap();
                            (
                                name.to_string(),
                                rest.split('"').next().unwrap().to_string(),
                            )
                        })
                        .collect()
                } else {
                    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
                    let location = reqwest::Url::parse(&redirect_location(&response)).unwrap();
                    assert_eq!(
                        location.origin().ascii_serialization(),
                        "https://app.example.com"
                    );
                    assert_eq!(location.path(), "/callback");
                    assert_eq!(location.fragment(), None);
                    location.query_pairs().into_owned().collect()
                };
            let mut expected = vec![
                ("error".to_string(), "access_denied".to_string()),
                (
                    "error_description".to_string(),
                    "password authentication is disabled for this realm".to_string(),
                ),
                ("iss".to_string(), issuer.to_string()),
            ];
            if let Some(value) = state_param {
                expected.push(("state".to_string(), value.to_string()));
            }
            params.sort();
            expected.sort();
            assert_eq!(params, expected, "mode={mode:?}, state={state_param:?}");
        }
    }
}

#[tokio::test]
async fn authorize_form_post_error_escapes_caller_state() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    let hostile = "\"><img src=x onerror=alert(1)>";
    let query = authorize_query(&state, "&response_mode=form_post").replace(
        "&state=s",
        &format!("&state={}", urlencoding::encode(hostile)),
    );
    let response = post_form(app, query, LOGIN_FORM).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        html.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"),
        "{html}"
    );
    assert!(!html.contains("<img"), "{html}");
}

#[tokio::test]
async fn authorize_post_refuses_password_login_for_passwordless_realm() {
    let mut config = test_helpers::test_config();
    // A passwordless realm must have passkeys enabled.
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    // The password is correct, but the realm refuses password logins.
    let denied = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&denied);
    assert!(location.contains("error=access_denied"), "{location}");
    assert!(!location.contains("code=ac_"), "{location}");
}

#[tokio::test]
async fn authorize_post_locks_the_account_after_the_realm_attempt_limit() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.password.max_failed_attempts = 2;
    let (app, state) = setup_with_config(config).await;

    // Two failures are below the realm's limit, so each is a refusal of
    // the password.
    for _ in 0..2 {
        let refused = post_form(
            app.clone(),
            authorize_query(&state, ""),
            "email=par%40example.com&password=wrong-password",
        )
        .await;
        let location = redirect_location(&refused);
        assert!(location.contains("error=access_denied"), "{location}");
        assert!(!location.contains("code=ac_"), "{location}");
    }

    // The second failure locked the account.
    let user = state
        .repo
        .get_user_by_id("par-user")
        .await
        .expect("user lookup failed")
        .expect("the user is missing");
    assert!(
        user.locked_until.is_some(),
        "the account is locked after the realm's limit"
    );

    // The account's admission count is spent with the realm's limit, so
    // the correct password is refused before any credential is verified.
    // The refusal is a temporary condition of the address, so it issues
    // no code and says nothing about the password.
    let refused = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    let location = redirect_location(&refused);
    assert!(
        location.contains("error=temporarily_unavailable"),
        "{location}"
    );
    assert!(!location.contains("code=ac_"), "{location}");
}

#[tokio::test]
async fn authorize_post_refuses_password_logins_once_the_realm_budget_is_spent() {
    let mut config = test_helpers::test_config();
    // The realm accepts two failed logins per window. The account lockout
    // stays at five, so what refuses the third attempt is the budget of
    // the realm rather than the lockout of the account.
    config.realms[0].authentication.password.max_failed_attempts = 5;
    config.realms[0]
        .authentication
        .password
        .max_failed_attempts_per_realm = 2;
    let (app, state) = setup_with_config(config).await;

    for _ in 0..2 {
        let refused = post_form(
            app.clone(),
            authorize_query(&state, ""),
            "email=par%40example.com&password=wrong-password",
        )
        .await;
        let location = redirect_location(&refused);
        assert!(location.contains("error=access_denied"), "{location}");
    }

    // The realm's budget is spent, so the correct password is refused as
    // a temporary condition rather than as a wrong password.
    let refused = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    let location = redirect_location(&refused);
    assert!(
        location.contains("error=temporarily_unavailable"),
        "{location}"
    );
    assert!(!location.contains("code=ac_"), "{location}");
}

#[tokio::test]
async fn authorize_par_preserves_assurance_requirements() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-par-acr").await;
    let base_params = |extra: (&str, serde_json::Value)| {
        let mut params = serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
        });
        params[extra.0] = extra.1;
        params
    };

    // Essential claims carried only by PAR still gate session reuse.
    let claims_uri = "urn:ietf:params:oauth:request_uri:acr-claims";
    let claims_params = base_params((
        "claims",
        serde_json::json!(
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"urn:qid:acr:password\"]}}}"
        ),
    ));
    store_par_request(&state, claims_uri, claims_params).await;
    let challenged = get_par_request(
        app.clone(),
        &state,
        claims_uri,
        Some("__Host-qid=sid-par-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;

    // A PAR-only max_age is honored against the reused session.
    let age_uri = "urn:ietf:params:oauth:request_uri:acr-max-age";
    let age_params = base_params(("max_age", serde_json::json!(1)));
    store_par_request(&state, age_uri, age_params).await;
    let stale = get_par_request(app, &state, age_uri, Some("__Host-qid=sid-par-acr")).await;
    assert_login_challenge(stale).await;
}

#[tokio::test]
async fn authorize_applies_registered_default_max_age_when_request_omits_it() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&qid_core::tenant::RealmId("test".to_string()), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.default_max_age = Some(30);
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-default-age").await;

    // A stale session must be challenged even though the request omits max_age:
    // the client's registered default supplies it.
    let no_max_age = get_uri(
        app.clone(),
        authorize_query(&state, ""),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_login_challenge(no_max_age).await;

    // An explicit max_age still overrides the registered default.
    let overridden = get_uri(
        app.clone(),
        authorize_query(&state, "&max_age=3600"),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_code_issued(&overridden);
}

#[tokio::test]
async fn authorize_signed_request_preserves_essential_acr() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-jar-acr").await;
    let extra: HashMap<String, serde_json::Value> = [
        ("client_id", serde_json::json!("par-client")),
        ("response_type", serde_json::json!("code")),
        (
            "redirect_uri",
            serde_json::json!("https://app.example.com/callback"),
        ),
        (
            "code_challenge",
            serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
        ),
        ("code_challenge_method", serde_json::json!("S256")),
        (
            "claims",
            serde_json::json!({
                "id_token": {"acr": {"essential": true, "values": ["urn:qid:acr:password"]}}
            }),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let request_object = signed_request_object(&state, "acr-jar-test", "acr-jar-key", extra).await;
    let challenged = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        Some("__Host-qid=sid-jar-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;
}

/// A client of a realm the deployment does not configure is not served.
///
/// The authorization path resolves the client of a request in the realms
/// the deployment configures, so a client stored in another realm names no
/// client at all.
#[tokio::test]
async fn authorize_refuses_a_client_of_a_realm_the_deployment_does_not_configure() {
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://id.example.com/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "hidden-client-id".to_string(),
            realm_id: "other".to_string(),
            client_id: "hidden-client".to_string(),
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
        })
        .await
        .unwrap();

    // A configured default realm must never supply a challenge for this client,
    // including when prompt=login bypasses browser-session reuse.
    for prompt in ["", "&prompt=login"] {
        let response = get_uri(
            app.clone(),
            format!(
                "{}?client_id=hidden-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256{prompt}",
                state.paths.authorize,
                urlencoding::encode("https://app.example.com/callback"),
                util::sha256_base64url(PKCE_VERIFIER)
            ),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get("location").is_none());
        let body = json_body(response).await;
        assert!(body.get("authentication_methods").is_none());
        assert!(body.get("challenge").is_none());
    }
}

/// A client id that names a client in two configured realms is ambiguous.
///
/// The realms the deployment configures answer the client id in one read,
/// and a client id that names more than one of them serves no request.
#[tokio::test]
async fn authorize_refuses_a_client_id_that_names_two_configured_realms() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"realm-b".into(),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "par-client-id-b".to_string(),
            realm_id: "realm-b".to_string(),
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
        })
        .await
        .unwrap();

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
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
                realm_id: "test".to_string(),
                client_id: client_id.to_string(),
                client_type: ClientType::Public,
                token_endpoint_auth_method: "none".to_string(),
                client_secret_hash: None,
                mtls_certificate_thumbprints: Vec::new(),
                jwks: qid_core::models::default_client_jwks(),
                redirect_uris: vec![callback.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                client_name: None,
                client_uri: None,
                logo_uri: None,
                contacts: Vec::new(),
                post_logout_redirect_uris: vec![callback.to_string()],
                default_max_age: None,
                require_auth_time: false,
                sector_identifier_uri: None,
                subject_type: None,
                backchannel_logout_uri: None,
                frontchannel_logout_uri: None,
                backchannel_client_notification_endpoint: None,
                require_pushed_authorization_requests: flagged,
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

#[tokio::test]
async fn a_client_flagged_for_par_is_refused_without_a_pushed_request() {
    let (app, state) = setup_with_a_per_client_par_flag().await;

    let response = get_uri(
        app,
        named_authorize_query(
            &state,
            "par-flagged-client",
            "https://flagged.example.com/callback",
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("pushed authorization request is required")),
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("for this client")),
        "the per-client refusal names the client, not the realm: {body}"
    );
}

#[tokio::test]
async fn a_pushed_request_satisfies_the_per_client_par_flag() {
    let (app, state) = setup_with_a_per_client_par_flag().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:flagged-par";
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("par-flagged-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "par-flagged-client".to_string(),
            realm_id: "test".to_string(),
            params_json: serde_json::json!({
                "client_id": "par-flagged-client",
                "response_type": "code",
                "redirect_uri": "https://flagged.example.com/callback",
                "scope": "openid",
                "state": "state-flagged",
                "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
                "code_challenge_method": "S256"
            }),
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();

    let challenge = get_json(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(challenge["client_id"], "par-flagged-client");
}

#[tokio::test]
async fn the_per_client_par_flag_leaves_an_unmarked_client_alone() {
    let (app, state) = setup_with_a_per_client_par_flag().await;

    // The same realm serves the unmarked client with no pushed request:
    // the flag binds one client, never its neighbors.
    let response = get_uri(
        app,
        named_authorize_query(
            &state,
            "par-plain-client",
            "https://plain.example.com/callback",
        ),
        None,
    )
    .await;
    assert_login_challenge(response).await;
}

#[tokio::test]
async fn the_realm_wide_par_requirement_still_binds_unmarked_clients() {
    let (app, state) = setup_with_a_par_realm().await;

    // The realm's own requirement keeps its wording and reaches a client
    // whose RFC 9126 metadata is false, so restoring the per-client flag
    // does not narrow the existing realm-wide behavior.
    let response = get_uri(app, strict_authorize_query(&state), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("for this realm")),
        "the realm-wide refusal names the realm: {body}"
    );
}

#[tokio::test]
async fn authorize_rejects_malformed_s256_challenge_before_code_issue() {
    let (app, state) = setup().await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge=short&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback")
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn par_rejects_malformed_s256_challenge_before_code_issue() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:bad-pkce-challenge";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "code_challenge": "short",
            "code_challenge_method": "S256",
        }),
    )
    .await;
    let response = get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[path = "authorize_par/push.rs"]
mod push;

#[tokio::test]
async fn rp_logout_ignores_foreign_session_identity_sid_and_shared_cookie() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![format!("http://127.0.0.1:{port}")];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://other.example.com",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "other-user".into(),
            realm_id: "other".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let capture_state = captured.clone();
    let capture_app = Router::new().route(
        "/bc",
        axum::routing::post(move |body: String| async move {
            capture_state.lock().unwrap().push(body);
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, capture_app).await.unwrap();
    });
    let template = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    for realm in ["test", "other"] {
        let mut client = template.clone();
        client.id = format!("notify-{realm}-id");
        client.client_id = format!("notify-{realm}");
        client.realm_id = realm.into();
        client.frontchannel_logout_uri = Some(format!("https://{realm}.example.com/frontchannel"));
        client.backchannel_logout_uri = Some(format!("http://127.0.0.1:{port}/bc"));
        state.repo.create_client(&client).await.unwrap();
    }
    create_browser_session(&state, "same-realm-sid").await;
    let same = state
        .repo
        .get_session("same-realm-sid")
        .await
        .unwrap()
        .unwrap();
    let mut foreign = same.clone();
    foreign.id = "foreign-realm-sid".into();
    foreign.realm_id = "other".into();
    foreign.user_id = "other-user".into();
    state.repo.create_session(&foreign).await.unwrap();
    let cache = qid_session::browser::session_cache_put(&foreign, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(foreign.id.clone(), cache.value.clone(), cache.ttl_seconds)
        .unwrap();
    assert_eq!(
        state.realm("test").unwrap().browser_session.cookie_name,
        state.realm("other").unwrap().browser_session.cookie_name
    );
    let cookie_name = &state.realm("test").unwrap().browser_session.cookie_name;

    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &format!("{cookie_name}={}", foreign.id),
        "client_id=notify-test",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response.headers().contains_key("set-cookie"),
        "a foreign shared cookie is preserved"
    );
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    // Realm-A can still emit its sid-less frontchannel page. Neither the foreign
    // identity nor its sid may enter that realm's notifications.
    assert!(html.contains("https://test.example.com/frontchannel?iss="));
    assert!(!html.contains("sid="));
    assert!(!html.contains(&foreign.id));
    assert!(!html.contains(&foreign.user_id));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    assert!(
        captured.lock().unwrap().is_empty(),
        "no foreign identity may produce a backchannel token"
    );
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );
    assert_eq!(
        state.session_cache_get(&foreign.id),
        Some(cache.value.clone())
    );
    assert!(
        !state
            .repo
            .get_session(&same.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // The same route still revokes and notifies for its own realm's session.
    let own_cache = qid_session::browser::session_cache_put(&same, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(same.id.clone(), own_cache.value, own_cache.ttl_seconds)
        .unwrap();
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &format!("{cookie_name}={}", same.id),
        "client_id=notify-test",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("sid=same-realm-sid"));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    assert_eq!(captured.lock().unwrap().len(), 1);
    let notification = captured.lock().unwrap()[0].clone();
    let token = urlencoding::decode(notification.strip_prefix("logout_token=").unwrap()).unwrap();
    let claims = state.signer.decode_signature_only(&token).unwrap().claims;
    assert_eq!(claims.sub.as_deref(), Some("par-user"));
    assert_eq!(claims.extra["sid"], "same-realm-sid");
    assert_eq!(claims.aud, Some(Audience::single("notify-test")));
    assert!(
        state
            .repo
            .get_session(&same.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get(&same.id), None);
    assert_eq!(
        state.session_cache_get(&foreign.id),
        Some(cache.value.clone())
    );
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );

    let sign_sid = |sid: &str| {
        let now = util::now_seconds();
        state
            .signer
            .sign(&JwtClaims {
                iss: Some(state.realm("test").unwrap().issuer.clone()),
                sub: None,
                aud: Some(Audience::single("notify-test")),
                exp: Some((now + 300) as usize),
                nbf: None,
                iat: Some(now as usize),
                jti: Some(format!("logout-{sid}")),
                extra: HashMap::from([
                    ("sid".to_string(), serde_json::json!(sid)),
                    (
                        "events".to_string(),
                        serde_json::json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
                    ),
                ]),
            })
            .unwrap()
    };
    let foreign_token = sign_sid(&foreign.id);
    let response = post_form(
        app.clone(),
        state.paths.backchannel_logout.clone(),
        &format!("logout_token={}", urlencoding::encode(&foreign_token)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );
    assert_eq!(state.session_cache_get(&foreign.id), Some(cache.value));

    let mut same_backchannel = same.clone();
    same_backchannel.id = "same-realm-backchannel-sid".into();
    state.repo.create_session(&same_backchannel).await.unwrap();
    let own_cache = qid_session::browser::session_cache_put(&same_backchannel, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(
            same_backchannel.id.clone(),
            own_cache.value,
            own_cache.ttl_seconds,
        )
        .unwrap();
    let same_token = sign_sid(&same_backchannel.id);
    let response = post_form(
        app,
        state.paths.backchannel_logout.clone(),
        &format!("logout_token={}", urlencoding::encode(&same_token)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        state
            .repo
            .get_session(&same_backchannel.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get(&same_backchannel.id), None);
    server.abort();
}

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

#[tokio::test]
async fn logout_denies_destination_without_breaking_completion() {
    let captured = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = captured.clone();
    let capture_app = Router::new().fallback(move || async move {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        StatusCode::OK
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, capture_app).await.unwrap() });
    let mut config = test_helpers::test_config();
    // Neither another purpose nor another realm may authorize logout in test.
    config.realms[0]
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![origin.clone()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    other
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![origin.clone()];
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-denied-callback").await;
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-denied-callback",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "https://app.example.com/callback"
    );
    assert!(response.headers().contains_key("set-cookie"));
    assert!(
        state
            .repo
            .get_session("sid-denied-callback")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get("sid-denied-callback"), None);
    assert_eq!(captured.load(std::sync::atomic::Ordering::SeqCst), 0);
    server.abort();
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

#[tokio::test]
async fn direct_authorize_binds_dpop_jkt_and_requires_matching_redemption_proof() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();

    // Bound code records the thumbprint.
    let code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));

    // Missing proof spends the code and stays generic invalid_grant.
    let response =
        redeem_with_dpop(app.clone(), &state.paths.token, &code, PKCE_VERIFIER, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // The spent code cannot be retried even with the right key.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-retry-after-missing", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Wrong key spends its own code.
    let wrong_key = generate_es256("dpop-wrong-key").unwrap();
    let wrong_code =
        login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &wrong_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof(
            "dpop-wrong-key-proof",
            Some((wrong_key.private_pem, wrong_key.public_jwk)),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Matching key redeems and binds cnf.jkt on the issued tokens.
    let good_code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &good_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-matching-proof", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["token_type"], "DPoP");
    let claims = state
        .signer
        .decode_signature_only(body["access_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert_eq!(claims.extra["cnf"]["jkt"], jkt);
}

#[tokio::test]
async fn direct_authorize_rejects_dpop_jkt_when_dpop_is_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = false;
    let (app, state) = setup_with_config(config).await;
    let query = direct_authorize_query(&state, &dpop_bound_jkt());
    let response = get_uri(app, query, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn signed_request_object_dpop_jkt_binds_authorization_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(jkt));
    let request_object = signed_request_object(&state, "dpop-jar-jkt", "dpop-jar-key", extra).await;
    let authorize_url = format!(
        "{}?request={}",
        state.paths.authorize,
        urlencoding::encode(&request_object)
    );
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    let response = redeem_with_dpop(
        app,
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-jar-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
}

#[tokio::test]
async fn signed_request_object_rejects_non_string_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(32));
    let request_object = signed_request_object(
        &state,
        "dpop-jar-invalid-jkt",
        "dpop-jar-invalid-key",
        extra,
    )
    .await;
    let response = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn direct_authorize_rejects_invalid_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let query = direct_authorize_query(&state, "not-a-thumbprint");
    let challenge = get_uri(app.clone(), query.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, query, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unbound_code_stays_redeemable_without_dpop() {
    // No dpop_jkt on the request means no binding: the existing bearer
    // behavior is preserved and no proof is required.
    let (app, state) = setup_with_dpop().await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
    );
    let code = login_and_extract_code(app.clone(), query).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt, None);
    let body = redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], "Bearer");
}

#[tokio::test]
async fn par_pushed_dpop_jkt_binds_the_issued_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-par-jkt";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "state": "par-dpop",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let authorize_url = format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(request_uri)
    );
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    // Matching proof redeems; replay of the same request_uri stays rejected.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-par-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
    let replay = get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_with_request_uri_rejects_conflicting_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let other =
        qid_crypto::jwk::jwk_thumbprint(&generate_es256("dpop-other").unwrap().public_jwk).unwrap();
    assert_ne!(jkt, other);
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-conflict";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let conflicting = format!(
        "{}?request_uri={}&client_id=par-client&dpop_jkt={}",
        state.paths.authorize,
        urlencoding::encode(request_uri),
        urlencoding::encode(&other),
    );
    let challenge = get_uri(app.clone(), conflicting.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, conflicting, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn verified_claims_handoff_is_explicit_and_rechecks_policy() {
    let mut config = test_helpers::test_config();
    let ciam = &mut config.realms[0].protocols.ciam;
    ciam.identity_proofing = true;
    ciam.consent = true;
    ciam.attestation.release_client_ids = vec!["par-client".into()];
    ciam.attestation.allowed_frameworks = vec!["local".into()];
    ciam.attestation.allowed_claims = vec!["name".into()];
    let (app, state) = setup_with_config(config.clone()).await;
    let raw = r#"{"id_token":{"verified_claims":{"verification":{},"claims":{}}},"userinfo":{"verified_claims":{"verification":{"trust_framework":{"values":["local","other"]},"time":{"max_age":42}},"claims":{"name":{"value":"Example"},"other":null}}}}"#;
    let query =
        |doc: &str| authorize_query(&state, format!("&claims={}", urlencoding::encode(doc)));
    for url in [
        query(raw).replace("&scope=openid", ""),
        query(&raw.replace("42", "1,\"max_age\":42")),
    ] {
        let code = login_and_extract_code(app.clone(), url).await;
        let stored = state
            .repo
            .get_authorization_code(&util::sha256_base64url(&code))
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.id_token_verified_claims.is_none() && stored.userinfo_verified_claims.is_none()
        );
    }
    let code =
        login_and_extract_code(app.clone(), query(&raw.replace("\"time\"", "\"evidence\""))).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert!(stored.id_token_verified_claims.is_some() && stored.userinfo_verified_claims.is_none());

    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids
        .clear();
    let disabled = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled.paths,
        disabled.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled);
    // The second request carries the selector only inside a pushed signed request.
    let jar = signed_request_object(
        &state,
        "ida",
        "ida-key",
        HashMap::from([("claims".into(), serde_json::from_str(raw).unwrap())]),
    )
    .await;
    let uri = "urn:ietf:params:oauth:request_uri:ida";
    store_par_request(
        &state,
        uri,
        serde_json::json!({"client_id":"par-client","request":jar}),
    )
    .await;
    let pushed = authorize_query(&state, format!("&request_uri={}", urlencoding::encode(uri)));
    for (url, redeemer, enabled) in [
        (query(raw), app.clone(), true),
        (pushed, disabled_app, false),
    ] {
        let code = login_and_extract_code(app.clone(), url).await;
        let stored = state
            .repo
            .get_authorization_code(&util::sha256_base64url(&code))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(stored.id_token_verified_claims).unwrap(),
            serde_json::json!({"verification":{},"claims":{}})
        );
        assert_eq!(
            serde_json::to_value(&stored.userinfo_verified_claims).unwrap(),
            serde_json::json!({"verification":{"trust_framework":{"values":["local"]},"time":{"max_age":42}},"claims":{"name":{"value":"Example"}}})
        );
        let tokens = redeem_code(redeemer, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
        let decode = |key: &str| {
            state
                .signer
                .decode_signature_only(tokens[key].as_str().unwrap())
                .unwrap()
                .claims
        };
        for key in ["access_token", "id_token", "refresh_token"] {
            assert!(!decode(key).extra.contains_key("verified_claims"));
        }
        let refresh = decode("refresh_token");
        let family = state
            .repo
            .get_token_family(refresh.extra["family_id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            family.userinfo_verified_claims,
            stored.userinfo_verified_claims.filter(|_| enabled)
        );
    }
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

#[tokio::test]
async fn verified_claims_release_in_id_token_and_userinfo() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-release").await;
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("ID token must carry verified_claims")
        .clone();
    assert_eq!(envelope["verification"]["trust_framework"], "local");
    assert!(envelope["verification"]["time"].is_string());
    assert_eq!(envelope["claims"]["given_name"], "Example");

    let access_claims = state
        .signer
        .decode_signature_only(tokens["access_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!access_claims.extra.contains_key("verified_claims"));
    let refresh_claims = state
        .signer
        .decode_signature_only(tokens["refresh_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!refresh_claims.extra.contains_key("verified_claims"));

    let userinfo = userinfo_with(
        app.clone(),
        &state,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(userinfo["verified_claims"], envelope);

    // Discovery advertises the profile while configured.
    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration".to_string(),
        None,
    )
    .await;
    assert_eq!(
        metadata["trust_frameworks_supported"],
        serde_json::json!(["local"])
    );
    assert_eq!(
        metadata["claims_in_verified_claims_supported"],
        serde_json::json!(["given_name"])
    );
}

#[tokio::test]
async fn verified_claims_proofing_only_returns_empty_claims() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-proofing").await;
    let tokens = redeem_with_claims(app.clone(), &state, &proofing_only_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("proofing-only must still release an envelope")
        .clone();
    assert_eq!(envelope["claims"], serde_json::json!({}));
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(userinfo["verified_claims"]["claims"], serde_json::json!({}));
}

#[tokio::test]
async fn verified_claims_partial_consent_omits_unconsented_claim() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    let now = util::now_seconds();
    state
        .repo
        .store_ciam_consent_grant(&qid_core::models::CiamConsentGrant {
            client_registration_id: Some("par-client-id".into()),
            id: "grant-partial".to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            client_id: "par-client".to_string(),
            granted_claims: vec![
                "verified_claims".to_string(),
                "verified_claims.time".to_string(),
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
        id: "audit-partial".to_string(),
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
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("framework with time consent must still release")
        .clone();
    assert!(envelope["claims"].get("given_name").is_none());
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert!(
        userinfo["verified_claims"]["claims"]
            .get("given_name")
            .is_none()
    );

    // No consent at all omits entirely.
    let (app2, state2) = setup_with_config(verified_release_config()).await;
    let now2 = util::now_seconds();
    let snapshot2 = qid_core::identity_assurance::Attestation {
        realm_id: "test".to_string(),
        user_id: "par-user".to_string(),
        trust_framework: "local".to_string(),
        verified_at_epoch_seconds: now2.saturating_sub(10),
        expires_at_epoch_seconds: now2 + 3600,
        claims: [("given_name".to_string(), "Example".to_string())].into(),
    };
    let audit2 = qid_core::models::AuditEvent {
        id: "audit-noconsent".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.put".to_string(),
        target_type: "user".to_string(),
        target_id: "par-user".to_string(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: now2,
        previous_hash: None,
        event_hash: None,
    };
    state2
        .repo
        .put_ciam_attestation(&snapshot2, now2, &audit2)
        .await
        .unwrap();
    let tokens2 = redeem_with_claims(app2.clone(), &state2, &verified_claims_doc()).await;
    let id2 = state2
        .signer
        .decode_signature_only(tokens2["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id2.extra.contains_key("verified_claims"));
    let userinfo2 = userinfo_with(app2, &state2, tokens2["access_token"].as_str().unwrap()).await;
    assert!(userinfo2.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_revoked_attestation_silently_omits() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-revoke").await;
    let now = util::now_seconds();
    let revoke = qid_core::models::AuditEvent {
        id: "audit-revoke".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.revoke".to_string(),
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
        .revoke_ciam_attestation(&"test".into(), "par-user", &revoke)
        .await
        .unwrap();
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert!(userinfo.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_withdrawn_policy_silently_omits_and_hides_discovery() {
    let mut config = verified_release_config();
    let (app, state) = setup_with_config(config.clone()).await;
    seed_verified_release(&state, "grant-withdraw").await;
    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids
        .clear();
    let withdrawn = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let withdrawn_app = qid_oauth::routes(
        &withdrawn.paths,
        withdrawn.config.server.max_dcr_request_bytes,
    )
    .merge(qid_oidc::routes(&withdrawn.paths))
    .with_state(withdrawn.clone());
    // Code authorized under the releasing profile redeems silently without release once withdrawn.
    let url = authorize_query(
        &state,
        format!("&claims={}", urlencoding::encode(&verified_claims_doc())),
    );
    let code = login_and_extract_code(app, url).await;
    let tokens = redeem_code(
        withdrawn_app.clone(),
        withdrawn.paths.token.clone(),
        &code,
        PKCE_VERIFIER,
    )
    .await;
    let id_claims = withdrawn
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));
    let metadata = get_json(
        withdrawn_app,
        "/realms/test/.well-known/openid-configuration".to_string(),
        None,
    )
    .await;
    assert!(metadata.get("trust_frameworks_supported").is_none());
    assert!(
        metadata
            .get("claims_in_verified_claims_supported")
            .is_none()
    );
}

#[tokio::test]
async fn verified_claims_requires_explicit_openid_and_listed_client() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-openid").await;
    // No explicit openid scope: selector is dropped and nothing releases.
    let url = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&state=s&nonce=n&code_challenge={}&code_challenge_method=S256&scope=profile&claims={}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        urlencoding::encode(&verified_claims_doc()),
    );
    let code = login_and_extract_code(app.clone(), url).await;
    let tokens = redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));

    // Client not in release_client_ids: same silent omission.
    let mut config = verified_release_config();
    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids = vec!["other-client".to_string()];
    let (app2, state2) = setup_with_config(config).await;
    seed_verified_release(&state2, "grant-other-client").await;
    let tokens2 = redeem_with_claims(app2.clone(), &state2, &verified_claims_doc()).await;
    let id2 = state2
        .signer
        .decode_signature_only(tokens2["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id2.extra.contains_key("verified_claims"));
    let userinfo2 = userinfo_with(app2, &state2, tokens2["access_token"].as_str().unwrap()).await;
    assert!(userinfo2.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_refresh_keeps_family_binding_for_userinfo() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-refresh").await;
    {
        let realm_id: qid_core::tenant::RealmId = "test".into();
        let mut client = state
            .repo
            .get_client_by_client_id(&realm_id, "par-client")
            .await
            .unwrap()
            .unwrap();
        if !client.grant_types.iter().any(|g| g == "refresh_token") {
            client.grant_types.push("refresh_token".to_string());
            state.repo.update_client(&client).await.unwrap();
        }
    }
    let doc = verified_claims_doc();
    let base = authorize_query(&state, format!("&claims={}", urlencoding::encode(&doc)));
    // Widen the grant so a narrowed refresh without openid stays a valid subset.
    let url = base.replacen("scope=openid", "scope=openid%20profile", 1);
    let code = login_and_extract_code(app.clone(), url).await;
    let tokens = redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let before = userinfo_with(
        app.clone(),
        &state,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    assert!(before.get("verified_claims").is_some());

    let body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=par-client",
        urlencoding::encode(tokens["refresh_token"].as_str().unwrap()),
    );
    let response = post_form(app.clone(), state.paths.token.clone(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed = json_body(response).await;
    let after = userinfo_with(
        app.clone(),
        &state,
        refreshed["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(after["verified_claims"], before["verified_claims"]);

    // Narrowed refresh scopes without openid release nothing.
    let narrow_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=par-client&scope=profile",
        urlencoding::encode(refreshed["refresh_token"].as_str().unwrap()),
    );
    let narrow_response = post_form(app.clone(), state.paths.token.clone(), &narrow_body).await;
    assert_eq!(narrow_response.status(), StatusCode::OK);
    let narrowed = json_body(narrow_response).await;
    let narrow_userinfo_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(state.paths.userinfo.clone())
                .header(
                    "Authorization",
                    format!("Bearer {}", narrowed["access_token"].as_str().unwrap()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Profile-only scope is not valid for the ordinary OIDC audience in this deployment,
    // so either an invalid_token or a response without verified_claims satisfies the requirement.
    if narrow_userinfo_response.status() == StatusCode::OK {
        let narrow_userinfo = json_body(narrow_userinfo_response).await;
        assert!(narrow_userinfo.get("verified_claims").is_none());
    } else {
        assert_eq!(narrow_userinfo_response.status(), StatusCode::UNAUTHORIZED);
    }

    // Access and refresh JWTs never carry the envelope or selectors.
    for key in ["access_token", "refresh_token"] {
        for token_set in [&tokens, &refreshed, &narrowed] {
            let Some(token) = token_set.get(key).and_then(|v| v.as_str()) else {
                continue;
            };
            let claims = state.signer.decode_signature_only(token).unwrap().claims;
            assert!(!claims.extra.contains_key("verified_claims"));
            assert!(
                !serde_json::to_value(&claims.extra)
                    .unwrap()
                    .to_string()
                    .contains("given_name")
            );
        }
    }
    // Introspection never discloses verified data.
    let introspect_body = format!(
        "token={}&client_id=par-client&client_secret=unused",
        urlencoding::encode(tokens["access_token"].as_str().unwrap()),
    );
    let introspect_response =
        post_form(app, state.paths.introspect.clone(), &introspect_body).await;
    let introspect_text = String::from_utf8(
        introspect_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!introspect_text.contains("verified_claims"));
}

/// POST an owned `application/x-www-form-urlencoded` body and return the response.
async fn post_token_form(app: Router, uri: String, body: String) -> axum::response::Response {
    post_form(app, uri, &body).await
}

/// qid-side server contracts a §6.1/§6.2-style BFF consumes.
///
/// The browser leg carries only `code`+`state`; tokens are issued solely to
/// the confidential backend over authenticated server-to-server calls, and
/// refresh rotates with reuse detection revoking the family. No BFF or
/// token-mediating backend is offered by qid: the test itself plays the
/// backend with direct token-endpoint calls.
#[tokio::test]
async fn bff_server_side_contracts_for_confidential_code_flow() {
    const REDIRECT_URI: &str = "https://app.example.com/bff-callback";
    const CLIENT_SECRET: &str = "bff-backend-secret";
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&Client {
            id: "bff-client-id".to_string(),
            realm_id: "test".to_string(),
            client_id: "bff-client".to_string(),
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: "client_secret_post".to_string(),
            client_secret_hash: Some(util::client_secret_hash(CLIENT_SECRET)),
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec![REDIRECT_URI.to_string()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: vec![REDIRECT_URI.to_string()],
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        })
        .await
        .unwrap();

    let challenge = util::sha256_base64url(PKCE_VERIFIER);
    let authorize = |response_type: &str, redirect_uri: &str| {
        format!(
            "{}?client_id=bff-client&response_type={}&redirect_uri={}&scope=openid&state=bff-state&nonce=bff-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            response_type,
            urlencoding::encode(redirect_uri),
            challenge,
        )
    };

    // An unregistered redirect is refused before any login surface, with no
    // code and no token material.
    let unregistered = get_uri(
        app.clone(),
        authorize("code", "https://evil.example.com/callback"),
        None,
    )
    .await;
    assert_eq!(unregistered.status(), StatusCode::UNAUTHORIZED);
    assert!(unregistered.headers().get("location").is_none());
    let body = json_body(unregistered).await;
    assert!(body.get("code").is_none(), "{body}");
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(body.get(key).is_none(), "{body}");
    }

    // The browser authorize leg answers with a login challenge, not tokens.
    let challenge_response = get_uri(app.clone(), authorize("code", REDIRECT_URI), None).await;
    assert_login_challenge(challenge_response).await;

    // The login POST redirects to the exact registered URI carrying only
    // code (+iss/+state): no token material ever appears browser-side.
    let login = post_form(app.clone(), authorize("code", REDIRECT_URI), LOGIN_FORM).await;
    assert_eq!(login.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&login);
    assert!(
        location.starts_with(&format!("{REDIRECT_URI}?")),
        "{location}"
    );
    let url = reqwest::Url::parse(&location).unwrap();
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    assert!(query.iter().any(|(key, _)| key == "code"), "{location}");
    for (key, _) in &query {
        assert!(
            !["access_token", "id_token", "refresh_token"].contains(&key.as_str()),
            "{location}"
        );
    }
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("bff-state"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    // Client-shape rejections in the same realm: implicit is not served and
    // the password grant does not exist.
    let implicit = get_uri(app.clone(), authorize("token", REDIRECT_URI), None).await;
    assert_eq!(implicit.status(), StatusCode::BAD_REQUEST);
    assert!(implicit.headers().get("location").is_none());
    assert!(
        json_body(implicit).await["error"]
            .as_str()
            .is_some_and(|error| error.contains("unsupported response_type"))
    );
    let password = post_form(
        app.clone(),
        &state.paths.token,
        &format!(
            "grant_type=password&client_id=bff-client&client_secret={CLIENT_SECRET}&username=par%40example.com&password=correct-password"
        ),
    )
    .await;
    assert_eq!(password.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(password).await["error"], "unsupported_grant_type");

    let exchange = |secret: Option<&str>, code: &str| {
        let mut body = format!(
            "grant_type=authorization_code&client_id=bff-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
            urlencoding::encode(code),
            urlencoding::encode(REDIRECT_URI),
        );
        if let Some(secret) = secret {
            body.push_str(&format!("&client_secret={}", urlencoding::encode(secret)));
        }
        post_token_form(app.clone(), state.paths.token.clone(), body)
    };

    // The server-side exchange requires backend authentication; rejected
    // attempts leave the code unspent.
    for secret in [None, Some("wrong-secret")] {
        let denied = exchange(secret, &code).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(denied).await["error"], "invalid_client");
    }

    // The confidential backend redeems the code server-side: tokens appear
    // only here, never in a browser-facing response.
    let redeemed = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let tokens = json_body(redeemed).await;
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(tokens[key].is_string(), "{tokens}");
    }
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Single consumption: the code cannot be redeemed twice.
    let replay = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");

    // Server-side refresh rotates; replaying the spent token then fails and
    // revokes the family, so the rotated token fails too.
    let refresh = |refresh_token: &str| {
        post_token_form(
            app.clone(),
            state.paths.token.clone(),
            format!(
                "grant_type=refresh_token&client_id=bff-client&client_secret={CLIENT_SECRET}&refresh_token={}",
                urlencoding::encode(refresh_token)
            ),
        )
    };
    let rotated = refresh(&first_refresh).await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated_tokens = json_body(rotated).await;
    let second_refresh = rotated_tokens["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(second_refresh, first_refresh);
    assert!(rotated_tokens["access_token"].is_string());

    let reuse = refresh(&first_refresh).await;
    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(reuse).await["error"], "invalid_grant");

    let family_id = state
        .signer
        .decode_signature_only(&second_refresh)
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let after_revocation = refresh(&second_refresh).await;
    assert_eq!(after_revocation.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(after_revocation).await["error"], "invalid_grant");
}

#[tokio::test]
async fn mtls_qid_side_assertion_contract_round_trip_and_mismatch_reject() {
    // Qid-side RFC 8705 assertion contract for a non-browser client:
    // `tls_client_auth` against the `mtls_certificate_thumbprints` allowlist
    // issues a `cnf.x5t#S256`-bound token; introspection returns the
    // confirmation value without a certificate; UserInfo accepts the
    // matching asserted thumbprint and rejects a mismatch for the same token.
    // This hermetic Axum-oneshot test constructs the PEP-adapter assertion
    // with qid's own test signer and sends its headers directly. It proves
    // qid behavior after adapter metadata is supplied, not certificate
    // extraction at a TLS terminator or external-adapter interoperability.
    const REGISTERED_THUMBPRINT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const OTHER_THUMBPRINT: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

    fn adapter_auth(state: &SharedState<SqlRepository>, thumbprint: &str, label: &str) -> String {
        let now = util::now_seconds();
        let mut extra = HashMap::new();
        extra.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(thumbprint.to_string()),
        );
        state
            .signer
            .sign(&JwtClaims {
                iss: Some("https://id.example.com".to_string()),
                sub: Some("egress-main".to_string()),
                aud: Some(Audience::single("qid-pep-adapter".to_string())),
                exp: Some((now + 60) as usize),
                nbf: Some((now - 5) as usize),
                iat: Some(now as usize),
                jti: Some(format!("mtls-generic-{label}-{now}")),
                extra,
            })
            .unwrap()
    }

    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: Vec::new(),
        introspection_client_ids: vec!["introspection-client".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, state) = setup_with_config(config).await;
    for (id, client_id, auth_method, secret, thumbprints) in [
        (
            "mtls-client-id",
            "mtls-client",
            "tls_client_auth",
            None::<&str>,
            vec![REGISTERED_THUMBPRINT.to_string()],
        ),
        (
            "introspection-client-id",
            "introspection-client",
            "client_secret_post",
            Some("secret"),
            Vec::<String>::new(),
        ),
    ] {
        state
            .repo
            .create_client(&Client {
                id: id.to_string(),
                realm_id: "test".to_string(),
                client_id: client_id.to_string(),
                client_type: ClientType::Confidential,
                token_endpoint_auth_method: auth_method.to_string(),
                client_secret_hash: secret.map(qid_core::util::client_secret_hash),
                mtls_certificate_thumbprints: thumbprints,
                jwks: qid_core::models::default_client_jwks(),
                redirect_uris: Vec::new(),
                grant_types: vec!["client_credentials".to_string()],
                client_name: None,
                client_uri: None,
                logo_uri: None,
                contacts: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                default_max_age: None,
                require_auth_time: false,
                sector_identifier_uri: None,
                subject_type: None,
                backchannel_logout_uri: None,
                frontchannel_logout_uri: None,
                backchannel_client_notification_endpoint: None,
                require_pushed_authorization_requests: false,
            })
            .await
            .unwrap();
    }

    let token_form = format!(
        "grant_type=client_credentials&client_id=mtls-client&scope=openid%20profile%20email&resource={}",
        urlencoding::encode(&userinfo_url)
    );
    let token_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(state.paths.token.clone())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::from(token_form.clone()))
            .unwrap()
    };

    // Round-trip: the allowlisted thumbprint issues a `cnf`-bound token.
    let response = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "issue"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    let access_token = json["access_token"].as_str().unwrap().to_string();
    let issued = state
        .signer
        .decode_signature_only(&access_token)
        .unwrap()
        .claims;
    assert_eq!(
        issued.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );
    assert!(issued.extra["cnf"].get("jkt").is_none());

    // A thumbprint outside the allowlist is rejected with the current
    // client-authentication error.
    let rejected = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "issue-reject"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    // Introspection authenticates as the resource server and returns the
    // confirmation value without the token certificate.
    let introspection = post_form(
        app.clone(),
        state.paths.introspect.clone(),
        &format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&access_token)
        ),
    )
    .await;
    assert_eq!(introspection.status(), StatusCode::OK);
    let inspected = json_body(introspection).await;
    assert_eq!(inspected["active"], true);
    assert_eq!(inspected["client_id"], "mtls-client");
    assert_eq!(
        inspected["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );

    // Consumption: the same bound token at UserInfo with Bearer presentation.
    let userinfo_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(state.paths.userinfo.clone())
            .header("Authorization", format!("Bearer {access_token}"))
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::empty())
            .unwrap()
    };
    let matched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "userinfo-match"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(matched.status(), StatusCode::OK);
    assert_eq!(json_body(matched).await["sub"], "service:mtls-client");

    // The same token with a mismatched asserted peer thumbprint is rejected.
    let mismatched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "userinfo-mismatch"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(mismatched.status(), StatusCode::UNAUTHORIZED);
    let denied = json_body(mismatched).await;
    assert_eq!(denied["error"], "invalid_token");
    assert!(denied.get("sub").is_none());
}

#[tokio::test]
async fn reregistered_client_cannot_consume_deleted_par_request() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:reuse-par";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-from-par",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
        }),
    )
    .await;

    // Control: the creating registration resolves its own pushed request.
    let challenge = get_json(
        app.clone(),
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(challenge["client_id"], "par-client");

    // Deletion ends the pushed request; recreating the public id under a
    // new registration must not revive it.
    state
        .repo
        .delete_client(
            &qid_core::tenant::RealmId("test".to_string()),
            "par-client-id",
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "par-client-id-2".to_string(),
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
        })
        .await
        .unwrap();
    // The deletion sweep already marks the pushed request used; the
    // registration check is the second layer. Either way the endpoint
    // refuses it as an invalid PAR, without consuming anything new.
    let refused = get_uri(
        app,
        format!(
            "{}?request_uri={}",
            state.paths.authorize,
            urlencoding::encode(request_uri)
        ),
        None,
    )
    .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}
