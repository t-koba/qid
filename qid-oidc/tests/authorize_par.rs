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

#[path = "authorize_par/authorize/mod.rs"]
mod authorize;
#[path = "authorize_par/discovery/mod.rs"]
mod discovery;
#[path = "authorize_par/intake/mod.rs"]
mod intake;
#[path = "authorize_par/logout/mod.rs"]
mod logout;
#[path = "authorize_par/par/mod.rs"]
mod par;
#[path = "authorize_par/push/mod.rs"]
mod push;
#[path = "authorize_par/userinfo_dpop/mod.rs"]
mod userinfo_dpop;
#[path = "authorize_par/verified_claims.rs"]
mod verified_claims;

#[path = "authorize_par/app.rs"]
mod app;
#[path = "authorize_par/assertions.rs"]
mod assertions;
#[path = "authorize_par/claims.rs"]
mod claims;
#[path = "authorize_par/crypto.rs"]
mod crypto;
#[path = "authorize_par/database.rs"]
mod database;
#[path = "authorize_par/requests.rs"]
mod requests;

use app::*;
use assertions::*;
use claims::*;

type CleanupError = (PathBuf, std::io::Error);
const LOGIN_FORM: &str = "email=par%40example.com&password=correct-password";
use crypto::*;
use database::*;
use requests::*;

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
