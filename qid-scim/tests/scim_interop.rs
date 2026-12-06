#![cfg(test)]

//! Pinned generic SCIM interoperability smoke: Users and Groups only.
//!
//! The ignored [`pinned_scim2_tester_users_groups_smoke`] test serves the
//! `qid-scim` routes on an ephemeral `127.0.0.1` port backed by a disposable
//! [`FileRepository`]. Its `scim2-tester==0.6.6` runner composes a client
//! provider from the published schemas referenced by User and Group, then
//! calls the documented `check_server` API (seed `20261206`, discovery and
//! CRUD checks). This keeps the client model scope aligned with the fixture;
//! composing qid's unrelated custom HTTPS schema IDs is outside the pinned
//! model builder's support. Any returned `Outcome.FAILED` result fails with
//! per-check diagnostics, and both resources require a passed CRUD check.
//!
//! The daemon owns authentication, so this fixture injects a fixed test realm
//! context instead of exercising qidd Bearer-token authentication or
//! sender-constrained resource checks. It makes no claim about Device reverse
//! groups, EndpointApp, auxiliary filters/sorting, PostgreSQL SCIM, or full
//! SCIM conformance.

use axum::{
    Router,
    body::Body,
    http::Request,
    middleware::{self, Next},
    response::Response,
};
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_scim::ScimRequestContext;
use qid_storage::FileRepository;
use std::{io, path::PathBuf, sync::Arc, time::Duration};

/// Realm served by this fixture; injected as context, never authenticated.
const FIXTURE_REALM: &str = "test";
/// Overall bound for the third-party tester run against loopback.
const TESTER_TIMEOUT: Duration = Duration::from_secs(120);
/// Bound for graceful shutdown before aborting the fixture server.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

struct FixtureDirectory {
    path: PathBuf,
    cleaned: bool,
}

impl FixtureDirectory {
    fn create() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("qid-scim-interop-{}", ulid::Ulid::new()));
        std::fs::create_dir(&path).map_err(|error| format!("create fixture dir: {error}"))?;
        Ok(Self {
            path,
            cleaned: false,
        })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn cleanup(&mut self) -> io::Result<()> {
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => {
                self.cleaned = true;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.cleaned = true;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Route host authentication belongs to the daemon; this test host binds one
/// fixed realm and ignores query/body realm values.
async fn inject_fixture_realm_context(request: Request<Body>, next: Next) -> Response {
    let mut request = request;
    request.extensions_mut().insert(ScimRequestContext {
        realm_id: FIXTURE_REALM.to_string(),
    });
    next.run(request).await
}

fn runner_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/scim_interop/run.py")
}

fn python() -> String {
    std::env::var("QID_PYTHON").unwrap_or_else(|_| "python3".to_string())
}

async fn run_tester(base_url: &str) -> Result<std::process::Output, String> {
    let child = tokio::process::Command::new(python())
        .arg(runner_path())
        .arg(base_url)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("start scim2-tester runner: {error}"))?;
    child
        .wait_with_output()
        .await
        .map_err(|error| format!("wait for scim2-tester runner: {error}"))
}

async fn run_smoke() -> Result<(), String> {
    let mut dir = FixtureDirectory::create()?;
    let path = dir.path().join("store.json");
    let repo = Arc::new(
        FileRepository::new(path.to_str().ok_or("non-UTF8 fixture path")?)
            .await
            .map_err(|error| format!("open fixture repository: {error}"))?,
    );
    repo.migrate()
        .await
        .map_err(|error| format!("migrate fixture repository: {error}"))?;

    let mut config = test_helpers::test_config();
    config.realms[0].id = FIXTURE_REALM.to_string();
    config.realms[0].protocols.scim.enabled = true;
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(
        SharedState::new(config, repo.clone(), signer, serde_json::json!({}))
            .map_err(|error| format!("build fixture state: {error}"))?,
    );
    let app: Router = qid_scim::scim_routes()
        .with_state(state)
        .layer(middleware::from_fn(inject_fixture_realm_context));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| format!("bind fixture listener: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("read fixture port: {error}"))?
        .port();
    let base_url = format!("http://127.0.0.1:{port}/scim/v2");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let tester_result = match tokio::time::timeout(TESTER_TIMEOUT, run_tester(&base_url)).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "scim2-tester runner exceeded {}s; child killed on drop",
            TESTER_TIMEOUT.as_secs()
        )),
    };

    let _ = shutdown_tx.send(());
    let server_result = match tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut server).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(format!("fixture server failed: {error}")),
        Ok(Err(error)) => Err(format!("fixture server task failed: {error}")),
        Err(_) => {
            server.abort();
            let abort_result = server.await;
            Err(format!(
                "fixture server shutdown timed out; aborted ({abort_result:?})"
            ))
        }
    };
    let flush_result = repo.flush().await;
    drop(repo);
    let dir_result = dir.cleanup();

    let mut errors = Vec::new();
    match tester_result {
        Ok(output) if output.status.success() => {
            println!(
                "scim2-tester stdout:\n{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        Ok(output) => errors.push(format!(
            "scim2-tester reported failure ({}):\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )),
        Err(error) => errors.push(error),
    }
    if let Err(error) = server_result {
        errors.push(error);
    }
    if let Err(error) = flush_result {
        errors.push(format!("flush fixture repository: {error}"));
    }
    if let Err(error) = dir_result {
        errors.push(format!("remove fixture dir: {error}"));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

#[tokio::test]
#[ignore = "Linux CI installs the pinned scim2-tester 0.6.6 before running this test"]
async fn pinned_scim2_tester_users_groups_smoke() {
    if let Err(error) = run_smoke().await {
        panic!("{error}");
    }
}
